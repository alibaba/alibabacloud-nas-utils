#
# Copyright 2020-2021 Alibaba Group Holding Limited
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#
# Basic unit tests for mount_alinas/tls_cert_refresh.py covering the key
# paths: SigV4 signing (golden vectors), state-file resolution, atomic
# publish (incl. cross-fs fallback), structured JSON output, stdin parsing,
# credential-embedding checks, the watchdog-commit wait loop, and the main()
# control flow. The verbatim openssl crypto scaffolding is exercised
# end-to-end elsewhere; here recreate_certificate is stubbed.

import base64
import datetime
import errno
import io
import json
import os
import sys

import pytest

from mount_alinas import tls_cert_refresh as cr


# ---------------------------------------------------------------------------
# SigV4 golden vectors
# Frozen outputs of create_canonical_request -> create_string_to_sign ->
# calculate_signature for fixed inputs; guards the signing chain against
# accidental changes.
# ---------------------------------------------------------------------------
_SIGV4_DATE = datetime.datetime(2026, 1, 2, 3, 4, 5)
_SIGV4_PKH = "0123456789abcdef0123456789abcdef01234567"
_SIGV4_AK = "LTAImockAK"
_SIGV4_SK = "mockSK"
_SIGV4_REGION = "cn-hangzhou"
_SIGV4_FSID = "alinas-fs.cn-hangzhou"


def _sigv4(token):
    creq = cr.create_canonical_request(
        _SIGV4_PKH, _SIGV4_DATE, _SIGV4_AK, _SIGV4_REGION, _SIGV4_FSID, token)
    sts = cr.create_string_to_sign(creq, _SIGV4_DATE, _SIGV4_REGION)
    return cr.calculate_signature(sts, _SIGV4_DATE, _SIGV4_SK, _SIGV4_REGION)


def test_sigv4_golden_with_token():
    assert _sigv4("STStoken") == (
        "a5d2e1452ba0e853bf1e886d02ef857d355d1921dae268d3c0fda4c3732ce7d6")


def test_sigv4_golden_without_token():
    assert _sigv4(None) == (
        "4f3b5d0c9c59ef4ac99232a2b4afe6b065c61cf1f7208ad78c6389ba72d19168")


# ---------------------------------------------------------------------------
# _find_state_path (parses /proc/mounts)
# ---------------------------------------------------------------------------
def _patch_proc_mounts(monkeypatch, content):
    real_open = open

    def fake_open(path, *a, **k):
        if path == "/proc/mounts":
            return io.StringIO(content)
        return real_open(path, *a, **k)

    monkeypatch.setattr("builtins.open", fake_open)


def test_find_state_path_match(monkeypatch):
    dns = "alinas-testap-ram.97e.cn-zhangjiakou.tls.127.0.1.1-AAA"
    _patch_proc_mounts(
        monkeypatch,
        "rootfs / rootfs rw 0 0\n%s:/ /mnt2 nfs rw,vers=3 0 0\n" % dns)
    sp, got = cr._find_state_path("/mnt2")
    assert got == dns
    assert sp == os.path.join(cr.STATE_FILE_DIR, dns)


def test_find_state_path_no_match(monkeypatch):
    _patch_proc_mounts(monkeypatch, "rootfs / rootfs rw 0 0\n")
    assert cr._find_state_path("/mnt2") == (None, None)


def test_find_state_path_non_alinas_device(monkeypatch):
    _patch_proc_mounts(monkeypatch, "10.0.0.1:/export /mnt2 nfs rw 0 0\n")
    assert cr._find_state_path("/mnt2") == (None, None)


# ---------------------------------------------------------------------------
# _resolve_params
# ---------------------------------------------------------------------------
class _Args(object):
    fs_id = None
    region = None
    ap_id = None
    common_name = None


def _make_state(tmp_path, **overrides):
    state = {
        "mountpoint": "/mnt2",
        "certificate": str(tmp_path / "certdir+" / "certificate.pem"),
        "fsId": "alinas-fs.cn-zhangjiakou",
        "region": "cn-zhangjiakou",
        "commonName": "hostA",
        "accessPoint": "ap-1",
    }
    state.update(overrides)
    sf = tmp_path / "statefile"
    sf.write_text(json.dumps(state))
    return sf


def test_resolve_params_from_state(tmp_path, monkeypatch):
    sf = _make_state(tmp_path)
    monkeypatch.setattr(cr, "_find_state_path", lambda mp: (str(sf), "dnsX"))
    r = cr._resolve_params("/mnt2", _Args())
    assert r["fs_id"] == "alinas-fs.cn-zhangjiakou"
    assert r["region"] == "cn-zhangjiakou"
    assert r["common_name"] == "hostA"
    assert r["ap_id"] == "ap-1"
    assert r["local_dns"] == "dnsX"
    assert r["cert_final"].endswith("certificate.pem")


def test_resolve_params_cli_override(tmp_path, monkeypatch):
    sf = _make_state(tmp_path)
    monkeypatch.setattr(cr, "_find_state_path", lambda mp: (str(sf), "dnsX"))
    args = _Args()
    args.fs_id = "override-fs"
    args.common_name = "override-cn"
    r = cr._resolve_params("/mnt2", args)
    assert r["fs_id"] == "override-fs"
    assert r["common_name"] == "override-cn"
    assert r["region"] == "cn-zhangjiakou"   # not overridden -> from state


def test_resolve_params_no_mount(monkeypatch):
    monkeypatch.setattr(cr, "_find_state_path", lambda mp: (None, None))
    with pytest.raises(SystemExit):
        cr._resolve_params("/mnt2", _Args())


def test_resolve_params_missing_cert_field(tmp_path, monkeypatch):
    sf = tmp_path / "sf"
    sf.write_text(json.dumps(
        {"mountpoint": "/mnt2", "fsId": "fs", "region": "r", "commonName": "c"}))
    monkeypatch.setattr(cr, "_find_state_path", lambda mp: (str(sf), "dns"))
    with pytest.raises(SystemExit):
        cr._resolve_params("/mnt2", _Args())


def test_resolve_params_missing_fs_id_raises(tmp_path, monkeypatch):
    sf = _make_state(tmp_path, fsId="")
    monkeypatch.setattr(cr, "_find_state_path", lambda mp: (str(sf), "dns"))
    with pytest.raises(SystemExit):
        cr._resolve_params("/mnt2", _Args())


# ---------------------------------------------------------------------------
# _publish_override
# ---------------------------------------------------------------------------
def test_publish_override_atomic(tmp_path):
    signed = tmp_path / "workspace_cert.pem"
    signed.write_text("CERTDATA")
    out = tmp_path / "certificate.pem.override"
    cr._publish_override(str(signed), str(out))
    assert out.read_text() == "CERTDATA"
    assert not signed.exists()                       # moved out of workspace
    assert not (tmp_path / "certificate.pem.override.tmp").exists()
    assert oct(os.stat(str(out)).st_mode & 0o777) == oct(0o600)


def test_publish_override_exdev_fallback(tmp_path, monkeypatch):
    signed = tmp_path / "workspace_cert.pem"
    signed.write_text("CERTDATA")
    out = tmp_path / "certificate.pem.override"

    real_rename = os.rename
    state = {"first": True}

    def flaky_rename(src, dst):
        # First rename (workspace -> <out>.tmp) simulates a cross-fs move.
        if state["first"]:
            state["first"] = False
            raise OSError(errno.EXDEV, "cross-device link")
        return real_rename(src, dst)

    monkeypatch.setattr(os, "rename", flaky_rename)
    cr._publish_override(str(signed), str(out))
    assert out.read_text() == "CERTDATA"             # copy fallback worked
    assert not (tmp_path / "certificate.pem.override.tmp").exists()
    assert oct(os.stat(str(out)).st_mode & 0o777) == oct(0o600)


# ---------------------------------------------------------------------------
# _emit_result / _read_secrets_from_stdin
# ---------------------------------------------------------------------------
def test_emit_result_json_and_code(capsys):
    rc = cr._emit_result(3, "boom", {"mount_point": "/mnt2"})
    assert rc == 3
    out = capsys.readouterr().out
    assert len(out.strip().splitlines()) == 1        # single JSON line
    obj = json.loads(out)
    assert obj["code"] == 3
    assert obj["message"] == "boom"
    assert obj["params"]["mount_point"] == "/mnt2"


def test_emit_result_mirrored_to_log(capsys, caplog):
    import logging as _logging
    with caplog.at_level(_logging.INFO):
        cr._emit_result(0, "ok", {})
    capsys.readouterr()
    assert any("result:" in r.message and '"code": 0' in r.getMessage()
               for r in caplog.records)


def test_read_secrets_valid(monkeypatch):
    monkeypatch.setattr(sys, "stdin",
                        io.StringIO('{"ak":"A","sk":"S","token":"T"}'))
    assert cr._read_secrets_from_stdin() == {"ak": "A", "sk": "S", "token": "T"}


def test_read_secrets_invalid_json(monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO("not-json"))
    with pytest.raises(SystemExit):
        cr._read_secrets_from_stdin()


# ---------------------------------------------------------------------------
# main() control flow (recreate_certificate stubbed -- no real openssl)
# ---------------------------------------------------------------------------
def _run_main(monkeypatch, capsys, argv, stdin_obj):
    monkeypatch.setattr(sys, "stdin", stdin_obj)
    # The tool fails fast without a live watchdog; assume alive by default.
    monkeypatch.setattr(cr, "_watchdog_running", lambda: True)
    # Redirect log output to /dev/null so tests don't write to the real log file
    argv = argv + ["--log-file", "/dev/null"]
    rc = cr.main(argv)
    # stdout carries exactly one single-line JSON result object
    return rc, json.loads(capsys.readouterr().out)


def _fake_pem(*values):
    """A PEM whose DER payload embeds *values* verbatim, as ASN.1 string
    types do -- enough for the byte-substring credential check."""
    der = b"\x30\x82FAKE" + b"\x0c".join(v.encode() for v in values) + b"\x00END"
    return ("-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n"
            % base64.b64encode(der).decode())


def test_main_happy_path(tmp_path, monkeypatch, capsys):
    certdir = tmp_path / "certdir+"
    certdir.mkdir()
    cert_final = certdir / "certificate.pem"
    cert_final.write_text("OLD")
    sf = _make_state(tmp_path, certificate=str(cert_final))
    monkeypatch.setattr(cr, "_find_state_path", lambda mp: (str(sf), "dnsX"))

    pk = tmp_path / "privateKey.pem"
    pk.write_text("KEY")
    monkeypatch.setattr(cr, "PRIVATE_KEY_FILE", str(pk))

    workdir = tmp_path / "wd"
    workdir.mkdir()

    def fake_recreate(config, mount_name, common_name, fs_id,
                      credentials_source, ap_id, region, base_path=None):
        assert credentials_source                    # truthy sentinel
        assert cr._INJECTED_CREDENTIALS["AccessKeyId"] == "AK1"
        assert cr._INJECTED_CREDENTIALS["AccessKeySecret"] == "SK1"
        signed = os.path.join(base_path, "certificate.pem")
        with open(signed, "w") as f:
            f.write(_fake_pem("AK1"))
        return signed

    monkeypatch.setattr(cr, "recreate_certificate", fake_recreate)
    monkeypatch.setattr(cr, "_verify_cert_fields", lambda cp: (True, ""))

    out = tmp_path / "out.override"
    rc, res = _run_main(
        monkeypatch, capsys,
        ["--mount-point", "/mnt2", "--out", str(out), "--workdir", str(workdir),
         "--wait-timeout", "0"],
        io.StringIO(json.dumps({"ak": "AK1", "sk": "SK1"})),
    )
    assert rc == 0 and res["code"] == 0
    assert out.read_text() == _fake_pem("AK1")
    assert res["params"]["ak"] is not None            # redacted, present
    assert res["params"]["credentials_embedded"] is True
    assert res["params"]["committed"] is False        # --wait-timeout 0
    assert res["params"]["cert_sha256"]
    assert list((workdir / "tmp").glob("*")) == []    # workspace cleaned up


def test_main_cert_validation_failure(tmp_path, monkeypatch, capsys):
    """When _verify_cert_fields fails, main should return 4 and not publish."""
    sf = _make_state(tmp_path)
    monkeypatch.setattr(cr, "_find_state_path", lambda mp: (str(sf), "dnsX"))
    pk = tmp_path / "privateKey.pem"
    pk.write_text("KEY")
    monkeypatch.setattr(cr, "PRIVATE_KEY_FILE", str(pk))
    workdir = tmp_path / "wd"
    workdir.mkdir()

    def fake_recreate(*a, **k):
        signed = os.path.join(k.get("base_path", "."), "certificate.pem")
        with open(signed, "w") as f:
            f.write("NEWCERT")
        return signed

    monkeypatch.setattr(cr, "recreate_certificate", fake_recreate)
    monkeypatch.setattr(cr, "_verify_cert_fields",
                        lambda cp: (False, "certificate missing alinas_client_auth extension"))

    out = tmp_path / "out.override"
    rc, res = _run_main(
        monkeypatch, capsys,
        ["--mount-point", "/mnt2", "--out", str(out), "--workdir", str(workdir)],
        io.StringIO(json.dumps({"ak": "AK1", "sk": "SK1"})),
    )
    assert rc == 4 and res["code"] == 4
    assert "alinas_client_auth" in res["message"]
    assert not out.exists()                      # not published


# ---------------------------------------------------------------------------
# _verify_cert_fields
# ---------------------------------------------------------------------------
def _mock_openssl_output(monkeypatch, output, raise_exc=None):
    """Mock subprocess.check_output to return *output* (or raise *raise_exc*)."""
    def fake_check_output(cmd, **kw):
        if raise_exc is not None:
            raise raise_exc
        return output.encode()
    monkeypatch.setattr("subprocess.check_output", fake_check_output)


def test_verify_cert_fields_oid_present(tmp_path, monkeypatch):
    """Certificate with the alinas_client_auth OID should pass."""
    cert = tmp_path / "cert.pem"
    cert.write_text("FAKE")
    _mock_openssl_output(monkeypatch,
        "Certificate:\n"
        "    X509v3 extensions:\n"
        "        1.3.6.1.4.1.4843.7.2: \n"
        "            0k..LTAI1234...ABCD..260723072558Z1b4.\n")
    ok, msg = cr._verify_cert_fields(str(cert))
    assert ok is True
    assert msg == ""


def test_verify_cert_fields_oid_missing(tmp_path, monkeypatch):
    """Certificate without the alinas_client_auth OID should fail."""
    cert = tmp_path / "cert.pem"
    cert.write_text("FAKE")
    _mock_openssl_output(monkeypatch,
        "Certificate:\n"
        "    X509v3 extensions:\n"
        "        1.3.6.1.4.1.4843.7.3: \n"
        "            .1alinas-fs...\n")
    ok, msg = cr._verify_cert_fields(str(cert))
    assert ok is False
    assert "4843.7.2" in msg


def test_verify_cert_fields_openssl_failure(tmp_path, monkeypatch):
    cert = tmp_path / "cert.pem"
    cert.write_text("NOTACERT")
    exc = cr.subprocess.CalledProcessError(
        1, ["openssl"], output=b"unable to load certificate")
    _mock_openssl_output(monkeypatch, "", raise_exc=exc)
    ok, msg = cr._verify_cert_fields(str(cert))
    assert ok is False
    assert "openssl" in msg.lower() or "parse" in msg.lower()


def test_main_no_mount_returns_3(monkeypatch, capsys):
    monkeypatch.setattr(cr, "_find_state_path", lambda mp: (None, None))
    rc, res = _run_main(
        monkeypatch, capsys, ["--mount-point", "/mnt2"],
        io.StringIO(json.dumps({"ak": "AK1", "sk": "SK1"})))
    assert rc == 3 and res["code"] == 3


def test_main_missing_sk_returns_2(tmp_path, monkeypatch, capsys):
    sf = _make_state(tmp_path)
    monkeypatch.setattr(cr, "_find_state_path", lambda mp: (str(sf), "dnsX"))
    rc, res = _run_main(
        monkeypatch, capsys, ["--mount-point", "/mnt2"],
        io.StringIO(json.dumps({"ak": "AK1"})))       # no sk
    assert rc == 2 and res["code"] == 2
    # params still carry resolved fields (resolution runs before cred check)
    assert res["params"]["fs_id"] == "alinas-fs.cn-zhangjiakou"


def test_main_bad_workdir_returns_5(tmp_path, monkeypatch, capsys):
    sf = _make_state(tmp_path)
    monkeypatch.setattr(cr, "_find_state_path", lambda mp: (str(sf), "dnsX"))
    pk = tmp_path / "privateKey.pem"
    pk.write_text("KEY")
    monkeypatch.setattr(cr, "PRIVATE_KEY_FILE", str(pk))
    rc, res = _run_main(
        monkeypatch, capsys,
        ["--mount-point", "/mnt2", "--workdir", "/no/such/dir"],
        io.StringIO(json.dumps({"ak": "AK1", "sk": "SK1"})))
    assert rc == 5 and res["code"] == 5


def test_main_signing_exception_cleans_workspace(tmp_path, monkeypatch, capsys):
    sf = _make_state(tmp_path)
    monkeypatch.setattr(cr, "_find_state_path", lambda mp: (str(sf), "dnsX"))
    pk = tmp_path / "privateKey.pem"
    pk.write_text("KEY")
    monkeypatch.setattr(cr, "PRIVATE_KEY_FILE", str(pk))
    workdir = tmp_path / "wd"
    workdir.mkdir()

    def boom(*a, **k):
        raise RuntimeError("openssl blew up")

    monkeypatch.setattr(cr, "recreate_certificate", boom)
    rc, res = _run_main(
        monkeypatch, capsys,
        ["--mount-point", "/mnt2", "--workdir", str(workdir)],
        io.StringIO(json.dumps({"ak": "AK1", "sk": "SK1"})))
    assert rc == 4 and res["code"] == 4
    assert list((workdir / "tmp").glob("*")) == []    # workspace cleaned up


# ---------------------------------------------------------------------------
# _verify_cert_credentials (DER byte-substring check)
# ---------------------------------------------------------------------------
def _write_cert(tmp_path, *values):
    cert = tmp_path / "cert.pem"
    cert.write_text(_fake_pem(*values))
    return str(cert)


def test_verify_cert_credentials_legacy_ok(tmp_path):
    cert = _write_cert(tmp_path, "LTAIak", "STStok")
    assert cr._verify_cert_credentials(cert, "LTAIak", "STStok") == (True, "")


def test_verify_cert_credentials_no_token_ok(tmp_path):
    cert = _write_cert(tmp_path, "LTAIak")
    assert cr._verify_cert_credentials(cert, "LTAIak", None) == (True, "")


def test_verify_cert_credentials_missing_ak(tmp_path):
    cert = _write_cert(tmp_path, "STStok")
    ok, msg = cr._verify_cert_credentials(cert, "LTAIak", "STStok")
    assert ok is False and "accessKeyId" in msg


def test_verify_cert_credentials_missing_token(tmp_path):
    cert = _write_cert(tmp_path, "LTAIak")
    ok, msg = cr._verify_cert_credentials(cert, "LTAIak", "STStok")
    assert ok is False and "token" in msg


def test_verify_cert_credentials_token_only_sentinel(tmp_path):
    # ID token-only mode: no ak -> the sentinel accessKeyId must be embedded.
    cert = _write_cert(tmp_path, cr.TOKEN_ONLY_AK_SENTINEL, "IDtok")
    assert cr._verify_cert_credentials(cert, None, "IDtok") == (True, "")
    cert = _write_cert(tmp_path, "IDtok")          # sentinel absent
    ok, msg = cr._verify_cert_credentials(cert, None, "IDtok")
    assert ok is False and "accessKeyId" in msg


def test_verify_cert_credentials_unreadable(tmp_path):
    ok, msg = cr._verify_cert_credentials(
        str(tmp_path / "nope.pem"), "AK", None)
    assert ok is False and "failed to read" in msg


# ---------------------------------------------------------------------------
# _sha256_file / _read_state_ctime / _watchdog_running
# ---------------------------------------------------------------------------
def test_sha256_file(tmp_path):
    p = tmp_path / "f"
    p.write_bytes(b"abc")
    assert cr._sha256_file(str(p)) == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")


def test_read_state_ctime(tmp_path):
    sf = tmp_path / "sf"
    sf.write_text(json.dumps({"certificateCreationTime": "260102030405Z"}))
    assert cr._read_state_ctime(str(sf)) == "260102030405Z"
    assert cr._read_state_ctime(str(tmp_path / "missing")) is None
    sf.write_text("not-json")                        # mid-rewrite race
    assert cr._read_state_ctime(str(sf)) is None


def _patch_ps(monkeypatch, ps_output):
    monkeypatch.setattr(os, "popen", lambda cmd: io.StringIO(ps_output))


def test_watchdog_running_detected(monkeypatch):
    _patch_ps(monkeypatch,
              " 1234 /usr/bin/python /sbin/aliyun-alinas-mount-watchdog\n")
    assert cr._watchdog_running() is True


def test_watchdog_running_absent(monkeypatch):
    # only the grep itself shows up -- must not count as a match
    _patch_ps(monkeypatch, " 5678 grep watchdog\n")
    assert cr._watchdog_running() is False


def test_watchdog_running_ps_failure(monkeypatch):
    def boom(cmd):
        raise OSError("popen failed")
    monkeypatch.setattr(os, "popen", boom)
    with pytest.raises(OSError, match="popen failed"):
        cr._watchdog_running()


# ---------------------------------------------------------------------------
# _wait_for_commit
# ---------------------------------------------------------------------------
def _commit_env(tmp_path, staged="NEWCERT", prev_ctime="OLD"):
    cert_final = tmp_path / "certificate.pem"
    override = tmp_path / "certificate.pem.override"
    sf = tmp_path / "statefile"
    override.write_text(staged)
    staged_sha = cr._sha256_file(str(override))
    return cert_final, override, sf, staged_sha, prev_ctime


def test_wait_for_commit_success(tmp_path):
    cert_final, override, sf, sha, prev = _commit_env(tmp_path)
    # watchdog already committed: cert renamed + state ctime rewritten
    override.rename(cert_final)
    sf.write_text(json.dumps({"certificateCreationTime": "NEW"}))
    code, msg = cr._wait_for_commit(
        str(cert_final), str(override), str(sf), sha, prev, timeout=5)
    assert code == 0 and "committed" in msg


def test_wait_for_commit_requires_both_signals(tmp_path):
    # cert bytes landed but state ctime unchanged -> not yet committed
    cert_final, override, sf, sha, prev = _commit_env(tmp_path)
    override.rename(cert_final)
    sf.write_text(json.dumps({"certificateCreationTime": prev}))
    code, _ = cr._wait_for_commit(
        str(cert_final), str(override), str(sf), sha, prev, timeout=0)
    assert code == 6


def test_wait_for_commit_superseded(tmp_path):
    cert_final, override, sf, sha, prev = _commit_env(tmp_path)
    override.write_text("SOMEONE-ELSES-CERT")        # newer override staged
    code, msg = cr._wait_for_commit(
        str(cert_final), str(override), str(sf), sha, prev, timeout=5)
    assert code == 7 and "superseded" in msg


def test_wait_for_commit_timeout_keeps_override(tmp_path):
    cert_final, override, sf, sha, prev = _commit_env(tmp_path)
    code, msg = cr._wait_for_commit(
        str(cert_final), str(override), str(sf), sha, prev, timeout=0)
    assert code == 6 and str(override) in msg
    assert override.read_text() == "NEWCERT"         # left staged


# ---------------------------------------------------------------------------
# main(): watchdog gate, credential check, wait integration
# ---------------------------------------------------------------------------
def _setup_signing(tmp_path, monkeypatch, cert_text):
    """Common scaffolding: state file, private key, workdir and a stubbed
    recreate_certificate that emits *cert_text*."""
    certdir = tmp_path / "certdir+"
    certdir.mkdir()
    sf = _make_state(tmp_path, certificate=str(certdir / "certificate.pem"))
    monkeypatch.setattr(cr, "_find_state_path", lambda mp: (str(sf), "dnsX"))
    pk = tmp_path / "privateKey.pem"
    pk.write_text("KEY")
    monkeypatch.setattr(cr, "PRIVATE_KEY_FILE", str(pk))
    workdir = tmp_path / "wd"
    workdir.mkdir()

    def fake_recreate(config, mount_name, common_name, fs_id,
                      credentials_source, ap_id, region, base_path=None):
        signed = os.path.join(base_path, "certificate.pem")
        with open(signed, "w") as f:
            f.write(cert_text)
        return signed

    monkeypatch.setattr(cr, "recreate_certificate", fake_recreate)
    monkeypatch.setattr(cr, "_verify_cert_fields", lambda cp: (True, ""))
    return workdir


def test_main_watchdog_not_running_returns_3(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin",
                        io.StringIO(json.dumps({"ak": "AK1", "sk": "SK1"})))
    monkeypatch.setattr(cr, "_watchdog_running", lambda: False)
    rc = cr.main(["--mount-point", "/mnt2", "--log-file", "/dev/null"])
    res = json.loads(capsys.readouterr().out)
    assert rc == 3 and res["code"] == 3
    assert "watchdog" in res["message"]


def test_main_credentials_not_embedded_returns_4(tmp_path, monkeypatch, capsys):
    workdir = _setup_signing(tmp_path, monkeypatch, _fake_pem("OTHER-AK"))
    out = tmp_path / "out.override"
    rc, res = _run_main(
        monkeypatch, capsys,
        ["--mount-point", "/mnt2", "--out", str(out), "--workdir", str(workdir)],
        io.StringIO(json.dumps({"ak": "AK1", "sk": "SK1"})))
    assert rc == 4 and res["code"] == 4
    assert "credential embedding" in res["message"]
    assert not out.exists()                          # not published


def test_main_wait_committed(tmp_path, monkeypatch, capsys):
    workdir = _setup_signing(tmp_path, monkeypatch, _fake_pem("AK1"))
    monkeypatch.setattr(cr, "_wait_for_commit",
                        lambda *a, **k: (0, "override committed by watchdog"))
    out = tmp_path / "out.override"
    rc, res = _run_main(
        monkeypatch, capsys,
        ["--mount-point", "/mnt2", "--out", str(out), "--workdir", str(workdir)],
        io.StringIO(json.dumps({"ak": "AK1", "sk": "SK1"})))
    assert rc == 0 and res["code"] == 0
    assert res["params"]["committed"] is True
    assert "wait_seconds" in res["params"]


def test_main_wait_timeout_returns_6(tmp_path, monkeypatch, capsys):
    workdir = _setup_signing(tmp_path, monkeypatch, _fake_pem("AK1"))
    monkeypatch.setattr(cr, "_wait_for_commit",
                        lambda *a, **k: (6, "timed out waiting"))
    out = tmp_path / "out.override"
    rc, res = _run_main(
        monkeypatch, capsys,
        ["--mount-point", "/mnt2", "--out", str(out), "--workdir", str(workdir)],
        io.StringIO(json.dumps({"ak": "AK1", "sk": "SK1"})))
    assert rc == 6 and res["code"] == 6
    assert res["params"]["committed"] is False
    assert out.exists()                              # override left staged
