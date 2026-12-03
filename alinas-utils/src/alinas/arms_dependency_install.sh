#!/bin/sh
# Install ARMS deps into a private dir (never the global site-packages; the scripts add
# arms-agent/lib to sys.path only in their own processes).
#
# ONE script, TWO callers -- behavior is selected by env, defaulting to the host policy:
#
#   * host %post: `/bin/sh /opt/aliyun/alinas/arms_dependency_install.sh || true` (no env set)
#       Gated by the EFFECTIVE [arms] enabled (env ALINAS_ARMS_ENABLED > conf > false), so a
#       default install (ships enabled=false) fetches nothing. Best-effort: every failure only
#       disables ARMS (|| true), never aborts the RPM. Uses the internal pip mirror, probes it,
#       and falls back to online index resolution. Logs to arms-install.log. Must run BEFORE the
#       watchdog starts: bootstrap instruments at process start, so lib/ must be populated first.
#
#   * efc-image build: `ARMS_IMAGE_BUILD=1 ARMS_EXPECT_PYVER=3.11 /bin/sh .../arms_dependency_install.sh`
#       Installs UNCONDITIONALLY -- the image bakes the lib in, while runtime ACTIVATION is a
#       separate env decision made by entrypoint.py per region, so install must NOT be gated by
#       [arms] enabled here. FATAL -- a pip failure propagates non-zero and turns the docker
#       build RED instead of silently shipping an empty lib. Deterministic --no-index fast path
#       only (no mirror probe, no online fallback), --no-cache-dir, logs to stdout.
#
# BOTH callers skip cleanly (exit 0) on non-x86_64 or when the arms-agent material is absent, so
# an arm build or a generic rpm without ARMS material never fails the build/RPM.
#
# Knobs (env):
#   ARMS_IMAGE_BUILD=1   switch from host best-effort to the image deterministic-fatal policy.
#   ARMS_EXPECT_PYVER=X  hard-assert python3 == X (FATAL on mismatch) instead of the
#                        3.6/3.9/3.10/3.11/3.12 whitelist (efc-image sets 3.11).
# NOTE: the pip mirror host (_mirror/_pipargs + the frozen urls/*.txt + the probe target) is NOT
# knobbed here and still defaults to the ECS-internal mirror; make it default-public at the
# source, which then applies to BOTH modes. Until then, image mode's manifest step (which
# reuses $_mirror + the raw urls/*.txt verbatim) still points at the internal host.
#
# The inline python below is flush-left on purpose: `python3 -c` must not inherit any shell
# indent, or python raises IndentationError.

# ---- policy from env (defaults = host %post behavior) ----
_image=0; [ "${ARMS_IMAGE_BUILD:-0}" = 1 ] && _image=1
_expect_pyver=${ARMS_EXPECT_PYVER:-}
if [ "$_image" = 1 ]; then
    set -e                      # image: any unguarded failure aborts the docker build
    _pip() { "$@"; }            # propagate pip failure (no || true)
    _armslog=/dev/stdout        # docker build captures stdout; don't bake a log file into a layer
    _nocache="--no-cache-dir"   # keep image layers small
else
    _pip() { "$@" || true; }    # host: best-effort, never abort the RPM transaction
    _armslog=/var/log/aliyun/alinas/arms-install.log
    _nocache=""
fi

# Migration: earlier releases used /opt/aliyun/arms-agent, whose lib/ was RPM-untracked; remove
# it explicitly to avoid orphans. Unconditional (clears the legacy path whether ARMS is on or off).
rm -rf /opt/aliyun/arms-agent || true

# Host: persist pip output for on-box troubleshooting and cap the log (rotate once over 1 MiB,
# keeping a single .1 backup). Image: _armslog=/dev/stdout, and `[ -f /dev/stdout ]` is false, so
# this whole block self-skips.
if [ -f "$_armslog" ]; then
    _logsz=$(wc -c < "$_armslog" 2>/dev/null) || _logsz=0
    if [ "${_logsz:-0}" -gt 1048576 ] 2>/dev/null; then
        mv -f "$_armslog" "$_armslog.1" 2>/dev/null || true
    fi
fi

_armsdir=/opt/aliyun/alinas/arms-agent
_lib="$_armsdir/lib"

# ---- gate 1: ARMS is x86_64-only (both modes) ----
_mach=$(uname -m)
if [ "$_mach" != x86_64 ]; then
    echo "==== ARMS lib skipped: arch=$_mach (x86_64 only) ====" >> "$_armslog" 2>&1 || true
    exit 0
fi
# ---- gate 2: nothing to do without the arms-agent material (both modes) ----
# efc-image: the oneflow generic rpm frequently ships no arms-agent -- skip (exit 0), do NOT fail.
if [ ! -d "$_armsdir" ]; then
    echo "==== ARMS lib skipped: no arms-agent material ($_armsdir absent) ====" >> "$_armslog" 2>&1 || true
    exit 0
fi

# ---- gate 3 (host only): the [arms] enabled switch, mirroring arms_bootstrap.py EXACTLY ----
# env ALINAS_ARMS_ENABLED (truthy 1/true/yes/on) wins; else the conf [arms] enabled flag; else
# disabled. Ships enabled=false, so a default host install resolves to 0 and skips all dep work.
# Image mode bypasses this gate entirely (installs unconditionally -- see header).
if [ "$_image" != 1 ]; then
    _arms_enabled=$(python3 -c 'import os, configparser
v = (os.environ.get("ALINAS_ARMS_ENABLED") or "").strip()
if v:
    print(1 if v.lower() in ("1", "true", "yes", "on") else 0)
else:
    p = configparser.ConfigParser()
    p.read("/etc/aliyun/alinas/alinas-utils.conf")
    try:
        print(1 if p.getboolean("arms", "enabled") else 0)
    except Exception:
        print(0)' 2>/dev/null) || _arms_enabled=0
    if [ "$_arms_enabled" != 1 ]; then
        echo "==== ARMS disabled (enabled != true); skipping dep install ====" >> "$_armslog" 2>&1 || true
        exit 0
    fi
fi

# ---- pip command: anchor to the SAME interpreter that selects the manifest ----
# Legacy pip (<19.3) doesn't know manylinux2014 and would compile aiohttp from source (10+s, needs
# gcc); run bundled pip 21.3.1 from its wheel instead. A bare `pip3` on a multi-Python box can
# belong to a different interpreter and install the wrong tree, so always use `python3 -m pip`.
# (Image mode: python3.11-pip is modern, so the fallback below is a no-op there.)
_pipcmd="python3 -m pip"
_pipver=$(python3 -m pip --version 2>/dev/null | awk '{print $2}' | awk -F. '{printf "%d%03d", $1, $2}') || _pipver=""
if [ -z "$_pipver" ] || [ "$_pipver" -lt 19003 ]; then
    _pipcmd="python3 $_armsdir/pip/pip-21.3.1-py3-none-any.whl/pip"
fi

# ---- pip mirror (NOT knobbed; see header -- left at the internal default) ----
_mirror="--trusted-host mirrors.cloud.aliyuncs.com --timeout 30 --retries 2"
_pipargs="--upgrade --target $_lib --index-url http://mirrors.cloud.aliyuncs.com/pypi/simple/ $_mirror"

# ---- interpreter version + the frozen URL manifest for THIS interpreter (urls/py<ver>.txt) ----
_pyver=$(python3 -c 'import sys;print(".".join(map(str,sys.version_info[:2])))' 2>/dev/null) || _pyver=""
_manifest="$_armsdir/urls/py${_pyver}.txt"

# Version guard: ARMS_EXPECT_PYVER => hard assert (image); else the supported whitelist (host).
# Only these versions are supported (mirrors arms_bootstrap.py + the bundled pyki cp-tags).
if [ -n "$_expect_pyver" ]; then
    if [ "$_pyver" != "$_expect_pyver" ]; then
        echo "==== FATAL: python3 resolves to ${_pyver:-unknown}, expected $_expect_pyver (check alternatives) ====" >> "$_armslog" 2>&1 || true
        exit 1
    fi
    _arms_supported=1
else
    case "$_pyver" in
        3.6|3.9|3.10|3.11|3.12) _arms_supported=1 ;;
        *) _arms_supported=0 ;;
    esac
fi

{
    echo "==== $(date '+%F %T') image=$_image python3=$(python3 -V 2>&1) pipcmd=[$_pipcmd] manifest=[$_manifest] ===="
    $_pipcmd --version 2>&1
    # py3.12 dropped pkgutil.ImpImporter, which bundled pip 21.3.1 imports, so it cannot run.
    case "$_pyver-$_pipcmd" in
        3.12-*pip-21.3.1*) echo "WARNING: bundled pip 21.3.1 is incompatible with python 3.12 (pkgutil.ImpImporter removed); ARMS deps will likely NOT install" ;;
    esac
} >> "$_armslog" 2>&1 || true

cd "$_armsdir" || exit 1
# Wall-clock cap per networked pip call: pip's --timeout is only per-socket-read, so a stalled
# mirror could hang the transaction. No timeout cmd -> unbounded.
if command -v timeout >/dev/null 2>&1; then _tmo="timeout 120"; else _tmo=""; fi
# Local wheels to pre-install offline (4 SDK wheels + any prebuilt universal wheels).
_local=""
for _w in ./*.whl prebuilt/*.whl; do [ -e "$_w" ] && _local="$_local $_w"; done

if [ "$_image" = 1 ]; then
    # ---- IMAGE: deterministic --no-index fast path, fail-hard, no probe / no online fallback ----
    # The manifest must exist (image asserts a known-good pyver, so a missing manifest means the
    # upstream material is incomplete -> FATAL rather than silently shipping an empty lib).
    [ -s "$_manifest" ] || { echo "==== FATAL: no ARMS manifest for py${_pyver} ($_manifest) ====" >> "$_armslog" 2>&1; exit 1; }
    _pip $_pipcmd install $_nocache --upgrade --no-deps --no-index --target "$_lib" $_local >> "$_armslog" 2>&1
    _pip $_tmo $_pipcmd install $_nocache --upgrade --no-deps --target "$_lib" $_mirror $(cat "$_manifest") >> "$_armslog" 2>&1
    _pip $_pipcmd install $_nocache --upgrade --no-deps --no-index --find-links pyki --target "$_lib" "pyki==$(cat pyki_version)" >> "$_armslog" 2>&1
    echo "==== ARMS lib installed (image mode) -> $_lib ====" >> "$_armslog" 2>&1
else
    # ---- HOST: best-effort, probe the mirror, manifest fast path with online-resolution fallback ----
    # Online index resolution: the pre-manifest behavior and the safety net when no manifest
    # matches or a frozen URL fails (mirror drift). --find-links prebuilt still uses the bundled
    # universal wheels instead of compiling sdist-only pkgs.
    _arms_resolve_online() {
        _fb="$_pipargs"
        [ -d prebuilt ] && _fb="$_pipargs --find-links prebuilt"
        $_tmo $_pipcmd install $_fb ./*.whl >> "$_armslog" 2>&1 || true
    }
    # Network precheck (fail-open, 5s): TCP-probe the mirror before any networked pip call; only an
    # explicit "no" (unreachable) skips the install -- "yes" or any probe failure falls through to
    # install, so a broken probe is never worse than none. Inline python is flush-left on purpose.
    _probe=""
    if [ "$_arms_supported" = 1 ] || [ -s "$_manifest" ]; then
        _probe=$(python3 -c 'import socket
try: socket.create_connection(("mirrors.cloud.aliyuncs.com", 80), 5).close(); print("yes")
except Exception: print("no")' 2>/dev/null) || _probe=""
    fi
    if [ "$_probe" = no ]; then
        echo "==== mirror probe unreachable; skipping ARMS install ====" >> "$_armslog" 2>&1 || true
    elif [ -n "$_pyver" ] && [ -s "$_manifest" ]; then
        # FAST PATH: local wheels first, then every remaining dep from its frozen URL (--no-deps).
        $_pipcmd install --upgrade --no-deps --no-index --target "$_lib" $_local >> "$_armslog" 2>&1 || true
        if $_tmo $_pipcmd install --upgrade --no-deps --target "$_lib" $_mirror $(cat "$_manifest") >> "$_armslog" 2>&1; then
            echo "==== deps via frozen manifest OK ====" >> "$_armslog" 2>&1 || true
        else
            echo "==== frozen manifest install failed; resolving online ====" >> "$_armslog" 2>&1 || true
            _arms_resolve_online
        fi
    elif [ "$_arms_supported" = 1 ]; then
        echo "==== no manifest for py${_pyver}; resolving online ====" >> "$_armslog" 2>&1 || true
        _arms_resolve_online
    else
        echo "==== python ${_pyver:-unknown} not supported by ARMS; skipping install ====" >> "$_armslog" 2>&1 || true
    fi
    # pyki: --find-links lets pip pick the wheel matching this interpreter (explicit ./*.whl paths
    # would fail tag checks); --no-deps since the SDK tree covers its deps. Skipped on unsupported.
    if [ "$_arms_supported" = 1 ] && [ "$_probe" != no ]; then
        $_pipcmd install --upgrade --no-deps --no-index --find-links pyki --target "$_lib" "pyki==$(cat pyki_version)" >> "$_armslog" 2>&1 || true
    fi
fi
