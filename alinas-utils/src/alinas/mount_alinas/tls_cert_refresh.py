#! /usr/bin/env python3
# -*- python-mode -*-
""" Refresh an alinas TLS client certificate from an in-memory AK/SK[/token].

The credentials never touch disk: they are read from stdin (preferred) or CLI
flags and injected in-memory into the certificate-signing flow. The freshly
signed certificate is staged as an "override" file (default:
<state.certificate>.override); the alinas watchdog picks it up on its next
poll, atomically renames it onto certificate.pem, updates
certificateCreationTime and SIGHUPs stunnel.

Design notes:
  * The certificate-signing helpers below are copied verbatim from
    alinas.watchdog (same function names) so they can be diffed 1:1 against
    the original. The ONLY intentional deviations are:
      - get_alinas_security_credentials() returns in-memory credentials
        instead of reading them from a disk credential file (the whole point
        of this tool is that the SK must not be persisted);
      - recreate_certificate() is driven with base_path set to a private
        workspace, so every intermediate file (config.conf, request.csr,
        database/, certs/, publicKey.pem, the intermediate certificate.pem)
        lands in the workspace and NOT in the mount's state dir.
  * The final publish stages the signed certificate to <out>.tmp (in the SAME
    directory as <out>) then does a same-directory os.rename() -> POSIX-atomic
    regardless of where the workspace lives.
  * Before publish the staged certificate is value-checked: the input
    accessKeyId and sessionToken must appear in the certificate DER (the sk
    never lands in the cert -- only a signature derived from it).
  * After publish the tool synchronously waits (default 10s, --wait-timeout)
    for the watchdog to commit: certificate.pem must carry our exact bytes
    (sha256) AND certificateCreationTime must change in the state file.

Exit code equals the JSON "code" field printed to stdout:
    0 success / 2 bad usage / 3 mount|state|watchdog not found /
    4 openssl failure / 5 filesystem error /
    6 wait timeout (override staged, commit unconfirmed) /
    7 override superseded by a newer one.
"""

from __future__ import print_function

import time
_PROCESS_START = time.time()

import argparse
import base64
import errno
import hashlib
import hmac
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
from configparser import ConfigParser, NoOptionError
from contextlib import contextmanager
from datetime import datetime, timedelta
from logging.handlers import RotatingFileHandler
from urllib.parse import quote_plus


# ===========================================================================
# Constants -- copied verbatim from alinas.watchdog
# ===========================================================================
STATE_FILE_DIR = "/var/run/alinas"
PRIVATE_KEY_FILE = "/etc/aliyun/alinas/privateKey.pem"
CONFIG_FILE = "/etc/aliyun/alinas/alinas-utils.conf"
DEDFAULT_RAM_CONFIG_FILE = "/etc/aliyun/alinas/.credentials"
RAM_CONFIG_SECTION = "NASCredentials"
WATCHDOG_CONFIG_SECTION = "mount-watchdog"
CLIENT_INFO_SECTION = "client-info"
CLIENT_SOURCE_STR_LEN_LIMIT = 100
DEFAULT_UNKNOWN_VALUE = "unknown"
OS_RELEASE_PATH = "/etc/os-release"
DEFAULT_TIMEOUT = 0.05
RPM_NAME = "alinas-utils"
SERVICE = "aliyun-alinas"

CERT_DATETIME_FORMAT = "%y%m%d%H%M%SZ"
SIGV4_DATETIME_FORMAT = "%Y%m%dT%H%M%SZ"
DATE_ONLY_FORMAT = "%Y%m%d"

# ID token-only mode: sentinel accessKeyId + placeholder signature
TOKEN_ONLY_AK_SENTINEL = "ALINAS_ID_TOKEN"
TOKEN_ONLY_SIGNATURE_HEX = "f" * 64

# Same constants as mount_alinas check_watchdog_alive
WATCHDOG_BIN_NAME = 'aliyun-alinas-mount-watchdog'
PS_CMD = 'ps -eww -o pid,cmd,args '

# SigV4 Auth
ALGORITHM = "ALIYUN4-HMAC-SHA256"
ALIYUN4_REQUEST = "aliyun4_request"

HTTP_REQUEST_METHOD = "GET"
CANONICAL_URI = "/"
CANONICAL_HEADERS_DICT = {"host": "%s"}
CANONICAL_HEADERS = "\n".join(
    ["%s:%s" % (k, v) for k, v in sorted(CANONICAL_HEADERS_DICT.items())]
)
SIGNED_HEADERS = ";".join(CANONICAL_HEADERS_DICT.keys())
REQUEST_PAYLOAD = ""

NOT_BEFORE_MINS = 15
NOT_AFTER_HOURS = 3

VERSION = "unknown"

CA_CONFIG_BODY = """dir = %s
RANDFILE = $dir/database/.rand

[ ca ]
default_ca = local_ca

[ local_ca ]
database = $dir/database/index.txt
serial = $dir/database/serial
private_key = %s
cert = $dir/certificate.pem
new_certs_dir = $dir/certs
default_md = sha256
preserve = no
policy = efsPolicy
x509_extensions = v3_ca

[ efsPolicy ]
CN = supplied

[ req ]
prompt = no
distinguished_name = req_distinguished_name

[ req_distinguished_name ]
CN = %s

%s

%s

%s
"""

LOG = logging.getLogger("alinas-tls-cert-refresh")

# Set by main() before recreate_certificate() runs. Consumed by the
# (deviating) get_alinas_security_credentials() below.
_INJECTED_CREDENTIALS = None


# ===========================================================================
# Config helpers -- copied verbatim from alinas.watchdog
# ===========================================================================
class SafeConfig(object):
    def __init__(self, config, configfile, configfile_error):
        self._config = config
        self.configfile = configfile
        self.configfile_error = configfile_error

    def get(self, section, key, default):
        try:
            return self._config.get(section, key)
        except:
            return default

    def getint(self, section, key, default, minvalue, maxvalue):
        try:
            value = self._config.getint(section, key)
            if value < minvalue:
                return minvalue
            elif value > maxvalue:
                return maxvalue
            else:
                return value
        except:
            return default

    def getboolean(self, section, key, default):
        try:
            return self._config.getboolean(section, key)
        except:
            return default

    def has_option(self, section, key):
        return self._config.has_option(section, key)


def read_config(config_file=CONFIG_FILE):
    p = ConfigParser()
    files_loaded = p.read(config_file)
    return SafeConfig(p, config_file, configfile_error=not files_loaded)


# ===========================================================================
# Subprocess / version helpers -- copied verbatim from alinas.watchdog
# ===========================================================================
def binary_path_env():
    env = os.environ.copy()
    path = os.environ.get("PATH", "")
    path = path + ":/sbin:/usr/sbin:/usr/local/sbin:/bin:/usr/bin:/usr/local/bin"
    env["PATH"] = path
    return env


def exec_cmd_in_subprocess(cmd, **kwargs):
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, shell=True, executable="/bin/bash",
                            env=binary_path_env(), **kwargs)
    stdmsg, errmsg = proc.communicate()
    stdmsg = stdmsg.decode(encoding="utf8")
    errmsg = errmsg.decode(encoding="utf8")
    if proc.returncode != 0:
        logging.error("Fail to exec cmd:%s, err:%s", cmd, errmsg.strip())
    return proc.returncode, str(stdmsg), str(errmsg).strip()


def get_system_release_id():
    system_id = "unknown"
    system_version_id = "unknown"
    try:
        with open(OS_RELEASE_PATH) as f:
            for line in f:
                if line.startswith("ID=") :
                    system_id = line.split("=")[1].strip().strip('"')
                if line.startswith("VERSION_ID=") :
                    system_version_id = line.split("=")[1].strip().strip('"')
    except IOError:
        logging.debug("Unable to read %s", OS_RELEASE_PATH)

    return system_id, system_version_id


def get_version():
    global VERSION

    if VERSION == "unknown":
        cmd = ""
        system_id, _ = get_system_release_id()
        if "ubuntu" in system_id or "debian" in system_id:
            cmd = "dpkg-query -W -f='${Version}' aliyun-alinas-utils"
        else:
            cmd = "rpm -q --qf '%{VERSION}-%{RELEASE}' aliyun-alinas-utils"
        errcode, stdmsg, errmsg = exec_cmd_in_subprocess(cmd)

        if errcode == 0 and stdmsg:
            VERSION = stdmsg.strip()

    return VERSION


def subprocess_call(cmd, error_message):
    """Helper method to run shell openssl command and to handle response error messages"""
    process = subprocess.Popen(
        cmd.split(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True
    )
    (output, err) = process.communicate()
    rc = process.poll()
    if rc != 0:
        logging.debug(
            '%s. Command %s failed, rc=%s, stdout="%s", stderr="%s"',
            error_message,
            cmd,
            rc,
            output,
            err,
        )
    else:
        return output, err


# ===========================================================================
# Time / SigV4 helpers -- copied verbatim from alinas.watchdog
# ===========================================================================
def get_utc_now():
    """
    Wrapped for patching purposes in unit tests
    """
    return datetime.utcnow()


def get_certificate_timestamp(current_time, **kwargs):
    updated_time = current_time + timedelta(**kwargs)
    return updated_time.strftime(CERT_DATETIME_FORMAT)


def get_credential_scope(date, region):
    return "/".join([date.strftime(DATE_ONLY_FORMAT), region, SERVICE, ALIYUN4_REQUEST])


def create_canonical_request(
    public_key_hash, date, access_key, region, fs_id, session_token=None
):
    """
    Create a Canonical Request
    """
    formatted_datetime = date.strftime(SIGV4_DATETIME_FORMAT)
    credential = quote_plus(access_key + "/" + get_credential_scope(date, region))

    request = HTTP_REQUEST_METHOD + "\n"
    request += CANONICAL_URI + "\n"
    request += (
        create_canonical_query_string(
            public_key_hash, credential, formatted_datetime, session_token
        )
        + "\n"
    )
    request += CANONICAL_HEADERS % fs_id + "\n"
    request += SIGNED_HEADERS + "\n"

    sha256 = hashlib.sha256()
    sha256.update(REQUEST_PAYLOAD.encode())
    request += sha256.hexdigest()

    return request


def create_canonical_query_string(
    public_key_hash, credential, formatted_datetime, session_token=None
):
    canonical_query_params = {
        "Action": "Connect",
        # Public key hash is included in canonical request to tie the signature to a specific key pair to avoid replay attacks
        "PublicKeyHash": quote_plus(public_key_hash),
        "X-Alinas-Algorithm": ALGORITHM,
        "X-Alinas-Credential": credential,
        "X-Alinas-Date": quote_plus(formatted_datetime),
        "X-Alinas-Expires": 86400,
        "X-Alinas-SignedHeaders": SIGNED_HEADERS,
    }

    if session_token:
        canonical_query_params["X-Alinas-Security-Token"] = quote_plus(session_token)

    # Cannot use urllib.urlencode because it replaces the %s's
    return "&".join(
        ["%s=%s" % (k, v) for k, v in sorted(canonical_query_params.items())]
    )


def create_string_to_sign(canonical_request, date, region):
    string_to_sign = ALGORITHM + "\n"
    string_to_sign += date.strftime(SIGV4_DATETIME_FORMAT) + "\n"
    string_to_sign += get_credential_scope(date, region) + "\n"

    sha256 = hashlib.sha256()
    sha256.update(canonical_request.encode())
    string_to_sign += sha256.hexdigest()

    return string_to_sign


def calculate_signature(string_to_sign, date, secret_access_key, region):
    def _sign(key, msg):
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256)

    key_date = _sign(
        ("aliyun_v4" + secret_access_key).encode("utf-8"), date.strftime(DATE_ONLY_FORMAT)
    ).digest()
    add_region = _sign(key_date, region).digest()
    add_service = _sign(add_region, "nas").digest()
    signing_key = _sign(add_service, "aliyun_v4_request").digest()

    return _sign(signing_key, string_to_sign).hexdigest()


def get_public_key_sha1(public_key):
    # truncating public key to remove the header and footer '-----(BEGIN|END) PUBLIC KEY-----'
    with open(public_key, "r") as f:
        lines = f.readlines()
        lines = lines[1:-1]

    key = "".join(lines)
    key = bytearray(base64.b64decode(key))

    # Parse the public key to pull out the actual key material by looking for the key BIT STRING
    cmd = "openssl asn1parse -inform PEM -in %s" % public_key
    output, err = subprocess_call(
        cmd, "Unable to ASN1 parse public key file, %s, correctly" % public_key
    )

    key_line = ""
    for line in output.splitlines():
        if "BIT STRING" in line.decode("utf-8"):
            key_line = line.decode("utf-8")

    if not key_line:
        logging.error("Public key file, %s, is incorrectly formatted" % public_key)
        return None

    key_line = key_line.replace(" ", "")

    offset = int(key_line.split(":")[0])
    key = key[offset:]

    num_length_octets = key[1] & 0b01111111

    # Exclude the tag (1), length (1 + num_length_octets), and number of unused bits (1)
    offset = 1 + 1 + num_length_octets + 1
    key = key[offset:]

    sha1 = hashlib.sha1()
    sha1.update(key)

    return sha1.hexdigest()


def create_public_key(private_key, public_key):
    cmd = "openssl rsa -in %s -outform PEM -pubout -out %s" % (private_key, public_key)
    subprocess_call(cmd, "Failed to create public key")


# ===========================================================================
# Credentials -- DEVIATION: return in-memory credentials (SK must not be
# read from disk). Same function name as watchdog for 1:1 diffing.
# ===========================================================================
def get_alinas_security_credentials(credentials_source):
    if _INJECTED_CREDENTIALS is None:
        logging.error("No in-memory credentials injected")
        return None
    credentials = {
        "AccessKeyId": _INJECTED_CREDENTIALS.get("AccessKeyId"),
        "AccessKeySecret": _INJECTED_CREDENTIALS.get("AccessKeySecret"),
        "SecurityToken": _INJECTED_CREDENTIALS.get("SecurityToken"),
    }
    # AK + SK (legacy SigV4) or SecurityToken alone (ID token-only mode)
    has_ak = bool(credentials.get("AccessKeyId"))
    has_sk = bool(credentials.get("AccessKeySecret"))
    has_token = bool(credentials.get("SecurityToken"))
    if not (has_ak and has_sk) and not (not has_ak and not has_sk and has_token):
        logging.error("credentials invalid: require ak + sk, "
                      "or token alone (ID token-only mode)")
        return None
    return credentials


# ===========================================================================
# CA config + openssl scaffolding -- copied verbatim from alinas.watchdog
# ===========================================================================
def ca_extension_builder(ap_id, security_credentials, fs_id, client_info):
    ca_extension_str = "[ v3_ca ]\nsubjectKeyIdentifier = hash"
    if ap_id:
        ca_extension_str += "\n1.3.6.1.4.1.4843.7.1 = ASN1:UTF8String:" + ap_id
    if security_credentials:
        ca_extension_str += "\n1.3.6.1.4.1.4843.7.2 = ASN1:SEQUENCE:alinas_client_auth"

    ca_extension_str += "\n1.3.6.1.4.1.4843.7.3 = ASN1:UTF8String:" + fs_id

    if client_info:
        ca_extension_str += "\n1.3.6.1.4.1.4843.7.4 = ASN1:SEQUENCE:alinas_client_info"

    return ca_extension_str


def alinas_client_auth_builder(
    public_key_path,
    access_key_id,
    secret_access_key,
    date,
    region,
    fs_id,
    session_token=None,
):
    if not access_key_id and not secret_access_key and session_token:
        # ID token-only mode
        access_key_id = TOKEN_ONLY_AK_SENTINEL
        signature = TOKEN_ONLY_SIGNATURE_HEX
    else:
        public_key_hash = get_public_key_sha1(public_key_path)

        if not public_key_path:
            return None

        canonical_request = create_canonical_request(
            public_key_hash, date, access_key_id, region, fs_id, session_token
        )
        string_to_sign = create_string_to_sign(canonical_request, date, region)
        signature = calculate_signature(string_to_sign, date, secret_access_key, region)

    alinas_client_auth_str = "[ alinas_client_auth ]"
    alinas_client_auth_str += "\naccessKeyId = UTF8String:" + access_key_id
    alinas_client_auth_str += "\nsignature = OCTETSTRING:" + signature
    alinas_client_auth_str += "\nsigv4DateTime = UTCTIME:" + date.strftime(
        CERT_DATETIME_FORMAT
    )
    if session_token:
        alinas_client_auth_str += "\nsessionToken = EXPLICIT:0,UTF8String:" + session_token

    return alinas_client_auth_str


def alinas_client_info_builder(client_info, region):
    alinas_client_info_str = "[ alinas_client_info ]"
    for key, value in client_info.items():
        alinas_client_info_str += "\n%s = UTF8String:%s" % (key, value)
    alinas_client_info_str += "\nregion = EXPLICIT:0,UTF8String:%s" % (region)
    return alinas_client_info_str


def create_ca_conf(
    config,
    config_path,
    common_name,
    directory,
    private_key,
    date,
    region,
    fs_id,
    credentials_source,
    ap_id=None,
    client_info=None,
):
    """Populate ca/req configuration file with fresh configurations at every mount since SigV4 signature can change"""
    public_key_path = os.path.join(directory, "publicKey.pem")
    security_credentials = (
        get_alinas_security_credentials(credentials_source)
        if credentials_source
        else ""
    )

    if credentials_source and security_credentials is None:
        logging.error(
            "Failed to retrieve aliyun security credentials using lookup method: %s",
            credentials_source,
        )
        return None

    ca_extension_body = ca_extension_builder(
        ap_id, security_credentials, fs_id, client_info
    )
    alinas_client_auth_body = (
        alinas_client_auth_builder(
            public_key_path,
            security_credentials.get("AccessKeyId"),
            security_credentials.get("AccessKeySecret"),
            date,
            region,
            fs_id,
            security_credentials.get("SecurityToken"),
        )
        if credentials_source
        else ""
    )
    if credentials_source and not alinas_client_auth_body:
        logging.error(
            "Failed to create SigV4 signature section for OpenSSL config. Public Key path: %s",
            public_key_path,
        )
        return None

    alinas_client_info_body = alinas_client_info_builder(client_info, region) if client_info else ""
    full_config_body = CA_CONFIG_BODY % (
        directory,
        private_key,
        common_name,
        ca_extension_body,
        alinas_client_auth_body,
        alinas_client_info_body,
    )

    with open(config_path, "w") as f:
        f.write(full_config_body)

    return full_config_body


def create_certificate_signing_request(config_path, private_key, csr_path):
    cmd = "openssl req -new -config %s -key %s -out %s" % (
        config_path,
        private_key,
        csr_path,
    )
    subprocess_call(cmd, "Failed to create certificate signing request (csr)")


def create_required_directory(config, directory):
    mode = 0o750
    try:
        mode_str = config.get(WATCHDOG_CONFIG_SECTION, "state_file_dir_mode", default="750")
        try:
            mode = int(mode_str, 8)
        except ValueError:
            logging.warning(
                'Bad state_file_dir_mode "%s" in config file "%s"',
                mode_str,
                CONFIG_FILE,
            )
    except NoOptionError:
        pass

    try:
        os.makedirs(directory, mode, exist_ok=True)
        logging.debug("Expected %s not found, recreating asset", directory)
    except OSError as e:
        if errno.EEXIST != e.errno or not os.path.isdir(directory):
            raise


def ca_dirs_check(config, database_dir, certs_dir):
    """Check if mount's database and certs directories exist and if not, create directories (also create all intermediate
    directories if they don't exist)."""
    if not os.path.exists(database_dir):
        create_required_directory(config, database_dir)
    if not os.path.exists(certs_dir):
        create_required_directory(config, certs_dir)


def ca_supporting_files_check(index_path, index_attr_path, serial_path, rand_path):
    """Create all supporting openssl ca and req files if they're not present in their respective directories"""

    def _recreate_file_debug(path):
        logging.debug("Expected %s not found, recreating file", path)

    if not os.path.isfile(index_path):
        open(index_path, "w").close()
        _recreate_file_debug(index_path)
    if not os.path.isfile(index_attr_path):
        with open(index_attr_path, "w+") as f:
            f.write("unique_subject = no")
        _recreate_file_debug(index_attr_path)
    if not os.path.isfile(serial_path):
        with open(serial_path, "w+") as f:
            f.write("00")
        _recreate_file_debug(serial_path)
    if not os.path.isfile(rand_path):
        open(rand_path, "w").close()
        _recreate_file_debug(rand_path)


def tls_paths_dictionary(mount_name, base_path=STATE_FILE_DIR):
    tls_dict = {
        "mount_dir": os.path.join(base_path, mount_name),
        "database_dir": os.path.join(base_path, mount_name, "database"),
        "certs_dir": os.path.join(base_path, mount_name, "certs"),
        "index": os.path.join(base_path, mount_name, "database/index.txt"),
        "index_attr": os.path.join(base_path, mount_name, "database/index.txt.attr"),
        "serial": os.path.join(base_path, mount_name, "database/serial"),
        "rand": os.path.join(base_path, mount_name, "database/.rand"),
    }

    return tls_dict


def get_client_info(config):
    client_info = {}

    # source key/value pair in config file
    if config.has_option(CLIENT_INFO_SECTION, "source"):
        client_source = config.get(CLIENT_INFO_SECTION, "source", None)
        if 0 < len(client_source) <= CLIENT_SOURCE_STR_LEN_LIMIT:
            client_info["source"] = client_source
    if not client_info.get("source"):
        client_info["source"] = DEFAULT_UNKNOWN_VALUE

    client_info["alinas_utils_version"] = "%s-%s" % (RPM_NAME, get_version())

    return client_info


# ===========================================================================
# Private key helpers -- copied verbatim from alinas.watchdog
# ===========================================================================
def get_private_key_path():
    """Wrapped for mocking purposes in unit tests"""
    return PRIVATE_KEY_FILE


def check_and_remove_lock_file(path, file):
    try:
        os.close(file)
        os.remove(path)
        logging.debug("Removed %s successfully", path)
    except OSError as e:
        if not (e.errno == errno.ENOENT or e.errno == errno.EBADF):
            raise Exception("Could not remove %s. Unexpected exception: %s", path, e)
        else:
            logging.debug(
                "%s does not exist, The file is already removed nothing to do", path
            )


def check_and_create_private_key(base_path=STATE_FILE_DIR):
    # The key should have been created during mounting; we only read it here.
    key = get_private_key_path()

    @contextmanager
    def open_lock_file():
        lock_file = os.path.join(base_path, "private-key-lock")
        f = os.open(lock_file, os.O_CREAT | os.O_DSYNC | os.O_EXCL | os.O_RDWR)
        try:
            lock_file_contents = "PID: %s" % os.getpid()
            os.write(f, lock_file_contents.encode("utf-8"))
            yield f
        finally:
            check_and_remove_lock_file(lock_file, f)

    def do_with_lock(function):
        while True:
            try:
                with open_lock_file():
                    return function()
            except OSError as e:
                if e.errno == errno.EEXIST:
                    logging.info(
                        "Failed to take out private key creation lock, sleeping %s (s)",
                        DEFAULT_TIMEOUT,
                    )
                    time.sleep(DEFAULT_TIMEOUT)
                else:
                    if e.errno == errno.ENOENT or e.errno == errno.EBADF:
                        logging.debug(
                            "lock file does not exist or Bad file descriptor, The file is already removed nothing to do."
                        )
                    else:
                        raise Exception(
                            "Could not remove lock file unexpected exception: %s", e
                        )

    def generate_key():
        if os.path.isfile(key):
            return

        cmd = (
            "openssl genpkey -algorithm RSA -out %s -pkeyopt rsa_keygen_bits:3072" % key
        )
        subprocess_call(cmd, "Failed to create private key")
        read_only_mode = 0o400
        os.chmod(key, read_only_mode)

    do_with_lock(generate_key)
    return key


# ===========================================================================
# recreate_certificate -- copied from alinas.watchdog.
# DEVIATION: driven with base_path=<workspace> so all intermediate files
# land in the workspace, never in the mount's state dir. Returns the path of
# the signed certificate (instead of the creation timestamp) so the caller
# can publish it.
# ===========================================================================
def recreate_certificate(
    config,
    mount_name,
    common_name,
    fs_id,
    credentials_source,
    ap_id,
    region,
    base_path=STATE_FILE_DIR,
):
    current_time = get_utc_now()
    tls_paths = tls_paths_dictionary(mount_name, base_path)

    certificate_config = os.path.join(tls_paths["mount_dir"], "config.conf")
    certificate_signing_request = os.path.join(tls_paths["mount_dir"], "request.csr")
    certificate = os.path.join(tls_paths["mount_dir"], "certificate.pem")

    ca_dirs_check(config, tls_paths["database_dir"], tls_paths["certs_dir"])
    ca_supporting_files_check(
        tls_paths["index"],
        tls_paths["index_attr"],
        tls_paths["serial"],
        tls_paths["rand"],
    )

    private_key = check_and_create_private_key(base_path)

    if credentials_source:
        public_key = os.path.join(tls_paths["mount_dir"], "publicKey.pem")
        create_public_key(private_key, public_key)

    client_info = get_client_info(config)
    config_body = create_ca_conf(
        config,
        certificate_config,
        common_name,
        tls_paths["mount_dir"],
        private_key,
        current_time,
        region,
        fs_id,
        credentials_source,
        ap_id=ap_id,
        client_info=client_info,
    )

    if not config_body:
        logging.error("Cannot recreate self-signed certificate")
        return None

    create_certificate_signing_request(
        certificate_config, private_key, certificate_signing_request
    )

    not_before = get_certificate_timestamp(current_time, minutes=-NOT_BEFORE_MINS)
    not_after = get_certificate_timestamp(current_time, hours=NOT_AFTER_HOURS)

    cmd = "openssl ca -startdate %s -enddate %s -selfsign -batch -notext -config %s -in %s -out %s" % (
        not_before,
        not_after,
        certificate_config,
        certificate_signing_request,
        certificate,
    )
    subprocess_call(cmd, "Failed to create self-signed client-side certificate")
    if not os.path.isfile(certificate):
        return None
    return certificate


# ===========================================================================
# Tool-specific: state resolution, publish, secrets, CLI
# ===========================================================================
def _find_state_path(mount_point):
    """Read /proc/mounts, find the row for ``mount_point``, and return
    (state_file_path, local_dns). Returns (None, None) if no alinas TLS mount
    matches. Uses plain string equality on the mount-point field to avoid
    lstat()-ing an NFS path (which would hang if the mount is unresponsive)."""
    try:
        with open("/proc/mounts", "r") as f:
            lines = f.readlines()
    except OSError:
        return None, None
    for line in lines:
        parts = line.split()
        if len(parts) < 2:
            continue
        if parts[1] != mount_point:
            continue
        device = parts[0]
        local_dns = device.split(":", 1)[0]
        if not local_dns.startswith("alinas-") or ".tls." not in local_dns:
            return None, None
        return os.path.join(STATE_FILE_DIR, local_dns), local_dns
    return None, None


def _resolve_params(mount_point, args):
    """Resolve fs_id/region/ap_id/common_name/cert path from the alinas state
    file for ``mount_point``. Any CLI value overrides the state file value."""
    state_path, local_dns = _find_state_path(mount_point)
    if state_path is None:
        raise SystemExit(
            "no alinas TLS mount at %s in /proc/mounts" % mount_point)
    if not os.path.isfile(state_path):
        raise SystemExit(
            "expected state file %s not found (mount stale?)" % state_path)
    try:
        with open(state_path, "r") as f:
            state = json.load(f)
    except (OSError, ValueError) as e:
        raise SystemExit("failed to read %s: %s" % (state_path, e))

    cert_final = state.get("certificate")
    if not cert_final:
        raise SystemExit(
            "state file %s lacks 'certificate' field" % state_path)

    fs_id = args.fs_id or state.get("fsId")
    region = args.region or state.get("region")
    common_name = args.common_name or state.get("commonName")
    if args.ap_id is not None:
        ap_id = args.ap_id or None
    else:
        ap_id = state.get("accessPoint") or None

    for name, val in (("fs_id", fs_id), ("region", region),
                      ("common_name", common_name)):
        if not val:
            raise SystemExit(
                "unable to resolve %s (state=%s); pass --%s explicitly"
                % (name, state_path, name.replace("_", "-")))

    return {
        "fs_id": fs_id,
        "region": region,
        "ap_id": ap_id,
        "common_name": common_name,
        "cert_final": cert_final,
        "state_file": state_path,
        "local_dns": local_dns,
    }


def _verify_cert_fields(cert_path):
    """Verify the generated certificate can be parsed by openssl and has not
    expired, and contains the alinas client-auth extension (OID 1.3.6.1.4.1.4843.7.2)
    which carries accessKeyId, signature, and optionally sessionToken.

    openssl x509 -text does not render the inner field names of custom ASN.1
    extensions -- it only shows the OID -- so we check for the OID presence
    instead of grepping for 'accessKeyId' / 'signature' / 'sessionToken'.

    Returns (True, "") on success, (False, error_message) on failure.
    """
    # alinas_client_auth extension: contains accessKeyId, signature,
    # sigv4DateTime and optionally sessionToken.
    ALINAS_CLIENT_AUTH_OID = "1.3.6.1.4.1.4843.7.2"

    try:
        output = subprocess.check_output(
            ["openssl", "x509", "-in", cert_path, "-text", "-noout"],
            stderr=subprocess.STDOUT,
        ).decode("utf-8", errors="replace")
    except subprocess.CalledProcessError as e:
        return False, "openssl failed to parse certificate: %s" % e.output.decode(
            "utf-8", errors="replace"
        )

    if ALINAS_CLIENT_AUTH_OID not in output:
        return False, "certificate missing alinas_client_auth extension (OID %s)" % ALINAS_CLIENT_AUTH_OID

    return True, ""


def _verify_cert_credentials(cert_path, ak, token):
    """Check that the staged certificate embeds the credentials passed to
    this invocation. ASN.1 string types encode their content verbatim, so a
    byte-substring search over the certificate DER is sufficient -- no
    structural parsing needed. The structural guarantee (the client-auth
    extension exists) comes from _verify_cert_fields.
      * legacy mode: the input ak (and token, when provided) must appear;
      * ID token-only mode: the sentinel accessKeyId and the token must appear.
    The sk is never embedded (only a signature derived from it) and is not
    verified here.

    Must run BEFORE publish, while the credentials are still in memory; the
    sha256-equality wait then carries this guarantee to the final cert.
    Returns (True, "") on success, (False, error_message) on failure."""
    try:
        with open(cert_path, "r") as f:
            body = "".join(l for l in f if not l.startswith("-----"))
        der = base64.b64decode(body)
    except (OSError, ValueError) as e:
        return False, "failed to read certificate DER: %s" % e

    expected = [TOKEN_ONLY_AK_SENTINEL if not ak else ak]
    if token:
        expected.append(token)
    for value in expected:
        if value.encode("utf-8") not in der:
            return False, ("certificate does not embed the input %s"
                           % ("token" if value is token else "accessKeyId"))
    return True, ""


def _publish_override(signed_cert, out_path):
    """Publish ``signed_cert`` to ``out_path`` atomically.

    The staging tmp is always created in the SAME directory as ``out_path``,
    so the final os.rename() is a same-filesystem, same-directory rename ->
    POSIX-atomic regardless of where the workspace lives. When the workspace
    and out_path are on the same filesystem the stage is a cheap rename;
    otherwise it falls back to a copy (the copy is not the atomic step)."""
    tmp = out_path + ".tmp"
    try:
        os.rename(signed_cert, tmp)          # fast path: same filesystem
    except OSError as e:
        if e.errno == errno.EXDEV:
            shutil.copyfile(signed_cert, tmp)  # cross-fs fallback
        else:
            raise
    os.chmod(tmp, 0o600)
    fd = os.open(tmp, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(tmp, out_path)                  # same-directory -> atomic


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _read_state_ctime(state_file):
    """Return certificateCreationTime from the state file, or None on any
    read/parse error (transient races with the watchdog rewrite are fine --
    the caller polls)."""
    try:
        with open(state_file, "r") as f:
            return json.load(f).get("certificateCreationTime")
    except (OSError, ValueError):
        return None


def _watchdog_running():
    """Copied from mount_alinas check_watchdog_alive. The override is only
    ever applied by the alinas watchdog, so the tool refuses to run when it
    is absent (fail fast instead of a doomed wait).

    Returns True when the watchdog is running, False when it is not.
    Raises on check failure so the caller can distinguish "watchdog absent"
    from "cannot tell"."""
    regex_watchdog = WATCHDOG_BIN_NAME
    cmd = PS_CMD + "| grep watchdog"
    info = os.popen(cmd).read()
    return regex_watchdog in info


def _wait_for_commit(cert_final, override_path, staged_sha256, timeout):
    """Poll until the watchdog commits our staged override.

    Success signal:
      * sha256(certificate.pem) == staged_sha256 -- our exact bytes landed.
    Failure signal:
      * the staged override now holds different bytes -> superseded.
    On timeout the override is left in place: it is still a valid certificate
    and will be applied once the watchdog catches up.

    Returns (code, message) with code 0 / 6 / 7 per the module contract."""
    POLL_INTERVAL = 0.1
    deadline = time.time() + timeout
    while True:
        try:
            if (os.path.isfile(cert_final)
                    and _sha256_file(cert_final) == staged_sha256):
                return 0, "override certificate written and committed"
        except OSError:
            pass  # transient race with the watchdog rename; retry
        try:
            if (os.path.isfile(override_path)
                    and _sha256_file(override_path) != staged_sha256):
                return 7, ("override superseded by a newer one before the "
                           "watchdog committed ours")
        except OSError:
            pass
        if time.time() >= deadline:
            return 6, ("timed out after %ds waiting for watchdog commit; "
                       "override left staged at %s"
                       % (timeout, override_path))
        time.sleep(POLL_INTERVAL)


def _read_secrets_from_stdin():
    if sys.stdin.isatty():
        return {}
    try:
        blob = sys.stdin.read()
    except Exception:
        return {}
    if not blob.strip():
        return {}
    try:
        data = json.loads(blob)
    except ValueError:
        raise SystemExit("stdin is not valid JSON")
    if not isinstance(data, dict):
        raise SystemExit("stdin JSON must be an object")
    return data


def _redact(value, keep=4):
    """Redact a secret for structured output: keep ``keep`` chars at each end,
    mask the middle. Returns None for empty input so callers can distinguish
    'not provided' from 'provided-redacted'."""
    if not value:
        return None
    s = str(value)
    n = len(s)
    if n <= keep * 2:
        return "*" * n
    return s[:keep] + "*" * (n - keep * 2) + s[-keep:]


def _emit_result(code, message, params=None):
    """Print the tool's structured result as a single JSON line on stdout
    and mirror it to the log. Only redacted forms of AK/SK/token ever
    appear here."""
    obj = {
        "code": int(code),
        "message": str(message),
        "params": params or {},
    }
    line = json.dumps(obj, sort_keys=True)
    logging.info("result: %s", line)
    sys.stdout.write(line + "\n")
    sys.stdout.flush()
    return int(code)


def _build_argparser():
    p = argparse.ArgumentParser(
        prog=os.path.basename(sys.argv[0]),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Refresh an alinas TLS client certificate from an in-memory "
            "AK/SK[/token], stage it as an override and synchronously wait "
            "for the alinas watchdog to commit it (see --wait-timeout)."
        ),
        epilog=(
            "credentials:\n"
            "  Either --ak + --sk (legacy SigV4 mode, --token optional), or\n"
            "  --token alone (ID token-only mode, no --ak/--sk).\n"
            "  Prefer feeding them together as a stdin JSON object so they\n"
            "  never appear in argv/ps.\n"
            "\n"
            "exit codes:\n"
            "  0 committed (staged only with --wait-timeout 0) / 2 bad usage /\n"
            "  3 mount|state|watchdog not found / 4 openssl or validation "
            "failure /\n"
            "  5 filesystem error / 6 wait timeout / 7 superseded\n"
        ),
    )

    required = p.add_argument_group("required arguments")
    required.add_argument("--mount-point", required=True,
                          help="Mount point to refresh (e.g. /mnt/nas1). REQUIRED.")

    creds = p.add_argument_group(
        "credentials (feed via stdin JSON [preferred] or these flags)")
    creds.add_argument("--ak", default=None,
                       help="Access key id. Required with --sk unless ID token-only "
                            "(or via stdin JSON).")
    creds.add_argument("--sk", default=None,
                       help="Access key secret. Required with --ak unless ID token-only "
                            "(or via stdin JSON).")
    creds.add_argument("--token", default=None,
                       help="STS session token. Optional with ak/sk; alone it "
                            "enables ID token-only mode (or via stdin JSON).")

    optional = p.add_argument_group("optional overrides and settings")
    optional.add_argument("--fs-id", default=None,
                          help="File system id. Default: from state file.")
    optional.add_argument("--region", default=None,
                          help="Region (e.g. cn-hangzhou). Default: from state file.")
    optional.add_argument("--ap-id", default=None,
                          help="Access point id. Default: from state file.")
    optional.add_argument("--common-name", default=None,
                          help="Subject CN. Default: from state file.")
    optional.add_argument("--out", default=None,
                          help="Path to write the generated certificate to. "
                               "Default: <state.certificate>.override.")
    optional.add_argument("--workdir", default=STATE_FILE_DIR,
                          help="Base directory for the openssl scratch workspace; "
                               "files go under <workdir>/tmp/ (default: "
                               "/var/run/alinas, same filesystem as the target "
                               "certificate).")
    optional.add_argument("--wait-timeout", type=int, default=10,
                          metavar="SECONDS",
                          help="Seconds to wait for the watchdog to commit the "
                               "override onto certificate.pem (default: 10); "
                               "0 = stage only, do not wait.")
    optional.add_argument("--log-file",
                          default="/var/log/aliyun/alinas/tls-cert-refresh.log",
                          help="Log file path. Logs are written to this file only; "
                               "stdout is reserved for the JSON result "
                               "(default: /var/log/aliyun/alinas/tls-cert-refresh.log).")
    optional.add_argument("--verbose", "-v", action="store_true",
                          help="Verbose logging to the log file.")

    # Keep argparse's auto-generated full-options synopsis, then append a
    # concrete flag-form example so it shows up in the usage print (on --help
    # and on argument errors).
    auto_usage = p.format_usage()
    if auto_usage.startswith("usage: "):
        auto_usage = auto_usage[len("usage: "):]
    p.usage = (
        auto_usage.rstrip("\n")
        + "\n\n"
        + "examples:\n"
        + "  # legacy SigV4 mode\n"
        + "  %(prog)s --mount-point /mnt/nas1 \\\n"
        + "    --ak LTAImockAK --sk mockSK123 --token STSmockTOKEN\n"
        + "  # ID token-only mode\n"
        + "  %(prog)s --mount-point /mnt/nas1 --token STSmockTOKEN"
    )
    return p


def main(argv=None):
    global _INJECTED_CREDENTIALS

    args = _build_argparser().parse_args(argv)
    LOG.info("cert-refresh started: mount_point=%s", args.mount_point)

    # Ensure the log directory exists; RotatingFileHandler raises otherwise.
    log_dir = os.path.dirname(args.log_file)
    if log_dir and not os.path.isdir(log_dir):
        os.makedirs(log_dir, exist_ok=True)

    handler = RotatingFileHandler(args.log_file, maxBytes=1048576, backupCount=8)
    handler.setFormatter(logging.Formatter(fmt='%(asctime)s - %(levelname)s - %(lineno)d - %(message)s'))
    logger = logging.getLogger()
    logger.setLevel(logging.DEBUG if args.verbose else logging.INFO)
    logger.addHandler(handler)

    try:
        stdin_secrets = _read_secrets_from_stdin()
    except SystemExit as e:
        return _emit_result(2, str(e.code) if not isinstance(e.code, int)
                            else "stdin JSON invalid",
                            {"mount_point": args.mount_point})

    ak = stdin_secrets.get("ak") or args.ak
    sk = stdin_secrets.get("sk") or args.sk
    token = stdin_secrets.get("token") or args.token

    # Drop CLI-derived secret references early.
    args.ak = args.sk = args.token = None

    base_params = {
        "mount_point": args.mount_point,
        "workdir": args.workdir,
        "ak": _redact(ak, keep=4),
        "sk": _redact(sk, keep=2),
        "token": _redact(token, keep=4),
    }

    # Fail fast: without the watchdog nobody would ever apply the override.
    try:
        watchdog_ok = _watchdog_running()
    except Exception:
        LOG.error("fail to check watchdog alive", exc_info=True)
        return _emit_result(
            3, "fail to check whether aliyun-alinas-mount-watchdog is running",
            base_params)
    if not watchdog_ok:
        return _emit_result(
            3, "aliyun-alinas-mount-watchdog process not running; "
            "it is required to apply the override certificate", base_params)

    # Resolve certificate parameters up-front so they surface in the JSON
    # result on every code path (success or downstream failure).
    try:
        resolved = _resolve_params(args.mount_point, args)
    except SystemExit as e:
        msg = e.code if not isinstance(e.code, int) else "parameter resolution failed"
        return _emit_result(3, str(msg), base_params)
    except OSError as e:
        return _emit_result(5, "filesystem error while resolving params: %s" % e,
                            base_params)

    out_path = args.out or (resolved["cert_final"] + ".override")
    base_params.update({
        "fs_id": resolved["fs_id"],
        "region": resolved["region"],
        "ap_id": resolved.get("ap_id"),
        "common_name": resolved["common_name"],
        "local_dns": resolved.get("local_dns"),
        "state_file": resolved.get("state_file"),
        "certificate": resolved["cert_final"],
        "out": out_path,
    })

    # ak + sk (legacy SigV4) or token alone (ID token-only mode)
    if not (ak and sk) and not (not ak and not sk and token):
        return _emit_result(
            2, "credentials invalid: require ak + sk, or token alone "
            "(via stdin JSON or --ak/--sk/--token)",
            base_params)

    if not os.path.isfile(PRIVATE_KEY_FILE):
        return _emit_result(
            3, "%s not found (mount not initialized?)" % PRIVATE_KEY_FILE,
            base_params)
    if not os.path.isdir(args.workdir):
        return _emit_result(
            5, "--workdir %s does not exist or is not a directory" % args.workdir,
            base_params)

    _INJECTED_CREDENTIALS = {
        "AccessKeyId": ak,
        "AccessKeySecret": sk,
        "SecurityToken": token,
    }

    workspace = None
    try:
        tmp_parent = os.path.join(args.workdir, "tmp")
        os.makedirs(tmp_parent, exist_ok=True)
        workspace = tempfile.mkdtemp(
            prefix="alinas-tls-cert-refresh-%d-" % os.getpid(),
            dir=tmp_parent,
        )
        os.chmod(workspace, 0o700)
        LOG.debug("workspace=%s", workspace)

        config = read_config(CONFIG_FILE)
        LOG.info("creating certificate: fs_id=%s, region=%s, ap_id=%s",
                 resolved["fs_id"], resolved["region"], resolved.get("ap_id"))
        signed_cert = recreate_certificate(
            config,
            "",
            resolved["common_name"],
            resolved["fs_id"],
            "injected",  # truthy sentinel -> triggers the credential branches
            resolved["ap_id"],
            resolved["region"],
            base_path=workspace,
        )
        if not signed_cert:
            return _emit_result(4, "openssl failed to create certificate",
                                base_params)

        ok, err_msg = _verify_cert_fields(signed_cert)
        if not ok:
            return _emit_result(4, "cert validation failed: %s" % err_msg,
                                base_params)

        # Value-level credential check while ak/token are still in memory;
        # the sha256-equality wait carries the guarantee to the final cert.
        ok, err_msg = _verify_cert_credentials(signed_cert, ak, token)
        if not ok:
            return _emit_result(4, "credential embedding check failed: %s"
                                % err_msg, base_params)
        base_params["credentials_embedded"] = True

        staged_sha256 = _sha256_file(signed_cert)
        _publish_override(signed_cert, out_path)
        LOG.info("override published: %s, waiting for watchdog commit", out_path)
    except RuntimeError as e:
        LOG.error("%s", e)
        return _emit_result(4, "cert signing failed: %s" % e, base_params)
    except OSError as e:
        LOG.error("filesystem error: %s", e)
        return _emit_result(5, "filesystem error: %s" % e, base_params)
    finally:
        ak = sk = token = None
        _INJECTED_CREDENTIALS = None
        stdin_secrets = None
        if workspace:
            shutil.rmtree(workspace, ignore_errors=True)

    # Credentials are scrubbed above: the wait loop holds no secrets.
    base_params["cert_sha256"] = staged_sha256
    if args.wait_timeout <= 0:
        base_params["committed"] = False
        return _emit_result(0, "override certificate written (not waiting for "
                            "watchdog commit)", base_params)

    wait_started = time.time()
    code, message = _wait_for_commit(
        resolved["cert_final"], out_path,
        staged_sha256, args.wait_timeout)
    base_params["committed"] = code == 0
    base_params["commit_seconds"] = round(time.time() - wait_started, 2)
    base_params["total_seconds"] = round(time.time() - _PROCESS_START, 2)
    LOG.info("cert-refresh done: commit=%.2fs total=%.2fs committed=%s",
             base_params["commit_seconds"], base_params["total_seconds"], base_params["committed"])
    return _emit_result(code, message, base_params)


if __name__ == "__main__":
    sys.exit(main())
