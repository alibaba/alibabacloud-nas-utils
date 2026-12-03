#!/bin/bash
# ============================================================================
#  cpfs_efc_mount.sh — CPFS (BMCPFS / 智算版) manual mount for Lingjun bare-metal nodes
# ----------------------------------------------------------------------------
#  WHAT THIS SCRIPT DOES
#    1. Detects the node platform (OS + arch) and selects the matching alinas
#       client package set.
#    2. Brings aliyun-alinas-utils up to the published build and installs
#       alinas-efc only when missing (yum on AliLinux, apt-get on Ubuntu).
#    3. Backs up /etc/fstab to /etc/fstab.bak<timestamp>.
#    4. Appends the CPFS mount entry to /etc/fstab.
#    5. Creates the local mount point.
#    6. Mounts it and verifies the result with "mountpoint -q".
#
#  One run mounts ONE filesystem: a node with several of them runs the script
#  once per filesystem, with --mount-target, --region and --network-type passed
#  each time (--mount-dir too, unless /cpfs01 is fine). The orchestration of
#  that loop belongs to the control plane, not to this script.
#
#  Usage:  bash cpfs_efc_mount.sh --network-type vsc --region cn-wulanchabu \
#              --mount-target cpfs-xxx-000001.cn-wulanchabu.cpfs.aliyuncs.com
#          bash cpfs_efc_mount.sh --network-type vpc --region cn-wulanchabu \
#              --mount-target ...cpfs.aliyuncs.com:/share --mount-dir /data1
#
#  Exits 0 on success, non-zero on any failure, so the caller can tell which
#  node failed.
# ============================================================================

# =====================  ARGUMENTS  ==========================================
# Four inputs, all on the command line; see usage() below. Nothing is derived
# from the mount target: the region and the network type are known to the
# caller, and a wrong guess here is worse than a clear error there.
#
# Node platform — selects which alinas client packages to install. It is detected on
# the node (uname + /etc/os-release) and assigned to LINGJUN_OS_TYPE by the precheck;
# there is nothing to pass here. Supported:
#   alinux-x86 / alinux-arm    Alibaba Cloud Linux 3/4, x86_64 / aarch64
#   ubuntu-x86                 Ubuntu 24.04, x86_64

usage() {
        cat <<'USAGE'
Usage: bash cpfs_efc_mount.sh --network-type <vsc|vpc|tcp> --region <region> \
                     --mount-target <source> [--mount-dir <dir>]

  --network-type  how the node reaches the filesystem:
                    vsc      HPN / VSC path, passed to mount.alinas as net=vsc
                    vpc|tcp  TCP path, either spelling is accepted and both
                             become net=tcp
  --region        region of the filesystem, e.g. cn-wulanchabu. Only used to
                  build the package download endpoints.
  --mount-target  mount source, exactly as shown in the console / API, used
                  verbatim: <domain> or <domain>:/<sub path>
                    e.g. cpfs-xxx-000001.cn-wulanchabu.cpfs.aliyuncs.com
                  A bare <domain> gets ":/" appended; a trailing sub path
                  (e.g. ...cpfs.aliyuncs.com:/share) selects that subtree.
  --mount-dir     mount point, default /cpfs01. It MUST be on the SYSTEM disk
                  so it survives a node re-image.

  --help          print this text.

Exit: 0 mounted, non-zero otherwise.
USAGE
}

# Nothing is pre-set: every value has to come from the command line.
MOUNT_TARGET=""
REGION=""
NET_TYPE=""
MOUNT_DIR_ARG=""
# ============================================================================

set -o pipefail

# ---- Arguments ---------------------------------------------------------------
# Parsed first: a typo in a flag must not get as far as installing packages.
# Both "--flag value" and "--flag=value" are accepted.
while [ "$#" -gt 0 ]; do
        case "$1" in
        -h|--help)
                usage
                exit 0
                ;;
        --network-type|--region|--mount-target|--mount-dir)
                if [ "$#" -lt 2 ]; then
                        echo "[Error]: $1 needs a value."
                        usage
                        exit 1
                fi
                _opt="$1"
                _val="$2"
                shift 2
                ;;
        --network-type=*|--region=*|--mount-target=*|--mount-dir=*)
                _opt="${1%%=*}"
                _val="${1#*=}"
                shift
                ;;
        *)
                echo "[Error]: unknown argument \"$1\"."
                usage
                exit 1
                ;;
        esac

        case "$_opt" in
        --network-type) NET_TYPE="$_val" ;;
        --region)       REGION="$_val" ;;
        --mount-target) MOUNT_TARGET="$_val" ;;
        --mount-dir)    MOUNT_DIR_ARG="$_val" ;;
        esac
done

# Three of the four have to be passed in; only the mount point has a default.
# Nothing is derived from the mount target: the region and the net type are
# known to the caller, and a wrong guess here is worse than an error there.
MOUNT_TARGET=$(printf '%s' "$MOUNT_TARGET" | tr -d '[:blank:]')
REGION=$(printf '%s' "$REGION" | tr -d '[:blank:]')
NET_TYPE=$(printf '%s' "$NET_TYPE" | tr -d '[:blank:]')

_missing=""
case "$MOUNT_TARGET" in ""|"<"*) _missing="${_missing} --mount-target" ;; esac
case "$REGION" in ""|"<"*) _missing="${_missing} --region" ;; esac
case "$NET_TYPE" in ""|"<"*) _missing="${_missing} --network-type" ;; esac

if [ -n "$_missing" ]; then
  echo "[Error]: missing required argument(s):${_missing}."
  usage
  exit 1
fi

# vpc and tcp both mean the TCP path; mount.alinas only knows net=tcp|vsc.
case "$NET_TYPE" in
vsc) ;;
vpc|tcp) NET_TYPE=tcp ;;
*)
  echo "[Error]: --network-type must be vsc, vpc or tcp, got \"${NET_TYPE}\"."
  exit 1
  ;;
esac

# Mount source, used verbatim: "<domain>:/" or "<domain>:/<sub path>". Only a
# bare "<domain>" gets ":/" appended.
case "$MOUNT_TARGET" in
*:/*) MOUNT_SRC="$MOUNT_TARGET" ;;
*)    MOUNT_SRC="${MOUNT_TARGET}:/" ;;
esac

# Mount point: as given, or /cpfs01.
case "$MOUNT_DIR_ARG" in
""|"<"*)
        MOUNT_DIR="/cpfs01"
        ;;
*)
        MOUNT_DIR=$(printf '%s' "$MOUNT_DIR_ARG" | tr -d '[:blank:]')
        ;;
esac

# Two gates, both before anything is installed or written to /etc/fstab: the
# path has to be absolute, and "/" is refused — the fstab line is added before
# the mount is attempted, so a bad path there survives a failed run and comes
# back at the next boot. "/" is the whole blacklist for now; add other system
# directories here as they come up.
case "$MOUNT_DIR" in
/)
        echo "[Error]: refusing to mount over \"/\", pass another --mount-dir (e.g. /cpfs01)."
        exit 1
        ;;
/*) ;;
*)
        echo "[Error]: mount point must be an absolute path, got \"${MOUNT_DIR}\"."
        exit 1
        ;;
esac

# Mount options, and the -o the precheck run reuses.
MOUNT_OPT="_netdev,efc,protocol=efc,fstype=cpfs,net=${NET_TYPE}"

echo "[Info]: mount ${MOUNT_SRC} -> ${MOUNT_DIR}"

# ----------------------------------------------------------------------------
#  OPTIONAL — remove a previously installed alinas client package.
#  Leave this COMMENTED in the normal case. Only if this node already has an
#  old / conflicting version of alinas-efc or aliyun-alinas-utils, uncomment the
#  matching line below to remove it once, then let the script reinstall the latest.
# ----------------------------------------------------------------------------
#yum remove -y alinas-efc aliyun-alinas-utils     # AliLinux / RHEL family
#dpkg -r alinas-efc aliyun-alinas-utils           # Ubuntu / Debian family

backup_file() {
        local file="/etc/fstab"
        # Check if file exists
        if [ ! -f "$file" ]; then
                echo "[Error]: File '$file' does not exist"
                return 1
        fi
        # Create backup filename with timestamp
        local timestamp
        timestamp=$(date +"%Y%m%d_%H%M%S")
        local backup_path="${file}.bak${timestamp}"
        # Try to copy the file
        if cp "$file" "$backup_path"; then
                echo "[Success]: Backup created at '$backup_path'"
                return 0
        fi
        echo "[Error]: Failed to create backup of '$file'"
        return 1
}

# ---- precheck: only what must be settled before the packages are installed ----
# Every platform rule (kernel whitelist, fuse capability, ...) lives in mount.alinas
# and is enforced below through the "precheck" mount option. Re-implementing them
# here is what made the two sides drift, so only these two are kept:
#   1. a platform this script can install for (it picks yum vs apt and the packages);
#   2. python3 >= 3.6, the floor for mount.alinas' f-strings.
_pc_errors=""

_pc_fail() {
        if [ -z "$_pc_errors" ]; then
                _pc_errors="    - $*"
        else
                _pc_errors="${_pc_errors}
    - $*"
        fi
}

# True (0) when version $1 >= $2, comparing numeric segments only.
_pc_ver_ge() {
        awk -v a="$1" -v b="$2" 'BEGIN {
                na = split(a, x, /[^0-9]+/); nb = split(b, y, /[^0-9]+/)
                n = (na > nb) ? na : nb
                for (i = 1; i <= n; i++) {
                        va = (i <= na) ? x[i] + 0 : 0
                        vb = (i <= nb) ? y[i] + 0 : 0
                        if (va > vb) exit 0
                        if (va < vb) exit 1
                }
                exit 0
        }'
}

# First value of field $1 in /etc/os-release, quotes stripped. Empty when absent.
_pc_os_field() {
        [ -r /etc/os-release ] || return 0
        awk -F= -v k="$1" '$1 == k { v = substr($0, index($0, "=") + 1); gsub(/"/, "", v); print v; exit }' /etc/os-release
}

_pc_detect() {
        _pc_kernel=$(uname -r)
        _pc_arch=$(uname -m)
        _pc_os_id=$(_pc_os_field ID)
        _pc_os_ver=$(_pc_os_field VERSION_ID)
        case "$_pc_arch" in
                x86_64|amd64)  _pc_arch_tag="x86" ;;
                aarch64|arm64) _pc_arch_tag="arm" ;;
                *)             _pc_arch_tag="" ;;
        esac
        _pc_platform=""
        if [ -n "$_pc_arch_tag" ]; then
                case "$_pc_os_id" in
                        alinux) _pc_platform="alinux-${_pc_arch_tag}" ;;
                        ubuntu) _pc_platform="ubuntu-${_pc_arch_tag}" ;;
                esac
        fi
}

_pc_check_platform() {
        case "$_pc_platform" in
                alinux-x86|alinux-arm|ubuntu-x86)
                        LINGJUN_OS_TYPE="$_pc_platform"
                        return 0
                        ;;
        esac
        _pc_fail "unsupported node: ID='${_pc_os_id:-unknown}' VERSION_ID='${_pc_os_ver:-unknown}' arch='${_pc_arch:-unknown}' (supported: alinux-x86, alinux-arm, ubuntu-x86)"
}

# mount.alinas and the other helpers use '#!/usr/bin/env python3' with f-strings, so
# 3.6 is a hard floor. A too-old or absent python3 is repaired with the installer;
# this is the only install the precheck does.
_pc_check_python() {
        _pc_pyver=""
        if command -v python3 >/dev/null 2>&1; then
                _pc_pyver=$(python3 -V 2>&1 | awk '{print $2}')
                if [ -n "$_pc_pyver" ] && _pc_ver_ge "$_pc_pyver" "3.6"; then
                        return 0
                fi
                echo "[Warn]: python3 ${_pc_pyver:-unknown} is below 3.6 — trying to upgrade it"
        else
                echo "[Warn]: python3 not found — trying to install it"
        fi
        case "$_pc_platform" in
                alinux-*) sudo yum install -y python3 || true ;;
                ubuntu-*) sudo apt install -y python3 || true ;;
        esac
        if ! command -v python3 >/dev/null 2>&1; then
                _pc_fail "python3 not found — /sbin/mount.alinas uses '#!/usr/bin/env python3' and cannot run without it"
                return 0
        fi
        _pc_pyver=$(python3 -V 2>&1 | awk '{print $2}')
        if [ -z "$_pc_pyver" ] || ! _pc_ver_ge "$_pc_pyver" "3.6"; then
                _pc_fail "python3 is ${_pc_pyver:-unknown} and could not be upgraded — mount.alinas needs >= 3.6 (f-strings)"
        fi
}

_pc_report() {
        [ -n "$_pc_errors" ] || return 0
        echo "[Error]: precheck failed — this node cannot run cpfs_efc_mount.sh:"
        printf '%s\n' "$_pc_errors"
        echo "[Info]: node: ID=${_pc_os_id:-unknown} VERSION_ID=${_pc_os_ver:-unknown} arch=${_pc_arch:-unknown} kernel=${_pc_kernel:-unknown}"
        exit 1
}

precheck() {
        _pc_errors=""
        _pc_detect
        _pc_check_platform
        _pc_check_python
        _pc_report
        echo "[Info]: precheck passed — platform=${LINGJUN_OS_TYPE}, python3=${_pc_pyver}, kernel=${_pc_kernel}"
}

echo "========== Precheck =========="
precheck

# ---- Select the alinas client packages for this node's platform ----
# Package filenames + the internal OSS URL follow the official Alibaba Cloud doc for
# CPFS Smart Edition on Lingjun bare-metal nodes, and were verified to exist (HTTP 200):
#   https://www.alibabacloud.com/help/en/cpfs/bmcpfs/user-guide/lingjun-bare-metal-mount-cpfs-smart-edition-file-system
# OS_FAMILY drives the installer choice below: rpm -> yum, deb -> apt-get.
case "$LINGJUN_OS_TYPE" in
        alinux-x86)
                # Alibaba Cloud Linux 3/4, x86_64  (DEFAULT)
                OS_FAMILY="rpm"
                UTILS_PKG="aliyun-alinas-utils-latest.al7.noarch.rpm"
                EFC_PKG="alinas-efc-latest.x86_64.rpm"
                ;;
        alinux-arm)
                # Alibaba Cloud Linux 3/4, ARM/aarch64
                OS_FAMILY="rpm"
                UTILS_PKG="aliyun-alinas-utils-latest.aarch64.rpm"
                EFC_PKG="alinas-efc-latest.aarch64.rpm"
                ;;
        ubuntu-x86)
                # Ubuntu 24.04, x86_64
                OS_FAMILY="deb"
                UTILS_PKG="aliyun-alinas-utils-latest.noarch.deb"
                EFC_PKG="alinas-efc-latest.amd64.deb"
                ;;
        *)
                echo "[Error]: unknown LINGJUN_OS_TYPE='$LINGJUN_OS_TYPE'."
                echo "         The precheck above should have rejected this node already."
                exit 1
                ;;
esac
echo "[Info]: LINGJUN_OS_TYPE=$LINGJUN_OS_TYPE -> installer=$OS_FAMILY, utils=$UTILS_PKG, efc=$EFC_PKG"

# 1. Install alinas client packages if missing
echo "========== Check alinas client installed =========="
BASE_URL="https://aliyun-alinas-eac-${REGION}.oss-${REGION}-internal.aliyuncs.com"
PUBLIC_BASE_URL="https://aliyun-alinas-eac-${REGION}.oss-${REGION}.aliyuncs.com"

# Download from the internal OSS endpoint, falling back to the public one.
# --tries=1 keeps a dead internal endpoint from stalling the fallback for minutes.
_download_pkg() {
        local pkg="$1"
        local dst="/tmp/${pkg}"
        local int_msg pub_msg url

        url="${BASE_URL}/${pkg}"
        # Logged here because this is the only place that knows the URL actually tried.
        echo "[Info]: fetching ${pkg} from ${url}"
        if int_msg=$(sudo wget -nv --tries=1 --connect-timeout=10 --read-timeout=60 \
                "$url" -O "$dst" 2>&1); then
                return 0
        fi
        echo "[Warn]: internal OSS endpoint failed for ${pkg}: ${url}"
        if [ -n "$int_msg" ]; then
                printf '%s\n' "$int_msg" | sed 's/^/[Warn]:   /'
        fi

        url="${PUBLIC_BASE_URL}/${pkg}"
        if pub_msg=$(sudo wget -nv --tries=1 --connect-timeout=10 --read-timeout=60 \
                "$url" -O "$dst" 2>&1); then
                echo "[Warn]: ${pkg} was downloaded from the PUBLIC endpoint — internal OSS is not reachable from this node"
                return 0
        fi
        echo "[Error]: download failed for ${pkg}: ${url}"
        if [ -n "$int_msg" ]; then
                printf '%s\n' "$int_msg" | sed 's/^/[Error]:     /'
        fi
        if [ -n "$pub_msg" ]; then
                printf '%s\n' "$pub_msg" | sed 's/^/[Error]:     /'
        fi
        return 1
}

UTILS_INSTALLED=0
EFC_INSTALLED=0

# rpm -q matches on the name alone and needs no pipe: "rpm -qa | grep -q" can report a
# false negative under pipefail, because grep exits on the first match.
if [ "$OS_FAMILY" = "rpm" ]; then
        rpm -q --quiet aliyun-alinas-utils && UTILS_INSTALLED=1
        rpm -q --quiet alinas-efc          && EFC_INSTALLED=1
else
        dpkg -l 2>/dev/null | awk '{print $2}' | grep -qx 'aliyun-alinas-utils' && UTILS_INSTALLED=1
        dpkg -l 2>/dev/null | awk '{print $2}' | grep -qx 'alinas-efc'          && EFC_INSTALLED=1
fi

# Install one package already sitting in /tmp. Both families use the plain install verb:
# "yum upgrade" never installs an absent package, while "yum install" installs it and moves
# to the local file whenever its version-release is newer. Every build follows a commit, so
# the release stamp taken from HEAD keeps moving forward.
_install_pkg() {
        local pkg="$1"

        if [ "$OS_FAMILY" = "rpm" ]; then
                sudo yum install -y "/tmp/${pkg}"
                return
        fi

        # apt-get resolves the declared Depends (nfs-common, stunnel4, haproxy ...),
        # which "dpkg -i" would leave unpacked and unconfigured. A fresh node may carry
        # an empty index, so refresh it first; a failure only warns and lets the
        # install try with whatever index is there.
        sudo apt-get update -o Acquire::http::Timeout=10 -o Acquire::ftp::Timeout=10 \
                -o Acquire::Retries=0 >/dev/null 2>&1 \
                || echo "[Warn]: apt-get update failed — using the current package index"
        # Non-interactive on both layers: debconf prompts, and the needrestart hook that
        # would otherwise stop on "which services should be restarted?".
        sudo DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l \
                apt-get install -y "/tmp/${pkg}"
}

# Both packages move to the published build on every run, which is what this script
# is tested against. If the endpoint is unreachable the node keeps what it already
# has; only a node with nothing installed stops here.
echo "========== Install aliyun-alinas-utils =========="
if _download_pkg "${UTILS_PKG}"; then
        if ! _install_pkg "${UTILS_PKG}"; then
                echo "[Error]: installing ${UTILS_PKG} failed"
                exit 1
        fi
elif [ "$UTILS_INSTALLED" = "1" ]; then
        echo "[Warn]: ${UTILS_PKG} unavailable — keeping the installed aliyun-alinas-utils"
else
        echo "[Error]: aliyun-alinas-utils is not installed and ${UTILS_PKG} could not be downloaded"
        exit 1
fi

echo "========== Install alinas-efc =========="
if _download_pkg "${EFC_PKG}"; then
        if ! _install_pkg "${EFC_PKG}"; then
                echo "[Error]: installing ${EFC_PKG} failed"
                exit 1
        fi
elif [ "$EFC_INSTALLED" = "1" ]; then
        echo "[Warn]: ${EFC_PKG} unavailable — keeping the installed alinas-efc"
else
        echo "[Error]: alinas-efc is not installed and ${EFC_PKG} could not be downloaded"
        exit 1
fi

# Show what's installed, for the log tail.
if [ "$OS_FAMILY" = "rpm" ]; then
        rpm -qa | grep alinas || true
else
        dpkg -l 2>/dev/null | grep alinas || true
fi
echo "========== Install done =========="

# mount.alinas prints this and still exits 0 when systemd reports network.target
# as not active: at boot the helper lets the fstab mount fail softly instead of
# marking the unit failed. Through "mount" the call then looks successful, so the
# text is the only evidence that nothing happened.
_NETWORK_NOT_READY_MARK="the network was not yet available"

_network_not_ready() {
        case "$1" in
        *"$_NETWORK_NOT_READY_MARK"*) return 0 ;;
        esac
        return 1
}

# A helper that predates "precheck" ignores the option, tries to mount for real
# and fails on its own "stat <path>/" check with this text.
_PRECHECK_UNSUPPORTED_MARK="not exist or anomaly"

_precheck_unsupported() {
        case "$1" in
        *"$_PRECHECK_UNSUPPORTED_MARK"*) return 0 ;;
        esac
        return 1
}

# ---- Precheck from mount.alinas: every platform rule is implemented there ----
# Must run after the install: /sbin/mount.alinas comes from the packages.
# It checks the node (the /dev/fuse device and the kernel), not this particular
# filesystem, so the domain below only supplies the arguments. Going through
# "mount" instead of calling the helper directly keeps one entry point: the
# "precheck" mount option makes the helper verify and return without mounting
# anything.
# mount(8) stats the mount point before handing anything to the helper, so it
# has to exist, and /dev/null is the one existing path that can never become a
# mount point: a helper that predates "precheck" ignores the option and tries to
# mount for real, but it checks "stat <path>/" first, which fails on a
# non-directory and returns non-zero. A helper that knows "precheck" never looks
# at the mount point at all. Nothing is created here, so nothing is left behind.
echo "========== Precheck (mount.alinas) =========="
_pc_rc=0
_pc_out=$(sudo mount -t alinas "$MOUNT_SRC" /dev/null -o "${MOUNT_OPT},precheck" 2>&1) || _pc_rc=$?
[ -n "$_pc_out" ] && printf '%s\n' "$_pc_out"
if _network_not_ready "$_pc_out"; then
        echo "[Error]: mount.alinas reports that network.target is not active, so the"
        echo "         precheck never ran. Its message above is the only signal — the"
        echo "         helper exits 0 in this case. Bring the network up and run again."
        exit 1
fi
if [ "$_pc_rc" -ne 0 ]; then
        if _precheck_unsupported "$_pc_out"; then
                echo "[Error]: mount.alinas rejected /dev/null and tried to mount for real, which means"
                echo "         the installed aliyun-alinas-utils is too old to know \"precheck\". Its new"
                echo "         build was not fetched. Check that this node can reach:"
                echo "         ${PUBLIC_BASE_URL}/${UTILS_PKG}"
                echo "         Then run this script again to upgrade it."
                exit 1
        fi
        echo "[Error]: mount.alinas precheck failed — the node may be missing part of the"
        echo "         environment CPFS needs. Follow the hints printed above, fix them, then"
        echo "         run this script again."
        exit 1
fi
echo "========== Precheck done =========="
unset _pc_rc _pc_out


# 2. Backup /etc/fstab
echo "========== Backup /etc/fstab =========="
if ! backup_file ; then
        echo "[Error]: backup /etc/fstab failed"
        exit 1
fi
echo "========== Backup /etc/fstab done =========="


# 3. Show the fstab entry we will manage (dry-run visibility for the log)
echo "[Info]: target fstab entry: ${MOUNT_SRC} ${MOUNT_DIR}  alinas  ${MOUNT_OPT} 0 0"


# 4. Modify /etc/fstab. An entry is matched on source AND mount point: the same
# filesystem may be mounted twice, and the same domain on another path is a
# different entry.
echo "========== Modify /etc/fstab =========="
if awk -v s="$MOUNT_SRC" -v d="$MOUNT_DIR" '$1 == s && $2 == d { found = 1 } END { exit !found }' /etc/fstab; then
        echo "[Info]: /etc/fstab already records ${MOUNT_SRC} ${MOUNT_DIR} — skipping append"
else
        sudo tee -a /etc/fstab >/dev/null <<EOF

${MOUNT_SRC} ${MOUNT_DIR}  alinas  ${MOUNT_OPT} 0 0
EOF
        echo "[Success]: recorded ${MOUNT_SRC} ${MOUNT_DIR} in /etc/fstab"
fi
echo "========== Modify /etc/fstab done =========="


# 5. Create the mount point
echo "========== Create mount point =========="
sudo mkdir -p "$MOUNT_DIR"


# 6. Actually mount and verify. The mount point is targeted instead of running
# "mount -a": the latter would also touch every other network filesystem of the
# node, including ones this run knows nothing about.
echo "========== mount ${MOUNT_DIR} =========="
_mount_rc=0
_mount_out=$(sudo mount "$MOUNT_DIR" 2>&1) || _mount_rc=$?
[ -n "$_mount_out" ] && printf '%s\n' "$_mount_out"
if _network_not_ready "$_mount_out"; then
        echo "[Error]: mount.alinas reports that network.target is not active, so nothing"
        echo "         was mounted. The fstab entry above is already in place: bring the"
        echo "         network up and run \"mount ${MOUNT_DIR}\" again, or drop the entry"
        echo "         with cpfs_efc_umount.sh."
        exit 1
fi
if [ "$_mount_rc" -ne 0 ]; then
        echo "[Warning]: 'mount ${MOUNT_DIR}' returned non-zero — checking the result."
fi
sleep 3

if ! mountpoint -q "$MOUNT_DIR"; then
        echo "[Error]: ${MOUNT_DIR} is NOT mounted."
        echo "         Troubleshooting hints:"
        echo "         - verify /etc/fstab entries:  grep cpfs /etc/fstab"
        echo "         - verify AttachVscToFilesystems succeeded (VSC attached to every filesystem)"
        echo "         - verify the Lingjun node has a Primary VSC with Status=Normal"
        echo "         - verify the node and CPFS filesystems share the same HPNZone / 存算亲和域"
        echo "         - verify 'High-performance File Storage Access' is enabled on the cluster"
        echo "         - check 'dmesg | tail -50' and /var/log/messages"
        exit 1
fi

echo "[Success]: ${MOUNT_SRC} mounted at ${MOUNT_DIR}"
df -h "$MOUNT_DIR" 2>/dev/null || true
mount | grep cpfs || true
unset MOUNT_SRC

echo "========== Mount done =========="
exit 0
