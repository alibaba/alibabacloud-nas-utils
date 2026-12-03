#!/bin/bash
# ============================================================================
#  cpfs_efc_umount.sh — unmount CPFS mounts and say WHY it failed
# ----------------------------------------------------------------------------
#  WHAT THIS SCRIPT DOES
#    1. Picks the mounts to work on from /proc/self/mountinfo. That is a plain
#       file read: it never touches the mount itself, so it cannot hang on a
#       dead FUSE mount (stat() on such a path blocks in D state, mountpoint(1)
#       with it).
#    2. Drops the matching /etc/fstab entries, before unmounting, so the mounts
#       do not come back at the next boot. Which entries: every entry whose
#       mount point is --mount-dir, or whose source carries --mount-target, or
#       (with both given) the entries that match the pair. A lone --mount-dir
#       additionally requires "fstype=cpfs" in the options and leaves anything
#       else alone with a warning; when --mount-target is given the entry is
#       taken as named. If every unmount succeeds the entries stay dropped, if
#       any of them fails the deleted lines are put back: the filesystem is
#       still expected to mount at boot. --force true skips that, see FORCE.
#    3. Unmounts them one at a time, each with its own verdict.
#    4. Nothing matched: says so and exits 0 — "make sure it is not mounted"
#       already holds, so the caller is done.
#
#  BIND ROOT
#    Mounting one CPFS filesystem normally leaves two mounts behind: the bind
#    root under /var/run/alinas/bindroot/<uuid>, which carries the whole
#    filesystem, and the mount point the user asked for, which is a bind mount
#    of that same root. Both show the same source, so --mount-target matches
#    both.
#
#    A bind root is not ours to unmount: the helper refuses it and reclaims it
#    once the last mount point of that root is gone. So every candidate is first
#    asked back through the helper ("/sbin/mount.alinas <source> <dir> -o
#    ...umount_precheck"): a root is reported and skipped, anything else is a
#    plain mount point and goes through. The rule lives in the helper only, next
#    to the code that mounts the root, so it cannot drift from it.
#
#    The helper is called directly rather than through "mount -t alinas":
#    libmount refuses to call a helper when the target already is a mount point
#    ("already mounted"), which is true for every candidate here. The helper
#    takes the same arguments either way — spec, mount point, -o options.
#
#  FORCE
#    Off by default (--force false), and only accepted together with
#    --mount-target: the decision is about a filesystem, and a filesystem is
#    named by its source. A forced unmount aborts the FUSE connection, and
#    every other mount of that filesystem hangs off the same connection, so a
#    mount point is never a scope one can force in isolation -- "--mount-dir
#    ... --force true" is rejected rather than quietly unmounting more than the
#    caller asked for.
#    With --force true, a mount that does not
#    come down is handled differently in two ways: the deleted /etc/fstab
#    entries are NOT put back, and the umount gets one last try with
#    "umount -ilf" (lazy, forced, no helper) so the namespace is freed even when
#    the daemon is dead. Note that -i skips the vendor helper, which is what
#    removes the state file: a forced unmount can therefore be mounted again by
#    the watchdog on its next round. Clean the state file up when that matters.
#
#    That last attempt also leaves the bind root behind: the helper is what
#    reclaims it once the last mount point is gone, and -i keeps the helper out.
#    So right after such an attempt BIND_ROOT_DIR is swept, with the same
#    strongest form, "umount -ilf": lazy, so nothing still holding the root can
#    block the detach, and forced, so a FUSE mount reaches umount_begin and has
#    its connection aborted — requests waiting on a dead client return EIO
#    instead of pinning the mount and the process forever. The directory left
#    behind is removed when empty. A root whose device is still shared with
#    another mount is skipped before any of this: a bind reference does NOT make
#    umount fail, so one root can be unmounted cleanly while a live mount point
#    still hangs off it. Deciding between those two is _bindroot_state.
#
#  Outcome per mount:
#         unmounted    the mount is gone (verified against mountinfo again)
#         not_mounted  umount itself said "not mounted" (raced with someone else)
#         busy         EBUSY — a process still holds the mount point
#         permission   not root and no usable sudo, or the kernel said EPERM
#         invalid      EINVAL — the path stopped being a mount point
#         timeout      umount did not return within UMOUNT_TIMEOUT seconds
#         error        anything else (the raw message is printed)
#
#  Usage:  bash cpfs_efc_umount.sh --mount-dir /cpfs01
#          bash cpfs_efc_umount.sh --mount-target cpfs-xxx.cn-wulanchabu.cpfs.aliyuncs.com
#          bash cpfs_efc_umount.sh --mount-dir /cpfs01 --mount-target cpfs-xxx...
#          bash cpfs_efc_umount.sh /cpfs01        (same as --mount-dir)
#          bash cpfs_efc_umount.sh --mount-target cpfs-xxx... --force true
#
#    --mount-dir     every mount on this mount point.
#    --mount-target  every mount whose source carries this filesystem,
#                    <domain> or <domain>:/<sub path>; a bare domain means
#                    <domain>:/. Matched as a substring of the mountinfo source,
#                    because that field can carry a "uuid:" prefix.
#
#    --force         true or false, off by default. See FORCE above: on failure,
#                    false restores the dropped fstab entries, true keeps them
#                    dropped and retries with "umount -ilf" before giving up.
#
#  One of the two is enough, both narrows the match to that pair.
#
#  Exit codes, so a caller can branch without parsing text:
#    0  every mount unmounted, or nothing was mounted there
#    1  busy
#    2  permission denied
#    3  other failure (invalid / timeout / error / still mounted)
#    4  bad invocation (bad flags, relative path, dir/target mismatch,
#       missing directory)
#
#  The last line is machine readable:
#    RESULT=<kind> rc=<n> errno=<n|-> source=<..> fstype=<..> helper_retry=<0|1> fstab=<removed|restored|absent|skipped|rollback_failed|kept> unmounted=<n> failed=<n> skipped=<n> bindroot=<n> force=<0|1>
#  kind is the worst outcome seen; source/fstype are the ones that failed, or
#  the last mount handled when everything went through. It is "skipped" when
#  every candidate was a bind root and none was ours to unmount. bindroot counts
#  the directories removed from /var/run/alinas/bindroot after a forced unmount.
# ============================================================================

set -o pipefail

# umount on a network/FUSE path can block for a long time. Stop waiting after
# this many seconds; raise it for a slow backend, or set it to 0 to wait forever.
UMOUNT_TIMEOUT="${UMOUNT_TIMEOUT:-30}"

# Asked back to the helper before every umount, see _umount_precheck. The
# efc/protocol/fstype values are the ones cpfs_efc_mount.sh mounts with, so the
# helper parses the source through the same path as on the way in.
PRECHECK_OPT="efc,protocol=efc,fstype=cpfs,umount_precheck"
# Absolute on purpose: the helper lives only in /sbin, and this runs where PATH
# is not something we control (mount(8) hands helpers a cleaned environment).
MOUNT_HELPER=/sbin/mount.alinas

# Where the helper keeps one bind root per filesystem: BIND_ROOT_DIR in
# mount_alinas is STATE_FILE_DIR + "/bindroot". Read only, never created here.
BIND_ROOT_DIR="${BIND_ROOT_DIR:-/var/run/alinas/bindroot}"
# Every entry the helper creates carries this prefix (BIND_ROOT_PREFIX in
# mount_alinas). Anything else under the directory is not ours to touch.
BIND_ROOT_PREFIX="bindroot-"

usage() {
        cat <<'USAGE'
Usage: bash cpfs_efc_umount.sh [--mount-dir <dir>] [--mount-target <source>] [--force <true|false>]

  --mount-dir     unmount every mount on this mount point, e.g. /cpfs01
  --mount-target  unmount every mount whose source carries this filesystem:
                    <domain>            means <domain>:/
                    <domain>:/<sub>     that sub tree
                  matched as a substring of the mountinfo source, which can
                  carry a "uuid:" prefix. A bind root and the mount point bind
                  mounted from it both match; the helper is asked which is
                  which, and a root is skipped — it goes away by itself once
                  its last mount point is gone.
  --force <bool>  default false. On failure, false puts the /etc/fstab entries
                  back; true keeps them dropped and retries with "umount -ilf"
                  (lazy, forced, no helper) before giving up.
                  Only with --mount-target: --force and --mount-dir are
                  mutually exclusive, because a forced unmount aborts the FUSE
                  connection every mount of that filesystem shares.
  --help          print this text.

  One of the two is enough, both narrows the match to that pair. A lone
  positional <dir> is still accepted and means --mount-dir. With --force true
  neither applies: the filesystem is named by --mount-target alone.
Exit: 0 unmounted/not mounted, 1 busy, 2 permission, 3 other, 4 bad args
USAGE
}

MOUNT_DIR=""
MOUNT_TARGET=""
FORCE=0

while [ "$#" -gt 0 ]; do
        case "$1" in
        -h|--help)
                usage
                exit 0
                ;;
        --mount-dir|--mount-target|--force)
                if [ "$#" -lt 2 ]; then
                        echo "[Error]: $1 needs a value."
                        usage
                        exit 4
                fi
                _opt="$1"; _val="$2"; shift 2
                ;;
        --mount-dir=*|--mount-target=*|--force=*)
                _opt="${1%%=*}"; _val="${1#*=}"; shift
                ;;
        -*)
                echo "[Error]: unknown argument \"$1\"."
                usage
                exit 4
                ;;
        *)
                # Legacy form: a lone bare word is the mount point.
                if [ -n "$MOUNT_DIR" ]; then
                        echo "[Error]: unexpected extra argument \"$1\"."
                        usage
                        exit 4
                fi
                _opt=--mount-dir; _val="$1"; shift
                ;;
        esac
        case "$_opt" in
        --mount-dir)    MOUNT_DIR="$_val" ;;
        --mount-target) MOUNT_TARGET="$_val" ;;
        --force)
                case "$(printf '%s' "$_val" | tr 'A-Z' 'a-z')" in
                true|1|yes)  FORCE=1 ;;
                false|0|no)  FORCE=0 ;;
                *)
                        echo "[Error]: --force takes true or false, got \"${_val}\"."
                        usage
                        exit 4
                        ;;
                esac
                ;;
        esac
done

MOUNT_TARGET=$(printf '%s' "$MOUNT_TARGET" | tr -d '[:blank:]')

if [ -z "$MOUNT_DIR" ] && [ -z "$MOUNT_TARGET" ]; then
        echo "[Error]: give --mount-dir, --mount-target, or both."
        usage
        exit 4
fi

# Forcing is per filesystem, never per mount point: it aborts the FUSE connection,
# and every other mount of that filesystem hangs off the same connection. A mount
# point would look like a narrower scope while the abort is not narrower at all,
# so the combination is refused instead of guessing what the caller meant.
if [ "$FORCE" -eq 1 ] && [ -n "$MOUNT_DIR" ]; then
        echo "[Error]: --force is not accepted with --mount-dir; force a filesystem by --mount-target instead."
        echo "         e.g. bash $(basename "$0") --mount-target <domain> --force true"
        exit 4
fi

if [ -n "$MOUNT_DIR" ]; then
        case "$MOUNT_DIR" in
        /*) ;;
        *)
                echo "[Error]: mount point must be an absolute path, got \"${MOUNT_DIR}\"."
                exit 4
                ;;
        esac

        # String-only normalisation. Deliberately no readlink/realpath: resolving
        # the path stats it, and a stat on a dead mount point blocks forever.
        while [ "${MOUNT_DIR%/}" != "$MOUNT_DIR" ] && [ "$MOUNT_DIR" != "/" ]; do
                MOUNT_DIR="${MOUNT_DIR%/}"
        done
fi

# Same rule as cpfs_efc_mount.sh: a bare <domain> is the root of the filesystem.
if [ -n "$MOUNT_TARGET" ]; then
        case "$MOUNT_TARGET" in
        *:/*) ;;
        *)    MOUNT_TARGET="${MOUNT_TARGET}:/" ;;
        esac
fi

if [ -n "$MOUNT_DIR" ]; then
        _label="$MOUNT_DIR"
else
        _label="$MOUNT_TARGET"
fi

# ---- mount table lookup ------------------------------------------------------
# Field 5 of /proc/self/mountinfo is the mount point; space, tab and backslash
# inside it are escaped as \040, \011 and \134. The source is the field right
# after "-", and it can carry a "uuid:" prefix, so --mount-target is matched as
# a substring of it rather than for equality. Whether a mount is a bind root is
# not decided here — the helper answers that, see _umount_precheck. Output is
# one tab separated "mp source fstype" per mount.
_mount_candidates() {
        awk -v d="$MOUNT_DIR" -v s="$MOUNT_TARGET" '
                {
                        mp = $5
                        gsub(/\\040/, " ", mp)
                        gsub(/\\011/, "\t", mp)
                        gsub(/\\134/, "\\", mp)
                        src = ""; fst = ""
                        for (i = 1; i <= NF; i++) if ($i == "-") { fst = $(i + 1); src = $(i + 2); break }
                        if (d != "" && mp != d) next
                        if (s != "" && index(src, s) == 0) next
                        print mp "\t" src "\t" fst
                }' /proc/self/mountinfo
}

# Look up the mountinfo record of a path. /var/run is a symlink to /run on
# most nodes and the kernel records the resolved path, so the parent directory
# is resolved too and both forms are accepted. Only the parent is resolved: a
# stat of the entry itself hangs or fails on a dead mount, which is exactly the
# case this lookup has to answer.
_mountinfo_line() {
        local dir=${1%/} parent real

        parent=${dir%/*}
        real=$(cd "$parent" 2>/dev/null && pwd -P)
        [ -n "$real" ] && real="${real}/${dir##*/}"

        awk -v d="$dir" -v r="$real" '
                {
                        mp = $5
                        gsub(/\\040/, " ", mp)
                        gsub(/\\011/, "\t", mp)
                        gsub(/\\134/, "\\", mp)
                        if (mp == d || (r != "" && mp == r)) { print; exit }
                }' /proc/self/mountinfo
}

_mountinfo_field() {
        printf '%s\n' "$1" | awk -v n="$2" '
                { for (i = 1; i <= NF; i++) if ($i == "-") { print $(i + n); exit } }'
}

_candidates=$(_mount_candidates)
_match_count=0
if [ -n "$_candidates" ]; then
        _match_count=$(printf '%s\n' "$_candidates" | wc -l)
fi

# ---- privilege ---------------------------------------------------------------
# Both the fstab cleanup and umount need root. A missing sudo is only fatal for
# the unmount below, where it is reported as "permission".
_SUDO=""
_has_root=0
if [ "$(id -u)" -eq 0 ]; then
        _has_root=1
elif command -v sudo >/dev/null 2>&1; then
        _SUDO="sudo"
        _has_root=1
fi

# ---- /etc/fstab --------------------------------------------------------------
# cpfs_efc_mount.sh writes "<source> <dir>  alinas  <options> 0 0". Field 1 is
# the source, field 2 the mount point, and only the filters the caller gave are
# used: --mount-dir alone drops every entry on that mount point, --mount-target
# alone every entry of that filesystem, both only the entries matching the pair.
# /etc/fstab is shared with everything else on the node, so a lone --mount-dir
# also insists on "fstype=cpfs" and leaves anything else alone.
FSTAB=/etc/fstab
_fstab_state=absent
_fstab_entry=""
_fstab_backup=""
_fstab_check_fstype=0
if [ -n "$MOUNT_DIR" ] && [ -z "$MOUNT_TARGET" ]; then
        _fstab_check_fstype=1
fi

_fstab_drop_entry() {
        if [ ! -f "$FSTAB" ]; then
                echo "[Warning]: ${FSTAB} does not exist — nothing to clean."
                return 0
        fi

        _fstab_entry=$(awk -v d="$MOUNT_DIR" -v s="$MOUNT_TARGET" '
                /^[[:space:]]*#/ { next }
                NF < 2 { next }
                d != "" && $2 != d { next }
                s != "" && index($1, s) == 0 { next }
                { print }' "$FSTAB")

        if [ -z "$_fstab_entry" ]; then
                echo "[Warning]: no ${FSTAB} entry matches ${_label} — nothing to clean."
                echo "           The unmount goes on."
                return 0
        fi

        # Only the mount-point form is checked: with --mount-target the caller
        # already named the filesystem, so the source match is the evidence.
        if [ "$_fstab_check_fstype" -eq 1 ] &&
           printf '%s\n' "$_fstab_entry" | grep -qv 'fstype=cpfs'; then
                _fstab_state=skipped
                echo "[Warning]: a ${FSTAB} entry matching ${_label} carries no fstype=cpfs,"
                echo "           so it is not treated as a cpfs mount and is left as is:"
                printf '             %s\n' "$_fstab_entry"
                return 0
        fi

        _fstab_stamp=$(date +%Y%m%d%H%M%S)
        _fstab_backup="${FSTAB}.bak${_fstab_stamp}"
        if ! $_SUDO cp -p "$FSTAB" "$_fstab_backup"; then
                _fstab_state=skipped
                echo "[Warning]: cannot back up ${FSTAB} — leaving the entry as is."
                return 0
        fi

        _fstab_tmp=$(mktemp) || {
                _fstab_state=skipped
                echo "[Warning]: cannot create a temporary file — leaving ${FSTAB} as is."
                return 0
        }
        awk -v d="$MOUNT_DIR" -v s="$MOUNT_TARGET" '
                /^[[:space:]]*#/ { print; next }
                NF < 2 { print; next }
                d != "" && $2 != d { print; next }
                s != "" && index($1, s) == 0 { print; next }
                { next }' "$FSTAB" > "$_fstab_tmp"

        if $_SUDO cp "$_fstab_tmp" "$FSTAB"; then
                _fstab_state=removed
                echo "[Success]: dropped the ${FSTAB} entry matching ${_label} (backup ${_fstab_backup}):"
                printf '           %s\n' "$_fstab_entry"
        else
                _fstab_state=skipped
                echo "[Warning]: cannot rewrite ${FSTAB} — the entry is still there."
        fi
        rm -f "$_fstab_tmp"
}

if [ "$_has_root" -eq 1 ]; then
        _fstab_drop_entry
else
        _fstab_state=skipped
        echo "[Warning]: not root and sudo is not installed — leaving ${FSTAB} as is."
fi

# ---- nothing mounted there ---------------------------------------------------
if [ "$_match_count" -eq 0 ]; then
        # The mount point is mounted, but from another filesystem: --mount-dir
        # and --mount-target disagree. Refuse instead of claiming "not mounted",
        # which a caller would read as "it is gone".
        _other=""
        if [ -n "$MOUNT_DIR" ] && [ -n "$MOUNT_TARGET" ]; then
                _other=$(_mountinfo_line "$MOUNT_DIR")
        fi
        if [ -n "$_other" ]; then
                _osrc=$(_mountinfo_field "$_other" 2)
                _ofs=$(_mountinfo_field "$_other" 1)
                echo "[Error]: ${MOUNT_DIR} is mounted (${_osrc}, ${_ofs}) but not from ${MOUNT_TARGET}."
                echo "         Nothing was unmounted — check the pair, or drop --mount-target."
                echo "RESULT=mismatch rc=- errno=- source=${_osrc} fstype=${_ofs} helper_retry=0 fstab=${_fstab_state} unmounted=0 failed=0 skipped=0 bindroot=0 force=${FORCE}"
                exit 4
        fi

        # Safe to stat now: there is no mount to block on. With --mount-target
        # alone there is no directory to check: the filesystem is simply absent.
        if [ -n "$MOUNT_DIR" ] && [ ! -d "$MOUNT_DIR" ]; then
                echo "[Error]: ${MOUNT_DIR} does not exist and nothing is mounted there."
                echo "RESULT=no_such_dir rc=- errno=2 source=- fstype=- helper_retry=0 fstab=${_fstab_state} unmounted=0 failed=0 skipped=0 bindroot=0 force=${FORCE}"
                exit 4
        fi

        echo "[Success]: ${_label} is not mounted — nothing to do."
        echo "RESULT=not_mounted rc=- errno=- source=- fstype=- helper_retry=0 fstab=${_fstab_state} unmounted=0 failed=0 skipped=0 bindroot=0 force=${FORCE}"
        exit 0
fi

# ---- run umount --------------------------------------------------------------
# Non-root runs always go through sudo, same as cpfs_efc_mount.sh. Root does not
# need it, and some minimal images do not ship the sudo binary at all. Without
# either, the unmount is what must fail.
if [ "$_has_root" -ne 1 ]; then
        echo "[Error]: not running as root and sudo is not installed."
        _first_src=$(printf '%s\n' "$_candidates" | head -1 | cut -f2)
        _first_fst=$(printf '%s\n' "$_candidates" | head -1 | cut -f3)
        echo "RESULT=permission rc=- errno=1 source=${_first_src} fstype=${_first_fst} helper_retry=0 fstab=${_fstab_state} unmounted=0 failed=0 skipped=0 bindroot=0 force=${FORCE}"
        exit 2
fi

# Ask the helper whether this mount point is a bind root. 0 means "a plain
# mount point, go ahead"; anything else means "leave it" — either a bind root,
# which the helper reclaims once its last mount point is gone, or a question
# that could not be answered, where unmounting blind is the worse bet.
#
# The source carries a "<uuid>:" prefix that the helper would read as part of
# the filesystem name, so only "<domain>:<path>" is passed on. A source without
# a colon is not ours; plain umount is left to decide.
_umount_precheck() {
        local mp="$1" src="$2" spec out rc

        case "$src" in
        *:*) spec="${src#*:}" ;;
        *)   return 0 ;;
        esac

        if [ "$UMOUNT_TIMEOUT" = "0" ]; then
                out=$($_SUDO "$MOUNT_HELPER" "$spec" "$mp" -o "$PRECHECK_OPT" 2>&1)
        else
                # Still timed: the helper walks the mount table, and on a sick
                # node even that can hang.
                out=$(timeout "$UMOUNT_TIMEOUT" $_SUDO "$MOUNT_HELPER" "$spec" "$mp" -o "$PRECHECK_OPT" 2>&1)
        fi
        rc=$?

        [ "$rc" -eq 0 ] && return 0

        echo "[Info]: ${mp} left alone: ${out##*$'\n'}"
        return 1
}

# Unmount one mount point and set _one_*: kind, code, rc, errno, retry.
_umount_one() {
        local mp="$1" src="$2" fst="$3" err rc retry=0

        echo "[Info]: ${mp} is mounted: ${src} (${fst})"

        if [ "$UMOUNT_TIMEOUT" = "0" ]; then
                err=$($_SUDO umount "$mp" 2>&1)
        else
                err=$(timeout "$UMOUNT_TIMEOUT" $_SUDO umount "$mp" 2>&1)
        fi
        rc=$?

        # The CPFS/EFC client installs its own umount helper. When the daemon is
        # gone the helper fails on a missing state file and reports it as a
        # umount failure; "-i" (internal only) tells umount not to call it.
        if [ "$rc" -ne 0 ]; then
                case "$err" in
                *statefile*|*umount.alinas*|*"/sbin/umount."*)
                        echo "[Warning]: umount helper failed (\"${err}\"); retrying with -i to bypass it."
                        if [ "$UMOUNT_TIMEOUT" = "0" ]; then
                                err=$($_SUDO umount -i "$mp" 2>&1)
                        else
                                err=$(timeout "$UMOUNT_TIMEOUT" $_SUDO umount -i "$mp" 2>&1)
                        fi
                        rc=$?
                        retry=1
                        ;;
                esac
        fi

        # --force: one last try, and the last attempt anything on this node gets.
        # "-l" detaches the mount even while something still holds it, "-f"
        # forces it where the kernel would otherwise refuse, "-i" keeps the
        # (likely hung) vendor helper out of the way. Either the namespace is
        # free after this or nothing local will free it — that is what the caller
        # needs to know before it hands the node over.
        if [ "$rc" -ne 0 ] && [ "$FORCE" -eq 1 ]; then
                echo "[Warning]: ${mp} is still up; last attempt with umount -ilf."
                if [ "$UMOUNT_TIMEOUT" = "0" ]; then
                        err=$($_SUDO umount -ilf "$mp" 2>&1)
                else
                        err=$(timeout "$UMOUNT_TIMEOUT" $_SUDO umount -ilf "$mp" 2>&1)
                fi
                rc=$?
                retry=1
                # -ilf detached the mount point with the helper out of the way;
                # the helper is also what takes the bind root down. Sweep now,
                # whether or not -ilf returned 0: debris is what it leaves behind.
                _sweep_bindroot_zombies
        fi

        _one_kind=unmounted
        _one_code=0
        _one_errno="-"

        if [ "$rc" -eq 0 ]; then
                # umount returned 0, but the entry leaving mountinfo is what
                # actually matters: verify instead of trusting the exit code.
                if [ -n "$(_mountinfo_line "$mp")" ]; then
                        _one_kind=still_mounted
                        _one_code=3
                        echo "[Error]: umount returned 0 but ${mp} is still mounted."
                        echo "         The kernel accepted the request without detaching it; check dmesg."
                fi
        elif [ "$rc" -eq 124 ]; then
                _one_kind=timeout
                _one_code=3
                echo "[Error]: umount of ${mp} did not return within ${UMOUNT_TIMEOUT}s."
                echo "         If it never returns even without the timeout, processes are likely"
                echo "         stuck in D state on a dead FUSE daemon — see the note below."
        else
                case "$err" in
                *busy*)
                        _one_kind=busy
                        _one_code=1
                        _one_errno=16
                        echo "[Error]: ${mp} is busy (EBUSY) — a process still holds it."
                        echo "         Open file, current directory, mmap or an open socket on the mount"
                        echo "         all keep it busy. Find the holder with:"
                        echo "           fuser -vm \"${mp}\""
                        echo "           lsof +f -- \"${mp}\""
                        echo "           find /proc/*/cwd -lname \"${mp}*\" 2>/dev/null"
                        echo "         Retry after they exit. 'umount -l' detaches it from the namespace"
                        echo "         but does NOT release the stuck processes."
                        ;;
                *"not mounted"*|*"no mount point"*)
                        _one_kind=not_mounted
                        _one_code=0
                        _one_errno=2
                        echo "[Info]: ${mp} was already unmounted by someone else."
                        ;;
                *"must be superuser"*|*"Permission denied"*|*"permission denied"*|*"operation not permitted"*)
                        _one_kind=permission
                        _one_code=2
                        _one_errno=1
                        echo "[Error]: permission denied while unmounting ${mp}."
                        echo "         Run as root, or make sure this user may use sudo."
                        ;;
                *"Invalid argument"*)
                        _one_kind=invalid
                        _one_code=3
                        _one_errno=22
                        echo "[Error]: ${mp} is no longer a mount point (EINVAL)."
                        ;;
                *"No such file or directory"*|*"no such file or directory"*)
                        _one_kind=no_such_dir
                        _one_code=3
                        _one_errno=2
                        echo "[Error]: ${mp} disappeared while it was being unmounted."
                        ;;
                *"command not found"*)
                        _one_kind=permission
                        _one_code=2
                        _one_errno=127
                        echo "[Error]: cannot run umount: \"${err}\""
                        ;;
                *)
                        _one_kind=error
                        _one_code=3
                        echo "[Error]: umount of ${mp} failed (rc=${rc}): ${err}"
                        ;;
                esac
        fi

        _one_rc=$rc
        _one_retry=$retry

        if [ "$_one_kind" = "unmounted" ]; then
                echo "[Success]: ${mp} unmounted (was ${src} ${fst})."
        fi
}

# ---- bind root zombies -------------------------------------------------------
# Every decision about a directory under BIND_ROOT_DIR is made here, in one
# place; the sweep only acts on the answer. Verdicts:
#
#   zombie       mounted, and its device is used by this root alone: the owner
#                is gone and nothing else references it
#   in_use       mounted, and another mount shares its device: a live mount
#                point still binds this root, leave it alone
#   not_mounted  nothing is mounted there: only an empty directory can go
#
# The device count is what separates the first two, and it is not a shortcut for
# the umount result: a mount point bound from a root keeps sharing its device,
# yet unmounting the root succeeds anyway, so "umount worked" cannot tell "this
# root is unused" from "something is still bound to it".
_device_mount_count() {
        awk -v dv="$1" '$3 == dv' /proc/self/mountinfo | wc -l
}

# Names come from the helper. A directory that does not carry its prefix was not
# created by it, so it is not a bind root whatever it looks like.
_bindroot_name_ok() {
        local name=${1%/}

        name=${name##*/}
        case "$name" in
        "${BIND_ROOT_PREFIX}"*) return 0 ;;
        esac
        return 1
}

# Prints "<verdict> <device> <mounts-on-device>"; device and count are "-" when
# nothing is mounted.
_bindroot_state() {
        local line dev users

        line=$(_mountinfo_line "$1")
        if [ -z "$line" ]; then
                echo "not_mounted - -"
                return 0
        fi
        dev=$(printf '%s\n' "$line" | awk '{print $3}')
        users=$(_device_mount_count "$dev")
        if [ "$users" -gt 1 ]; then
                echo "in_use ${dev} ${users}"
        else
                echo "zombie ${dev} ${users}"
        fi
}

# Called only after "umount -ilf", i.e. once the gentler attempts are already
# spent, so there is one step here and it is the strongest: "-l" detaches what
# still holds the root, "-f" reaches the filesystem's umount_begin (FUSE aborts
# the connection), "-i" keeps the helper, which refuses to unmount a bind root,
# out of the way. Only empty directories are removed, so anything the client
# kept inside stays where it is.
_sweep_bindroot_zombies() {
        local dir name state dev users err rc

        [ -d "$BIND_ROOT_DIR" ] || return 0

        # Names are listed rather than globbed with [ -d ]: what has to be
        # cleaned here are dead FUSE mounts, and stat on those fails, so a -d
        # test would skip exactly the directories this function exists for.
        while IFS= read -r name; do
                [ -n "$name" ] || continue
                dir="${BIND_ROOT_DIR}/${name}"
                if ! _bindroot_name_ok "$dir"; then
                        echo "[Warning]: ${dir} is not named ${BIND_ROOT_PREFIX}<uuid>; leaving it alone."
                        continue
                fi
                read -r state dev users <<< "$(_bindroot_state "$dir")"

                if [ "$state" = "in_use" ]; then
                        echo "[Info]: ${dir} kept: device ${dev} is still used by ${users} mounts."
                        continue
                fi

                if [ "$state" = "zombie" ]; then
                        if [ "$UMOUNT_TIMEOUT" = "0" ]; then
                                err=$($_SUDO umount -ilf "$dir" 2>&1)
                        else
                                err=$(timeout "$UMOUNT_TIMEOUT" $_SUDO umount -ilf "$dir" 2>&1)
                        fi
                        rc=$?
                        if [ "$rc" -ne 0 ] || [ -n "$(_mountinfo_line "$dir")" ]; then
                                echo "[Warning]: zombie bind root ${dir} is still mounted: ${err##*$'\n'}"
                                continue
                        fi
                        echo "[Info]: leftover bind root ${dir} unmounted."
                else
                        # Not mounted: a plain stat is safe here, and this drops
                        # a regular file that happens to carry the prefix.
                        [ -d "$dir" ] || continue
                fi

                if $_SUDO rmdir "$dir" 2>/dev/null; then
                        _br_ok=$((_br_ok + 1))
                        echo "[Success]: bind root directory ${dir} removed."
                else
                        echo "[Warning]: ${dir} could not be removed: not empty, or some process still works in it."
                fi
        done < <(ls -A "$BIND_ROOT_DIR" 2>/dev/null)
}

_ok=0
_fail=0
_skip=0
_br_ok=0
_any_retry=0
_first_kind=""
_first_code=0
_first_rc="-"
_first_errno="-"
_first_src="-"
_first_fst="-"
_last_src="-"
_last_fst="-"

while IFS=$'\t' read -r _mp _src _fst; do
        [ -n "$_mp" ] || continue

        # A bind root is the helper's to reclaim, never ours to unmount.
        if ! _umount_precheck "$_mp" "$_src"; then
                _skip=$((_skip + 1))
                continue
        fi

        _umount_one "$_mp" "$_src" "$_fst"
        _last_src="$_src"
        _last_fst="$_fst"
        if [ "$_one_retry" = "1" ]; then
                _any_retry=1
        fi

        case "$_one_kind" in
        unmounted|not_mounted)
                _ok=$((_ok + 1))
                ;;
        *)
                _fail=$((_fail + 1))
                if [ -z "$_first_kind" ]; then
                        _first_kind="$_one_kind"
                        _first_code="$_one_code"
                        _first_rc="$_one_rc"
                        _first_errno="$_one_errno"
                        _first_src="$_src"
                        _first_fst="$_fst"
                fi
                ;;
        esac
done <<< "$_candidates"

# ---- summary -----------------------------------------------------------------
if [ "$_fail" -eq 0 ]; then
        # Nothing failed, but "unmounted" would be a lie when every candidate was
        # skipped: nothing of ours was there to unmount.
        if [ "$_ok" -eq 0 ] && [ "$_skip" -gt 0 ]; then
                _result=skipped
        else
                _result=unmounted
        fi
        _code=0
        _errno="-"
        _r_src="$_last_src"
        _r_fst="$_last_fst"
else
        _result="$_first_kind"
        _code="$_first_code"
        _errno="$_first_errno"
        _r_src="$_first_src"
        _r_fst="$_first_fst"
fi

# ---- fstab rollback ----------------------------------------------------------
# The entries were dropped before umount on purpose. When any of the unmounts
# does not go through, put the deleted lines back: the filesystem is still
# expected to mount at boot. Appending the lines captured above instead of
# copying the backup over the file keeps any other edit made in between.
# --force says the opposite: the mount is not coming back, so leaving the entry
# in /etc/fstab would only make the next boot hang on it.
if [ "$_fstab_state" = "removed" ] && [ "$_fail" -ne 0 ]; then
        if [ "$FORCE" -eq 1 ]; then
                _fstab_state=kept
                echo "[Warning]: at least one unmount did not succeed, but --force is on, so the"
                echo "           ${FSTAB} entries stay dropped: the filesystem is not coming back."
                echo "           Remove them by hand if they are still wanted."
        elif printf '%s\n' "$_fstab_entry" | $_SUDO tee -a "$FSTAB" >/dev/null 2>&1; then
                _fstab_state=restored
                echo "[Warning]: at least one unmount did not succeed — the ${FSTAB} entries are back,"
                echo "           so the filesystem still mounts at boot:"
                printf '             %s\n' "$_fstab_entry"
        else
                _fstab_state=rollback_failed
                echo "[Error]: at least one unmount did not succeed and the ${FSTAB} entries could"
                echo "         not be restored; copy the backup back by hand:"
                echo "           cp -p ${_fstab_backup} ${FSTAB}"
        fi
fi

if [ "$_result" = "timeout" ] || [ "$_result" = "busy" ]; then
        echo "         Note for a dead FUSE mount: if processes are stuck in D state,"
        echo "         umount keeps failing and kill -9 does not help. Check"
        echo "           cat /sys/fs/fuse/connections/*/waiting"
        echo "         and abort the connection before retrying."
fi

if [ "$_fail" -ne 0 ] && [ "$_ok" -gt 0 ]; then
        echo "[Warning]: ${_ok} unmounted, ${_fail} left — run again once the cause is gone."
fi

# --force already spent the last local resort (umount -ilf). If something is
# still up, there is nothing left for this script to do.
if [ "$FORCE" -eq 1 ] && [ "$_fail" -ne 0 ]; then
        echo "[Warning]: --force could not free ${_fail} mount(s) and nothing local is left to try;"
        echo "           hand the node over to the control plane."
fi

echo "RESULT=${_result} rc=${_first_rc} errno=${_errno} source=${_r_src} fstype=${_r_fst} helper_retry=${_any_retry} fstab=${_fstab_state} unmounted=${_ok} failed=${_fail} skipped=${_skip} bindroot=${_br_ok} force=${FORCE}"
exit "$_code"
