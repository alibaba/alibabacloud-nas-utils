#!/bin/bash
# Maintenance-only: (re)build the vendored prebuilt wheels in scripts/arms/prebuilt/.
#
# The normal build (Makefile + gen_arms_urls.sh) consumes these as checked-in artifacts
# and never compiles them -- so it needs NO python3.6. Run this only to refresh a wheel
# (e.g. an sdist-only pkg bumps a version the ARMS SDK now requires); it DOES need py3.6.
#
# crcmod/jsonpath/idna-ssl ship no PyPI wheel (sdist only), so we build them once into
# py3-none-any universal wheels and check them in. Recipe invariants -- keep them or the
# wheels stop being universal:
#   - py3.6 + bundled pip 21.3.1 + setuptools<60: oldest toolchain these legacy setup.py
#     pkgs accept (a modern pip's isolated build env errors "setuptools is not available").
#     Builder version is irrelevant to the output (wheels are py3-none-any).
#   - CC=/nonexistent-cc forces the optional C ext to fail; setup.py falls back to pure
#     Python -> py3-none-any wheel with NO .so, installable on any arch/interpreter.
#
# Usage: bash scripts/arms/rebuild_prebuilt.sh   (then review 'git diff' + commit)

set -u
set -o pipefail

SDIST_PKGS="${ARMS_SDIST_PKGS:-crcmod jsonpath idna-ssl}"
BUILD_INDEX="${ARMS_BUILD_INDEX:-https://mirrors.aliyun.com/pypi/simple/}"
# Bundled modern pip wheel (downloaded by `make arms-agent`); bootstraps the venv.
PIP_WHL="${ARMS_PIP_WHEEL:-dist/arms-agent/pip/pip-21.3.1-py3-none-any.whl}"
OUT_DIR="${ARMS_PREBUILT_DIR:-scripts/arms/prebuilt}"   # vendored, tracked in git
PY36="${ARMS_PY36:-}"

log() { echo "[rebuild-prebuilt] $*"; }

[ -e "$PIP_WHL" ] || { log "ERROR: pip wheel missing at $PIP_WHL (run 'make arms-agent' first)"; exit 1; }
if [ -z "$PY36" ]; then
    for c in python3.6 /usr/bin/python3.6; do
        command -v "$c" >/dev/null 2>&1 && { PY36="$(command -v "$c")"; break; }
    done
fi
[ -n "$PY36" ] && [ -x "$PY36" ] || { log "ERROR: no python3.6 to build with"; exit 1; }
log "using $PY36 ($("$PY36" --version 2>&1))"

WORK="${ARMS_REBUILD_WORK:-$(mktemp -d "${TMPDIR:-/tmp}/arms-rebuild.XXXXXX")}"
[ -z "${ARMS_REBUILD_WORK:-}" ] && trap 'rm -rf "$WORK"' EXIT

rm -rf "$WORK/pb"
"$PY36" -m venv --without-pip "$WORK/pb" >/dev/null 2>&1 \
    || "$PY36" -m venv "$WORK/pb" >/dev/null 2>&1 \
    || { log "ERROR: cannot create venv"; exit 1; }
"$WORK/pb/bin/python" "$PIP_WHL/pip" install "$PIP_WHL" "setuptools<60" wheel \
    --index-url "$BUILD_INDEX" >>"$WORK/build.log" 2>&1 \
    || { log "ERROR: pip/setuptools/wheel bootstrap failed (see $WORK/build.log)"; exit 1; }

mkdir -p "$OUT_DIR"
ok=0
for pkg in $SDIST_PKGS; do
    if CC=/nonexistent-cc "$WORK/pb/bin/python" -m pip wheel --no-deps --no-build-isolation \
            --wheel-dir "$OUT_DIR" --index-url "$BUILD_INDEX" "$pkg" >>"$WORK/build.log" 2>&1; then
        ok=$((ok + 1))
    else
        log "FAILED to build universal wheel for $pkg (see $WORK/build.log)"
    fi
done
log "built $ok/$(echo $SDIST_PKGS | wc -w) universal wheels into $OUT_DIR"
[ "$ok" -gt 0 ] || { log "ERROR: nothing built"; exit 1; }

# Refresh pinned checksums, then assert every wheel stayed universal pure-Python (no .so).
( cd "$OUT_DIR" && sha256sum *.whl > SHA256SUMS )
for w in "$OUT_DIR"/*.whl; do
    so=$(unzip -l "$w" 2>/dev/null | grep -c '\.so')
    tag=$(unzip -p "$w" '*.dist-info/WHEEL' 2>/dev/null | grep -i '^Tag:')
    log "$(basename "$w"): .so=${so:-0}  ${tag:-Tag:?}"
    [ "${so:-0}" -eq 0 ] || log "WARNING: $(basename "$w") has a .so -- NOT universal, do not commit"
done
log "OK -- review 'git diff $OUT_DIR' then commit"
