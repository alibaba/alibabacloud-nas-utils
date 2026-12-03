#!/bin/bash
# Maintenance-only regenerator for the VENDORED ARMS dependency URL manifests.
#
# The normal build (Makefile) does NOT call this -- it consumes the checked-in manifests in
# scripts/arms/urls/ (sha256-verified, then copied into dist/arms-agent/urls/), so building
# needs no uv, no python3.6 and no online resolution. Run this ONLY to refresh the frozen
# manifests when the SDK dependency tree changes; it DOES need uv + a system python3.6.
#
# Usage: bash scripts/arms/gen_arms_urls.sh   (run 'make arms-agent' first to stage the
#        SDK/pip/prebuilt inputs; then review 'git diff scripts/arms/urls' + commit)
#
# WHY: %post's dominant cost is pip resolving each package NAME to a concrete URL
# via the /simple/ index (~15-22s). The tree depends only on the Python version
# (arch is fixed x86_64), so resolve once per supported version here, freeze the
# URLs into urls/py<ver>.txt, and let %post do a resolution-free
# `pip install --no-deps <urls>` (~8-9s).
#
# PRODUCES (scripts/arms/urls/ -- the vendored inventory): py<ver>.txt per version plus a
# refreshed SHA256SUMS. The prebuilt/*.whl (crcmod/jsonpath/idna-ssl, py3-none-any) are
# vendored separately in scripts/arms/prebuilt/ and copied in by the Makefile; this script
# only references them (--find-links, from dist/arms-agent/prebuilt/) so manifests exclude
# them -- it compiles nothing (that is rebuild_prebuilt.sh's job); python3.6 comes from the
# system interpreter (uv dropped 3.6) and is a SOFT dep (see ROBUSTNESS).
#
# ROBUSTNESS: this is a refresh tool, so its exit status tells the MAINTAINER whether the
# regenerated set is complete -- it no longer gates any build. Manifests resolve into a
# $WORK staging dir and are promoted into scripts/arms/urls/ ONLY after the verdict passes,
# so a failed/partial refresh never clobbers the committed inventory. STRICT for the
# uv-resolved versions (3.9-3.12) when uv is obtainable: with uv present, every one of their
# manifests must be produced else this exits 1 (do NOT commit a partial inventory). If uv
# cannot be bootstrapped on the refresh machine, the uv manifests are impossible there -- an
# env capability gap -- so it DEGRADES to a WARNING and promotes only what resolved; re-run
# on a uv-capable machine for the full set. py3.6 is a SOFT dep either way (uv dropped 3.6,
# so it needs a system python3.6). ALWAYS review 'git diff scripts/arms/urls' before
# committing -- a version that failed to regenerate shows up as a deletion. Per-version
# steps log WHICH one failed.
#
# ===========================================================================
# 流程总览：ARMS 在「编译时」与「实际安装时」分别做了什么
# ---------------------------------------------------------------------------
# 【编译 / 构建时】make arms-agent —— 构建机上跑一次，产物注入 RPM
#   1) Makefile 从 OSS 下载 SDK 捆绑包 aliyun-python-agent.tar.gz 解压到
#      dist/arms-agent/：4 个 SDK wheel + 5 个 pyki wheel(cp36~cp312) + pyki_version；
#      另下载 pip-21.3.1 wheel 到 pip/ 子目录并钉 sha256(给老系统 pip<19.3 用)。
#   2) prebuilt/*.whl —— crcmod/jsonpath/idna-ssl 这三个「只有源码包、无 PyPI wheel」
#      的依赖，不再于构建期现编，而是从库存砖 scripts/arms/prebuilt/ 直接 cp 并校验
#      sha256，因此构建不需要 python3.6；只有要更新这三个 wheel 时才手动跑
#      scripts/arms/rebuild_prebuilt.sh(它才需要 python3.6)。
#   3) 依赖下载 URL 清单 urls/py<ver>.txt 已「固化」进 git 库存 scripts/arms/urls/(带
#      SHA256SUMS)：构建期只做 sha256sum -c 校验 + cp 进 dist/arms-agent/urls/，不再现场
#      解析，因此构建无需 uv / python3.6 / 联网。仅当 SDK 依赖树变化需刷新清单时，才手动
#      跑本脚本(见下【维护时】)，它才需要 uv + 系统 python3.6。
#   → dist/arms-agent/ 全部产物经 spec %install 装到目标机 /opt/aliyun/alinas/arms-agent/。
#
# 【实际安装时】RPM %post —— 用户机器上，systemctl start watchdog 之前
#   1) 选 pip：系统 python3 -m pip 版本 <19.3 或探测不到时，用捆绑的 pip-21.3.1 wheel 以
#      zipimport 直跑(零污染系统)；否则一律用 python3 -m pip(不用裸 pip3，避免多解释器机错位)。
#   2) 判 Python 版本白名单：非 3.6/3.9/3.10/3.11/3.12 直接跳过安装(只记日志)——运行时
#      bootstrap 也不会激活，且如 3.7 的依赖树根本不可解析。
#   3) 把依赖装进私有目录 /opt/aliyun/alinas/arms-agent/lib(--target，不碰全局环境)：
#      · 快路径(命中本机版本清单)：先 --no-index 装本地 wheel(4 个 SDK + 3 个 prebuilt)，
#        再按清单 URL 用 --no-deps 直取其余依赖，跳过 /simple/ 索引解析(原最大耗时头)，
#        约 8-9s；
#      · 在线兜底(白名单版本但无对应清单)：--find-links prebuilt 联网解析整棵依赖树，
#        约 15-22s。
#   4) 装 pyki 探针：--no-deps --no-index --find-links pyki "pyki==$(cat pyki_version)"，
#      让 pip 按当前解释器从 5 个 cp 标签里挑中对应 wheel。
#   5) 全程 || true：任何失败只禁用 ARMS，不影响 RPM 安装与 watchdog/挂载业务；日志
#      追加到 /var/log/aliyun/alinas/arms-install.log。
#
# 【运行时】watchdog 启动 → src/alinas/arms_bootstrap.py 读 [arms] 配置/环境变量 → 设
#   ARMS_* → sys.path.insert(0, 私有 lib) → import sitecustomize 激活自动埋点(SIGALRM
#   30s 超时保护：卡住则降级禁用，不拖死 watchdog 启动)。
#
# 【维护时(仅刷新清单)】bash scripts/arms/gen_arms_urls.sh —— 先 make arms-agent 备好
#   SDK/pip/prebuilt 输入，本脚本再为每个受支持版本重新解析：3.6 用系统 python3.6 跑
#   pip download 刮 URL；3.9~3.12 用 uv 现拉独立解释器跑 pip install --dry-run --report。
#   两者都带 --find-links dist/arms-agent/prebuilt，让 pip 以 file:// 选中那三个库存砖
#   (因而不写进清单)。产出先落 $WORK 暂存区，verdict 通过后才提升覆盖进库存
#   scripts/arms/urls/ 并刷新 SHA256SUMS；清单只随 Python 版本变化(架构固定 x86_64)，每
#   版本解析一次即可。完成后 git diff review + commit，再 make arms-agent 消费新库存。
# ===========================================================================

set -u
set -o pipefail

# ---- configuration (env-overridable) ----
ARMS_DIR="${ARMS_DIR:-dist/arms-agent}"
# Public Aliyun PyPI mirror for build-time resolution; URLs rewritten to the ECS-internal host below.
BUILD_INDEX="${ARMS_BUILD_INDEX:-https://mirrors.aliyun.com/pypi/simple/}"
# ECS-internal host written into manifests (%post fetches over the intranet). Same
# /pypi/packages/<hash>/ layout as the public mirror.
INSTALL_HOST="${ARMS_INSTALL_HOST:-mirrors.cloud.aliyuncs.com}"
# python-build-standalone mirror used by uv to fetch prebuilt CPython interpreters.
PBS_MIRROR="${UV_PYTHON_INSTALL_MIRROR:-https://registry.npmmirror.com/-/binary/python-build-standalone}"
# ARMS whitelist versions: 3.6 from system python (uv/pbs dropped it), 3.9-3.12 via uv.
UV_VERSIONS="${ARMS_UV_VERSIONS:-3.9 3.10 3.11 3.12}"
# sdist-only packages (no PyPI wheel): covered by the vendored prebuilt/*.whl, excluded from manifests.
SDIST_PKGS="${ARMS_SDIST_PKGS:-crcmod jsonpath idna-ssl}"
# System Python 3.6 interpreter (auto-detected if unset).
PY36="${ARMS_PY36:-}"
# A python3 used only to run the tiny JSON/text parsers below (any 3.x works).
PY_PARSE="${ARMS_PY_PARSE:-python3}"

# Vendored manifest inventory (tracked in git); the Makefile copies these into $ARMS_DIR/urls
# at build time. This refresh tool promotes into here only after its verdict passes. Override
# with ARMS_URLS_DIR for a scratch run.
OUT_DIR="${ARMS_URLS_DIR:-scripts/arms/urls}"
PREBUILT_DIR="$ARMS_DIR/prebuilt"
PIP_WHL="$ARMS_DIR/pip/pip-21.3.1-py3-none-any.whl"

WORK="${ARMS_GEN_WORK:-$(mktemp -d "${TMPDIR:-/tmp}/arms-gen.XXXXXX")}"
# Keep the work dir (its logs) when ARMS_GEN_WORK is set, for debugging.
if [ -z "${ARMS_GEN_WORK:-}" ]; then
    trap 'rm -rf "$WORK"' EXIT
fi

# Staging dir for freshly-resolved manifests. Promoted into the vendored $OUT_DIR only after
# the verdict passes, so a failed/partial refresh never clobbers the committed inventory.
URLS_DIR="$WORK/urls"

log() { echo "[gen-arms-urls] $*"; }

# ---- parsers (run under $PY_PARSE; stdlib only, works on 3.6+) ----
# parse_report <report.json> : emit install-time URLs from a pip --report JSON.
parse_report() {
    "$PY_PARSE" - "$1" "$INSTALL_HOST" "$SDIST_PKGS" <<'PY'
import json, sys
from urllib.parse import urlsplit, urlunsplit
rep = json.load(open(sys.argv[1]))
host = sys.argv[2]
sdist = {p.lower().replace('_', '-') for p in sys.argv[3].split()}
urls = set()
for it in rep.get('install', []):
    url = (it.get('download_info') or {}).get('url', '') or ''
    name = ((it.get('metadata') or {}).get('name') or '').lower().replace('_', '-')
    if not url.startswith('http'):        # file:// -> bundled SDK / prebuilt wheel
        continue
    if name in sdist:                     # prebuilt wheel covers it at install
        continue
    if url.endswith('.tar.gz'):           # never install from sdist on-box
        continue
    p = urlsplit(url)
    urls.add(urlunsplit(('http', host, p.path, p.query, '')))
sys.stdout.write('\n'.join(sorted(urls)) + ('\n' if urls else ''))
PY
}

# filter_urls <url-list-file> : install-time URLs (host rewrite, drop sdist/.tar.gz).
# Takes a FILE, not stdin: a heredoc-fed `python -` consumes the pipe as its script.
filter_urls() {
    "$PY_PARSE" - "$1" "$INSTALL_HOST" "$SDIST_PKGS" <<'PY'
import re, sys
from urllib.parse import urlsplit, urlunsplit
infile = sys.argv[1]
host = sys.argv[2]
sdist = {p.lower().replace('_', '-') for p in sys.argv[3].split()}
urls = set()
for line in open(infile):
    url = line.strip()
    if not url.startswith('http'):
        continue
    if url.endswith('.tar.gz'):
        continue
    base = url.rsplit('/', 1)[-1]
    m = re.match(r'([A-Za-z0-9_.]+?)-\d', base)
    name = (m.group(1) if m else base).lower().replace('_', '-')
    if name in sdist:
        continue
    p = urlsplit(url)
    urls.add(urlunsplit(('http', host, p.path, p.query, '')))
sys.stdout.write('\n'.join(sorted(urls)) + ('\n' if urls else ''))
PY
}

# ---- step 0: sanity -- need the bundled SDK wheels + fallback pip wheel ----
SDK_WHLS=()
for w in "$ARMS_DIR"/*.whl; do
    [ -e "$w" ] && SDK_WHLS+=("$w")
done
if [ "${#SDK_WHLS[@]}" -eq 0 ]; then
    log "ERROR: no SDK wheels in $ARMS_DIR (Makefile must fetch them first)"
    exit 1
fi
if [ ! -e "$PIP_WHL" ]; then
    log "ERROR: bundled pip wheel missing at $PIP_WHL"
    exit 1
fi

mkdir -p "$URLS_DIR" "$PREBUILT_DIR"

# ensure_pip <venv-dir> : make sure <venv>/bin/python has a usable pip, booting
# from the bundled 21.3.1 wheel zipapp if the venv was created --without-pip.
ensure_pip() {
    local venv="$1"
    if "$venv/bin/python" -m pip --version >/dev/null 2>&1; then
        return 0
    fi
    "$venv/bin/python" "$PIP_WHL/pip" install "$PIP_WHL" --index-url "$BUILD_INDEX" \
        >>"$WORK/ensurepip.log" 2>&1
}

# ---- step 1: resolve a version's tree via real interpreter + pip --report ----
#   gen_uv_version <ver> <uv-bin>
gen_uv_version() {
    local v="$1" uvbin="$2" pyexe
    pyexe="$(UV_PYTHON_INSTALL_MIRROR="$PBS_MIRROR" "$uvbin" python find "$v" 2>/dev/null)" || return 1
    [ -n "$pyexe" ] && [ -x "$pyexe" ] || return 1

    # --find-links PREBUILT_DIR: pip picks the prebuilt universal wheels for the
    # sdist-only packages (file:// URLs, filtered out below) -- no compiler, no .tar.gz.
    "$pyexe" -m pip install --dry-run --ignore-installed --quiet \
        --report "$WORK/report_$v.json" \
        --index-url "$BUILD_INDEX" --find-links "$PREBUILT_DIR" \
        "${SDK_WHLS[@]}" >>"$WORK/resolve_$v.log" 2>&1 || {
        log "py$v: resolution failed (see $WORK/resolve_$v.log)"; return 1; }

    parse_report "$WORK/report_$v.json" > "$URLS_DIR/py$v.txt" || { rm -f "$URLS_DIR/py$v.txt"; return 1; }
    local n; n=$(grep -c . "$URLS_DIR/py$v.txt" 2>/dev/null); n=${n:-0}
    [ "$n" -gt 0 ] || { log "py$v: empty manifest"; rm -f "$URLS_DIR/py$v.txt"; return 1; }
    log "py$v: $n URLs -> urls/py$v.txt"
}

# ---- step 2: py3.6 -- pip 21.3.1 has no --report, so scrape `pip download` URLs ----
#   gen_py36 <python3.6-path>
gen_py36() {
    local py36="$1"
    [ -n "$py36" ] && [ -x "$py36" ] || return 1
    # py3.6's ensurepip is pip 9.0.3 (no manylinux2014, no full URLs). Create the
    # venv WITHOUT pip and bootstrap the bundled pip 21.3.1 from its wheel zipapp.
    rm -rf "$WORK/v36"
    "$py36" -m venv --without-pip "$WORK/v36" >/dev/null 2>&1 \
        || "$py36" -m venv "$WORK/v36" >/dev/null 2>&1 \
        || { log "py3.6: cannot create venv"; return 1; }
    "$WORK/v36/bin/python" "$PIP_WHL/pip" install "$PIP_WHL" "setuptools<60" wheel \
        --index-url "$BUILD_INDEX" >>"$WORK/v36.log" 2>&1 \
        || { log "py3.6: pip 21.3.1 bootstrap failed"; return 1; }

    # Resolve the whole tree natively on 3.6 (roots = bundled SDK wheels); prebuilt
    # wheels cover the sdist-only packages via --find-links (no http URL).
    "$WORK/v36/bin/python" -m pip download \
        --index-url "$BUILD_INDEX" --find-links "$PREBUILT_DIR" \
        -d "$WORK/dl36" "${SDK_WHLS[@]}" >>"$WORK/dl36.log" 2>&1 || {
        log "py3.6: download/resolve failed (see $WORK/dl36.log)"; return 1; }

    grep -oE 'https?://[^ ]+\.(whl|tar\.gz)' "$WORK/dl36.log" > "$WORK/dl36.urls" 2>/dev/null || true
    filter_urls "$WORK/dl36.urls" > "$URLS_DIR/py3.6.txt" || { rm -f "$URLS_DIR/py3.6.txt"; return 1; }
    local n; n=$(grep -c . "$URLS_DIR/py3.6.txt" 2>/dev/null); n=${n:-0}
    [ "$n" -gt 0 ] || { log "py3.6: empty manifest"; rm -f "$URLS_DIR/py3.6.txt"; return 1; }
    log "py3.6: $n URLs -> urls/py3.6.txt"
}

# ---- step 3: obtain uv (best effort across pythons) and fetch interpreters ----
get_uv() {
    command -v uv >/dev/null 2>&1 && { command -v uv; return 0; }
    local py
    for py in python3.12 python3.11 python3.10 python3.9 python3.8 python3 python3.6; do
        command -v "$py" >/dev/null 2>&1 || continue
        rm -rf "$WORK/uv"
        "$py" -m venv "$WORK/uv" >/dev/null 2>&1 \
            || "$py" -m venv --without-pip "$WORK/uv" >/dev/null 2>&1 || continue
        ensure_pip "$WORK/uv" || continue
        if "$WORK/uv/bin/python" -m pip install --quiet uv --index-url "$BUILD_INDEX" \
                >>"$WORK/uv.log" 2>&1; then
            echo "$WORK/uv/bin/uv"; return 0
        fi
    done
    return 1
}

# ===========================================================================
main() {
    log "ARMS_DIR=$ARMS_DIR  SDK wheels=${#SDK_WHLS[@]}  work=$WORK"

    # prebuilt/*.whl are vendored: the Makefile copies them from scripts/arms/prebuilt/
    # into $PREBUILT_DIR before this runs. gen_py36/gen_uv_version reference them via
    # --find-links so manifests exclude the sdist-only pkgs. Nothing is compiled here.

    # Python 3.6 from the system interpreter.
    if [ -z "$PY36" ]; then
        for c in python3.6 /usr/bin/python3.6; do
            command -v "$c" >/dev/null 2>&1 && { PY36="$(command -v "$c")"; break; }
        done
    fi
    if [ -n "$PY36" ]; then
        gen_py36 "$PY36" || log "WARNING: py3.6 manifest not generated"
    else
        log "WARNING: no python3.6 on build machine; skipping py3.6 manifest"
    fi

    # 3.9-3.12 via uv-fetched interpreters.
    local uvbin uv_ok=0
    uvbin="$(get_uv)" || uvbin=""
    if [ -n "$uvbin" ]; then
        uv_ok=1
        log "uv=$uvbin; installing interpreters: $UV_VERSIONS"
        UV_PYTHON_INSTALL_MIRROR="$PBS_MIRROR" "$uvbin" python install $UV_VERSIONS \
            >>"$WORK/uvpy.log" 2>&1 || log "WARNING: uv python install had errors"
        local v
        for v in $UV_VERSIONS; do
            gen_uv_version "$v" "$uvbin" || log "WARNING: py$v manifest not generated"
        done
    else
        log "WARNING: uv unavailable; skipping versions $UV_VERSIONS"
    fi

    # ---- verdict ----
    local nm nw
    # -size +0c: count only NON-EMPTY manifests. A `> file` redirect creates the file
    # before the parser runs, so a failed parse can leave a 0-byte py<ver>.txt behind;
    # counting it would let an all-empty set pass and silently drop every on-box install
    # back to the slow online path.
    nm=$(find "$URLS_DIR" -name 'py*.txt' -size +0c 2>/dev/null | wc -l)
    nw=$(find "$PREBUILT_DIR" -name '*.whl' 2>/dev/null | wc -l)
    log "generated $nm URL manifest(s), $nw prebuilt wheel(s)"
    # py3.6 is a SOFT dep: uv dropped 3.6, so its manifest can only come from a system
    # python3.6 that a refresh machine may lack. Its absence is tolerated (on-box %post
    # falls back to online resolution for 3.6) and must NOT fail the refresh, so count it
    # separately and apply the STRICT gate below only to the uv-resolved versions.
    local nm36=0; [ -s "$URLS_DIR/py3.6.txt" ] && nm36=1
    local nm_uv expect_uv; expect_uv=$(echo $UV_VERSIONS | wc -w); nm_uv=$((nm - nm36))
    # The build globs scripts/arms/urls/*.txt (cp -> dist, then tar.sh + spec %install), all
    # of which FAIL on an empty set, so a refresh that resolved nothing must exit here rather
    # than promote an empty inventory that would break the next build.
    if [ "$nm" -eq 0 ]; then
        log "ERROR: produced 0 URL manifests; refusing to promote an empty inventory"
        exit 1
    fi
    # STRICT for the uv versions (3.9-3.12) but ONLY when uv was obtainable on this refresh
    # machine. With uv present, a missing/empty manifest is a resolution defect (PBS mirror /
    # build index unreachable) -- fail loud so a partial set is not committed. If uv itself
    # could not be bootstrapped (no venv/ensurepip or no reach to the build index), the uv
    # manifests are impossible here -- an env capability gap, not a defect -- so degrade to a
    # WARNING and promote only what resolved; re-run on a uv-capable machine for the full
    # set. Per-version steps above logged WHICH one failed.
    if [ "$uv_ok" -eq 1 ]; then
        if [ "$nm_uv" -ne "$expect_uv" ]; then
            log "ERROR: only $nm_uv/$expect_uv uv-version manifests generated; all of [$UV_VERSIONS] must resolve (check: PBS mirror/build index reachable)"
            exit 1
        fi
    else
        log "WARNING: uv unavailable on this machine; only the py3.6-family manifest could refresh ($UV_VERSIONS need a uv-capable machine) -- review 'git diff $OUT_DIR' before committing"
    fi
    if [ "$nm36" -eq 1 ]; then
        log "py3.6 manifest present"
    else
        log "py3.6 manifest absent (soft dep; on-box falls back to online resolution for 3.6)"
    fi
    # prebuilt/*.whl are the vendored INPUT this refresh resolves against (--find-links); they
    # are copied into dist/arms-agent/prebuilt/ by 'make arms-agent'. nw==0 means those inputs
    # are missing -- run 'make arms-agent' first so the sdist-only pkgs resolve to file:// wheels.
    if [ "$nw" -eq 0 ]; then
        log "ERROR: 0 prebuilt wheels in $PREBUILT_DIR; run 'make arms-agent' first to stage the inputs"
        exit 1
    fi
    # Verdict passed: promote the freshly-resolved manifests from $WORK staging into the
    # vendored inventory and refresh its pinned checksums. Done only here so any exit 1 above
    # leaves the committed scripts/arms/urls/ untouched (no partial clobber).
    mkdir -p "$OUT_DIR"
    rm -f "$OUT_DIR"/py*.txt
    cp "$URLS_DIR"/py*.txt "$OUT_DIR"/
    ( cd "$OUT_DIR" && sha256sum py*.txt > SHA256SUMS )
    log "promoted $nm manifest(s) -> $OUT_DIR and refreshed SHA256SUMS"
    log "OK -- review 'git diff $OUT_DIR' then commit; re-run 'make arms-agent' to consume"
}

main "$@"
