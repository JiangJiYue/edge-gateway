#!/usr/bin/env bash
#
# renew-hook.sh —— acme.sh 续期钩子 + 每日兜底
# 由 install-openresty.sh 生成，勿手改。
#
# 用法：
#   renew-hook.sh <域名> [<域名> ...]   # acme.sh --reloadcmd 调用
#   renew-hook.sh --all                 # cron 兜底：全部站点对账
#   renew-hook.sh --check               # 只检查不写
#   renew-hook.sh --force               # 强制重传
#
# 行为：把 /etc/openresty/ssl 里的证书推进雷池对应站点（cert_id 不变，只换内容）。
# 日志：/var/log/safeline-cert-sync.log；明细同时打到终端/调用方（acme、cron 日志里也能看到）。
#
set -uo pipefail

STATE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${EDGE_PYTHON:-/usr/bin/python3}"
LOG="${EDGE_CERT_LOG:-/var/log/safeline-cert-sync.log}"
HELPER="${STATE_DIR}/edgegw.py"

# 拓扑与本地环境必须显式指定：acme 的 --reloadcmd、cron、手动调用都不继承
# 安装脚本的环境变量，edgegw 会退回 state 里的示例 topology.tsv（脱敏值）从而报
# "xxx.shop 不在拓扑 ... 里"。这里固定走本地覆盖文件。
TOPOLOGY="${EDGE_TOPOLOGY:-${STATE_DIR}/topology.local.tsv}"
if [ ! -f "${TOPOLOGY}" ]; then
    TOPOLOGY="${STATE_DIR}/topology.tsv"
fi
LOCAL_ENV="${EDGE_LOCAL_ENV:-${STATE_DIR}/local.env}"
GWARGS=(--topology "${TOPOLOGY}")
if [ -f "${LOCAL_ENV}" ]; then
    GWARGS+=(--local-env "${LOCAL_ENV}")
fi
export EDGE_TOPOLOGY="${TOPOLOGY}"

hook_log() {
    local line
    line="$(date +%Y-%m-%dT%H:%M:%S%z) $*"
    printf '%s\n' "${line}" >> "${LOG}" 2>/dev/null || true
    printf '%s\n' "${line}" >&2
}

usage() {
    echo "用法: $0 [--all|--check|--force] [域名 ...]" >&2
    exit 2
}

[ -x "${PYTHON}" ] || PYTHON="$(command -v python3 || true)"
[ -n "${PYTHON}" ] || { hook_log "[hook] 找不到 python3"; exit 1; }
[ -f "${HELPER}" ] || { hook_log "[hook] 缺少 ${HELPER}"; exit 1; }

modes=()
domains=()
for arg in "$@"; do
    case "${arg}" in
        --all|--check|--force) modes+=("${arg}") ;;
        -*) usage ;;
        *) domains+=("${arg}") ;;
    esac
done
if [ "${#modes[@]}" -eq 0 ] && [ "${#domains[@]}" -eq 0 ]; then
    modes=(--all)
fi

rc=0
hook_log "[hook] 拓扑=${TOPOLOGY} 本地环境=${LOCAL_ENV}"
if [ "${#domains[@]}" -eq 0 ]; then
    hook_log "[hook] 调用参数: [${modes[*]}] 个数=0"
    "${PYTHON}" "${HELPER}" "${GWARGS[@]}" sync-cert "${modes[@]}" 2>&1 | tee -a "${LOG}" || rc=$?
    hook_log "[hook] sync rc=${rc}"
    exit "${rc}"
fi

for domain in "${domains[@]}"; do
    hook_log "[hook] 调用参数: [${domain}] 个数=1"
    hook_log "[hook] 转换后参数: [--domain ${domain}]"
    "${PYTHON}" "${HELPER}" "${GWARGS[@]}" sync-cert "${modes[@]}" --domain "${domain}" 2>&1 | tee -a "${LOG}" || rc=$?
    hook_log "[hook] sync rc=${rc}"
done
exit "${rc}"
