#!/usr/bin/env bash
#
# install-openresty.sh —— 边缘网关一键重建 / 对齐工具
#
# 目标：一台新机器或重建后的机器，一条命令回到现网这套网关拓扑：
#
#   公网 <PUBLIC_IP>:<PUBLIC_PORT> -> 本机 <ENTRY_PORT>（云侧端口映射，本脚本不改）
#     stream ssl_preread:
#       明文 HTTP  -> 127.0.0.1:8081（301 跳 HTTPS；未知 Host 444）
#       TLS        -> SNI 命中 5 个已知域名 -> 127.0.0.1:11443（雷池 SafeLine）
#                  -> 其它/未知 SNI        -> 127.0.0.1:8443（default server 444）
#     雷池后面：
#       直连型（waf 角色）                    -> 容器/进程
#       适配层型（adapter 角色）              -> 本机适配层（路径分流 + WS + 白名单）
#
# 拓扑来自 topology.tsv（示例值）。真实环境请放 topology.local.tsv / local.env（均不入库），
# 脚本优先读它们；仍是示例值时 --apply 与校验会被拒绝，详见 README「示例值与本地覆盖」。
#
# 默认 dry-run：只打印计划与 diff，不落盘、不调用写接口。
# 加 --apply 才真正执行；改动前备份；nginx -t 或探活不过自动回滚。
#
# 用法：
#   sudo ./install-openresty.sh                     # 看计划（dry-run）
#   sudo ./install-openresty.sh --apply             # 落盘
#   sudo ./install-openresty.sh --apply --only safeline
#   sudo ./install-openresty.sh --verify            # 只校验现网
#
# 容器试装：EDGE_ROOT=/tmp/edge-fixture ./install-openresty.sh --apply --skip-acme --skip-safeline --self-signed
#
set -Eeuo pipefail

VERSION="2.0.0"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ======================== 本地覆盖（不入库） ========================
# local.env：真实环境取值（EDGE_LAN_IP / 各上游地址等），存在即优先生效
LOCAL_ENV="${EDGE_LOCAL_ENV:-${SCRIPT_DIR}/local.env}"
if [ -f "$LOCAL_ENV" ]; then
    set -a
    # shellcheck disable=SC1090
    . "$LOCAL_ENV"
    set +a
fi

# 拓扑：显式 EDGE_TOPOLOGY > topology.local.tsv > topology.tsv（示例）
TOPOLOGY_SRC="${EDGE_TOPOLOGY:-}"
if [ -z "$TOPOLOGY_SRC" ]; then
    if [ -f "${SCRIPT_DIR}/topology.local.tsv" ]; then
        TOPOLOGY_SRC="${SCRIPT_DIR}/topology.local.tsv"
        TOPOLOGY_LOCAL=1
    else
        TOPOLOGY_SRC="${SCRIPT_DIR}/topology.tsv"
        TOPOLOGY_LOCAL=0
    fi
else
    TOPOLOGY_LOCAL=1
fi

# ======================== 参数 ========================
APPLY=0
ONLY=""
SKIP_DEPS=0
SKIP_ACME=0
SKIP_SAFELINE=0
SKIP_RENEWAL=0
NO_COMPOSE=0
SELF_SIGNED=0
PRUNE=0
VERIFY_ONLY=0
REFRESH_PIN=0

usage() {
    cat <<EOF
用法: $0 [选项]

默认 dry-run（只打印计划与 diff）。--apply 才落盘。

选项:
  --apply                 真正执行（默认只计划）
  --only <phase>          openresty|acme|safeline|renewal|switch|verify
  --skip-deps             跳过 apt 依赖安装
  --skip-acme             跳过证书签发（用现有证书或自签占位）
  --skip-safeline         跳过雷池（compose/token/站点/证书同步）
  --skip-renewal          跳过续期钩子与 cron
  --no-compose            跳过 docker compose/网络（只做雷池 API 对账，容器试装用）
  --self-signed           缺失证书时生成自签占位（仅容器试装）
  --refresh-pin           重新固定雷池管理端证书指纹
  --prune                 删除拓扑里已不存在的旧 route/适配层文件（先备份）
  --verify                只做校验，不写任何文件
  -h, --help              本帮助

环境变量:
  EDGE_ROOT               部署根目录前缀（容器试装用，例如 /tmp/edge-fixture）
  EDGE_TOPOLOGY           拓扑文件；不设则优先 topology.local.tsv，缺失时用 topology.tsv（示例值）
  EDGE_LOCAL_ENV          本地覆盖文件，默认本目录下 local.env
  EDGE_LAN_IP             本机内网 IP，默认 192.0.2.34
  EDGE_PUBLIC_IP          公网 IP，默认 203.0.113.10
  EDGE_PUBLIC_PORT        公网端口，默认 44300
  EDGE_ENTRY_PORT         OpenResty 入口端口，默认 80
  EDGE_WAF_TLS_PORT       雷池 TLS 端口，默认 11443
  EDGE_UPSTREAM_*         各后端地址（APP_A/APP_B/TUNNEL/TUNNEL_WS/FILES/KKFILEVIEW/ONLYOFFICE/PANEL）
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --apply) APPLY=1 ;;
        --only) shift; ONLY="${1:-}"; [ -n "$ONLY" ] || { echo "--only 需要参数" >&2; exit 2; } ;;
        --only=*) ONLY="${1#*=}" ;;
        --skip-deps) SKIP_DEPS=1 ;;
        --skip-acme) SKIP_ACME=1 ;;
        --skip-safeline) SKIP_SAFELINE=1 ;;
        --skip-renewal) SKIP_RENEWAL=1 ;;
        --no-compose) NO_COMPOSE=1 ;;
        --self-signed) SELF_SIGNED=1 ;;
        --refresh-pin) REFRESH_PIN=1 ;;
        --prune) PRUNE=1 ;;
        --verify) VERIFY_ONLY=1 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "未知参数: $1" >&2; usage; exit 2 ;;
    esac
    shift
done

# ======================== 路径 ========================
EDGE_ROOT="${EDGE_ROOT:-}"
[ "$EDGE_ROOT" = "/" ] && EDGE_ROOT=""
FIXTURE=0
[ -n "$EDGE_ROOT" ] && FIXTURE=1

P() { printf '%s%s' "$EDGE_ROOT" "$1"; }

PREFIX="${OPENRESTY_PREFIX:-$(P /usr/local/openresty)}"
OPENRESTY_VERSION="${OPENRESTY_VERSION:-1.27.1.2}"
DOWNLOAD_BASE="${OPENRESTY_DOWNLOAD_BASE:-https://openresty.org/download}"
CONF_D="$(P /etc/nginx/conf.d)"
ROUTES_DIR="${CONF_D}/routes"
SSL_DIR="$(P /etc/openresty/ssl)"
TLS_DIR="$(P /etc/openresty/tls)"
STATE_DIR="${EDGE_STATE_DIR:-$(P /opt/edge-gateway)}"
SYSTEMD_DIR="$(P /etc/systemd/system)"
CRON_DIR="$(P /etc/cron.d)"
BACKUP_BASE="$(P /var/backups/edge-gateway)"
ACME_HOME="${ACME_HOME:-$(P /root/.acme.sh)}"

NGINX_CONF="${PREFIX}/nginx/conf/nginx.conf"
OR_BIN="${PREFIX}/bin/openresty"

# ======================== 设置（gateway.env 可覆盖） ========================
EDGE_LAN_IP="${EDGE_LAN_IP:-192.0.2.34}"
EDGE_PUBLIC_IP="${EDGE_PUBLIC_IP:-203.0.113.10}"
EDGE_PUBLIC_PORT="${EDGE_PUBLIC_PORT:-44300}"
EDGE_ENTRY_PORT="${EDGE_ENTRY_PORT:-80}"
EDGE_WAF_TLS_PORT="${EDGE_WAF_TLS_PORT:-11443}"
EDGE_HTTP_LOOPBACK="${EDGE_HTTP_LOOPBACK:-127.0.0.1:8081}"
EDGE_HTTPS_LOOPBACK="${EDGE_HTTPS_LOOPBACK:-127.0.0.1:8443}"
EDGE_MGT_ENDPOINT="${EDGE_MGT_ENDPOINT:-https://127.0.0.1:9443}"
EDGE_SAFELINE_IMAGE_PREFIX="${EDGE_SAFELINE_IMAGE_PREFIX:-chaitin}"
EDGE_SAFELINE_IMAGE_TAG="${EDGE_SAFELINE_IMAGE_TAG:-9.4.7}"
EDGE_SAFELINE_SUBNET_PREFIX="${EDGE_SAFELINE_SUBNET_PREFIX:-192.168.0}"
# 后端地址（示例值；真实环境在 local.env 里覆盖）
EDGE_UPSTREAM_APP_A="${EDGE_UPSTREAM_APP_A:-192.0.2.10:9001}"
EDGE_UPSTREAM_APP_B="${EDGE_UPSTREAM_APP_B:-192.0.2.10:9002}"
EDGE_UPSTREAM_TUNNEL="${EDGE_UPSTREAM_TUNNEL:-192.0.2.10:9101}"
EDGE_UPSTREAM_TUNNEL_WS="${EDGE_UPSTREAM_TUNNEL_WS:-192.0.2.10:9102}"
EDGE_UPSTREAM_FILES="${EDGE_UPSTREAM_FILES:-192.0.2.10:9105}"
EDGE_UPSTREAM_KKFILEVIEW="${EDGE_UPSTREAM_KKFILEVIEW:-192.0.2.10:9103}"
EDGE_UPSTREAM_ONLYOFFICE="${EDGE_UPSTREAM_ONLYOFFICE:-192.0.2.10:9104}"
EDGE_UPSTREAM_PANEL="${EDGE_UPSTREAM_PANEL:-192.0.2.10:9106}"
UPSTREAM_ARGS=(
    "UPSTREAM_APP_A=${EDGE_UPSTREAM_APP_A}"
    "UPSTREAM_APP_B=${EDGE_UPSTREAM_APP_B}"
    "UPSTREAM_TUNNEL=${EDGE_UPSTREAM_TUNNEL}"
    "UPSTREAM_TUNNEL_WS=${EDGE_UPSTREAM_TUNNEL_WS}"
    "UPSTREAM_FILES=${EDGE_UPSTREAM_FILES}"
    "UPSTREAM_KKFILEVIEW=${EDGE_UPSTREAM_KKFILEVIEW}"
    "UPSTREAM_ONLYOFFICE=${EDGE_UPSTREAM_ONLYOFFICE}"
    "UPSTREAM_PANEL=${EDGE_UPSTREAM_PANEL}"
)

# 已有 gateway.env 的取值优先于内置默认，但显式环境变量仍可覆盖
if [ -f "${STATE_DIR}/gateway.env" ]; then
    while IFS='=' read -r key value; do
        case "$key" in
            EDGE_LAN_IP|EDGE_PUBLIC_IP|EDGE_PUBLIC_PORT|EDGE_ENTRY_PORT|EDGE_WAF_TLS_PORT|\
            EDGE_HTTP_LOOPBACK|EDGE_HTTPS_LOOPBACK|EDGE_MGT_ENDPOINT|\
            EDGE_SAFELINE_IMAGE_PREFIX|EDGE_SAFELINE_IMAGE_TAG|EDGE_SAFELINE_SUBNET_PREFIX|\
            EDGE_UPSTREAM_APP_A|EDGE_UPSTREAM_APP_B|EDGE_UPSTREAM_TUNNEL|EDGE_UPSTREAM_TUNNEL_WS|\
            EDGE_UPSTREAM_FILES|EDGE_UPSTREAM_KKFILEVIEW|EDGE_UPSTREAM_ONLYOFFICE|EDGE_UPSTREAM_PANEL)
                eval "current=\${$key:-}"
                [ -n "$current" ] || printf -v "$key" '%s' "$value"
                ;;
        esac
    done < <(grep -E '^[A-Z_]+=' "${STATE_DIR}/gateway.env" 2>/dev/null || true)
fi

ENV_FILE="${STATE_DIR}/.env"
SAFELINE_DIR="${STATE_DIR}/safeline"
RENEW_DIR="${STATE_DIR}/safeline-renewal"

# ======================== 输出 ========================
log()  { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
head1() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }

need_root() {
    if [ "$(id -u)" -eq 0 ]; then return 0; fi
    if [ "$FIXTURE" = 1 ]; then return 0; fi
    die "需要 root 权限：sudo $0 $*"
}

run() {
    if [ "$APPLY" = 1 ]; then
        "$@"
    else
        printf '  $ %s\n' "$(printf '%q ' "$@")"
    fi
}

# ======================== 渲染 / 计划 ========================
declare -a DESIRED_ORDER=()
declare -A DESIRED_CONTENT=()
declare -A DESIRED_MODE=()

render() {
    local tpl="$1"; shift
    local content kv key value
    content="$(cat "$tpl")"
    for kv in "$@"; do
        key="${kv%%=*}"
        value="${kv#*=}"
        content="${content//"@@${key}@@"/${value}}"
    done
    printf '%s' "$content"
}

want() {
    local path="$1" mode="$2" content="$3"
    case "$content" in
        *$'\n') ;;
        *) content+=$'\n' ;;
    esac
    if [ -z "${DESIRED_CONTENT[$path]+x}" ]; then
        DESIRED_ORDER+=("$path")
    fi
    DESIRED_CONTENT["$path"]="$content"
    DESIRED_MODE["$path"]="$mode"
}

conf_name() { printf '%s' "$1" | tr './:*' '_____'; }

# env 文件里取一个键（不 eval，避免注入）
env_get() {
    local file="$1" key="$2"
    [ -f "$file" ] || return 0
    python3 "${SCRIPT_DIR}/acme_env.py" "$file" "$key" 2>/dev/null || true
}

# 通用 KEY=VALUE 取值（雷池 .env 这类字段不在 acme_env.py 白名单里时用）
kv_get() {
    local file="$1" key="$2"
    [ -f "$file" ] || return 0
    awk -F= -v k="$key" '$1==k { sub(/^[^=]*=/, ""); print; exit }' "$file"
}

# 渲染后的模板 + 现有文件合并：现有值优先，只补缺失键
merge_env() {
    local existing="$1" template="$2"
    python3 - "$existing" "$template" <<'PY'
import pathlib, sys
existing_path, template_path = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
template_text = template_path.read_text(encoding="utf-8")
existing = existing_path.read_text(encoding="utf-8-sig") if existing_path.is_file() else ""
if not existing.strip():
    sys.stdout.write(template_text)
    raise SystemExit(0)
keys = set()
for line in existing.splitlines():
    text = line.strip()
    if text and not text.startswith("#") and "=" in text:
        keys.add(text.split("=", 1)[0].strip())
out = existing.rstrip("\n") + "\n"
added = False
for line in template_text.splitlines():
    text = line.strip()
    if not text or text.startswith("#") or "=" not in text:
        continue          # 已有文件只补键，不重复追加注释
    if text.split("=", 1)[0].strip() in keys:
        continue
    out += line + "\n"
    added = True
sys.stdout.write(out)
PY
}

random_secret() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 24
    else
        python3 -c 'import secrets; print(secrets.token_hex(24))'
    fi
}

topology_rows() {
    local header="" line domain role origin adapter_port dns profile
    while IFS= read -r line; do
        case "$line" in ''|'#'*) continue ;; esac
        if [ -z "$header" ]; then header="$line"; continue; fi
        IFS=$'\t' read -r domain role origin adapter_port dns profile <<< "$line"
        [ -n "$domain" ] || continue
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$domain" "$role" "$origin" "$adapter_port" "$dns" "${profile:-}"
    done < "${TOPOLOGY_SRC}"
}

# 拓扑格式校验：列数、必填列、role 取值；坏行直接中止，避免把整行当域名继续跑
validate_topology() {
    local line no=0 header_seen=0 domain role origin aport dns profile nf
    local -a cols=()
    while IFS= read -r line; do
        no=$((no + 1))
        case "$line" in ''|'#'*) continue ;; esac
        if [ "$header_seen" = 0 ]; then header_seen=1; continue; fi
        IFS=$'\t' read -r -a cols <<< "$line"
        nf=${#cols[@]}
        if [ "$nf" -ne 6 ]; then
            die "拓扑第 ${no} 行只有 ${nf} 个 TAB 分隔字段（应为 6）：${line}
    常见原因：写文件时把 \\t 写成了字面反斜杠，或用了空格。请用真正的制表符，例如：
      printf '%s\n' \$'example.com\twaf\tcontainer:app:80\t-\tdns_ali\tapp-a'"
        fi
        domain="${cols[0]}" role="${cols[1]}" origin="${cols[2]}" aport="${cols[3]}" dns="${cols[4]}" profile="${cols[5]}"
        case "$domain" in *[[:space:]]*|'') die "拓扑第 ${no} 行域名为空或含空白：'${domain}'" ;; esac
        case "$role" in
            waf|adapter|direct) ;;
            *) die "拓扑第 ${no} 行 role 非法（waf|adapter|direct）：'${role}'" ;;
        esac
        case "$role" in
            waf|adapter) [ -n "$profile" ] || die "拓扑第 ${no} 行缺 profile（${domain}）" ;;
        esac
        case "$role:$dns" in
            *:dns_ali|*:dns_gd_v3|direct:*) ;;
            *) die "拓扑第 ${no} 行 dns_provider 非法（dns_ali|dns_gd_v3）：'${dns}'" ;;
        esac
    done < "${TOPOLOGY_SRC}"
}

# 示例拓扑（*.example.com 等文档保留域名）只能看计划，不能落盘、不能校验
topology_is_placeholder() {
    local domain _rest
    while IFS=$'\t' read -r domain _rest; do
        case "$domain" in
            *.example.com|*.example.org|*.example.net|example.com|example.org|example.net) return 0 ;;
        esac
    done < <(topology_rows)
    return 1
}

guard_topology() {
    if ! topology_is_placeholder; then return 0; fi
    if [ "$APPLY" = 1 ] || [ "$VERIFY_ONLY" = 1 ] || [ "$ONLY" = "verify" ] || [ "$ONLY" = "acme" ]; then
        die "拓扑仍是示例值（*.example.com，来源 ${TOPOLOGY_SRC}）。
    请先提供真实拓扑：把 topology.tsv 复制成 topology.local.tsv 改好域名/上游，
    或用 EDGE_TOPOLOGY 指向真实文件；环境相关取值放 local.env。详见 README「示例值与本地覆盖」。
    脚本不会用示例域名去签发证书或改动现网。"
    fi
    warn "当前是示例拓扑（example.com）：只打印计划，--apply / --verify 会被拒绝"
}

# ======================== 收集目标文件 ========================
collect_state() {
    # gateway.env：非机密运行参数
    want "${STATE_DIR}/gateway.env" 0644 "$(render "${SCRIPT_DIR}/templates/gateway.env.tmpl" \
        "LAN_IP=${EDGE_LAN_IP}" "PUBLIC_IP=${EDGE_PUBLIC_IP}" "PUBLIC_PORT=${EDGE_PUBLIC_PORT}" \
        "ENTRY_PORT=${EDGE_ENTRY_PORT}" "WAF_TLS_PORT=${EDGE_WAF_TLS_PORT}" \
        "HTTP_LOOPBACK=${EDGE_HTTP_LOOPBACK}" "HTTPS_LOOPBACK=${EDGE_HTTPS_LOOPBACK}" \
        "MGT_ENDPOINT=${EDGE_MGT_ENDPOINT}" \
        "SAFELINE_IMAGE_PREFIX=${EDGE_SAFELINE_IMAGE_PREFIX}" \
        "SAFELINE_IMAGE_TAG=${EDGE_SAFELINE_IMAGE_TAG}" \
        "SAFELINE_SUBNET_PREFIX=${EDGE_SAFELINE_SUBNET_PREFIX}" \
        "UPSTREAM_APP_A=${EDGE_UPSTREAM_APP_A}" "UPSTREAM_APP_B=${EDGE_UPSTREAM_APP_B}" \
        "UPSTREAM_TUNNEL=${EDGE_UPSTREAM_TUNNEL}" "UPSTREAM_TUNNEL_WS=${EDGE_UPSTREAM_TUNNEL_WS}" \
        "UPSTREAM_FILES=${EDGE_UPSTREAM_FILES}" "UPSTREAM_KKFILEVIEW=${EDGE_UPSTREAM_KKFILEVIEW}" \
        "UPSTREAM_ONLYOFFICE=${EDGE_UPSTREAM_ONLYOFFICE}" "UPSTREAM_PANEL=${EDGE_UPSTREAM_PANEL}")"

    want "${STATE_DIR}/topology.tsv" 0644 "$(cat "${TOPOLOGY_SRC}")"
    want "${STATE_DIR}/edgegw.py" 0755 "$(cat "${SCRIPT_DIR}/edgegw.py")"
    want "${STATE_DIR}/acme_env.py" 0644 "$(cat "${SCRIPT_DIR}/acme_env.py")"
    want "${STATE_DIR}/dns_gd_v3.sh" 0644 "$(cat "${SCRIPT_DIR}/dns_gd_v3.sh")"

    # .env / safeline/.env 属于"数据"：只在这里留模板，真正写入时按现场内容合并。
    # 不能提前快照，否则 safeline 阶段刚写进去的 token/密码会被旧快照覆盖。
    ENV_TPL="$(render "${SCRIPT_DIR}/edge-gateway.env.example")"

    # 雷池 compose + 自己的 .env（密码/令牌首次随机，之后保留）
    want "${SAFELINE_DIR}/compose.yaml" 0644 "$(cat "${SCRIPT_DIR}/templates/safeline-compose.yaml")"
    want "${SAFELINE_DIR}/compose.local.yaml" 0644 "$(cat "${SCRIPT_DIR}/templates/safeline-compose.local.yaml")"
    local pg_token pg_password existing_password existing_detector
    existing_password="$(kv_get "${SAFELINE_DIR}/.env" POSTGRES_PASSWORD)"
    existing_detector="$(kv_get "${SAFELINE_DIR}/.env" DETECTOR_MGMT_TOKEN)"
    pg_password="${existing_password:-$(random_secret)}"
    pg_token="${existing_detector:-$(random_secret)}"
    SAFELINE_ENV_TPL="$(render "${SCRIPT_DIR}/templates/safeline.env.tmpl" \
        "SAFELINE_DIR=${SAFELINE_DIR}" "IMAGE_PREFIX=${EDGE_SAFELINE_IMAGE_PREFIX}" \
        "IMAGE_TAG=${EDGE_SAFELINE_IMAGE_TAG}" "SUBNET_PREFIX=${EDGE_SAFELINE_SUBNET_PREFIX}" \
        "MGT_PORT=127.0.0.1:9443" "POSTGRES_PASSWORD=${pg_password}" \
        "DETECTOR_MGMT_TOKEN=${pg_token}")"

    # 续期钩子 + 每日兜底 cron
    want "${RENEW_DIR}/renew-hook.sh" 0755 "$(cat "${SCRIPT_DIR}/templates/safeline-renewal/renew-hook.sh")"
    if [ "$SKIP_RENEWAL" = 0 ]; then
        want "${CRON_DIR}/safeline-cert-sync" 0644 \
            "$(render "${SCRIPT_DIR}/templates/cron.d-safeline-cert-sync" "STATE_DIR=${STATE_DIR}")"
    fi
}

collect_nginx() {
    # default.conf（未知 Host / SNI 444）
    want "${CONF_D}/default.conf" 0644 "$(render "${SCRIPT_DIR}/templates/default.conf" \
        "HTTP_LOOPBACK=${EDGE_HTTP_LOOPBACK}" "HTTPS_LOOPBACK=${EDGE_HTTPS_LOOPBACK}" \
        "TLS_DIR=${TLS_DIR}")"

    local domain role origin adapter_port dns profile block
    while IFS=$'\t' read -r domain role origin adapter_port dns profile; do
        case "$role" in
            waf|adapter)
                block="$(render "${SCRIPT_DIR}/templates/routes/http-301.conf" \
                    "HTTP_LOOPBACK=${EDGE_HTTP_LOOPBACK}" "DOMAIN=${domain}" "HOST_VAR=\$http_host")"
                if [ -n "$profile" ] && [ -f "${SCRIPT_DIR}/templates/routes/${profile}.conf" ]; then
                    block+=$'\n'"$(render "${SCRIPT_DIR}/templates/routes/${profile}.conf" \
                        "HTTPS_LOOPBACK=${EDGE_HTTPS_LOOPBACK}" "SSL_DIR=${SSL_DIR}" "DOMAIN=${domain}" \
                        "${UPSTREAM_ARGS[@]}")"
                fi
                want "${ROUTES_DIR}/$(conf_name "$domain").conf" 0644 "$block"
                ;;
            direct)
                # 管理端等直连型：模板自带完整 server 块（含 8443 vhost + upstream）
                if [ -n "$profile" ] && [ -f "${SCRIPT_DIR}/templates/routes/${profile}.conf" ]; then
                    want "${ROUTES_DIR}/$(conf_name "$domain").conf" 0644 \
                        "$(render "${SCRIPT_DIR}/templates/routes/${profile}.conf" \
                            "HTTP_LOOPBACK=${EDGE_HTTP_LOOPBACK}" \
                            "HTTPS_LOOPBACK=${EDGE_HTTPS_LOOPBACK}" \
                            "SSL_DIR=${SSL_DIR}" \
                            "DOMAIN=${domain}" \
                            "PUBLIC_IP=${EDGE_PUBLIC_IP}" \
                            "PUBLIC_PORT=${EDGE_PUBLIC_PORT}" \
                            "ENTRY_PORT=${EDGE_ENTRY_PORT}" \
                            "${UPSTREAM_ARGS[@]}")"
                fi
                ;;
        esac
    done < <(topology_rows)

    # 适配层：每个 adapter 行渲染一份，文件名保持 <tunnel> = safeline-origins.conf
    local adomain arole aorigin aport adns aprofile aname
    while IFS=$'\t' read -r adomain arole aorigin aport adns aprofile; do
        [ "$arole" = "adapter" ] || continue
        [ -n "$aprofile" ] || continue
        [ -f "${SCRIPT_DIR}/templates/adapters/${aprofile}.conf" ] || continue
        case "$aprofile" in
            tunnel) aname="safeline-origins.conf" ;;
            *) aname="safeline-origins-${aprofile}.conf" ;;
        esac
        want "${CONF_D}/${aname}" 0644 \
            "$(render "${SCRIPT_DIR}/templates/adapters/${aprofile}.conf" \
                "LAN=${EDGE_LAN_IP}" "DOMAIN=${adomain}" "ADAPTER_PORT=${aport}" \
                "${UPSTREAM_ARGS[@]}")"
    done < <(topology_rows)

    # systemd unit
    want "${SYSTEMD_DIR}/openresty.service" 0644 \
        "$(render "${SCRIPT_DIR}/templates/openresty.service" "PREFIX=${PREFIX}")"
}

collect_switch() {
    local routes="" domain role
    while IFS=$'\t' read -r domain role _ _ _ _profile; do
        case "$role" in
            waf|adapter) routes+="        ${domain} 127.0.0.1:${EDGE_WAF_TLS_PORT};"$'\n' ;;
        esac
    done < <(topology_rows)
    want "$NGINX_CONF" 0644 "$(render "${SCRIPT_DIR}/templates/nginx.conf" \
        "TLS_ROUTES=${routes%$'\n'}" \
        "HTTP_LOOPBACK=${EDGE_HTTP_LOOPBACK}" \
        "HTTPS_LOOPBACK=${EDGE_HTTPS_LOOPBACK}" \
        "WAF_TLS=127.0.0.1:${EDGE_WAF_TLS_PORT}" \
        "ENTRY_PORT=${EDGE_ENTRY_PORT}" \
        "PUBLIC_IP=${EDGE_PUBLIC_IP}" \
        "PUBLIC_PORT=${EDGE_PUBLIC_PORT}" \
        "CONF_D=${CONF_D}" \
        "ROUTES_DIR=${ROUTES_DIR}")"
}

collect_all() {
    collect_state
    collect_nginx
    collect_switch
}

# ======================== 落盘 / 备份 / 回滚 ========================
BACKUP_DIR=""
declare -a CHANGED_FILES=()
declare -a CREATED_FILES=()
declare -a BACKED_UP=()

prepare_backup() {
    BACKUP_DIR="${BACKUP_BASE}/$(date +%Y%m%d-%H%M%S)"
    mkdir -p "${BACKUP_DIR}/files"
    chmod 700 "${BACKUP_DIR}"
    printf '%s\n' "${BACKUP_DIR}" > "${BACKUP_BASE}/.latest"
}

backup_one() {
    local path="$1" rel
    rel="${path#"${EDGE_ROOT}"}"
    mkdir -p "${BACKUP_DIR}/files$(dirname "$rel")"
    cp -a "$path" "${BACKUP_DIR}/files${rel}"
    BACKED_UP+=("$rel")
}

install_atomic() {
    local path="$1" mode="$2" content="$3" tmpdir tmp
    mkdir -p "$(dirname "$path")"
    tmpdir="$(dirname "$path")"
    tmp="$tmpdir/.$(basename "$path").edgegw.$$"
    printf '%s' "$content" > "$tmp"
    chmod "$mode" "$tmp"
    if [ "$(id -u)" -eq 0 ]; then chown root:root "$tmp" 2>/dev/null || true; fi
    mv -f "$tmp" "$path"
}

# 凭据文件每次写入前按现场内容合并（只补缺失键），不参与 collect 阶段的快照
apply_env_files() {
    local tmp
    if [ -n "${ENV_TPL:-}" ]; then
        tmp="$(mktemp)"
        printf '%s' "$ENV_TPL" > "$tmp"
        want "$ENV_FILE" 0600 "$(merge_env "$ENV_FILE" "$tmp")"
        rm -f "$tmp"
    fi
    if [ -n "${SAFELINE_ENV_TPL:-}" ]; then
        tmp="$(mktemp)"
        printf '%s' "$SAFELINE_ENV_TPL" > "$tmp"
        want "${SAFELINE_DIR}/.env" 0600 "$(merge_env "${SAFELINE_DIR}/.env" "$tmp")"
        rm -f "$tmp"
    fi
}

apply_desired() {
    local path content mode
    apply_env_files
    for path in "${DESIRED_ORDER[@]}"; do
        content="${DESIRED_CONTENT[$path]}"
        mode="${DESIRED_MODE[$path]}"
        if [ -f "$path" ] && printf '%s' "$content" | cmp -s - "$path"; then
            printf '  = %s\n' "${path#"${EDGE_ROOT}"}"
            continue
        fi
        printf '  %s %s\n' "$([ -f "$path" ] && echo '~' || echo '+')" "${path#"${EDGE_ROOT}"}"
        CHANGED_FILES+=("$path")
        if [ "$APPLY" = 1 ]; then
            if [ -f "$path" ]; then backup_one "$path"; else
                CREATED_FILES+=("${path#"${EDGE_ROOT}"}")
            fi
            install_atomic "$path" "$mode" "$content"
        fi
    done
}

show_diffs() {
    local path content tmp
    if [ "${#CHANGED_FILES[@]}" -eq 0 ]; then return 0; fi
    head1 "改动预览（最多每文件 24 行）"
    for path in "${CHANGED_FILES[@]}"; do
        content="${DESIRED_CONTENT[$path]}"
        tmp="$(mktemp)"
        printf '%s' "$content" > "$tmp"
        printf '\n--- %s\n' "${path#"${EDGE_ROOT}"}"
        if [ -f "$path" ]; then
            diff -u "$path" "$tmp" > "${tmp}.out" || true
            tail -n +3 "${tmp}.out" > "${tmp}.cut" || true
        else
            sed 's/^/  + /' "$tmp" > "${tmp}.cut" || true
        fi
        head -n 24 "${tmp}.cut" || true
        rm -f "$tmp" "${tmp}.out" "${tmp}.cut"
    done
}

rollback() {
    local rel
    warn "回滚：恢复备份 ${BACKUP_DIR}"
    for rel in "${CREATED_FILES[@]:-}"; do
        if [ -n "$rel" ]; then rm -f "${EDGE_ROOT}${rel}"; fi
    done
    for rel in "${BACKED_UP[@]:-}"; do
        if [ -z "$rel" ]; then continue; fi
        mkdir -p "$(dirname "${EDGE_ROOT}${rel}")"
        cp -a "${BACKUP_DIR}/files${rel}" "${EDGE_ROOT}${rel}"
    done
    if [ -x "$OR_BIN" ] && [ -f "$NGINX_CONF" ]; then
        if nginx_test >/dev/null 2>&1; then
            reload_svc >/dev/null 2>&1 || true
            warn "已回滚到改动前配置，网关继续运行"
        else
            warn "回滚后 nginx -t 仍失败，请人工检查：${NGINX_CONF}"
        fi
    fi
}

on_error() {
    local rc=$? line="$1"
    warn "第 ${line} 行执行失败（exit=${rc}）"
    if [ "$APPLY" = 1 ] && [ -n "$BACKUP_DIR" ]; then
        rollback
    fi
    exit 1
}
trap 'on_error $LINENO' ERR

# ======================== nginx / 服务 ========================
nginx_test() {
    if [ ! -x "$OR_BIN" ]; then
        warn "未找到 ${OR_BIN}，跳过 nginx -t"
        return 0
    fi
    if [ ! -f "$NGINX_CONF" ]; then
        warn "还没有 ${NGINX_CONF}，跳过 nginx -t"
        return 0
    fi
    local domain
    while IFS=$'\t' read -r domain _ _ _ _ _profile; do
        if [ ! -f "${SSL_DIR}/${domain}.pem" ] || [ ! -f "${SSL_DIR}/${domain}.key" ]; then
            warn "证书未就绪（${domain}），跳过 nginx -t"
            return 0
        fi
    done < <(topology_rows)
    "$OR_BIN" -t -p "${PREFIX}/nginx/" -c "$NGINX_CONF"
}

reload_svc() {
    if [ "$FIXTURE" = 1 ] || ! command -v systemctl >/dev/null 2>&1; then
        if [ -f "${PREFIX}/nginx/logs/nginx.pid" ] \
            && kill -0 "$(cat "${PREFIX}/nginx/logs/nginx.pid")" 2>/dev/null; then
            run "$OR_BIN" -s reload
        else
            run "$OR_BIN" -p "${PREFIX}/nginx/" -c "$NGINX_CONF"
        fi
        return 0
    fi
    run systemctl daemon-reload
    if systemctl is-active --quiet openresty; then
        run systemctl reload openresty
    else
        run systemctl enable --now openresty
    fi
}

port_open() {
    python3 - "$1" "$2" <<'PY'
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
sock = socket.socket()
sock.settimeout(2)
try:
    sock.connect((host, port))
except OSError:
    sys.exit(1)
finally:
    sock.close()
PY
}

# ======================== 阶段：依赖 / 编译 ========================
detect_os() {
    OS_FAMILY="unknown"
    if [ -f /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        case "${ID:-}" in
            ubuntu|debian|linuxmint) OS_FAMILY="debian" ;;
            centos|rhel|rocky|almalinux|fedora|ol) OS_FAMILY="rhel" ;;
        esac
        log "系统: ${ID:-?} ${VERSION_ID:-} (family=${OS_FAMILY})"
    fi
}

phase_deps() {
    if [ "$SKIP_DEPS" = 1 ]; then
        log "跳过依赖安装"
        return 0
    fi
    detect_os
    case "$OS_FAMILY" in
        debian)
            run env DEBIAN_FRONTEND=noninteractive apt-get update -y
            run env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
                build-essential curl ca-certificates cron perl openssl python3 \
                libpcre3-dev libssl-dev zlib1g-dev
            ;;
        rhel)
            run dnf install -y gcc gcc-c++ make perl curl cronie openssl python3 \
                pcre-devel openssl-devel zlib-devel
            ;;
        *)
            warn "未识别系统，跳过依赖安装；请自行保证 curl/openssl/python3/编译链可用"
            ;;
    esac
}

phase_build() {
    if [ -x "$OR_BIN" ]; then
        log "OpenResty 已就位（$("$OR_BIN" -v 2>&1 | head -1 || true)）"
        return 0
    fi
    local tarball="openresty-${OPENRESTY_VERSION}.tar.gz"
    local srcdir="openresty-${OPENRESTY_VERSION}"
    run curl -fSL -o "/tmp/${tarball}" "${DOWNLOAD_BASE}/${tarball}"
    if [ "$APPLY" = 1 ]; then
        local work
        work="$(mktemp -d)"
        tar -xzf "/tmp/${tarball}" -C "$work"
        (
            cd "${work}/${srcdir}"
            ./configure --prefix="${PREFIX}" \
                --with-luajit --with-pcre-jit \
                --with-http_ssl_module --with-http_v2_module --with-http_realip_module \
                --with-stream --with-stream_ssl_module --with-stream_ssl_preread_module
            make -j"$(nproc 2>/dev/null || echo 2)"
            make install
        )
        rm -rf "$work" "/tmp/${tarball}"
    fi
}

ensure_internal_cert() {
    if [ -f "${TLS_DIR}/server.crt" ] && [ -f "${TLS_DIR}/server.key" ]; then
        return 0
    fi
    warn "缺少 ${TLS_DIR}/server.crt，生成自签占位（8443 default server 用）"
    run mkdir -p "$TLS_DIR"
    if [ "$APPLY" = 1 ]; then
        mkdir -p "$TLS_DIR"
        openssl req -x509 -nodes -newkey rsa:2048 -days 3650 \
            -keyout "${TLS_DIR}/server.key" -out "${TLS_DIR}/server.crt" \
            -subj "/CN=cloudcenter.edge.internal" >/dev/null 2>&1
        chmod 600 "${TLS_DIR}/server.key"
    fi
}

# ======================== 阶段：证书 ========================
cert_valid() {
    local domain="$1"
    [ -f "${SSL_DIR}/${domain}.pem" ] && [ -f "${SSL_DIR}/${domain}.key" ] || return 1
    openssl x509 -in "${SSL_DIR}/${domain}.pem" -noout -checkend 86400 >/dev/null 2>&1
}

install_acme_sh() {
    if [ -x "${ACME_HOME}/acme.sh" ]; then log "acme.sh 已安装"; return 0; fi
    local email
    email="$(env_get "$ENV_FILE" ACME_EMAIL)"
    email="${email:-admin@example.com}"
    run env "HOME=$(dirname "$ACME_HOME")" bash -c "curl -fsSL https://get.acme.sh | sh -s email=${email}"
    [ "$APPLY" = 1 ] || return 0
    [ -x "${ACME_HOME}/acme.sh" ] || die "acme.sh 安装失败（${ACME_HOME}）"
}

acme_proxy_env() {
    local proxy
    proxy="$(env_get "$ENV_FILE" ACME_PROXY)"
    [ -n "$proxy" ] || return 0
    export http_proxy="$proxy" https_proxy="$proxy" HTTP_PROXY="$proxy" HTTPS_PROXY="$proxy"
    export no_proxy="" NO_PROXY=""
    log "ACME 走代理 ${proxy}"
}

# ---- ACME 凭据自检：不绑死变量名，按"可用组合"判定 ----
# GoDaddy 支持两种形式：PAT（GD_PAT）或旧版 Key/Secret 对（GD_Key+GD_Secret）。
gd_cred_form() {
    if [ -n "$(env_get "$ENV_FILE" GD_PAT)" ]; then
        printf 'pat'
        return 0
    fi
    if [ -n "$(env_get "$ENV_FILE" GD_Key)" ] && [ -n "$(env_get "$ENV_FILE" GD_Secret)" ]; then
        printf 'pair'
        return 0
    fi
    printf ''
}

# 缺凭据时输出需要补的变量名（齐全输出空）
acme_missing_creds() {
    case "$1" in
        dns_ali)
            if [ -z "$(env_get "$ENV_FILE" Ali_Key)" ] || [ -z "$(env_get "$ENV_FILE" Ali_Secret)" ]; then
                printf 'Ali_Key+Ali_Secret'
            fi
            ;;
        dns_gd|dns_gd_v3)
            if [ -z "$(gd_cred_form)" ]; then
                printf 'GD_PAT 或 GD_Key+GD_Secret'
            fi
            ;;
        *) printf '未知 dns_provider（%s）' "$1" ;;
    esac
}

export_acme_creds() {
    case "$1" in
        dns_ali)
            export Ali_Key
            export Ali_Secret
            Ali_Key="$(env_get "$ENV_FILE" Ali_Key)"
            Ali_Secret="$(env_get "$ENV_FILE" Ali_Secret)"
            ;;
        dns_gd|dns_gd_v3)
            case "$(gd_cred_form)" in
                pat)
                    export GD_PAT
                    GD_PAT="$(env_get "$ENV_FILE" GD_PAT)"
                    ;;
                pair)
                    export GD_Key GD_Secret
                    GD_Key="$(env_get "$ENV_FILE" GD_Key)"
                    GD_Secret="$(env_get "$ENV_FILE" GD_Secret)"
                    ;;
            esac
            ;;
    esac
}

check_acme_creds() {
    local domain role _origin _port provider missing failed=0
    while IFS=$'\t' read -r domain role _origin _port provider _profile; do
        missing="$(acme_missing_creds "$provider")"
        if [ -n "$missing" ]; then
            failed=1
            printf '  缺凭据  %-32s %s\n' "$domain" "$missing"
        fi
    done < <(topology_rows)
    if [ -z "$(env_get "$ENV_FILE" ACME_PROXY)" ]; then
        warn "ACME_PROXY 为空：若 DNS 厂商 API 需代理，签发/续期会失败"
    fi
    [ "$failed" -eq 0 ]
}

# 续期由 root cron 触发，没有交互环境；插件与 .env 必须放进 acme 家目录
sync_acme_assets() {
    run install -m 0644 "${SCRIPT_DIR}/acme_env.py" "${ACME_HOME}/edge-acme-env.py"
    run install -m 0755 "${SCRIPT_DIR}/dns_gd_v3.sh" "${ACME_HOME}/dns_gd_v3.sh"
    run ln -sfn "$ENV_FILE" "${ACME_HOME}/edge-gateway.env"
    log "续期资产就位：dns_gd_v3.sh / edge-acme-env.py / edge-gateway.env -> ${ENV_FILE}"
}

issue_cert() {
    local domain="$1" provider="$2" missing
    missing="$(acme_missing_creds "$provider")"
    if [ -n "$missing" ]; then
        if [ "$APPLY" = 1 ]; then
            die "${domain}: ${provider} 凭据缺失，需在 ${ENV_FILE} 填 ${missing}"
        fi
        warn "${domain}: 缺 ${provider} 凭据（${missing}），dry-run 继续打印计划"
        return 0
    fi
    export_acme_creds "$provider"
    if [ "$provider" = "dns_gd_v3" ]; then sync_acme_assets; fi

    local servers staging_args=()
    servers="$(env_get "$ENV_FILE" ACME_SERVERS)"
    servers="${servers:-zerossl letsencrypt}"
    if [ "$(env_get "$ENV_FILE" ACME_STAGING)" = "1" ]; then staging_args=(--staging); fi
    local email
    email="$(env_get "$ENV_FILE" ACME_EMAIL)"
    email="${email:-admin@example.com}"

    local server rc
    for server in $servers; do
        run "${ACME_HOME}/acme.sh" --register-account --server "$server" -m "$email"
        if [ "$APPLY" = 1 ]; then
            rc=0
            "${ACME_HOME}/acme.sh" --issue --dns "$provider" --dnssleep 120 \
                -d "$domain" --server "$server" --keylength ec-256 "${staging_args[@]}" || rc=$?
            case "$rc" in
                0|2) break ;;
                *) warn "[${server}] 签发 ${domain} 失败（rc=${rc}），换下一个 CA" ;;
            esac
        else
            printf '  $ %s --issue --dns %s -d %s --server %s --keylength ec-256 %s\n' \
                "${ACME_HOME}/acme.sh" "$provider" "$domain" "$server" "${staging_args[*]:-}"
            break
        fi
    done
}

install_cert_hook() {
    local domain="$1"
    run "${ACME_HOME}/acme.sh" --install-cert -d "$domain" --ecc \
        --key-file "${SSL_DIR}/${domain}.key" \
        --fullchain-file "${SSL_DIR}/${domain}.pem" \
        --reloadcmd "${RENEW_DIR}/renew-hook.sh ${domain}"
}

self_signed() {
    local domain="$1"
    run mkdir -p "$SSL_DIR"
    [ "$APPLY" = 1 ] || { printf '  $ 自签 %s（仅试装）\n' "$domain"; return 0; }
    mkdir -p "$SSL_DIR"
    openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 30 \
        -keyout "${SSL_DIR}/${domain}.key" -out "${SSL_DIR}/${domain}.pem" \
        -subj "/CN=${domain}" -addext "subjectAltName=DNS:${domain}" >/dev/null 2>&1
    chmod 600 "${SSL_DIR}/${domain}.key"
    log "自签占位证书：${domain}"
}

phase_acme() {
    head1 "证书（acme DNS-01）"
    ensure_internal_cert
    local domain role _origin _port provider
    if [ "$SELF_SIGNED" = 1 ]; then
        while IFS=$'\t' read -r domain role _origin _port provider _profile; do
            if cert_valid "$domain"; then
                log "证书有效，跳过：${domain}"
            else
                self_signed "$domain"
            fi
        done < <(topology_rows)
        return 0
    fi
    if [ "$SKIP_ACME" = 1 ]; then
        log "跳过证书签发"
        return 0
    fi
    if ! check_acme_creds; then
        if [ "$APPLY" = 1 ]; then
            die "凭据不全，签发/续期会失败；补齐 ${ENV_FILE} 后重跑（缺项见上）"
        fi
        warn "凭据不全：--apply 会中止，dry-run 继续打印计划"
    fi
    install_acme_sh
    acme_proxy_env
    sync_acme_assets
    while IFS=$'\t' read -r domain role _origin _port provider _profile; do
        if cert_valid "$domain"; then
            log "证书有效，跳过签发：${domain}"
            install_cert_hook "$domain"
            continue
        fi
        if [ "$SELF_SIGNED" = 1 ]; then
            self_signed "$domain"
            continue
        fi
        issue_cert "$domain" "$provider"
        install_cert_hook "$domain"
    done < <(topology_rows)
}

# ======================== 阶段：雷池 ========================
docker_compose() {
    ( cd "$SAFELINE_DIR" && docker compose --env-file .env -f compose.yaml -f compose.local.yaml "$@" )
}

ensure_safeline_network() {
    local prefix
    prefix="$(kv_get "${SAFELINE_DIR}/.env" SUBNET_PREFIX)"
    prefix="${prefix:-$EDGE_SAFELINE_SUBNET_PREFIX}"
    if docker network inspect safeline-ce >/dev/null 2>&1; then
        log "docker 网络 safeline-ce 已存在"
        return 0
    fi
    run docker network create safeline-ce \
        --driver bridge --subnet "${prefix}.0/24" --gateway "${prefix}.1" \
        --opt com.docker.network.bridge.name=safeline-ce
}

wait_mgt() {
    [ "$APPLY" = 1 ] || return 0
    local _
    for _ in $(seq 1 60); do
        if curl -sk --max-time 3 "${EDGE_MGT_ENDPOINT}/api/open/health" >/dev/null 2>&1; then
            log "雷池管理端已就绪"
            return 0
        fi
        sleep 2
    done
    die "雷池管理端 120s 内未就绪（${EDGE_MGT_ENDPOINT}/api/open/health）"
}

edgegw() {
    local -a args=(--state-dir "$STATE_DIR" --endpoint "$EDGE_MGT_ENDPOINT" \
        --ssl-dir "$SSL_DIR" --tls-dir "$TLS_DIR" \
        --topology "$TOPOLOGY_SRC" --local-env "$LOCAL_ENV")
    local script="${STATE_DIR}/edgegw.py"
    # dry-run / 新机器：状态目录里还没有部署副本时用仓库这份
    [ -f "$script" ] || script="${SCRIPT_DIR}/edgegw.py"
    if [ "$REFRESH_PIN" = 1 ]; then args+=(--refresh-pin); fi
    if [ "$APPLY" = 1 ]; then args+=(--apply); fi
    EDGE_TOPOLOGY="$TOPOLOGY_SRC" python3 "$script" "${args[@]}" "$@"
}

phase_safeline() {
    head1 "雷池 SafeLine"
    if [ "$SKIP_SAFELINE" = 1 ]; then
        log "跳过雷池阶段"
        return 0
    fi
    if ! command -v docker >/dev/null 2>&1; then
        if [ "$APPLY" = 1 ] && [ "$NO_COMPOSE" = 0 ]; then die "没有 docker，无法部署雷池"; fi
        warn "没有 docker，跳过 compose 部分"
    fi
    if [ "$NO_COMPOSE" = 0 ]; then
        ensure_safeline_network
        run docker_compose config -q
        run docker_compose up -d
        wait_mgt
    fi

    edgegw token
    if [ "$APPLY" = 1 ] && [ -n "$BACKUP_DIR" ]; then
        edgegw snapshot --out "${BACKUP_DIR}/safeline-before.json" || warn "快照失败（继续）"
    fi
    edgegw proxy
    edgegw sites
    edgegw certs
    if [ "$APPLY" = 1 ]; then edgegw verify; fi
}

# ======================== 阶段：切换 / 校验 ========================
probe_https() {
    local domain="$1" code
    # 走真实链路：127.0.0.1:80 -> stream 按 SNI 分流 -> 雷池 11443。
    # 雷池监听是 `ssl proxy_protocol`，PROXY 头由 stream 补；直接连 11443
    # 必须自己带 --haproxy-protocol，否则握手被拒（表现为 000）。
    code="$(curl -sk -o /dev/null --max-time 8 -w '%{http_code}' \
        --connect-to "${domain}:443:127.0.0.1:${EDGE_ENTRY_PORT}" "https://${domain}/" 2>/dev/null || true)"
    printf '%s' "${code:-000}"
}

probe_http() {
    local domain="$1" code _
    for _ in 1 2 3 4 5; do
        code="$(curl -s -o /dev/null --max-time 6 -w '%{http_code}' \
            -H "Host: ${domain}" "http://127.0.0.1:${EDGE_ENTRY_PORT}/" 2>/dev/null || true)"
        [ "${code:-000}" = "301" ] && break
        sleep 0.4
    done
    printf '%s' "${code:-000}"
}

# 校验续期链路：acme 家目录里必须有插件与凭据，且每个域名的续期通道与拓扑一致
verify_acme_state() {
    local failed=0 domain role _origin _port provider conf webroot
    local f
    for f in "${ACME_HOME}/edge-gateway.env" "${ACME_HOME}/dns_gd_v3.sh" "${ACME_HOME}/edge-acme-env.py"; do
        if [ -r "$f" ]; then
            log "续期资产 ${f} OK"
        else
            warn "续期资产缺失：${f}（cron 续期会失败）"
            failed=1
        fi
    done
    while IFS=$'\t' read -r domain role _origin _port provider _profile; do
        conf="${ACME_HOME}/${domain}_ecc/${domain}.conf"
        if [ ! -f "$conf" ]; then
            log "证书配置 ${domain} 尚未生成（首次签发后才有）"
            continue
        fi
        webroot="$(sed -n "s/^Le_Webroot='\(.*\)'.*/\1/p" "$conf")"
        if [ "$webroot" = "$provider" ]; then
            log "续期通道 ${domain} -> ${webroot} OK"
        else
            warn "续期通道 ${domain} -> ${webroot:-未知}（拓扑为 ${provider}）"
            failed=1
        fi
    done < <(topology_rows)
    local missing
    missing="$(acme_missing_creds dns_gd_v3)"
    if [ -n "$missing" ]; then
        warn "GoDaddy 凭据缺失（${missing}），tunnel.example.com 续期会失败"
        failed=1
    fi
    return "$failed"
}

phase_verify() {
    head1 "校验"
    local failures=0 domain role
    nginx_test || failures=$((failures + 1))

    while IFS=$'\t' read -r domain role _ _ _ _profile; do
        local http_code https_code
        http_code="$(probe_http "$domain")"
        if [ "$http_code" = "301" ]; then
            log "HTTP  ${domain} -> 301 OK"
        else
            warn "HTTP  ${domain} -> ${http_code}（期望 301）"
            failures=$((failures + 1))
        fi
        if [ "$role" != "direct" ] && [ "$SKIP_SAFELINE" = 0 ]; then
            https_code="$(probe_https "$domain")"
            case "$https_code" in
                000|400|421|502|504)
                    warn "HTTPS ${domain} -> ${https_code}（雷池未就绪或上游异常）"
                    failures=$((failures + 1)) ;;
                *)
                    log "HTTPS ${domain} -> ${https_code} OK" ;;
            esac
        fi
    done < <(topology_rows)

    if [ "$SKIP_SAFELINE" = 0 ]; then
        local unknown
        unknown="$(curl -sk -o /dev/null --max-time 5 -w '%{http_code}' \
            --connect-to "unknown.invalid:443:127.0.0.1:${EDGE_ENTRY_PORT}" "https://unknown.invalid/" 2>/dev/null || true)"
        if [ "${unknown:-000}" = "000" ]; then
            log "未知 SNI -> 断开（444）OK"
        else
            warn "未知 SNI -> ${unknown}（期望 000/444）"
            failures=$((failures + 1))
        fi
    fi

    if [ "$SKIP_SAFELINE" = 0 ] && [ "$FIXTURE" = 0 ]; then
        edgegw verify || failures=$((failures + 1))
    fi

    if [ "$SKIP_ACME" = 0 ] && [ "$SELF_SIGNED" = 0 ]; then
        verify_acme_state || failures=$((failures + 1))
    fi

    [ "$failures" -eq 0 ] || die "校验失败 ${failures} 项"
    log "校验通过"
}

# ======================== 阶段：归档旧迁移脚本 ========================
phase_archive() {
    local src="${STATE_DIR}/safeline/migration"
    local dst="${STATE_DIR}/archive/safeline-migration"
    if [ ! -d "$src" ]; then return 0; fi
    head1 "归档被取代的迁移脚本"
    if [ "$APPLY" = 1 ]; then
        mkdir -p "$dst"
        mv "${src}"/* "$dst"/ 2>/dev/null || true
        rmdir "$src" 2>/dev/null || true
        log "已移到 ${dst}（deploy_production.py 这套渲染已被适配层方案取代）"
    else
        log "[plan] 把 ${src} 里的一次性迁移脚本移到 ${dst}"
    fi
}

# ======================== 阶段：清理 ========================
phase_prune() {
    if [ "$PRUNE" = 0 ]; then
        return 0
    fi
    head1 "清理拓扑外的旧文件"
    local file base keep path
    for file in "${ROUTES_DIR}"/*.conf "${CONF_D}"/safeline-origins*.conf; do
        if [ ! -f "$file" ]; then continue; fi
        base="${file#"${EDGE_ROOT}"}"
        keep=0
        for path in "${DESIRED_ORDER[@]}"; do
            if [ "$path" = "$file" ]; then keep=1; break; fi
        done
        if [ "$keep" = 0 ]; then
            warn "拓扑外文件：${base}（--prune 会删除）"
            if [ "$APPLY" = 1 ]; then
                backup_one "$file"
                rm -f "$file"
            fi
        fi
    done
}

# ======================== 主流程 ========================
main() {
    need_root "$@"
    local mode_label="DRY-RUN（只看计划）"
    if [ "$APPLY" = 1 ]; then mode_label="APPLY（落盘）"; fi
    log "边缘网关安装器 v${VERSION}  模式=${mode_label}"
    log "根目录=${EDGE_ROOT:-/}  状态目录=${STATE_DIR}"

    if [ "$APPLY" = 1 ] && ! command -v python3 >/dev/null 2>&1; then
        die "需要 python3"
    fi

    local topo_label=""
    [ "${TOPOLOGY_LOCAL:-0}" = "1" ] && topo_label="（本地覆盖）"
    log "拓扑=${TOPOLOGY_SRC}${topo_label}  本地环境=${LOCAL_ENV}$([ -f "$LOCAL_ENV" ] || echo '（缺失，用示例值）')"
    validate_topology
    guard_topology

    collect_all

    if [ "$VERIFY_ONLY" = 1 ]; then
        phase_verify
        return 0
    fi

    if [ -n "$ONLY" ]; then
        case "$ONLY" in
            openresty)
                phase_deps; phase_build
                apply_desired
                nginx_test || die "nginx -t 失败"
                reload_svc
                ;;
            acme)
                apply_desired
                phase_acme
                ;;
            safeline) phase_safeline ;;
            renewal) apply_desired ;;
            switch)
                collect_switch
                apply_desired
                nginx_test || die "nginx -t 失败"
                reload_svc
                ;;
            verify) phase_verify ;;
            *) die "未知阶段: ${ONLY}" ;;
        esac
        return 0
    fi

    # 1) 依赖与二进制
    phase_deps
    phase_build

    # 2) 状态、基础配置、routes、适配层、unit
    head1 "写入配置（stream map 最后切换）"
    local switch_conf="${DESIRED_CONTENT[$NGINX_CONF]:-}"
    local defer_switch=0
    if [ -f "$NGINX_CONF" ] && [ -n "$switch_conf" ]; then
        defer_switch=1
        local -a keep=()
        local p
        for p in "${DESIRED_ORDER[@]}"; do
            if [ "$p" != "$NGINX_CONF" ]; then keep+=("$p"); fi
        done
        DESIRED_ORDER=("${keep[@]}")
    fi

    if [ "$APPLY" = 1 ]; then prepare_backup; fi
    apply_desired
    show_diffs

    phase_prune
    phase_archive

    # 3) 证书（必须先于首次启动：routes 引用证书文件）
    phase_acme

    if nginx_test; then
        if [ "$APPLY" = 1 ] && [ "${#CHANGED_FILES[@]}" -gt 0 ]; then
            reload_svc
        fi
    else
        if [ "$APPLY" = 1 ]; then rollback; fi
        die "nginx -t 失败"
    fi

    # 4) 雷池
    phase_safeline

    # 5) 切换 stream map（写入 nginx.conf 并重载）
    if [ "$defer_switch" = 1 ]; then
        head1 "切换 stream SNI 分流"
        unset "DESIRED_CONTENT[$NGINX_CONF]"
        want "$NGINX_CONF" 0644 "$switch_conf"
        apply_desired
        if ! nginx_test; then
            if [ "$APPLY" = 1 ]; then rollback; fi
            die "nginx -t 失败"
        fi
        reload_svc
    fi

    # 6) 续期
    if [ "$SKIP_RENEWAL" = 0 ] && [ "$APPLY" = 1 ]; then
        head1 "续期钩子与兜底 cron"
        log "已安装 ${CRON_DIR}/safeline-cert-sync（每天 04:17 --all）"
    fi

    # 7) 校验
    if [ "$APPLY" = 1 ]; then
        phase_verify
    else
        head1 "校验（dry-run 跳过；实跑用 --apply 或 --verify）"
    fi

    head1 "完成"
    if [ "$APPLY" = 1 ] && [ -n "$BACKUP_DIR" ]; then
        log "备份目录：${BACKUP_DIR}"
    fi
    if [ "${#CHANGED_FILES[@]}" -gt 0 ]; then
        log "本轮变更 ${#CHANGED_FILES[@]} 个文件："
        local path
        for path in "${CHANGED_FILES[@]}"; do printf '    %s\n' "${path#"${EDGE_ROOT}"}"; done
    else
        log "无文件变更（幂等）"
    fi
}

main "$@"
