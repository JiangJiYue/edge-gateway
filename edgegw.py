#!/usr/bin/env python3
"""edgegw.py —— 边缘网关 / 雷池 SafeLine 协作工具（仅用标准库）

默认 dry-run：只读、只打印计划。加 --apply 才写接口或写文件。

子命令
  token      准备雷池 API Token：优先复用（.env -> 数据库），缺失才生成；写 .env(600)
  proxy      对齐雷池全局代理（ip_source=proxy_protocol / ip_value=127.0.0.1 / xfp=$scheme）
  sites      按 topology.tsv 对齐雷池站点（缺则建、字段漂移才改，幂等）
  certs      把 /etc/openresty/ssl 的证书推进雷池（SHA256 相同则跳过）
  verify     只读校验站点 / 上游 / 证书 / 全局代理
  snapshot   把站点与全局代理 JSON 存到备份目录（改动前留证）

示例
  sudo python3 edgegw.py token --apply
  sudo python3 edgegw.py sites --apply
  sudo python3 edgegw.py certs --check
  sudo python3 edgegw.py certs --apply --domain files.example.com
"""

import argparse
import hashlib
import http.client
import json
import os
import pathlib
import re
import secrets
import ssl
import subprocess
import sys
import time

DEFAULT_ROOT = pathlib.Path("/")
DEFAULT_STATE_REL = pathlib.Path("opt/edge-gateway")
DEFAULT_SSL_REL = pathlib.Path("etc/openresty/ssl")
DEFAULT_TLS_REL = pathlib.Path("etc/openresty/tls")

SITE_API = "/api/open/site"
CERT_API = "/api/open/cert"
PROXY_API = "/api/open/global/proxy"
HEALTH_API = "/api/open/health"

WAF_ROLES = ("waf", "adapter")
PRIVATE_PREFIXES = ("10.", "172.", "192.168.")


# ============================ 基础工具 ============================

def log(msg):
    print(msg, flush=True)


def fail(msg):
    print("错误: " + msg, file=sys.stderr, flush=True)
    raise SystemExit(1)


def warn(msg):
    print("[!] " + msg, file=sys.stderr, flush=True)


def read_kv(path):
    """读 KEY=VALUE 文件；只做最小解析，不执行任何内容。"""
    values = {}
    if not path or not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
            value = value[1:-1]
        values[key.strip()] = value
    return values


def write_kv(path, updates, mode=0o600):
    """保留原有行与注释，只替换/追加指定键；原子写。"""
    path = pathlib.Path(path)
    original = path.read_text(encoding="utf-8") if path.is_file() else ""
    lines = original.splitlines()
    remaining = dict(updates)
    out = []
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key = stripped.split("=", 1)[0].strip()
            if key in remaining:
                out.append("%s=%s" % (key, remaining.pop(key)))
                continue
        out.append(line)
    if remaining:
        if out and out[-1].strip():
            out.append("")
        for key, value in remaining.items():
            out.append("%s=%s" % (key, value))
    content = "\n".join(out).rstrip("\n") + "\n"
    if content == original:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / (".%s.tmp.%d" % (path.name, os.getpid()))
    tmp.write_text(content, encoding="utf-8")
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    return True


def sha16(path):
    try:
        return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()[:16]
    except OSError:
        return None


def is_private(ip):
    return ip.startswith(PRIVATE_PREFIXES)


# ============================ 配置 ============================

class Config:
    def __init__(self, args):
        self.root = pathlib.Path(args.root).resolve() if args.root else DEFAULT_ROOT
        self.state = pathlib.Path(args.state_dir) if args.state_dir else self.root / DEFAULT_STATE_REL
        self.apply = bool(args.apply)
        self.endpoint = (args.endpoint or "").rstrip("/")
        self.pin_file = pathlib.Path(args.pin_file) if args.pin_file else self.state / "safeline-renewal" / "mgt-cert.sha256"
        self.ssl_dir = pathlib.Path(args.ssl_dir) if args.ssl_dir else self.root / DEFAULT_SSL_REL
        self.tls_dir = pathlib.Path(args.tls_dir) if args.tls_dir else self.root / DEFAULT_TLS_REL
        explicit = args.topology or os.environ.get("EDGE_TOPOLOGY") or ""
        if explicit:
            self.topology = pathlib.Path(explicit)
        else:
            # 本地覆盖必须优先于示例：安装脚本铺到 state 的 topology.tsv 是脱敏示例值，
            # 真实拓扑在 topology.local.tsv（acme 钩子、裸跑 edgegw 都不会传 --topology）
            here = pathlib.Path(__file__).resolve().parent
            self.topology = here / "topology.tsv"
            for candidate in (self.state / "topology.local.tsv", here / "topology.local.tsv",
                              self.state / "topology.tsv", here / "topology.tsv"):
                if candidate.is_file():
                    self.topology = candidate
                    break
        self.local_env = pathlib.Path(args.local_env) if getattr(args, "local_env", "") else None
        if self.local_env is None:
            candidate = self.state / "local.env"
            self.local_env = candidate if candidate.is_file() else None

        self.gateway = read_kv(self.state / "gateway.env")
        try:
            self.env = read_kv(self.state / ".env")
        except PermissionError:
            raise RuntimeError("没有权限读取 %s（600）：请用 sudo 运行" % (self.state / ".env"))
        self.lan = (os.environ.get("EDGE_LAN_IP") or self.gateway.get("EDGE_LAN_IP") or "192.0.2.34").strip()
        self.waf_port = (os.environ.get("EDGE_WAF_TLS_PORT")
                         or self.gateway.get("EDGE_WAF_TLS_PORT") or "11443").strip()
        if not self.endpoint:
            self.endpoint = (os.environ.get("EDGE_MGT_ENDPOINT")
                             or self.gateway.get("EDGE_MGT_ENDPOINT")
                             or "https://127.0.0.1:9443").rstrip("/")

        self.safeline_dir = pathlib.Path(self.env.get("SAFELINE_DIR") or (self.state / "safeline"))
        safeline_env = read_kv(self.safeline_dir / ".env")
        if safeline_env.get("SAFELINE_DIR"):
            self.safeline_dir = pathlib.Path(safeline_env["SAFELINE_DIR"])
        self.safeline_image_prefix = safeline_env.get("IMAGE_PREFIX", "chaitin")
        self.safeline_image_tag = safeline_env.get("IMAGE_TAG", "9.4.7")

    # ---- 拓扑 ----
    def sites(self):
        rows = []
        if not self.topology.is_file():
            fail("缺少拓扑文件 %s" % self.topology)
        header = None
        for line in self.topology.read_text(encoding="utf-8").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            cols = [c.strip() for c in line.split("\t")]
            if header is None:
                header = cols
                continue
            if len(cols) < 5:
                fail("拓扑行字段不足（需要 5 列）: %r" % line)
            row = dict(zip(header, cols))
            row["domain"] = row.get("domain", "").strip()
            row["role"] = row.get("role", "").strip()
            if not re.fullmatch(r"[a-z0-9.-]+", row["domain"] or ""):
                fail("拓扑里的域名不合法: %r" % row["domain"])
            if row["role"] not in ("waf", "adapter", "direct"):
                fail("%s 的 role 只能是 waf/adapter/direct" % row["domain"])
            rows.append(row)
        if not rows:
            fail("拓扑文件没有站点")
        return rows

    def waf_sites(self):
        return [row for row in self.sites() if row["role"] in WAF_ROLES]


# ============================ 雷池 API ============================

class SafeLine:
    def __init__(self, cfg, token):
        self.cfg = cfg
        self.token = (token or "").strip()
        if not self.token:
            fail("雷池 API Token 为空：用 sudo 运行 `python3 /opt/edge-gateway/edgegw.py token --apply` 补上")
        self.fingerprint = self._fingerprint()

    def _connect(self):
        parts = re.fullmatch(r"https://([^/:]+)(?::(\d+))?", self.cfg.endpoint)
        if not parts:
            fail("--endpoint 需要 https://host[:port]，当前是 %r" % self.cfg.endpoint)
        host, port = parts.group(1), int(parts.group(2) or 443)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(host, port, context=context, timeout=20)
        conn.connect()
        try:
            digest = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
        except (AttributeError, ValueError):
            digest = ""
        if digest and self.fingerprint and digest != self.fingerprint:
            conn.close()
            fail("雷池管理端证书指纹变化（%s... != %s...），"
                 "确认不是中间人后用 --refresh-pin 重新固定" % (digest[:12], self.fingerprint[:12]))
        return conn, digest

    def _fingerprint(self):
        if self.cfg.pin_file.is_file():
            return self.cfg.pin_file.read_text(encoding="ascii").strip().lower()
        return ""

    def learn_pin(self):
        if self.fingerprint:
            return
        conn, digest = self._connect()
        conn.close()
        if not digest:
            fail("无法读取雷池管理端证书")
        log("[plan] 固定雷池管理端证书指纹 %s" % digest)
        if self.cfg.apply:
            self.cfg.pin_file.parent.mkdir(parents=True, exist_ok=True)
            self.cfg.pin_file.write_text(digest + "\n", encoding="ascii")
            os.chmod(self.cfg.pin_file, 0o600)
            self.fingerprint = digest

    def request(self, method, path, payload=None):
        body = json.dumps(payload, ensure_ascii=False).encode() if payload is not None else None
        connection, _ = self._connect()
        try:
            connection.request(method, path, body,
                               {"X-SLCE-API-TOKEN": self.token,
                                "Content-Type": "application/json",
                                "Accept": "application/json"})
            response = connection.getresponse()
            raw = response.read(4 * 1024 * 1024)
            if response.status in (401, 403):
                raise PermissionError("雷池 API 鉴权失败（HTTP %d），Token 无效或已轮换" % response.status)
            try:
                parsed = json.loads(raw or b"{}")
            except ValueError:
                raise RuntimeError("雷池 API 返回非 JSON（HTTP %d）" % response.status)
            if not 200 <= response.status < 300 or parsed.get("err"):
                detail = str(parsed.get("msg") or parsed.get("err") or "")[:200]
                raise RuntimeError("雷池 API HTTP %d %s" % (response.status, detail))
            return parsed.get("data")
        finally:
            connection.close()

    def ping(self):
        self.request("GET", SITE_API + "?page=1&page_size=1")

    def sites(self):
        data = self.request("GET", SITE_API + "?page=1&page_size=900")
        if not isinstance(data, dict) or not isinstance(data.get("data"), list):
            raise RuntimeError("无法读取雷池站点列表")
        if data.get("total", 0) > len(data["data"]):
            raise RuntimeError("雷池站点列表超出单页读取范围")
        return data["data"]

    def site_detail(self, site_id):
        return self.request("GET", "%s/%s" % (SITE_API, site_id))

    def certs(self):
        data = self.request("GET", CERT_API + "?page=1&page_size=200")
        if not isinstance(data, dict) or not isinstance(data.get("nodes"), list):
            raise RuntimeError("无法读取雷池证书列表")
        return data["nodes"]

    def upload_cert(self, cert_id, crt, key):
        return self.request("POST", CERT_API,
                            {"id": cert_id, "type": 2, "manual": {"crt": crt, "key": key}})


# ============================ token ============================

def db_token(cfg):
    """从雷池数据库读现有 API Token（mgt_user.api_token）。"""
    sql = "select api_token from mgt_user where role=1 order by id limit 1"
    try:
        result = subprocess.run(["docker", "exec", "safeline-pg", "psql", "-U", "safeline-ce",
                                 "-d", "safeline-ce", "-tAc", sql],
                                capture_output=True, text=True, timeout=25)
    except (OSError, subprocess.SubprocessError) as error:
        warn("读取雷池数据库失败：%s" % error)
        return None
    if result.returncode:
        warn("读取雷池数据库失败：%s" % (result.stderr or "").strip()[:200])
        return None
    value = result.stdout.strip()
    return value or None


def db_set_token(cfg, token):
    sql = "update mgt_user set api_token='%s' where role=1" % token
    result = subprocess.run(["docker", "exec", "safeline-pg", "psql", "-U", "safeline-ce",
                             "-d", "safeline-ce", "-c", sql],
                            capture_output=True, text=True, timeout=25)
    if result.returncode:
        fail("写入雷池 API Token 失败：%s" % (result.stderr or "").strip()[:200])


def mask(token):
    return "%s…(%d)" % (token[:4], len(token)) if token else "-"


def cmd_token(cfg, args):
    env_token = (cfg.env.get("SAFELINE_API_TOKEN") or "").strip()
    chosen, source = None, None

    if env_token and not args.rotate_token:
        try:
            SafeLine(cfg, env_token).ping()
            chosen, source = env_token, ".env"
        except (OSError, RuntimeError, PermissionError, ValueError):
            warn(".env 里的 token 已失效，回退数据库")

    if not chosen and not args.rotate_token:
        candidate = db_token(cfg)
        if candidate:
            try:
                SafeLine(cfg, candidate).ping()
                chosen, source = candidate, "数据库"
            except (OSError, RuntimeError, PermissionError, ValueError):
                warn("数据库里的 token 也无法通过鉴权")

    if not chosen:
        candidate = secrets.token_hex(16)
        if not cfg.apply:
            log("[plan] 生成新 token（%s）并写入数据库与 .env(600)" % mask(candidate))
            return 0
        db_set_token(cfg, candidate)
        chosen, source = candidate, "新生成"

    log("token: 来源=%s 值=%s 状态=可用" % (source, mask(chosen)))
    if cfg.apply:
        changed = write_kv(cfg.state / ".env", {"SAFELINE_API_TOKEN": chosen}, mode=0o600)
        log("token: %s" % ("已写入 %s" % (cfg.state / ".env") if changed else ".env 已是最新"))
    else:
        log("[plan] 保持 .env 中 SAFELINE_API_TOKEN=%s" % mask(chosen))
    return 0


# ============================ 上游解析 ============================

def docker_ip(cfg, container, ctx=""):
    where = ("（%s）" % ctx) if ctx else ""
    try:
        result = subprocess.run(["docker", "inspect", "--type", "container", "--format",
                                 "{{json .NetworkSettings.Networks}}", container],
                                capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as error:
        fail("无法解析容器 %s%s 的地址：%s" % (container, where, error))
    if result.returncode:
        fail("无法解析容器 %s%s 的地址（容器不存在？）：%s"
             % (container, where, (result.stderr or "").strip()[:200]))
    networks = json.loads(result.stdout or "{}")
    candidates = []
    for name, info in networks.items():
        address = (info or {}).get("IPAddress") or ""
        if address and is_private(address):
            candidates.append((name, address))
    if not candidates:
        fail("容器 %s%s 没有可用的私网 IPv4（雷池不接受回环地址）" % (container, where))
    candidates.sort(key=lambda item: (not item[0].endswith("_default"), item[0] != "bridge", item[0]))
    return candidates[0][1]


def site_upstream(cfg, row):
    origin = row.get("origin", "")
    if row["role"] == "adapter":
        port = (row.get("adapter_port") or "").strip()
        if not port.isdigit():
            fail("%s 是 adapter 角色，adapter_port 必须是数字端口" % row["domain"])
        return "http://%s:%s" % (cfg.lan, port)
    m = re.fullmatch(r"container:([^:]+):(\d+)", origin)
    if m:
        ctx = "域名=%s origin=%s" % (row["domain"], origin)
        return "http://%s:%s" % (docker_ip(cfg, m.group(1), ctx), m.group(2))
    m = re.fullmatch(r"host:(\d+)", origin)
    if m:
        return "http://%s:%s" % (cfg.lan, m.group(1))
    m = re.fullmatch(r"(https?://[^/\s]+)", origin)
    if m:
        return m.group(1)
    fail("%s 的 origin 无法解析: %r" % (row["domain"], origin))


# ============================ 证书 ============================

def local_cert_files(cfg, domain):
    crt = cfg.ssl_dir / ("%s.pem" % domain)
    key = cfg.ssl_dir / ("%s.key" % domain)
    return crt, key


def served_cert_hash(cfg, cert_id):
    if not cert_id:
        return None
    path = cfg.safeline_dir / "resources" / "nginx" / "certs" / ("cert_%s.crt" % cert_id)
    return sha16(path)


def find_cert_id(api, domain):
    matches = [node["id"] for node in api.certs()
               if node.get("type") == 2 and node.get("domains") == [domain]]
    if len(matches) > 1:
        fail("%s 在雷池里有多张手工证书（%s），请先人工清理" % (domain, ",".join(map(str, matches))))
    return matches[0] if matches else 0


def sync_one_cert(cfg, api, domain, force=False, check_only=False):
    crt, key = local_cert_files(cfg, domain)
    if not crt.is_file() or not key.is_file():
        return ("missing", None, None)
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(crt, key)
    except (ssl.SSLError, OSError) as error:
        fail("%s 的本地证书不可用：%s" % (domain, error))
    cert_id = find_cert_id(api, domain)
    local = sha16(crt)
    served = served_cert_hash(cfg, cert_id)
    state = "ok" if (cert_id and local == served and not force) else "drift"
    if check_only or state == "ok":
        return (state, cert_id, local)
    if not cfg.apply:
        log("[plan] 上传 %s 证书到雷池（cert_id=%s）" % (domain, cert_id or "新建"))
        return ("upload", cert_id, local)
    returned = api.upload_cert(cert_id, crt.read_text(encoding="utf-8"), key.read_text(encoding="utf-8"))
    if not returned:
        fail("%s 证书上传失败（雷池未返回 cert_id）" % domain)
    returned = int(returned)
    # 雷池下发 tengine 是异步的，轮询到实际生效再返回
    for _ in range(20):
        if served_cert_hash(cfg, returned) == local:
            break
        time.sleep(0.5)
    else:
        warn("%s 证书已上传（cert_id=%s），但 tengine 尚未下发；随后用 verify 复查"
             % (domain, returned))
    return ("uploaded", returned, local)


# ============================ 站点 ============================

def desired_site(cfg, row, cert_id):
    # 注意：等候室不在这个 payload 里。open API 的站点 PUT/POST 会静默忽略 wr_id，
    # 等候室由 mgt_website.wr_id + mgt_waiting_room.is_enabled 控制，见 ensure_waiting_room_off
    return {
        "server_names": [row["domain"]],
        "ports": ["%s_ssl" % cfg.waf_port],
        "upstreams": [site_upstream(cfg, row)],
        "cert_id": cert_id,
        "type": 0,
        "comment": row["domain"],
    }


def db_exec(cfg, sql):
    try:
        result = subprocess.run(["docker", "exec", "safeline-pg", "psql", "-U", "safeline-ce",
                                 "-d", "safeline-ce", "-c", sql],
                                capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as error:
        fail("调用 docker/psql 失败：%s" % error)
    if result.returncode:
        fail("执行 SQL 失败：%s" % (result.stderr or "").strip()[:200])
    return result.stdout


def waiting_room_in_config(cfg, site_id):
    """tengine 站点配置里等候室 location 的条数；读不到返回 None。"""
    try:
        result = subprocess.run(["docker", "exec", "safeline-tengine", "grep", "-c", "api/waiting/ws",
                                 "/etc/nginx/sites-enabled/IF_backend_%d" % site_id],
                                capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode not in (0, 1):
        return None
    try:
        return int((result.stdout or "0").strip() or 0)
    except ValueError:
        return None


def ensure_waiting_room_off(cfg, api, site_id):
    """把站点等候室关掉并回读确认（雷池 9.4.7 的 open API 不暴露该字段，只能走库+重生成）。"""
    detail = api.site_detail(site_id)
    wr_id = int(detail.get("wr_id") or 0)
    if not wr_id:
        return
    if not cfg.apply:
        log("[plan] 关闭站点 %s 的等候室（wr_id=%s）：置 mgt_website.wr_id=0、"
            "mgt_waiting_room.is_enabled=false 后重生成 tengine" % (site_id, wr_id))
        return
    db_exec(cfg, "update mgt_waiting_room set is_enabled=false, updated_at=now() where id=%d" % wr_id)
    db_exec(cfg, "update mgt_website set wr_id=0, updated_at=now() where id=%d" % site_id)
    try:
        regen = subprocess.run(["docker", "exec", "safeline-mgt", "/app/mgt", "gen-tengine-website"],
                               capture_output=True, text=True, timeout=180)
    except (OSError, subprocess.SubprocessError) as error:
        fail("重新生成 tengine 配置失败：%s" % error)
    if regen.returncode:
        fail("重新生成 tengine 配置失败：%s" % (regen.stderr or regen.stdout).strip()[:200])
    back = api.site_detail(site_id)
    if int(back.get("wr_id") or 0):
        fail("等候室关闭未生效：站点 %s 的 wr_id 仍为 %s" % (site_id, back.get("wr_id")))
    left = waiting_room_in_config(cfg, site_id)
    if left is None:
        warn("读不到 tengine 配置，跳过运行时二次确认（站点 %s）" % site_id)
    elif left:
        fail("等候室关闭未生效：tengine 配置里仍有 %d 处等候室 location（站点 %s）" % (left, site_id))
    log("sites: 已关闭站点 %s 的等候室（wr_id %s -> 0，已回读确认）" % (site_id, wr_id))


def ensure_sites(cfg, api):
    rows = cfg.waf_sites()
    current = api.sites()
    problems = []
    for row in rows:
        domain = row["domain"]
        crt, key = local_cert_files(cfg, domain)
        if not crt.is_file() or not key.is_file():
            problems.append("%s 缺少本地证书 %s（先跑 acme 阶段）" % (domain, crt))
            continue
        cert_state, cert_id, _ = sync_one_cert(cfg, api, domain)
        if not cert_id:
            problems.append("%s 证书未就绪（%s），先跑证书阶段" % (domain, cert_state))
            continue

        desired = desired_site(cfg, row, cert_id)
        existing = [item for item in current if domain in item.get("server_names", [])]
        if not existing:
            if cfg.apply:
                new_id = api.request("POST", SITE_API, desired)
                log("sites: 新建 %s -> %s" % (domain, desired["upstreams"][0]))
                if not new_id:
                    fail("新建站点 %s 未返回 id" % domain)
                ensure_waiting_room_off(cfg, api, int(new_id))
            else:
                log("[plan] 新建站点 %s -> %s (cert_id=%s)，并关闭等候室"
                    % (domain, desired["upstreams"][0], cert_id))
            continue
        if len(existing) > 1:
            fail("%s 在雷池有多条站点记录，请先人工清理" % domain)
        site = existing[0]
        drift = (set(site.get("server_names", [])) != {domain}
                 or set(site.get("ports", [])) != set(desired["ports"])
                 or list(site.get("upstreams", [])) != desired["upstreams"]
                 or int(site.get("cert_id") or 0) != int(cert_id or 0))
        if drift:
            payload = dict(desired)
            payload["id"] = site["id"]
            if cfg.apply:
                api.request("PUT", SITE_API, payload)
                log("sites: 更新 %s -> %s (cert_id=%s)"
                    % (domain, payload["upstreams"][0], cert_id))
            else:
                log("[plan] 更新站点 %s: %s -> %s, cert_id %s -> %s"
                    % (domain, site.get("upstreams"), payload["upstreams"],
                       site.get("cert_id"), cert_id))
        ensure_waiting_room_off(cfg, api, site["id"])
        if not drift and not int(api.site_detail(site["id"]).get("wr_id") or 0):
            log("sites: %s 已一致（%s，等候室关闭）" % (domain, desired["upstreams"][0]))
    if problems:
        for item in problems:
            warn(item)
        return 1
    return 0


def cmd_sites(cfg, args):
    token = require_token(cfg)
    if token is None:
        plan_sites_offline(cfg)
        return 0
    api = SafeLine(cfg, token)
    api.learn_pin()
    return ensure_sites(cfg, api)


def cmd_certs(cfg, args):
    rows = [row for row in cfg.waf_sites() if not args.domain or row["domain"] == args.domain]
    if args.domain and not rows:
        rows = [row for row in cfg.sites() if row["domain"] == args.domain]
        if not rows:
            fail("%s 不在拓扑 %s 里" % (args.domain, cfg.topology))
        log("certs: %s 是 direct 站点，证书由 OpenResty 直接使用，无需推进雷池" % args.domain)
        return 0
    token = require_token(cfg)
    if token is None:
        for row in rows:
            log("[plan] 同步 %s 的证书到雷池（需要 API Token）" % row["domain"])
        return 0
    api = SafeLine(cfg, token)
    api.learn_pin()
    rc = 0
    for row in rows:
        domain = row["domain"]
        state, cert_id, local = sync_one_cert(cfg, api, domain, force=args.force,
                                              check_only=args.check)
        if state == "missing":
            warn("%s 没有本地证书（%s）" % (domain, local_cert_files(cfg, domain)[0]))
            rc = 1
            continue
        served = served_cert_hash(cfg, cert_id)
        log("%s %-30s cert_id=%s local=%s served=%s %s"
            % ("[check]" if args.check else "[cert]",
               domain, cert_id or "-", local or "-", served or "-",
               {"ok": "OK", "drift": "DRIFT", "upload": "待上传",
                "uploaded": "已上传"}[state]))
        if state == "drift" and args.check:
            rc = 1
    return rc


# ============================ 全局代理 ============================

PROXY_WANT = {
    "ip_source": "proxy_protocol",
    "ip_value": "127.0.0.1",
    "xfp": "$scheme",
}


def cmd_proxy(cfg, args):
    token = require_token(cfg)
    if token is None:
        log("[plan] 对齐雷池全局代理: ip_source=proxy_protocol, ip_value=127.0.0.1, xfp=$scheme")
        return 0
    api = SafeLine(cfg, token)
    api.learn_pin()
    current = api.request("GET", PROXY_API) or {}
    updates, drift = {}, []
    for key, want in PROXY_WANT.items():
        entry = current.get(key) or {}
        have = entry.get("value")
        if have != want or not entry.get("global"):
            drift.append("%s: %r -> %r" % (key, have, want))
            updates[key] = {"value": want, "global": True}
    if not updates:
        log("proxy: 全局代理已一致（真实客户端 IP 由 proxy_protocol 透传）")
        return 0
    if cfg.apply:
        api.request("PUT", PROXY_API, updates)
        log("proxy: 已更新 %s" % "; ".join(drift))
        return 0
    log("[plan] 更新雷池全局代理: %s" % "; ".join(drift))
    return 0


# ============================ 校验 / 快照 ============================

def require_token(cfg, required=None):
    token = (cfg.env.get("SAFELINE_API_TOKEN") or "").strip()
    if token:
        return token
    if required is None:
        required = cfg.apply
    if required:
        fail("缺少雷池 API Token：先跑 `edgegw.py token --apply`（或安装脚本的 safeline 阶段）")
    warn("缺少雷池 API Token，dry-run 只打印拓扑计划")
    return None


def plan_sites_offline(cfg):
    for row in cfg.waf_sites():
        try:
            upstream = site_upstream(cfg, row)
        except SystemExit:
            upstream = "（无法解析，需要 docker）"
        log("[plan] %s -> %s（雷池 API 不可用，仅打印拓扑）" % (row["domain"], upstream))


def cmd_verify(cfg, args):
    # 校验必须走 API：没有 token 就直接给结论，别让它带着 None 去连
    api = SafeLine(cfg, require_token(cfg, required=True))
    problems = []
    sites = api.sites()
    for row in cfg.waf_sites():
        domain = row["domain"]
        expected = site_upstream(cfg, row)
        matches = [item for item in sites if item.get("server_names") == [domain]]
        if len(matches) != 1:
            problems.append("%s 在雷池有 %d 条站点记录（期望 1）" % (domain, len(matches)))
            continue
        site = matches[0]
        detail = api.site_detail(site["id"])
        if detail.get("upstreams") != [expected]:
            problems.append("%s 上游 %s != %s" % (domain, detail.get("upstreams"), [expected]))
        if detail.get("ports") != ["%s_ssl" % cfg.waf_port]:
            problems.append("%s 监听端口 %s 不符" % (domain, detail.get("ports")))
        cert_id = int(detail.get("cert_id") or 0)
        if not cert_id:
            problems.append("%s 没有绑定证书" % domain)
            continue
        local, served = sha16(local_cert_files(cfg, domain)[0]), served_cert_hash(cfg, cert_id)
        if local != served:
            problems.append("%s 雷池证书与本地不一致（%s != %s）" % (domain, served, local))
        if not detail.get("is_enabled", True):
            problems.append("%s 在雷池里未启用" % domain)
        wr_id = int(detail.get("wr_id") or 0)
        if wr_id:
            problems.append("%s 的等候室未关闭（wr_id=%s），并发超限会返回 465 等候页" % (domain, wr_id))
        left = waiting_room_in_config(cfg, site["id"])
        if left:
            problems.append("%s 的 tengine 配置里仍有 %d 处等候室 location" % (domain, left))
        log("verify: %-30s site=%s upstream=%s cert=%s waiting_room=%s tengine=%s cc_bot=%s"
            % (domain, site["id"], expected, cert_id if local == served else "DRIFT",
               "off" if not wr_id else "on(wr_id=%s)" % wr_id,
               "clean" if left == 0 else ("unknown" if left is None else "%d处" % left),
               detail.get("cc_bot")))

    proxy = api.request("GET", PROXY_API) or {}
    for key, want in PROXY_WANT.items():
        entry = proxy.get(key) or {}
        if entry.get("value") != want or not entry.get("global"):
            problems.append("全局代理 %s 期望 %r，实际 %r" % (key, want, entry.get("value")))

    for item in problems:
        warn(item)
    return 1 if problems else 0


def cmd_snapshot(cfg, args):
    api = SafeLine(cfg, require_token(cfg))
    api.learn_pin()
    data = {"sites": api.sites(), "proxy": api.request("GET", PROXY_API)}
    if not args.out:
        json.dump(data, sys.stdout, ensure_ascii=False, indent=1)
        return 0
    target = pathlib.Path(args.out)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    os.chmod(target, 0o600)
    log("snapshot: 已写入 %s" % target)
    return 0


# ============================ 入口 ============================

def build_parser():
    default_root = os.environ.get("EDGE_ROOT") or ""
    default_state = os.environ.get("EDGE_STATE_DIR") or ""
    parser = argparse.ArgumentParser(description="边缘网关 / 雷池协作工具（默认 dry-run）")
    parser.add_argument("--root", default=default_root, help="部署根目录前缀（容器试装用）")
    parser.add_argument("--state-dir", default=default_state, help="状态目录，默认 <root>/opt/edge-gateway")
    parser.add_argument("--topology", default="", help="拓扑文件；优先级 EDGE_TOPOLOGY > topology.local.tsv > topology.tsv")
    parser.add_argument("--local-env", default="", help="本地环境取值文件（local.env），仅用于日志标识")
    parser.add_argument("--endpoint", default=os.environ.get("EDGE_MGT_ENDPOINT", ""),
                        help="雷池管理端，默认 https://127.0.0.1:9443")
    parser.add_argument("--pin-file", default="", help="雷池管理端证书指纹文件")
    parser.add_argument("--ssl-dir", default="", help="acme 证书目录，默认 <root>/etc/openresty/ssl")
    parser.add_argument("--tls-dir", default="", help="内部证书目录，默认 <root>/etc/openresty/tls")
    parser.add_argument("--apply", action="store_true", help="真正落盘/调用写接口（默认只打印计划）")
    parser.add_argument("--refresh-pin", action="store_true", help="重新固定雷池管理端证书指纹")

    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("token", help="准备雷池 API Token")
    p.add_argument("--rotate-token", action="store_true", help="强制生成新 token（旧 token 立即失效）")
    sub.add_parser("proxy", help="对齐雷池全局代理")
    sub.add_parser("sites", help="对齐雷池站点")
    p = sub.add_parser("certs", help="同步证书到雷池")
    p.add_argument("--domain", default="", help="只处理一个域名")
    p.add_argument("--check", action="store_true", help="只比对不写入（有漂移返回 1）")
    p.add_argument("--force", action="store_true", help="即使一致也重传")
    p = sub.add_parser("sync-cert", help="renew-hook.sh 用：等价于 certs")
    p.add_argument("--all", action="store_true", help="全部站点（默认）")
    p.add_argument("--domain", default="", help="只处理一个域名")
    p.add_argument("--check", action="store_true")
    p.add_argument("--force", action="store_true")
    sub.add_parser("verify", help="只读校验")
    p = sub.add_parser("snapshot", help="导出站点/代理 JSON 快照")
    p.add_argument("--out", default="", help="输出文件（默认 stdout）")
    return parser


def main(argv):
    # 允许把全局开关写在子命令后面（edgegw.py sites --apply）
    for flag in ("--apply", "--refresh-pin"):
        if flag in argv:
            argv = [flag] + [item for item in argv if item != flag]
    args = build_parser().parse_args(argv)
    cfg = Config(args)
    if args.command in ("sites", "certs", "sync-cert", "verify"):
        log("[i] 拓扑=%s%s" % (cfg.topology, ("  本地环境=%s" % cfg.local_env) if cfg.local_env else ""))
    if args.refresh_pin and args.apply:
        cfg.pin_file.unlink(missing_ok=True)
    handlers = {
        "token": cmd_token,
        "proxy": cmd_proxy,
        "sites": cmd_sites,
        "certs": cmd_certs,
        "sync-cert": cmd_certs,
        "verify": cmd_verify,
        "snapshot": cmd_snapshot,
    }
    try:
        return handlers[args.command](cfg, args)
    except PermissionError as error:
        fail(str(error))
    except (OSError, RuntimeError, ValueError) as error:
        fail(str(error))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
