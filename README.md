# edge-gateway

OpenResty 做入口与 SNI 分流，雷池 SafeLine 做 WAF，acme 做 DNS-01 证书，全部由一个脚本按 `topology.tsv` 渲染并落盘。默认 dry-run，只有 `--apply` 才改机器。

> **本文所有 IP、域名、端口都是示例值**（`example.com` 的子域，以及 `192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24` 这些文档保留网段），需要按自己的环境替换。真实值放本地覆盖文件 `topology.local.tsv` 和 `local.env`（均不入库），做法见「2. 示例值与本地覆盖」。

---

## 1. 现在的拓扑

```
公网 203.0.113.10:44300
        │  端口映射
        ▼
192.0.2.34:80   OpenResty stream（ssl_preread，按 SNI 分流，向下游发 PROXY protocol）
        ├── 明文 HTTP ──────────────► 127.0.0.1:8081   301 跳 HTTPS
        ├── TLS，命中已知 SNI ──────► 127.0.0.1:11443  雷池 SafeLine（WAF + 证书终结）
        └── TLS，其它 / 未知 SNI ───► 127.0.0.1:8443   兜底 vhost（未知一律 444）
```

| 域名 | 分流 | 雷池后面的去向 |
|---|---|---|
| `app-a.example.com` | SNI → 11443 | 容器 `app-a`：`198.51.100.5:9001` |
| `app-b.example.com` | SNI → 11443 | 容器 `app-b`：`198.51.100.3:9002` |
| `tunnel.example.com` | SNI → 11443 | 适配层 `192.0.2.34:18081` → `/tunnel/connect/`→9102，`/`→9101 |
| `files.example.com` | SNI → 11443 | 适配层 `192.0.2.34:18082` → `/kkfileview/`→9103，`/onlyoffice/`→9104，`/`→9105 |
| `panel.example.com` | SNI → 11443 | 适配层 `192.0.2.34:18083` → `9106` |
| `admin.example.com` | default → 8443 | 雷池管理端 `127.0.0.1:9443`（登录要 MFA） |

要点：

- **雷池站点的上游不能填 `127.0.0.1`**（管理端拒绝 special-use address）。容器类服务填容器 IP
  （脚本会按 `container:名称:端口` 自动解析，容器重建后重跑即可纠正）；本机进程类服务填 `192.0.2.34:端口`。
- **适配层**是为"一个域名下有多条路径、不同后端"准备的：含 WebSocket upgrade、3600s 超时、
  `proxy_buffering off`、`client_max_body_size 0`、以及只允许雷池与本机访问的白名单（其它来源直接 444），
  并把 `X-Forwarded-For` 里的真实客户端 IP 透传给后端。
- `8443` 上的六个 vhost 是**备用回源**（SNI 已指向 11443，平时不承载生产流量）；未知 Host/SNI 一律 444，
  不会把别人的证书或站点暴露给扫描器。
- 雷池版本 9.4.7、社区版（站点上限 10，现用 5），管理端只监听本机，对外只通过 `waf.` 域名。

---

## 2. 使用场景

**适合**

- **公网只映射一个端口**（这里是 `203.0.113.10:44300` → 本机 `80`），却要承载多个域名：靠 SNI 分流把不同域名送到不同站点，不用给每个域名开端口。
- **需要 TLS 终结 + WAF**：证书统一在雷池终结，注入/CC/扫描拦截在 WAF 做，业务后端只关心业务；管理端（`waf.`）走兜底 vhost，与业务域名分开。
- **后端只监听内网或回环**：`app-a`、`app-b` 是容器 IP，`tunnel`/`files`/`panel` 是 `192.0.2.34` 上的本地端口，都不直接暴露公网。
- **一个域名下有多条路径、不同上游**：`zfile` 的 `/kkfileview/`、`/onlyoffice/` 与根路径分给三个后端，由适配层承担，不污染 WAF 站点配置。
- **长连接与大文件**：适配层带 WebSocket upgrade、3600s 超时、`client_max_body_size 0`，适合设备 WS 长连接、离线包/固件下载这类场景。
- **证书要自动续期**：acme DNS-01 按域名选渠道（阿里云 / GoDaddy），续期钩子直接把新证书推进雷池，管理端不用手点。
- **机器要能重建**：拓扑写在 `topology.tsv` 里，换机或重装后一条命令回到线上状态。

**不适合**

- **只有一个后端、一个域名**：普通 nginx 反代更简单，这套多出 WAF、适配层、SNI 分流三层。
- **需要四层原样转发**（TCP/UDP 透传、非 HTTP 协议、端到端客户端证书校验）：这里的 TLS 在雷池终结，是七层代理，不是四层转发。
- **后端要求自己终结 TLS 或拿到原始 ClientHello**：同理，SNI 分流后流量会被 WAF 解开再回源。
- **多机高可用**：整套是**单机**部署（本机 stream + 本机雷池 + 本机后端），没有多副本与故障切换，机器挂了整体不可用。
- **站点很多**：社区版上限 10 个站点（当前 5 个），要扩容得换授权。
- **需要网关级的限流、灰度、鉴权**：用 API 网关更合适，这里只做入口 SNI 分流 + WAF。

## 3. 示例值与本地覆盖

仓库里只有示例拓扑，真实值放在两个**不入库**的文件里，安装脚本优先读它们：

| 文件 | 作用 | 从哪来 |
|---|---|---|
| `topology.local.tsv` | 真实域名 / 角色 / 上游 / 适配层端口 / DNS 厂商 / 模板名 | `cp topology.tsv topology.local.tsv` 后改 |
| `local.env` | 环境取值：公网 IP 与端口、本机内网 IP、雷池 TLS 端口、各后端地址 | `cp local.env.example local.env` 后改 |

读取优先级：`EDGE_TOPOLOGY` 环境变量 > `topology.local.tsv` > `topology.tsv`（示例）。
启动时脚本会打印实际用的拓扑与本地环境文件，并在缺失时提示"用示例值"。

安全闸：只要拓扑里还是 `*.example.com`，脚本**只允许 dry-run 看计划**；`--apply`、`--verify`、`--only acme` 会直接中止，
不会拿示例域名去签发证书或改动现网。

格式校验：脚本启动先校验拓扑（每行必须 6 个 TAB 分隔字段、role/域名/dns_provider 合法），坏行会带行号中止。
注意用真正的制表符写文件——shell heredoc 里的 `\t` 是字面反斜杠，会写成一行一个字段：

```bash
printf '%s\n' $'files.example.com\tadapter\t10.0.0.9:9105\t18082\tdns_ali\tzfile' >> topology.local.tsv
```

典型流程（新机器）：

```bash
cd /opt/edge-gateway
cp topology.tsv topology.local.tsv     # 填真实域名/上游/端口/DNS 厂商/模板名
cp local.env.example local.env         # 填公网 IP、内网 IP、各后端地址
vi topology.local.tsv local.env
sudo ./install-openresty.sh            # dry-run 看计划
```

---

## 4. 文件在哪

仓库（本目录）→ 服务器：

| 文件 | 作用 | 服务器落点 |
|---|---|---|
| `install-openresty.sh` | 唯一入口：dry-run / apply / 校验 / 回滚 | `/opt/edge-gateway/` |
| `edgegw.py` | 雷池 API 对账、token 准备、证书同步 | `/opt/edge-gateway/` |
| `topology.tsv` | **拓扑账本（示例值）**：域名 / 分流方式 / 上游 / 适配层端口 / DNS 厂商 / 模板名 | `/opt/edge-gateway/` |
| `local.env.example` | 环境取值骨架（公网地址、内网 IP、各后端地址） | 不直接落盘 |
| `templates/` | 所有配置模板（nginx、适配层、systemd、cron、雷池 compose…） | `/opt/edge-gateway/templates/` |
| `dns_gd_v3.sh`、`acme_env.py` | GoDaddy DNS 插件与凭据读取 | `/opt/edge-gateway/` 和 `/root/.acme.sh/` |
| `edge-gateway.env.example` | 凭据骨架（真实值只写服务器上的 `.env`） | 不直接落盘 |

不入库、只在服务器上维护（见「3. 示例值与本地覆盖」）：

```
/opt/edge-gateway/topology.local.tsv   # 真实域名/上游/DNS 厂商，覆盖 topology.tsv
/opt/edge-gateway/local.env            # 真实 IP/端口/后端地址，覆盖内置示例值
```

运行时/数据（脚本只在该建时建，不会覆盖）：

```
/opt/edge-gateway/.env                 # 600：DNS 凭据 + 雷池 API Token
/opt/edge-gateway/gateway.env          # 渲染参数快照
/opt/edge-gateway/safeline/            # 雷池 compose 与它自己的 .env（数据库密码等）
/opt/edge-gateway/safeline-renewal/    # 续期钩子 + 管理端证书指纹
/etc/openresty/ssl/                    # 六个域名的 pem/key
/etc/nginx/conf.d/                     # default.conf、三份适配层、routes/
/var/log/safeline-cert-sync.log        # 证书推进雷池的日志
```

---

## 5. 单命令重建

前提：服务器上已有 `/opt/edge-gateway/.env` 并填好凭据（见第 6 节）。

```bash
cd /opt/edge-gateway
sudo ./install-openresty.sh                 # 1) dry-run：只打印 create/update/unchanged 与 diff
sudo ./install-openresty.sh --apply         # 2) 落盘（先备份，nginx -t 失败自动回滚）
sudo ./install-openresty.sh --only verify   # 3) 回读校验：分流、证书、雷池站点、续期资产
```

`--only` 可以只跑一个阶段（单独使用时同样是 dry-run，要落盘加 `--apply`）：

| 阶段 | 管什么 |
|---|---|
| `openresty` | 依赖、OpenResty、systemd unit、`default.conf`、routes、三份适配层 |
| `acme` | acme.sh、按域名选 DNS 通道签发/安装证书、把续期资产铺进 `/root/.acme.sh` |
| `safeline` | 雷池 compose、API Token、全局代理、站点、证书、等候室 |
| `renewal` | 续期钩子、每天 04:17 的兜底 cron |
| `switch` | 最后一步：写入 `nginx.conf` 的 stream SNI 分流并 reload |
| `verify` | 只读校验（不改任何东西） |

常用开关：`--skip-deps`、`--skip-acme`、`--skip-safeline`、`--skip-renewal`、`--no-compose`；
`--prune` 会删掉拓扑里已不存在的旧 route/适配层文件（删前先备份），`--refresh-pin` 用于雷池管理端换证书后重新固定指纹。

整机 `--apply` 的顺序是"适配层 → 雷池 → 最后切 stream"，这样雷池没就绪时不会先把流量切过去。

---

## 6. 凭据与 API Token

`.env`（600，root）里有两类东西：

```ini
# 阿里云 DNS（example.com 的 5 个域名）
Ali_Key=
Ali_Secret=

# GoDaddy DNS（tunnel.example.com）—— 两种形式任选其一
GD_PAT=            # Personal Access Token
GD_Key=            # 或者旧版 Key/Secret 一对
GD_Secret=

ACME_EMAIL=admin@example.com
ACME_STAGING=0
ACME_SERVERS=zerossl letsencrypt
ACME_PROXY=        # GoDaddy 接口需要代理时填，例如 socks5h://127.0.0.1:7890

SAFELINE_API_TOKEN=   # 脚本自动维护，不要手填
```

- 脚本按"实际有值的那组"判定 GoDaddy 凭据，两种形式都能签、能续；缺凭据时 `--apply` 会直接中止并告诉你补哪个变量，不会写半套配置。
- 雷池 API Token 自动准备：`.env` 里有效就复用；没有就从雷池数据库读；数据库也没有才生成新的，并实测一次鉴权通过才写回 `.env`。
- 轮换（旧 Token 立即失效，其它调用方要同步改）：

```bash
sudo python3 /opt/edge-gateway/edgegw.py token --apply --rotate-token
```

- 边界：这个 Token 等价于**绕过 MFA 的雷池管理权限**（改站点、传证书、看日志），所以只落 600、只 root 可读，
  不进备份（备份只记哈希）、不从命令行传参、日志只打前 4 位。能读 Docker/数据库的人本来就等于 root，
  真正的泄漏风险在截图、抄进聊天、放进工单。

---

## 7. 等候室与 CC

雷池每个站点默认带**等候室**（`max_concurrent=5, max_waiting=0`）。并发一超就返回 465 等候页，
对 WebSocket 长连接是致命的：ESP32 节点一次握手被挡就掉线。

因此本仓库的期望值是"**所有站点等候室关闭**"。雷池 9.4.7 的 open API 不接受这个字段
（站点 PUT 会静默忽略），脚本的做法是：改库里 `mgt_website.wr_id=0` 与 `mgt_waiting_room.is_enabled=false`
→ 让雷池重新生成 tengine 配置 → **两处回读确认**（接口 `wr_id` 必须是 0，tengine 站点配置里不能还有等候室 location）。
任一处不对就报失败，不会出现"日志说成功、实际没变"。新建站点也会立刻走一遍这个流程。

CC（`cc_bot`）脚本只**展示**不动：`--only verify` 每个站点都会打印 `cc_bot=True/False`，要不要关由你决定。

看现状：

```bash
sudo /opt/edge-gateway/install-openresty.sh --only verify | grep waiting_room
```

---

## 8. 证书与续期

两条 DNS-01 通道，按拓扑里的 `dns_provider` 逐域名选择（示例里前五个域名用阿里云，`tunnel` 用 GoDaddy）：

- 阿里云 `dns_ali`：`Ali_Key`/`Ali_Secret`
- GoDaddy `dns_gd_v3`：`GD_PAT`，或旧版 `GD_Key`+`GD_Secret`（两种形式脚本都认）

续期链路：

```
acme.sh（/root/.acme.sh，自带 cron：每天 05/11/17/23 点各检查一次，到期前 30 天自动续）
   └─ install-cert --reloadcmd → /opt/edge-gateway/safeline-renewal/renew-hook.sh <域名>
        └─ 把 /etc/openresty/ssl 的新证书推进雷池对应站点（cert_id 不变，只换内容）
             └─ 日志：/var/log/safeline-cert-sync.log
/etc/cron.d/safeline-cert-sync   每天 04:17 兜底 renew-hook.sh --all（全量对账，防漏推）
```

cron 触发时没有交互环境，凭据只能从文件读：安装脚本会把 `.env` 软链到
`/root/.acme.sh/edge-gateway.env`，并把 `dns_gd_v3.sh`、`edge-acme-env.py` 放进同一目录。
**这条软链就是 GoDaddy 证书续期的唯一凭据来源**，别删。

手动验证一次：

```bash
sudo /root/.acme.sh/acme.sh --list                      # 看各域名下次续期时间
sudo /opt/edge-gateway/safeline-renewal/renew-hook.sh --check   # 只比对：本地证书 vs 雷池里的
sudo /opt/edge-gateway/safeline-renewal/renew-hook.sh --all     # 全量对账（一致则不动）
sudo /opt/edge-gateway/install-openresty.sh --only verify       # 连续期资产一起校验
```

强制重签一张（会换证书并自动推给雷池，选在低峰）：

```bash
sudo /root/.acme.sh/acme.sh --renew -d <域名> --ecc --force
```

---

## 9. 备份、回滚与清理

**备份**：每次 `--apply` 会建 `/var/backups/edge-gateway/<时间戳>/`，`files/` 下按绝对路径镜像改动前的文件，
另有一份雷池站点/代理的 JSON 快照。`nginx -t` 不过会自动整包回落并 reload。

**回滚**（整机或单个文件都行）：

```bash
sudo cp -a /var/backups/edge-gateway/<时间戳>/files/. /
sudo /usr/local/openresty/nginx/sbin/nginx -t && sudo systemctl reload openresty
```

线上只改了 `/etc` 和 `/opt/edge-gateway` 的代码，用上面的方式就能回到上一次 apply 之前。

**清理**：一次性产物可以删，但保留"最近一次 apply 前的备份"：

```bash
sudo du -sh /var/backups/edge-gateway/*/            # 回滚点，至少留最新一份
sudo rm -rf /var/backups/edge-gateway-deploy/*/     # 铺装备份，留最新一份即可
sudo rm -rf /opt/backups/safeline-*                 # 迁移期试切备份
```

`/var/log/safeline-cert-sync.log` 是在写的日志，别删；需要时按大小切分或清空内容即可。

---

## 10. 从开发机同步到服务器

```bash
cd <本仓库>
rsync -a --exclude .git ./ user@<服务器地址>:/tmp/edge-gateway-deploy/

# 服务器上（先备份再覆盖；数据与本地覆盖文件一律排除）
sudo bash -c 'ts=$(date +%Y%m%d-%H%M%S); b=/var/backups/edge-gateway-deploy/$ts; \
  install -d -m700 $b; cp -a /opt/edge-gateway/. $b/; \
  rsync -a --chown=root:root \
    --exclude /safeline --exclude /.env --exclude /safeline-renewal \
    --exclude /topology.local.tsv --exclude /local.env \
    /tmp/edge-gateway-deploy/ /opt/edge-gateway/; chmod 600 /opt/edge-gateway/.env'
```

`topology.local.tsv` 与 `local.env` 只在服务器上维护、不进仓库，所以上面必须排除——否则要么被示例值覆盖，
要么把真实值带进公网仓库。

`/opt/edge-gateway/safeline/`（雷池栈数据）、`.env`（凭据）、`safeline-renewal/`（root 所有的续期件）
永远不要被仓库覆盖——上面的 `--exclude` 就是干这个的。

---

## 11. 哪些只能在真机验证

仓库里没有容器试装环境了，下面这些必须上机器：

1. **acme 真实签发/续期**：DNS 通道、`ACME_PROXY` 出网、证书真的推进雷池（`renew-hook.sh --all` 退出码 0、日志里 `local==served`）。
2. **雷池本身**：compose 起栈、社区版站点上限、管理端登录 + MFA、WAF 实际拦截与放行。
3. **公网链路**：`203.0.113.10:44300 → 192.0.2.34:80` 的映射与云防火墙（域名对外要带 `:44300`）。
4. **systemd / cron 生命周期**：`openresty.service` 重载、`/etc/cron.d/safeline-cert-sync` 04:17 真触发。
5. **容器 IP 漂移**：`app-a`、`app-b` 上游是容器 IP，容器重建后 IP 会变，重跑 `--apply` 才会纠正。
6. **真实客户端 IP**：雷池用 `proxy_protocol`、适配层用 `X-Forwarded-For` 透传，需从真实公网 IP 验证。
7. **高并发下的等候室**：只有真流量才能确认 465 不再出现（WS 长连接不断）。

---

## 12. 常见故障

| 现象 | 先看什么 |
|---|---|
| HTTPS 打不开、`curl` 返回 000 | 别直接连 `11443`（它要求 PROXY protocol，直连必然失败）；从 `127.0.0.1:80` 走一遍；再看 `--only verify` |
| 未知域名能访问到别的站点 | 确认 `default.conf` 的 444 与 `nginx.conf` 的 stream map 没被改 |
| 某一站 502/504 | 雷池里该站上游是否指对了（容器 IP 是否变了），适配层对应后端端口是否在监听 |
| verify 报"缺少雷池 API Token" | `sudo python3 /opt/edge-gateway/edgegw.py token --apply`，再 `--only verify` |
| verify 报"等候室未关闭" | `sudo python3 /opt/edge-gateway/edgegw.py sites --apply`（会改库 + 重生成 + 回读确认） |
| 证书续了但雷池还是旧的 | `sudo /opt/edge-gateway/safeline-renewal/renew-hook.sh --check`，有漂移再 `--all` |
| apply 中途失败 | 看最后一行：`nginx -t` 失败已自动回滚，机器仍是改动前的状态 |
