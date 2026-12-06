# ippeek

[English](README.md) | **简体中文**

`ippeek` 是基于现代 **C++20** 实现的超轻量 IP 查询服务端与**主动上报（Active Reporter）**引擎。在零重型第三方依赖的前提下，单一代码库即可覆盖云主机、家庭旁路由、Proxmox LXC 容器与资源受限 Linux 设备。

---

## 核心特性

- **单一零重型依赖架构**：JSON、TOML、HTTP/1.1 Server & Client、可绑网卡非阻塞 UDP DNS、FIPS 180-4 SHA-256 / RFC 2104 HMAC-SHA256 全部零依赖原生实现。
  - **无 TLS 极简构建（`MinSizeRel` + `IPPEEK_ENABLE_TLS=OFF`）**：仅依赖系统 `libc`/`libstdc++`，未经 UPX 压缩的完整可执行文件体积仅 **447 KB**（Alpine 全静态 UPX 版仅 **389 KB**）。
  - **OpenSSL TLS 构建（`IPPEEK_ENABLE_TLS=ON`，默认自动检测）**：支持原生 HTTPS 外部探测与 HTTPS 主动上报（严格 `SSL_VERIFY_PEER` + SNI + Hostname 校验）。
- **Linux 原生异步引擎**：
  - HTTP 服务端采用单线程 `epoll` 非阻塞 Reactor + 有界无环三层线程池（`http_pool` → `resolver_pool` → `probe_pool`），从架构层面杜绝同池嵌套死锁。
  - 网卡与路由采集优先走 Linux `NETLINK_ROUTE`（`RTM_GETLINK`/`RTM_GETADDR`/`RTM_GETROUTE`），一次获取完整 32 位 `IFA_FLAGS`（过滤 `DEPRECATED`/`TENTATIVE`/`DADFAILED`，稳定地址优先于临时隐私地址）及默认路由出接口标记；受限环境自动降级为 `getifaddrs()` + `/proc/net/if_inet6`。
- **智能选址与严格防泄漏**：
  - 完整覆盖 IANA IPv4/IPv6 保留段过滤（含 `0.0.0.0/8`、CGNAT `100.64.0.0/10`、NAT64、6to4、ULA、Site-Local、`3fff::/20` 等）。
  - 跨网卡全局多维选优，杜绝低价值链路本地地址压过其他网卡有效单播地址的倒挂问题。
  - 指定网卡外部探测时，对 **TCP 连接与 UDP DNS 查询** 同时施加 `SO_BINDTODEVICE` + `bind(local_ip)`；若缺少 `CAP_NET_RAW` 且网卡无可用本地 IP，立即返回 `no_routable_address` 短路中止，绝不泄漏至默认路由。
  - 探测引擎内置 Singleflight 并发合并、LRU + TTL 缓存、Netlink 变更主动失效以及源健康退避排序。
- **RESTful `/api/v1/*` API + 快捷 `/ip` 路由**：
  - 三通道多 Token 常量时间鉴权：`Authorization: Bearer`、`X-API-Key` 与可选 Query `?token=`。
  - 双安全响应模式：默认开启 `stealth_mode = true`（不合规请求全路径 **444 静默 0 字节断连**），可切换为标准 RESTful 错误响应模式。
  - 受信任反代 CIDR 白名单（`trusted_proxies` 默认启用并限制为回环网段 `127.0.0.0/8` 与 `::1/128`，原生提取 `CF-Connecting-IP`、`True-Client-IP`、`X-Forwarded-For` 自右向左最右非受信任跳、`X-Real-IP` 及 RFC 7239 `Forwarded`，本机 `cloudflared` / Nginx / Caddy 开箱即用，外网直连防伪造）、双层并发连接限流、应用层单 IP QPS 令牌桶限流与 `refresh=1` 冷却防击穿。
- **内置主动上报引擎（`server` / `agent` / `hybrid` 三模式）**：
  - `agent` 纯上报模式不监听任何入站端口，入站攻击面归零，专为 CGNAT / 家宽内网 / 禁入站主机设计。
  - Linux Netlink 实时变更监听（滑动窗口去抖）+ 周期变更巡检 + 周期心跳保活。
  - 多目标 HTTP/HTTPS JSON Webhook 推送，支持 Bearer、自定义 Header、**HMAC-SHA256 防重放签名**、指定上报出站网卡（`egress_iface`）、指数退避+抖动重试与 **Latest-Wins** 状态合并。
  - 支持 TOML 配置文件与 `SIGHUP` 无停机热重载（实时轮换 Token、调整限流、变更探测源与上报目标）。

---

## 快速构建与测试

依赖环境：`g++ >= 11`（或 `clang++ >= 15`）、`cmake >= 3.20`、`ninja`（或 `make`）、可选 `libssl-dev`（OpenSSL 3）。

```bash
# 1. 标准 Release（带 OpenSSL TLS）构建并运行全部 6 大测试套件
make test

# 2. 纯零外部依赖极简构建（无 OpenSSL，~447 KB）并运行测试
make test-notls

# 3. ASan + UBSan 内存安全与未定义行为深度审计
make test-asan

# 4. 一键运行全部三个矩阵
make test-all
```

查看版本与 TLS 特性：

```bash
./build-release/ippeek -version
# ippeek 2.0.0-cpp (tls=enabled)
```

---

## 运行模式与配置

配置加载优先级：**内置默认 < TOML 文件（`-config` / `IPPEEK_CONFIG`） < 环境变量（`IPPEEK_*`） < CLI 参数**。

完整配置模板见 [config.example.toml](config.example.toml)。

### 1. Server 模式（被动查询服务）

```bash
./build-release/ippeek -listen 127.0.0.1:8080 -token "NEW_SECRET,OLD_SECRET"
```

- **Cloudflare Tunnel / 反向代理客户端来源 IP**：默认 `trust_proxy = true` 且 `trusted_proxies = ["127.0.0.0/8", "::1/128"]`。当 `cloudflared`、Nginx 或 Caddy 部署在本机回环转发至 `ippeek` 时，无需额外配置即可正确显示真实访客 `client_ip`（优先取 `CF-Connecting-IP`）；若代理运行在 Docker/内网容器（如 `172.16.0.0/12`），可通过 `-trusted-proxies "127.0.0.0/8,::1/128,172.16.0.0/12"` 或 `IPPEEK_TRUSTED_PROXIES` 指定受信任代理网段。

### 2. Agent 模式（零入站端口纯主动上报）

无需配置 `-token` 或监听端口，一条命令即可启动：

```bash
./build-release/ippeek \
  -mode agent \
  -node-id home-router-01 \
  -report-url "https://collector.example.com/api/ip-report" \
  -report-token "COLLECTOR_BEARER" \
  -report-hmac-secret "HMAC_SECRET" \
  -report-interval 60s
```

### 3. Hybrid 模式（查询服务 + 多目标上报 + SIGHUP 热重载）

```bash
./build-release/ippeek -config ./config.example.toml

# 修改配置（例如轮换 Token 或增删上报目标）后无停机重载：
kill -HUP <pid>
```

---

## API 概览

| 端点 | 方法 | 默认格式 | 说明 |
| :--- | :--- | :--- | :--- |
| `/api/v1/ip` | `GET`, `HEAD` | JSON（支持 `format=text` / `Accept: text/plain`） | 完整双栈 IP 与网卡信息查询，支持 `v`, `iface`, `source`, `refresh`, `format` |
| `/api/v1/ip/v4` | `GET`, `HEAD` | `text/plain` 裸 IP（支持 `format=json` / `Accept: application/json`） | IPv4 快捷端点（无尾换行；无可用 IP 返回 `503`） |
| `/api/v1/ip/v6` | `GET`, `HEAD` | `text/plain` 裸 IP（支持 `format=json` / `Accept: application/json`） | IPv6 快捷端点 |
| `/api/v1/interfaces` | `GET`, `HEAD` | JSON | 本机网卡详情（含 `scope`、`flags`、`default_route_v4/v6`、`mac`、`include_loopback`） |
| `/api/v1/status` | `GET`, `HEAD` | JSON | 运行模式、运行时长、探测缓存指标/各源健康度、各上报目标状态快照 |
| `/api/v1/health` | `GET`, `HEAD` | JSON | 存活探针（默认需鉴权；设 `server.public_health = true` 可免密访问） |
| `/api/v1/report/trigger` | `POST` | JSON | 手动立即触发一次主动上报（可选 `?target=<name>`；`server` 模式返回 `409`） |
| `/ip` | `GET`, `HEAD` | 简洁兼容协议 | 简洁 `/ip` 路由并支持 Header 鉴权（可用 `enable_legacy_route = false` 关闭） |

调用示例：

```bash
# Bearer 鉴权获取完整 v1 JSON
curl -H "Authorization: Bearer YOUR_SECRET" "http://127.0.0.1:8080/api/v1/ip"

# X-API-Key 鉴权获取纯文本 IPv4
curl -H "X-API-Key: YOUR_SECRET" "http://127.0.0.1:8080/api/v1/ip/v4"

# 查看探测缓存与主动上报实时状态
curl -H "Authorization: Bearer YOUR_SECRET" "http://127.0.0.1:8080/api/v1/status"

# 手动触发一次立即上报
curl -X POST -H "Authorization: Bearer YOUR_SECRET" "http://127.0.0.1:8080/api/v1/report/trigger"

# 旧版兼容路由
curl "http://127.0.0.1:8080/ip?token=YOUR_SECRET&v=4"
```

---

## 主动上报 Webhook 协议与验签

上报请求携带以下 HTTP 头：

- `Content-Type: application/json; charset=utf-8`
- `X-IPPeek-Event`: `startup` | `change` | `heartbeat` | `manual`
- `X-IPPeek-Seq`: 目标维度单调递增序号（便于接收端幂等去重）
- `Authorization: Bearer <auth_bearer>`（配置时附加）
- 若配置 `hmac_secret`，额外携带防重放签名头：
  - `X-IPPeek-Timestamp`: Unix 秒级时间戳
  - `X-IPPeek-Nonce`: 16 字节随机 Hex
  - `X-IPPeek-Signature`: `sha256=<hex(HMAC-SHA256(hmac_secret, "<timestamp>.<nonce>.<body>"))>`

Python 接收端验签参考：

```python
import hashlib, hmac

signing_input = f"{headers['X-IPPeek-Timestamp']}.{headers['X-IPPeek-Nonce']}.{raw_body}".encode()
expected = "sha256=" + hmac.new(secret.encode(), signing_input, hashlib.sha256).hexdigest()
assert hmac.compare_digest(headers["X-IPPeek-Signature"], expected)
```

---

## 部署

### Debian / Ubuntu 一键交互式安装、更新与卸载（推荐，兼容非特权 Proxmox LXC）

自动识别架构（`amd64`/`arm64`/`armv7`/`riscv64`）、补齐 `curl`/`ca-certificates` 依赖、下载全静态二进制并校验 SHA256；交互式引导配置运行模式、监听地址（默认 `127.0.0.1:8080`）、Token（默认自动生成）与变体（默认 `tls`），直接回车即可全部采用默认值：

```bash
# 交互式安装（直接回车使用默认值；加 -y 可静默使用默认值安装）
curl -fsSL https://raw.githubusercontent.com/x-5/ippeek/main/install.sh | sudo bash -s -- install

# 非交互式自定义安装
curl -fsSL https://raw.githubusercontent.com/x-5/ippeek/main/install.sh | \
  sudo bash -s -- install -y --listen 127.0.0.1:8080 --token "NEW_SECRET,OLD_SECRET" --variant tls

# 一键更新（自动比对远程 checksums.txt SHA256，保留 /etc/ippeek/config.toml 配置）
curl -fsSL https://raw.githubusercontent.com/x-5/ippeek/main/install.sh | sudo bash -s -- update

# 查看模式 / 监听地址 / Token 与回环自检，以及热重载
curl -fsSL https://raw.githubusercontent.com/x-5/ippeek/main/install.sh | sudo bash -s -- check
curl -fsSL https://raw.githubusercontent.com/x-5/ippeek/main/install.sh | sudo bash -s -- reload

# 一键彻底卸载（追加 --keep-config 可保留 /etc/ippeek 配置与系统用户）
curl -fsSL https://raw.githubusercontent.com/x-5/ippeek/main/install.sh | sudo bash -s -- uninstall
```

> 如使用本地自编译二进制离线部署，可追加 `--local-bin ./build-release/ippeek` 或使用 `deploy/install-cpp.sh`；国内环境可追加 `--mirror https://ghfast.top/`。

### OpenWrt / MT7620 路由器部署（`procd`）

MT7620 / MT7628 / MT7688 / MT7621（MIPS32r2 小端无 FPU）请使用 `linux-mipsle-softfloat` 全静态产物（8/16 MB 闪存设备推荐使用 UPX 版 `ippeek-cpp-notls-upx-linux-mipsle-softfloat`；需要 HTTPS 探测或 HTTPS 上报则选用 `ippeek-cpp-tls-linux-mipsle-softfloat`）；AR9331 / QCA9531 等大端路由器请使用 `linux-mips-softfloat`：

```sh
# 在路由器上安装全静态二进制与 OpenWrt procd 启动脚本
chmod +x ippeek-cpp-notls-upx-linux-mipsle-softfloat
mv ippeek-cpp-notls-upx-linux-mipsle-softfloat /usr/bin/ippeek
install -m 0755 deploy/openwrt/ippeek.init /etc/init.d/ippeek
mkdir -p /etc/ippeek && cp config.example.toml /etc/ippeek/config.toml

/etc/init.d/ippeek enable
/etc/init.d/ippeek start
/etc/init.d/ippeek reload   # 发送 SIGHUP 热重载配置与 Token
```

### Docker

```bash
make docker-image
docker run --rm --net=host -v "$PWD/config.example.toml:/etc/ippeek/config.toml:ro" \
  ippeek-cpp:latest -config /etc/ippeek/config.toml
```

---

## CI 与自动发布（GitHub Actions）

- **CI 工作流（`.github/workflows/ci-cpp.yml`）**：覆盖 GCC/Clang、TLS/无 TLS（含零外部库与 `< 1 MB` 体积门禁）、ASan+UBSan、TSan、Docker 双变体、Alpine 3.20 全静态 + UPX 冒烟，以及 **MIPS32r2 软浮点（MT7620 `mipsle-softfloat` 与大端 `mips-softfloat`）交叉编译 + `readelf` 软浮点 ABI 门禁 + QEMU 24Kc 无 FPU 仿真单元测试**。
- **CI 通过后自动推送 Releases**：`main` 分支上的所有 CI 门禁通过后，自动调用 `.github/workflows/release-cpp.yml` 编译全部 6 个架构的全静态二进制（`tls`、`notls`、`notls-upx`）、`install.sh`、部署包与 `checksums.txt`，并滚动更新发布至 `latest` GitHub Release。
- **版本化正式发布（`.github/workflows/release-cpp.yml`）**：推送 `cpp-v*` 标签（例如 `git tag cpp-v2.2.0 && git push origin cpp-v2.2.0`）或在 Actions 页面手动 `workflow_dispatch`（支持 `dry_run` 演练与 `prerelease` 预发布标记）即可发布对应版本的永久 GitHub Release。


