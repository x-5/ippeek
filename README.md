# ippeek

**English** | [简体中文](README.zh-CN.md)

`ippeek` is an ultra-lightweight modern **C++20** IP query API server and **Active IP Reporter** designed for cloud instances, home routers, Proxmox LXC containers, and constrained Linux hosts.

## Highlights

- **Single Zero-Heavy-Dependency Codebase**: JSON, TOML, HTTP/1.1 Server & Client, interface-bound non-blocking UDP DNS, and FIPS 180-4 SHA-256 / RFC 2104 HMAC-SHA256 are all built natively in C++20.
  - **No-TLS minimal build (`MinSizeRel`, `IPPEEK_ENABLE_TLS=OFF`)**: **447 KB** un-UPX'd binary depending only on system `libc`/`libstdc++` (Alpine fully static UPX build is **389 KB**).
  - **OpenSSL TLS build (`IPPEEK_ENABLE_TLS=ON`, auto-detected)**: Native HTTPS external probing and HTTPS webhook reporting with strict `SSL_VERIFY_PEER`, SNI, and hostname verification.
- **Linux Native Async Engine**:
  - Non-blocking `epoll` HTTP/1.1 Reactor with strictly acyclic 3-tier thread pools (`http_pool` -> `resolver_pool` -> `probe_pool`), eliminating nested thread-pool starvation deadlocks.
  - Primary interface/address/route enumeration via Linux `NETLINK_ROUTE` (full 32-bit `IFA_FLAGS` filtering `DEPRECATED`/`TENTATIVE`/`DADFAILED` plus default-route detection), with automatic `getifaddrs()` + `/proc/net/if_inet6` fallback.
- **Strict Anti-Leak Binding & Global Best-Address Selection**:
  - Full IANA IPv4/IPv6 reserved CIDR classification (including `0.0.0.0/8`, CGNAT, NAT64, 6to4, ULA, Site-Local, `3fff::/20`).
  - Cross-interface global address scoring (stable public > temporary public > stable private > loopback > link-local; default-route > physical > virtual).
  - Applies `SO_BINDTODEVICE` + `bind(local_ip)` to both TCP probes and UDP DNS queries; never leaks to the default route when an explicit interface lacks `CAP_NET_RAW` and has no routable local IP.
- **RESTful `/api/v1/*` API + Shorthand `/ip` Route**:
  - Multi-channel constant-time multi-token auth (`Authorization: Bearer`, `X-API-Key`, optional `?token=`).
  - Stealth 444 zero-byte drop mode (default) or standard RESTful error responses (`stealth_mode = false`).
  - Trusted-proxy CIDR whitelist (`trust_proxy = true` for `127.0.0.0/8`, `::1/128` by default, supporting `CF-Connecting-IP`, `True-Client-IP`, right-to-left `X-Forwarded-For`, `X-Real-IP`, and RFC 7239 `Forwarded` out of the box for `cloudflared` / reverse proxies; configurable via `-trusted-proxies` / `IPPEEK_TRUSTED_PROXIES`), dual-layer connection limits, per-IP QPS token bucket, and `refresh=1` cooldown protection.
- **Active Reporter (`server` / `agent` / `hybrid` Modes)**:
  - Pure `agent` mode opens zero listening sockets (zero inbound attack surface).
  - Real-time Linux Netlink change watcher with sliding debounce + periodic checks + heartbeats.
  - Multi-target HTTP/HTTPS JSON webhooks with Bearer tokens, custom headers, **HMAC-SHA256 anti-replay signing**, per-target `egress_iface`, exponential backoff with jitter, **Latest-Wins** coalescing, TOML config, and `SIGHUP` zero-downtime hot reload.

## Build & Test

```bash
make test         # Release + OpenSSL TLS + all 6 CTest suites
make test-notls   # MinSizeRel zero-external-dep build (~447 KB) + tests
make test-asan    # Debug + AddressSanitizer + UndefinedBehaviorSanitizer + tests
make test-all     # Run all 3 matrices
```

## Debian / Ubuntu One-Click Install, Update & Uninstall

Supports Debian, Ubuntu, Armbian, Raspberry Pi OS, and unprivileged Proxmox LXC containers (interactive prompts with sensible defaults: `127.0.0.1:8080`, auto-generated token, static TLS binary):

```bash
# Interactive install (press Enter to accept defaults; pass -y for non-interactive install)
curl -fsSL https://raw.githubusercontent.com/x-5/ippeek/main/install.sh | sudo bash -s -- install

# Update (keeps /etc/ippeek/config.toml untouched; checks SHA256 before downloading)
curl -fsSL https://raw.githubusercontent.com/x-5/ippeek/main/install.sh | sudo bash -s -- update

# Check mode, listen address, token, and loopback health
curl -fsSL https://raw.githubusercontent.com/x-5/ippeek/main/install.sh | sudo bash -s -- check

# Uninstall (append --keep-config to preserve /etc/ippeek)
curl -fsSL https://raw.githubusercontent.com/x-5/ippeek/main/install.sh | sudo bash -s -- uninstall
```

Every passing CI run on `main` automatically builds all 6 static architectures and publishes them to the rolling `latest` GitHub Release.

## Embedded / Router Targets (MT7620 & OpenWrt)

Pre-built fully static soft-float binaries are produced for:
- `linux-mipsle-softfloat` (`-march=mips32r2 -mtune=24kc -msoft-float`, `tls` / `notls` / `notls-upx`) — MediaTek MT7620 / MT7628 / MT7688 / MT7621 routers
- `linux-mips-softfloat` (`tls` / `notls` / `notls-upx`) — Big-endian Qualcomm Atheros AR9331 / QCA9531 routers
- OpenWrt `procd` init script with `SIGHUP` hot reload: `deploy/openwrt/ippeek.init`

See [config.example.toml](config.example.toml) and [README.zh-CN.md](README.zh-CN.md) for complete API, webhook signature, and deployment reference.

