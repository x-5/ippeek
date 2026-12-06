#!/usr/bin/env bash
set -euo pipefail

# ippeek (C++20) Debian / Ubuntu 一键交互式安装 / 更新 / 重载 / 检查 / 卸载脚本
# 兼容 Debian / Ubuntu / Armbian / Raspberry Pi OS 及非特权 Proxmox LXC 容器

APP="ippeek"
SERVICE_NAME="ippeek-cpp"
BIN="/usr/local/bin/ippeek"
CONF_DIR="/etc/ippeek"
CONF_FILE="${CONF_DIR}/config.toml"
META_FILE="${CONF_DIR}/install.meta"
UNIT="/etc/systemd/system/${SERVICE_NAME}.service"

REPO="${IPPEEK_REPO:-x-5/ippeek}"
VERSION="${IPPEEK_VERSION:-latest}"
VARIANT="${IPPEEK_VARIANT:-}"
MIRROR="${IPPEEK_MIRROR:-}"
LOCAL_BIN=""
CUSTOM_CONFIG=""
FORCE_CONFIG="false"
FORCE_UPDATE="false"
KEEP_CONFIG="false"
NON_INTERACTIVE="false"

MODE="server"
LISTEN="127.0.0.1:8080"
TOKEN=""
STEALTH_MODE="true"
TRUST_PROXY="true"
TRUSTED_PROXIES="127.0.0.0/8,::1/128"
QUIET_DROPS="false"
NODE_ID=""
REPORT_URL=""
REPORT_TOKEN=""
REPORT_HMAC_SECRET=""
REPORT_INTERVAL="60s"

TMP_DIR=""
cleanup() {
	if [ -n "${TMP_DIR}" ]; then
		rm -rf "${TMP_DIR}"
	fi
}
trap cleanup EXIT

info() { printf '[ippeek] %s\n' "$*"; }
ok()   { printf '[ippeek] OK: %s\n' "$*"; }
warn() { printf '[ippeek] WARN: %s\n' "$*" >&2; }
die()  { printf '[ippeek] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
	cat <<'EOF'
ippeek Debian / Ubuntu 一键管理脚本

用法:
  sudo bash install.sh                  交互式菜单
  sudo bash install.sh install [选项]   交互式安装（追加 -y 使用默认值静默安装）
  sudo bash install.sh update  [选项]   一键更新（保留 config.toml）
  sudo bash install.sh reload           无停机热重载配置（SIGHUP）
  sudo bash install.sh check            查看运行状态、模式、监听地址与 Token
  sudo bash install.sh uninstall        卸载（追加 --keep-config 保留配置）

常用选项:
  -y, --yes                 非交互模式，直接使用默认值或命令行参数
  --mode <MODE>             运行模式: server | agent | hybrid（默认 server）
  --listen <ADDR>           监听地址（默认 127.0.0.1:8080）
  --token <SECRET[,OLD]>    鉴权 Token（留空自动生成，逗号分隔支持多 Token）
  --variant <VAR>           二进制变体: tls | notls | notls-upx（默认 tls）
  --version <TAG>           指定发布标签（默认 latest）
  --config <FILE>           使用自定义 config.toml 配置文件
  --force-config            覆盖已有的 /etc/ippeek/config.toml
  --trust-proxy             启用反向代理真实来源 IP 提取（默认开启，支持 Cloudflare Tunnel）
  --no-trust-proxy          禁用反向代理真实来源 IP 提取
  --trusted-proxies <CIDRS> 受信任反代 CIDR 列表，逗号分隔（默认 127.0.0.0/8,::1/128）
  --no-stealth              关闭 444 隐身模式，返回标准 RESTful 错误码
  --quiet-drops             静默 444 丢弃日志
  --node-id <ID>            主动上报节点标识（agent/hybrid 模式）
  --report-url <URL>        主动上报 Webhook URL（agent/hybrid 模式）
  --report-token <SECRET>   主动上报 Bearer Token
  --report-hmac <SECRET>    主动上报 HMAC-SHA256 签名密钥
  --report-interval <DUR>   主动上报巡检间隔（默认 60s）
  --mirror <PREFIX>         GitHub 下载加速前缀（例如 https://ghfast.top/）
  --repo <OWNER/REPO>       自定义 GitHub 仓库（默认 x-5/ippeek）
  --local-bin <PATH>        使用本地二进制文件离线安装/更新
  --force                   update 时强制重新安装
  --keep-config             uninstall 时保留 /etc/ippeek 配置目录与用户
  -h, --help                显示帮助信息

示例:
  curl -fsSL https://raw.githubusercontent.com/x-5/ippeek/main/install.sh | sudo bash -s -- install
  curl -fsSL https://raw.githubusercontent.com/x-5/ippeek/main/install.sh | sudo bash -s -- install -y
  curl -fsSL https://raw.githubusercontent.com/x-5/ippeek/main/install.sh | sudo bash -s -- check
EOF
}

need_root() {
	[ "$(id -u)" -eq 0 ] || die "请使用 root 或 sudo 运行此脚本。"
}

need_systemd() {
	command -v systemctl >/dev/null 2>&1 || die "未检测到 systemd (systemctl)。"
	[ -d /run/systemd/system ] || die "当前环境未运行 systemd PID 1，无法管理 systemd 服务。"
}

can_prompt() {
	[ "${NON_INTERACTIVE}" != "true" ] && [ -r /dev/tty ] && [ -w /dev/tty ]
}

prompt_read() {
	local prompt="$1" default_val="${2:-}" ans=""
	if [ -n "${default_val}" ]; then
		printf '%s [%s]: ' "${prompt}" "${default_val}" > /dev/tty
	else
		printf '%s: ' "${prompt}" > /dev/tty
	fi
	IFS= read -r ans < /dev/tty || ans=""
	if [ -z "${ans}" ]; then
		printf '%s' "${default_val}"
	else
		printf '%s' "${ans}"
	fi
}

split_listen_host_port() {
	local addr="$1"
	case "${addr}" in
		\[*\]:*)
			SPLIT_HOST="${addr#\[}"
			SPLIT_HOST="${SPLIT_HOST%%\]:*}"
			SPLIT_PORT="${addr##*\]:}"
			;;
		:*)
			SPLIT_HOST="0.0.0.0"
			SPLIT_PORT="${addr#:}"
			;;
		*:*)
			SPLIT_HOST="${addr%:*}"
			SPLIT_PORT="${addr##*:}"
			;;
		*)
			SPLIT_HOST="${addr}"
			SPLIT_PORT="8080"
			;;
	esac
}

join_host_port() {
	local host="$1" port="$2"
	case "${host}" in
		\[*\]:*) printf '%s' "${host}" ;;
		*:*)
			# If host looks like an unbracketed IPv6 address (contains multiple colons)
			if [ "${host#*:}" != "${host##*:}" ]; then
				printf '[%s]:%s' "${host}" "${port}"
			else
				printf '%s' "${host}"
			fi
			;;
		*)
			printf '%s:%s' "${host}" "${port}"
			;;
	esac
}

interactive_configure() {
	can_prompt || return 0
	[ -z "${CUSTOM_CONFIG}" ] || return 0

	if [ -f "${CONF_FILE}" ] && [ "${FORCE_CONFIG}" != "true" ]; then
		local keep_ans
		keep_ans="$(prompt_read "检测到已有配置 ${CONF_FILE}，是否保留现有配置？(Y/n)" "Y")"
		case "${keep_ans}" in
			[nN]|[nN][oO]) FORCE_CONFIG="true" ;;
			*) return 0 ;;
		esac
	fi

	printf '\n=== ippeek 交互式配置（直接回车使用默认值）===\n' > /dev/tty

	# 1. 运行模式
	local mode_ans
	mode_ans="$(prompt_read "运行模式 (1: server / 2: agent / 3: hybrid)" "${MODE}")"
	case "${mode_ans}" in
		1|server) MODE="server" ;;
		2|agent)  MODE="agent" ;;
		3|hybrid) MODE="hybrid" ;;
		*) die "无效的运行模式: ${mode_ans}" ;;
	esac

	# 2. 服务端监听与鉴权
	if [ "${MODE}" != "agent" ]; then
		split_listen_host_port "${LISTEN}"
		local host_ans port_ans
		host_ans="$(prompt_read "监听地址（推荐 127.0.0.1 仅本机，全局填 0.0.0.0）" "${SPLIT_HOST}")"
		if [[ "${host_ans}" == *:* ]] && [[ "${host_ans}" != *:*:* || "${host_ans}" == \[*\]:* ]]; then
			LISTEN="${host_ans}"
		else
			port_ans="$(prompt_read "监听端口" "${SPLIT_PORT}")"
			LISTEN="$(join_host_port "${host_ans}" "${port_ans}")"
		fi

		local tok_prompt="鉴权 Token（多个用逗号分隔；回车自动生成随机密钥）"
		local tok_ans
		if [ -n "${TOKEN}" ]; then
			tok_ans="$(prompt_read "鉴权 Token" "${TOKEN}")"
			TOKEN="${tok_ans}"
		else
			tok_ans="$(prompt_read "${tok_prompt}" "")"
			TOKEN="${tok_ans}"
		fi

		local stealth_def="Y" stealth_ans
		[ "${STEALTH_MODE}" = "false" ] && stealth_def="N"
		stealth_ans="$(prompt_read "启用 444 隐身断连模式？(Y/n)" "${stealth_def}")"
		case "${stealth_ans}" in
			[nN]|[nN][oO]) STEALTH_MODE="false" ;;
			*)             STEALTH_MODE="true" ;;
		esac
	fi

	# 3. 主动上报（仅 agent / hybrid 模式）
	if [ "${MODE}" = "agent" ] || [ "${MODE}" = "hybrid" ]; then
		NODE_ID="$(prompt_read "节点标识 node_id（留空使用主机名）" "${NODE_ID}")"
		REPORT_URL="$(prompt_read "主动上报 Webhook URL（可留空稍后编辑 config.toml）" "${REPORT_URL}")"
		if [ -n "${REPORT_URL}" ]; then
			REPORT_TOKEN="$(prompt_read "上报 Bearer Token（留空跳过）" "${REPORT_TOKEN}")"
			REPORT_HMAC_SECRET="$(prompt_read "上报 HMAC-SHA256 密钥（留空跳过）" "${REPORT_HMAC_SECRET}")"
			REPORT_INTERVAL="$(prompt_read "上报巡检间隔" "${REPORT_INTERVAL}")"
		fi
	fi

	# 4. 二进制变体
	local var_def="${VARIANT:-tls}" var_ans
	var_ans="$(prompt_read "二进制变体 (1: tls / 2: notls / 3: notls-upx)" "${var_def}")"
	case "${var_ans}" in
		1|tls)       VARIANT="tls" ;;
		2|notls)     VARIANT="notls" ;;
		3|notls-upx) VARIANT="notls-upx" ;;
		*) die "无效的变体: ${var_ans}" ;;
	esac

	printf '\n' > /dev/tty
}

is_debian_family() {
	if [ -r /etc/os-release ]; then
		# shellcheck disable=SC1091
		. /etc/os-release
		case "${ID:-} ${ID_LIKE:-}" in
			*debian*|*ubuntu*|*raspbian*) return 0 ;;
		esac
	fi
	command -v apt-get >/dev/null 2>&1
}

ensure_debian_deps() {
	local need_pkgs=()
	if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
		need_pkgs+=(curl)
	fi
	if [ ! -f /etc/ssl/certs/ca-certificates.crt ]; then
		need_pkgs+=(ca-certificates)
	fi
	if [ "${#need_pkgs[@]}" -eq 0 ]; then
		return 0
	fi
	if is_debian_family && command -v apt-get >/dev/null 2>&1; then
		info "正在通过 apt-get 安装缺失依赖: ${need_pkgs[*]} ..."
		DEBIAN_FRONTEND=noninteractive apt-get update -qq
		DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${need_pkgs[@]}"
	else
		warn "非 Debian 系系统且缺少依赖 (${need_pkgs[*]})，请自行安装后再试。"
	fi
}

read_kv() {
	local file="$1" key="$2"
	[ -r "${file}" ] || return 0
	awk -F= -v k="${key}" '$1==k {sub(/^[^=]*=/, ""); print; exit}' "${file}"
}

toml_escape() {
	local s="$1"
	s="${s//\\/\\\\}"
	s="${s//\"/\\\"}"
	printf '%s' "${s}"
}

detect_arch() {
	local m
	m="$(uname -m)"
	case "${m}" in
		x86_64|amd64)        echo "linux-amd64" ;;
		aarch64|arm64)       echo "linux-arm64" ;;
		armv7l|armv7*|armhf) echo "linux-armv7" ;;
		riscv64)             echo "linux-riscv64" ;;
		mipsel|mipsle)       echo "linux-mipsle-softfloat" ;;
		mips)                echo "linux-mips-softfloat" ;;
		*)
			if command -v dpkg >/dev/null 2>&1; then
				case "$(dpkg --print-architecture)" in
					amd64)   echo "linux-amd64"; return ;;
					arm64)   echo "linux-arm64"; return ;;
					armhf)   echo "linux-armv7"; return ;;
					riscv64) echo "linux-riscv64"; return ;;
				esac
			fi
			die "不支持的 CPU 架构: ${m}"
			;;
	esac
}

pick_variant() {
	local v="${1:-tls}" arch="$2"
	case "${v}" in
		tls|notls|notls-upx) ;;
		*) die "不支持的变体: ${v}（可选: tls, notls, notls-upx）" ;;
	esac
	if [ "${v}" = "notls-upx" ] && [ "${arch}" = "linux-riscv64" ]; then
		warn "linux-riscv64 不提供 UPX 变体，自动回退为 notls。"
		v="notls"
	fi
	echo "${v}"
}

http_get() {
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --connect-timeout 15 --max-time 180 "$@"
	elif command -v wget >/dev/null 2>&1; then
		if [ "$1" = "-o" ]; then
			wget -q --timeout=180 -O "$2" "$3"
		else
			wget -qO- --timeout=30 "$1"
		fi
	else
		die "需要 curl 或 wget。"
	fi
}

resolve_tag() {
	if [ "${VERSION}" != "latest" ]; then
		echo "${VERSION}"
		return
	fi
	local final_url="" tag=""
	if command -v curl >/dev/null 2>&1; then
		final_url="$(curl -fsSL --connect-timeout 15 --max-time 30 -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" 2>/dev/null || true)"
		case "${final_url}" in
			*/releases/tag/*)
				tag="${final_url##*/releases/tag/}"
				tag="${tag%%[?#]*}"
				;;
		esac
	fi
	if [ -z "${tag}" ]; then
		tag="$(http_get "https://api.github.com/repos/${REPO}/releases/latest" \
			| sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
	fi
	[ -n "${tag}" ] || die "无法获取 ${REPO} 最新 Release 标签（可使用 --version <tag> 或 --mirror 指定）。"
	echo "${tag}"
}

fetch_remote_sha256() {
	local tag="$1" asset="$2" out_file="$3"
	local base="${MIRROR}https://github.com/${REPO}/releases/download/${tag}"
	if http_get -o "${out_file}" "${base}/checksums.txt" 2>/dev/null; then
		awk -v f="${asset}" '$2==f || $2=="*"f {print $1; exit}' "${out_file}"
	fi
}

gen_token() {
	if command -v openssl >/dev/null 2>&1; then
		openssl rand -hex 24
	else
		head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'
	fi
}

loopback_url() {
	case "$1" in
		:*)        echo "http://127.0.0.1$1" ;;
		0.0.0.0:*) echo "http://127.0.0.1:${1#0.0.0.0:}" ;;
		"[::]:"*)  echo "http://[::1]:${1#\[::\]:}" ;;
		*)         echo "http://$1" ;;
	esac
}

ensure_user() {
	getent group "${APP}" >/dev/null 2>&1 || groupadd --system "${APP}"
	if ! id -u "${APP}" >/dev/null 2>&1; then
		local nologin="/bin/false" candidate
		for candidate in /usr/sbin/nologin /sbin/nologin /bin/false; do
			if [ -x "${candidate}" ]; then
				nologin="${candidate}"
				break
			fi
		done
		useradd --system --no-create-home --gid "${APP}" --shell "${nologin}" "${APP}"
	fi
}

install_bin() {
	local arch="$1" tag="$2" variant="$3"
	TMP_DIR="$(mktemp -d)"
	local dst="${TMP_DIR}/${APP}"
	local asset="ippeek-cpp-${variant}-${arch}"
	INSTALLED_SHA256=""

	if [ -n "${LOCAL_BIN}" ]; then
		[ -f "${LOCAL_BIN}" ] || die "本地二进制文件不存在: ${LOCAL_BIN}"
		cp "${LOCAL_BIN}" "${dst}"
	else
		local base="${MIRROR}https://github.com/${REPO}/releases/download/${tag}"
		info "正在下载 ${asset} (${tag})..."
		http_get -o "${dst}" "${base}/${asset}"

		if command -v sha256sum >/dev/null 2>&1; then
			local want got
			want="$(fetch_remote_sha256 "${tag}" "${asset}" "${TMP_DIR}/checksums.txt" || true)"
			if [ -n "${want}" ]; then
				got="$(sha256sum "${dst}" | awk '{print $1}')"
				[ "${want}" = "${got}" ] || die "${asset} SHA256 校验失败（期望 ${want}，实际 ${got}）"
				ok "SHA256 校验通过"
			else
				warn "未在 checksums.txt 中找到 ${asset}，跳过校验。"
			fi
		fi
	fi

	if command -v sha256sum >/dev/null 2>&1; then
		INSTALLED_SHA256="$(sha256sum "${dst}" | awk '{print $1}')"
	fi

	install -m 0755 "${dst}" "${BIN}.new"
	mv -f "${BIN}.new" "${BIN}"
	ok "已安装 ${BIN} ($(du -h "${BIN}" | awk '{print $1}'), $("${BIN}" -version 2>/dev/null || echo unknown))"
}

write_config() {
	install -d -m 0750 -o root -g "${APP}" "${CONF_DIR}"

	if [ -n "${CUSTOM_CONFIG}" ]; then
		[ -f "${CUSTOM_CONFIG}" ] || die "指定的配置文件不存在: ${CUSTOM_CONFIG}"
		install -m 0640 -o root -g "${APP}" "${CUSTOM_CONFIG}" "${CONF_FILE}"
		ok "已应用自定义配置: ${CONF_FILE}"
		return
	fi

	if [ -f "${CONF_FILE}" ] && [ "${FORCE_CONFIG}" != "true" ]; then
		info "保留已有配置文件: ${CONF_FILE}（如需覆盖请追加 --force-config）"
		return
	fi

	local tokens_toml="" proxies_toml="" item trimmed
	if [ -n "${TOKEN}" ]; then
		local IFS=','
		for item in ${TOKEN}; do
			trimmed="$(printf '%s' "${item}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
			[ -n "${trimmed}" ] || continue
			if [ -n "${tokens_toml}" ]; then
				tokens_toml="${tokens_toml}, "
			fi
			tokens_toml="${tokens_toml}\"$(toml_escape "${trimmed}")\""
		done
	fi

	if [ -n "${TRUSTED_PROXIES}" ]; then
		local IFS=','
		for item in ${TRUSTED_PROXIES}; do
			trimmed="$(printf '%s' "${item}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
			[ -n "${trimmed}" ] || continue
			if [ -n "${proxies_toml}" ]; then
				proxies_toml="${proxies_toml}, "
			fi
			proxies_toml="${proxies_toml}\"$(toml_escape "${trimmed}")\""
		done
	fi

	{
		printf '# ippeek 配置文件 — 修改后可执行 sudo systemctl reload %s 无停机热重载\n' "${SERVICE_NAME}"
		printf 'mode = "%s"\n' "$(toml_escape "${MODE}")"
		if [ -n "${NODE_ID}" ]; then
			printf 'node_id = "%s"\n' "$(toml_escape "${NODE_ID}")"
		fi
		printf 'log_level = "info"\n'
		printf 'log_format = "text"\n\n'

		printf '[server]\n'
		printf 'listen = "%s"\n' "$(toml_escape "${LISTEN}")"
		printf 'tokens = [%s]\n' "${tokens_toml}"
		printf 'stealth_mode = %s\n' "${STEALTH_MODE}"
		printf 'enable_legacy_route = true\n'
		printf 'allow_query_token = true\n'
		printf 'trust_proxy = %s\n' "${TRUST_PROXY}"
		printf 'trusted_proxies = [%s]\n' "${proxies_toml}"
		printf 'quiet_drops = %s\n\n' "${QUIET_DROPS}"

		printf '[probe]\n'
		printf 'cache_ttl = "60s"\n'
		printf 'timeout = "3s"\n'
		printf 'total_budget = "9s"\n'

		if [ "${MODE}" = "agent" ] || [ "${MODE}" = "hybrid" ]; then
			printf '\n[report]\n'
			printf 'enabled = true\n'
			printf 'watch_netlink = true\n'
			printf 'debounce = "3s"\n'
			printf 'default_check_interval = "%s"\n' "$(toml_escape "${REPORT_INTERVAL}")"
			printf 'default_heartbeat_interval = "30m"\n'
			printf 'report_on_startup = true\n'
			if [ -n "${REPORT_URL}" ]; then
				printf '\n[[report.targets]]\n'
				printf 'name = "default"\n'
				printf 'url = "%s"\n' "$(toml_escape "${REPORT_URL}")"
				printf 'method = "POST"\n'
				printf 'ip_version = "all"\n'
				printf 'source = "auto"\n'
				if [ -n "${REPORT_TOKEN}" ]; then
					printf 'auth_bearer = "%s"\n' "$(toml_escape "${REPORT_TOKEN}")"
				fi
				if [ -n "${REPORT_HMAC_SECRET}" ]; then
					printf 'hmac_secret = "%s"\n' "$(toml_escape "${REPORT_HMAC_SECRET}")"
				fi
				printf 'check_interval = "%s"\n' "$(toml_escape "${REPORT_INTERVAL}")"
				printf 'tls_verify = true\n'
			fi
		fi
	} > "${CONF_FILE}"

	chown "root:${APP}" "${CONF_FILE}"
	chmod 0640 "${CONF_FILE}"
	ok "已生成配置文件: ${CONF_FILE}"
}

write_meta() {
	local arch="$1" tag="$2" variant="$3" sha="$4"
	cat > "${META_FILE}" <<EOF
REPO=${REPO}
ARCH=${arch}
VARIANT=${variant}
VERSION=${tag}
SHA256=${sha}
EOF
	chmod 0644 "${META_FILE}"
}

write_unit() {
	cat > "${UNIT}" <<EOF
[Unit]
Description=ippeek IP Query & Active Reporter Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${APP}
Group=${APP}
ExecStart=${BIN} -config ${CONF_FILE}
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=3
TimeoutStopSec=10

# Compatible with unprivileged Proxmox / LXC containers (avoids ProtectSystem/PrivateTmp 226/NAMESPACE errors)
AmbientCapabilities=CAP_NET_RAW CAP_NET_BIND_SERVICE
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
	chmod 0644 "${UNIT}"
	systemctl daemon-reload
}

parse_toml_string() {
	local file="$1" section="$2" key="$3"
	awk -v sec="${section}" -v k="${key}" '
		BEGIN { cur="" }
		/^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
		/^[[:space:]]*\[/ {
			s=$0
			sub(/^[[:space:]]*\[+/, "", s)
			sub(/\].*$/, "", s)
			gsub(/[[:space:]]/, "", s)
			cur=s
			next
		}
		cur==sec && $0 ~ "^[[:space:]]*" k "[[:space:]]*=" {
			val=$0
			sub(/^[^=]*=[[:space:]]*/, "", val)
			sub(/[[:space:]]*(#.*)?$/, "", val)
			gsub(/^"|"$/, "", val)
			print val
			exit
		}
	' "${file}"
}

parse_all_tokens() {
	local file="$1"
	awk '
		BEGIN { cur=""; in_arr=0 }
		/^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
		/^[[:space:]]*\[/ {
			s=$0
			sub(/^[[:space:]]*\[+/, "", s)
			sub(/\].*$/, "", s)
			gsub(/[[:space:]]/, "", s)
			cur=s
			in_arr=0
			next
		}
		cur=="server" && /^[[:space:]]*tokens[[:space:]]*=/ {
			line=$0
			sub(/^[^=]*=/, "", line)
			if (index(line, "[") > 0 && index(line, "]") == 0) {
				in_arr=1
			}
			while (match(line, /"[^"]+"/)) {
				print substr(line, RSTART+1, RLENGTH-2)
				line=substr(line, RSTART+RLENGTH)
			}
			next
		}
		in_arr==1 {
			line=$0
			while (match(line, /"[^"]+"/)) {
				print substr(line, RSTART+1, RLENGTH-2)
				line=substr(line, RSTART+RLENGTH)
			}
			if (index($0, "]") > 0) {
				in_arr=0
			}
		}
	' "${file}"
}

self_check() {
	if ! systemctl is-active --quiet "${SERVICE_NAME}"; then
		die "服务 ${SERVICE_NAME} 未处于运行状态（可使用 journalctl -u ${SERVICE_NAME} -n 20 排查）。"
	fi
	ok "systemd 服务运行中 (${SERVICE_NAME})"

	[ -r "${CONF_FILE}" ] || { info "使用 sudo 运行可执行回环接口自检。"; return 0; }

	local cfg_mode cfg_listen cfg_stealth first_tok url escaped resp="" rc=0 i
	cfg_mode="$(parse_toml_string "${CONF_FILE}" "" "mode")"
	cfg_mode="${cfg_mode:-server}"
	if [ "${cfg_mode}" = "agent" ]; then
		ok "当前为 agent 纯主动上报模式（无入站监听端口），跳过 HTTP 回环检测。"
		return 0
	fi

	command -v curl >/dev/null 2>&1 || { info "未安装 curl，跳过 HTTP 回环自检。"; return 0; }

	cfg_listen="$(parse_toml_string "${CONF_FILE}" "server" "listen")"
	cfg_stealth="$(parse_toml_string "${CONF_FILE}" "server" "stealth_mode")"
	first_tok="$(parse_all_tokens "${CONF_FILE}" | head -n 1)"
	url="$(loopback_url "${cfg_listen:-127.0.0.1:8080}")"

	[ -n "${first_tok}" ] || { warn "未在 ${CONF_FILE} 中解析到 token，跳过鉴权回环自检。"; return 0; }
	escaped="${first_tok//\\/\\\\}"
	escaped="${escaped//\"/\\\"}"

	for i in 1 2 3 4 5 6 7 8; do
		if resp="$(printf 'url = "%s/api/v1/ip/v4?iface=lo&source=local"\nheader = "Authorization: Bearer %s"\n' "${url}" "${escaped}" | curl -fsSg --max-time 2 -K - 2>/dev/null)" && [ "${resp}" = "127.0.0.1" ]; then
			break
		fi
		sleep 0.5
	done
	if [ "${resp}" != "127.0.0.1" ]; then
		die "服务未正确响应 ${url}/api/v1/ip/v4（可使用 journalctl -u ${SERVICE_NAME} -n 20 排查）。"
	fi
	ok "API 鉴权自检通过 (${url}/api/v1/ip/v4 -> 127.0.0.1)"

	if [ "${cfg_stealth:-true}" != "false" ]; then
		curl -sSg --max-time 2 "${url}/" >/dev/null 2>&1 || rc=$?
		if [ "${rc}" -eq 52 ]; then
			ok "444 隐身断连自检通过 (GET / -> 0 字节断连, exit 52)"
		else
			warn "GET ${url}/ 返回 curl 退出码 ${rc}（预期 52）"
		fi
	fi
}

cmd_install() {
	need_root
	need_systemd
	ensure_debian_deps

	interactive_configure

	case "${MODE}" in
		server|agent|hybrid) ;;
		*) die "不支持的 --mode: ${MODE}（可选: server, agent, hybrid）" ;;
	esac

	local arch variant tag gen_tok="false"
	arch="$(detect_arch)"
	variant="$(pick_variant "${VARIANT:-tls}" "${arch}")"

	if [ -z "${LOCAL_BIN}" ]; then
		tag="$(resolve_tag)"
	else
		tag="local"
	fi

	if [ -z "${TOKEN}" ] && [ -z "${CUSTOM_CONFIG}" ] && [ "${MODE}" != "agent" ]; then
		if [ ! -f "${CONF_FILE}" ] || [ "${FORCE_CONFIG}" = "true" ]; then
			TOKEN="$(gen_token)"
			gen_tok="true"
		fi
	fi

	ensure_user
	install_bin "${arch}" "${tag}" "${variant}"
	write_config
	write_meta "${arch}" "${tag}" "${variant}" "${INSTALLED_SHA256}"
	write_unit

	systemctl enable "${SERVICE_NAME}" >/dev/null 2>&1 || true
	systemctl restart "${SERVICE_NAME}"
	self_check

	local active_mode active_listen active_tokens
	active_mode="$(parse_toml_string "${CONF_FILE}" "" "mode")"
	active_listen="$(parse_toml_string "${CONF_FILE}" "server" "listen")"
	active_tokens="$(parse_all_tokens "${CONF_FILE}" | awk 'NR>1{printf ", "} {printf "%s", $0}')"

	ok "ippeek (${tag}, ${variant}, ${arch}) 部署完成！"
	printf '  运行模式: %s\n' "${active_mode:-${MODE}}"
	printf '  配置文件: %s\n' "${CONF_FILE}"
	if [ "${active_mode:-${MODE}}" != "agent" ]; then
		printf '  监听地址: %s\n' "${active_listen:-${LISTEN}}"
		printf '  鉴权密钥: %s\n' "${active_tokens:-${TOKEN}}"
		printf '  测试命令: curl -H "Authorization: Bearer %s" "%s/api/v1/ip"\n' "$(parse_all_tokens "${CONF_FILE}" | head -n 1)" "$(loopback_url "${active_listen:-${LISTEN}}")"
	fi
	printf '  热重载  : sudo systemctl reload %s\n' "${SERVICE_NAME}"
}

cmd_update() {
	need_root
	need_systemd
	ensure_debian_deps

	[ -x "${BIN}" ] || [ -f "${CONF_FILE}" ] || die "未检测到已安装的 ippeek，请先执行 install。"

	local arch meta_repo meta_var meta_ver variant tag current_sha="" remote_sha=""
	arch="$(detect_arch)"
	meta_repo="$(read_kv "${META_FILE}" REPO)"
	meta_var="$(read_kv "${META_FILE}" VARIANT)"
	meta_ver="$(read_kv "${META_FILE}" VERSION)"

	if [ -n "${meta_repo}" ] && [ "${REPO}" = "x-5/ippeek" ] && [ -z "${IPPEEK_REPO:-}" ]; then
		REPO="${meta_repo}"
	fi
	variant="$(pick_variant "${VARIANT:-${meta_var:-tls}}" "${arch}")"

	if [ -n "${LOCAL_BIN}" ]; then
		tag="local"
	else
		tag="$(resolve_tag)"
		if [ "${FORCE_UPDATE}" != "true" ] && [ -x "${BIN}" ] && command -v sha256sum >/dev/null 2>&1; then
			TMP_DIR="$(mktemp -d)"
			current_sha="$(sha256sum "${BIN}" | awk '{print $1}')"
			remote_sha="$(fetch_remote_sha256 "${tag}" "ippeek-cpp-${variant}-${arch}" "${TMP_DIR}/checksums.txt" || true)"
			rm -rf "${TMP_DIR}"
			TMP_DIR=""
			if [ -n "${remote_sha}" ] && [ "${current_sha}" = "${remote_sha}" ]; then
				ok "当前已是最新版本 (${tag}, ${variant}, $("${BIN}" -version 2>/dev/null || echo unknown))，无需更新。"
				return 0
			fi
		fi
		if [ "${FORCE_UPDATE}" != "true" ] && [ -z "${remote_sha}" ] && [ "${tag}" != "latest" ] && [ "${tag}" = "${meta_ver}" ] && [ "${variant}" = "${meta_var}" ]; then
			ok "当前已是最新版本 (${tag}, ${variant})，无需更新。"
			return 0
		fi
	fi

	ensure_user
	install_bin "${arch}" "${tag}" "${variant}"
	write_meta "${arch}" "${tag}" "${variant}" "${INSTALLED_SHA256}"
	write_unit
	systemctl restart "${SERVICE_NAME}"
	self_check

	ok "已更新到 ${tag} (${variant}, ${arch})，配置文件 ${CONF_FILE} 已保留。"
}

cmd_reload() {
	need_root
	need_systemd
	systemctl reload "${SERVICE_NAME}"
	ok "已向 ${SERVICE_NAME} 发送 SIGHUP 热重载配置。"
}

cmd_check() {
	need_systemd
	if [ -x "${BIN}" ]; then
		ok "版本    : $("${BIN}" -version 2>/dev/null || echo unknown) (${BIN})"
	else
		die "未找到二进制文件: ${BIN}"
	fi
	info "服务状态: active=$(systemctl is-active "${SERVICE_NAME}" 2>/dev/null || true) enabled=$(systemctl is-enabled "${SERVICE_NAME}" 2>/dev/null || true)"

	if [ -r "${CONF_FILE}" ]; then
		local cfg_mode cfg_listen cfg_tokens
		cfg_mode="$(parse_toml_string "${CONF_FILE}" "" "mode")"
		cfg_mode="${cfg_mode:-server}"
		info "运行模式: ${cfg_mode}"
		if [ "${cfg_mode}" != "agent" ]; then
			cfg_listen="$(parse_toml_string "${CONF_FILE}" "server" "listen")"
			cfg_tokens="$(parse_all_tokens "${CONF_FILE}" | awk 'NR>1{printf ", "} {printf "%s", $0}')"
			info "监听地址: ${cfg_listen:-127.0.0.1:8080}"
			info "鉴权Token: ${cfg_tokens:-<未配置>}"
		fi
		info "配置文件: ${CONF_FILE}"
	else
		info "配置文件: ${CONF_FILE}（使用 sudo 运行可查看监听地址与 Token）"
	fi

	self_check
}

cmd_uninstall() {
	need_root
	need_systemd
	systemctl disable --now "${SERVICE_NAME}" 2>/dev/null || true
	rm -f "${UNIT}" "${BIN}" "${BIN}.new"
	systemctl daemon-reload
	if [ "${KEEP_CONFIG}" != "true" ]; then
		rm -rf "${CONF_DIR}"
		id -u "${APP}" >/dev/null 2>&1 && userdel "${APP}" 2>/dev/null || true
		getent group "${APP}" >/dev/null 2>&1 && groupdel "${APP}" 2>/dev/null || true
		ok "已彻底卸载 ${SERVICE_NAME}（含配置与系统用户）。"
	else
		ok "已卸载 ${SERVICE_NAME}（已保留 ${CONF_DIR} 配置与系统用户）。"
	fi
}

cmd="${1:-}"
if [ -z "${cmd}" ]; then
	if can_prompt; then
		printf '=== ippeek 管理菜单 ===\n' > /dev/tty
		printf '  1) 安装 (install)\n' > /dev/tty
		printf '  2) 更新 (update)\n' > /dev/tty
		printf '  3) 检查状态 (check)\n' > /dev/tty
		printf '  4) 热重载配置 (reload)\n' > /dev/tty
		printf '  5) 卸载 (uninstall)\n' > /dev/tty
		menu_choice="$(prompt_read "请选择操作" "1")"
		case "${menu_choice}" in
			1|install)   cmd="install" ;;
			2|update)    cmd="update" ;;
			3|check)     cmd="check" ;;
			4|reload)    cmd="reload" ;;
			5|uninstall) cmd="uninstall" ;;
			*) die "无效选项: ${menu_choice}" ;;
		esac
	else
		usage
		exit 1
	fi
else
	shift
fi

case "${cmd}" in
	-h|--help|help) usage; exit 0 ;;
	install|update|reload|check|status|uninstall) ;;
	*) die "未知子命令: ${cmd}（运行 --help 查看用法）" ;;
esac

while [ $# -gt 0 ]; do
	case "$1" in
		-y|--yes)          NON_INTERACTIVE="true"; shift ;;
		--token)           [ $# -ge 2 ] || die "$1 需要参数"; TOKEN="$2"; shift 2 ;;
		--listen)          [ $# -ge 2 ] || die "$1 需要参数"; LISTEN="$2"; shift 2 ;;
		--mode)            [ $# -ge 2 ] || die "$1 需要参数"; MODE="$2"; shift 2 ;;
		--variant)         [ $# -ge 2 ] || die "$1 需要参数"; VARIANT="$2"; shift 2 ;;
		--version)         [ $# -ge 2 ] || die "$1 需要参数"; VERSION="$2"; shift 2 ;;
		--config)          [ $# -ge 2 ] || die "$1 需要参数"; CUSTOM_CONFIG="$2"; shift 2 ;;
		--force-config)    FORCE_CONFIG="true"; shift ;;
		--trust-proxy)     TRUST_PROXY="true"; shift ;;
		--no-trust-proxy)  TRUST_PROXY="false"; shift ;;
		--trusted-proxies) [ $# -ge 2 ] || die "$1 需要参数"; TRUSTED_PROXIES="$2"; shift 2 ;;
		--no-stealth)      STEALTH_MODE="false"; shift ;;
		--quiet-drops)     QUIET_DROPS="true"; shift ;;
		--node-id)         [ $# -ge 2 ] || die "$1 需要参数"; NODE_ID="$2"; shift 2 ;;
		--report-url)      [ $# -ge 2 ] || die "$1 需要参数"; REPORT_URL="$2"; shift 2 ;;
		--report-token)    [ $# -ge 2 ] || die "$1 需要参数"; REPORT_TOKEN="$2"; shift 2 ;;
		--report-hmac)     [ $# -ge 2 ] || die "$1 需要参数"; REPORT_HMAC_SECRET="$2"; shift 2 ;;
		--report-interval) [ $# -ge 2 ] || die "$1 需要参数"; REPORT_INTERVAL="$2"; shift 2 ;;
		--mirror)          [ $# -ge 2 ] || die "$1 需要参数"; MIRROR="$2"; shift 2 ;;
		--repo)            [ $# -ge 2 ] || die "$1 需要参数"; REPO="$2"; shift 2 ;;
		--local-bin)       [ $# -ge 2 ] || die "$1 需要参数"; LOCAL_BIN="$2"; shift 2 ;;
		--force)           FORCE_UPDATE="true"; shift ;;
		--keep-config)     KEEP_CONFIG="true"; shift ;;
		-h|--help)         usage; exit 0 ;;
		*) die "未知选项: $1（运行 --help 查看用法）" ;;
	esac
done

case "${cmd}" in
	install)      cmd_install ;;
	update)       cmd_update ;;
	reload)       cmd_reload ;;
	check|status) cmd_check ;;
	uninstall)    cmd_uninstall ;;
esac
