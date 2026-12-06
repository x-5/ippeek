#!/usr/bin/env bash
set -euo pipefail

# ippeek v2 (C++20) systemd 部署 / 更新 / 重载 / 自检 / 卸载脚本
# 兼容 Debian / Ubuntu / RHEL 及非特权 Proxmox LXC 容器

BIN_PATH="/usr/local/bin/ippeek"
CONF_DIR="/etc/ippeek"
CONF_FILE="${CONF_DIR}/config.toml"
SERVICE_NAME="ippeek-cpp"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"

usage() {
    cat <<'EOF'
用法:
  sudo bash install-cpp.sh install --bin <path/to/ippeek> [--config <config.toml>] [--token <SECRET>] [--listen 127.0.0.1:8080] [--mode server|agent|hybrid]
  sudo bash install-cpp.sh reload
  sudo bash install-cpp.sh check
  sudo bash install-cpp.sh uninstall [--keep-config]
EOF
}

require_root() {
    if [[ "$(id -u)" -ne 0 ]]; then
        echo "[ippeek] 请使用 root 或 sudo 运行此脚本" >&2
        exit 1
    fi
}

ensure_user() {
    if ! getent group ippeek >/dev/null 2>&1; then
        groupadd --system ippeek
    fi
    if ! id -u ippeek >/dev/null 2>&1; then
        local nologin="/bin/false"
        for candidate in /usr/sbin/nologin /sbin/nologin /bin/false; do
            if [[ -x "${candidate}" ]]; then
                nologin="${candidate}"
                break
            fi
        done
        useradd --system --no-create-home --gid ippeek --shell "${nologin}" ippeek
    fi
}

cmd_install() {
    require_root
    local src_bin="" src_cfg="" token="" listen="127.0.0.1:8080" mode="server"

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --bin)    src_bin="$2"; shift 2 ;;
            --config) src_cfg="$2"; shift 2 ;;
            --token)  token="$2"; shift 2 ;;
            --listen) listen="$2"; shift 2 ;;
            --mode)   mode="$2"; shift 2 ;;
            -h|--help) usage; exit 0 ;;
            *) echo "[ippeek] 未知参数: $1" >&2; exit 1 ;;
        esac
    done

    if [[ -z "${src_bin}" || ! -x "${src_bin}" ]]; then
        echo "[ippeek] 必须通过 --bin 指定已编译的可执行文件路径" >&2
        exit 1
    fi

    ensure_user

    install -d -m 0750 -o root -g ippeek "${CONF_DIR}"
    install -m 0755 "${src_bin}" "${BIN_PATH}.new"
    mv -f "${BIN_PATH}.new" "${BIN_PATH}"

    if [[ -n "${src_cfg}" ]]; then
        install -m 0640 -o root -g ippeek "${src_cfg}" "${CONF_FILE}"
    elif [[ ! -f "${CONF_FILE}" ]]; then
        if [[ -z "${token}" && "${mode}" != "agent" ]]; then
            token="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
            echo "[ippeek] 未指定 --token，已自动生成随机密钥（保存在 ${CONF_FILE}）"
        fi
        cat > "${CONF_FILE}" <<EOF
mode = "${mode}"
log_level = "info"
log_format = "text"

[server]
listen = "${listen}"
tokens = ["${token}"]
stealth_mode = true
enable_legacy_route = true
allow_query_token = true
trust_proxy = true
trusted_proxies = ["127.0.0.0/8", "::1/128"]

[probe]
cache_ttl = "60s"
timeout = "3s"
total_budget = "9s"
EOF
        chown root:ippeek "${CONF_FILE}"
        chmod 0640 "${CONF_FILE}"
    fi

    local script_dir
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    if [[ -f "${script_dir}/ippeek-cpp.service" ]]; then
        install -m 0644 "${script_dir}/ippeek-cpp.service" "${SERVICE_FILE}"
    fi

    systemctl daemon-reload
    systemctl enable --now "${SERVICE_NAME}"
    echo "[ippeek] 安装并启动完成: $(${BIN_PATH} -version)"
}

cmd_reload() {
    require_root
    systemctl reload "${SERVICE_NAME}"
    echo "[ippeek] 已发送 SIGHUP 热重载配置"
}

cmd_check() {
    echo "[ippeek] 二进制版本: $("${BIN_PATH}" -version)"
    systemctl --no-pager --full status "${SERVICE_NAME}" || true
}

cmd_uninstall() {
    require_root
    local keep_config=0
    if [[ "${1:-}" == "--keep-config" ]]; then
        keep_config=1
    fi
    systemctl disable --now "${SERVICE_NAME}" 2>/dev/null || true
    rm -f "${SERVICE_FILE}" "${BIN_PATH}"
    systemctl daemon-reload || true
    if [[ "${keep_config}" -eq 0 ]]; then
        rm -rf "${CONF_DIR}"
    fi
    echo "[ippeek] 已卸载完成"
}

case "${1:-}" in
    install)   shift; cmd_install "$@" ;;
    reload)    shift; cmd_reload "$@" ;;
    check)     shift; cmd_check "$@" ;;
    uninstall) shift; cmd_uninstall "$@" ;;
    *)         usage; exit 1 ;;
esac
