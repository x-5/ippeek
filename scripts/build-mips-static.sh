#!/usr/bin/env bash
set -euo pipefail

# Cross-compile fully static MIPS32r2 soft-float ippeek binaries
# Targets:
#   - mipsle-softfloat (MT7620 / MT7628 / MT7688 / MT7621, little-endian, no FPU)
#   - mips-softfloat   (AR9331 / QCA9531 / QCA9561, big-endian, no FPU)

ARCH=""
TOOLCHAIN_ROOT=""
OUT_DIR="dist-mips"
VERSION="2.0.0-cpp"
WITH_TLS="OFF"
BUILD_TESTS="OFF"
OPENSSL_SRC=""

usage() {
    cat <<'EOF'
Usage:
  scripts/build-mips-static.sh \
    --arch mipsle-softfloat|mips-softfloat \
    --toolchain-root <path/to/muslsf-cross> \
    [--out-dir <dir>] \
    [--version <ver>] \
    [--with-tls --openssl-src <path/to/openssl-src>] \
    [--build-tests]
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch)           ARCH="$2"; shift 2 ;;
        --toolchain-root) TOOLCHAIN_ROOT="$2"; shift 2 ;;
        --out-dir)        OUT_DIR="$2"; shift 2 ;;
        --version)        VERSION="$2"; shift 2 ;;
        --with-tls)       WITH_TLS="ON"; shift ;;
        --openssl-src)    OPENSSL_SRC="$2"; shift 2 ;;
        --build-tests)    BUILD_TESTS="ON"; shift ;;
        -h|--help)        usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage; exit 1 ;;
    esac
done

case "${ARCH}" in
    mipsle-softfloat)
        TRIPLE="mipsel-linux-muslsf"
        TC_FILE="cmake/toolchains/mipsle-softfloat-musl.cmake"
        EXPECTED_ENDIAN="little endian"
        ;;
    mips-softfloat)
        TRIPLE="mips-linux-muslsf"
        TC_FILE="cmake/toolchains/mips-softfloat-musl.cmake"
        EXPECTED_ENDIAN="big endian"
        ;;
    *)
        echo "Invalid --arch: '${ARCH}' (expected mipsle-softfloat or mips-softfloat)" >&2
        exit 1
        ;;
esac

if [[ -z "${TOOLCHAIN_ROOT}" || ! -x "${TOOLCHAIN_ROOT}/bin/${TRIPLE}-g++" ]]; then
    echo "ERROR: compiler not found at '${TOOLCHAIN_ROOT}/bin/${TRIPLE}-g++'" >&2
    exit 1
fi

TOOLCHAIN_ROOT="$(cd "${TOOLCHAIN_ROOT}" && pwd)"
mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"

READELF="${TOOLCHAIN_ROOT}/bin/${TRIPLE}-readelf"
export PATH="${TOOLCHAIN_ROOT}/bin:${PATH}"

verify_mips_elf() {
    local bin="$1"
    echo "=== Verifying ELF ABI for ${bin} ==="
    file "${bin}" | tee /tmp/mips_file.txt
    grep -qi "statically linked" /tmp/mips_file.txt
    grep -qi "MIPS" /tmp/mips_file.txt

    "${READELF}" -h "${bin}" | tee /tmp/mips_ehdr.txt
    grep -qi "ELF32" /tmp/mips_ehdr.txt
    grep -qi "${EXPECTED_ENDIAN}" /tmp/mips_ehdr.txt
    grep -qi "mips32r2" /tmp/mips_ehdr.txt

    "${READELF}" -A "${bin}" | tee /tmp/mips_attr.txt
    if ! grep -qi "Tag_GNU_MIPS_ABI_FP: Soft float" /tmp/mips_attr.txt; then
        echo "ERROR: ${bin} is NOT Soft float! Refusing non-soft-float binary for MT7620/MIPS." >&2
        exit 1
    fi
    echo "OK: ${bin} verified as static MIPS32r2 ${EXPECTED_ENDIAN} Soft-Float"
}

WORK_DIR="$(mktemp -d /tmp/ippeek-mips-build.XXXXXX)"
trap 'rm -rf "${WORK_DIR}"' EXIT

# 1. Always build no-TLS static binary (and optionally static unit tests)
echo "=== Building no-TLS static binary (${ARCH}) ==="
cmake -S . -B "${WORK_DIR}/build-notls" -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE="${TC_FILE}" \
    -DMIPS_TOOLCHAIN_ROOT="${TOOLCHAIN_ROOT}" \
    -DCMAKE_BUILD_TYPE=MinSizeRel \
    -DIPPEEK_ENABLE_TLS=OFF \
    -DIPPEEK_STATIC_LINK=ON \
    -DIPPEEK_BUILD_TESTS="${BUILD_TESTS}" \
    -DIPPEEK_VERSION_STRING="${VERSION}"

cmake --build "${WORK_DIR}/build-notls"

NOTLS_OUT="${OUT_DIR}/ippeek-cpp-notls-linux-${ARCH}"
cp -f "${WORK_DIR}/build-notls/ippeek" "${NOTLS_OUT}"
chmod 0755 "${NOTLS_OUT}"
verify_mips_elf "${NOTLS_OUT}"

if [[ "${BUILD_TESTS}" == "ON" ]]; then
    mkdir -p "${OUT_DIR}/tests-${ARCH}"
    for t in test_core test_ip_and_resolver test_http_parser_and_limiter; do
        cp -f "${WORK_DIR}/build-notls/${t}" "${OUT_DIR}/tests-${ARCH}/${t}"
        chmod 0755 "${OUT_DIR}/tests-${ARCH}/${t}"
        verify_mips_elf "${OUT_DIR}/tests-${ARCH}/${t}"
    done
fi

# 2. Optionally cross-compile static OpenSSL 3 and build TLS static binary
if [[ "${WITH_TLS}" == "ON" ]]; then
    if [[ -z "${OPENSSL_SRC}" || ! -f "${OPENSSL_SRC}/Configure" ]]; then
        echo "ERROR: --with-tls requires --openssl-src pointing to extracted OpenSSL source tree" >&2
        exit 1
    fi
    OPENSSL_SRC="$(cd "${OPENSSL_SRC}" && pwd)"
    OPENSSL_PREFIX="${WORK_DIR}/openssl-prefix"
    mkdir -p "${WORK_DIR}/openssl-build"

    echo "=== Cross-compiling static OpenSSL for ${ARCH} ==="
    (
        cd "${WORK_DIR}/openssl-build"
        "${OPENSSL_SRC}/Configure" linux-mips32 \
            no-shared no-asm no-tests no-docs no-apps no-comp no-engine no-dso no-legacy \
            --cross-compile-prefix="${TRIPLE}-" \
            --prefix="${OPENSSL_PREFIX}" \
            --libdir=lib \
            -march=mips32r2 -mtune=24kc -msoft-float -Os -ffunction-sections -fdata-sections
        make -j"$(nproc)" build_libs
        make install_dev
    )

    echo "=== Building TLS static binary (${ARCH}) ==="
    cmake -S . -B "${WORK_DIR}/build-tls" -G Ninja \
        -DCMAKE_TOOLCHAIN_FILE="${TC_FILE}" \
        -DMIPS_TOOLCHAIN_ROOT="${TOOLCHAIN_ROOT}" \
        -DCMAKE_PREFIX_PATH="${OPENSSL_PREFIX}" \
        -DOPENSSL_ROOT_DIR="${OPENSSL_PREFIX}" \
        -DCMAKE_FIND_ROOT_PATH="${TOOLCHAIN_ROOT}/${TRIPLE};${OPENSSL_PREFIX}" \
        -DCMAKE_BUILD_TYPE=MinSizeRel \
        -DIPPEEK_ENABLE_TLS=ON \
        -DIPPEEK_STATIC_LINK=ON \
        -DIPPEEK_BUILD_TESTS=OFF \
        -DIPPEEK_VERSION_STRING="${VERSION}"

    cmake --build "${WORK_DIR}/build-tls" --target ippeek

    TLS_OUT="${OUT_DIR}/ippeek-cpp-tls-linux-${ARCH}"
    cp -f "${WORK_DIR}/build-tls/ippeek" "${TLS_OUT}"
    chmod 0755 "${TLS_OUT}"
    verify_mips_elf "${TLS_OUT}"
fi

ls -lh "${OUT_DIR}/"
