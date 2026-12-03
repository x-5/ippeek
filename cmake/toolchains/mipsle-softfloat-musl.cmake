# CMake toolchain file for MediaTek MT7620 / MT7628 / MT7688 / MT7621
# Target: MIPS32 Release 2, Little-Endian, Soft-Float (no FPU), musl libc
#
# Usage:
#   cmake -S . -B build-mipsle \
#     -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/mipsle-softfloat-musl.cmake \
#     -DMIPS_TOOLCHAIN_ROOT=/path/to/mipsel-linux-muslsf-cross \
#     -DIPPEEK_STATIC_LINK=ON -DIPPEEK_ENABLE_TLS=OFF

set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR mipsel)

set(MIPS_TRIPLE "mipsel-linux-muslsf")

if(DEFINED MIPS_TOOLCHAIN_ROOT AND NOT "${MIPS_TOOLCHAIN_ROOT}" STREQUAL "")
    set(_TC_BIN "${MIPS_TOOLCHAIN_ROOT}/bin/${MIPS_TRIPLE}-")
    list(APPEND CMAKE_FIND_ROOT_PATH "${MIPS_TOOLCHAIN_ROOT}/${MIPS_TRIPLE}")
else()
    set(_TC_BIN "${MIPS_TRIPLE}-")
endif()

set(CMAKE_C_COMPILER "${_TC_BIN}gcc")
set(CMAKE_CXX_COMPILER "${_TC_BIN}g++")
set(CMAKE_AR "${_TC_BIN}ar" CACHE FILEPATH "Archiver")
set(CMAKE_RANLIB "${_TC_BIN}ranlib" CACHE FILEPATH "Ranlib")
set(CMAKE_STRIP "${_TC_BIN}strip" CACHE FILEPATH "Strip")

# MT7620/MT7628/MT7688 (24KEc) & MT7621 (1004Kc): MIPS32r2 + strict Soft-Float
set(CMAKE_C_FLAGS_INIT "-march=mips32r2 -mtune=24kc -msoft-float")
set(CMAKE_CXX_FLAGS_INIT "-march=mips32r2 -mtune=24kc -msoft-float")
set(CMAKE_EXE_LINKER_FLAGS_INIT "-msoft-float")

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
