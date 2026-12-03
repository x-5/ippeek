# CMake toolchain file for Big-Endian MIPS32 Soft-Float routers
# (e.g. Qualcomm Atheros AR9331 / QCA9531 / QCA9561 / OpenWrt ath79)
# Target: MIPS32 Release 2, Big-Endian, Soft-Float (no FPU), musl libc

set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR mips)

set(MIPS_TRIPLE "mips-linux-muslsf")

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

set(CMAKE_C_FLAGS_INIT "-march=mips32r2 -mtune=24kc -msoft-float")
set(CMAKE_CXX_FLAGS_INIT "-march=mips32r2 -mtune=24kc -msoft-float")
set(CMAKE_EXE_LINKER_FLAGS_INIT "-msoft-float")

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
