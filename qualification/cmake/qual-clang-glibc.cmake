include_guard(GLOBAL)
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR x86_64)
if("$ENV{TOOLCHAIN_ROOT}" STREQUAL "")
  set(_tc_root "$ENV{HOME}/.local/toolchain/clang-glibc")
else()
  set(_tc_root "$ENV{TOOLCHAIN_ROOT}/clang-glibc")
endif()
set(_sysroot "${_tc_root}/x86_64-unknown-linux-gnu/sysroot")
get_filename_component(_repo_root "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)

set(CMAKE_C_COMPILER "${_tc_root}/bin/clang")
set(CMAKE_CXX_COMPILER "${_tc_root}/bin/clang++")
set(CMAKE_SYSROOT "${_sysroot}")
set(CMAKE_SKIP_RPATH ON CACHE BOOL "" FORCE)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)

# The SDK driver configuration files add an RPATH that names the build host.
set(_flags "--no-default-config --gcc-toolchain=${_tc_root} -B/usr/lib/x86_64-linux-gnu -idirafter /usr/include/x86_64-linux-gnu -idirafter /usr/include")
# The last matching map wins, so the home directory comes before the paths it may contain.
foreach(_map IN ITEMS "$ENV{HOME}=/home/build" "${_repo_root}=/src" "${_tc_root}=/toolchain"
                      "$ENV{HOME}/.vcpkg=/vcpkg" "$ENV{HOME}/.local/trunkszi/vcpkg=/ports")
  string(APPEND _flags " -ffile-prefix-map=${_map}")
endforeach()
foreach(_lang IN ITEMS C CXX)
  set(CMAKE_${_lang}_COMPILER_LAUNCHER ccache CACHE STRING "")
  string(APPEND CMAKE_${_lang}_FLAGS_INIT " ${_flags}")
endforeach()
string(APPEND CMAKE_CXX_FLAGS_INIT " -stdlib=libc++")

set(_ld "--unwindlib=none --rtlib=compiler-rt -B${_tc_root}/bin -fuse-ld=lld -Wl,--sysroot=/ -L/usr/lib/x86_64-linux-gnu")
set(CMAKE_SHARED_LINKER_FLAGS_INIT "${_ld}")
set(CMAKE_EXE_LINKER_FLAGS_INIT "-nostdlib++ ${_ld} -Wl,--dynamic-linker=/lib64/ld-linux-x86-64.so.2")
# The static runtimes keep SDK shared libraries, and therefore SDK paths, out of every program.
set(CMAKE_CXX_STANDARD_LIBRARIES_INIT
  "-Wl,--start-group ${_sysroot}/usr/lib/libc++.a ${_sysroot}/usr/lib/libc++abi.a ${_sysroot}/usr/lib/libunwind.a -Wl,--end-group")
include("${_repo_root}/cmake/toolchain/vcpkg-flags.cmake")
