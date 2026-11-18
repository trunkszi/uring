# clapp — header-only C++26 command-line argument parser.
#
# The upstream build aborts at configure time unless the toolchain provides
# P2996 static reflection, P3394 annotations and P1306 expansion statements.
# That gate is deliberate and is left in place: an install produced without it
# would export a clapp-config.cmake that records reflection as unavailable, and
# consuming such a tree fails anyway. A configure failure here therefore means
# the triplet's compiler cannot build clapp, not that the port is wrong.

vcpkg_check_linkage(ONLY_STATIC_LIBRARY)

# clapp is header-only, so a debug install would be byte-identical to the release
# one. Building release only is not merely an optimisation here: upstream FORCEs
# CLAPP_BUILD_TESTS/EXAMPLES/BENCHES back ON whenever it is the top-level project
# and CMAKE_BUILD_TYPE is Debug, which overrides the -D options below and drags in
# a FetchContent dependency that a port build cannot download.
set(VCPKG_BUILD_TYPE release)

if (NOT VCPKG_TARGET_IS_LINUX)
    message(FATAL_ERROR "clapp is only wired for Linux in this overlay; no other target has a reflection-capable toolchain here.")
endif ()

vcpkg_from_git(
    OUT_SOURCE_PATH SOURCE_PATH
    URL https://github.com/trunkszi/clapp.git
    REF f46c898c8dc997748361acb8519515989583b97c
    FETCH_REF main
    HEAD_REF main
)

# Notes on the fixed options:
#   CMAKE_INSTALL_LIBDIR=lib      — GNUInstallDirs would pick lib64 on non-Debian
#                                   hosts; the vcpkg layout requires lib/.
#   CLAPP_BUILD_INSTALL_TEST=OFF  — it registers a find_package(clapp) gate that
#                                   reconfigures a sub-project against the install
#                                   tree; inside a port build that tree does not
#                                   exist yet.
#   TESTS/EXAMPLES/BENCHES=OFF    — built and thrown away otherwise.
#   CLAPP_WERROR=OFF              — never let a consumer's compiler version turn an
#                                   upstream warning into a build failure.
vcpkg_cmake_configure(
    SOURCE_PATH "${SOURCE_PATH}"
    OPTIONS
        -DCMAKE_INSTALL_LIBDIR=lib
        -DCLAPP_BUILD_TESTS=OFF
        -DCLAPP_BUILD_EXAMPLES=OFF
        -DCLAPP_BUILD_BENCHES=OFF
        -DCLAPP_BUILD_INSTALL_TEST=OFF
        -DCLAPP_WERROR=OFF
        -DCLAPP_USE_CATCH2=OFF
    MAYBE_UNUSED_VARIABLES
        CMAKE_INSTALL_LIBDIR
)

vcpkg_cmake_install()

# Upstream installs clapp-config.cmake / clapp-config-version.cmake /
# clappTargets.cmake into ${CMAKE_INSTALL_LIBDIR}/cmake/clapp (namespace clapp::).
vcpkg_cmake_config_fixup(PACKAGE_NAME clapp CONFIG_PATH lib/cmake/clapp)

# clapp is an INTERFACE library: the install carries headers and CMake config
# only, and no archive is produced. vcpkg's post-build check would otherwise
# fail on the empty lib/ directory.
if (NOT EXISTS "${CURRENT_PACKAGES_DIR}/lib" OR NOT EXISTS "${CURRENT_PACKAGES_DIR}/debug/lib")
    set(VCPKG_POLICY_EMPTY_PACKAGE enabled)
endif ()

file(REMOVE_RECURSE "${CURRENT_PACKAGES_DIR}/debug/include")

file(INSTALL "${CMAKE_CURRENT_LIST_DIR}/usage" DESTINATION "${CURRENT_PACKAGES_DIR}/share/${PORT}")

vcpkg_install_copyright(FILE_LIST "${SOURCE_PATH}/LICENSE")
