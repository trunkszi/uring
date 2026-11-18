if(VCPKG_TARGET_IS_LINUX)
    message("Warning: `glaze` requires Clang 17+ or GCC 13+ on Linux")
endif()

vcpkg_from_github(
    OUT_SOURCE_PATH SOURCE_PATH
    REPO stephenberry/glaze
    REF "v${VERSION}"
    SHA512 564fc3bfef1a60f8b61ba91007beb9985079d72cf350dd10108c6960949e56908c11d7ad47607c6d129b71841b4cf2f7d7bf8aa66525d957fd6a19957900d94e
    HEAD_REF main
    PATCHES
        001-fix-asio.patch
)

vcpkg_check_features(OUT_FEATURE_OPTIONS FEATURE_OPTIONS
    FEATURES
        ssl     glaze_ENABLE_SSL
        asio    GLAZE_VCPKG_ENABLE_ASIO
)

# GLAZE_VCPKG_ENABLE_ASIO is substituted into the installed glazeConfig.cmake by
# 001-fix-asio.patch. It is listed as maybe-unused because upstream's CMakeLists
# never reads it -- it exists purely to travel into the config template.
vcpkg_cmake_configure(
    SOURCE_PATH "${SOURCE_PATH}"
    OPTIONS
        ${FEATURE_OPTIONS}
        -Dglaze_DEVELOPER_MODE=OFF
        -Dglaze_BUILD_EXAMPLES=OFF
        -Dglaze_EETF_FORMAT=OFF
    MAYBE_UNUSED_VARIABLES
        GLAZE_VCPKG_ENABLE_ASIO
)

vcpkg_cmake_install()
vcpkg_cmake_config_fixup()

# Only force the Asio path on when the feature asked for it. Without the
# feature the upstream __has_include guard is left alone, so the header simply
# compiles to nothing instead of demanding a dependency that was not installed.
if("asio" IN_LIST FEATURES)
    vcpkg_replace_string("${CURRENT_PACKAGES_DIR}/include/glaze/ext/glaze_asio.hpp" "#if __has_include(<asio.hpp>) && !defined(GLZ_USE_BOOST_ASIO)" "#if 1")
endif()

file(REMOVE_RECURSE "${CURRENT_PACKAGES_DIR}/debug")

vcpkg_install_copyright(FILE_LIST "${SOURCE_PATH}/LICENSE")
file(INSTALL "${CMAKE_CURRENT_LIST_DIR}/usage" DESTINATION "${CURRENT_PACKAGES_DIR}/share/${PORT}")
