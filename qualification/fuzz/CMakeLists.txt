# The oracle must describe the running kernel. Distribution headers can be older and lack zcrx.h and query.h.
set(uapi_include "/lib/modules/${CMAKE_HOST_SYSTEM_VERSION}/build/include/uapi")
if(URING_QUAL_PROFILE STREQUAL "release" AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/abi_oracle_c.c")
  if(EXISTS "${uapi_include}/linux/io_uring.h")
    # Kernel UAPI headers include linux/compiler.h, which only exists inside the kernel tree.
    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/uapi_shim/linux/compiler.h" "")
    add_executable(abi_oracle_c abi_oracle_c.c)
    target_compile_definitions(abi_oracle_c PRIVATE __EXPORTED_HEADERS__ "__user=")
    target_include_directories(abi_oracle_c PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/uapi_shim" "${uapi_include}")
    target_compile_options(abi_oracle_c PRIVATE -Wall -Wextra)
  else()
    message(STATUS "abi_oracle_c is unavailable: no UAPI headers at ${uapi_include}")
  endif()
endif()

if(URING_QUAL_PROFILE STREQUAL "release")
  uring_add_qual_executable(uapi_oracle_cpp SOURCES uapi_oracle_cpp.cpp)
endif()

uring_add_qual_fuzz_target(fuzz_uapi_cqe SOURCES fuzz_uapi_cqe.cpp)
uring_add_qual_fuzz_target(fuzz_slab_stateful SOURCES fuzz_slab_stateful.cpp)
uring_add_qual_fuzz_target(fuzz_payload_route SOURCES fuzz_payload_route.cpp)
uring_add_qual_fuzz_target(fuzz_buffer_ring SOURCES fuzz_buffer_ring.cpp)
