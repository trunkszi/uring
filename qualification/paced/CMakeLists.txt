# "uring" as a link item would name this repository's own target, so the C baseline needs the library path.
find_library(LIBURING_C_LIBRARY NAMES uring PATHS /usr/lib/x86_64-linux-gnu NO_DEFAULT_PATH)
# Latency and allocation gates are meaningless in an instrumented tree.
if(NOT URING_QUAL_PROFILE STREQUAL "release")
  return()
endif()
if(LIBURING_C_LIBRARY)
  message(STATUS "C liburing baseline: ${LIBURING_C_LIBRARY}")
  uring_add_qual_executable(paced_bench SOURCES paced_bench.cpp)
  target_link_libraries(paced_bench PRIVATE uring_qual_allocation_counter "${LIBURING_C_LIBRARY}")
else()
  message(STATUS "paced_bench is unavailable: no C liburing")
endif()
