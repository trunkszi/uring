# "uring" as a link item would name this repository's own target, so the C baseline needs the library path.
find_library(LIBURING_C_LIBRARY NAMES uring PATHS /usr/lib/x86_64-linux-gnu NO_DEFAULT_PATH)
if(LIBURING_C_LIBRARY)
  message(STATUS "C liburing baseline: ${LIBURING_C_LIBRARY}")
else()
  message(STATUS "C liburing baseline is unavailable")
endif()
