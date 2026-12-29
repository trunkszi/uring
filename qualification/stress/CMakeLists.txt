# The injector forwards system calls from a signal handler, which no sanitizer runtime supports.
if(URING_QUAL_PROFILE STREQUAL "release" AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/interposer.c")
  add_library(uring_fault_inject SHARED interposer.c)
  target_compile_options(uring_fault_inject PRIVATE -Wall -Wextra)
endif()
