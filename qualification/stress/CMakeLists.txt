# The injector forwards system calls from a signal handler, which no sanitizer runtime supports.
if(URING_QUAL_PROFILE STREQUAL "release" AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/interposer.c")
  add_library(uring_fault_inject SHARED interposer.c)
  target_compile_options(uring_fault_inject PRIVATE -Wall -Wextra)
endif()

if(URING_QUAL_PROFILE STREQUAL "release")
  find_package(Threads REQUIRED)
  uring_add_qual_executable(mode_matrix_stress SOURCES mode_matrix_stress.cpp)
  uring_add_qual_executable(signal_overflow_stress SOURCES signal_overflow_stress.cpp)
  target_link_libraries(signal_overflow_stress PRIVATE Threads::Threads)
endif()
