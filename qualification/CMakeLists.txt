cmake_minimum_required(VERSION 4.0)
project(uring_qualification DESCRIPTION "Qualification programs for uring" LANGUAGES C CXX)

set(URING_QUAL_PROFILE "" CACHE STRING "Instrumentation of this tree: release, asan-fuzz or tsan")
set_property(CACHE URING_QUAL_PROFILE PROPERTY STRINGS release asan-fuzz tsan)
if(NOT URING_QUAL_PROFILE MATCHES "^(release|asan-fuzz|tsan)$")
  message(FATAL_ERROR "Configure with a qual-clang-* preset; URING_QUAL_PROFILE is '${URING_QUAL_PROFILE}'")
endif()
# Sanitizer flags live in the Release flag variables, so any other build type drops them silently.
if(NOT CMAKE_BUILD_TYPE STREQUAL "Release")
  message(FATAL_ERROR "Qualification presets require CMAKE_BUILD_TYPE=Release")
endif()

set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

foreach(option IN ITEMS URING_BUILD_TESTS URING_BUILD_EXAMPLES URING_BUILD_BENCHES URING_BUILD_TOOLS URING_INSTALL_PACKAGE)
  set(${option} OFF CACHE BOOL "" FORCE)
endforeach()
add_subdirectory(.. uring_core EXCLUDE_FROM_ALL)

add_library(uring_qual_harness INTERFACE)
target_include_directories(uring_qual_harness INTERFACE harness/include)
target_link_libraries(uring_qual_harness INTERFACE uring::uring)

# Replaces malloc in the programs that link it, so only allocation gates should.
add_library(uring_qual_allocation_counter STATIC EXCLUDE_FROM_ALL harness/allocation_counter.cc)
target_link_libraries(uring_qual_allocation_counter PUBLIC uring_qual_harness)
uring_enable_warnings(uring_qual_allocation_counter)

function(uring_add_qual_executable target)
  cmake_parse_arguments(PARSE_ARGV 1 ARG "" "" "SOURCES")
  if(NOT ARG_SOURCES OR ARG_UNPARSED_ARGUMENTS)
    message(FATAL_ERROR "uring_add_qual_executable(<target> SOURCES <file>...)")
  endif()
  add_executable(${target} ${ARG_SOURCES})
  target_link_libraries(${target} PRIVATE uring_qual_harness)
  uring_enable_warnings(${target})
endfunction()

# Declares nothing outside the asan-fuzz tree, where libFuzzer has no instrumentation to drive.
function(uring_add_qual_fuzz_target target)
  if(NOT target MATCHES "^fuzz_")
    message(FATAL_ERROR "libFuzzer target '${target}' must start with fuzz_")
  endif()
  if(URING_QUAL_PROFILE STREQUAL "asan-fuzz")
    uring_add_qual_executable(${target} ${ARGN})
    target_compile_options(${target} PRIVATE -fsanitize=fuzzer)
    target_link_options(${target} PRIVATE -fsanitize=fuzzer)
  endif()
endfunction()

uring_add_qual_executable(qual_harness_unit SOURCES harness/harness_unit_test.cc)
target_link_libraries(qual_harness_unit PRIVATE uring_qual_allocation_counter)

foreach(pillar IN ITEMS model ub_dma stress fuzz paced soak)
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${pillar}/CMakeLists.txt")
    add_subdirectory(${pillar})
  endif()
endforeach()

# Only the release profile has the interposer, so only its unit test can count real system calls.
if(TARGET uring_fault_inject)
  add_dependencies(qual_harness_unit uring_fault_inject)
  target_compile_definitions(qual_harness_unit PRIVATE
    "URING_QUAL_INTERPOSER=\"$<TARGET_FILE_NAME:uring_fault_inject>\"")
endif()
