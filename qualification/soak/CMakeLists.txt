# Races, leaks and cache traffic are only representative in the optimized tree.
if(URING_QUAL_PROFILE STREQUAL "release")
  uring_add_qual_executable(c2c_workload SOURCES c2c_workload.cpp)
  uring_add_qual_executable(mixed_soak SOURCES mixed_soak.cpp)
endif()
