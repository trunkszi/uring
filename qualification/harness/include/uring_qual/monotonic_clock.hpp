#pragma once
#include <time.h>

#include <cstdint>

namespace uring::qual {
/** CLOCK_MONOTONIC in nanoseconds. The vDSO serves it, so it adds no system call to a measured window. */
[[nodiscard]] inline std::uint64_t MonotonicNs() noexcept {
  timespec now{};
  ::clock_gettime(CLOCK_MONOTONIC, &now);
  return static_cast<std::uint64_t>(now.tv_sec) * 1'000'000'000U + static_cast<std::uint64_t>(now.tv_nsec);
}
}  // namespace uring::qual
