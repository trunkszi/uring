#pragma once
#include <sched.h>

#include <cerrno>
#include <expected>
#include <system_error>

namespace uring::qual {
/** Restricts the calling thread to one CPU. The thread already runs there when this returns. */
[[nodiscard]] inline std::expected<void, std::errc> PinThread(unsigned cpu) noexcept {
  if (cpu >= CPU_SETSIZE) return std::unexpected(std::errc::invalid_argument);
  cpu_set_t set;
  CPU_ZERO(&set);
  CPU_SET(cpu, &set);
  if (::sched_setaffinity(0, sizeof(set), &set) != 0) return std::unexpected(static_cast<std::errc>(errno));
  return {};
}
}  // namespace uring::qual
