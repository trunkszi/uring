/** @file @brief Private seam between the runner entry point, the probe workloads and the two Tier 2 gates. */
#pragma once
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace uring::verify {
// kUnavailable separates "the host cannot measure" from both a pass and a failed gate.
enum class ExitCode : int { kPassed = 0, kFailed = 1, kUsage = 2, kUnavailable = 3 };

struct Workload {
  std::string_view probe;
  // Second symbol of a paired life cycle; empty when the loop drives one probe.
  std::string_view companion;
  std::uint64_t (*run)(std::uint64_t iterations) noexcept;
  // Value of one operation from plain arithmetic, independent of the library under test.
  std::uint64_t (*expected)(std::uint64_t index) noexcept;
};

using Selection = std::vector<const Workload*>;

[[nodiscard]] std::span<const Workload> Workloads() noexcept;
[[nodiscard]] const Workload* FindWorkload(std::string_view probe) noexcept;
[[nodiscard]] std::uint64_t ExpectedChecksum(const Workload& workload, std::uint64_t iterations) noexcept;

[[nodiscard]] ExitCode RunPmuGate(const Selection& selection, std::uint64_t iterations, int core) noexcept;
[[nodiscard]] ExitCode RunGem5Gate(const Selection& selection, std::string_view cpu) noexcept;
[[nodiscard]] ExitCode RunGuestProbe(std::string_view probe, std::string_view iterations) noexcept;
}  // namespace uring::verify
