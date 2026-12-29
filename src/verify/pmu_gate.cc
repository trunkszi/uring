#include <cpuid.h>
#include <linux/perf_event.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <expected>
#include <uring/sys/unique_fd.hpp>

#include "verify.hpp"

namespace uring::verify {
namespace {
constexpr double kMinimumActiveRatio = 0.99;
constexpr double kMaximumBranchMissesPerOp = 0.005;
constexpr std::size_t kMaximumEvents = 5;
constexpr int kRounds = 5;

struct Event {
  std::uint32_t type;
  std::uint64_t config;
};
constexpr std::array kCoreEvents{
    Event{PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES},
    Event{PERF_TYPE_HARDWARE, PERF_COUNT_HW_INSTRUCTIONS},
    Event{PERF_TYPE_HARDWARE, PERF_COUNT_HW_BRANCH_MISSES},
};
// AMD places event bits 8-11 at config bits 32-35, so PMCx1A0 is 0x1'0000'00A0 plus its unit mask.
constexpr std::array kZenSlotEvents{
    Event{PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES},
    Event{PERF_TYPE_RAW, 0x0'0000'00C1},  // ex_ret_ops
    Event{PERF_TYPE_RAW, 0x0'0000'07AA},  // de_src_op_disp.all
    Event{PERF_TYPE_RAW, 0x1'0000'01A0},  // de_no_dispatch_per_slot.no_ops_from_frontend
    Event{PERF_TYPE_RAW, 0x1'0000'1EA0},  // de_no_dispatch_per_slot.backend_stalls
};
constexpr std::size_t kCycleKey = 0;
constexpr std::size_t kBranchMissKey = 2;
using Counts = std::array<double, kMaximumEvents>;

constexpr bool OwnedCounters(std::uint64_t running, std::uint64_t enabled) noexcept {
  return enabled != 0 && static_cast<double>(running) >= kMinimumActiveRatio * static_cast<double>(enabled);
}
constexpr ExitCode JudgeBranchMisses(double misses, double operations) noexcept {
  return misses / operations <= kMaximumBranchMissesPerOp ? ExitCode::kPassed : ExitCode::kFailed;
}
// The limits are pinned here, so loosening one stops the runner from compiling.
static_assert(OwnedCounters(1000, 1000) && OwnedCounters(990, 1000) && !OwnedCounters(989, 1000) && !OwnedCounters(0, 0));
static_assert(JudgeBranchMisses(1000, 200'000) == ExitCode::kPassed && JudgeBranchMisses(1001, 200'000) == ExitCode::kFailed);

struct Failure {
  ExitCode code;
  const char* step;
  int error;
};

// Dispatch slots per cycle on cores with the Zen 4/5 slot events; zero elsewhere.
unsigned ZenSlotWidth() noexcept {
  unsigned eax = 0;
  unsigned ebx = 0;
  unsigned ecx = 0;
  unsigned edx = 0;
  if (__get_cpuid(0, &eax, &ebx, &ecx, &edx) == 0) return 0;
  std::array<char, 12> vendor{};
  std::memcpy(vendor.data(), &ebx, sizeof(ebx));
  std::memcpy(vendor.data() + 4, &edx, sizeof(edx));
  std::memcpy(vendor.data() + 8, &ecx, sizeof(ecx));
  if (std::string_view{vendor.data(), vendor.size()} != "AuthenticAMD" || __get_cpuid(1, &eax, &ebx, &ecx, &edx) == 0) return 0;
  const unsigned family = ((eax >> 8U) & 0xFU) + ((eax >> 20U) & 0xFFU);
  const unsigned model = ((eax >> 4U) & 0xFU) | ((eax >> 12U) & 0xF0U);
  if (family == 0x1A) return 8;
  const bool zen4 = (model >= 0x10 && model <= 0x1F) || (model >= 0x60 && model <= 0xAF);
  return family == 0x19 && zen4 ? 6 : 0;
}

std::expected<Counts, Failure> Measure(const Workload& workload, std::uint64_t iterations, std::uint64_t checksum,
                                       std::span<const Event> events) noexcept {
  std::array<sys::UniqueFd, kMaximumEvents> counters;
  for (std::size_t index = 0; index < events.size(); ++index) {
    perf_event_attr attributes{};
    attributes.size = sizeof(attributes);
    attributes.type = events[index].type;
    attributes.config = events[index].config;
    attributes.disabled = index == 0 ? 1 : 0;
    // A pinned group either owns its counters or reports an error; it never multiplexes silently.
    attributes.pinned = index == 0 ? 1 : 0;
    attributes.exclude_kernel = 1;
    attributes.exclude_hv = 1;
    attributes.read_format = PERF_FORMAT_GROUP | PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING;
    const int leader = index == 0 ? -1 : counters[0].get();
    const auto opened = ::syscall(SYS_perf_event_open, &attributes, 0, -1, leader, PERF_FLAG_FD_CLOEXEC);
    if (opened < 0) return std::unexpected(Failure{ExitCode::kUnavailable, "perf_event_open", errno});
    auto adopted = sys::UniqueFd::Adopt(static_cast<std::int32_t>(opened));
    if (!adopted) return std::unexpected(Failure{ExitCode::kUnavailable, "perf_event_open", EBADF});
    counters[index] = std::move(*adopted);
  }
  const int leader = counters[0].get();
  if (::ioctl(leader, PERF_EVENT_IOC_RESET, PERF_IOC_FLAG_GROUP) < 0 ||
      ::ioctl(leader, PERF_EVENT_IOC_ENABLE, PERF_IOC_FLAG_GROUP) < 0)
    return std::unexpected(Failure{ExitCode::kUnavailable, "PERF_EVENT_IOC_ENABLE", errno});
  const auto measured = workload.run(iterations);
  if (::ioctl(leader, PERF_EVENT_IOC_DISABLE, PERF_IOC_FLAG_GROUP) < 0)
    return std::unexpected(Failure{ExitCode::kUnavailable, "PERF_EVENT_IOC_DISABLE", errno});
  if (measured != checksum) return std::unexpected(Failure{ExitCode::kFailed, "measured checksum mismatch", 0});

  struct {
    std::uint64_t count;
    std::uint64_t enabled;
    std::uint64_t running;
    std::array<std::uint64_t, kMaximumEvents> values;
  } sample{};
  const auto bytes = ::read(leader, &sample, sizeof(sample));
  if (bytes <= 0 || sample.count != events.size())
    return std::unexpected(Failure{ExitCode::kUnavailable, "PMU group was not scheduled", bytes < 0 ? errno : EBUSY});
  if (!OwnedCounters(sample.running, sample.enabled) || sample.values[0] == 0)
    return std::unexpected(Failure{ExitCode::kUnavailable, "PMU group ran for less than 99% of the measurement", EBUSY});
  Counts counts{};
  for (std::size_t index = 0; index < events.size(); ++index) counts[index] = static_cast<double>(sample.values[index]);
  return counts;
}

// Interrupts and an SMT sibling only ever add events, so the round with the lowest key count is the least disturbed one;
// a cost that belongs to the probe repeats in every round and still reaches the gate.
std::expected<Counts, Failure> MeasureQuietest(const Workload& workload, std::uint64_t iterations, std::uint64_t checksum,
                                               std::span<const Event> events, std::size_t key) noexcept {
  auto best = Measure(workload, iterations, checksum, events);
  for (int round = 1; round < kRounds && best; ++round) {
    const auto next = Measure(workload, iterations, checksum, events);
    if (!next || (*next)[key] < (*best)[key]) best = next;
  }
  return best;
}

ExitCode Report(const Workload& workload, const Failure& failure) noexcept {
  std::fprintf(stderr, "pmu-gate: %s: %s%s%s\n", workload.probe.data(), failure.step, failure.error != 0 ? ": " : "",
               failure.error != 0 ? std::strerror(failure.error) : "");
  if (failure.code != ExitCode::kUnavailable) return failure.code;
  std::array<char, 16> paranoid{"unknown"};
  if (auto* file = std::fopen("/proc/sys/kernel/perf_event_paranoid", "re"); file != nullptr) {
    if (std::fgets(paranoid.data(), static_cast<int>(paranoid.size()), file) != nullptr)
      paranoid[std::strcspn(paranoid.data(), "\n")] = '\0';
    std::fclose(file);
  }
  std::fprintf(stderr,
               "pmu-gate: UNAVAILABLE, no hardware evidence was collected (kernel.perf_event_paranoid=%s).\n"
               "pmu-gate: grant CAP_PERFMON, set kernel.perf_event_paranoid<=2, allow perf_event_open in the container\n"
               "pmu-gate: seccomp profile, and make sure no other profiler holds the counters.\n",
               paranoid.data());
  return failure.code;
}
}  // namespace

ExitCode RunPmuGate(const Selection& selection, std::uint64_t iterations, int core) noexcept {
  cpu_set_t affinity;
  CPU_ZERO(&affinity);
  if (core < CPU_SETSIZE) CPU_SET(static_cast<std::size_t>(core), &affinity);
  if (core >= CPU_SETSIZE || ::sched_setaffinity(0, sizeof(affinity), &affinity) != 0) {
    std::fprintf(stderr, "pmu-gate: UNAVAILABLE, cannot pin to core %d; select an allowed core with --core\n", core);
    return ExitCode::kUnavailable;
  }
  const unsigned width = ZenSlotWidth();
  std::printf("pmu-gate: core=%d iterations=%llu rounds=%d slot_width=%u (counts include the driving loop)\n", core,
              static_cast<unsigned long long>(iterations), kRounds, width);
  std::printf("%-32s %9s %9s %6s %10s %8s %8s %8s %8s\n", "probe", "cycles/op", "insts/op", "ipc", "brmiss/op", "retire%",
              "badspec%", "front%", "back%");
  auto verdict = ExitCode::kPassed;
  for (const auto* workload : selection) {
    const auto checksum = ExpectedChecksum(*workload, iterations);
    if (workload->run(iterations) != checksum) return Report(*workload, {ExitCode::kFailed, "checksum mismatch", 0});
    const auto counts = MeasureQuietest(*workload, iterations, checksum, kCoreEvents, kBranchMissKey);
    if (!counts) return Report(*workload, counts.error());
    const auto operations = static_cast<double>(iterations);
    const auto [cycles, instructions, misses, unused3, unused4] = *counts;
    std::printf("%-32s %9.3f %9.3f %6.2f %10.6f", workload->probe.data(), cycles / operations, instructions / operations,
                instructions / cycles, misses / operations);
    if (width != 0) {
      const auto slots = MeasureQuietest(*workload, iterations, checksum, kZenSlotEvents, kCycleKey);
      if (!slots) {
        std::printf("\n");
        return Report(*workload, slots.error());
      }
      const auto [slot_cycles, retired, dispatched, frontend, backend] = *slots;
      const double scale = 100.0 / (slot_cycles * width);
      std::printf(" %8.2f %8.2f %8.2f %8.2f\n", retired * scale, std::max(0.0, dispatched - retired) * scale, frontend * scale,
                  backend * scale);
    } else {
      std::printf(" %8s %8s %8s %8s\n", "n/a", "n/a", "n/a", "n/a");
    }
    if (JudgeBranchMisses(misses, operations) != ExitCode::kPassed) {
      std::fprintf(stderr, "pmu-gate: %s: branch misses/op %.6f exceed %.3f\n", workload->probe.data(), misses / operations,
                   kMaximumBranchMissesPerOp);
      verdict = ExitCode::kFailed;
    }
  }
  std::printf("pmu-gate: %s (%zu workloads, checksums verified)\n", verdict == ExitCode::kPassed ? "PASS" : "FAIL",
              selection.size());
  return verdict;
}
}  // namespace uring::verify
