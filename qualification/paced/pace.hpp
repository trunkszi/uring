#pragma once
#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <concepts>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <optional>
#include <type_traits>
#include <uring_qual/allocation_counter.hpp>
#include <uring_qual/latency_histogram.hpp>
#include <uring_qual/monotonic_clock.hpp>
#include <uring_qual/syscall_window.hpp>
#include <utility>

#include "failure.hpp"

namespace uring::qual::paced {
/**
 * Carries out numbered operations. Start returns false while the engine is at its depth limit. Reap makes
 * progress without blocking and passes every finished operation to its argument once.
 */
template <class E>
concept PacedEngine = requires(E& engine, std::uint64_t op, void (*finished)(std::uint64_t) noexcept) {
  { engine.Start(op) } noexcept -> std::same_as<Outcome<bool>>;
  { engine.Reap(finished) } noexcept -> std::same_as<Outcome<void>>;
};

/** An operation that has finished by the time Perform returns. */
template <class T>
concept BlockingOperation = requires(T& operation, std::uint64_t op) {
  { operation.Perform(op) } noexcept -> std::same_as<Outcome<void>>;
};

/** Paces a blocking operation, one at a time. */
template <BlockingOperation T>
class Blocking {
 public:
  explicit Blocking(T& operation) noexcept : operation_(operation) {}

  [[nodiscard]] Outcome<bool> Start(std::uint64_t op) noexcept {
    if (finished_) return false;
    if (auto done = operation_.Perform(op); !done) return std::unexpected(done.error());
    finished_ = op;
    return true;
  }
  template <class Finished>
  [[nodiscard]] Outcome<void> Reap(Finished&& finished) noexcept {
    if (finished_) finished(*std::exchange(finished_, std::nullopt));
    return {};
  }

 private:
  T& operation_;
  std::optional<std::uint64_t> finished_;
};

struct Load {
  std::uint64_t rate_ops_s;
  std::chrono::nanoseconds warmup, duration;
};

/** A violation committed once in the measured window, so that the gate can be seen to work. */
enum class Injection : std::uint8_t { kNone, kAllocation, kSyscall };

struct Instruments {
  bool count_syscalls = false;
  Injection injection = Injection::kNone;
};

struct Measurement {
  LatencySummary latency;
  double throughput_ops_s, offered_ops_s;
  std::uint64_t operations, steady_allocs;
};

namespace detail {
inline constexpr std::uint64_t kNsPerSecond = 1'000'000'000;

/**
 * Runs operations at a fixed interval and records each latency from its scheduled time. A late start or a
 * full engine never moves the schedule, so a stall is charged to every operation that was due meanwhile.
 * Returns the time from the first due operation to the last completion.
 */
template <PacedEngine E, class Record>
[[nodiscard]] Outcome<std::uint64_t> Drive(E& engine, std::uint64_t interval_ns, std::uint64_t operations,
                                           Record&& record) noexcept {
  const auto first_due = MonotonicNs() + interval_ns;
  const auto give_up = first_due + 10 * operations * interval_ns + 10 * kNsPerSecond;
  auto next_due = first_due;
  auto last_finish = first_due;
  std::uint64_t started = 0, finished = 0;
  while (finished < operations) {
    const auto now = MonotonicNs();
    while (started < operations && next_due <= now) {
      const auto accepted = engine.Start(started);
      if (!accepted) return std::unexpected(accepted.error());
      if (!*accepted) break;
      ++started;
      next_due += interval_ns;
    }
    const auto reaped = engine.Reap([&](std::uint64_t op) noexcept {
      last_finish = MonotonicNs();
      record(op, last_finish - (first_due + op * interval_ns));
      ++finished;
    });
    if (!reaped) return std::unexpected(reaped.error());
    if (now > give_up) return Fail("keep up with the offered rate", ETIMEDOUT);
  }
  return last_finish - first_due;
}

inline void Commit(Injection injection) noexcept {
  switch (injection) {
    case Injection::kNone:
      return;
    case Injection::kAllocation: {
      // The volatile pointer keeps the compiler from removing the pair.
      void* volatile block = std::malloc(sizeof(std::uint64_t));
      std::free(block);
      return;
    }
    case Injection::kSyscall:
      static_cast<void>(::fcntl(STDERR_FILENO, F_GETFD));
      return;
  }
}
}  // namespace detail

/** Warms the engine up, drains it, and measures the steady state. */
template <PacedEngine E>
[[nodiscard]] Outcome<Measurement> Measure(E& engine, const Load& load, Instruments instruments) noexcept {
  if (load.rate_ops_s == 0 || load.rate_ops_s > detail::kNsPerSecond) return Fail("use the requested rate", EINVAL);
  const auto interval_ns = detail::kNsPerSecond / load.rate_ops_s;
  const auto measured = static_cast<std::uint64_t>(load.duration.count()) / interval_ns;
  if (measured == 0) return Fail("fit an operation into the duration", EINVAL);
  const auto histogram = std::make_unique<LatencyHistogram>();
  const auto warmed = detail::Drive(engine, interval_ns, static_cast<std::uint64_t>(load.warmup.count()) / interval_ns,
                                    [](std::uint64_t, std::uint64_t) noexcept {});
  if (!warmed) return std::unexpected(warmed.error());

  std::optional<SyscallWindow> syscalls;
  if (instruments.count_syscalls) {
    auto opened = SyscallWindow::Open();
    if (!opened) return Fail("open the system call window, which needs the preloaded interposer", ENOENT);
    syscalls.emplace(std::move(*opened));
  }
  const AllocationWindow allocations;
  const auto elapsed = detail::Drive(engine, interval_ns, measured, [&](std::uint64_t op, std::uint64_t latency_ns) noexcept {
    histogram->Record(latency_ns);
    if (op == measured / 2) detail::Commit(instruments.injection);
  });
  const auto steady_allocs = allocations.Count();
  syscalls.reset();
  if (!elapsed) return std::unexpected(elapsed.error());

  const auto per_second = static_cast<double>(detail::kNsPerSecond);
  return Measurement{
      .latency = histogram->Summarize(),
      .throughput_ops_s =
          static_cast<double>(measured) * per_second / static_cast<double>(std::max<std::uint64_t>(*elapsed, 1)),
      .offered_ops_s = per_second / static_cast<double>(interval_ns),
      .operations = measured,
      .steady_allocs = steady_allocs,
  };
}
}  // namespace uring::qual::paced
