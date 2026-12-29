// Pillar 3 stress probe: high-frequency SIGUSR1 interruption combined with CQ overflow
// (IORING_SQ_CQ_OVERFLOW), TASKRUN, SQPOLL (with verified idle wakeup), REGISTERED_FD_ONLY,
// and combined SQPOLL + REGISTERED_FD_ONLY rings.
#include <pthread.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <uring/abi/uapi_io_uring.hpp>
#include <uring/core/proactor.hpp>
#include <uring/ops/core.hpp>
#include <uring/ops/fs.hpp>
#include <uring/ring/ring.hpp>
#include <uring/sys/unique_fd.hpp>
#include <uring_qual/case_record.hpp>
#include <uring_qual/monotonic_clock.hpp>
#include <uring_qual/proc_snapshot.hpp>
#include <vector>

namespace {
using namespace uring::qual;

std::atomic<std::uint64_t> g_sigusr1_count{0};

void HandleSigusr1(int) noexcept { g_sigusr1_count.fetch_add(1U, std::memory_order_relaxed); }

struct Options {
  std::vector<std::uint32_t> ring_entries{4U, 8U};
  std::uint64_t signal_hz{2000U};
  std::uint64_t duration_s{5U};
};

struct OverflowStats {
  std::uint64_t total_ops{0};
  std::uint64_t overflow_ops{0};
  std::uint64_t taskrun_ops{0};
  std::uint64_t sqpoll_ops{0};
  std::uint64_t registered_fd_ops{0};
  std::uint64_t sqpoll_registered_fd_ops{0};
  std::uint64_t cq_overflow_events{0};
  std::uint64_t sqpoll_wakeups_observed{0};
  std::uint64_t sqpoll_registered_fd_wakeups{0};
  std::uint64_t eintr_observed{0};
  std::uint64_t bad_results{0};
  std::uint64_t lost_ops{0};
  bool sqpoll_supported{false};
  bool registered_fd_supported{false};
  bool emitted_record{false};
  std::uint64_t start_ns{0};
  std::string failure;
};

[[nodiscard]] bool ParseU64(std::string_view text, std::uint64_t& out) noexcept {
  const auto res = std::from_chars(text.data(), text.data() + text.size(), out);
  return res.ec == std::errc{} && res.ptr == text.data() + text.size();
}

[[nodiscard]] bool ParseEntriesList(std::string_view text, std::vector<std::uint32_t>& out) {
  out.clear();
  while (!text.empty()) {
    const auto comma = text.find(',');
    const auto item = comma == std::string_view::npos ? text : text.substr(0, comma);
    std::uint64_t val = 0;
    if (!ParseU64(item, val) || val == 0 || val > 1024U) return false;
    out.push_back(static_cast<std::uint32_t>(val));
    if (comma == std::string_view::npos) break;
    text.remove_prefix(comma + 1);
  }
  return !out.empty();
}

// Wait across SIGUSR1 EINTR until the kernel SQPOLL thread genuinely parks (IORING_SQ_NEED_WAKEUP).
[[nodiscard]] bool WaitForSqPollIdle(uring::Proactor& proactor, std::uint64_t timeout_ns) noexcept {
  const auto deadline = MonotonicNs() + timeout_ns;
  while (MonotonicNs() < deadline) {
    if (proactor.Backend().Sq().NeedsWakeup()) return true;
    const timespec step{.tv_sec = 0, .tv_nsec = 2'000'000};
    ::nanosleep(&step, nullptr);
  }
  return proactor.Backend().Sq().NeedsWakeup();
}

// Retry movable operations (KernelRing setup / Shutdown) only on transient EINTR.
template <class Fn>
[[nodiscard]] auto RetryOnIntr(Fn&& fn) noexcept {
  for (int attempt = 0; attempt < 32; ++attempt) {
    auto res = fn();
    if (res || res.error() != uring::UringErrorCode::kInterrupted) return res;
  }
  return fn();
}

void WriteAllFd(int fd, std::string_view text) noexcept {
  while (!text.empty()) {
    const auto written = ::write(fd, text.data(), text.size());
    if (written < 0 && errno == EINTR) continue;
    if (written <= 0) break;
    text.remove_prefix(static_cast<std::size_t>(written));
  }
}

[[nodiscard]] bool WriteSignalOverflowRecord(const OverflowStats& stats, bool ok, bool shutdown_failed,
                                             std::size_t shutdown_in_flight,
                                             std::optional<uring::UringErrorCode> shutdown_err) {
  const auto elapsed = std::chrono::nanoseconds(MonotonicNs() - stats.start_ns);
  const std::uint64_t sigusr1_delivered = g_sigusr1_count.load(std::memory_order_relaxed);
  auto rec = CaseRecord("stress_signal_overflow", Engine::kUring, ok ? CaseStatus::kPass : CaseStatus::kFail, elapsed)
                 .Metric("total_ops", stats.total_ops)
                 .Metric("overflow_ops", stats.overflow_ops)
                 .Metric("taskrun_ops", stats.taskrun_ops)
                 .Metric("sqpoll_ops", stats.sqpoll_ops)
                 .Metric("registered_fd_ops", stats.registered_fd_ops)
                 .Metric("sqpoll_registered_fd_ops", stats.sqpoll_registered_fd_ops)
                 .Metric("cq_overflow_events", stats.cq_overflow_events)
                 .Metric("sqpoll_wakeups_observed", stats.sqpoll_wakeups_observed)
                 .Metric("sqpoll_registered_fd_wakeups", stats.sqpoll_registered_fd_wakeups)
                 .Metric("sigusr1_delivered", sigusr1_delivered)
                 .Metric("eintr_observed", stats.eintr_observed)
                 .Metric("bad_results", stats.bad_results)
                 .Metric("lost_ops", stats.lost_ops)
                 .Metric("sqpoll_supported", stats.sqpoll_supported)
                 .Metric("registered_fd_supported", stats.registered_fd_supported);
  if (!ok) rec.Metric("reason", stats.failure.empty() ? "stress_signal_overflow failed" : stats.failure);
  if (shutdown_failed) {
    rec.Metric("shutdown_failed", true);
    rec.Metric("shutdown_in_flight", static_cast<std::uint64_t>(shutdown_in_flight));
    if (shutdown_err) {
      rec.Metric("shutdown_error", uring::ErrorName(*shutdown_err));
      rec.Metric("shutdown_error_code", static_cast<std::uint64_t>(*shutdown_err));
    }
  }
  return rec.WriteTo(STDOUT_FILENO).has_value();
}

// Flush exact failure diagnostics to stderr and stdout JSONL before ~Proactor() can trap
// on undrained in-flight operations.
void EmitShutdownFailure(uring::Proactor& proactor, OverflowStats& stats, uring::UringErrorCode err) {
  const std::size_t in_flight = proactor.InFlight();
  const std::string_view err_name = uring::ErrorName(err);
  std::array<char, 512> buf{};
  const int n = std::snprintf(
      buf.data(), buf.size(), "signal_overflow_stress: phase failed: reason=\"%s\" in_flight=%zu shutdown_error=%.*s (%u)\n",
      stats.failure.c_str(), in_flight, static_cast<int>(err_name.size()), err_name.data(), static_cast<unsigned>(err));
  std::fflush(stderr);
  if (n > 0) {
    const auto len = std::min<std::size_t>(static_cast<std::size_t>(n), buf.size() - 1U);
    WriteAllFd(STDERR_FILENO, std::string_view(buf.data(), len));
  }
  static_cast<void>(WriteSignalOverflowRecord(stats, /*ok=*/false, /*shutdown_failed=*/true, in_flight, err));
  stats.emitted_record = true;
}

[[nodiscard]] bool FailPhase(uring::Proactor& proactor, OverflowStats& stats, std::string_view reason) {
  stats.failure.assign(reason);
  const auto res = RetryOnIntr([&]() noexcept { return proactor.Shutdown(); });
  if (!res) EmitShutdownFailure(proactor, stats, res.error());
  return false;
}

[[nodiscard]] bool ShutdownPhase(uring::Proactor& proactor, OverflowStats& stats, std::string_view reason) {
  const auto res = RetryOnIntr([&]() noexcept { return proactor.Shutdown(); });
  if (res) return true;
  stats.failure.assign(reason);
  EmitShutdownFailure(proactor, stats, res.error());
  return false;
}

[[nodiscard]] bool RunCqOverflowPhase(std::uint32_t entries, std::uint64_t phase_ns, OverflowStats& stats) {
  auto proactor =
      uring::Proactor::Builder().Entries(entries).CqEntries(entries).Mode(uring::ProactorMode::EventDriven()).Build();
  if (!proactor) {
    stats.failure = "CQ overflow proactor build failed";
    return false;
  }
  std::uint64_t done = 0;
  std::uint64_t bad = 0;
  auto disp = uring::MakeFnDispatcher([&](const uring::Delivery& d) noexcept {
    if (d.completion.result != 0) ++bad;
    ++done;
  });
  const auto end_ns = MonotonicNs() + phase_ns;

  while (MonotonicNs() < end_ns) {
    const std::uint64_t wave_start = done;
    const std::uint32_t waves = 3U;
    std::uint64_t submitted_ops = 0;
    for (std::uint32_t w = 0; w < waves; ++w) {
      for (std::uint32_t i = 0; i < entries; ++i) {
        if (!proactor->Arm(std::uint8_t{1}, uring::ops::PrepareNop())) {
          return FailPhase(*proactor, stats, "CQ overflow Arm failed");
        }
        ++submitted_ops;
      }
      auto sub = proactor->Submit();
      if (!sub) {
        if (sub.error() == uring::UringErrorCode::kInterrupted) {
          ++stats.eintr_observed;
        } else if (sub.error() != uring::UringErrorCode::kAgain && sub.error() != uring::UringErrorCode::kBusy) {
          return FailPhase(*proactor, stats, "CQ overflow Submit failed");
        }
      }
    }
    if (proactor->Backend().Sq().HasCqOverflow() || proactor->Backend().Cq().OverflowCount() > 0U) {
      ++stats.cq_overflow_events;
    }

    const auto dl = MonotonicNs() + 5'000'000'000ULL;
    while (done < wave_start + submitted_ops) {
      auto drove = proactor->Drive(uring::DriveMode::kWait, disp);
      if (!drove) {
        if (drove.error() == uring::UringErrorCode::kInterrupted) {
          ++stats.eintr_observed;
        } else if (drove.error() != uring::UringErrorCode::kAgain && drove.error() != uring::UringErrorCode::kBusy) {
          return FailPhase(*proactor, stats, "CQ overflow Drive failed");
        }
      }
      if (MonotonicNs() > dl) {
        stats.lost_ops += (wave_start + submitted_ops) - done;
        return FailPhase(*proactor, stats, "CQ overflow phase stalled / lost completions");
      }
    }
    if (bad != 0U || done != wave_start + submitted_ops) {
      stats.bad_results += bad;
      return FailPhase(*proactor, stats, "CQ overflow completion result or count mismatch");
    }
    stats.overflow_ops += submitted_ops;
    stats.total_ops += submitted_ops;
  }

  return ShutdownPhase(*proactor, stats, "CQ overflow shutdown failed");
}

[[nodiscard]] bool RunTaskrunPhase(std::uint32_t entries, std::uint64_t phase_ns, OverflowStats& stats) {
  auto proactor =
      uring::Proactor::Builder().Entries(entries).Mode(uring::ProactorMode::EventDriven()).EnableOptimizations(true).Build();
  if (!proactor) {
    stats.failure = "TASKRUN proactor build failed";
    return false;
  }
  int pfd[2]{-1, -1};
  if (::pipe2(pfd, O_NONBLOCK | O_CLOEXEC) != 0) {
    return FailPhase(*proactor, stats, "TASKRUN pipe2 failed");
  }
  auto pr = uring::sys::UniqueFd::Adopt(pfd[0]);
  auto pw = uring::sys::UniqueFd::Adopt(pfd[1]);
  std::uint64_t done = 0;
  std::uint64_t bad = 0;
  auto disp = uring::MakeFnDispatcher([&](const uring::Delivery& d) noexcept {
    const auto sub = uring::Subsystem(d.completion.token);
    if (sub == 1U) {
      if (d.completion.result != 0) ++bad;
    } else if (sub == 2U) {
      if (d.completion.result != 16) ++bad;
    } else {
      ++bad;
    }
    ++done;
  });

  const auto tw_nop = uring::ops::Nop{{.fd = -1, .operation_flags = uring::abi::kNopTw}};
  const std::array<char, 16> tx{'t', 'a', 's', 'k', 'r', 'u', 'n', '-', 's', 'i', 'g', 'u', 's', 'r', '1', '!'};
  std::array<char, 16> rx{};
  const auto end_ns = MonotonicNs() + phase_ns;

  while (MonotonicNs() < end_ns) {
    const std::uint64_t wave_start = done;
    std::uint64_t expected = 0;
    for (std::uint32_t i = 0; i < entries; ++i) {
      if (!proactor->Arm(std::uint8_t{1}, tw_nop)) {
        return FailPhase(*proactor, stats, "TASKRUN Arm(NopTw) failed");
      }
      ++expected;
    }
    if (!proactor->Arm(std::uint8_t{2}, uring::ops::PrepareWrite(pw->get(), tx.data(), 16U, 0U)) ||
        !proactor->Arm(std::uint8_t{2}, uring::ops::PrepareRead(pr->get(), rx.data(), 16U, 0U))) {
      return FailPhase(*proactor, stats, "TASKRUN pipe arm failed");
    }
    expected += 2U;

    const auto dl = MonotonicNs() + 5'000'000'000ULL;
    while (done < wave_start + expected) {
      auto drove = proactor->Drive(uring::DriveMode::kWait, disp);
      if (!drove) {
        if (drove.error() == uring::UringErrorCode::kInterrupted) {
          ++stats.eintr_observed;
        } else if (drove.error() != uring::UringErrorCode::kAgain && drove.error() != uring::UringErrorCode::kBusy) {
          return FailPhase(*proactor, stats, "TASKRUN Drive failed");
        }
      }
      if (MonotonicNs() > dl) {
        stats.lost_ops += (wave_start + expected) - done;
        return FailPhase(*proactor, stats, "TASKRUN phase stalled");
      }
    }
    if (bad != 0U || done != wave_start + expected || rx != tx) {
      stats.bad_results += bad;
      return FailPhase(*proactor, stats, "TASKRUN payload or completion error");
    }
    stats.taskrun_ops += expected;
    stats.total_ops += expected;
  }

  return ShutdownPhase(*proactor, stats, "TASKRUN shutdown failed");
}

[[nodiscard]] bool RunSqPollSignalPhase(std::uint32_t entries, std::uint64_t phase_ns, OverflowStats& stats) {
  auto proactor = uring::Proactor::Builder()
                      .Entries(entries)
                      .CqEntries(entries)
                      .Mode(uring::ProactorMode::SqPoll({.thread_idle_ms = 10U}))
                      .Build();
  if (!proactor) {
    stats.failure = "SQPOLL signal proactor build failed";
    return false;
  }
  stats.sqpoll_supported = true;
  std::uint64_t done = 0;
  std::uint64_t bad = 0;
  auto disp = uring::MakeFnDispatcher([&](const uring::Delivery& d) noexcept {
    if (d.completion.result != 0) ++bad;
    ++done;
  });

  // Exercise genuine SQPOLL idle -> IORING_SQ_NEED_WAKEUP -> wakeup under SIGUSR1.
  std::uint64_t phase_wakeups = 0;
  for (int w = 0; w < 2; ++w) {
    if (!WaitForSqPollIdle(*proactor, 250'000'000ULL)) {
      return FailPhase(*proactor, stats, "SQPOLL kernel thread did not enter NEED_WAKEUP idle state");
    }
    ++phase_wakeups;
    const std::uint64_t wave_start = done;
    for (std::uint32_t i = 0; i < entries; ++i) {
      if (!proactor->Arm(std::uint8_t{1}, uring::ops::PrepareNop())) {
        return FailPhase(*proactor, stats, "SQPOLL wakeup Arm failed");
      }
    }
    const auto dl = MonotonicNs() + 5'000'000'000ULL;
    while (done < wave_start + entries) {
      auto ticked = proactor->Tick(disp);
      if (!ticked) {
        if (ticked.error() == uring::UringErrorCode::kInterrupted) {
          ++stats.eintr_observed;
        } else if (ticked.error() != uring::UringErrorCode::kAgain && ticked.error() != uring::UringErrorCode::kBusy) {
          return FailPhase(*proactor, stats, "SQPOLL wakeup Tick failed");
        }
      }
      if (MonotonicNs() > dl) {
        stats.lost_ops += (wave_start + entries) - done;
        return FailPhase(*proactor, stats, "SQPOLL wakeup phase stalled");
      }
    }
    if (bad != 0U || done != wave_start + entries) {
      stats.bad_results += bad;
      return FailPhase(*proactor, stats, "SQPOLL wakeup completion result or count mismatch");
    }
    stats.sqpoll_ops += entries;
    stats.total_ops += entries;
  }
  stats.sqpoll_wakeups_observed += phase_wakeups;

  const auto end_ns = MonotonicNs() + phase_ns;
  while (MonotonicNs() < end_ns) {
    const std::uint64_t wave_start = done;
    const std::uint32_t count = entries * 2U;
    for (std::uint32_t i = 0; i < count; ++i) {
      if (!proactor->Arm(std::uint8_t{1}, uring::ops::PrepareNop())) {
        return FailPhase(*proactor, stats, "SQPOLL signal Arm failed");
      }
    }
    const auto dl = MonotonicNs() + 5'000'000'000ULL;
    while (done < wave_start + count) {
      auto ticked = proactor->Tick(disp);
      if (!ticked) {
        if (ticked.error() == uring::UringErrorCode::kInterrupted) {
          ++stats.eintr_observed;
        } else if (ticked.error() != uring::UringErrorCode::kAgain && ticked.error() != uring::UringErrorCode::kBusy) {
          return FailPhase(*proactor, stats, "SQPOLL signal Tick failed");
        }
      }
      if (MonotonicNs() > dl) {
        stats.lost_ops += (wave_start + count) - done;
        return FailPhase(*proactor, stats, "SQPOLL signal phase stalled");
      }
    }
    if (bad != 0U || done != wave_start + count) {
      stats.bad_results += bad;
      return FailPhase(*proactor, stats, "SQPOLL completion result or count mismatch");
    }
    stats.sqpoll_ops += count;
    stats.total_ops += count;
  }

  return ShutdownPhase(*proactor, stats, "SQPOLL signal shutdown failed");
}

[[nodiscard]] bool RunRegisteredFdOnlyPhase(std::uint32_t entries, std::uint64_t phase_ns, OverflowStats& stats) {
  auto ring = RetryOnIntr([&]() noexcept -> uring::Result<uring::KernelRing> {
    uring::abi::IoUringParams params{};
    params.flags =
        uring::BuildSingleIssuerFlags(uring::RingMode::kStandard64_16,
                                      uring::abi::kSetupNoMmap | uring::abi::kSetupRegisteredFdOnly | uring::abi::kSetupCqSize);
    params.cq_entries = entries;
    auto storage = uring::AllocateNoMmapRings(entries, params);
    if (!storage) return std::unexpected(storage.error());
    return uring::KernelRing::CreateWithParams(entries, params, false, std::move(*storage));
  });
  if (!ring) {
    stats.failure = "REGISTERED_FD_ONLY CreateWithParams failed";
    return false;
  }
  if (ring->Fd() >= 0 || !ring->HasRegisteredFd()) {
    stats.failure = "REGISTERED_FD_ONLY did not drop raw ring fd";
    return false;
  }
  auto proactor = uring::Proactor::CreateFromBackend(std::move(*ring));
  if (!proactor) {
    stats.failure = "REGISTERED_FD_ONLY CreateFromBackend failed";
    return false;
  }
  stats.registered_fd_supported = true;

  std::uint64_t done = 0;
  std::uint64_t bad = 0;
  auto disp = uring::MakeFnDispatcher([&](const uring::Delivery& d) noexcept {
    if (d.completion.result != 0) ++bad;
    ++done;
  });
  const auto end_ns = MonotonicNs() + phase_ns;

  while (MonotonicNs() < end_ns) {
    const std::uint64_t wave_start = done;
    const std::uint32_t count = entries * 3U;
    for (std::uint32_t i = 0; i < count; ++i) {
      if (!proactor->Arm(std::uint8_t{1}, uring::ops::PrepareNop())) {
        return FailPhase(*proactor, stats, "REGISTERED_FD_ONLY Arm failed");
      }
    }
    const auto dl = MonotonicNs() + 5'000'000'000ULL;
    while (done < wave_start + count) {
      auto drove = proactor->Drive(uring::DriveMode::kWait, disp);
      if (!drove) {
        if (drove.error() == uring::UringErrorCode::kInterrupted) {
          ++stats.eintr_observed;
        } else if (drove.error() != uring::UringErrorCode::kAgain && drove.error() != uring::UringErrorCode::kBusy) {
          return FailPhase(*proactor, stats, "REGISTERED_FD_ONLY Drive failed");
        }
      }
      if (MonotonicNs() > dl) {
        stats.lost_ops += (wave_start + count) - done;
        return FailPhase(*proactor, stats, "REGISTERED_FD_ONLY phase stalled");
      }
    }
    if (bad != 0U || done != wave_start + count) {
      stats.bad_results += bad;
      return FailPhase(*proactor, stats, "REGISTERED_FD_ONLY completion result or count mismatch");
    }
    stats.registered_fd_ops += count;
    stats.total_ops += count;
  }

  return ShutdownPhase(*proactor, stats, "REGISTERED_FD_ONLY shutdown failed");
}

// SQPOLL combined with NO_MMAP + REGISTERED_FD_ONLY must enter the kernel via the registered
// ring index (IORING_ENTER_REGISTERED_RING), never raw fd (-1).
[[nodiscard]] bool RunSqPollRegisteredFdOnlyPhase(std::uint32_t entries, std::uint64_t phase_ns, OverflowStats& stats) {
  auto ring = RetryOnIntr([&]() noexcept -> uring::Result<uring::KernelRing> {
    uring::abi::IoUringParams params{};
    params.flags = uring::abi::kSetupSqPoll | uring::abi::kSetupSingleIssuer | uring::abi::kSetupNoMmap |
                   uring::abi::kSetupRegisteredFdOnly | uring::abi::kSetupCqSize;
    params.cq_entries = entries;
    params.sq_thread_idle = 10U;
    auto storage = uring::AllocateNoMmapRings(entries, params);
    if (!storage) return std::unexpected(storage.error());
    return uring::KernelRing::CreateWithParams(entries, params, false, std::move(*storage));
  });
  if (!ring) {
    stats.failure = "SQPOLL+REGISTERED_FD_ONLY CreateWithParams failed";
    return false;
  }
  if (ring->Fd() >= 0 || !ring->HasRegisteredFd()) {
    stats.failure = "SQPOLL+REGISTERED_FD_ONLY did not drop raw ring fd";
    return false;
  }
  auto proactor = uring::Proactor::CreateFromBackend(std::move(*ring));
  if (!proactor) {
    stats.failure = "SQPOLL+REGISTERED_FD_ONLY CreateFromBackend failed";
    return false;
  }

  std::uint64_t done = 0;
  std::uint64_t bad = 0;
  auto disp = uring::MakeFnDispatcher([&](const uring::Delivery& d) noexcept {
    if (d.completion.result != 0) ++bad;
    ++done;
  });

  // Force genuine SQPOLL idle wakeup on a REGISTERED_FD_ONLY ring (triggers IORING_ENTER_SQ_WAKEUP | REGISTERED_RING).
  if (!WaitForSqPollIdle(*proactor, 250'000'000ULL)) {
    return FailPhase(*proactor, stats, "SQPOLL+REGISTERED_FD_ONLY did not enter NEED_WAKEUP idle state");
  }
  ++stats.sqpoll_registered_fd_wakeups;

  const auto end_ns = MonotonicNs() + phase_ns;
  bool ran_once = false;
  while (!ran_once || MonotonicNs() < end_ns) {
    ran_once = true;
    const std::uint64_t wave_start = done;
    const std::uint32_t count = entries * 2U;
    for (std::uint32_t i = 0; i < count; ++i) {
      if (!proactor->Arm(std::uint8_t{1}, uring::ops::PrepareNop())) {
        return FailPhase(*proactor, stats, "SQPOLL+REGISTERED_FD_ONLY Arm failed");
      }
    }
    const auto dl = MonotonicNs() + 5'000'000'000ULL;
    while (done < wave_start + count) {
      auto ticked = proactor->Tick(disp);
      if (!ticked) {
        if (ticked.error() == uring::UringErrorCode::kInterrupted) {
          ++stats.eintr_observed;
        } else if (ticked.error() != uring::UringErrorCode::kAgain && ticked.error() != uring::UringErrorCode::kBusy) {
          return FailPhase(*proactor, stats, "SQPOLL+REGISTERED_FD_ONLY Tick failed");
        }
      }
      if (MonotonicNs() > dl) {
        stats.lost_ops += (wave_start + count) - done;
        return FailPhase(*proactor, stats, "SQPOLL+REGISTERED_FD_ONLY phase stalled");
      }
    }
    if (bad != 0U || done != wave_start + count) {
      stats.bad_results += bad;
      return FailPhase(*proactor, stats, "SQPOLL+REGISTERED_FD_ONLY completion result or count mismatch");
    }
    stats.sqpoll_registered_fd_ops += count;
    stats.total_ops += count;
  }

  return ShutdownPhase(*proactor, stats, "SQPOLL+REGISTERED_FD_ONLY shutdown failed");
}

}  // namespace

int main(int argc, char** argv) {
  Options opts;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    const auto need_val = [&]() -> std::optional<std::string_view> {
      if (i + 1 >= argc) return std::nullopt;
      return std::string_view(argv[++i]);
    };
    if (arg == "--entries") {
      auto v = need_val();
      if (!v || !ParseEntriesList(*v, opts.ring_entries)) return 2;
    } else if (arg == "--signal-hz") {
      auto v = need_val();
      if (!v || !ParseU64(*v, opts.signal_hz) || opts.signal_hz == 0) return 2;
    } else if (arg == "--duration-s") {
      auto v = need_val();
      if (!v || !ParseU64(*v, opts.duration_s) || opts.duration_s == 0) return 2;
    } else {
      std::fprintf(stderr, "signal_overflow_stress: unknown option %s\n", argv[i]);
      return 2;
    }
  }

  const auto start_ns = MonotonicNs();
  const auto before = CaptureProcSnapshot();
  OverflowStats stats{};
  stats.start_ns = start_ns;

  struct sigaction sa{};
  sa.sa_handler = HandleSigusr1;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;  // Omit SA_RESTART so io_uring_enter observes real EINTR.
  if (::sigaction(SIGUSR1, &sa, nullptr) != 0) {
    std::fprintf(stderr, "signal_overflow_stress: sigaction(SIGUSR1) failed\n");
    return 1;
  }

  const pthread_t target_thread = ::pthread_self();
  std::atomic<bool> stop_pacer{false};
  const std::uint64_t interval_ns = std::max<std::uint64_t>(50'000ULL, 1'000'000'000ULL / opts.signal_hz);
  std::thread pacer([&]() noexcept {
    timespec next{};
    ::clock_gettime(CLOCK_MONOTONIC, &next);
    while (!stop_pacer.load(std::memory_order_relaxed)) {
      ::pthread_kill(target_thread, SIGUSR1);
      next.tv_nsec += static_cast<long>(interval_ns);
      while (next.tv_nsec >= 1'000'000'000L) {
        next.tv_sec += 1;
        next.tv_nsec -= 1'000'000'000L;
      }
      ::clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, nullptr);
    }
  });

  const std::uint64_t phase_ns =
      std::max<std::uint64_t>(150'000'000ULL, (opts.duration_s * 1'000'000'000ULL) / (opts.ring_entries.size() * 5U));

  bool ok = before.has_value();
  if (!ok) stats.failure = "initial ProcSnapshot failed";
  for (const std::uint32_t entries : opts.ring_entries) {
    if (!ok) break;
    ok = RunCqOverflowPhase(entries, phase_ns, stats) && RunTaskrunPhase(entries, phase_ns, stats) &&
         RunSqPollSignalPhase(entries, phase_ns, stats) && RunRegisteredFdOnlyPhase(entries, phase_ns, stats) &&
         RunSqPollRegisteredFdOnlyPhase(entries, phase_ns, stats);
  }

  stop_pacer.store(true, std::memory_order_relaxed);
  pacer.join();
  ::signal(SIGUSR1, SIG_DFL);

  const std::uint64_t sigusr1_delivered = g_sigusr1_count.load(std::memory_order_relaxed);
  if (ok && sigusr1_delivered == 0U) {
    ok = false;
    stats.failure = "no SIGUSR1 signals were delivered";
  }
  if (ok && stats.cq_overflow_events == 0U) {
    ok = false;
    stats.failure = "CQ overflow (IORING_SQ_CQ_OVERFLOW) was never triggered";
  }
  if (ok && (stats.sqpoll_wakeups_observed == 0U || stats.sqpoll_registered_fd_wakeups == 0U)) {
    ok = false;
    stats.failure = "SQPOLL idle wakeup was never observed";
  }
  if (ok && stats.bad_results != 0U) {
    ok = false;
    stats.failure = "non-zero completion error observed";
  }
  const auto after = CaptureProcSnapshot();
  if (ok &&
      (!after || after->fds != before->fds || after->ring_fds != before->ring_fds || after->ring_maps != before->ring_maps)) {
    ok = false;
    stats.failure = "resource leak detected in stress_signal_overflow";
  }

  if (stats.emitted_record) return 1;
  const bool wrote = WriteSignalOverflowRecord(stats, ok, /*shutdown_failed=*/false, 0U, std::nullopt);
  return (wrote && ok) ? 0 : 1;
}
