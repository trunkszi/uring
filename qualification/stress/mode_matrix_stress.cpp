// Pillar 3 stress probe: 4-mode tiny-ring matrix (EventDriven, SQPOLL, IOPOLL, SqPollIoPoll),
// fixed-buffer direct I/O loop verification, Cancel()+Drive(kWait) non-deadlock (U-B1),
// resource regression checks (U-B2, U-B4, U-B9(e)), neg_drop_enobufs_rearm, and --fault-probe.
#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <uring/abi/time.hpp>
#include <uring/core/proactor.hpp>
#include <uring/io/direct_file.hpp>
#include <uring/ops/core.hpp>
#include <uring/ops/fs.hpp>
#include <uring/resources/fixed_buffer_pool.hpp>
#include <uring/sys/unique_fd.hpp>
#include <uring_qual/case_record.hpp>
#include <uring_qual/monotonic_clock.hpp>
#include <uring_qual/proc_snapshot.hpp>
#include <vector>

#include "stress_fault_probe.hpp"
#include "stress_resource_checks.hpp"

namespace {
using namespace uring::qual;
using uring::qual::stress::MatrixStats;

struct Options {
  std::string case_id{"stress_mode_matrix"};
  std::vector<std::uint32_t> ring_entries{4U, 8U};
  std::uint64_t operations{20000U};
  std::string work_dir{"."};
  bool neg_drop_enobufs_rearm{false};
  std::uint64_t stall_ms{1000U};
  bool fault_probe{false};
  std::string target_op{"io_uring_setup"};
  std::uint32_t cycles{6U};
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

[[nodiscard]] bool RunEventDrivenTinyRing(std::uint32_t entries, std::uint64_t ops_budget, MatrixStats& stats) {
  auto proactor = uring::Proactor::Builder().Entries(entries).Mode(uring::ProactorMode::EventDriven()).Build();
  if (!proactor) {
    stats.failure = "EventDriven proactor build failed";
    return false;
  }
  std::uint64_t done = 0;
  std::uint64_t errors = 0;
  auto disp = uring::MakeFnDispatcher([&](const uring::Delivery& d) noexcept {
    if (d.completion.result != 0) ++errors;
    ++done;
  });

  const std::uint32_t burst = entries * 3U;  // Overflow SQ into DeferredQueue on every wave.
  std::uint64_t armed = 0;
  while (armed < ops_budget) {
    const std::uint64_t wave = std::min<std::uint64_t>(burst, ops_budget - armed);
    for (std::uint64_t i = 0; i < wave; ++i) {
      auto tok = proactor->Arm(std::uint8_t{1}, uring::ops::PrepareNop());
      if (!tok) {
        stats.failure = "EventDriven Arm(Nop) failed";
        static_cast<void>(proactor->Shutdown());
        return false;
      }
    }
    armed += wave;
    const auto deadline = MonotonicNs() + 5'000'000'000ULL;
    while (done < armed) {
      auto drove = proactor->Drive(uring::DriveMode::kWait, disp);
      if (!drove && drove.error() != uring::UringErrorCode::kInterrupted && drove.error() != uring::UringErrorCode::kAgain) {
        stats.failure = "EventDriven Drive(kWait) failed";
        static_cast<void>(proactor->Shutdown());
        return false;
      }
      if (MonotonicNs() > deadline) {
        stats.failure = "EventDriven tiny-ring stalled";
        static_cast<void>(proactor->Shutdown());
        return false;
      }
    }
  }
  if (!proactor->Shutdown() || errors != 0 || done != ops_budget) {
    stats.failure = "EventDriven completion or shutdown mismatch";
    return false;
  }
  stats.event_driven_ops += done;
  stats.total_ops += done;
  return true;
}

[[nodiscard]] bool RunSqPollTinyRing(std::uint32_t entries, std::uint64_t ops_budget, MatrixStats& stats) {
  auto proactor =
      uring::Proactor::Builder().Entries(entries).Mode(uring::ProactorMode::SqPoll({.thread_idle_ms = 50U})).Build();
  if (!proactor) {
    stats.failure = "SqPoll proactor build failed";
    return false;
  }
  stats.sqpoll_supported = true;
  std::uint64_t done = 0;
  std::uint64_t errors = 0;
  auto disp = uring::MakeFnDispatcher([&](const uring::Delivery& d) noexcept {
    if (d.completion.result != 0) ++errors;
    ++done;
  });

  const std::uint32_t burst = entries * 2U;
  std::uint64_t armed = 0;
  while (armed < ops_budget) {
    const std::uint64_t wave = std::min<std::uint64_t>(burst, ops_budget - armed);
    for (std::uint64_t i = 0; i < wave; ++i) {
      auto tok = proactor->Arm(std::uint8_t{1}, uring::ops::PrepareNop());
      if (!tok) {
        stats.failure = "SqPoll Arm(Nop) failed";
        static_cast<void>(proactor->Shutdown());
        return false;
      }
    }
    armed += wave;
    const auto deadline = MonotonicNs() + 5'000'000'000ULL;
    while (done < armed) {
      auto ticked = proactor->Tick(disp);
      if (!ticked && ticked.error() != uring::UringErrorCode::kInterrupted && ticked.error() != uring::UringErrorCode::kAgain) {
        stats.failure = "SqPoll Tick failed";
        static_cast<void>(proactor->Shutdown());
        return false;
      }
      if (MonotonicNs() > deadline) {
        stats.failure = "SqPoll tiny-ring stalled";
        static_cast<void>(proactor->Shutdown());
        return false;
      }
    }
  }
  if (!proactor->Shutdown() || errors != 0 || done != ops_budget) {
    stats.failure = "SqPoll completion or shutdown mismatch";
    return false;
  }
  stats.sqpoll_ops += done;
  stats.total_ops += done;
  return true;
}

// Shared fixed-buffer O_DIRECT write/read verification loop used by both EventDriven (always executed
// on this host) and IOPOLL / SqPollIoPoll (when the backing device exposes io_poll=1).
// Each iteration checks out a fresh BufferHandle because CompleteInFlight recycles the previous one.
[[nodiscard]] bool RunDirectFixedIoLoop(uring::Proactor& proactor, const uring::io::DirectFile& direct,
                                        uring::resources::FixedBufferPool& pool, std::uint64_t iters, bool busy_poll,
                                        bool allow_not_supported, std::uint64_t& completed_out, bool& unsupported_out,
                                        std::string& failure_out) {
  std::uint64_t done = 0;
  std::int32_t last_res = 0;
  auto disp = uring::MakeFnDispatcher([&](const uring::Delivery& d) noexcept {
    last_res = d.completion.result;
    ++done;
  });

  std::uint8_t expected_fill = 0x5aU;
  for (std::uint64_t i = 0; i < iters; ++i) {
    auto buf = pool.Checkout();
    if (!buf) {
      failure_out = "DirectFixedIo Checkout failed";
      return false;
    }
    const bool is_write = (i % 2U == 0U);
    if (is_write) {
      expected_fill = static_cast<std::uint8_t>(0x40U + ((i / 2U) & 0x3fU));
      std::memset(buf->Data(), expected_fill, buf->Capacity());
    } else {
      std::memset(buf->Data(), 0, buf->Capacity());
    }

    uring::Result<uring::UserDataToken> tok = std::unexpected(uring::UringErrorCode::kInvalid);
    if (is_write) {
      auto op = direct.PrepareWriteFixed(pool, *buf, 4096U, 0U);
      if (!op) {
        static_cast<void>(pool.ReleaseCheckout(*buf));
        failure_out = "DirectFixedIo PrepareWriteFixed failed";
        return false;
      }
      tok = proactor.Arm(std::uint8_t{1}, *op);
    } else {
      auto op = direct.PrepareReadFixed(pool, *buf, 4096U, 0U);
      if (!op) {
        static_cast<void>(pool.ReleaseCheckout(*buf));
        failure_out = "DirectFixedIo PrepareReadFixed failed";
        return false;
      }
      tok = proactor.Arm(std::uint8_t{1}, *op);
    }
    if (!tok) {
      static_cast<void>(pool.CancelInFlight(*buf));
      static_cast<void>(pool.ReleaseCheckout(*buf));
      failure_out = "DirectFixedIo Arm failed";
      return false;
    }

    const std::uint64_t target = done + 1U;
    const auto deadline = MonotonicNs() + 5'000'000'000ULL;
    while (done < target) {
      std::optional<uring::UringErrorCode> step_err;
      if (busy_poll) {
        if (auto r = proactor.Tick(disp); !r) step_err = r.error();
      } else {
        if (auto r = proactor.Drive(uring::DriveMode::kWait, disp); !r) step_err = r.error();
      }
      if (step_err && *step_err != uring::UringErrorCode::kInterrupted && *step_err != uring::UringErrorCode::kAgain) {
        if (allow_not_supported && *step_err == uring::UringErrorCode::kNotSupported) {
          static_cast<void>(pool.CompleteInFlight(*buf));
          unsupported_out = true;
          return true;
        }
        failure_out = "DirectFixedIo drive failed";
        return false;
      }
      if (MonotonicNs() > deadline) {
        failure_out = "DirectFixedIo timed out";
        return false;
      }
    }

    if (allow_not_supported && last_res == -EOPNOTSUPP) {
      static_cast<void>(pool.CompleteInFlight(*buf));
      unsupported_out = true;
      return true;
    }
    if (last_res != 4096) {
      static_cast<void>(pool.CompleteInFlight(*buf));
      failure_out = "DirectFixedIo unexpected CQE result";
      return false;
    }
    if (!is_write) {
      const auto* bytes = static_cast<const std::uint8_t*>(buf->Data());
      for (std::size_t b = 0; b < 4096U; ++b) {
        if (bytes[b] != expected_fill) {
          static_cast<void>(pool.CompleteInFlight(*buf));
          failure_out = "DirectFixedIo readback verification mismatch";
          return false;
        }
      }
    }
    if (!pool.CompleteInFlight(*buf)) {
      failure_out = "DirectFixedIo CompleteInFlight failed";
      return false;
    }
  }
  completed_out = done;
  return pool.Available() == pool.Capacity();
}

[[nodiscard]] bool RunDirectFixedIoCheck(const std::string& work_dir, MatrixStats& stats) {
  const std::string path = work_dir + "/qual_direct_fixed_" + std::to_string(::getpid()) + ".dat";
  const int raw_fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_DIRECT | O_CLOEXEC, 0600);
  if (raw_fd < 0) {
    ::unlink(path.c_str());
    stats.failure = "DirectFixedIo O_DIRECT open failed";
    return false;
  }
  auto owned_fd = uring::sys::UniqueFd::Adopt(raw_fd);
  if (!owned_fd || ::ftruncate(owned_fd->get(), 8192) != 0) {
    ::unlink(path.c_str());
    stats.failure = "DirectFixedIo ftruncate failed";
    return false;
  }
  auto direct = uring::io::DirectFile::FromOwnedFd(std::move(*owned_fd));
  if (!direct) {
    ::unlink(path.c_str());
    stats.failure = "DirectFixedIo DirectFile::FromOwnedFd failed";
    return false;
  }
  auto proactor = uring::Proactor::Builder().Entries(8U).Mode(uring::ProactorMode::EventDriven()).Build();
  if (!proactor) {
    ::unlink(path.c_str());
    stats.failure = "DirectFixedIo EventDriven proactor build failed";
    return false;
  }
  auto pool = uring::resources::FixedBufferPool::Create(proactor->Backend(), 4U, 4096U, 4096U);
  if (!pool) {
    static_cast<void>(proactor->Shutdown());
    ::unlink(path.c_str());
    stats.failure = "DirectFixedIo FixedBufferPool::Create failed";
    return false;
  }
  std::uint64_t done = 0;
  bool unsupported = false;
  const bool ok = RunDirectFixedIoLoop(*proactor, *direct, *pool, 64U, false, false, done, unsupported, stats.failure);
  const bool shut = proactor->Shutdown().has_value();
  ::unlink(path.c_str());
  if (!ok || !shut || done != 64U) {
    if (stats.failure.empty()) stats.failure = "DirectFixedIo loop or shutdown failed";
    return false;
  }
  stats.direct_fixed_ops += done;
  stats.total_ops += done;
  return true;
}

[[nodiscard]] bool RunIoPollMode(std::uint32_t entries, std::uint64_t ops_budget, bool with_sqpoll, const std::string& work_dir,
                                 MatrixStats& stats) {
  const std::string path = work_dir + "/qual_iopoll_" + std::to_string(::getpid()) + "_" + std::to_string(entries) + "_" +
                           (with_sqpoll ? "sq" : "ev") + ".dat";
  const int raw_fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_DIRECT | O_CLOEXEC, 0600);
  if (raw_fd < 0) {
    const int err = errno;
    ::unlink(path.c_str());
    if (err == EOPNOTSUPP || err == ENOTSUP) {
      stats.iopoll_skip_reason = "direct_open_eopnotsupp";
      return true;
    }
    stats.failure = "IoPoll O_DIRECT open failed";
    return false;
  }
  auto owned_fd = uring::sys::UniqueFd::Adopt(raw_fd);
  if (!owned_fd || ::ftruncate(owned_fd->get(), 8192) != 0) {
    ::unlink(path.c_str());
    stats.failure = "IoPoll ftruncate failed";
    return false;
  }
  auto direct = uring::io::DirectFile::FromOwnedFd(std::move(*owned_fd));
  if (!direct) {
    ::unlink(path.c_str());
    stats.failure = "IoPoll DirectFile::FromOwnedFd failed";
    return false;
  }
  const auto polled = direct->SupportsPolledIo();
  if (!polled) {
    ::unlink(path.c_str());
    stats.failure = "IoPoll SupportsPolledIo query error";
    return false;
  }
  if (!*polled) {
    ::unlink(path.c_str());
    stats.iopoll_skip_reason = "backing_device_io_poll_disabled";
    return true;
  }

  const auto mode = with_sqpoll ? uring::ProactorMode::SqPollIoPoll({.thread_idle_ms = 50U}) : uring::ProactorMode::IoPoll();
  auto proactor = uring::Proactor::Builder().Entries(entries).Mode(mode).Build();
  if (!proactor) {
    ::unlink(path.c_str());
    if (proactor.error() == uring::UringErrorCode::kNotSupported) {
      stats.iopoll_skip_reason = "iopoll_setup_not_supported";
      return true;
    }
    stats.failure = "IoPoll proactor build failed";
    return false;
  }

  auto pool = uring::resources::FixedBufferPool::Create(proactor->Backend(), 4U, 4096U, 4096U);
  if (!pool) {
    static_cast<void>(proactor->Shutdown());
    ::unlink(path.c_str());
    stats.failure = "IoPoll FixedBufferPool::Create failed";
    return false;
  }

  const std::uint64_t iters = std::min<std::uint64_t>(ops_budget, 256U);
  std::uint64_t done = 0;
  bool unsupported_cqe = false;
  const bool ok = RunDirectFixedIoLoop(*proactor, *direct, *pool, iters, true, true, done, unsupported_cqe, stats.failure);
  const bool shut = proactor->Shutdown().has_value();
  ::unlink(path.c_str());

  if (!ok || !shut) {
    if (stats.failure.empty()) stats.failure = "IoPoll shutdown failed";
    return false;
  }
  if (unsupported_cqe) {
    stats.iopoll_skip_reason = "iopoll_cqe_eopnotsupp";
    return true;
  }
  if (with_sqpoll) {
    stats.sqpoll_iopoll_supported = true;
    stats.sqpoll_iopoll_ops += done;
  } else {
    stats.iopoll_supported = true;
    stats.iopoll_ops += done;
  }
  stats.total_ops += done;
  return true;
}

// Regression U-B1: Cancel() followed immediately by Drive(kWait) must not deadlock on tiny rings.
[[nodiscard]] bool RunCancelDriveWaitCheck(std::uint32_t entries, MatrixStats& stats) {
  auto proactor = uring::Proactor::Builder().Entries(entries).Mode(uring::ProactorMode::EventDriven()).Build();
  if (!proactor) {
    stats.failure = "Cancel+Drive(kWait) proactor build failed";
    return false;
  }
  std::uint64_t completed = 0;
  std::uint64_t canceled = 0;
  auto disp = uring::MakeFnDispatcher([&](const uring::Delivery& d) noexcept {
    ++completed;
    if (d.completion.result == -ECANCELED) ++canceled;
  });

  // Subcase A: armed long timeout canceled immediately before Drive(kWait).
  uring::abi::KernelTimespec long_ts{.tv_sec = 10, .tv_nsec = 0};
  auto t_armed = proactor->Arm(std::uint8_t{1}, uring::ops::PrepareTimeout(&long_ts, 0U));
  if (!t_armed || !proactor->Cancel(*t_armed)) {
    stats.failure = "Cancel+Drive(kWait) armed timeout cancel failed";
    static_cast<void>(proactor->Shutdown());
    return false;
  }
  const auto start_a = MonotonicNs();
  while (proactor->InFlight() != 0U) {
    auto drove = proactor->Drive(uring::DriveMode::kWait, disp);
    if (!drove && drove.error() != uring::UringErrorCode::kInterrupted && drove.error() != uring::UringErrorCode::kAgain) {
      stats.failure = "Cancel+Drive(kWait) subcase A drive error";
      static_cast<void>(proactor->Shutdown());
      return false;
    }
    if (MonotonicNs() - start_a > 2'000'000'000ULL) {
      stats.failure = "Cancel+Drive(kWait) subcase A deadlocked on 10s timeout";
      static_cast<void>(proactor->Shutdown());
      return false;
    }
  }

  // Subcase B: blocking pipe read submitted, then Cancel() + Drive(kWait).
  int pfd[2]{-1, -1};
  if (::pipe2(pfd, O_CLOEXEC) != 0) {
    stats.failure = "pipe2 failed in U-B1 check";
    static_cast<void>(proactor->Shutdown());
    return false;
  }
  auto pr = uring::sys::UniqueFd::Adopt(pfd[0]);
  auto pw = uring::sys::UniqueFd::Adopt(pfd[1]);
  std::array<std::byte, 32> buf{};
  auto t_read = proactor->Arm(std::uint8_t{1}, uring::ops::PrepareRead(pr->get(), buf.data(), 32U, 0U));
  if (!t_read || !proactor->Submit()) {
    stats.failure = "pipe read submit failed in U-B1 check";
    static_cast<void>(proactor->Shutdown());
    return false;
  }
  if (!proactor->Cancel(*t_read)) {
    stats.failure = "pipe read cancel failed in U-B1 check";
    static_cast<void>(proactor->Shutdown());
    return false;
  }
  const auto start_b = MonotonicNs();
  while (proactor->InFlight() != 0U) {
    auto drove = proactor->Drive(uring::DriveMode::kWait, disp);
    if (!drove && drove.error() != uring::UringErrorCode::kInterrupted && drove.error() != uring::UringErrorCode::kAgain) {
      stats.failure = "Cancel+Drive(kWait) subcase B drive error";
      static_cast<void>(proactor->Shutdown());
      return false;
    }
    if (MonotonicNs() - start_b > 2'000'000'000ULL) {
      stats.failure = "Cancel+Drive(kWait) subcase B deadlocked on pipe read";
      static_cast<void>(proactor->Shutdown());
      return false;
    }
  }

  // Subcase C: overflow tiny SQ so trailing timeouts enter DeferredQueue, then cancel all + Drive(kWait).
  std::vector<uring::UserDataToken> toks;
  for (std::uint32_t i = 0; i < entries + 2U; ++i) {
    auto tok = proactor->Arm(std::uint8_t{1}, uring::ops::PrepareTimeout(&long_ts, 0U));
    if (!tok) {
      stats.failure = "deferred timeout arm failed in U-B1 check";
      static_cast<void>(proactor->Shutdown());
      return false;
    }
    toks.push_back(*tok);
  }
  if (proactor->DeferredCount() == 0U) {
    stats.failure = "expected DeferredQueue spill on tiny ring";
    static_cast<void>(proactor->Shutdown());
    return false;
  }
  for (auto it = toks.rbegin(); it != toks.rend(); ++it) {
    if (!proactor->Cancel(*it)) {
      stats.failure = "deferred cancel failed in U-B1 check";
      static_cast<void>(proactor->Shutdown());
      return false;
    }
  }
  const auto start_c = MonotonicNs();
  while (proactor->InFlight() != 0U) {
    auto drove = proactor->Drive(uring::DriveMode::kWait, disp);
    if (!drove && drove.error() != uring::UringErrorCode::kInterrupted && drove.error() != uring::UringErrorCode::kAgain) {
      stats.failure = "Cancel+Drive(kWait) subcase C drive error";
      static_cast<void>(proactor->Shutdown());
      return false;
    }
    if (MonotonicNs() - start_c > 2'000'000'000ULL) {
      stats.failure = "Cancel+Drive(kWait) subcase C deadlocked";
      static_cast<void>(proactor->Shutdown());
      return false;
    }
  }

  if (!proactor->Shutdown() || completed < entries + 4U || canceled == 0U) {
    stats.failure = "Cancel+Drive(kWait) completion audit failed";
    return false;
  }
  stats.cancel_wait_checks += 3U;
  stats.total_ops += completed;
  return true;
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
    if (arg == "--case") {
      auto v = need_val();
      if (!v) return 2;
      opts.case_id = std::string(*v);
    } else if (arg == "--entries") {
      auto v = need_val();
      if (!v || !ParseEntriesList(*v, opts.ring_entries)) return 2;
    } else if (arg == "--operations") {
      auto v = need_val();
      if (!v || !ParseU64(*v, opts.operations) || opts.operations == 0) return 2;
    } else if (arg == "--work-dir") {
      auto v = need_val();
      if (!v) return 2;
      opts.work_dir = std::string(*v);
    } else if (arg == "--neg-drop-enobufs-rearm") {
      opts.neg_drop_enobufs_rearm = true;
    } else if (arg == "--stall-ms") {
      auto v = need_val();
      if (!v || !ParseU64(*v, opts.stall_ms)) return 2;
    } else if (arg == "--fault-probe") {
      opts.fault_probe = true;
    } else if (arg == "--target-op") {
      auto v = need_val();
      if (!v) return 2;
      opts.target_op = std::string(*v);
    } else if (arg == "--cycles") {
      auto v = need_val();
      std::uint64_t n = 0;
      if (!v || !ParseU64(*v, n) || n == 0 || n > 10000U) return 2;
      opts.cycles = static_cast<std::uint32_t>(n);
    } else {
      std::fprintf(stderr, "mode_matrix_stress: unknown option %s\n", argv[i]);
      return 2;
    }
  }

  if (opts.fault_probe) {
    return uring::qual::stress::RunFaultProbe(opts.target_op, opts.cycles);
  }

  const auto start_ns = MonotonicNs();
  if (opts.neg_drop_enobufs_rearm) {
    const auto res = uring::qual::stress::RunTwoSlotEnobufs(true, opts.stall_ms);
    const auto elapsed = std::chrono::nanoseconds(MonotonicNs() - start_ns);
    const auto status = res.ok ? CaseStatus::kNegCaught : CaseStatus::kFail;
    auto rec = CaseRecord("neg_drop_enobufs_rearm", Engine::kUring, status, elapsed)
                   .Metric("enobufs_seen", res.enobufs_seen)
                   .Metric("stall_detected", res.stall_detected)
                   .Metric("recovered_after_rearm", res.recovered_after_rearm)
                   .Metric("stall_ms", opts.stall_ms)
                   .Metric("msgs_received", res.msgs_received);
    if (!res.ok) rec.Metric("reason", res.reason.empty() ? "negative control not caught" : res.reason);
    const auto wrote = rec.WriteTo(STDOUT_FILENO);
    return (wrote && res.ok) ? 0 : 1;
  }

  const auto before = CaptureProcSnapshot();
  MatrixStats stats{};
  const std::uint64_t per_entry = std::max<std::uint64_t>(100U, opts.operations / (opts.ring_entries.size() * 2U));

  bool ok = before.has_value();
  if (!ok) stats.failure = "initial ProcSnapshot failed";

  for (const std::uint32_t entries : opts.ring_entries) {
    if (!ok) break;
    ok = RunEventDrivenTinyRing(entries, per_entry, stats) && RunSqPollTinyRing(entries, per_entry, stats) &&
         RunIoPollMode(entries, per_entry, false, opts.work_dir, stats) &&
         RunIoPollMode(entries, per_entry, true, opts.work_dir, stats) && RunCancelDriveWaitCheck(entries, stats);
  }
  if (ok) ok = RunDirectFixedIoCheck(opts.work_dir, stats);
  if (ok) ok = uring::qual::stress::RunCloseSocketDrainCheck(stats);
  if (ok) {
    const auto enobufs = uring::qual::stress::RunTwoSlotEnobufs(false, opts.stall_ms);
    if (!enobufs.ok) {
      ok = false;
      stats.failure = enobufs.reason;
    } else {
      ++stats.enobufs_recoveries;
    }
  }
  if (ok) ok = uring::qual::stress::RunPbufIncrementalAndBundleWrap(stats);
  if (ok) ok = uring::qual::stress::RunFixedFileTableCheck(stats);

  const auto after = CaptureProcSnapshot();
  if (ok && (!after || after->fds != before->fds || after->ring_fds != before->ring_fds ||
             after->ring_maps != before->ring_maps || after->maps != before->maps)) {
    ok = false;
    stats.failure = "resource leak detected in stress_mode_matrix";
  }

  const auto elapsed = std::chrono::nanoseconds(MonotonicNs() - start_ns);
  auto rec = CaseRecord(opts.case_id, Engine::kUring, ok ? CaseStatus::kPass : CaseStatus::kFail, elapsed)
                 .Metric("total_ops", stats.total_ops)
                 .Metric("event_driven_ops", stats.event_driven_ops)
                 .Metric("direct_fixed_ops", stats.direct_fixed_ops)
                 .Metric("sqpoll_ops", stats.sqpoll_ops)
                 .Metric("iopoll_ops", stats.iopoll_ops)
                 .Metric("sqpoll_iopoll_ops", stats.sqpoll_iopoll_ops)
                 .Metric("sqpoll_supported", stats.sqpoll_supported)
                 .Metric("iopoll_supported", stats.iopoll_supported)
                 .Metric("sqpoll_iopoll_supported", stats.sqpoll_iopoll_supported)
                 .Metric("inc_pbuf_kernel_supported", stats.inc_pbuf_kernel_supported)
                 .Metric("cancel_wait_checks", stats.cancel_wait_checks)
                 .Metric("close_drain_checks", stats.close_drain_checks)
                 .Metric("enobufs_recoveries", stats.enobufs_recoveries)
                 .Metric("pbuf_wrap_cycles", stats.pbuf_wrap_cycles)
                 .Metric("fixed_file_checks", stats.fixed_file_checks);
  if (!stats.iopoll_skip_reason.empty()) rec.Metric("iopoll_skip_reason", stats.iopoll_skip_reason);
  if (!ok) rec.Metric("reason", stats.failure.empty() ? "stress_mode_matrix failed" : stats.failure);
  const auto wrote = rec.WriteTo(STDOUT_FILENO);
  return (wrote && ok) ? 0 : 1;
}
