// Resource and regression stress checks shared by mode_matrix_stress:
// - U-B4: CloseSocket drain-then-close, arena socket fd cleanup, and lease-pinned arena safety
// - U-B2: 2-slot ProvidedBufferRing -ENOBUFS recovery, negative control, destructor unregister, and wraparound
// - U-B9(e): FixedFileTable disabled auto-alloc, UpdateFiles bounds, and UnregisterFiles bitmap restore
#pragma once

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <uring/core/proactor.hpp>
#include <uring/io/socket_io.hpp>
#include <uring/ops/fs.hpp>
#include <uring/ops/net.hpp>
#include <uring/resources/fixed_file_table.hpp>
#include <uring/resources/provided_buffer_ring.hpp>
#include <uring/sys/unique_fd.hpp>
#include <uring_qual/monotonic_clock.hpp>
#include <uring_qual/proc_snapshot.hpp>
#include <vector>

namespace uring::qual::stress {

struct MatrixStats {
  std::uint64_t total_ops{0};
  std::uint64_t event_driven_ops{0};
  std::uint64_t direct_fixed_ops{0};
  std::uint64_t sqpoll_ops{0};
  std::uint64_t iopoll_ops{0};
  std::uint64_t sqpoll_iopoll_ops{0};
  std::uint64_t cancel_wait_checks{0};
  std::uint64_t close_drain_checks{0};
  std::uint64_t enobufs_recoveries{0};
  std::uint64_t pbuf_wrap_cycles{0};
  std::uint64_t fixed_file_checks{0};
  bool sqpoll_supported{false};
  bool iopoll_supported{false};
  bool sqpoll_iopoll_supported{false};
  bool inc_pbuf_kernel_supported{false};
  std::string iopoll_skip_reason;
  std::string failure;
};

struct EnobufsOutcome {
  bool ok{false};
  bool enobufs_seen{false};
  bool stall_detected{false};
  bool recovered_after_rearm{false};
  std::uint64_t msgs_received{0};
  std::string reason;
};

// Fork-isolated U-B4 check: destroying BasicCompletionSocketIo while a BufferLease is still alive
// must pin the arena (no trap, no unmap, readable leased bytes, safe Release).
[[nodiscard]] inline bool RunArenaPinnedWithLiveLeaseCheck(MatrixStats& stats) {
  std::fflush(nullptr);
  const pid_t pid = ::fork();
  if (pid < 0) {
    stats.failure = "U-B4 fork for lease-pinned arena check failed";
    return false;
  }
  if (pid == 0) {
    auto proactor = uring::Proactor::Builder().Entries(8U).Mode(uring::ProactorMode::EventDriven()).Build();
    if (!proactor) ::_exit(10);
    using SockIo = uring::io::BasicCompletionSocketIo<8, 8, 8>;
    auto io_res =
        SockIo::Create(*proactor, {.subsystem_id = 1U, .receive_group = 4U, .buffer_len = 256U, .send_buffer_len = 256U});
    if (!io_res) ::_exit(11);
    std::optional<SockIo> io(std::move(*io_res));
    int sv[2]{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) != 0) ::_exit(12);
    auto peer = uring::sys::UniqueFd::Adopt(sv[1]);
    auto sock_id = io->AdoptSocket(*uring::sys::UniqueFd::Adopt(sv[0]));
    if (!sock_id) ::_exit(13);

    std::optional<uring::resources::BufferLease> held;
    bool closed = false;
    auto disp = io->MakeDispatcher([&](SockIo::Event ev) noexcept {
      if (ev.kind == uring::io::SocketEventKind::kReceived && ev.data && !held) {
        held = std::move(*ev.data);
      } else if (ev.kind == uring::io::SocketEventKind::kClosed) {
        closed = true;
      }
    });
    if (!io->Receive(*proactor, *sock_id, uring::io::ReceiveMode::kMultishot)) ::_exit(14);
    const std::string_view payload = "ub4-lease-pin-canary";
    if (::send(peer->get(), payload.data(), payload.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(payload.size())) ::_exit(15);
    const auto dl1 = MonotonicNs() + 2'000'000'000ULL;
    while (!held && MonotonicNs() < dl1) static_cast<void>(proactor->Drive(uring::DriveMode::kWait, disp));
    if (!held) ::_exit(16);

    // Drain in-flight ops so active_ops_ == 0 while held BufferLease stays alive.
    if (!io->CloseSocket(*proactor, *sock_id)) ::_exit(17);
    const auto dl2 = MonotonicNs() + 2'000'000'000ULL;
    while ((!closed || proactor->InFlight() != 0U) && MonotonicNs() < dl2) {
      static_cast<void>(proactor->Drive(uring::DriveMode::kWait, disp));
    }
    if (!closed || io->OperationCount() != 0U) ::_exit(18);

    const auto maps_before = CaptureProcSnapshot();
    if (!maps_before) ::_exit(19);
    // Destroy io while BufferLease is alive: arena must stay pinned (same map count, bytes intact).
    io.reset();
    const auto maps_after = CaptureProcSnapshot();
    if (!maps_after || maps_after->maps < maps_before->maps) ::_exit(20);
    const auto bytes = held->Bytes();
    if (bytes.size() != payload.size() || std::memcmp(bytes.data(), payload.data(), payload.size()) != 0) ::_exit(21);
    held->Release();
    held.reset();
    if (!proactor->Shutdown()) ::_exit(22);
    ::_exit(0);
  }

  int status = 0;
  while (::waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) {
      stats.failure = "U-B4 waitpid for lease-pinned arena check failed";
      return false;
    }
  }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    stats.failure = "U-B4 ReleaseArenaResources freed or corrupted arena with live BufferLease";
    return false;
  }
  return true;
}

// Regression U-B4: CloseSocket drains before close, ReleaseArenaResources closes adopted socket fds
// without leaks, and pins the arena if any BufferLease outlives the socket subsystem.
[[nodiscard]] inline bool RunCloseSocketDrainCheck(MatrixStats& stats) {
  const auto before = CaptureProcSnapshot();
  if (!before) {
    stats.failure = "U-B4 baseline ProcSnapshot failed";
    return false;
  }

  bool saw_recv = false;
  bool saw_cancel = false;
  bool saw_closed = false;
  bool cancel_before_close = false;
  {
    auto proactor = uring::Proactor::Builder().Entries(8U).Mode(uring::ProactorMode::EventDriven()).Build();
    if (!proactor) {
      stats.failure = "U-B4 proactor build failed";
      return false;
    }
    using SockIo = uring::io::BasicCompletionSocketIo<16, 16, 16>;
    auto io_res =
        SockIo::Create(*proactor, {.subsystem_id = 1U, .receive_group = 1U, .buffer_len = 512U, .send_buffer_len = 512U});
    if (!io_res) {
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B4 socket io create failed";
      return false;
    }
    std::optional<SockIo> io(std::move(*io_res));
    int sv[2]{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) != 0) {
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B4 socketpair failed";
      return false;
    }
    auto peer = uring::sys::UniqueFd::Adopt(sv[1]);
    auto sock_id = io->AdoptSocket(*uring::sys::UniqueFd::Adopt(sv[0]));
    if (!sock_id) {
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B4 AdoptSocket failed";
      return false;
    }

    auto disp = io->MakeDispatcher([&](SockIo::Event ev) noexcept {
      if (ev.kind == uring::io::SocketEventKind::kReceived) {
        saw_recv = true;
      } else if (ev.kind == uring::io::SocketEventKind::kCancelled) {
        saw_cancel = true;
      } else if (ev.kind == uring::io::SocketEventKind::kClosed) {
        cancel_before_close = saw_cancel;
        saw_closed = true;
      }
    });

    if (!io->Receive(*proactor, *sock_id, uring::io::ReceiveMode::kMultishot)) {
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B4 Receive arm failed";
      return false;
    }
    const char ping[] = "ub4-ping";
    if (::send(peer->get(), ping, sizeof(ping), MSG_NOSIGNAL) != static_cast<ssize_t>(sizeof(ping))) {
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B4 send failed";
      return false;
    }
    const auto deadline1 = MonotonicNs() + 2'000'000'000ULL;
    while (!saw_recv && MonotonicNs() < deadline1) {
      static_cast<void>(proactor->Drive(uring::DriveMode::kWait, disp));
    }
    if (!saw_recv || io->OperationCount() == 0U) {
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B4 multishot receive did not stay armed";
      return false;
    }

    // CloseSocket must defer close while multishot receive is still active.
    auto close_tok = io->CloseSocket(*proactor, *sock_id);
    if (!close_tok || *close_tok != uring::kNullToken) {
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B4 CloseSocket did not return deferred kNullToken";
      return false;
    }
    const auto deadline2 = MonotonicNs() + 2'000'000'000ULL;
    while ((!saw_closed || proactor->InFlight() != 0U) && MonotonicNs() < deadline2) {
      static_cast<void>(proactor->Drive(uring::DriveMode::kWait, disp));
    }
    if (!saw_cancel || !saw_closed || !cancel_before_close || io->OperationCount() != 0U || io->SocketCount() != 0U) {
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B4 drain-then-close ordering failed";
      return false;
    }

    // Destroying BasicCompletionSocketIo with an open adopted socket (0 active ops) must close its fd.
    int sv2[2]{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv2) != 0) {
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B4 second socketpair failed";
      return false;
    }
    auto peer2 = uring::sys::UniqueFd::Adopt(sv2[1]);
    if (!io->AdoptSocket(*uring::sys::UniqueFd::Adopt(sv2[0]))) {
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B4 second AdoptSocket failed";
      return false;
    }
    io.reset();
    pollfd pfd{.fd = peer2->get(), .events = POLLIN | POLLHUP, .revents = 0};
    char eof_byte = 0;
    const ssize_t eof_read = ::recv(peer2->get(), &eof_byte, 1, MSG_DONTWAIT);
    if (::poll(&pfd, 1, 0) < 0 || (pfd.revents & POLLHUP) == 0 || eof_read != 0) {
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B4 ReleaseArenaResources did not close adopted socket fd";
      return false;
    }
    if (!proactor->Shutdown()) {
      stats.failure = "U-B4 proactor shutdown failed";
      return false;
    }
  }

  const auto after = CaptureProcSnapshot();
  if (!after || after->fds != before->fds || after->ring_fds != before->ring_fds || after->ring_maps != before->ring_maps ||
      after->maps != before->maps) {
    stats.failure = "U-B4 ReleaseArenaResources leaked fd or mmap";
    return false;
  }
  if (!RunArenaPinnedWithLiveLeaseCheck(stats)) return false;
  stats.close_drain_checks += 3U;
  return true;
}

// Regression U-B2 (positive) and neg_drop_enobufs_rearm (negative control).
[[nodiscard]] inline EnobufsOutcome RunTwoSlotEnobufs(bool drop_rearm, std::uint64_t stall_ms) {
  EnobufsOutcome out{};
  auto proactor = uring::Proactor::Builder().Entries(8U).Mode(uring::ProactorMode::EventDriven()).Build();
  if (!proactor) {
    out.reason = "ENOBUFS proactor build failed";
    return out;
  }
  using TinySockIo = uring::io::BasicCompletionSocketIo<8, 2, 8>;
  auto io =
      TinySockIo::Create(*proactor, {.subsystem_id = 1U, .receive_group = 2U, .buffer_len = 256U, .send_buffer_len = 256U});
  if (!io) {
    static_cast<void>(proactor->Shutdown());
    out.reason = "TinySockIo create failed";
    return out;
  }
  int sv[2]{-1, -1};
  if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) != 0) {
    static_cast<void>(proactor->Shutdown());
    out.reason = "socketpair failed";
    return out;
  }
  auto peer = uring::sys::UniqueFd::Adopt(sv[1]);
  auto sock_id = io->AdoptSocket(*uring::sys::UniqueFd::Adopt(sv[0]));
  if (!sock_id) {
    static_cast<void>(proactor->Shutdown());
    out.reason = "AdoptSocket failed";
    return out;
  }

  std::vector<uring::resources::BufferLease> held;
  bool hold_leases = true;
  std::string received_after;
  auto disp = io->MakeDispatcher([&](TinySockIo::Event ev) noexcept {
    if (ev.kind == uring::io::SocketEventKind::kReceived && ev.data) {
      ++out.msgs_received;
      if (hold_leases) {
        held.push_back(std::move(*ev.data));
      } else {
        const auto bytes = ev.data->Bytes();
        received_after.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
      }
    } else if (ev.kind == uring::io::SocketEventKind::kBufferUnavailable) {
      out.enobufs_seen = true;
    }
  });

  if (!io->Receive(*proactor, *sock_id, uring::io::ReceiveMode::kMultishot)) {
    static_cast<void>(proactor->Shutdown());
    out.reason = "initial multishot Receive failed";
    return out;
  }
  static_cast<void>(proactor->Submit());

  const auto send_msg = [&](std::string_view msg) -> bool {
    return ::send(peer->get(), msg.data(), msg.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(msg.size());
  };

  for (std::string_view msg : {std::string_view{"slot-zero-payload"}, std::string_view{"slot-one-payload!"}}) {
    const auto want = held.size() + 1U;
    if (!send_msg(msg)) {
      held.clear();
      static_cast<void>(proactor->Shutdown());
      out.reason = "send_msg failed during exhaustion";
      return out;
    }
    const auto dl = MonotonicNs() + 2'000'000'000ULL;
    while (held.size() < want && MonotonicNs() < dl) {
      static_cast<void>(proactor->Drive(uring::DriveMode::kWait, disp));
    }
    if (held.size() < want) {
      held.clear();
      static_cast<void>(proactor->Shutdown());
      out.reason = "did not fill 2-slot buffer ring";
      return out;
    }
  }

  const std::string_view msg3 = "after-enobufs-packet-3";
  if (!send_msg(msg3)) {
    held.clear();
    static_cast<void>(proactor->Shutdown());
    out.reason = "send msg3 failed";
    return out;
  }
  const auto dl_enobufs = MonotonicNs() + 2'000'000'000ULL;
  while (!out.enobufs_seen && MonotonicNs() < dl_enobufs) {
    static_cast<void>(proactor->Drive(uring::DriveMode::kWait, disp));
  }
  held.clear();
  hold_leases = false;

  if (!out.enobufs_seen) {
    static_cast<void>(io->CloseSocket(*proactor, *sock_id));
    static_cast<void>(proactor->ShutdownWith(disp));
    out.reason = "kernel did not report ENOBUFS on exhausted 2-slot ring";
    return out;
  }

  if (drop_rearm) {
    // Negative control: skip re-arming after ENOBUFS, prove stall over stall_ms, then re-arm to confirm data was queued.
    const auto stall_ns = stall_ms * 1'000'000ULL;
    const auto start_stall = MonotonicNs();
    while (received_after.empty() && (MonotonicNs() - start_stall) < stall_ns) {
      static_cast<void>(proactor->WaitCompletions(1U, std::chrono::milliseconds(50), disp));
    }
    out.stall_detected = received_after.empty();
    if (out.stall_detected && io->Receive(*proactor, *sock_id, uring::io::ReceiveMode::kMultishot)) {
      const auto dl_rec = MonotonicNs() + 2'000'000'000ULL;
      while (received_after.size() < msg3.size() && MonotonicNs() < dl_rec) {
        static_cast<void>(proactor->Drive(uring::DriveMode::kWait, disp));
      }
      out.recovered_after_rearm = (received_after == msg3);
    }
    static_cast<void>(io->CloseSocket(*proactor, *sock_id));
    static_cast<void>(proactor->ShutdownWith(disp));
    out.ok = out.enobufs_seen && out.stall_detected && out.recovered_after_rearm;
    if (!out.ok) out.reason = "dropped ENOBUFS re-arm did not stall and recover on re-arm as expected";
    return out;
  }

  if (!io->Receive(*proactor, *sock_id, uring::io::ReceiveMode::kMultishot)) {
    static_cast<void>(proactor->ShutdownWith(disp));
    out.reason = "re-arm Receive after ENOBUFS failed";
    return out;
  }
  const auto dl_rec = MonotonicNs() + 2'000'000'000ULL;
  while (received_after.size() < msg3.size() && MonotonicNs() < dl_rec) {
    static_cast<void>(proactor->Drive(uring::DriveMode::kWait, disp));
  }
  if (received_after != msg3) {
    static_cast<void>(io->CloseSocket(*proactor, *sock_id));
    static_cast<void>(proactor->ShutdownWith(disp));
    out.reason = "msg3 payload mismatch after ENOBUFS recovery";
    return out;
  }
  for (int round = 0; round < 16; ++round) {
    received_after.clear();
    const std::string payload = "wrap-round-" + std::to_string(round);
    if (!send_msg(payload)) {
      out.reason = "wrap round send failed";
      break;
    }
    const auto dl_w = MonotonicNs() + 2'000'000'000ULL;
    while (received_after.size() < payload.size() && MonotonicNs() < dl_w) {
      static_cast<void>(proactor->Drive(uring::DriveMode::kWait, disp));
    }
    if (received_after != payload) {
      out.reason = "wrap round payload mismatch";
      break;
    }
  }
  static_cast<void>(io->CloseSocket(*proactor, *sock_id));
  static_cast<void>(proactor->ShutdownWith(disp));
  out.ok = out.reason.empty();
  return out;
}

// Regression U-B2 part B: incremental & bundle 16-bit tail wraparound + destructor auto-unregister.
[[nodiscard]] inline bool RunPbufIncrementalAndBundleWrap(MatrixStats& stats) {
  constexpr std::uint32_t kEntries = 4U;
  constexpr std::uint32_t kStride = 64U;
  constexpr std::uint32_t kCycles = 70000U;  // Crosses 16-bit local_tail wraparound (65536).

  {
    std::array<uring::abi::IoUringBuf, kEntries> descs{};
    std::array<std::byte, kEntries * kStride> backing{};
    auto ring = uring::resources::ProvidedBufferRing::CreateInMemory(descs, backing, kStride, 1U, true);
    if (!ring) {
      stats.failure = "incremental ProvidedBufferRing create failed";
      return false;
    }
    for (std::uint32_t i = 0; i < kCycles; ++i) {
      const auto bid = static_cast<std::uint16_t>(i & (kEntries - 1U));
      const std::uint32_t base_flags =
          uring::abi::kCqeBuffer | (static_cast<std::uint32_t>(bid) << uring::abi::kCqeBufferShift);
      auto l0 = ring->AcquireLease(20, base_flags | uring::abi::kCqeBufMore);
      auto l1 = ring->AcquireLease(20, base_flags | uring::abi::kCqeBufMore);
      auto l2 = ring->AcquireLease(24, base_flags);
      if (!l0 || !l1 || !l2) {
        stats.failure = "incremental AcquireLease failed during wraparound";
        return false;
      }
      const std::uint16_t tail_before = ring->SharedTail();
      l1->Release();
      l2->Release();
      if (ring->SharedTail() != tail_before) {
        stats.failure = "incremental bid recycled while older slice lease still alive";
        return false;
      }
      l0->Release();
      if (static_cast<std::uint16_t>(ring->SharedTail() - tail_before) != 1U) {
        stats.failure = "incremental bid failed to recycle on final lease release";
        return false;
      }
    }
  }

  {
    std::array<uring::abi::IoUringBuf, kEntries> descs{};
    std::array<std::byte, kEntries * kStride> backing{};
    auto ring = uring::resources::ProvidedBufferRing::CreateInMemory(descs, backing, kStride, 2U, false);
    if (!ring) {
      stats.failure = "bundle ProvidedBufferRing create failed";
      return false;
    }
    std::uint16_t next_start = 0U;
    for (std::uint32_t i = 0; i < kCycles; ++i) {
      const std::uint32_t flags =
          uring::abi::kCqeBuffer | (static_cast<std::uint32_t>(next_start) << uring::abi::kCqeBufferShift);
      auto bundle = ring->AcquireBundleLease(150, flags);
      if (!bundle || bundle->BufferCount() != 3U || bundle->SpanAt(0).size() != 64U || bundle->SpanAt(1).size() != 64U ||
          bundle->SpanAt(2).size() != 22U) {
        stats.failure = "bundle AcquireBundleLease failed during 16-bit wraparound";
        return false;
      }
      const std::uint16_t tail_before = ring->SharedTail();
      bundle->Release();
      if (static_cast<std::uint16_t>(ring->SharedTail() - tail_before) != 3U) {
        stats.failure = "bundle release did not advance SharedTail by 3";
        return false;
      }
      next_start = static_cast<std::uint16_t>((next_start + 3U) & (kEntries - 1U));
    }
  }

  // Verify ~ProvidedBufferRing() unregisters the kernel buffer group without explicit Unregister():
  // re-registering the exact same bgid=9 immediately after scope exit must succeed (not -EEXIST) with 0 fd/map leaks.
  auto proactor = uring::Proactor::Builder().Entries(8U).Mode(uring::ProactorMode::EventDriven()).Build();
  if (!proactor) {
    stats.failure = "U-B2 destructor check proactor build failed";
    return false;
  }
  std::array<std::byte, 4U * 64U> backing{};
  const auto snap0 = CaptureProcSnapshot();
  if (!snap0) {
    static_cast<void>(proactor->Shutdown());
    stats.failure = "U-B2 destructor check snapshot failed";
    return false;
  }
  {
    auto kinc = uring::resources::ProvidedBufferRing::CreateKernelMapped(proactor->Backend(), 4U, 64U, 9U, backing, true);
    if (!kinc) {
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B2 CreateKernelMapped(inc, bgid=9) failed";
      return false;
    }
    stats.inc_pbuf_kernel_supported = true;
    // Intentionally omit kinc->Unregister(); destructor must unregister bgid=9 and release dup fd + mmap.
  }
  const auto snap1 = CaptureProcSnapshot();
  if (!snap1 || snap1->fds != snap0->fds || snap1->ring_fds != snap0->ring_fds || snap1->ring_maps != snap0->ring_maps ||
      snap1->maps != snap0->maps) {
    static_cast<void>(proactor->Shutdown());
    stats.failure = "U-B2 ProvidedBufferRing destructor leaked fd or ring mapping";
    return false;
  }
  {
    auto kinc2 = uring::resources::ProvidedBufferRing::CreateKernelMapped(proactor->Backend(), 4U, 64U, 9U, backing, true);
    if (!kinc2) {
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B2 re-registering bgid=9 after destructor failed (destructor skipped Unregister)";
      return false;
    }
  }
  if (!proactor->Shutdown()) {
    stats.failure = "U-B2 destructor check proactor shutdown failed";
    return false;
  }

  stats.pbuf_wrap_cycles += kCycles * 2U;
  return true;
}

// Regression U-B9(e): FixedFileTable disables kernel auto-alloc by default, enforces UpdateFiles bounds,
// restores slot bitmaps after UnregisterFiles, and confines auto-alloc to ConfigureKernelAllocRange.
[[nodiscard]] inline bool RunFixedFileTableCheck(MatrixStats& stats) {
  auto proactor = uring::Proactor::Builder().Entries(8U).Mode(uring::ProactorMode::EventDriven()).Build();
  if (!proactor) {
    stats.failure = "U-B9(e) proactor build failed";
    return false;
  }
  int pfd[2]{-1, -1};
  if (::pipe2(pfd, O_NONBLOCK | O_CLOEXEC) != 0) {
    static_cast<void>(proactor->Shutdown());
    stats.failure = "U-B9(e) pipe2 failed";
    return false;
  }
  auto pr = uring::sys::UniqueFd::Adopt(pfd[0]);
  auto pw = uring::sys::UniqueFd::Adopt(pfd[1]);
  const std::array<std::int32_t, 1> f0{pr->get()};
  const std::array<std::int32_t, 1> f1{pw->get()};
  const std::array<std::int32_t, 2> two_fds{pr->get(), pw->get()};
  const std::array<std::uint64_t, 1> tag1{0xfeedfaceULL};
  const std::array<std::uint64_t, 2> two_tags{1ULL, 2ULL};

  // 1. Sub-range [16, 48) inside a 64-slot kernel table: out-of-range UpdateFiles/UpdateFiles2 must fail kInvalid
  //    even though kernel slots 15 and 48 exist.
  {
    auto sub_res = uring::resources::FixedFileTable<64U>::Create({16U, 32U});
    if (!sub_res || !sub_res->RegisterSparseFiles(proactor->Backend(), 64U)) {
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B9(e) sub-range RegisterSparseFiles failed";
      return false;
    }
    auto& sub = *sub_res;
    const auto below = sub.UpdateFiles(proactor->Backend(), 15U, f0);
    const auto at_end = sub.UpdateFiles(proactor->Backend(), 48U, f0);
    const auto straddle = sub.UpdateFiles(proactor->Backend(), 47U, two_fds);
    const auto wrap = sub.UpdateFiles(proactor->Backend(), std::numeric_limits<std::uint32_t>::max(), f0);
    const auto below2 = sub.UpdateFiles2(proactor->Backend(), 15U, f0, tag1);
    const auto straddle2 = sub.UpdateFiles2(proactor->Backend(), 47U, two_fds, two_tags);
    if (below || at_end || straddle || wrap || below2 || straddle2) {
      static_cast<void>(sub.UnregisterFiles(proactor->Backend()));
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B9(e) UpdateFiles/UpdateFiles2 failed to reject out-of-bounds sub-range update";
      return false;
    }
    if (!sub.UpdateFiles(proactor->Backend(), 16U, f0) || !sub.UnregisterFiles(proactor->Backend())) {
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B9(e) sub-range valid update or unregister failed";
      return false;
    }
  }

  // 2. Full 64-slot table: disabled default auto-alloc, UpdateFiles/UpdateFiles2 pipe I/O, ConfigureKernelAllocRange,
  //    and full bitmap restoration across UnregisterFiles + re-registration.
  auto table_res = uring::resources::FixedFileTable<64U>::Create();
  if (!table_res || !table_res->RegisterSparseFiles(proactor->Backend(), 64U)) {
    static_cast<void>(proactor->Shutdown());
    stats.failure = "U-B9(e) RegisterSparseFiles failed";
    return false;
  }
  auto& table = *table_res;
  if (table.KernelAllocRange() != uring::resources::IndexRange{0U, 0U}) {
    static_cast<void>(proactor->Shutdown());
    stats.failure = "U-B9(e) KernelAllocRange not disabled by default";
    return false;
  }

  std::int32_t last_res = 0;
  std::uint32_t done = 0;
  auto disp = uring::MakeFnDispatcher([&](const uring::Delivery& d) noexcept {
    last_res = d.completion.result;
    ++done;
  });

  auto tok_reject =
      proactor->Arm(std::uint8_t{1}, uring::ops::PrepareSocketDirect(AF_UNIX, SOCK_STREAM, 0, uring::abi::kFileIndexAlloc));
  if (!tok_reject) {
    static_cast<void>(proactor->Shutdown());
    stats.failure = "U-B9(e) arm direct socket failed";
    return false;
  }
  while (done < 1U) static_cast<void>(proactor->Drive(uring::DriveMode::kWait, disp));
  if (last_res != -ENFILE && last_res != -ENOSPC) {
    static_cast<void>(proactor->Shutdown());
    stats.failure = "U-B9(e) expected -ENFILE/-ENOSPC on disabled default alloc range";
    return false;
  }

  auto s0 = table.AllocateSlot();
  auto s1 = table.AllocateSlot();
  if (!s0 || !s1 || !table.UpdateFiles(proactor->Backend(), *s0, f0) ||
      !table.UpdateFiles2(proactor->Backend(), *s1, f1, tag1)) {
    static_cast<void>(proactor->Shutdown());
    stats.failure = "U-B9(e) slot allocation or UpdateFiles failed";
    return false;
  }

  const std::array<char, 8> tx{'u', 'b', '9', 'f', 'i', 'x', 'e', 'd'};
  std::array<char, 8> rx{};
  auto tw = proactor->Arm(
      std::uint8_t{1},
      uring::ops::PrepareWrite(static_cast<std::int32_t>(*s1), tx.data(), 8U, 0U).WithSqeFlags<uring::abi::kSqeFixedFile>());
  auto tr = proactor->Arm(
      std::uint8_t{1},
      uring::ops::PrepareRead(static_cast<std::int32_t>(*s0), rx.data(), 8U, 0U).WithSqeFlags<uring::abi::kSqeFixedFile>());
  if (!tw || !tr) {
    static_cast<void>(proactor->Shutdown());
    stats.failure = "U-B9(e) fixed-file I/O arm failed";
    return false;
  }
  while (done < 3U) static_cast<void>(proactor->Drive(uring::DriveMode::kWait, disp));
  if (rx != tx) {
    static_cast<void>(proactor->Shutdown());
    stats.failure = "U-B9(e) fixed-file pipe transfer payload mismatch";
    return false;
  }

  if (!table.ConfigureKernelAllocRange(proactor->Backend(), {32U, 16U}) || !table.IsAllocated(32U)) {
    static_cast<void>(proactor->Shutdown());
    stats.failure = "U-B9(e) ConfigureKernelAllocRange failed";
    return false;
  }
  auto tok_alloc =
      proactor->Arm(std::uint8_t{1}, uring::ops::PrepareSocketDirect(AF_UNIX, SOCK_STREAM, 0, uring::abi::kFileIndexAlloc));
  if (!tok_alloc) {
    static_cast<void>(proactor->Shutdown());
    stats.failure = "U-B9(e) arm auto-alloc socket failed";
    return false;
  }
  while (done < 4U) static_cast<void>(proactor->Drive(uring::DriveMode::kWait, disp));
  if (last_res < 32 || last_res >= 48) {
    static_cast<void>(proactor->Shutdown());
    stats.failure = "U-B9(e) kernel auto-alloc landed outside configured [32, 48)";
    return false;
  }
  const auto close_op = uring::ops::Close{
      {.fd = 0, .file_or_splice = uring::ops::detail::EncodeDirectFileIndex(static_cast<std::uint32_t>(last_res))}};
  if (auto tok_close = proactor->Arm(std::uint8_t{1}, close_op); tok_close) {
    while (done < 5U) static_cast<void>(proactor->Drive(uring::DriveMode::kWait, disp));
    if (last_res != 0) {
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B9(e) direct descriptor close returned error";
      return false;
    }
  }

  // Drain all remaining free user slots, then UnregisterFiles must restore all 64 slots and clear kernel_words_.
  while (table.FreeCount() > 0U) {
    if (!table.AllocateSlot()) {
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B9(e) AllocateSlot failed while FreeCount > 0";
      return false;
    }
  }
  if (table.AllocateSlot().has_value()) {
    static_cast<void>(proactor->Shutdown());
    stats.failure = "U-B9(e) AllocateSlot succeeded with 0 free slots";
    return false;
  }
  if (!table.UnregisterFiles(proactor->Backend())) {
    static_cast<void>(proactor->Shutdown());
    stats.failure = "U-B9(e) UnregisterFiles failed";
    return false;
  }
  if (table.FreeCount() != 64U || table.KernelAllocRange() != uring::resources::IndexRange{0U, 0U} || table.IsAllocated(0U) ||
      table.IsAllocated(32U)) {
    static_cast<void>(proactor->Shutdown());
    stats.failure = "U-B9(e) UnregisterFiles did not restore slot bitmap";
    return false;
  }
  if (!table.RegisterSparseFiles(proactor->Backend(), 64U)) {
    static_cast<void>(proactor->Shutdown());
    stats.failure = "U-B9(e) re-RegisterSparseFiles after UnregisterFiles failed";
    return false;
  }
  for (std::uint32_t i = 0; i < 64U; ++i) {
    auto slot = table.AllocateSlot();
    if (!slot || *slot != i) {
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B9(e) re-allocated slot mismatch after UnregisterFiles bitmap restore";
      return false;
    }
  }
  for (std::uint32_t i = 0; i < 64U; ++i) {
    if (!table.ReleaseSlot(i)) {
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B9(e) ReleaseSlot failed after UnregisterFiles bitmap restore";
      return false;
    }
  }
  if (!table.ConfigureKernelAllocRange(proactor->Backend(), {32U, 16U}) || !table.UnregisterFiles(proactor->Backend()) ||
      !proactor->Shutdown()) {
    stats.failure = "U-B9(e) post-restore range/unregister/shutdown failed";
    return false;
  }
  stats.fixed_file_checks += 3U;
  return true;
}

}  // namespace uring::qual::stress
