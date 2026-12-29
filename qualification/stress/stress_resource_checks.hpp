// Resource and regression stress checks shared by mode_matrix_stress:
// - U-B4: CloseSocket drain-then-close and ReleaseArenaResources zero-leak verification
// - U-B2: 2-slot ProvidedBufferRing -ENOBUFS recovery, negative control, and 16-bit tail wraparound
// - U-B9(e): FixedFileTable default-disabled kernel auto-alloc, UpdateFiles, and ConfigureKernelAllocRange
#pragma once

#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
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
  std::string failure;
};

struct EnobufsOutcome {
  bool ok{false};
  bool enobufs_seen{false};
  bool stall_detected{false};
  std::uint64_t msgs_received{0};
  std::string reason;
};

// Regression U-B4: CloseSocket drains in-flight ops before closing fd, and ReleaseArenaResources leaves 0 leaks.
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
    auto io = SockIo::Create(*proactor, {.subsystem_id = 1U, .receive_group = 1U, .buffer_len = 512U, .send_buffer_len = 512U});
    if (!io) {
      static_cast<void>(proactor->Shutdown());
      stats.failure = "U-B4 socket io create failed";
      return false;
    }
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
  ++stats.close_drain_checks;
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
  // Only 2 receive buffers: holding 2 BufferLeases exhausts the kernel ring on the 3rd packet.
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

  // Exhaust both 2 slots deterministically one message at a time.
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

  // Send 3rd message while all 2 buffers are held -> kernel must emit -ENOBUFS.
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
    // Negative control: intentionally skip re-arming Receive after ENOBUFS and verify stall detection.
    const auto stall_ns = stall_ms * 1'000'000ULL;
    const auto start_stall = MonotonicNs();
    while (received_after.empty() && (MonotonicNs() - start_stall) < stall_ns) {
      static_cast<void>(proactor->WaitCompletions(1U, std::chrono::milliseconds(50), disp));
    }
    out.stall_detected = received_after.empty();
    static_cast<void>(io->CloseSocket(*proactor, *sock_id));
    static_cast<void>(proactor->ShutdownWith(disp));
    out.ok = out.enobufs_seen && out.stall_detected;
    if (!out.ok) out.reason = "dropped ENOBUFS re-arm did not stall as expected";
    return out;
  }

  // Positive recovery: re-arm multishot receive and verify msg3 + 16 wraparound cycles arrive intact.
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

// Regression U-B2 part B: incremental & bundle 16-bit tail wraparound (>65536 publications) + live INC probe.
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
    if (!ring->Unregister()) {
      stats.failure = "incremental Unregister failed";
      return false;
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
    if (!ring->Unregister()) {
      stats.failure = "bundle Unregister failed";
      return false;
    }
  }

  if (auto proactor = uring::Proactor::Builder().Entries(8U).Build(); proactor) {
    std::array<std::byte, 4U * 64U> backing{};
    if (auto kinc = uring::resources::ProvidedBufferRing::CreateKernelMapped(proactor->Backend(), 4U, 64U, 3U, backing, true);
        kinc) {
      stats.inc_pbuf_kernel_supported = true;
      static_cast<void>(kinc->Unregister());
    }
    static_cast<void>(proactor->Shutdown());
  }

  stats.pbuf_wrap_cycles += kCycles * 2U;
  return true;
}

// Regression U-B9(e): FixedFileTable disables kernel auto-alloc by default, supports UpdateFiles,
// and enables auto-alloc only inside ConfigureKernelAllocRange.
[[nodiscard]] inline bool RunFixedFileTableCheck(MatrixStats& stats) {
  auto proactor = uring::Proactor::Builder().Entries(8U).Mode(uring::ProactorMode::EventDriven()).Build();
  if (!proactor) {
    stats.failure = "U-B9(e) proactor build failed";
    return false;
  }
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

  // 1. Auto-alloc socket direct must be rejected with -ENFILE while alloc range is disabled.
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

  // 2. Allocate manual slots, install pipe fds via UpdateFiles/UpdateFiles2, and transfer bytes with IOSQE_FIXED_FILE.
  int pfd[2]{-1, -1};
  if (::pipe2(pfd, O_NONBLOCK | O_CLOEXEC) != 0) {
    static_cast<void>(proactor->Shutdown());
    stats.failure = "U-B9(e) pipe2 failed";
    return false;
  }
  auto pr = uring::sys::UniqueFd::Adopt(pfd[0]);
  auto pw = uring::sys::UniqueFd::Adopt(pfd[1]);
  auto s0 = table.AllocateSlot();
  auto s1 = table.AllocateSlot();
  if (!s0 || !s1) {
    static_cast<void>(proactor->Shutdown());
    stats.failure = "U-B9(e) AllocateSlot failed";
    return false;
  }
  const std::array<std::int32_t, 1> f0{pr->get()};
  const std::array<std::int32_t, 1> f1{pw->get()};
  const std::array<std::uint64_t, 1> tag1{0xfeedfaceULL};
  if (!table.UpdateFiles(proactor->Backend(), *s0, f0) || !table.UpdateFiles2(proactor->Backend(), *s1, f1, tag1)) {
    static_cast<void>(proactor->Shutdown());
    stats.failure = "U-B9(e) UpdateFiles/UpdateFiles2 failed";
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

  // 3. Configure explicit kernel alloc range [32, 48) and verify auto-alloc lands inside [32, 48).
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
  if (!table.UnregisterFiles(proactor->Backend()) || !proactor->Shutdown()) {
    stats.failure = "U-B9(e) unregister/shutdown failed";
    return false;
  }
  ++stats.fixed_file_checks;
  return true;
}

}  // namespace uring::qual::stress
