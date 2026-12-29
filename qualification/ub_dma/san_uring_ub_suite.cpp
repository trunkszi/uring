#include <fcntl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <array>
#include <bit>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <thread>
#include <uring/core/proactor.hpp>
#include <uring/futex2/futex2.hpp>
#include <uring/io/socket_io.hpp>
#include <uring/resources/fixed_buffer_pool.hpp>
#include <uring_qual/sanitizer.hpp>

namespace {
using namespace uring;
static_assert(qual::kAddressSanitizer != qual::kThreadSanitizer);

bool CompletionLifetime(unsigned seed) {
  OperationSlab<std::uint64_t, 2> slab(1, seed);
  // Reject null and out-of-range completion tokens.
  const auto bad_slot = MakeToken(99, 0, 1, 1);
  if (slab.Complete(kNullToken, CqeClass::kTerminal) || slab.Complete(bad_slot, CqeClass::kTerminal)) {
    return false;
  }

  const auto once = slab.TryAllocate(OpKind::kOneShot);
  if (!once || !slab.Arm(*once)) return false;
  // Reject wrong subsystem against a live allocated non-zero slot with matching generation.
  const auto bad_sub = MakeToken(Slot(*once), 0, 2, Generation(*once));
  if (slab.Contains(bad_sub) || slab.Get(bad_sub) || slab.Complete(bad_sub, CqeClass::kTerminal)) {
    return false;
  }
  if (slab.Complete(*once, CqeClass::kMore) || slab.Complete(*once, CqeClass::kNotification) ||
      !slab.Complete(*once, CqeClass::kTerminal) || slab.Complete(*once, CqeClass::kTerminal) || !slab.FinishDispatch(*once)) {
    return false;
  }

  const auto zc = slab.TryAllocate(OpKind::kZeroCopy);
  if (!zc || !slab.Arm(*zc) || slab.Complete(*once, CqeClass::kTerminal) || !slab.Complete(*zc, CqeClass::kMore) ||
      slab.Complete(*zc, CqeClass::kMore) || !slab.Complete(*zc, CqeClass::kNotification) ||
      slab.Complete(*zc, CqeClass::kNotification) || !slab.FinishDispatch(*zc) || !slab.FinishDispatch(*zc)) {
    return false;
  }

  // Chain operation: reject duplicate kMore, duplicate kNotification, and duplicate kTerminal per member.
  const auto chain = slab.TryAllocate(OpKind::kChain, 2);
  if (!chain || !slab.Arm(*chain) || !slab.Complete(*chain, CqeClass::kMore) || slab.Complete(*chain, CqeClass::kMore) ||
      !slab.Complete(*chain, CqeClass::kNotification) || slab.Complete(*chain, CqeClass::kNotification) ||
      slab.Complete(*chain, CqeClass::kTerminal)) {
    return false;
  }
  const auto last = ring::WithChainMember(*chain, 1);
  return slab.Complete(last, CqeClass::kTerminal) && !slab.Complete(last, CqeClass::kTerminal) && slab.FinishDispatch(*chain) &&
         slab.FinishDispatch(*chain) && slab.FinishDispatch(last) && !slab.Get(last);
}

bool WideSubmission(unsigned seed) {
  ScriptedRing backend(4, 8, RingMode::kMixed64_128_16_32);
  auto& sq = backend.Sq();
  // Advance sq_head to 1, then queue 2 narrow SQEs so local_tail lands on wrap slot 3 with
  // exactly 2 free slots remaining; wraparound TryReserve128 needs pad(1) + wide(2) = 3 slots.
  auto first = sq.TryReserve64();
  if (!first) return false;
  (*first)->user_data = MakeToken(0, 0, 1, seed).raw();
  if (!backend.Submit()) return false;
  for (unsigned i = 1; i < 3; ++i) {
    auto slot = sq.TryReserve64();
    if (!slot) return false;
    (*slot)->user_data = MakeToken(i, 0, 1, seed + i).raw();
  }
  if (sq.FreeSlots() != 2U || sq.TryReserve128()) return false;
  if (!backend.Submit()) return false;

  auto wide = sq.TryReserve128();
  if (!wide) return false;
  abi::FlatSqe128 image{};
  image.sqe.opcode = abi::kOpNop128;
  image.sqe.user_data = MakeToken(3, 0, 1, seed).raw();
  for (unsigned i = 0; i < 8; ++i) image.extension[i] = seed + i;
  wide->Store(image);
  return sq.SlotAt(3).flags == abi::kSqeCqeSkipSuccess && std::memcmp(&sq.SlotAt(0), &image.sqe, 64) == 0 &&
         std::memcmp(&sq.SlotAt(1), &image.extension, 64) == 0;
}

bool BufferWrap(unsigned seed) {
  // Non-incremental ring: reject kCqeBufMore, validate successful bundle leases, and reject
  // bundle requests with insufficient age or stale history wraparound.
  alignas(64) std::array<abi::IoUringBuf, 4> std_desc{};
  std::array<std::byte, 256> std_bytes{};
  auto non_inc = resources::ProvidedBufferRing::CreateInMemory(std_desc, std_bytes, 64, 2, false);
  if (!non_inc || non_inc->AcquireLease(16, abi::kCqeBuffer | abi::kCqeBufMore)) return false;
  {
    auto bundle = non_inc->AcquireBundleLease(100, abi::kCqeBuffer | (0U << abi::kCqeBufferShift));
    if (!bundle || bundle->BufferCount() != 2U || bundle->BufferIdAt(0) != 0U || bundle->BufferIdAt(1) != 1U ||
        bundle->SpanAt(0).size() != 64U || bundle->SpanAt(1).size() != 36U) {
      return false;
    }
    // Unregister MUST fail with kBusy while any lease is still live.
    if (non_inc->Unregister()) return false;
  }
  // bid 1 was just republished at slot 5 while local_tail is 6 (age = 1 < count = 2): must fail.
  if (non_inc->AcquireBundleLease(100, abi::kCqeBuffer | (1U << abi::kCqeBufferShift))) return false;
  // Advance local_tail by 8 via bid 1 alone so bid 0's history entry wraps past 2 * ring_entries.
  for (unsigned i = 0; i < 8; ++i) {
    auto step = non_inc->AcquireLease(64, abi::kCqeBuffer | (1U << abi::kCqeBufferShift));
    if (!step) return false;
  }
  // bid 0 now has age >= 2 * ring_entries and SlotBidAt(start_slot, 0) != 0: bundle must fail.
  if (non_inc->AcquireBundleLease(64, abi::kCqeBuffer | (0U << abi::kCqeBufferShift))) return false;
  // Wrap local_tail full 16-bit cycle back to age == 2 while bid 0's history slot holds bid 1:
  // only SlotBidAt(start_slot, 0) != start_bid can reject this stale start_bid.
  for (unsigned i = 0; i < 65528U; ++i) {
    auto step = non_inc->AcquireLease(64, abi::kCqeBuffer | (1U << abi::kCqeBufferShift));
    if (!step) return false;
  }
  if (non_inc->AcquireBundleLease(64, abi::kCqeBuffer | (0U << abi::kCqeBufferShift))) return false;

  // Incremental ring: reject bundle leases, enforce cumulative length bounds, defer recycling
  // until final CQE + all leases end, and survive 16-bit SharedTail wraparound.
  alignas(64) std::array<abi::IoUringBuf, 4> desc{};
  std::array<std::byte, 256> bytes{};
  auto buffers = resources::ProvidedBufferRing::CreateInMemory(desc, bytes, 64, 1, true);
  if (!buffers || buffers->AcquireBundleLease(1, abi::kCqeBuffer)) return false;
  {
    const std::uint32_t bid = seed & 3U;
    const std::uint32_t bid_flags = abi::kCqeBuffer | (bid << abi::kCqeBufferShift);
    const auto tail_before = buffers->SharedTail();
    // Releasing all active incremental leases before final CQE (kernel_done == false) MUST NOT
    // recycle SharedTail or reset consumed_offsets_.
    auto seg0 = buffers->AcquireLease(20, bid_flags | abi::kCqeBufMore);
    if (!seg0) return false;
    const std::byte* const buf_base = seg0->Bytes().data();
    seg0->Release();
    if (buffers->SharedTail() != tail_before) return false;

    auto seg1 = buffers->AcquireLease(20, bid_flags | abi::kCqeBufMore);
    auto seg2 = buffers->AcquireLease(0, bid_flags | abi::kCqeBufMore);
    if (!seg1 || !seg2) return false;
    if (seg1->Bytes().data() != buf_base + 20 || seg2->Bytes().data() != buf_base + 40) return false;
    // Cumulative length overflow: 30 <= stride(64) and 25 <= stride(64), but 40 + 25 > 64.
    if (buffers->AcquireLease(30, bid_flags) || buffers->AcquireLease(25, bid_flags | abi::kCqeBufMore)) {
      return false;
    }
    seg2->Release();
    if (buffers->SharedTail() != tail_before) return false;
    // Exact remaining 24 bytes fit (40 + 24 == 64) and mark kernel_done.
    auto seg3 = buffers->AcquireLease(24, bid_flags);
    if (!seg3 || seg3->Bytes().data() != buf_base + 40) return false;
    // Further segment after final CQE (kernel_done) must fail; Unregister while leased must fail.
    if (buffers->AcquireLease(1, bid_flags) || buffers->Unregister()) return false;
    std::memset(seg1->Bytes().data(), 0x31, seg1->Bytes().size());
    std::memset(seg3->Bytes().data(), 0x72, seg3->Bytes().size());
    seg3->Release();
    if (buffers->SharedTail() != tail_before) return false;
    seg1->Release();
    if (buffers->SharedTail() != static_cast<std::uint16_t>(tail_before + 1U)) return false;
  }

  const auto start_tail = buffers->SharedTail();
  for (unsigned i = 0; i < 65536; ++i) {
    auto lease = buffers->AcquireLease(64, abi::kCqeBuffer | ((i & 3U) << abi::kCqeBufferShift));
    if (!lease || buffers->SharedTail() != static_cast<std::uint16_t>(start_tail + i)) return false;
    lease->Bytes().back() = std::byte{static_cast<unsigned char>((seed + i) & 0xffU)};
  }
  if (buffers->SharedTail() != start_tail) return false;

  auto kernel = KernelRing::Create(8);
  if (!kernel) return false;
  for (unsigned i = 0; i < 2; ++i) {
    auto mapped = resources::ProvidedBufferRing::CreateKernelMapped(*kernel, 4, 64, 7, bytes);
    if (!mapped || mapped->SharedTail() != 4) return false;
    {
      auto live = mapped->AcquireLease(16, abi::kCqeBuffer);
      if (!live || mapped->Unregister()) return false;
    }
  }
  return true;
}

bool PendingPool() {
  auto kernel = KernelRing::Create(8);
  if (!kernel) return false;
  // The pool duplicates the ring into the first free descriptor on this single thread.
  const int retained = fcntl(kernel->Fd(), F_DUPFD_CLOEXEC, 0);
  if (retained < 0 || close(retained) != 0) return false;
  void* base = nullptr;
  {
    auto pool = resources::FixedBufferPool::Create(*kernel, 1, 4096);
    if (!pool) return false;
    auto buffer = pool->Checkout();
    if (!buffer || !pool->MarkInFlight(*buffer) || !pool->CancelInFlight(*buffer) || pool->HasPendingDma() ||
        pool->CancelInFlight(*buffer) || !pool->MarkInFlight(*buffer) || !pool->HasPendingDma()) {
      return false;
    }
    base = buffer->Data();
  }
  // Nothing reached the SQ, so this test owns cleanup of the retained registration.
  unsigned char resident{};
  return mincore(base, 4096, &resident) == 0 &&
         ToResult(sys::SysIoUringRegister(retained, abi::kUnregisterBuffers, nullptr, 0)) && close(retained) == 0 &&
         munmap(base, 4096 + 4095) == 0;
}

struct SocketSink {
  io::CompletionSocketIo& sockets;
  bool cancelled{};
  bool closed{};
  bool CanRoute(std::uint8_t id) const noexcept { return id == sockets.Config().subsystem_id; }
  Result<void> DispatchBatch(std::span<const Delivery> batch) noexcept {
    for (const auto& item : batch) {
      sockets.TranslateDelivery(item, [&](io::SocketEvent&& event) noexcept {
        if (event.kind == io::SocketEventKind::kCancelled) cancelled = true;
        if (event.kind == io::SocketEventKind::kClosed) closed = cancelled;
      });
    }
    return {};
  }
};

bool DeferredClose() {
  auto engine = Proactor::Create(64);
  if (!engine) return false;
  auto sockets = io::CompletionSocketIo::Create(*engine, {.subsystem_id = 5, .receive_group = 5, .buffer_len = 512});
  int fd[2];
  if (!sockets || socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fd) != 0) return false;
  auto local = sys::UniqueFd::Adopt(fd[0]);
  auto peer = sys::UniqueFd::Adopt(fd[1]);
  if (!local || !peer) return false;
  auto id = sockets->AdoptSocket(std::move(*local));
  SocketSink sink{*sockets};
  if (!id || !sockets->Receive(*engine, *id, io::ReceiveMode::kMultishot) || !engine->Drive(DriveMode::kPoll, sink)) {
    return false;
  }
  auto pending = sockets->CloseSocket(*engine, *id);
  if (!pending || *pending != kNullToken || fcntl(fd[0], F_GETFD) < 0) return false;
  for (unsigned i = 0; i < 100000 && (!sink.closed || engine->InFlight()); ++i) {
    if (!engine->Drive(DriveMode::kPoll, sink)) return false;
  }
  char byte{};
  return sink.closed && !sockets->SocketCount() && !sockets->OperationCount() &&
         recv(peer->get(), &byte, 1, MSG_DONTWAIT) == 0 && engine->DrainBlocking(sink);
}

bool FutexHandoff(unsigned seed) {
  using namespace futex2;
  constexpr std::uint32_t kRounds = 32;
  FutexWord32 turn{};
  auto ref = MakeRef(turn);
  if (!ref) return false;
  std::array<std::uint32_t, 4> payload{};
  bool worker_ok = true;

  std::thread worker([&] {
    for (std::uint32_t r = 0; r < kRounds; ++r) {
      const std::uint32_t want = r * 2 + 1;
      while (LoadAcquire(turn) != want) {
        const auto res = Wait(*ref, r * 2);
        if (!res || (*res != WaitOutcome::kWoken && *res != WaitOutcome::kValueChanged && *res != WaitOutcome::kInterrupted)) {
          worker_ok = false;
          return;
        }
      }
      if (payload[0] != seed + r || payload[3] != (seed ^ r)) {
        worker_ok = false;
        return;
      }
      payload[1] = payload[0] + 7U;
      payload[2] = payload[3] ^ 0x55U;
      StoreRelease(turn, want + 1);
      if (!Wake(*ref)) {
        worker_ok = false;
        return;
      }
    }
  });

  bool main_ok = true;
  for (std::uint32_t r = 0; r < kRounds; ++r) {
    payload[0] = seed + r;
    payload[3] = seed ^ r;
    const std::uint32_t signal_val = r * 2 + 1;
    StoreRelease(turn, signal_val);
    if (!Wake(*ref)) {
      main_ok = false;
      break;
    }
    const std::uint32_t reply_val = signal_val + 1;
    while (LoadAcquire(turn) != reply_val) {
      const auto res = Wait(*ref, signal_val);
      if (!res || (*res != WaitOutcome::kWoken && *res != WaitOutcome::kValueChanged && *res != WaitOutcome::kInterrupted)) {
        main_ok = false;
        break;
      }
    }
    if (!main_ok || payload[1] != seed + r + 7U || payload[2] != ((seed ^ r) ^ 0x55U)) {
      main_ok = false;
      break;
    }
  }
  worker.join();
  return main_ok && worker_ok;
}

abi::AbsoluteDeadline MonotonicAfterMs(std::int64_t ms) noexcept {
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  std::int64_t nsec = ts.tv_nsec + ms * 1'000'000;
  std::int64_t sec = ts.tv_sec + nsec / 1'000'000'000;
  nsec %= 1'000'000'000;
  return abi::AbsoluteDeadline{.time = {sec, nsec}, .clock = abi::FutexClock::kMonotonic, .reserved = 0};
}

bool ConcurrentStateObservation(unsigned seed) {
  using namespace futex2;
  constexpr std::uint32_t kRounds = 16;
  std::array<FutexWord32, 2> channels{};
  FutexWord32 ack{};
  auto ref0 = MakeRef(channels[0]);
  auto ref1 = MakeRef(channels[1]);
  auto ack_ref = MakeRef(ack);
  if (!ref0 || !ref1 || !ack_ref) return false;
  const std::array<FutexRef, 2> refs{*ref0, *ref1};

  // Part A: Verify WaitAny really enters the kernel and reports kTimedOut on unchanged words.
  {
    const std::array<abi::FutexWaitv, 2> idle{{
        {.val = 0, .uaddr = refs[0].uaddr, .flags = refs[0].flags, .reserved = 0},
        {.val = 0, .uaddr = refs[1].uaddr, .flags = refs[1].flags, .reserved = 0},
    }};
    const auto timed = WaitAny(idle, MonotonicAfterMs(5));
    if (!timed || timed->outcome != WaitOutcome::kTimedOut) return false;
  }

  // Part B: Two-thread alternating WaitAny handoff using ONLY library futex words (no external
  // atomic tail). Checks woken channel index, happens-before payload visibility under TSan, and
  // proves both channels observe real kernel WaitOutcome::kWoken wakes.
  std::array<std::uint64_t, 2> payloads{};
  std::uint64_t reply_payload = 0;
  bool consumer_ok = true;
  std::uint32_t woken_mask = 0;

  std::thread consumer([&] {
    // Signal producer via library futex word once thread is running, before first WaitAny.
    StoreRelease(ack, 1U);
    if (!Wake(*ack_ref)) {
      consumer_ok = false;
      return;
    }
    std::array<std::uint32_t, 2> expected{0, 0};
    for (std::uint32_t r = 0; r < kRounds; ++r) {
      const std::uint32_t chan = r & 1U;
      const std::array<abi::FutexWaitv, 2> waiters{{
          {.val = expected[0], .uaddr = refs[0].uaddr, .flags = refs[0].flags, .reserved = 0},
          {.val = expected[1], .uaddr = refs[1].uaddr, .flags = refs[1].flags, .reserved = 0},
      }};
      WaitAnyOutcome res{};
      for (;;) {
        const auto wait_res = WaitAny(waiters, MonotonicAfterMs(5000));
        if (!wait_res) {
          consumer_ok = false;
          return;
        }
        if (wait_res->outcome == WaitOutcome::kInterrupted) continue;
        res = *wait_res;
        break;
      }
      if (res.outcome == WaitOutcome::kWoken) {
        if (res.index != chan) {
          consumer_ok = false;
          return;
        }
        woken_mask |= (1U << chan);
      } else if (res.outcome != WaitOutcome::kValueChanged) {
        consumer_ok = false;
        return;
      }
      // After WaitAny returns, the expected channel word MUST already be published (no busy-spin).
      const std::uint32_t want = expected[chan] + 1U;
      if (LoadAcquire(channels[chan]) != want) {
        consumer_ok = false;
        return;
      }
      const std::uint64_t want_payload = (static_cast<std::uint64_t>(seed) << 32U) | (r * 131U + 7U);
      if (payloads[chan] != want_payload) {
        consumer_ok = false;
        return;
      }
      expected[chan] = want;
      reply_payload = want_payload ^ 0x5a5a5a5aULL;
      StoreRelease(ack, r + 2U);
      if (!Wake(*ack_ref)) {
        consumer_ok = false;
        return;
      }
    }
  });

  bool producer_ok = true;
  while (LoadAcquire(ack) != 1U) {
    const auto ready = Wait(*ack_ref, 0U, MonotonicAfterMs(5000));
    if (!ready ||
        (*ready != WaitOutcome::kWoken && *ready != WaitOutcome::kValueChanged && *ready != WaitOutcome::kInterrupted)) {
      producer_ok = false;
      break;
    }
  }
  std::array<std::uint32_t, 2> seq{0, 0};
  for (std::uint32_t r = 0; producer_ok && r < kRounds; ++r) {
    // Pause briefly on the first two rounds (one per channel) so consumer blocks in WaitAny.
    if (r < 2U) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    const std::uint32_t chan = r & 1U;
    const std::uint64_t msg = (static_cast<std::uint64_t>(seed) << 32U) | (r * 131U + 7U);
    payloads[chan] = msg;
    seq[chan] += 1U;
    StoreRelease(channels[chan], seq[chan]);
    if (!Wake(refs[chan])) {
      producer_ok = false;
      break;
    }
    const std::uint32_t want_ack = r + 2U;
    while (LoadAcquire(ack) != want_ack) {
      const auto w = Wait(*ack_ref, r + 1U, MonotonicAfterMs(5000));
      if (!w || (*w != WaitOutcome::kWoken && *w != WaitOutcome::kValueChanged && *w != WaitOutcome::kInterrupted)) {
        producer_ok = false;
        break;
      }
    }
    if (!producer_ok || reply_payload != (msg ^ 0x5a5a5a5aULL)) {
      producer_ok = false;
      break;
    }
  }
  consumer.join();
  return producer_ok && consumer_ok && woken_mask == 3U;
}
}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) return 2;
  unsigned seed{};
  auto end = argv[1] + std::strlen(argv[1]);
  auto parsed = std::from_chars(argv[1], end, seed);
  if (parsed.ptr != end || parsed.ec != std::errc{} || seed == 0) return 2;
  unsigned passed = 0;
  for (bool ok : {CompletionLifetime(seed), WideSubmission(seed), BufferWrap(seed), PendingPool(), DeferredClose(),
                  FutexHandoff(seed), ConcurrentStateObservation(seed)}) {
    if (!ok) {
      std::fprintf(stderr, "failed check %u\n", passed + 1);
      return 1;
    }
    ++passed;
  }
  std::printf("profile=%s seed=%u passed=%u\n", uring::qual::kThreadSanitizer ? "tsan" : "asan-fuzz", seed, passed);
}
