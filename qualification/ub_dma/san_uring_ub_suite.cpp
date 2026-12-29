#include <fcntl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <bit>
#include <charconv>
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
  // Reject malformed, null, wrong-subsystem, and out-of-range completion tokens.
  const auto bad_slot = MakeToken(99, 0, 1, 1);
  const auto bad_sub = MakeToken(0, 0, 2, 1);
  if (slab.Complete(kNullToken, CqeClass::kTerminal) || slab.Complete(bad_slot, CqeClass::kTerminal) ||
      slab.Complete(bad_sub, CqeClass::kTerminal)) {
    return false;
  }

  const auto once = slab.TryAllocate(OpKind::kOneShot);
  if (!once || !slab.Arm(*once) || slab.Complete(*once, CqeClass::kMore) || slab.Complete(*once, CqeClass::kNotification) ||
      !slab.Complete(*once, CqeClass::kTerminal) || slab.Complete(*once, CqeClass::kTerminal) || !slab.FinishDispatch(*once)) {
    return false;
  }

  const auto zc = slab.TryAllocate(OpKind::kZeroCopy);
  if (!zc || !slab.Arm(*zc) || slab.Complete(*once, CqeClass::kTerminal) || !slab.Complete(*zc, CqeClass::kMore) ||
      slab.Complete(*zc, CqeClass::kMore) || !slab.Complete(*zc, CqeClass::kNotification) ||
      slab.Complete(*zc, CqeClass::kNotification) || !slab.FinishDispatch(*zc) || !slab.FinishDispatch(*zc)) {
    return false;
  }

  const auto chain = slab.TryAllocate(OpKind::kChain, 2);
  if (!chain || !slab.Arm(*chain) || !slab.Complete(*chain, CqeClass::kTerminal) ||
      slab.Complete(*chain, CqeClass::kTerminal)) {
    return false;
  }
  const auto last = ring::WithChainMember(*chain, 1);
  return slab.Complete(last, CqeClass::kTerminal) && slab.FinishDispatch(*chain) && slab.FinishDispatch(last) &&
         !slab.Get(last);
}

bool WideSubmission(unsigned seed) {
  ScriptedRing backend(4, 8, RingMode::kMixed64_128_16_32);
  auto& sq = backend.Sq();
  for (unsigned i = 0; i < 3; ++i) {
    auto slot = sq.TryReserve64();
    if (!slot) return false;
    (*slot)->user_data = MakeToken(i, 0, 1, seed + i).raw();
  }
  // Only one physical slot remains before submission; wide wrap reservation needs pad + 2 units.
  if (sq.TryReserve128()) return false;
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
  // Non-incremental ring must reject kCqeBufMore while permitting normal leases.
  alignas(64) std::array<abi::IoUringBuf, 4> std_desc{};
  std::array<std::byte, 256> std_bytes{};
  auto non_inc = resources::ProvidedBufferRing::CreateInMemory(std_desc, std_bytes, 64, 2, false);
  if (!non_inc || non_inc->AcquireLease(16, abi::kCqeBuffer | abi::kCqeBufMore)) return false;
  {
    auto ok = non_inc->AcquireLease(16, abi::kCqeBuffer);
    if (!ok || ok->Bytes().size() != 16) return false;
  }

  // Incremental ring must reject bundle leases, track disjoint segment offsets, reject overflow,
  // hold recycling until all prior leases drop, and survive 16-bit SharedTail wraparound.
  alignas(64) std::array<abi::IoUringBuf, 4> desc{};
  std::array<std::byte, 256> bytes{};
  auto buffers = resources::ProvidedBufferRing::CreateInMemory(desc, bytes, 64, 1, true);
  if (!buffers || buffers->AcquireBundleLease(1, abi::kCqeBuffer)) return false;
  {
    const std::uint32_t bid_flags = abi::kCqeBuffer | ((seed & 3U) << abi::kCqeBufferShift);
    auto seg1 = buffers->AcquireLease(24, bid_flags | abi::kCqeBufMore);
    auto seg2 = buffers->AcquireLease(0, bid_flags | abi::kCqeBufMore);
    auto seg3 = buffers->AcquireLease(20, bid_flags);
    if (!seg1 || !seg2 || !seg3) return false;
    if (seg2->Bytes().data() != seg1->Bytes().data() + 24 || seg3->Bytes().data() != seg1->Bytes().data() + 24) {
      return false;
    }
    // Further incremental segment after final CQE (kernel_done) or oversized length must fail.
    if (buffers->AcquireLease(1, bid_flags) || buffers->AcquireLease(65, abi::kCqeBuffer)) return false;
    std::memset(seg1->Bytes().data(), 0x31, seg1->Bytes().size());
    std::memset(seg3->Bytes().data(), 0x72, seg3->Bytes().size());
    const auto tail_before = buffers->SharedTail();
    seg3->Release();
    if (buffers->SharedTail() != tail_before) return false;
    seg2->Release();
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

bool ConcurrentStateObservation(unsigned seed) {
  using namespace futex2;
  constexpr std::uint32_t kSteps = 32;
  FutexWord32 ready_a{};
  FutexWord32 ready_b{};
  auto ref_a = MakeRef(ready_a);
  auto ref_b = MakeRef(ready_b);
  if (!ref_a || !ref_b) return false;

  std::array<std::uint64_t, kSteps> published{};
  std::atomic<std::uint32_t> tail{0};
  bool consumer_ok = true;

  std::thread consumer([&] {
    std::uint32_t seen = 0;
    while (seen < kSteps) {
      const std::uint32_t cur = tail.load(std::memory_order_acquire);
      if (cur > seen) {
        while (seen < cur) {
          if (published[seen] != (static_cast<std::uint64_t>(seed) << 32U) + seen) {
            consumer_ok = false;
            return;
          }
          ++seen;
        }
        continue;
      }
      const std::uint32_t snap_a = LoadAcquire(ready_a);
      const std::uint32_t snap_b = LoadAcquire(ready_b);
      if (tail.load(std::memory_order_acquire) > seen) continue;
      const std::array<abi::FutexWaitv, 2> waiters{{
          {.val = snap_a, .uaddr = ref_a->uaddr, .flags = ref_a->flags, .reserved = 0},
          {.val = snap_b, .uaddr = ref_b->uaddr, .flags = ref_b->flags, .reserved = 0},
      }};
      const auto res = WaitAny(waiters);
      if (!res || (res->outcome != WaitOutcome::kWoken && res->outcome != WaitOutcome::kValueChanged &&
                   res->outcome != WaitOutcome::kInterrupted)) {
        consumer_ok = false;
        return;
      }
    }
  });

  bool producer_ok = true;
  for (std::uint32_t i = 0; i < kSteps; ++i) {
    published[i] = (static_cast<std::uint64_t>(seed) << 32U) + i;
    tail.store(i + 1, std::memory_order_release);
    if ((i & 1U) == 0U) {
      StoreRelease(ready_a, i + 1);
      if (!Wake(*ref_a)) producer_ok = false;
    } else {
      StoreRelease(ready_b, i + 1);
      if (!Wake(*ref_b)) producer_ok = false;
    }
  }
  consumer.join();
  return producer_ok && consumer_ok;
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
