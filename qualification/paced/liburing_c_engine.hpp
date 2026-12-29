#pragma once
#include <liburing.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <uring/uring.hpp>
#include <utility>
#include <vector>

#include "blocks.hpp"
#include "engine_shape.hpp"
#include "failure.hpp"

/** Engines built on the system's C liburing, with the shapes of the uring engines. */
namespace uring::qual::paced {
/** A C ring with its own count of unfinished requests. */
class LiburingRing {
 public:
  /** What still differs from the ring of the uring engine. */
  static constexpr const char* kUnmatchedConfiguration =
      "no IORING_SETUP_NO_SQARRAY, because liburing 2.5 always writes the submission index array";

  /** Uses the setup flags that Proactor negotiates for the same mode, except for kUnmatchedConfiguration. */
  [[nodiscard]] static Outcome<LiburingRing> Open(RingMode mode, unsigned sq_cpu) noexcept {
    io_uring_params params{};
    params.flags = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_SUBMIT_ALL;
    switch (mode) {
      case RingMode::kEventDriven:
        params.flags |= IORING_SETUP_COOP_TASKRUN | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_TASKRUN_FLAG;
        break;
      case RingMode::kSqPoll:
        params.flags |= IORING_SETUP_SQPOLL | IORING_SETUP_SQ_AFF;
        params.sq_thread_cpu = sq_cpu;
        params.sq_thread_idle = kSqThreadIdleMs;
        break;
      case RingMode::kIoPoll:
        params.flags |= IORING_SETUP_IOPOLL | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_TASKRUN_FLAG;
        break;
    }
    std::unique_ptr<io_uring, CloseRing> ring(new io_uring{});
    if (const int result = io_uring_queue_init_params(kRingEntries, ring.get(), &params); result < 0) {
      delete ring.release();
      return Fail("set up the C ring", -result);
    }
    if (const int result = io_uring_register_ring_fd(ring.get()); result < 0) return Fail("register the C ring", -result);
    return LiburingRing(std::move(ring), mode == RingMode::kIoPoll);
  }

  [[nodiscard]] io_uring* Raw() noexcept { return ring_.get(); }
  [[nodiscard]] unsigned InFlight() const noexcept { return in_flight_; }

  /** An entry that stays in flight until Tick has delivered its last completion, or null when none is free. */
  [[nodiscard]] io_uring_sqe* Stage() noexcept {
    auto* const entry = io_uring_get_sqe(ring_.get());
    in_flight_ += entry != nullptr;
    return entry;
  }

  /** Submits staged entries and delivers up to one batch of completions without waiting. */
  template <class Handle>
  [[nodiscard]] Outcome<void> Tick(Handle&& handle) noexcept {
    if (io_uring_sq_ready(ring_.get()) != 0) {
      if (const int result = io_uring_submit(ring_.get()); result < 0) return Fail("submit to the C ring", -result);
    }
    // Nothing completes on a polled ring until someone enters the kernel to poll the device.
    if (polled_ && in_flight_ != 0 && io_uring_cq_ready(ring_.get()) == 0) io_uring_get_events(ring_.get());
    std::array<io_uring_cqe*, kBatch> completions;
    const unsigned count = io_uring_peek_batch_cqe(ring_.get(), completions.data(), completions.size());
    Outcome<void> outcome;
    for (const auto* completion : std::span(completions).first(count)) {
      in_flight_ -= (completion->flags & IORING_CQE_F_MORE) == 0;
      if (auto handled = handle(*completion); !handled && outcome) outcome = handled;
    }
    io_uring_cq_advance(ring_.get(), count);
    return outcome;
  }

  /**
   * Submits staged entries and sleeps until every request has completed. io_uring_submit_and_wait of liburing 2.5
   * cannot pass NO_IOWAIT, which the uring engine sets.
   */
  template <class Handle>
  [[nodiscard]] Outcome<void> Finish(Handle&& handle) noexcept {
    auto& queue = ring_->sq;
    unsigned flags = IORING_ENTER_GETEVENTS | IORING_ENTER_REGISTERED_RING;
    if ((ring_->features & abi::kFeatNoIowait) != 0) flags |= abi::kEnterNoIowait;
    while (in_flight_ != 0) {
      queue.sqe_head = queue.sqe_tail;
      io_uring_smp_store_release(queue.ktail, queue.sqe_tail);
      const unsigned staged = queue.sqe_tail - io_uring_smp_load_acquire(queue.khead);
      const int result = io_uring_enter2(static_cast<unsigned>(ring_->enter_ring_fd), staged, in_flight_, flags, nullptr, 0);
      if (result < 0 && result != -EINTR) return Fail("wait on the C ring", -result);
      if (auto ticked = Tick(handle); !ticked) return ticked;
    }
    return {};
  }

  /** Delivers completions until no request is left. */
  template <class Handle>
  [[nodiscard]] Outcome<void> Drain(Handle&& handle) noexcept {
    while (in_flight_ != 0) {
      if (auto ticked = Tick(handle); !ticked) return ticked;
    }
    return {};
  }

 private:
  static constexpr std::size_t kBatch = Proactor::kBatch;
  struct CloseRing {
    void operator()(io_uring* ring) const noexcept {
      io_uring_queue_exit(ring);
      delete ring;
    }
  };
  LiburingRing(std::unique_ptr<io_uring, CloseRing> ring, bool polled) noexcept : ring_(std::move(ring)), polled_(polled) {}

  std::unique_ptr<io_uring, CloseRing> ring_;
  unsigned in_flight_ = 0;
  bool polled_;
};

/** Registered page-aligned buffers of one size. */
class LiburingBuffers {
 public:
  [[nodiscard]] static Outcome<LiburingBuffers> Create(LiburingRing& ring, unsigned count, std::uint32_t bytes) {
    LiburingBuffers buffers(count, bytes);
    if (buffers.storage_ == nullptr) return Fail("allocate buffers for the C ring", ENOMEM);
    std::vector<iovec> regions(count);
    for (unsigned index = 0; index < count; ++index) {
      regions[index] = {buffers.At(index), bytes};
      buffers.free_.push_back(index);
    }
    if (const int result = io_uring_register_buffers(ring.Raw(), regions.data(), count); result < 0)
      return Fail("register buffers with the C ring", -result);
    return buffers;
  }

  [[nodiscard]] std::byte* At(unsigned index) const noexcept { return storage_.get() + std::size_t{index} * bytes_; }
  [[nodiscard]] std::uint32_t Bytes() const noexcept { return bytes_; }
  [[nodiscard]] bool Empty() const noexcept { return free_.empty(); }
  [[nodiscard]] unsigned Take() noexcept {
    const auto index = free_.back();
    free_.pop_back();
    return index;
  }
  // The capacity covers every buffer, so this never allocates.
  void Return(unsigned index) noexcept { free_.push_back(index); }

 private:
  struct Free {
    void operator()(std::byte* storage) const noexcept { std::free(storage); }
  };
  LiburingBuffers(unsigned count, std::uint32_t bytes)
      : storage_(static_cast<std::byte*>(std::aligned_alloc(4096, std::size_t{count} * bytes))), bytes_(bytes) {
    if (storage_ != nullptr) std::memset(storage_.get(), 0, std::size_t{count} * bytes);
    free_.reserve(count);
  }

  std::unique_ptr<std::byte, Free> storage_;
  std::vector<unsigned> free_;
  std::uint32_t bytes_;
};

class LiburingNops {
 public:
  explicit LiburingNops(LiburingRing& ring) noexcept : ring_(ring) {}

  [[nodiscard]] Outcome<bool> Start(std::uint64_t op) noexcept {
    if (ring_.InFlight() == kDepth) return false;
    auto* const entry = ring_.Stage();
    if (entry == nullptr) return Fail("stage a NOP", EBUSY);
    io_uring_prep_nop(entry);
    io_uring_sqe_set_data64(entry, op);
    return true;
  }

  template <class Finished>
  [[nodiscard]] Outcome<void> Reap(Finished&& finished) noexcept {
    return ring_.Tick([&](const io_uring_cqe& completion) noexcept -> Outcome<void> {
      if (completion.res < 0) return Fail("complete a NOP", -completion.res);
      finished(completion.user_data);
      return {};
    });
  }

 private:
  LiburingRing& ring_;
};

class LiburingDirectReads {
 public:
  [[nodiscard]] static Outcome<LiburingDirectReads> Create(LiburingRing& ring, const char* path) {
    auto file = sys::UniqueFd::Adopt(::open(path, O_RDONLY | O_DIRECT | O_CLOEXEC));
    if (!file) return FailErrno("open the block file for direct I/O");
    auto buffers = LiburingBuffers::Create(ring, kDepth, kBlockBytes);
    if (!buffers) return std::unexpected(buffers.error());
    return LiburingDirectReads(ring, std::move(*file), std::move(*buffers));
  }

  [[nodiscard]] Outcome<bool> Start(std::uint64_t op) noexcept {
    if (buffers_.Empty()) return false;
    auto* const entry = ring_.Stage();
    if (entry == nullptr) return Fail("stage a direct read", EBUSY);
    const auto index = buffers_.Take();
    io_uring_prep_read_fixed(entry, file_.get(), buffers_.At(index), kBlockBytes, BlockFile::Offset(op),
                             static_cast<int>(index));
    io_uring_sqe_set_data64(entry, index);
    operations_[index] = op;
    return true;
  }

  template <class Finished>
  [[nodiscard]] Outcome<void> Reap(Finished&& finished) noexcept {
    return ring_.Tick([&](const io_uring_cqe& completion) noexcept { return Complete(completion, finished); });
  }

  /** Waits for the reads that a failed run left behind, because the kernel still writes to their buffers. */
  [[nodiscard]] Outcome<void> Close() noexcept {
    return ring_.Drain([](const io_uring_cqe&) noexcept -> Outcome<void> { return {}; });
  }

 private:
  LiburingDirectReads(LiburingRing& ring, sys::UniqueFd file, LiburingBuffers buffers) noexcept
      : ring_(ring), file_(std::move(file)), buffers_(std::move(buffers)) {}

  template <class Finished>
  [[nodiscard]] Outcome<void> Complete(const io_uring_cqe& completion, Finished&& finished) noexcept {
    const auto index = static_cast<unsigned>(completion.user_data);
    const auto op = operations_[index];
    if (completion.res < 0) return Fail("complete a direct read", -completion.res);
    const std::span<const std::byte> bytes(buffers_.At(index), static_cast<std::size_t>(completion.res));
    if (!BlockFile::Holds(op, bytes)) return Fail("find the requested block in the buffer", EBADMSG);
    buffers_.Return(index);
    finished(op);
    return {};
  }

  LiburingRing& ring_;
  sys::UniqueFd file_;
  LiburingBuffers buffers_;
  std::array<std::uint64_t, kDepth> operations_{};
};

class LiburingStream {
 public:
  [[nodiscard]] static Outcome<LiburingStream> Create(LiburingRing& ring, int socket) {
    if (const int result = io_uring_register_files(ring.Raw(), &socket, 1); result < 0)
      return Fail("register the socket", -result);
    auto sends = LiburingBuffers::Create(ring, kSendBuffers, kSendBytes);
    if (!sends) return std::unexpected(sends.error());
    int result = 0;
    auto* const group = io_uring_setup_buf_ring(ring.Raw(), kReceiveBuffers, kReceiveGroup, 0, &result);
    if (group == nullptr) return Fail("register the receive buffer ring", -result);
    LiburingStream stream(ring, std::move(*sends), group);
    for (std::uint16_t index = 0; index < kReceiveBuffers; ++index) stream.Provide(index, index);
    io_uring_buf_ring_advance(group, kReceiveBuffers);
    return stream;
  }

  template <class Received>
  [[nodiscard]] Outcome<bool> Receive(Received&& received) noexcept {
    if (open_ && !receiving_) {
      auto* const entry = ring_.Stage();
      if (entry == nullptr) return Fail("stage the receive", EBUSY);
      io_uring_prep_recv_multishot(entry, kSocketSlot, nullptr, 0, 0);
      entry->flags |= IOSQE_FIXED_FILE | IOSQE_BUFFER_SELECT;
      entry->buf_group = kReceiveGroup;
      io_uring_sqe_set_data64(entry, kReceiveTag);
      receiving_ = true;
    }
    const auto ticked = ring_.Tick([&](const io_uring_cqe& completion) noexcept {
      return completion.user_data == kReceiveTag ? CompleteReceive(completion, received) : CompleteSend(completion);
    });
    if (!ticked) return std::unexpected(ticked.error());
    return open_;
  }

  /** One send at a time keeps the stream in order. */
  [[nodiscard]] Outcome<std::size_t> Transmit(std::span<const std::byte> bytes) noexcept {
    if (sending_ || sends_.Empty()) return std::size_t{0};
    auto* const entry = ring_.Stage();
    if (entry == nullptr) return Fail("stage a send", EBUSY);
    const auto index = sends_.Take();
    const auto length = std::min<std::size_t>(bytes.size(), sends_.Bytes());
    std::memcpy(sends_.At(index), bytes.data(), length);
    io_uring_prep_send_zc_fixed(entry, kSocketSlot, sends_.At(index), length, MSG_NOSIGNAL | MSG_WAITALL, 0, index);
    entry->flags |= IOSQE_FIXED_FILE;
    io_uring_sqe_set_data64(entry, index);
    sending_ = length;
    return length;
  }

  /** Waits until the kernel has released every send buffer. */
  [[nodiscard]] Outcome<void> Close() noexcept {
    return ring_.Drain([&](const io_uring_cqe& completion) noexcept -> Outcome<void> {
      return completion.user_data == kReceiveTag ? Outcome<void>{} : CompleteSend(completion);
    });
  }

 private:
  static constexpr int kSocketSlot = 0;
  static constexpr std::uint64_t kReceiveTag = UINT64_MAX;

  LiburingStream(LiburingRing& ring, LiburingBuffers sends, io_uring_buf_ring* group)
      : ring_(ring),
        sends_(std::move(sends)),
        storage_(std::make_unique<std::byte[]>(std::size_t{kReceiveBuffers} * kReceiveBytes)),
        group_(group) {}

  [[nodiscard]] std::byte* ReceiveBuffer(unsigned index) const noexcept {
    return storage_.get() + std::size_t{index} * kReceiveBytes;
  }
  void Provide(std::uint16_t index, int position) noexcept {
    io_uring_buf_ring_add(group_, ReceiveBuffer(index), kReceiveBytes, index, io_uring_buf_ring_mask(kReceiveBuffers),
                          position);
  }

  [[nodiscard]] Outcome<void> CompleteSend(const io_uring_cqe& completion) noexcept {
    if ((completion.flags & IORING_CQE_F_MORE) == 0) sends_.Return(static_cast<unsigned>(completion.user_data));
    if ((completion.flags & IORING_CQE_F_NOTIF) != 0) return {};
    const auto expected = std::exchange(sending_, std::nullopt);
    if (completion.res < 0) return Fail("complete a send", -completion.res);
    if (static_cast<std::size_t>(completion.res) != expected) return Fail("send all bytes", EIO);
    return {};
  }

  template <class Received>
  [[nodiscard]] Outcome<void> CompleteReceive(const io_uring_cqe& completion, Received&& received) noexcept {
    if ((completion.flags & IORING_CQE_F_MORE) == 0) receiving_ = false;
    if ((completion.flags & IORING_CQE_F_BUFFER) != 0) {
      const auto index = static_cast<std::uint16_t>(completion.flags >> IORING_CQE_BUFFER_SHIFT);
      received(std::span<const std::byte>(ReceiveBuffer(index), static_cast<std::size_t>(std::max(completion.res, 0))));
      Provide(index, 0);
      io_uring_buf_ring_advance(group_, 1);
    }
    if (completion.res == 0) open_ = false;
    if (completion.res < 0 && completion.res != -ENOBUFS) return Fail("receive messages", -completion.res);
    return {};
  }

  LiburingRing& ring_;
  LiburingBuffers sends_;
  std::unique_ptr<std::byte[]> storage_;
  io_uring_buf_ring* group_;  // Unmapped when the process exits.
  std::optional<std::size_t> sending_;
  bool receiving_ = false, open_ = true;
};

/** Futex wake-up and wait in one submission. liburing 2.5 predates these operations, so their entries are filled by hand. */
class LiburingFutexSignal {
 public:
  explicit LiburingFutexSignal(LiburingRing& ring) noexcept : ring_(ring) {}

  [[nodiscard]] Outcome<void> Turn(futex2::FutexWord32* wake, futex2::FutexWord32& wait, std::uint32_t seen) noexcept {
    if (wake != nullptr && !Stage(abi::kOpFutexWake, *wake, 1)) return Fail("stage a futex wake-up", EBUSY);
    do {
      if (!Stage(abi::kOpFutexWait, wait, seen)) return Fail("stage a futex wait", EBUSY);
      const auto finished = ring_.Finish([](const io_uring_cqe& completion) noexcept -> Outcome<void> {
        // EAGAIN: the word changed before the kernel could queue the waiter.
        if (completion.res < 0 && completion.res != -EAGAIN) return Fail("complete a futex operation", -completion.res);
        return {};
      });
      if (!finished) return finished;
    } while (futex2::LoadAcquire(wait) == seen);
    return {};
  }

 private:
  [[nodiscard]] bool Stage(std::uint32_t opcode, futex2::FutexWord32& word, std::uint64_t value) noexcept {
    auto* const entry = ring_.Stage();
    if (entry == nullptr) return false;
    constexpr auto kFlags = futex2::Futex2Flags<futex2::FutexScope::kProcessPrivate>();
    io_uring_prep_rw(static_cast<int>(opcode), entry, static_cast<int>(kFlags), &word.value, 0, value);
    entry->addr3 = futex2::kFutexBitsetMatchAny;
    return true;
  }

  LiburingRing& ring_;
};
}  // namespace uring::qual::paced
