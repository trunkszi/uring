#pragma once
#include <sys/socket.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <uring/uring.hpp>
#include <utility>

#include "blocks.hpp"
#include "engine_shape.hpp"
#include "failure.hpp"

/** Engines built on this repository's library. The caller owns the ring and keeps it alive. */
namespace uring::qual::paced {
/** A ring for the thread that creates it, because the registered descriptor is valid only there. */
class UringRing {
 public:
  UringRing(RingMode mode, unsigned sq_cpu) noexcept
      : proactor_(Proactor::Builder().Entries(kRingEntries).Mode(Select(mode, sq_cpu)).Build()) {
    if (proactor_) registered_ = proactor_->Backend().RegisterRingFd();
  }

  [[nodiscard]] Outcome<Proactor*> Get() noexcept {
    if (!proactor_) return Fail("set up the ring", proactor_.error());
    if (!registered_) return Fail("register the ring", registered_.error());
    return &*proactor_;
  }

 private:
  [[nodiscard]] static ProactorMode Select(RingMode mode, unsigned sq_cpu) noexcept {
    switch (mode) {
      case RingMode::kEventDriven:
        return ProactorMode::EventDriven({.no_iowait = true});
      case RingMode::kSqPoll:
        return ProactorMode::SqPoll({.thread_idle_ms = kSqThreadIdleMs, .thread_cpu = sq_cpu});
      case RingMode::kIoPoll:
        return ProactorMode::IoPoll();
    }
    __builtin_trap();
  }

  Result<Proactor> proactor_;
  Result<void> registered_;
};

namespace detail {
enum class Route : std::uint8_t { kOperation = 1, kReceive = 2, kSend = 3 };

/** One value for each operation that a ring can track, found through the token's slot. */
template <class T>
using BySlot = std::array<T, Proactor::kCapacity>;

/**
 * Submits staged work and delivers completions. The first failure reported by handle wins. Tick enters the
 * kernel whenever something is in flight, so turns without a submission poll instead, as the C engine does.
 */
template <class Handle>
[[nodiscard]] Outcome<void> TickRing(Proactor& proactor, const char* action, Handle&& handle) noexcept {
  Outcome<void> outcome;
  auto dispatcher = MakeFnDispatcher([&](const Delivery& delivery) noexcept {
    if (auto handled = handle(delivery.completion); !handled && outcome) outcome = handled;
  });
  const bool staged = proactor.Backend().Sq().UnflushedCount() != 0;
  const auto ticked = staged ? proactor.Tick(dispatcher) : proactor.PollCompletions(dispatcher);
  if (!ticked && outcome) return Fail(action, ticked.error());
  return outcome;
}
}  // namespace detail

/** NOPs through the submission and completion queues. */
class UringNops {
 public:
  explicit UringNops(Proactor& proactor) noexcept : proactor_(proactor) {}

  [[nodiscard]] Outcome<bool> Start(std::uint64_t op) noexcept {
    if (proactor_.InFlight() == kDepth) return false;
    const auto token = proactor_.Arm(detail::Route::kOperation, ops::PrepareNop());
    if (!token) return Fail("arm a NOP", token.error());
    operations_[Slot(*token)] = op;
    return true;
  }

  template <class Finished>
  [[nodiscard]] Outcome<void> Reap(Finished&& finished) noexcept {
    return detail::TickRing(proactor_, "drive NOPs", [&](const Completion& completion) noexcept -> Outcome<void> {
      if (completion.result < 0) return Fail("complete a NOP", -completion.result);
      finished(operations_[Slot(completion.token)]);
      return {};
    });
  }

 private:
  Proactor& proactor_;
  detail::BySlot<std::uint64_t> operations_{};
};

/** Direct reads into registered buffers. */
class UringDirectReads {
 public:
  [[nodiscard]] static Outcome<UringDirectReads> Create(Proactor& proactor, const char* path) noexcept {
    auto file = io::DirectFile::Open(path, io::DirectAccess::kReadOnly);
    if (!file) return Fail("open the block file for direct I/O", file.error());
    auto pool = resources::FixedBufferPool::Create(proactor.Backend(), kDepth, kBlockBytes);
    if (!pool) return Fail("register the read buffers", pool.error());
    return UringDirectReads(proactor, std::move(*file), std::move(*pool));
  }

  [[nodiscard]] Outcome<bool> Start(std::uint64_t op) noexcept {
    if (pool_.Available() == 0) return false;
    auto buffer = pool_.Checkout();
    if (!buffer) return Fail("take a read buffer", buffer.error());
    const auto read = file_.PrepareReadFixed(pool_, *buffer, kBlockBytes, BlockFile::Offset(op));
    if (!read) return Fail("prepare a direct read", read.error());
    const auto token = proactor_.Arm(detail::Route::kOperation, *read);
    if (!token) return Fail("arm a direct read", token.error());
    reads_[Slot(*token)] = {op, *buffer};
    return true;
  }

  template <class Finished>
  [[nodiscard]] Outcome<void> Reap(Finished&& finished) noexcept {
    return detail::TickRing(proactor_, "drive direct reads",
                            [&](const Completion& completion) noexcept { return Complete(completion, finished); });
  }

  /** Waits for the reads that a failed run left behind, because the kernel still writes to their buffers. */
  [[nodiscard]] Outcome<void> Close() noexcept {
    auto dispatcher = MakeFnDispatcher([&](const Delivery& delivery) noexcept {
      static_cast<void>(Complete(delivery.completion, [](std::uint64_t) noexcept {}));
    });
    if (auto closed = proactor_.ShutdownWith(dispatcher); !closed) return Fail("finish the direct reads", closed.error());
    return {};
  }

 private:
  struct Read {
    std::uint64_t op;
    resources::BufferHandle buffer;
  };

  UringDirectReads(Proactor& proactor, io::DirectFile file, resources::FixedBufferPool pool) noexcept
      : proactor_(proactor), file_(std::move(file)), pool_(std::move(pool)) {}

  template <class Finished>
  [[nodiscard]] Outcome<void> Complete(const Completion& completion, Finished&& finished) noexcept {
    const auto& [op, buffer] = reads_[Slot(completion.token)];
    const bool intact = completion.result >= 0 &&
                        BlockFile::Holds(op, std::as_bytes(buffer.Bytes()).first(static_cast<std::size_t>(completion.result)));
    if (auto released = pool_.CompleteInFlight(buffer); !released) return Fail("return a read buffer", released.error());
    if (completion.result < 0) return Fail("complete a direct read", -completion.result);
    if (!intact) return Fail("find the requested block in the buffer", EBADMSG);
    finished(op);
    return {};
  }

  Proactor& proactor_;
  io::DirectFile file_;
  resources::FixedBufferPool pool_;
  detail::BySlot<Read> reads_{};
};

/** Echo server side: registered socket, provided-buffer ring and zero-copy sends from registered buffers. */
class UringStream {
 public:
  /** Borrows a blocking socket, because the kernel fails instead of waiting on a nonblocking one. */
  [[nodiscard]] static Outcome<UringStream> Create(Proactor& proactor, int socket) noexcept {
    std::array<std::int32_t, 64> descriptors;
    descriptors.fill(-1);
    descriptors[kSocketSlot] = socket;
    resources::FixedFileTable<descriptors.size()> files;
    if (auto registered = files.RegisterFiles(proactor.Backend(), descriptors); !registered)
      return Fail("register the socket", registered.error());
    auto pool = resources::FixedBufferPool::Create(proactor.Backend(), kSendBuffers, kSendBytes);
    if (!pool) return Fail("register the send buffers", pool.error());
    auto storage = std::make_unique<std::byte[]>(std::size_t{kReceiveBuffers} * kReceiveBytes);
    auto group = resources::ProvidedBufferRing::CreateKernelMapped(
        proactor.Backend(), kReceiveBuffers, kReceiveBytes, kReceiveGroup,
        std::span(storage.get(), std::size_t{kReceiveBuffers} * kReceiveBytes));
    if (!group) return Fail("register the receive buffer ring", group.error());
    return UringStream(proactor, std::move(*pool), std::move(storage), std::move(*group));
  }

  template <class Received>
  [[nodiscard]] Outcome<bool> Receive(Received&& received) noexcept {
    if (open_ && !receiving_) {
      const auto receive =
          ops::PrepareRecvMultishot(kSocketSlot, nullptr, 0, 0, kReceiveGroup).WithSqeFlags<abi::kSqeFixedFile>();
      if (auto armed = proactor_.Arm(detail::Route::kReceive, receive); !armed) return Fail("arm the receive", armed.error());
      receiving_ = true;
    }
    const auto ticked = detail::TickRing(proactor_, "drive the echo server", [&](const Completion& completion) noexcept {
      return Subsystem(completion.token) == static_cast<std::uint8_t>(detail::Route::kSend)
                 ? CompleteSend(completion)
                 : CompleteReceive(completion, received);
    });
    if (!ticked) return std::unexpected(ticked.error());
    return open_;
  }

  /** One send at a time keeps the stream in order. */
  [[nodiscard]] Outcome<std::size_t> Transmit(std::span<const std::byte> bytes) noexcept {
    if (sending_ || pool_.Available() == 0) return std::size_t{0};
    auto buffer = pool_.Checkout();
    if (!buffer) return Fail("take a send buffer", buffer.error());
    const auto length = std::min<std::size_t>(bytes.size(), buffer->Capacity());
    std::memcpy(buffer->Data(), bytes.data(), length);
    if (auto marked = pool_.MarkInFlight(*buffer); !marked) return Fail("lend a send buffer", marked.error());
    const auto send = ops::SendZc{{.ioprio = static_cast<std::uint16_t>(abi::kRecvsendFixedBuf),
                                   .fd = kSocketSlot,
                                   .address = ops::UserAddress{buffer->Data()}.Raw(),
                                   .len = static_cast<std::uint32_t>(length),
                                   .operation_flags = MSG_NOSIGNAL | MSG_WAITALL,
                                   .buffer_index = buffer->Index()}}
                          .WithSqeFlags<abi::kSqeFixedFile>();
    const auto token = proactor_.Arm(detail::Route::kSend, send);
    if (!token) return Fail("arm a send", token.error());
    lent_[Slot(*token)] = *buffer;
    sending_ = length;
    return length;
  }

  /** Waits until the kernel has released every send buffer. */
  [[nodiscard]] Outcome<void> Close() noexcept {
    Outcome<void> outcome;
    auto dispatcher = MakeFnDispatcher([&](const Delivery& delivery) noexcept {
      if (Subsystem(delivery.completion.token) != static_cast<std::uint8_t>(detail::Route::kSend)) return;
      if (auto sent = CompleteSend(delivery.completion); !sent) outcome = sent;
    });
    if (auto closed = proactor_.ShutdownWith(dispatcher); !closed) return Fail("finish the sends", closed.error());
    return outcome;
  }

 private:
  static constexpr std::int32_t kSocketSlot = 0;

  UringStream(Proactor& proactor, resources::FixedBufferPool pool, std::unique_ptr<std::byte[]> storage,
              resources::ProvidedBufferRing group) noexcept
      : proactor_(proactor), pool_(std::move(pool)), storage_(std::move(storage)), group_(std::move(group)) {}

  [[nodiscard]] Outcome<void> CompleteSend(const Completion& completion) noexcept {
    if ((completion.flags & abi::kCqeMore) == 0) {
      if (auto released = pool_.CompleteInFlight(lent_[Slot(completion.token)]); !released)
        return Fail("return a send buffer", released.error());
    }
    if ((completion.flags & abi::kCqeNotif) != 0) return {};
    const auto expected = std::exchange(sending_, std::nullopt);
    if (completion.result < 0) return Fail("complete a send", -completion.result);
    if (static_cast<std::size_t>(completion.result) != expected) return Fail("send all bytes", EIO);
    return {};
  }

  template <class Received>
  [[nodiscard]] Outcome<void> CompleteReceive(const Completion& completion, Received&& received) noexcept {
    if ((completion.flags & abi::kCqeMore) == 0) receiving_ = false;
    if ((completion.flags & abi::kCqeBuffer) != 0) {
      const auto lease = group_.AcquireLease(completion.result, completion.flags);
      if (!lease) return Fail("take a received buffer", lease.error());
      received(std::span<const std::byte>(lease->Bytes()));
    }
    if (completion.result == 0) open_ = false;
    // Every lease above is back in the ring before the receive is armed again.
    if (completion.result < 0 && completion.result != -ENOBUFS) return Fail("receive messages", -completion.result);
    return {};
  }

  Proactor& proactor_;
  resources::FixedBufferPool pool_;
  std::unique_ptr<std::byte[]> storage_;
  resources::ProvidedBufferRing group_;
  detail::BySlot<resources::BufferHandle> lent_{};
  std::optional<std::size_t> sending_;
  bool receiving_ = false, open_ = true;
};

/** Futex wake-up and wait in one submission. */
class UringFutexSignal {
 public:
  explicit UringFutexSignal(Proactor& proactor) noexcept : proactor_(proactor) {}

  [[nodiscard]] Outcome<void> Turn(futex2::FutexWord32* wake, futex2::FutexWord32& wait, std::uint32_t seen) noexcept {
    std::uint32_t pending = 0;
    if (wake != nullptr) {
      const auto armed = proactor_.Arm(detail::Route::kOperation, ops::PrepareFutexWake<kFlags>(*wake, 1));
      if (!armed) return Fail("arm a futex wake-up", armed.error());
      ++pending;
    }
    do {
      const auto armed = proactor_.Arm(detail::Route::kOperation, ops::PrepareFutexWait<kFlags>(wait, seen));
      if (!armed) return Fail("arm a futex wait", armed.error());
      ++pending;
      Outcome<void> outcome;
      auto dispatcher = MakeFnDispatcher([&](const Delivery& delivery) noexcept {
        --pending;
        // EAGAIN: the word changed before the kernel could queue the waiter.
        const auto result = delivery.completion.result;
        if (result < 0 && result != -EAGAIN) outcome = Fail("complete a futex operation", -result);
      });
      while (pending != 0) {
        const auto waited = proactor_.WaitCompletions(pending, std::nullopt, dispatcher);
        if (!waited && waited.error() != UringErrorCode::kInterrupted) return Fail("wait on the ring", waited.error());
        if (!outcome) return outcome;
      }
    } while (futex2::LoadAcquire(wait) == seen);
    return {};
  }

 private:
  static constexpr auto kFlags = futex2::Futex2Flags<futex2::FutexScope::kProcessPrivate>();
  Proactor& proactor_;
};

}  // namespace uring::qual::paced
