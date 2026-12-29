#pragma once
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <span>
#include <uring/uring.hpp>
#include <utility>

#include "blocks.hpp"
#include "engine_shape.hpp"
#include "failure.hpp"

/** Readiness baselines: eventfd and sockets under epoll, and plain direct pread. */
namespace uring::qual::paced {
/** Watches one descriptor for input. */
class Watch {
 public:
  [[nodiscard]] static Outcome<Watch> Create(int target) noexcept {
    auto epoll = sys::UniqueFd::Adopt(::epoll_create1(EPOLL_CLOEXEC));
    if (!epoll) return FailErrno("create an epoll instance");
    epoll_event interest{};
    interest.events = EPOLLIN;
    if (::epoll_ctl(epoll->get(), EPOLL_CTL_ADD, target, &interest) != 0) return FailErrno("watch a descriptor");
    return Watch(std::move(*epoll));
  }

  static constexpr int kBlock = -1;
  static constexpr int kPoll = 0;
  /** Whether the descriptor has input. A signal may end the wait early. */
  [[nodiscard]] Outcome<bool> Ready(int timeout_ms) noexcept {
    epoll_event event;
    const int count = ::epoll_wait(epoll_.get(), &event, 1, timeout_ms);
    if (count < 0 && errno != EINTR) return FailErrno("wait for readiness");
    return count > 0;
  }

 private:
  explicit Watch(sys::UniqueFd epoll) noexcept : epoll_(std::move(epoll)) {}
  sys::UniqueFd epoll_;
};

/** A nonblocking eventfd and the epoll instance that waits for it. */
class EventCounter {
 public:
  [[nodiscard]] static Outcome<EventCounter> Create() noexcept {
    auto counter = sys::UniqueFd::Adopt(::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC));
    if (!counter) return FailErrno("create an event counter");
    auto watch = Watch::Create(counter->get());
    if (!watch) return std::unexpected(watch.error());
    return EventCounter(std::move(*counter), std::move(*watch));
  }

  [[nodiscard]] Outcome<void> Post(std::uint64_t value) noexcept {
    if (::write(counter_.get(), &value, sizeof(value)) != sizeof(value)) return FailErrno("post an event");
    return {};
  }
  /** Blocks until something is posted and returns the sum. */
  [[nodiscard]] Outcome<std::uint64_t> Take() noexcept {
    while (true) {
      const auto ready = watch_.Ready(Watch::kBlock);
      if (!ready) return std::unexpected(ready.error());
      if (!*ready) continue;
      std::uint64_t value;
      if (::read(counter_.get(), &value, sizeof(value)) != sizeof(value)) return FailErrno("consume an event");
      return value;
    }
  }

 private:
  EventCounter(sys::UniqueFd counter, Watch watch) noexcept : counter_(std::move(counter)), watch_(std::move(watch)) {}
  sys::UniqueFd counter_;
  Watch watch_;
};

/** Smallest round trip through epoll: post an event, wait for it, consume it. */
class EventRoundTrip {
 public:
  explicit EventRoundTrip(EventCounter counter) noexcept : counter_(std::move(counter)) {}

  [[nodiscard]] Outcome<void> Perform(std::uint64_t op) noexcept {
    // An event counter that holds zero is not readable.
    if (auto posted = counter_.Post(op + 1); !posted) return posted;
    const auto taken = counter_.Take();
    if (!taken) return std::unexpected(taken.error());
    if (*taken != op + 1) return Fail("get back the posted event", EPROTO);
    return {};
  }

 private:
  EventCounter counter_;
};

/** Synchronous direct reads of the same file. */
class DirectPread {
 public:
  [[nodiscard]] static Outcome<DirectPread> Create(const char* path) noexcept {
    auto file = sys::UniqueFd::Adopt(::open(path, O_RDONLY | O_DIRECT | O_CLOEXEC));
    if (!file) return FailErrno("open the block file for direct I/O");
    Buffer buffer(static_cast<std::byte*>(std::aligned_alloc(kBlockBytes, kBlockBytes)));
    if (buffer == nullptr) return FailErrno("allocate a read buffer");
    return DirectPread(std::move(*file), std::move(buffer));
  }

  [[nodiscard]] Outcome<void> Perform(std::uint64_t op) noexcept {
    const auto got = ::pread(file_.get(), buffer_.get(), kBlockBytes, static_cast<off_t>(BlockFile::Offset(op)));
    if (got < 0) return FailErrno("read a block");
    if (!BlockFile::Holds(op, {buffer_.get(), static_cast<std::size_t>(got)}))
      return Fail("find the requested block in the buffer", EBADMSG);
    return {};
  }

 private:
  struct Free {
    void operator()(std::byte* buffer) const noexcept { std::free(buffer); }
  };
  using Buffer = std::unique_ptr<std::byte, Free>;
  DirectPread(sys::UniqueFd file, Buffer buffer) noexcept : file_(std::move(file)), buffer_(std::move(buffer)) {}

  sys::UniqueFd file_;
  Buffer buffer_;
};

/** Echo server side on nonblocking calls. */
class PolledStream {
 public:
  [[nodiscard]] static Outcome<PolledStream> Create(int socket) noexcept {
    auto watch = Watch::Create(socket);
    if (!watch) return std::unexpected(watch.error());
    return PolledStream(socket, std::move(*watch));
  }

  template <class Received>
  [[nodiscard]] Outcome<bool> Receive(Received&& received) noexcept {
    const auto ready = watch_.Ready(Watch::kPoll);
    if (!ready) return ready;
    if (!*ready) return true;
    const auto got = ::recv(socket_, buffer_.get(), kSendBytes, MSG_DONTWAIT);
    if (got < 0) return FailErrno("receive messages");
    received(std::span<const std::byte>(buffer_.get(), static_cast<std::size_t>(got)));
    return got != 0;
  }

  [[nodiscard]] Outcome<std::size_t> Transmit(std::span<const std::byte> bytes) noexcept {
    const auto sent = ::send(socket_, bytes.data(), bytes.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
    if (sent >= 0) return static_cast<std::size_t>(sent);
    if (errno == EAGAIN) return std::size_t{0};
    return FailErrno("send answers");
  }

 private:
  PolledStream(int socket, Watch watch) noexcept : socket_(socket), watch_(std::move(watch)) {}

  int socket_;
  Watch watch_;
  std::unique_ptr<std::byte[]> buffer_ = std::make_unique<std::byte[]>(kSendBytes);
};

/** Wakes the other thread through its event counter. */
class EventSignal {
 public:
  EventSignal(EventCounter& own, EventCounter& other) noexcept : own_(own), other_(other) {}

  [[nodiscard]] Outcome<void> Turn(futex2::FutexWord32* wake, futex2::FutexWord32& wait, std::uint32_t seen) noexcept {
    if (wake != nullptr) {
      if (auto posted = other_.Post(1); !posted) return posted;
    }
    while (futex2::LoadAcquire(wait) == seen) {
      if (auto taken = own_.Take(); !taken) return std::unexpected(taken.error());
    }
    return {};
  }

 private:
  EventCounter& own_;
  EventCounter& other_;
};
}  // namespace uring::qual::paced
