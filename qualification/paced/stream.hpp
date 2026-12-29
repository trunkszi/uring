#pragma once
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <uring/uring.hpp>
#include <uring_qual/frame.hpp>
#include <utility>

#include "failure.hpp"

/** TCP echo over loopback. The paced client is the same for every engine, so only the server differs. */
namespace uring::qual::paced {
inline constexpr std::size_t kMessageBytes = 128;
/** Unanswered messages the client allows, which also bounds every queue of the server. */
inline constexpr std::uint64_t kStreamWindow = 256;

/**
 * Moves the bytes of one connected socket without blocking. Receive passes received bytes to its argument in
 * stream order and returns false once the peer has closed its side. Transmit takes a prefix for sending and
 * returns its length, or 0 while the engine is busy.
 */
template <class S>
concept StreamEngine =
    requires(S& stream, void (*received)(std::span<const std::byte>) noexcept, std::span<const std::byte> bytes) {
      { stream.Receive(received) } noexcept -> std::same_as<Outcome<bool>>;
      { stream.Transmit(bytes) } noexcept -> std::same_as<Outcome<std::size_t>>;
    };

/** Contiguous bytes in arrival order, in storage that never grows. */
class ByteQueue {
 public:
  [[nodiscard]] std::span<const std::byte> Readable() const noexcept { return {bytes_.get() + begin_, end_ - begin_}; }
  void Consume(std::size_t count) noexcept { begin_ += count; }

  /** Free space behind the queued bytes. Commit adds what was stored there. */
  [[nodiscard]] std::span<std::byte> Writable() noexcept {
    if (begin_ != 0) {
      std::memmove(bytes_.get(), bytes_.get() + begin_, end_ - begin_);
      end_ -= std::exchange(begin_, 0);
    }
    return {bytes_.get() + end_, kCapacity - end_};
  }
  void Commit(std::size_t count) noexcept { end_ += count; }

  void Push(std::span<const std::byte> bytes) noexcept {
    if (bytes.size() > kCapacity - end_ && bytes.size() > Writable().size())
      sys::Panic("the client exceeded its window");  // Dropping bytes would hide it.
    std::memcpy(bytes_.get() + end_, bytes.data(), bytes.size());
    end_ += bytes.size();
  }

 private:
  static constexpr std::size_t kCapacity = 4 * kStreamWindow * kMessageBytes;
  std::unique_ptr<std::byte[]> bytes_ = std::make_unique<std::byte[]>(kCapacity);
  std::size_t begin_ = 0, end_ = 0;
};

/** Echoes until the client closes its side, which it does after the last answer. */
template <StreamEngine S>
[[nodiscard]] Outcome<void> Echo(S& stream) noexcept {
  ByteQueue backlog;
  while (true) {
    const auto open = stream.Receive([&](std::span<const std::byte> bytes) noexcept { backlog.Push(bytes); });
    if (!open) return std::unexpected(open.error());
    if (!*open) return {};
    if (backlog.Readable().empty()) continue;
    const auto taken = stream.Transmit(backlog.Readable());
    if (!taken) return std::unexpected(taken.error());
    backlog.Consume(*taken);
  }
}

struct Connection {
  sys::UniqueFd client, server;
};

/** Connects two blocking sockets over loopback without delayed sends. */
[[nodiscard]] inline Outcome<Connection> ConnectLoopback() noexcept {
  auto listener = sys::UniqueFd::Adopt(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
  auto client = sys::UniqueFd::Adopt(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
  if (!listener || !client) return FailErrno("create a socket");
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t length = sizeof(address);
  auto* const generic = reinterpret_cast<sockaddr*>(&address);
  if (::bind(listener->get(), generic, length) != 0 || ::listen(listener->get(), 1) != 0 ||
      ::getsockname(listener->get(), generic, &length) != 0 || ::connect(client->get(), generic, length) != 0)
    return FailErrno("connect over loopback");
  auto server = sys::UniqueFd::Adopt(::accept4(listener->get(), nullptr, nullptr, SOCK_CLOEXEC));
  if (!server) return FailErrno("accept the connection");
  for (const int fd : {client->get(), server->get()}) {
    const int enabled = 1;
    if (::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof(enabled)) != 0) return FailErrno("set TCP_NODELAY");
  }
  return Connection{std::move(*client), std::move(*server)};
}

/** Sends one checksummed message per operation and checks sequence and checksum of every answer. */
class EchoClient {
 public:
  explicit EchoClient(sys::UniqueFd socket) noexcept : socket_(std::move(socket)) {}

  [[nodiscard]] Outcome<bool> Start(std::uint64_t op) noexcept {
    if (sent_ - answered_.Next() == kStreamWindow) return false;
    std::array<std::byte, kMessageBytes - sizeof(FrameHeader)> payload{};
    std::memcpy(payload.data(), &op, sizeof(op));
    std::array<std::byte, kMessageBytes> message;
    if (!EncodeFrame(message, sent_, payload)) return Fail("encode a message", EMSGSIZE);
    outgoing_.Push(message);
    ++sent_;
    if (auto flushed = Flush(); !flushed) return std::unexpected(flushed.error());
    return true;
  }

  template <class Finished>
  [[nodiscard]] Outcome<void> Reap(Finished&& finished) noexcept {
    if (auto flushed = Flush(); !flushed) return flushed;
    const auto space = incoming_.Writable();
    const auto got = ::recv(socket_.get(), space.data(), space.size(), MSG_DONTWAIT);
    if (got < 0) {
      if (errno == EAGAIN) return {};
      return FailErrno("receive answers");
    }
    if (got == 0) return Fail("receive answers", ECONNRESET);
    incoming_.Commit(static_cast<std::size_t>(got));
    while (incoming_.Readable().size() >= kMessageBytes) {
      const auto answer = DecodeFrame(incoming_.Readable().first(kMessageBytes));
      if (!answer) return Fail("verify the checksum of an answer", EBADMSG);
      if (answered_.Observe(answer->seq) != SequenceVerdict::kInOrder) return Fail("verify the order of the answers", EPROTO);
      std::uint64_t op;
      std::memcpy(&op, answer->payload.data(), sizeof(op));
      finished(op);
      incoming_.Consume(kMessageBytes);
    }
    return {};
  }

  /** Tells the server that no message follows. */
  [[nodiscard]] Outcome<void> Close() noexcept {
    if (::shutdown(socket_.get(), SHUT_WR) != 0) return FailErrno("close the client side");
    return {};
  }

 private:
  [[nodiscard]] Outcome<void> Flush() noexcept {
    const auto pending = outgoing_.Readable();
    if (pending.empty()) return {};
    const auto sent = ::send(socket_.get(), pending.data(), pending.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
    if (sent < 0) {
      if (errno == EAGAIN) return {};
      return FailErrno("send messages");
    }
    outgoing_.Consume(static_cast<std::size_t>(sent));
    return {};
  }

  sys::UniqueFd socket_;
  SequenceChecker answered_;
  std::uint64_t sent_ = 0;
  ByteQueue outgoing_, incoming_;
};
}  // namespace uring::qual::paced
