#pragma once
#include <poll.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <meta>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <uring/uring.hpp>
#include <uring_qual/frame.hpp>
#include <utility>
#include <vector>

#include "../paced/companion.hpp"
#include "../paced/failure.hpp"
#include "../paced/handoff.hpp"
#include "../paced/scratch_file.hpp"
#include "../paced/stream.hpp"

/**
 * One life of a Proactor that carries every kind of traffic at once: sockets, direct file I/O, cancellation and
 * futex waits. A session ends only after everything it started is accounted for, and any defect ends the process.
 */
namespace uring::qual::soak {
using namespace paced;

/** Work completed and verified. Every member names one kind of traffic. */
struct Tally {
  std::uint64_t frames_sent, frames_verified, bytes_verified, zero_copy_releases, receive_rearms, file_writes,
      file_reads_verified, cancellations, futex_handoffs;

  void Add(const Tally& other) noexcept {
    template for (constexpr auto kind : std::define_static_array(
                      std::meta::nonstatic_data_members_of(^^Tally, std::meta::access_context::unchecked())))
      this->[:kind:] += other.[:kind:];
  }
  /** Calls visit(name, count) for each kind of traffic. */
  template <class Visit>
  void ForEach(Visit&& visit) const {
    template for (constexpr auto kind : std::define_static_array(std::meta::nonstatic_data_members_of(
                      ^^Tally, std::meta::access_context::unchecked()))) visit(std::meta::identifier_of(kind), this->[:kind:]);
  }
};

inline constexpr std::uint32_t kBufferBytes = 4096;

/** Blocks of the file that the direct I/O goes to. */
inline constexpr std::uint64_t kBlocks = 256;

/** Creates the file that all sessions share. */
[[nodiscard]] inline ScratchFile CreateBlockStore(const std::string& directory) {
  auto file = OrDie(ScratchFile::Create(directory));
  if (::ftruncate(file.Fd(), kBlocks * kBufferBytes) != 0) Die({"size the block file", errno});
  return file;
}

/** A thread that answers futex requests with plain system calls. It outlives the sessions. */
class FutexPeer {
 public:
  explicit FutexPeer(unsigned cpu)
      : thread_(Companion(cpu, [this] {
          Futex2Signal signal;
          OrDie(Respond(signal, words_));
        })) {}
  FutexPeer(const FutexPeer&) = delete;
  FutexPeer& operator=(const FutexPeer&) = delete;
  ~FutexPeer() {
    Request(kHandoffStop);
    thread_.join();
  }

  void Request(std::uint32_t value) {
    futex2::StoreRelease(*words_.request, value);
    auto word = futex2::MakeRef(*words_.request, futex2::FutexScope::kProcessPrivate);
    auto woken = futex2::Wake(OrDie(word, "name a futex word"));
    static_cast<void>(OrDie(woken, "wake the futex peer"));
  }
  [[nodiscard]] futex2::FutexWord32& Answer() noexcept { return *words_.answer; }

 private:
  HandoffWords words_;
  std::thread thread_;
};

/** Verifies one frame stream that arrives in arbitrary pieces. */
class Inbox {
 public:
  void Accept(std::span<const std::byte> bytes, Tally& tally) {
    if (bytes.size() > bytes_.size() - held_) Die({"hold a received piece", EMSGSIZE});
    std::memcpy(bytes_.data() + held_, bytes.data(), bytes.size());
    held_ += bytes.size();
    auto rest = std::span<const std::byte>(bytes_).first(held_);
    while (rest.size() >= sizeof(FrameHeader)) {
      FrameHeader header;
      std::memcpy(&header, rest.data(), sizeof(header));
      const auto size = sizeof(header) + header.payload_bytes;
      if (size > kBufferBytes) Die({"read the length of a frame", EBADMSG});
      if (rest.size() < size) break;
      const auto frame = DecodeFrame(rest.first(size));
      if (!frame) Die({"verify the checksum of a frame", EBADMSG});
      if (verified_.Observe(frame->seq) != SequenceVerdict::kInOrder) Die({"verify the order of the frames", EPROTO});
      ++tally.frames_verified;
      tally.bytes_verified += size;
      rest = rest.subspan(size);
    }
    std::memmove(bytes_.data(), rest.data(), rest.size());
    held_ = rest.size();
  }
  /** Frames received in order. */
  [[nodiscard]] std::uint64_t Verified() const noexcept { return verified_.Next(); }

 private:
  // An incomplete frame and one received buffer.
  std::array<std::byte, 2 * kBufferBytes> bytes_;
  std::size_t held_ = 0;
  SequenceChecker verified_;
};

class Session {
 public:
  /** Sessions that share a store need different numbers, or stale blocks of one would pass for writes of another. */
  Session(ProactorMode mode, const ScratchFile& store, std::uint32_t number, FutexPeer& peer)
      : proactor_(Proactor::Builder().Entries(128).Mode(mode).Build()),
        blocking_(mode.kind == ProactorModeKind::kEventDriven),
        peer_(peer),
        answered_(futex2::LoadAcquire(peer.Answer())),
        never_ready_(sys::UniqueFd::Adopt(::eventfd(0, EFD_CLOEXEC))),
        sockets_(Sockets::Create(OrDie(proactor_, "set up the ring"), {.subsystem_id = std::to_underlying(Kind::kSocket)})),
        first_file_seq_(std::uint64_t{number} << 32),
        file_(io::DirectFile::Open(store.Path(), io::DirectAccess::kReadWrite)),
        pool_(resources::FixedBufferPool::Create(proactor_->Backend(), 1, kBufferBytes)) {
    static_cast<void>(OrDie(never_ready_, "create an event counter"));
    static_cast<void>(OrDie(sockets_, "set up the sockets"));
    static_cast<void>(OrDie(file_, "open the block file for direct I/O"));
    static_cast<void>(OrDie(pool_, "register the file buffer"));
    for (std::size_t pair = 0; pair < kEndpoints / 2; ++pair) {
      auto connection = OrDie(ConnectLoopback());
      endpoints_[2 * pair].socket = Adopt(std::move(connection.client));
      endpoints_[2 * pair + 1].socket = Adopt(std::move(connection.server));
    }
  }

  /** Runs all traffic for duration, accounts for it and tears the ring down. */
  [[nodiscard]] Tally Run(std::chrono::nanoseconds duration) {
    const auto deadline = Clock::now() + duration;
    while (Clock::now() < deadline) {
      Advance(Offer::kNewWork);
      Harvest();
    }
    const auto limit = Clock::now() + kDrainLimit;
    while (!Drained()) {
      if (Clock::now() > limit) Die({"receive every frame and finish every operation", ETIMEDOUT});
      Advance(Offer::kUnfinishedWork);
      Harvest();
    }
    closing_ = true;
    for (const auto& endpoint : endpoints_) {
      auto closed = sockets_->CloseSocket(*proactor_, endpoint.socket);
      static_cast<void>(OrDie(closed, "close a socket"));
    }
    while (sockets_->SocketCount() != 0) {
      if (Clock::now() > limit) Die({"close the sockets", ETIMEDOUT});
      Harvest();
    }
    if (auto done = sockets_->Unregister(*proactor_); !done)
      Die({"unregister the receive buffers", static_cast<int>(done.error())});
    if (auto done = proactor_->Shutdown(); !done) Die({"shut the ring down", static_cast<int>(done.error())});
    return tally_;
  }

 private:
  using Clock = std::chrono::steady_clock;
  enum class Kind : std::uint8_t { kSocket = 1, kFile = 2, kCancelled = 3, kFutex = 4 };
  enum class Offer : std::uint8_t { kNewWork, kUnfinishedWork };
  enum class PollState : std::uint8_t { kNone, kArmed, kCancelling };

  static constexpr std::size_t kEndpoints = 8;
  // Fewer receive buffers than sockets, so that they run out and receives have to be armed again.
  using Sockets = io::BasicCompletionSocketIo<kEndpoints, 4, 32>;
  static constexpr std::chrono::seconds kDrainLimit{10};
  /** One write per this many file operations, and a pause between them, spare the disk. */
  static constexpr std::uint64_t kFileWriteEvery = 16;
  static constexpr std::chrono::microseconds kFilePause{500};
  static constexpr std::uint64_t kScatter = 0x9E37'79B9;

  /** One end of a connection. It sends one frame stream and verifies the one of its neighbour. */
  struct Endpoint {
    io::SocketId socket{};
    bool receiving = false, sending = false;
    std::uint64_t sent = 0;
    std::span<const std::byte> unsent;
    std::array<std::byte, kBufferBytes> frame;
    Inbox inbox;
  };
  struct FileAccess {
    std::uint64_t block;
    std::optional<std::uint64_t> written_seq;
    resources::BufferHandle buffer;
  };

  [[nodiscard]] io::SocketId Adopt(sys::UniqueFd fd) {
    auto socket = sockets_->AdoptSocket(std::move(fd));
    return OrDie(socket, "adopt a socket");
  }
  template <class Op>
  UserDataToken Arm(Kind kind, const Op& op) {
    auto token = proactor_->Arm(kind, op);
    return OrDie(token, "arm an operation");
  }

  void Advance(Offer offer) {
    for (auto& endpoint : endpoints_) AdvanceSocket(endpoint, offer);
    if (offer == Offer::kNewWork || unverified_block_) StartFileAccess();
    AdvanceCancellation(offer);
    AdvanceFutex(offer);
  }

  void AdvanceSocket(Endpoint& endpoint, Offer offer) {
    if (!endpoint.receiving) {
      auto armed = sockets_->Receive(*proactor_, endpoint.socket, io::ReceiveMode::kMultishot);
      static_cast<void>(OrDie(armed, "arm a receive"));
      endpoint.receiving = true;
    }
    if (endpoint.sending) return;
    if (endpoint.unsent.empty() && offer == Offer::kNewWork) {
      // Lengths vary so that frames straddle buffers.
      const auto length = endpoint.sent * kScatter % (kBufferBytes - sizeof(FrameHeader)) + 1;
      const auto payload = std::span(endpoint.frame).subspan(sizeof(FrameHeader), length);
      std::ranges::fill(payload, static_cast<std::byte>(endpoint.sent));
      const auto encoded = EncodeFrame(endpoint.frame, endpoint.sent, payload);
      if (!encoded) Die({"encode a frame", EMSGSIZE});
      endpoint.unsent = std::span(endpoint.frame).first(*encoded);
      ++endpoint.sent;
      ++tally_.frames_sent;
    }
    if (endpoint.unsent.empty()) return;
    auto armed = endpoint.sent % 4 != 0 ? sockets_->SendZeroCopy(*proactor_, endpoint.socket, endpoint.unsent)
                                        : sockets_->Send(*proactor_, endpoint.socket, endpoint.unsent);
    // The kernel still holds every send buffer, so the frame waits for a release.
    if (!armed && armed.error() == UringErrorCode::kNoBufferSpace) return;
    static_cast<void>(OrDie(armed, "arm a send"));
    endpoint.sending = true;
  }

  void StartFileAccess() {
    if (file_access_ || Clock::now() < next_file_access_) return;
    auto checkout = pool_->Checkout();
    const auto buffer = OrDie(checkout, "take the file buffer");
    const auto bytes = std::as_writable_bytes(std::span(buffer.Data(), kBufferBytes));
    const auto round = file_accesses_ / kFileWriteEvery;
    const bool writing = !unverified_block_ && file_accesses_ % kFileWriteEvery == 0;
    const auto seq = first_file_seq_ + file_accesses_;
    // The first read of a round checks its write, and the others go over the blocks of all rounds so far.
    const auto block =
        writing ? round % kBlocks : unverified_block_.value_or(file_accesses_ * kScatter % std::min(round + 1, kBlocks));
    if (writing) {
      const auto payload = bytes.subspan(sizeof(FrameHeader));
      std::ranges::fill(payload, static_cast<std::byte>(seq));
      if (!EncodeFrame(bytes, seq, payload)) Die({"encode a block", EMSGSIZE});
      auto write = file_->PrepareWriteFixed(*pool_, buffer, kBufferBytes, block * kBufferBytes);
      Arm(Kind::kFile, OrDie(write, "prepare a direct write"));
    } else {
      std::ranges::fill(bytes, std::byte{});
      auto read = file_->PrepareReadFixed(*pool_, buffer, kBufferBytes, block * kBufferBytes);
      Arm(Kind::kFile, OrDie(read, "prepare a direct read"));
    }
    file_access_ = FileAccess{block, writing ? std::optional(seq) : std::nullopt, buffer};
    ++file_accesses_;
    next_file_access_ = Clock::now() + kFilePause;
  }

  /** Cancels each poll once, one turn after arming it, since every request costs a submission. */
  void AdvanceCancellation(Offer offer) {
    switch (doomed_poll_) {
      case PollState::kNone:
        if (offer != Offer::kNewWork) return;
        doomed_token_ = Arm(Kind::kCancelled, ops::PreparePollAdd(never_ready_->get(), POLLIN));
        doomed_poll_ = PollState::kArmed;
        return;
      case PollState::kArmed:
        if (auto cancelled = proactor_->Cancel(doomed_token_); !cancelled)
          Die({"cancel a poll", static_cast<int>(cancelled.error())});
        doomed_poll_ = PollState::kCancelling;
        return;
      case PollState::kCancelling:
        return;
    }
  }

  void AdvanceFutex(Offer offer) {
    if (futex_waiting_ || (!awaited_ && offer != Offer::kNewWork)) return;
    if (!awaited_) {
      awaited_ = answered_ + 1;
      peer_.Request(*awaited_);
    }
    constexpr auto kFlags = futex2::Futex2Flags<futex2::FutexScope::kProcessPrivate>();
    Arm(Kind::kFutex, ops::PrepareFutexWait<kFlags>(peer_.Answer(), answered_));
    futex_waiting_ = true;
  }

  void Harvest() {
    auto dispatcher = MakeFnDispatcher([&](const Delivery& delivery) noexcept {
      switch (static_cast<Kind>(Subsystem(delivery.completion.token))) {
        case Kind::kSocket:
          return sockets_->TranslateDelivery(delivery, [&](Sockets::Event event) noexcept { OnSocketEvent(event); });
        case Kind::kFile:
          return OnFileCompletion(delivery.completion.result);
        case Kind::kCancelled:
          return OnCancelled(delivery.completion.result);
        case Kind::kFutex:
          return OnFutexCompletion(delivery.completion.result);
      }
      Die({"route a completion", EPROTO});
    });
    const auto harvested =
        blocking_ ? proactor_->WaitCompletions(1, std::chrono::milliseconds(1), dispatcher) : proactor_->Tick(dispatcher);
    if (!harvested && harvested.error() != UringErrorCode::kTimedOut && harvested.error() != UringErrorCode::kInterrupted)
      Die({"drive the ring", static_cast<int>(harvested.error())});
  }

  void OnSocketEvent(const Sockets::Event& event) {
    const auto found = std::ranges::find(endpoints_, event.socket, &Endpoint::socket);
    if (found == endpoints_.end()) Die({"find the socket of an event", ENOTSOCK});
    switch (event.kind) {
      case io::SocketEventKind::kReceived:
        found->receiving = event.more;
        return found->inbox.Accept(std::span<const std::byte>(event.data->Bytes()), tally_);
      case io::SocketEventKind::kBufferUnavailable:
        found->receiving = event.more;
        ++tally_.receive_rearms;
        return;
      case io::SocketEventKind::kSent:
        if (event.bytes == 0 || event.bytes > found->unsent.size()) Die({"send a frame", EIO});
        found->unsent = found->unsent.subspan(event.bytes);
        found->sending = false;
        return;
      case io::SocketEventKind::kSendReleased:
        ++tally_.zero_copy_releases;
        return;
      case io::SocketEventKind::kClosed:
        return;
      case io::SocketEventKind::kReadClosed:
      case io::SocketEventKind::kCancelled:
        if (!closing_) Die({"keep a live socket running", ECONNABORTED});
        return;
      case io::SocketEventKind::kFailed:
        Die({"complete a socket operation", static_cast<int>(event.error)});
    }
  }

  void OnFileCompletion(std::int32_t result) {
    const auto access = *std::exchange(file_access_, std::nullopt);
    if (result != kBufferBytes) Die({"complete a file access", result < 0 ? -result : EIO});
    if (access.written_seq) {
      stored_[access.block] = access.written_seq;
      unverified_block_ = access.block;
      ++tally_.file_writes;
    } else {
      const auto frame = DecodeFrame(std::as_bytes(std::span(access.buffer.Data(), kBufferBytes)));
      if (!frame || frame->seq != stored_[access.block]) Die({"read back the block last written", EBADMSG});
      unverified_block_.reset();
      ++tally_.file_reads_verified;
    }
    if (auto done = pool_->CompleteInFlight(access.buffer); !done)
      Die({"return the file buffer", static_cast<int>(done.error())});
  }

  void OnCancelled(std::int32_t result) {
    doomed_poll_ = PollState::kNone;
    if (result != -ECANCELED) Die({"cancel a poll", result < 0 ? -result : EPROTO});
    ++tally_.cancellations;
  }

  void OnFutexCompletion(std::int32_t result) {
    futex_waiting_ = false;
    // EAGAIN: the answer arrived before the kernel could queue the waiter.
    if (result != 0 && result != -EAGAIN) Die({"wait for a futex", result < 0 ? -result : EPROTO});
    const auto answer = futex2::LoadAcquire(peer_.Answer());
    if (answer == answered_) return;  // A spurious wake-up. The next turn waits again.
    if (answer != awaited_) Die({"match the answer to its request", EPROTO});
    answered_ = answer;
    awaited_.reset();
    ++tally_.futex_handoffs;
  }

  /** Whether every frame, file access, cancellation and handoff has come to its end. */
  [[nodiscard]] bool Drained() const noexcept {
    for (std::size_t i = 0; i < kEndpoints; ++i) {
      const auto& sender = endpoints_[i];
      if (sender.sending || !sender.unsent.empty() || endpoints_[i ^ 1].inbox.Verified() != sender.sent) return false;
    }
    return !file_access_ && !unverified_block_ && doomed_poll_ == PollState::kNone && !awaited_;
  }

  Result<Proactor> proactor_;
  bool blocking_;
  FutexPeer& peer_;
  std::uint32_t answered_;
  std::optional<std::uint32_t> awaited_;
  bool futex_waiting_ = false;
  Result<sys::UniqueFd> never_ready_;
  PollState doomed_poll_ = PollState::kNone;
  UserDataToken doomed_token_{};
  Result<Sockets> sockets_;
  std::vector<Endpoint> endpoints_ = std::vector<Endpoint>(kEndpoints);
  bool closing_ = false;
  std::uint64_t first_file_seq_;
  Result<io::DirectFile> file_;
  Result<resources::FixedBufferPool> pool_;
  std::optional<FileAccess> file_access_;
  /** Written, but not read back yet. */
  std::optional<std::uint64_t> unverified_block_;
  std::uint64_t file_accesses_ = 0;
  Clock::time_point next_file_access_{};
  std::array<std::optional<std::uint64_t>, kBlocks> stored_{};
  Tally tally_{};
};
}  // namespace uring::qual::soak
