/**
 * @file socket_io.hpp
 * @brief Out-of-the-box completion-driven socket subsystem with generation-tagged socket slots,
 *        buffer-selected receive ring management, and zero-copy send notification tracking.
 */
#pragma once

#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <bit>
#include <cerrno>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <new>
#include <span>
#include <string_view>
#include <type_traits>
#include <uring/abi/uapi_io_uring.hpp>
#include <uring/caps/required_caps.hpp>
#include <uring/core/completion.hpp>
#include <uring/core/operation_slab.hpp>
#include <uring/core/proactor.hpp>
#include <uring/core/subsystem.hpp>
#include <uring/core/user_data_token.hpp>
#include <uring/error/uring_error.hpp>
#include <uring/io/socket_dispatcher.hpp>
#include <uring/io/socket_io_state.hpp>
#include <uring/ops/core.hpp>
#include <uring/ops/fs.hpp>
#include <uring/ops/net.hpp>
#include <uring/resources/provided_buffer_ring.hpp>
#include <uring/sys/mmap_region.hpp>
#include <uring/sys/unique_fd.hpp>
#include <uring/sys/uring_sys.hpp>
#include <utility>

namespace uring::io {
template <std::size_t MaxSockets = 64, std::size_t MaxRecvBuffers = 64, std::size_t MaxSendBuffers = 64>
  requires(MaxSockets > 0 && MaxRecvBuffers > 0 && std::has_single_bit(MaxRecvBuffers) && MaxSendBuffers > 0 &&
           MaxSendBuffers <= 65535U)
class BasicCompletionSocketIo {
 public:
  static constexpr std::size_t kMaxTrackedOps = 4096U;
  using Event = BasicSocketEvent<MaxRecvBuffers>;

 private:
  struct ArenaHeader {
    sys::MmapRegion self_mapping{};
    std::array<detail::SocketSlot, MaxSockets> sockets{};
    std::array<abi::IoUringBuf, MaxRecvBuffers> in_memory_descriptors{};
    resources::ProvidedBufferRing recv_ring{};
    std::array<detail::TrackedSocketOp, kMaxTrackedOps> ops{};
    std::array<std::uint16_t, MaxSendBuffers> free_send_slots{};
  };

  ArenaHeader* header_{nullptr};
  std::byte* send_storage_{nullptr};
  SocketIoConfig config_{};
  std::uint32_t free_socket_head_{0};
  std::uint32_t active_sockets_{0};
  std::uint32_t active_ops_{0};
  std::uint16_t free_send_top_{0};

  constexpr BasicCompletionSocketIo() noexcept = default;

  [[nodiscard]] static constexpr Event MakeEvent(SocketEventKind kind, SocketId socket, core::OpToken op,
                                                 std::size_t bytes = 0U, bool more = false, UringErrorCode err = {}) noexcept {
    return Event{
        .kind = kind, .socket = socket, .operation = op, .data = std::nullopt, .bytes = bytes, .more = more, .error = err};
  }

  void ReleaseArenaResources() noexcept {
    auto* arena = std::exchange(header_, nullptr);
    if (!arena || active_ops_ != 0U) return;
    for (auto& slot : arena->sockets) {
      if (slot.fd >= 0) ::close(std::exchange(slot.fd, -1));
    }
    // Borrowed slices and failed deregistration both pin the arena.
    if (arena->recv_ring.ActiveSliceCount() != 0U || !arena->recv_ring.Unregister()) return;
    sys::MmapRegion self_map = std::move(arena->self_mapping);
    arena->~ArenaHeader();
  }

  [[nodiscard]] constexpr detail::SocketSlot* LookupActiveSocket(SocketId id) noexcept {
    if (header_ == nullptr || id.slot >= MaxSockets) return nullptr;
    auto& slot = header_->sockets[id.slot];
    return (slot.State() == detail::SocketSlotState::kActive && slot.generation == id.generation && slot.fd >= 0) ? &slot
                                                                                                                  : nullptr;
  }
  [[nodiscard]] constexpr const detail::SocketSlot* LookupActiveSocket(SocketId id) const noexcept {
    if (header_ == nullptr || id.slot >= MaxSockets) return nullptr;
    const auto& slot = header_->sockets[id.slot];
    return (slot.State() == detail::SocketSlotState::kActive && slot.generation == id.generation && slot.fd >= 0) ? &slot
                                                                                                                  : nullptr;
  }
  [[nodiscard]] constexpr Result<std::uint16_t> AcquireSendSlot() noexcept {
    if (free_send_top_ == 0U) return std::unexpected(UringErrorCode::kNoBufferSpace);
    --free_send_top_;
    return header_->free_send_slots[free_send_top_];
  }
  constexpr void ReleaseSendSlot(std::uint16_t slot) noexcept {
    if (header_ != nullptr && free_send_top_ < MaxSendBuffers) {
      header_->free_send_slots[free_send_top_] = slot;
      ++free_send_top_;
    }
  }
  [[nodiscard]] constexpr std::span<std::byte> SendBufferMut(std::uint16_t slot, std::size_t len) noexcept {
    const std::size_t offset = static_cast<std::size_t>(slot) * static_cast<std::size_t>(config_.send_buffer_len);
    return {send_storage_ + offset, len};
  }

  constexpr void InsertTrackedOp(core::OpToken token, SocketId socket, detail::TrackedOpKind kind,
                                 std::uint16_t send_slot) noexcept {
    const std::uint32_t idx = Slot(token);
    if (idx >= kMaxTrackedOps || socket.slot >= MaxSockets || Subsystem(token) != config_.subsystem_id)
      sys::Panic("invalid armed socket token");
    auto& entry = header_->ops[idx];
    if (entry.Kind() != detail::TrackedOpKind::kNone) sys::Panic("socket token still active");

    auto& sock_slot = header_->sockets[socket.slot];
    const std::uint32_t old_head = sock_slot.head_op;
    entry = detail::TrackedSocketOp{.token = token,
                                    .socket = socket,
                                    .prev_op = detail::kNullOpIndex,
                                    .next_op = old_head,
                                    .word = uarch::BitWord<detail::TrackedSpec>{}
                                                .with<^^detail::TrackedSpec::send_slot>(send_slot)
                                                .with<^^detail::TrackedSpec::kind>(kind)};
    if (old_head != detail::kNullOpIndex && old_head < kMaxTrackedOps) {
      header_->ops[old_head].prev_op = idx;
    }
    sock_slot.head_op = idx;
    sock_slot.SetCount(sock_slot.Count() + 1U);
    ++active_ops_;
  }

  constexpr void EraseTrackedOp(std::uint32_t idx) noexcept {
    if (idx >= kMaxTrackedOps) return;
    auto& entry = header_->ops[idx];
    if (entry.Kind() == detail::TrackedOpKind::kNone) return;

    const SocketId socket = entry.socket;
    const std::uint32_t prev = entry.prev_op;
    const std::uint32_t next = entry.next_op;
    if (prev != detail::kNullOpIndex && prev < kMaxTrackedOps) {
      header_->ops[prev].next_op = next;
    } else if (socket.slot < MaxSockets && header_->sockets[socket.slot].head_op == idx) {
      header_->sockets[socket.slot].head_op = next;
    }
    if (next != detail::kNullOpIndex && next < kMaxTrackedOps) {
      header_->ops[next].prev_op = prev;
    }
    if (socket.slot < MaxSockets && header_->sockets[socket.slot].Count() > 0U) {
      auto& slot = header_->sockets[socket.slot];
      slot.SetCount(slot.Count() - 1U);
    }
    entry = detail::TrackedSocketOp{};
    if (active_ops_ > 0U) --active_ops_;
  }

  void FinishCloseSlot(SocketId id) noexcept {
    auto& slot = header_->sockets[id.slot];
    const auto generation = slot.generation + 1U;
    slot = detail::SocketSlot{.generation = generation == 0 ? 1U : generation, .next_free = free_socket_head_};
    free_socket_head_ = id.slot;
    --active_sockets_;
  }

  [[nodiscard]] Result<OpToken> ArmClose(SocketId id) noexcept {
    auto& slot = header_->sockets[id.slot];
    auto armed = slot.arm_close(slot.proactor, config_.subsystem_id, slot.fd);
    slot.arm_close = nullptr;
    slot.proactor = nullptr;
    if (!armed) return std::unexpected(armed.error());
    slot.SetState(detail::SocketSlotState::kClosing);
    InsertTrackedOp(*armed, id, detail::TrackedOpKind::kClose, 0U);
    return *armed;
  }

  template <class EmitFn>
  void TryCompleteSocketClose(SocketId id, EmitFn& __restrict emit) noexcept {
    if (!header_) return;
    auto& slot = header_->sockets[id.slot];
    if (slot.generation != id.generation || slot.State() != detail::SocketSlotState::kDrainingInFlight || slot.Count() != 0U)
      return;
    if (ArmClose(id)) return;
    // No SQE can still reference the descriptor if the deferred close cannot be armed.
    ::close(slot.fd);
    FinishCloseSlot(id);
    emit(MakeEvent(SocketEventKind::kClosed, id, kNullToken));
  }

 public:
  BasicCompletionSocketIo(const BasicCompletionSocketIo&) = delete;
  BasicCompletionSocketIo& operator=(const BasicCompletionSocketIo&) = delete;

  constexpr BasicCompletionSocketIo(BasicCompletionSocketIo&& other) noexcept
      : header_(std::exchange(other.header_, nullptr)),
        send_storage_(std::exchange(other.send_storage_, nullptr)),
        config_(other.config_),
        free_socket_head_(other.free_socket_head_),
        active_sockets_(std::exchange(other.active_sockets_, 0U)),
        active_ops_(std::exchange(other.active_ops_, 0U)),
        free_send_top_(std::exchange(other.free_send_top_, 0U)) {}

  constexpr BasicCompletionSocketIo& operator=(BasicCompletionSocketIo&& other) noexcept {
    if (this != &other) {
      ReleaseArenaResources();
      header_ = std::exchange(other.header_, nullptr);
      send_storage_ = std::exchange(other.send_storage_, nullptr);
      config_ = other.config_;
      free_socket_head_ = other.free_socket_head_;
      active_sockets_ = std::exchange(other.active_sockets_, 0U);
      active_ops_ = std::exchange(other.active_ops_, 0U);
      free_send_top_ = std::exchange(other.free_send_top_, 0U);
    }
    return *this;
  }

  ~BasicCompletionSocketIo() noexcept { ReleaseArenaResources(); }

  template <class ProactorType>
  [[nodiscard]] static Result<BasicCompletionSocketIo> Create(ProactorType& proactor, SocketIoConfig cfg = {}) noexcept {
    using Backend = std::remove_cvref_t<decltype(proactor.Backend())>;
    if constexpr (!std::same_as<Backend, ring::ScriptedRing>) {
      if (proactor.Backend().Fd() < 0) return std::unexpected(UringErrorCode::kNotSupported);
    }
    if (proactor.Config().mode.UsesIoPoll()) return std::unexpected(UringErrorCode::kInvalid);
    if constexpr (requires { ProactorType::kCapacity; }) {
      static_assert(ProactorType::kCapacity <= kMaxTrackedOps,
                    "Proactor capacity exceeds CompletionSocketIo tracked operation table");
    }
    if (cfg.subsystem_id == kInternalSubsystemId || cfg.subsystem_id == kMailboxSubsystemId ||
        MaxRecvBuffers > resources::ProvidedBufferRing::kMaxIncrementalEntries || MaxSockets > UINT32_MAX)
      return std::unexpected(UringErrorCode::kInvalid);
    cfg.buffer_count = static_cast<std::uint16_t>(MaxRecvBuffers);
    cfg.send_buffer_count = static_cast<std::uint16_t>(MaxSendBuffers);
    if (cfg.buffer_len == 0U || cfg.send_buffer_len == 0U) {
      return std::unexpected(UringErrorCode::kInvalid);
    }

    auto header_bytes = detail::AlignedBytes(1, sizeof(ArenaHeader));
    auto recv_bytes = detail::AlignedBytes(MaxRecvBuffers, cfg.buffer_len);
    auto send_bytes = detail::AlignedBytes(MaxSendBuffers, cfg.send_buffer_len);
    std::size_t total_bytes{};
    if (!header_bytes || !recv_bytes || !send_bytes || __builtin_add_overflow(*header_bytes, *recv_bytes, &total_bytes) ||
        __builtin_add_overflow(total_bytes, *send_bytes, &total_bytes))
      return std::unexpected(UringErrorCode::kOverflow);

    auto region = sys::MmapRegion::Map(nullptr, total_bytes, sys::kProtRead | sys::kProtWrite,
                                       sys::kMapPrivate | sys::kMapAnonymous, -1, 0U);
    if (!region) return std::unexpected(region.error());

    BasicCompletionSocketIo io{};
    auto* base = region->bytes().data();
    io.header_ = ::new (static_cast<void*>(base)) ArenaHeader();
    io.header_->self_mapping = std::move(*region);
    io.send_storage_ = base + *header_bytes + *recv_bytes;
    io.config_ = cfg;
    io.free_socket_head_ = 0U;
    io.active_sockets_ = 0U;
    io.active_ops_ = 0U;

    for (std::size_t i = 0; i < MaxSockets; ++i) {
      io.header_->sockets[i] = detail::SocketSlot{
          .fd = -1,
          .generation = 1U,
          .next_free = (i + 1U < MaxSockets) ? static_cast<std::uint32_t>(i + 1U) : static_cast<std::uint32_t>(MaxSockets),
      };
    }

    for (std::size_t i = 0; i < MaxSendBuffers; ++i) {
      io.header_->free_send_slots[i] = static_cast<std::uint16_t>(MaxSendBuffers - 1U - i);
    }
    io.free_send_top_ = static_cast<std::uint16_t>(MaxSendBuffers);

    const std::span<std::byte> recv_span{base + *header_bytes, MaxRecvBuffers * static_cast<std::size_t>(cfg.buffer_len)};
    if constexpr (std::same_as<Backend, ring::ScriptedRing>) {
      auto ring = resources::ProvidedBufferRing::CreateInMemory(io.header_->in_memory_descriptors, recv_span, cfg.buffer_len,
                                                                cfg.receive_group);
      if (!ring) return std::unexpected(ring.error());
      io.header_->recv_ring = std::move(*ring);
    } else {
      auto ring = resources::ProvidedBufferRing::CreateKernelMapped(
          proactor.Backend(), static_cast<std::uint32_t>(MaxRecvBuffers), cfg.buffer_len, cfg.receive_group, recv_span);
      if (!ring) return std::unexpected(ring.error());
      io.header_->recv_ring = std::move(*ring);
    }
    return io;
  }

  template <class ProactorType>
  [[nodiscard]] Result<void> Unregister(ProactorType&) noexcept {
    if (!header_) return {};
    if (active_ops_ != 0U) return std::unexpected(UringErrorCode::kBusy);
    return header_->recv_ring.Unregister();
  }

  template <class ProactorType>
  void CancelAll(ProactorType& proactor) noexcept {
    if (header_ == nullptr) return;
    for (std::size_t i = 0; i < kMaxTrackedOps; ++i) {
      if (header_->ops[i].Kind() != detail::TrackedOpKind::kNone) {
        static_cast<void>(proactor.Cancel(header_->ops[i].token));
      }
    }
  }

  [[nodiscard]] constexpr const SocketIoConfig& Config() const noexcept { return config_; }
  [[nodiscard]] constexpr std::size_t SocketCount() const noexcept { return active_sockets_; }
  [[nodiscard]] constexpr std::size_t OperationCount() const noexcept { return active_ops_; }
  [[nodiscard]] constexpr resources::ProvidedBufferRing& RecvRing() noexcept {
    if (!header_) sys::Panic("moved socket arena");
    return header_->recv_ring;
  }
  [[nodiscard]] constexpr const resources::ProvidedBufferRing& RecvRing() const noexcept {
    if (!header_) sys::Panic("moved socket arena");
    return header_->recv_ring;
  }

  [[nodiscard]] static constexpr caps::RequiredCaps RequiredCaps() noexcept {
    return caps::RequiredCaps::For<abi::kOpRecv, abi::kOpSend, abi::kOpSendZc, abi::kOpClose>();
  }

  [[nodiscard]] Result<SocketId> AdoptSocket(sys::UniqueFd fd) noexcept {
    if (!fd.valid()) return std::unexpected(UringErrorCode::kBadFd);
    if (header_ == nullptr || free_socket_head_ >= MaxSockets) {
      return std::unexpected(UringErrorCode::kNoSpace);
    }

    const std::uint32_t idx = free_socket_head_;
    auto& slot = header_->sockets[idx];
    free_socket_head_ = slot.next_free;
    slot.fd = fd.release();
    slot.SetState(detail::SocketSlotState::kActive);
    ++active_sockets_;
    return SocketId{.slot = idx, .generation = slot.generation};
  }

  [[nodiscard]] Result<SocketId> Insert(sys::UniqueFd fd) noexcept { return AdoptSocket(std::move(fd)); }

  [[nodiscard]] constexpr Result<int> RawFd(SocketId id) const noexcept {
    const auto* slot = LookupActiveSocket(id);
    if (slot == nullptr) return std::unexpected(UringErrorCode::kBadFd);
    return slot->fd;
  }

  template <class ProactorType>
  [[nodiscard]] Result<core::OpToken> Receive(ProactorType& proactor, SocketId id,
                                              ReceiveMode mode = ReceiveMode::kMultishot) noexcept {
    auto* slot = LookupActiveSocket(id);
    if (slot == nullptr) return std::unexpected(UringErrorCode::kBadFd);

    Result<core::OpToken> armed{std::unexpected(UringErrorCode::kInvalid)};
    if (header_->recv_ring.RingEntries() == 0U) return std::unexpected(UringErrorCode::kBadRing);
    if (mode == ReceiveMode::kOnce) {
      const auto op = ops::Recv{{.fd = slot->fd,
                                 .address = 0ULL,
                                 .len = config_.buffer_len,
                                 .operation_flags = 0U,
                                 .buffer_index = config_.receive_group}}
                          .template WithSqeFlags<abi::kSqeBufferSelect>();
      armed = proactor.Arm(config_.subsystem_id, op);
    } else {
      const auto op = ops::PrepareRecvMultishot(slot->fd, nullptr, 0U, 0U, config_.receive_group);
      armed = proactor.Arm(config_.subsystem_id, op);
    }

    if (!armed) return std::unexpected(armed.error());
    InsertTrackedOp(*armed, id, detail::TrackedOpKind::kReceive, 0U);
    return *armed;
  }

  template <class ProactorType>
  [[nodiscard]] Result<core::OpToken> Send(ProactorType& proactor, SocketId id, std::span<const std::byte> payload,
                                           int msg_flags = MSG_NOSIGNAL) noexcept {
    auto* slot = LookupActiveSocket(id);
    if (slot == nullptr) return std::unexpected(UringErrorCode::kBadFd);
    if (payload.size() > config_.send_buffer_len) return std::unexpected(UringErrorCode::kOverflow);

    auto send_slot = AcquireSendSlot();
    if (!send_slot) return std::unexpected(send_slot.error());

    auto buf = SendBufferMut(*send_slot, payload.size());
    if (!payload.empty()) std::memcpy(buf.data(), payload.data(), payload.size());

    const auto op =
        ops::PrepareSend(slot->fd, buf.data(), static_cast<std::uint32_t>(buf.size()), static_cast<std::uint32_t>(msg_flags));
    auto armed = proactor.Arm(config_.subsystem_id, op);
    if (!armed) {
      ReleaseSendSlot(*send_slot);
      return std::unexpected(armed.error());
    }

    InsertTrackedOp(*armed, id, detail::TrackedOpKind::kSend, *send_slot);
    return *armed;
  }

  template <class ProactorType>
  [[nodiscard]] Result<core::OpToken> SendZeroCopy(ProactorType& proactor, SocketId id, std::span<const std::byte> payload,
                                                   int msg_flags = MSG_NOSIGNAL) noexcept {
    auto* slot = LookupActiveSocket(id);
    if (slot == nullptr) return std::unexpected(UringErrorCode::kBadFd);
    if (payload.size() > config_.send_buffer_len) return std::unexpected(UringErrorCode::kOverflow);

    auto send_slot = AcquireSendSlot();
    if (!send_slot) return std::unexpected(send_slot.error());

    auto buf = SendBufferMut(*send_slot, payload.size());
    if (!payload.empty()) std::memcpy(buf.data(), payload.data(), payload.size());

    const auto op = ops::PrepareSendZc(slot->fd, buf.data(), static_cast<std::uint32_t>(buf.size()),
                                       static_cast<std::uint32_t>(msg_flags), 0U);
    auto armed = proactor.Arm(config_.subsystem_id, op);
    if (!armed) {
      ReleaseSendSlot(*send_slot);
      return std::unexpected(armed.error());
    }

    InsertTrackedOp(*armed, id, detail::TrackedOpKind::kSendZeroCopy, *send_slot);
    return *armed;
  }

  template <class P>
  [[nodiscard]] Result<core::OpToken> Send(P& proactor, SocketId id, std::span<const std::uint8_t> payload,
                                           int flags = MSG_NOSIGNAL) noexcept {
    return Send(proactor, id, std::as_bytes(payload), flags);
  }
  template <class P>
  [[nodiscard]] Result<core::OpToken> Send(P& proactor, SocketId id, std::string_view payload,
                                           int flags = MSG_NOSIGNAL) noexcept {
    return Send(proactor, id, std::as_bytes(std::span{payload.data(), payload.size()}), flags);
  }
  template <class P>
  [[nodiscard]] Result<core::OpToken> SendZeroCopy(P& proactor, SocketId id, std::span<const std::uint8_t> payload,
                                                   int flags = MSG_NOSIGNAL) noexcept {
    return SendZeroCopy(proactor, id, std::as_bytes(payload), flags);
  }
  template <class P>
  [[nodiscard]] Result<core::OpToken> SendZeroCopy(P& proactor, SocketId id, std::string_view payload,
                                                   int flags = MSG_NOSIGNAL) noexcept {
    return SendZeroCopy(proactor, id, std::as_bytes(std::span{payload.data(), payload.size()}), flags);
  }
  template <class Emit>
  [[nodiscard]] auto MakeDispatcher(Emit&& emit) noexcept {
    return SocketDispatcher<BasicCompletionSocketIo, std::decay_t<Emit>>{*this, std::forward<Emit>(emit)};
  }
  // A null token means close is deferred. Even after a cancellation error,
  // the proactor must remain at the same address until the socket drains.
  template <class ProactorType>
  [[nodiscard]] Result<core::OpToken> CloseSocket(ProactorType& proactor, SocketId id) noexcept {
    auto* slot = LookupActiveSocket(id);
    if (slot == nullptr) return std::unexpected(UringErrorCode::kBadFd);

    slot->proactor = &proactor;
    slot->arm_close = [](void* context, std::uint8_t subsystem, int fd) noexcept -> Result<OpToken> {
      return static_cast<ProactorType*>(context)->Arm(subsystem, ops::PrepareClose(fd));
    };
    if (slot->Count() == 0U) return ArmClose(id);
    slot->SetState(detail::SocketSlotState::kDrainingInFlight);
    UringErrorCode error{};
    for (auto cur = slot->head_op; cur != detail::kNullOpIndex; cur = header_->ops[cur].next_op) {
      auto cancel = proactor.Cancel(header_->ops[cur].token);
      if (!cancel && error == UringErrorCode{}) error = cancel.error();
    }
    if (error != UringErrorCode{}) return std::unexpected(error);
    return kNullToken;
  }

  template <class EmitFn>
    requires std::invocable<EmitFn&, Event>
  void TranslateDelivery(const core::Delivery& __restrict d, EmitFn&& __restrict emit) noexcept {
    const core::OpToken d_tok = d.completion.token;
    if (header_ == nullptr || Subsystem(d_tok) != config_.subsystem_id) return;

    const std::uint32_t idx = Slot(d_tok);
    if (idx >= kMaxTrackedOps) return;
    auto& tracked = header_->ops[idx];
    if (tracked.token != d_tok || d_tok == kNullToken) return;

    const core::OpToken token = tracked.token;
    const SocketId socket = tracked.socket;
    uarch::mem::prefetch_read<uarch::mem::L1>(header_->sockets[socket.slot]);
    const detail::TrackedOpKind kind = tracked.Kind();
    const std::uint16_t send_slot = tracked.word.template get<^^detail::TrackedSpec::send_slot>();
    const std::int32_t res = d.completion.result;
    const std::uint32_t flags = d.completion.flags;
    const bool more = (flags & abi::kCqeMore) != 0U;
    const bool notif = (flags & abi::kCqeNotif) != 0U;

    switch (kind) {
      case detail::TrackedOpKind::kReceive: {
        if (!more) EraseTrackedOp(idx);
        if (res < 0) {
          const int err = -res;
          if (err == ENOBUFS) {
            emit(MakeEvent(SocketEventKind::kBufferUnavailable, socket, token, 0U, more, UringErrorCode::kNoBufferSpace));
          } else if (err == ECANCELED) {
            emit(MakeEvent(SocketEventKind::kCancelled, socket, token, 0U, more, UringErrorCode::kCanceled));
          } else {
            emit(MakeEvent(SocketEventKind::kFailed, socket, token, 0U, more, detail::ErrnoToUringError(err)));
          }
          if (!more) TryCompleteSocketClose(socket, emit);
          return;
        }
        if (res == 0) {
          if ((flags & abi::kCqeBuffer) != 0U) {
            auto lease = header_->recv_ring.AcquireLease(0, flags);
            static_cast<void>(lease);
          }
          emit(MakeEvent(SocketEventKind::kReadClosed, socket, token, 0U, more));
          if (!more) TryCompleteSocketClose(socket, emit);
          return;
        }
        const auto bytes = static_cast<std::size_t>(res);
        auto lease = header_->recv_ring.AcquireLease(res, flags);
        if (!lease) {
          emit(MakeEvent(SocketEventKind::kFailed, socket, token, 0U, more, lease.error()));
          if (!more) TryCompleteSocketClose(socket, emit);
          return;
        }
        emit(Event{.kind = SocketEventKind::kReceived,
                   .socket = socket,
                   .operation = token,
                   .data = std::move(*lease),
                   .bytes = bytes,
                   .more = more});
        if (!more) TryCompleteSocketClose(socket, emit);
        return;
      }

      case detail::TrackedOpKind::kSend: {
        EraseTrackedOp(idx);
        ReleaseSendSlot(send_slot);
        if (res < 0) {
          const int err = -res;
          const auto ev_kind = (err == ECANCELED) ? SocketEventKind::kCancelled : SocketEventKind::kFailed;
          emit(MakeEvent(ev_kind, socket, token, 0U, false, detail::ErrnoToUringError(err)));
        } else {
          emit(MakeEvent(SocketEventKind::kSent, socket, token, static_cast<std::size_t>(res)));
        }
        TryCompleteSocketClose(socket, emit);
        return;
      }

      case detail::TrackedOpKind::kSendZeroCopy: {
        if (notif) {
          tracked.word = tracked.word.template with<^^detail::TrackedSpec::notif_done>(true);
          if (!tracked.word.template get<^^detail::TrackedSpec::primary_done>()) return;
          EraseTrackedOp(idx);
          ReleaseSendSlot(send_slot);
          emit(MakeEvent(SocketEventKind::kSendReleased, socket, token));
          TryCompleteSocketClose(socket, emit);
          return;
        }

        tracked.word = tracked.word.template with<^^detail::TrackedSpec::primary_done>(true);
        const bool wait_for_notif = more && !tracked.word.template get<^^detail::TrackedSpec::notif_done>();
        if (!wait_for_notif) {
          EraseTrackedOp(idx);
          ReleaseSendSlot(send_slot);
        }

        if (res < 0) {
          const int err = -res;
          const auto ev_kind = (err == ECANCELED) ? SocketEventKind::kCancelled : SocketEventKind::kFailed;
          emit(MakeEvent(ev_kind, socket, token, 0U, wait_for_notif, detail::ErrnoToUringError(err)));
          if (!wait_for_notif && more) emit(MakeEvent(SocketEventKind::kSendReleased, socket, token));
          if (!wait_for_notif) TryCompleteSocketClose(socket, emit);
          return;
        }

        emit(MakeEvent(SocketEventKind::kSent, socket, token, static_cast<std::size_t>(res), wait_for_notif));
        if (!wait_for_notif) {
          emit(MakeEvent(SocketEventKind::kSendReleased, socket, token));
          TryCompleteSocketClose(socket, emit);
        }
        return;
      }

      case detail::TrackedOpKind::kClose: {
        EraseTrackedOp(idx);
        // Only cancellation guarantees that Linux did not execute close.
        if (res == -ECANCELED) ::close(header_->sockets[socket.slot].fd);
        FinishCloseSlot(socket);
        if (res < 0)
          emit(MakeEvent(SocketEventKind::kFailed, socket, token, 0U, false, detail::ErrnoToUringError(-res)));
        else
          emit(MakeEvent(SocketEventKind::kClosed, socket, token));
        return;
      }
      case detail::TrackedOpKind::kNone:
        break;
    }
    sys::Panic("invalid tracked socket operation");
  }

  template <class EmitFn>
    requires std::invocable<EmitFn&, Event>
  void TranslateBatch(std::span<const core::Delivery> batch, EmitFn&& __restrict emit) noexcept {
    for (const auto& d : batch) {
      TranslateDelivery(d, emit);
    }
  }
};

using CompletionSocketIo = BasicCompletionSocketIo<64, 64, 64>;

}  // namespace uring::io

namespace uring {
using io::BasicCompletionSocketIo;
using io::BasicSocketEvent;
using io::CompletionSocketIo;
using io::ReceiveMode;
using io::SocketEvent;
using io::SocketEventKind;
using io::SocketId;
using io::SocketIoConfig;
}  // namespace uring
