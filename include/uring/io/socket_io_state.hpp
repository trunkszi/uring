#pragma once
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <uring/core/completion.hpp>
#include <uring/resources/provided_buffer_ring.hpp>

namespace uring::core {
using OpToken = uring::UserDataToken;
using uring::Completion;
using uring::Delivery;
using uring::OperationKey;
using uring::UserDataToken;
}  // namespace uring::core

namespace uring::io {
using OpToken = uring::UserDataToken;
template <class T, class E = UringErrorCode>
using Result = std::expected<T, E>;

struct SocketId {
  std::uint32_t slot{0};
  std::uint32_t generation{0};
  [[nodiscard]] constexpr std::uint64_t Raw() const noexcept {
    return (static_cast<std::uint64_t>(generation) << 32U) | static_cast<std::uint64_t>(slot);
  }
  friend constexpr bool operator==(SocketId, SocketId) noexcept = default;
};

static_assert(uarch::NoPadding<SocketId> && uarch::RegisterPassable<SocketId>);
struct SocketIoConfig {
  std::uint8_t subsystem_id{1};
  std::uint16_t receive_group{1};
  std::uint16_t buffer_count{64};
  std::uint32_t buffer_len{4096};
  std::uint16_t send_buffer_count{64};
  std::uint32_t send_buffer_len{4096};
};

enum class ReceiveMode : std::uint8_t { kOnce = 0, kMultishot = 1 };
enum class SocketEventKind : std::uint8_t {
  kReceived = 0,
  kBufferUnavailable = 1,
  kReadClosed = 2,
  kSent = 3,
  kSendReleased = 4,
  kClosed = 5,
  kFailed = 6,
  kCancelled = 7,
  kCanceled = 7,
};

template <std::size_t MaxRecvBuffers = 64>
struct BasicSocketEvent {
  SocketEventKind kind{SocketEventKind::kFailed};
  SocketId socket{};
  core::OpToken operation{};
  std::optional<resources::BufferLease> data{};
  std::size_t bytes{0};
  bool more{false};
  UringErrorCode error{};
};
using SocketEvent = BasicSocketEvent<64>;

namespace detail {
inline constexpr std::uint32_t kNullOpIndex = 0xffffffffU;
enum class SocketSlotState : std::uint8_t { kFree = 0, kActive = 1, kDrainingInFlight = 2, kClosing = 3 };
enum class TrackedOpKind : std::uint8_t { kNone = 0, kReceive = 1, kSend = 2, kSendZeroCopy = 3, kClose = 4 };

struct SocketSpec {
  using Word = std::uint64_t;
  SocketSlotState state[[= uarch::bits::Field{0, 2}]];
  std::uint32_t count[[= uarch::bits::Field{2, 13}]];
};
struct SocketSlot {
  int fd{-1};
  std::uint32_t generation{1};
  std::uint32_t next_free{};
  std::uint32_t head_op{kNullOpIndex};
  uarch::BitWord<SocketSpec> word{};
  void* proactor{};
  Result<OpToken> (*arm_close)(void*, std::uint8_t, int) noexcept {};
  constexpr SocketSlotState State() const noexcept { return word.get<^^SocketSpec::state>(); }
  constexpr void SetState(SocketSlotState value) noexcept { word = word.with<^^SocketSpec::state>(value); }
  constexpr std::uint32_t Count() const noexcept { return word.get<^^SocketSpec::count>(); }
  constexpr void SetCount(std::uint32_t count) noexcept { word = word.with<^^SocketSpec::count>(count); }
};
static_assert(uarch::NoPadding<SocketSlot>);

struct TrackedSpec {
  using Word = std::uint64_t;
  std::uint16_t send_slot[[= uarch::bits::Field{0, 16}]];
  TrackedOpKind kind[[= uarch::bits::Field{16, 3}]];
  bool primary_done[[= uarch::bits::Flag{19}]];
  bool notif_done[[= uarch::bits::Flag{20}]];
};
struct TrackedSocketOp {
  core::OpToken token{};
  SocketId socket{};
  std::uint32_t prev_op{kNullOpIndex};
  std::uint32_t next_op{kNullOpIndex};
  uarch::BitWord<TrackedSpec> word{};
  constexpr TrackedOpKind Kind() const noexcept { return word.get<^^TrackedSpec::kind>(); }
};
static_assert(uarch::NoPadding<TrackedSocketOp> && sizeof(TrackedSocketOp) == 32);

[[nodiscard]] constexpr Result<std::size_t> AlignedBytes(std::size_t count, std::size_t size) noexcept {
  std::size_t bytes{};
  if (__builtin_mul_overflow(count, size, &bytes) || bytes > SIZE_MAX - 63U) return std::unexpected(UringErrorCode::kOverflow);
  return (bytes + 63U) & ~std::size_t{63};
}

[[nodiscard]] constexpr UringErrorCode ErrnoToUringError(int err) noexcept {
  if (err <= 0) return UringErrorCode::kUnmappedErrno;
  return SyscallError{static_cast<std::uint16_t>(err)}.code();
}

}  // namespace detail

}  // namespace uring::io
