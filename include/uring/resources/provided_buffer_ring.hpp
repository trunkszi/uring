/** @file @brief Provided buffer ring (PBUF_RING / STATUS) and move-only BufferLease for standard, BUF_MORE, and BUNDLE modes.
 */
#pragma once

#include <fcntl.h>

#include <array>
#include <atomic>
#include <bit>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <new>
#include <span>
#include <uarch/primitives.hpp>
#include <uring/abi/uapi_io_uring.hpp>
#include <uring/error/uring_error.hpp>
#include <uring/sys/mmap_region.hpp>
#include <uring/sys/syscall.hpp>
#include <utility>

namespace uring::ring {
class ScriptedRing;
}

namespace uring::resources {

class ProvidedBufferRing;

class BufferLease final {
  struct Spec {
    using Word = std::uint64_t;
    std::uint32_t bytes[[= uarch::bits::Field{0, 32}]];
    std::uint16_t bid[[= uarch::bits::Field{32, 10}]];
    std::uint16_t count[[= uarch::bits::Field{42, 11}]];
    bool more[[= uarch::bits::Flag{53}]];
  };
  struct Storage {
    ProvidedBufferRing* owner{};
    std::span<std::byte> first{};
    uarch::BitWord<Spec> word{};
  };
  static_assert(uarch::NoPadding<Storage> && sizeof(Storage) == 32);
  Storage storage_{};
  friend class ProvidedBufferRing;

  constexpr BufferLease(ProvidedBufferRing* owner, std::span<std::byte> first_span, std::uint32_t bytes, std::uint16_t bid,
                        std::uint16_t count, bool more) noexcept
      : storage_{owner, first_span,
                 uarch::BitWord<Spec>{}
                     .with<^^Spec::bytes>(bytes)
                     .with<^^Spec::bid>(bid)
                     .with<^^Spec::count>(count)
                     .with<^^Spec::more>(more)} {}

 public:
  constexpr BufferLease() noexcept = default;
  BufferLease(const BufferLease&) = delete;
  BufferLease& operator=(const BufferLease&) = delete;

  constexpr BufferLease(BufferLease&& other) noexcept : storage_(std::exchange(other.storage_, {})) {}
  constexpr BufferLease& operator=(BufferLease&& other) noexcept {
    if (this != &other) {
      Release();
      storage_ = std::exchange(other.storage_, {});
    }
    return *this;
  }

  constexpr ~BufferLease() noexcept { Release(); }

  [[nodiscard]] constexpr bool IsActive() const noexcept { return storage_.owner != nullptr; }
  [[nodiscard]] constexpr std::uint16_t Bid() const noexcept { return storage_.word.get<^^Spec::bid>(); }
  [[nodiscard]] constexpr std::uint16_t BufferId() const noexcept { return storage_.word.get<^^Spec::bid>(); }
  [[nodiscard]] constexpr std::uint16_t BufferCount() const noexcept { return storage_.word.get<^^Spec::count>(); }
  [[nodiscard]] constexpr std::uint32_t TotalBytes() const noexcept { return storage_.word.get<^^Spec::bytes>(); }
  [[nodiscard]] constexpr bool HasMore() const noexcept { return storage_.word.get<^^Spec::more>(); }
  [[nodiscard]] constexpr std::span<std::byte> Bytes() const noexcept { return storage_.first; }
  [[nodiscard]] constexpr std::span<std::byte> Span() const noexcept { return storage_.first; }
  [[nodiscard]] constexpr std::uint16_t BufferIdAt(std::size_t index) const noexcept;
  [[nodiscard]] constexpr std::span<std::byte> SpanAt(std::size_t index) const noexcept;

  constexpr void Release() noexcept;
};

static_assert(sizeof(BufferLease) == 32);
class ProvidedBufferRing final {
 public:
  static constexpr std::size_t kMaxIncrementalEntries = 1024U;
  static_assert(kMaxIncrementalEntries <= (1U << 10U), "lease bid must fit its field");

 private:
  sys::MmapRegion mapped_ring_{};
  sys::UniqueFd dup_ring_fd_{};
  abi::IoUringBuf* descriptors_{nullptr};
  std::byte* backing_base_{nullptr};
  std::uint32_t ring_entries_{0U};
  std::uint32_t mask_{0U};
  std::uint32_t hist_mask_{0U};
  std::uint32_t buf_stride_{0U};
  uarch::FastDivisorU32 stride_div_{uarch::arithmetic::divisor_u32<1U>()};
  std::uint16_t bgid_{0U};
  std::uint16_t local_tail_{0U};
  bool incremental_{false};
  std::array<std::uint32_t, kMaxIncrementalEntries> consumed_offsets_{};
  std::array<std::uint16_t, kMaxIncrementalEntries> active_leases_{};
  std::array<bool, kMaxIncrementalEntries> kernel_done_{};
  std::array<std::uint16_t, kMaxIncrementalEntries> bid_to_slot_{};
  std::array<std::uint16_t, kMaxIncrementalEntries> next_bid_in_lease_{};
  std::array<std::uint16_t, kMaxIncrementalEntries * 2U> slot_bids_{};

  // In Linux UAPI struct io_uring_buf_ring, the shared 16-bit tail overlays descriptors_[0].resv.
  constexpr void StoreSharedTail(std::uint16_t value) noexcept {
    if (descriptors_ == nullptr) return;
    if consteval {
      descriptors_[0].resv = value;
    } else {
      __atomic_store_n(&descriptors_[0].resv, value, __ATOMIC_RELEASE);
    }
  }

  [[nodiscard]] constexpr std::uint16_t LoadSharedTail() const noexcept {
    if (descriptors_ == nullptr) return 0U;
    if consteval {
      return descriptors_[0].resv;
    } else {
      return __atomic_load_n(&descriptors_[0].resv, __ATOMIC_ACQUIRE);
    }
  }

  constexpr void PublishBid(std::uint16_t bid) noexcept {
    const std::uint32_t slot = static_cast<std::uint32_t>(local_tail_) & mask_;
    const std::uint32_t hist_slot = static_cast<std::uint32_t>(local_tail_) & hist_mask_;
    slot_bids_[hist_slot] = bid;
    bid_to_slot_[static_cast<std::uint32_t>(bid) & mask_] = local_tail_;
    auto* entry = &descriptors_[slot];
    entry->addr = reinterpret_cast<std::uint64_t>(backing_base_ + (static_cast<std::size_t>(bid) * buf_stride_));
    entry->len = buf_stride_;
    entry->bid = bid;
    ++local_tail_;
  }

  constexpr void PopulateInitialBuffers() noexcept {
    local_tail_ = 0U;
    for (std::uint32_t i = 0; i < ring_entries_; ++i) {
      PublishBid(static_cast<std::uint16_t>(i));
    }
    StoreSharedTail(local_tail_);
  }

  void Steal(ProvidedBufferRing& other) noexcept {
    if (other.ActiveSliceCount() != 0U) sys::Panic("moving a buffer ring with live leases");
    dup_ring_fd_ = std::move(other.dup_ring_fd_);
    mapped_ring_ = std::move(other.mapped_ring_);
    descriptors_ = std::exchange(other.descriptors_, nullptr);
    backing_base_ = std::exchange(other.backing_base_, nullptr);
    ring_entries_ = std::exchange(other.ring_entries_, 0U);
    mask_ = std::exchange(other.mask_, 0U);
    hist_mask_ = std::exchange(other.hist_mask_, 0U);
    buf_stride_ = std::exchange(other.buf_stride_, 0U);
    stride_div_ = other.stride_div_;
    bgid_ = std::exchange(other.bgid_, 0U);
    local_tail_ = std::exchange(other.local_tail_, 0U);
    incremental_ = std::exchange(other.incremental_, false);
    consumed_offsets_ = other.consumed_offsets_;
    active_leases_ = other.active_leases_;
    kernel_done_ = other.kernel_done_;
    bid_to_slot_ = other.bid_to_slot_;
    next_bid_in_lease_ = other.next_bid_in_lease_;
    slot_bids_ = other.slot_bids_;
  }

 public:
  ProvidedBufferRing() noexcept = default;
  ~ProvidedBufferRing() noexcept {
    if (!Unregister()) sys::Panic("buffer ring cleanup failed");
  }
  ProvidedBufferRing(const ProvidedBufferRing&) = delete;
  ProvidedBufferRing& operator=(const ProvidedBufferRing&) = delete;
  ProvidedBufferRing(ProvidedBufferRing&& other) noexcept { Steal(other); }
  ProvidedBufferRing& operator=(ProvidedBufferRing&& other) noexcept {
    if (this != &other) {
      if (!Unregister()) sys::Panic("buffer ring replacement failed");
      Steal(other);
    }
    return *this;
  }

  [[nodiscard]] constexpr std::uint32_t ActiveSliceCount() const noexcept {
    std::uint32_t total = 0U;
    for (std::uint32_t i = 0; i < ring_entries_; ++i) total += active_leases_[i];
    return total;
  }

  [[nodiscard]] static Result<ProvidedBufferRing> CreateInMemory(std::span<abi::IoUringBuf> descriptors,
                                                                 std::span<std::byte> backing_storage, std::uint32_t buf_stride,
                                                                 std::uint16_t bgid, bool incremental = false) noexcept {
    if (descriptors.size() > kMaxIncrementalEntries) return std::unexpected(UringErrorCode::kInvalid);
    const auto entries = static_cast<std::uint32_t>(descriptors.size());
    if (entries == 0U || entries > kMaxIncrementalEntries || !std::has_single_bit(entries) || buf_stride == 0U ||
        backing_storage.size() < static_cast<std::size_t>(entries) * static_cast<std::size_t>(buf_stride)) {
      return std::unexpected(UringErrorCode::kInvalid);
    }
    ProvidedBufferRing ring;
    ring.descriptors_ = descriptors.data();
    ring.backing_base_ = backing_storage.data();
    ring.ring_entries_ = entries;
    ring.mask_ = entries - 1U;
    ring.hist_mask_ = (entries * 2U) - 1U;
    ring.buf_stride_ = buf_stride;
    ring.stride_div_ = *uarch::FastDivisorU32::try_new(buf_stride);
    ring.bgid_ = bgid;
    ring.incremental_ = incremental;
    ring.PopulateInitialBuffers();
    return ring;
  }

  template <class Ring>
  [[nodiscard]] static Result<ProvidedBufferRing> CreateKernelMapped(Ring& ring, std::uint32_t ring_entries,
                                                                     std::uint32_t buf_stride, std::uint16_t bgid,
                                                                     std::span<std::byte> backing_storage,
                                                                     bool incremental = false) noexcept {
    if (ring_entries == 0U || ring_entries > kMaxIncrementalEntries || !std::has_single_bit(ring_entries) || buf_stride == 0U ||
        backing_storage.size() < static_cast<std::size_t>(ring_entries) * static_cast<std::size_t>(buf_stride)) {
      return std::unexpected(UringErrorCode::kInvalid);
    }
    if constexpr (std::same_as<Ring, ring::ScriptedRing>) return std::unexpected(UringErrorCode::kNotSupported);
    if (ring.Fd() < 0) return std::unexpected(UringErrorCode::kNotSupported);
    auto dup = ToResult(sys::Syscall6(sys::kSysFcntl, static_cast<std::uint64_t>(ring.Fd()), F_DUPFD_CLOEXEC, 0));
    if (!dup) return std::unexpected(dup.error());
    auto owned = sys::UniqueFd::Adopt(static_cast<int>(*dup));
    if (!owned) return std::unexpected(owned.error());
    abi::IoUringBufReg reg{
        .ring_addr = 0ULL,
        .ring_entries = ring_entries,
        .bgid = bgid,
        .flags = static_cast<std::uint16_t>(abi::kPbufRingMmap | (incremental ? abi::kPbufRingInc : 0U)),
    };
    auto reg_res = ring.Register(abi::kRegisterPbufRing, &reg, 1U);
    if (!reg_res) return std::unexpected(reg_res.error());

    ProvidedBufferRing pbuf;
    pbuf.dup_ring_fd_ = std::move(*owned);
    pbuf.bgid_ = bgid;
    const std::size_t map_bytes = static_cast<std::size_t>(ring_entries) * sizeof(abi::IoUringBuf);
    const std::uint64_t map_offset = abi::kOffPbufRing | (static_cast<std::uint64_t>(bgid) << abi::kOffPbufShift);
    auto mapped = sys::MmapRegion::Map(nullptr, map_bytes, sys::kProtRead | sys::kProtWrite,
                                       sys::kMapShared | sys::kMapPopulate, pbuf.dup_ring_fd_.get(), map_offset);
    if (!mapped) return std::unexpected(mapped.error());
    pbuf.mapped_ring_ = std::move(*mapped);
    // The kernel cannot consume descriptors until the first tail publication.
    auto* base = pbuf.mapped_ring_.bytes().data();
    std::memmove(base, base, map_bytes);
    pbuf.descriptors_ = std::launder(reinterpret_cast<abi::IoUringBuf*>(base));
    pbuf.backing_base_ = backing_storage.data();
    pbuf.ring_entries_ = ring_entries;
    pbuf.mask_ = ring_entries - 1U;
    pbuf.hist_mask_ = (ring_entries * 2U) - 1U;
    pbuf.buf_stride_ = buf_stride;
    pbuf.stride_div_ = *uarch::FastDivisorU32::try_new(buf_stride);
    pbuf.incremental_ = incremental;
    pbuf.PopulateInitialBuffers();
    return pbuf;
  }

  [[nodiscard]] constexpr std::uint16_t Bgid() const noexcept { return bgid_; }
  [[nodiscard]] constexpr std::uint32_t RingEntries() const noexcept { return ring_entries_; }
  [[nodiscard]] constexpr std::uint32_t BufferStride() const noexcept { return buf_stride_; }
  [[nodiscard]] constexpr bool IsIncremental() const noexcept { return incremental_; }
  [[nodiscard]] constexpr std::uint16_t SharedTail() const noexcept { return LoadSharedTail(); }

  [[nodiscard]] constexpr std::uint16_t SlotBidAt(std::uint16_t start_slot, std::size_t index) const noexcept {
    const std::uint32_t hist_slot = (static_cast<std::uint32_t>(start_slot) + static_cast<std::uint32_t>(index)) & hist_mask_;
    return slot_bids_[hist_slot];
  }

  [[nodiscard]] constexpr std::uint16_t LeaseBidAt(std::uint16_t start_bid, std::uint16_t offset) const noexcept {
    std::uint16_t cur = start_bid;
    for (std::uint16_t i = 0U; i < offset; ++i) {
      cur = next_bid_in_lease_[static_cast<std::uint32_t>(cur) & mask_];
    }
    return cur;
  }

  [[nodiscard]] constexpr std::span<std::byte> BufferSpan(std::uint16_t bid, std::uint32_t len,
                                                          std::uint32_t offset = 0U) const noexcept {
    if (backing_base_ == nullptr || bid >= ring_entries_ || offset > buf_stride_ || len > buf_stride_ - offset) return {};
    std::byte* ptr = backing_base_ + (static_cast<std::size_t>(bid) * buf_stride_) + offset;
    return {ptr, len};
  }

  [[nodiscard]] Result<BufferLease> AcquireLease(std::int32_t cqe_res, std::uint32_t cqe_flags) noexcept {
    if (descriptors_ == nullptr || (cqe_flags & abi::kCqeBuffer) == 0U || cqe_res < 0) {
      return std::unexpected(UringErrorCode::kInvalid);
    }
    const auto bid = static_cast<std::uint16_t>(cqe_flags >> abi::kCqeBufferShift);
    if (bid >= ring_entries_) {
      return std::unexpected(UringErrorCode::kInvalid);
    }
    if (kernel_done_[bid]) return std::unexpected(UringErrorCode::kBusy);
    if (active_leases_[bid] == 65535U) return std::unexpected(UringErrorCode::kOverflow);
    const auto bytes_used = static_cast<std::uint32_t>(cqe_res);
    const bool has_more = (cqe_flags & abi::kCqeBufMore) != 0U;
    const std::uint32_t offset = incremental_ ? consumed_offsets_[bid] : 0U;
    if (bytes_used > buf_stride_ - offset || (has_more && !incremental_)) {
      return std::unexpected(UringErrorCode::kOverflow);
    }
    if (incremental_) {
      consumed_offsets_[bid] = offset + bytes_used;
    }
    kernel_done_[bid] = !has_more;
    ++active_leases_[bid];
    std::byte* slice_start = backing_base_ + (static_cast<std::size_t>(bid) * buf_stride_) + offset;
    return BufferLease(this, std::span<std::byte>(slice_start, bytes_used), bytes_used, bid, 1U, has_more);
  }

  [[nodiscard]] Result<BufferLease> AcquireBundleLease(std::int32_t cqe_res, std::uint32_t cqe_flags) noexcept {
    if (descriptors_ == nullptr || (cqe_flags & abi::kCqeBuffer) == 0U || cqe_res < 0 || incremental_ || buf_stride_ == 0U) {
      return std::unexpected(UringErrorCode::kInvalid);
    }
    const auto start_bid = static_cast<std::uint16_t>(cqe_flags >> abi::kCqeBufferShift);
    if (start_bid >= ring_entries_) {
      return std::unexpected(UringErrorCode::kInvalid);
    }
    const auto total_bytes = static_cast<std::uint32_t>(cqe_res);
    const std::uint32_t count = total_bytes == 0U ? 1U : stride_div_.div(total_bytes - 1U) + 1U;
    if (count > ring_entries_) {
      return std::unexpected(UringErrorCode::kOverflow);
    }
    const std::uint16_t start_slot = bid_to_slot_[static_cast<std::uint32_t>(start_bid) & mask_];
    const auto age = static_cast<std::uint16_t>(local_tail_ - start_slot);
    if (age >= 2U * ring_entries_ || age < count || SlotBidAt(start_slot, 0) != start_bid)
      return std::unexpected(UringErrorCode::kInvalid);
    if ((cqe_flags & abi::kCqeBufMore) != 0U) return std::unexpected(UringErrorCode::kInvalid);
    std::array<uarch::Bitmap64, kMaxIncrementalEntries / 64U> seen{};
    for (std::uint32_t i = 0; i < count; ++i) {
      const auto bid = SlotBidAt(start_slot, i);
      if (bid >= ring_entries_) return std::unexpected(UringErrorCode::kInvalid);
      const auto word = uarch::PowerOfTwo<6>::div(bid);
      const auto bit = static_cast<std::uint32_t>(uarch::PowerOfTwo<6>::rem(bid));
      if (kernel_done_[bid] || active_leases_[bid] != 0 || seen[word].test(bit)) return std::unexpected(UringErrorCode::kBusy);
      seen[word] = seen[word].set(bit);
    }
    for (std::uint32_t i = 0; i < count; ++i) {
      const auto bid = SlotBidAt(start_slot, i);
      kernel_done_[bid] = true;
      active_leases_[bid] = 1;
    }
    for (std::uint32_t i = 0U; i + 1U < count; ++i) {
      const std::uint16_t cur_bid = (i == 0U) ? start_bid : SlotBidAt(start_slot, i);
      const std::uint16_t next_bid = SlotBidAt(start_slot, i + 1U);
      next_bid_in_lease_[static_cast<std::uint32_t>(cur_bid) & mask_] = next_bid;
    }
    const std::uint32_t first_len = total_bytes < buf_stride_ ? total_bytes : buf_stride_;
    std::byte* first_ptr = backing_base_ + (static_cast<std::size_t>(start_bid) * buf_stride_);
    return BufferLease(this, std::span<std::byte>(first_ptr, first_len), total_bytes, start_bid,
                       static_cast<std::uint16_t>(count), false);
  }

  constexpr void RecycleFromLease(std::uint16_t start_bid, std::uint16_t start_slot, std::uint16_t count,
                                  bool has_more) noexcept {
    static_cast<void>(start_slot);
    static_cast<void>(has_more);
    if (count == 0U || descriptors_ == nullptr) return;
    std::uint16_t cur = start_bid;
    for (std::uint16_t i = 0U; i < count; ++i) {
      const auto next = next_bid_in_lease_[cur];
      if (active_leases_[cur] == 0) sys::Panic("buffer lease underflow");
      --active_leases_[cur];
      // A final CQE releases kernel ownership, but older slice leases still own their bytes.
      if (kernel_done_[cur] && active_leases_[cur] == 0) {
        consumed_offsets_[cur] = 0;
        kernel_done_[cur] = false;
        PublishBid(cur);
      }
      cur = next;
    }
    StoreSharedTail(local_tail_);
  }

  template <class Ring>
  [[nodiscard]] Result<abi::IoUringBufStatus> QueryStatus(Ring& ring) const noexcept {
    abi::IoUringBufStatus status{.buf_group = bgid_};
    auto res = ring.Register(abi::kRegisterPbufStatus, &status, 1U);
    if (!res) return std::unexpected(res.error());
    return status;
  }

  [[nodiscard]] Result<void> Unregister() noexcept {
    if (ActiveSliceCount() != 0U) return std::unexpected(UringErrorCode::kBusy);
    if (dup_ring_fd_.valid()) {
      const abi::IoUringBufReg reg{.bgid = bgid_};
      auto res = ToResult(sys::SysIoUringRegister(dup_ring_fd_.get(), abi::kUnregisterPbufRing, &reg, 1U));
      if (!res) return std::unexpected(res.error());
      descriptors_ = nullptr;
      if (auto closed = dup_ring_fd_.reset(); !closed) return closed;
    }
    descriptors_ = nullptr;
    backing_base_ = nullptr;
    ring_entries_ = 0;
    return mapped_ring_.reset();
  }

  // The duplicated descriptor pins the original ring even after descriptor reuse.
  template <class Ring>
  [[nodiscard]] Result<void> Unregister(Ring&) noexcept {
    return Unregister();
  }
};

constexpr std::uint16_t BufferLease::BufferIdAt(std::size_t index) const noexcept {
  if (storage_.owner == nullptr || index >= BufferCount()) {
    return 0U;
  }
  if (index == 0U) {
    return storage_.word.get<^^Spec::bid>();
  }
  return storage_.owner->LeaseBidAt(Bid(), static_cast<std::uint16_t>(index));
}

constexpr std::span<std::byte> BufferLease::SpanAt(std::size_t index) const noexcept {
  if (storage_.owner == nullptr || index >= BufferCount()) {
    return {};
  }
  if (index == 0U) {
    return storage_.first;
  }
  const std::uint32_t stride = storage_.owner->BufferStride();
  const std::uint32_t consumed_before = static_cast<std::uint32_t>(index) * stride;
  const std::uint32_t remaining = TotalBytes() > consumed_before ? (TotalBytes() - consumed_before) : 0U;
  const std::uint32_t len = remaining < stride ? remaining : stride;
  return storage_.owner->BufferSpan(storage_.owner->LeaseBidAt(Bid(), static_cast<std::uint16_t>(index)), len);
}

constexpr void BufferLease::Release() noexcept {
  if (storage_.owner != nullptr) {
    storage_.owner->RecycleFromLease(Bid(), 0U, BufferCount(), HasMore());
  }
  storage_ = {};
}

using BufferRing = ProvidedBufferRing;
}  // namespace uring::resources

namespace uring {
using resources::BufferLease;
using resources::ProvidedBufferRing;
}  // namespace uring
