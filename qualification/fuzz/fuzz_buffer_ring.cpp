// libFuzzer target: ProvidedBufferRing in-memory buffer selection, incremental BUF_MORE
// consumption, multi-buffer BUNDLE wraparound, and BufferLease address/non-overlap invariants.
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <span>
#include <uring/abi/uapi_io_uring.hpp>
#include <uring/resources/provided_buffer_ring.hpp>
#include <utility>
#include <vector>

namespace {

[[noreturn]] void Fail(const char* msg) noexcept {
  std::fprintf(stderr, "fuzz_buffer_ring invariant violated: %s\n", msg);
  std::abort();
}

struct ByteRange {
  std::uintptr_t lo{0};
  std::uintptr_t hi{0};
};

struct TrackedLease {
  uring::resources::BufferLease lease;
  std::vector<std::uint16_t> bids;
  std::vector<ByteRange> ranges;
};

void VerifySpanBounds(std::span<const std::byte> slice, const std::byte* base, std::size_t total) noexcept {
  const auto start = reinterpret_cast<std::uintptr_t>(slice.data());
  const auto lo = reinterpret_cast<std::uintptr_t>(base);
  const auto hi = lo + total;
  if (start < lo || start > hi || slice.size() > (hi - start)) Fail("leased span escaped backing buffer");
}

void VerifyDisjointFromActive(const std::vector<TrackedLease>& active, ByteRange candidate) noexcept {
  if (candidate.lo == candidate.hi) return;
  for (const auto& entry : active) {
    for (const auto& r : entry.ranges) {
      if (r.lo == r.hi) continue;
      if (candidate.lo < r.hi && r.lo < candidate.hi) Fail("live buffer leases overlap in backing memory");
    }
  }
}

void ReleaseTracked(TrackedLease& entry, std::array<std::uint32_t, 16>& ref_offset, std::array<std::uint16_t, 16>& ref_active,
                    std::array<bool, 16>& ref_kdone) noexcept {
  entry.lease.Release();
  for (const std::uint16_t bid : entry.bids) {
    if (ref_active[bid] == 0U) Fail("oracle active lease underflow");
    --ref_active[bid];
    if (ref_kdone[bid] && ref_active[bid] == 0U) {
      ref_offset[bid] = 0U;
      ref_kdone[bid] = false;
    }
  }
  entry.bids.clear();
  entry.ranges.clear();
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (data == nullptr || size < 4) return 0;

  const std::uint32_t entries = 1U << (1U + (data[0] & 3U));         // 2, 4, 8, 16
  const std::uint32_t stride = 1U << (4U + ((data[0] >> 2U) & 3U));  // 16, 32, 64, 128
  const bool incremental = (data[0] & 0x40U) != 0U;
  const std::uint16_t bgid = static_cast<std::uint16_t>(data[1] & 63U);

  std::array<uring::abi::IoUringBuf, 16> descriptors{};
  std::array<std::byte, 16U * 128U> backing{};
  const std::size_t backing_bytes = static_cast<std::size_t>(entries) * stride;

  auto ring_res = uring::resources::ProvidedBufferRing::CreateInMemory(
      std::span<uring::abi::IoUringBuf>(descriptors.data(), entries), std::span<std::byte>(backing.data(), backing_bytes),
      stride, bgid, incremental);
  if (!ring_res) Fail("valid CreateInMemory failed");
  auto ring = std::move(*ring_res);

  if (ring.SharedTail() != static_cast<std::uint16_t>(entries)) Fail("initial SharedTail mismatch");

  // Also exercise invalid CreateInMemory parameters with zero UB.
  static_cast<void>(uring::resources::ProvidedBufferRing::CreateInMemory(
      std::span<uring::abi::IoUringBuf>(descriptors.data(), 3), std::span<std::byte>(backing.data(), backing_bytes), stride,
      bgid, incremental));

  std::array<std::uint32_t, 16> ref_offset{};
  std::array<std::uint16_t, 16> ref_active{};
  std::array<bool, 16> ref_kdone{};

  std::vector<TrackedLease> leases;
  leases.reserve(32);

  // Compact 2-byte instruction encoding so short fuzzer inputs reach multi-slice incremental chains
  // and bundle wraparound while still exploring invalid bids, missing flags, and negative results.
  for (std::size_t pos = 2; pos + 2 <= size; pos += 2) {
    const std::uint8_t a = data[pos];
    const std::uint8_t b = data[pos + 1];
    const std::uint8_t op = a & 7U;

    if (op <= 3U) {  // AcquireLease (50% weight)
      const bool bad_bid = (b & 0x80U) != 0U && (a & 0x80U) != 0U;
      const std::uint16_t bid =
          bad_bid ? static_cast<std::uint16_t>(entries + (a & 1U)) : static_cast<std::uint16_t>((a >> 3U) & (entries - 1U));
      const bool neg_res = (b & 0xc0U) == 0xc0U;
      const std::int32_t res =
          neg_res ? -static_cast<std::int32_t>((b & 0x1fU) + 1U) : static_cast<std::int32_t>((b & 0x3fU) % (stride + 4U));
      std::uint32_t flags = static_cast<std::uint32_t>(bid) << uring::abi::kCqeBufferShift;
      if ((a & 0xc0U) != 0xc0U) flags |= uring::abi::kCqeBuffer;  // 75% valid flag, 25% missing-flag probe.
      if ((b & 0x40U) != 0U) flags |= uring::abi::kCqeBufMore;    // 50% BUF_MORE for incremental chaining.

      const bool has_buf = (flags & uring::abi::kCqeBuffer) != 0U;
      const bool has_more = (flags & uring::abi::kCqeBufMore) != 0U;
      const std::uint32_t exp_offset = (bid < entries && incremental) ? ref_offset[bid] : 0U;
      const bool exp_ok = has_buf && res >= 0 && bid < entries && !ref_kdone[bid] && (!has_more || incremental) &&
                          static_cast<std::uint32_t>(res) <= (stride - exp_offset);

      auto lease = ring.AcquireLease(res, flags);
      if (lease.has_value() != exp_ok) Fail("AcquireLease acceptance diverged from oracle");
      if (lease) {
        if (!lease->IsActive() || lease->BufferCount() != 1U || lease->Bid() != bid) Fail("AcquireLease metadata mismatch");
        const auto bytes = lease->Bytes();
        if (bytes.size() != static_cast<std::size_t>(res)) Fail("AcquireLease length mismatch");
        const std::byte* exp_ptr = backing.data() + static_cast<std::size_t>(bid) * stride + exp_offset;
        if (bytes.data() != exp_ptr) Fail("AcquireLease slice address diverged from bid + consumed offset");
        VerifySpanBounds(bytes, backing.data(), backing_bytes);
        const ByteRange range{reinterpret_cast<std::uintptr_t>(bytes.data()),
                              reinterpret_cast<std::uintptr_t>(bytes.data()) + bytes.size()};
        VerifyDisjointFromActive(leases, range);
        if (!bytes.empty()) std::memset(bytes.data(), static_cast<int>(pos & 0xffU), bytes.size());

        if (incremental) ref_offset[bid] = exp_offset + static_cast<std::uint32_t>(res);
        ref_kdone[bid] = !has_more;
        ++ref_active[bid];

        TrackedLease tracked{std::move(*lease), {bid}, {range}};
        if (leases.size() < 32U) {
          leases.push_back(std::move(tracked));
        } else {
          ReleaseTracked(tracked, ref_offset, ref_active, ref_kdone);
        }
      }
    } else if (op == 4U) {  // AcquireBundleLease
      const std::uint16_t start_bid = static_cast<std::uint16_t>((a >> 3U) % (entries + 1U));
      const std::int32_t res =
          (b & 0x80U) != 0U ? -1 : static_cast<std::int32_t>((static_cast<std::uint32_t>(b) * 7U) % (entries * stride + 16U));
      std::uint32_t flags = static_cast<std::uint32_t>(start_bid) << uring::abi::kCqeBufferShift;
      if ((a & 0x80U) == 0U) flags |= uring::abi::kCqeBuffer;
      if ((b & 0x40U) != 0U) flags |= uring::abi::kCqeBufMore;

      auto lease = ring.AcquireBundleLease(res, flags);
      if (lease) {
        if (incremental || res < 0 || (flags & uring::abi::kCqeBuffer) == 0U || (flags & uring::abi::kCqeBufMore) != 0U) {
          Fail("AcquireBundleLease accepted illegal state");
        }
        std::size_t sum = 0;
        std::vector<std::uint16_t> bids;
        std::vector<ByteRange> ranges;
        for (std::uint16_t k = 0; k < lease->BufferCount(); ++k) {
          const std::uint16_t piece_bid = lease->BufferIdAt(k);
          const auto piece = lease->SpanAt(k);
          const std::byte* exp_ptr = backing.data() + static_cast<std::size_t>(piece_bid) * stride;
          if (piece.data() != exp_ptr) Fail("bundle piece address diverged from bid base");
          VerifySpanBounds(piece, backing.data(), backing_bytes);
          const ByteRange range{reinterpret_cast<std::uintptr_t>(piece.data()),
                                reinterpret_cast<std::uintptr_t>(piece.data()) + piece.size()};
          VerifyDisjointFromActive(leases, range);
          if (!piece.empty()) std::memset(piece.data(), static_cast<int>((pos + k) & 0xffU), piece.size());
          bids.push_back(piece_bid);
          ranges.push_back(range);
          ref_kdone[piece_bid] = true;
          ++ref_active[piece_bid];
          sum += piece.size();
        }
        if (sum != lease->TotalBytes() || sum != static_cast<std::size_t>(res)) Fail("bundle span sum mismatch");
        TrackedLease tracked{std::move(*lease), std::move(bids), std::move(ranges)};
        if (leases.size() < 32U) {
          leases.push_back(std::move(tracked));
        } else {
          ReleaseTracked(tracked, ref_offset, ref_active, ref_kdone);
        }
      }
    } else if (op == 5U || op == 6U) {  // Release one active lease out of order
      if (!leases.empty()) {
        const std::size_t idx = b % leases.size();
        const std::uint16_t tail_before = ring.SharedTail();
        ReleaseTracked(leases[idx], ref_offset, ref_active, ref_kdone);
        leases.erase(leases.begin() + static_cast<std::ptrdiff_t>(idx));
        const std::uint16_t delta = static_cast<std::uint16_t>(ring.SharedTail() - tail_before);
        if (delta > entries) Fail("SharedTail jumped by more than ring_entries");
      }
    } else {  // Unregister check while active + BufferLease move assignment
      if (ring.ActiveSliceCount() != 0U) {
        auto unreg = ring.Unregister();
        if (unreg.has_value() || unreg.error() != uring::UringErrorCode::kBusy) {
          Fail("Unregister must fail kBusy with active leases");
        }
      }
      if (leases.size() >= 2U) {
        const std::size_t dst = b % leases.size();
        const std::size_t src = (dst + 1U) % leases.size();
        for (const std::uint16_t bid : leases[dst].bids) {
          if (ref_active[bid] == 0U) Fail("oracle active lease underflow on move-assign");
          --ref_active[bid];
          if (ref_kdone[bid] && ref_active[bid] == 0U) {
            ref_offset[bid] = 0U;
            ref_kdone[bid] = false;
          }
        }
        leases[dst].lease = std::move(leases[src].lease);
        leases[dst].bids = std::move(leases[src].bids);
        leases[dst].ranges = std::move(leases[src].ranges);
        leases.erase(leases.begin() + static_cast<std::ptrdiff_t>(src));
      }
    }
  }

  for (auto& entry : leases) ReleaseTracked(entry, ref_offset, ref_active, ref_kdone);
  leases.clear();
  if (ring.ActiveSliceCount() != 0U) Fail("ActiveSliceCount non-zero after releasing all leases");
  if (!ring.Unregister()) Fail("Unregister failed after releasing all leases");
  return 0;
}
