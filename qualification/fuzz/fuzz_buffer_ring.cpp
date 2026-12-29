// libFuzzer target: ProvidedBufferRing in-memory buffer selection, incremental BUF_MORE
// consumption, multi-buffer BUNDLE wraparound, and BufferLease lifetime invariants.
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

void VerifySpanBounds(std::span<const std::byte> slice, const std::byte* base, std::size_t total) noexcept {
  if (slice.empty()) return;
  const auto start = reinterpret_cast<std::uintptr_t>(slice.data());
  const auto lo = reinterpret_cast<std::uintptr_t>(base);
  const auto hi = lo + total;
  if (start < lo || start > hi || slice.size() > (hi - start)) Fail("leased span escaped backing buffer");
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

  // Also test invalid CreateInMemory parameters with zero UB.
  static_cast<void>(uring::resources::ProvidedBufferRing::CreateInMemory(
      std::span<uring::abi::IoUringBuf>(descriptors.data(), 3), std::span<std::byte>(backing.data(), backing_bytes), stride,
      bgid, incremental));

  std::vector<uring::resources::BufferLease> leases;
  leases.reserve(32);

  for (std::size_t pos = 2; pos + 4 <= size; pos += 4) {
    const std::uint8_t op = data[pos] % 5U;
    const std::uint8_t a = data[pos + 1];
    const std::uint8_t b = data[pos + 2];
    const std::uint8_t c = data[pos + 3];

    if (op == 0 || op == 1) {  // AcquireLease
      const std::uint16_t bid = static_cast<std::uint16_t>(a % (entries + 2U));
      const std::int32_t res =
          ((b & 0x80U) != 0U) ? -static_cast<std::int32_t>(b & 0x7fU) : static_cast<std::int32_t>(b % (stride + 8U));
      std::uint32_t flags = static_cast<std::uint32_t>(bid) << uring::abi::kCqeBufferShift;
      if ((c & 1U) == 0U) flags |= uring::abi::kCqeBuffer;
      if ((c & 2U) != 0U) flags |= uring::abi::kCqeBufMore;

      auto lease = ring.AcquireLease(res, flags);
      if (lease) {
        if (res < 0 || (flags & uring::abi::kCqeBuffer) == 0U || bid >= entries) Fail("AcquireLease accepted invalid CQE");
        if (!lease->IsActive() || lease->BufferCount() != 1U || lease->Bid() != bid) Fail("AcquireLease metadata mismatch");
        const auto bytes = lease->Bytes();
        if (bytes.size() != static_cast<std::size_t>(res)) Fail("AcquireLease length mismatch");
        VerifySpanBounds(bytes, backing.data(), backing_bytes);
        if (!bytes.empty()) std::memset(bytes.data(), static_cast<int>(pos & 0xffU), bytes.size());
        if (leases.size() < 32U) {
          leases.push_back(std::move(*lease));
        } else {
          lease->Release();
        }
      }
    } else if (op == 2) {  // AcquireBundleLease
      const std::uint16_t start_bid = static_cast<std::uint16_t>(a % (entries + 2U));
      const std::int32_t res =
          ((b & 0x80U) != 0U) ? -1 : static_cast<std::int32_t>((static_cast<std::uint32_t>(b) * 7U) % (entries * stride + 16U));
      std::uint32_t flags = static_cast<std::uint32_t>(start_bid) << uring::abi::kCqeBufferShift;
      if ((c & 1U) == 0U) flags |= uring::abi::kCqeBuffer;
      if ((c & 2U) != 0U) flags |= uring::abi::kCqeBufMore;

      auto lease = ring.AcquireBundleLease(res, flags);
      if (lease) {
        if (incremental || res < 0 || (flags & uring::abi::kCqeBuffer) == 0U || (flags & uring::abi::kCqeBufMore) != 0U) {
          Fail("AcquireBundleLease accepted illegal state");
        }
        std::size_t sum = 0;
        for (std::uint16_t k = 0; k < lease->BufferCount(); ++k) {
          const auto piece = lease->SpanAt(k);
          VerifySpanBounds(piece, backing.data(), backing_bytes);
          if (!piece.empty()) std::memset(piece.data(), static_cast<int>((pos + k) & 0xffU), piece.size());
          sum += piece.size();
        }
        if (sum != lease->TotalBytes() || sum != static_cast<std::size_t>(res)) Fail("bundle span sum mismatch");
        if (leases.size() < 32U) {
          leases.push_back(std::move(*lease));
        } else {
          lease->Release();
        }
      }
    } else if (op == 3) {  // Release one active lease out of order
      if (!leases.empty()) {
        const std::size_t idx = a % leases.size();
        const std::uint16_t tail_before = ring.SharedTail();
        leases[idx].Release();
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
        const std::size_t dst = a % leases.size();
        const std::size_t src = (dst + 1U) % leases.size();
        leases[dst] = std::move(leases[src]);
        leases.erase(leases.begin() + static_cast<std::ptrdiff_t>(src));
      }
    }
  }

  leases.clear();
  if (ring.ActiveSliceCount() != 0U) Fail("ActiveSliceCount non-zero after releasing all leases");
  if (!ring.Unregister()) Fail("Unregister failed after releasing all leases");
  return 0;
}
