#pragma once
#include <nmmintrin.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <span>
#include <uarch/primitives.hpp>

namespace uring::qual {
/** CRC-32C of data. Pass an earlier result as seed to continue across split buffers. */
[[nodiscard, gnu::target("sse4.2")]] inline std::uint32_t Crc32c(std::span<const std::byte> data,
                                                                 std::uint32_t seed = 0) noexcept {
  std::uint64_t state = static_cast<std::uint32_t>(~seed);
  while (data.size() >= sizeof(std::uint64_t)) {
    std::uint64_t word;
    std::memcpy(&word, data.data(), sizeof(word));
    state = _mm_crc32_u64(state, word);
    data = data.subspan(sizeof(word));
  }
  auto tail = static_cast<std::uint32_t>(state);
  for (const auto byte : data) tail = _mm_crc32_u8(tail, std::to_integer<std::uint8_t>(byte));
  return ~tail;
}

struct FrameHeader {
  std::uint64_t seq;
  std::uint32_t payload_bytes;
  std::uint32_t crc32c;  // Covers the fields above and the payload.
};
static_assert(uarch::NoPadding<FrameHeader> && uarch::RegisterPassable<FrameHeader> && sizeof(FrameHeader) == 16);

enum class FrameError : std::uint8_t { kNoSpace, kTruncated, kLengthMismatch, kChecksumMismatch };

struct Frame {
  std::uint64_t seq;
  std::span<const std::byte> payload;
};

namespace detail {
[[nodiscard]] inline std::uint32_t FrameChecksum(const FrameHeader& header, std::span<const std::byte> payload) noexcept {
  return Crc32c(payload, Crc32c(std::as_bytes(std::span(&header, 1)).first(offsetof(FrameHeader, crc32c))));
}
}  // namespace detail

/** Writes one frame to the front of out and returns its size in bytes. The payload may already lie in out. */
[[nodiscard]] inline std::expected<std::size_t, FrameError> EncodeFrame(std::span<std::byte> out, std::uint64_t seq,
                                                                        std::span<const std::byte> payload) noexcept {
  if (out.size() < sizeof(FrameHeader) || payload.size() > out.size() - sizeof(FrameHeader) || payload.size() > UINT32_MAX)
    return std::unexpected(FrameError::kNoSpace);
  FrameHeader header{seq, static_cast<std::uint32_t>(payload.size()), 0};
  header.crc32c = detail::FrameChecksum(header, payload);
  if (!payload.empty()) std::memmove(out.data() + sizeof(header), payload.data(), payload.size());
  std::memcpy(out.data(), &header, sizeof(header));
  return sizeof(header) + payload.size();
}

/** Validates bytes that hold exactly one frame. The payload aliases bytes. */
[[nodiscard]] inline std::expected<Frame, FrameError> DecodeFrame(std::span<const std::byte> bytes) noexcept {
  if (bytes.size() < sizeof(FrameHeader)) return std::unexpected(FrameError::kTruncated);
  FrameHeader header;
  std::memcpy(&header, bytes.data(), sizeof(header));
  const auto payload = bytes.subspan(sizeof(header));
  if (header.payload_bytes != payload.size()) return std::unexpected(FrameError::kLengthMismatch);
  if (header.crc32c != detail::FrameChecksum(header, payload)) return std::unexpected(FrameError::kChecksumMismatch);
  return Frame{header.seq, payload};
}

enum class SequenceVerdict : std::uint8_t { kInOrder, kGap, kReplay };

/** Checks that one stream delivers 0, 1, 2, ... without loss, duplication or reordering. */
class SequenceChecker {
 public:
  /** After a gap the stream resumes from seq, so one loss is reported once. */
  [[nodiscard]] SequenceVerdict Observe(std::uint64_t seq) noexcept {
    if (seq < next_) return SequenceVerdict::kReplay;
    const auto verdict = seq == next_ ? SequenceVerdict::kInOrder : SequenceVerdict::kGap;
    next_ = seq + 1;
    return verdict;
  }
  [[nodiscard]] std::uint64_t Next() const noexcept { return next_; }

 private:
  std::uint64_t next_ = 0;
};
}  // namespace uring::qual
