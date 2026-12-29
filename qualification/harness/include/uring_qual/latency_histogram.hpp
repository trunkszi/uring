#pragma once
#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>

namespace uring::qual {
struct LatencySummary {
  std::uint64_t samples, p50_ns, p99_ns, p999_ns, p9999_ns, max_ns;
};

namespace detail {
struct LogLinearBuckets {
  static constexpr unsigned kSubBucketBits = 11;
  static constexpr std::size_t kHalf = std::size_t{1} << (kSubBucketBits - 1);
  static constexpr std::size_t kCount = (64 - kSubBucketBits + 2) * kHalf;

  [[nodiscard]] static constexpr std::size_t Of(std::uint64_t ns) noexcept {
    const auto width = static_cast<unsigned>(std::bit_width(ns));
    const auto shift = width > kSubBucketBits ? width - kSubBucketBits : 0U;
    return shift * kHalf + static_cast<std::size_t>(ns >> shift);
  }
  [[nodiscard]] static constexpr std::uint64_t UpperBound(std::size_t bucket) noexcept {
    if (bucket < 2 * kHalf) return bucket;
    const auto shift = bucket / kHalf - 1;
    // The last bucket wraps to zero before the subtraction, which yields UINT64_MAX as intended.
    return (static_cast<std::uint64_t>(bucket - shift * kHalf + 1) << shift) - 1;
  }
};
static_assert(LogLinearBuckets::Of(UINT64_MAX) == LogLinearBuckets::kCount - 1);
static_assert(LogLinearBuckets::UpperBound(LogLinearBuckets::kCount - 1) == UINT64_MAX);
static_assert(LogLinearBuckets::Of(2047) == 2047 && LogLinearBuckets::Of(2048) == 2048 && LogLinearBuckets::Of(2049) == 2048);
static_assert(LogLinearBuckets::UpperBound(2048) == 2049);
}  // namespace detail

/**
 * Log-linear histogram over the whole 64-bit range. Values below 2048 are exact. Above that a reported
 * percentile is the upper bound of its bucket and exceeds the true value by less than one part in 1024.
 * The object is about 440 KiB and never allocates, so prefer static storage to a small thread stack.
 */
class LatencyHistogram {
 public:
  void Record(std::uint64_t ns) noexcept {
    ++counts_[Buckets::Of(ns)];
    ++samples_;
    max_ = std::max(max_, ns);
  }

  void Merge(const LatencyHistogram& other) noexcept {
    for (std::size_t i = 0; i < counts_.size(); ++i) counts_[i] += other.counts_[i];
    samples_ += other.samples_;
    max_ = std::max(max_, other.max_);
  }

  /** Nearest-rank percentiles. All fields are zero without samples. */
  [[nodiscard]] LatencySummary Summarize() const noexcept {
    return {samples_, AtPerMyriad(5000), AtPerMyriad(9900), AtPerMyriad(9990), AtPerMyriad(9999), max_};
  }

 private:
  using Buckets = detail::LogLinearBuckets;

  [[nodiscard]] std::uint64_t AtPerMyriad(std::uint64_t per_myriad) const noexcept {
    const auto rank = samples_ / 10000 * per_myriad + (samples_ % 10000 * per_myriad + 9999) / 10000;
    std::uint64_t seen = 0;
    for (std::size_t i = 0; i < counts_.size() && rank != 0; ++i) {
      seen += counts_[i];
      if (seen >= rank) return std::min(Buckets::UpperBound(i), max_);
    }
    return max_;
  }

  std::array<std::uint64_t, Buckets::kCount> counts_{};
  std::uint64_t samples_ = 0, max_ = 0;
};
}  // namespace uring::qual
