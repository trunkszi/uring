#pragma once
#include <cstddef>
#include <cstdint>

/** Sizes and modes that the uring and the C liburing engine must share to be comparable. */
namespace uring::qual::paced {
enum class RingMode : std::uint8_t { kEventDriven, kSqPoll, kIoPoll };

/** Operations an asynchronous engine keeps in flight. Later ones wait, and their wait is measured. */
inline constexpr unsigned kDepth = 64;
inline constexpr unsigned kRingEntries = 2 * kDepth;
/** Longer than any pause of a run, so that the submission thread never sleeps. */
inline constexpr unsigned kSqThreadIdleMs = 600'000;

inline constexpr std::uint16_t kReceiveGroup = 1;
inline constexpr std::uint16_t kReceiveBuffers = 256;
inline constexpr std::uint32_t kReceiveBytes = 2048;
inline constexpr std::uint16_t kSendBuffers = 16;
inline constexpr std::uint32_t kSendBytes = 16 * 1024;
}  // namespace uring::qual::paced
