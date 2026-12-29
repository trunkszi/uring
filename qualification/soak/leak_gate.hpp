#pragma once
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <thread>
#include <uring/uring.hpp>
#include <uring_qual/proc_snapshot.hpp>
#include <utility>

#include "../paced/companion.hpp"
#include "../paced/failure.hpp"

/** Compares the process after each teardown with its state before the first one. */
namespace uring::qual::soak {
/** Growth of what the kernel counts exactly. */
struct HeldResources {
  std::int64_t fds = 0, ring_fds = 0, maps = 0, ring_maps = 0, locked_kib = 0, pinned_kib = 0;
  friend bool operator==(const HeldResources&, const HeldResources&) = default;
};

struct Growth {
  HeldResources held;
  std::int64_t rss_kib;
};

/** Judges every cycle against one starting point, so that a slow leak adds up. */
class LeakGate {
 public:
  /** Call it once the first sessions have filled the caches of the allocator. */
  LeakGate() {
    // Rings closed just before would otherwise count as part of the starting point.
    std::this_thread::sleep_for(kSettle / 4);
    start_ = Capture();
  }

  /**
   * Growth since the start. The kernel frees a closed ring from a work queue, so this waits a moment for the
   * expected state and otherwise returns the last one seen.
   */
  [[nodiscard]] Growth Settle(const HeldResources& expected) const {
    const auto deadline = std::chrono::steady_clock::now() + kSettle;
    while (true) {
      const auto growth = Compare(Capture());
      if (growth.held == expected || std::chrono::steady_clock::now() >= deadline) return growth;
      std::this_thread::sleep_for(kRetry);
    }
  }

  /** Describes the leak, or returns nothing for a clean process. */
  [[nodiscard]] static std::optional<std::string> Leaks(const Growth& growth) {
    if (growth.held == HeldResources{} && growth.rss_kib <= kResidentAllowanceKib) return std::nullopt;
    const auto& held = growth.held;
    return std::format(
        "leaked fds {:+} (rings {:+}), mappings {:+} (rings {:+}), locked {:+} KiB, pinned {:+} KiB, resident {:+} KiB",
        held.fds, held.ring_fds, held.maps, held.ring_maps, held.locked_kib, held.pinned_kib, growth.rss_kib);
  }

  [[nodiscard]] std::uint64_t StartRssKib() const noexcept { return start_.rss_kib; }

 private:
  static constexpr std::chrono::milliseconds kSettle{1000};
  static constexpr std::chrono::milliseconds kRetry{5};
  // Resident pages depend on what the allocator keeps and on reclaim, unlike the other counts.
  static constexpr std::int64_t kResidentAllowanceKib = 8 * 1024;

  [[nodiscard]] static ProcSnapshot Capture() {
    const auto snapshot = CaptureProcSnapshot();
    if (!snapshot) paced::Die({"read /proc/self", static_cast<int>(snapshot.error())});
    return *snapshot;
  }
  [[nodiscard]] Growth Compare(const ProcSnapshot& now) const noexcept {
    const auto grown = [](std::uint64_t after, std::uint64_t before) noexcept {
      return static_cast<std::int64_t>(after - before);
    };
    return {.held = {.fds = grown(now.fds, start_.fds),
                     .ring_fds = grown(now.ring_fds, start_.ring_fds),
                     .maps = grown(now.maps, start_.maps),
                     .ring_maps = grown(now.ring_maps, start_.ring_maps),
                     .locked_kib = grown(now.locked_kib, start_.locked_kib),
                     .pinned_kib = grown(now.pinned_kib, start_.pinned_kib)},
            .rss_kib = grown(now.rss_kib, start_.rss_kib)};
  }

  ProcSnapshot start_{};
};

/** A defect committed once per cycle to prove that LeakGate notices it. */
enum class Leak : std::uint8_t { kNone, kRingFd, kRingMapping };

/** Creates a small ring and keeps its descriptor or a mapping of it forever. */
inline void Commit(Leak leak) {
  if (leak == Leak::kNone) return;
  abi::IoUringParams params{};
  auto ring = sys::UniqueFd::Adopt(static_cast<int>(::syscall(__NR_io_uring_setup, 4, &params)));
  if (!ring) paced::Die({"set up a ring to leak", errno});
  if (leak == Leak::kRingFd) {
    static_cast<void>(ring->release());
    return;
  }
  // The mapping keeps the ring alive after its descriptor is closed.
  if (::mmap(nullptr, 4096, PROT_READ, MAP_SHARED, ring->get(), 0) == MAP_FAILED) paced::Die({"map a ring to leak", errno});
}

/** What the gate has to find after committing leak in each of cycles cycles. */
[[nodiscard]] constexpr HeldResources ExpectedGrowth(Leak leak, std::int64_t cycles) noexcept {
  switch (leak) {
    case Leak::kNone:
      return {};
    case Leak::kRingFd:
      return {.fds = cycles, .ring_fds = cycles};
    case Leak::kRingMapping:
      return {.maps = cycles, .ring_maps = cycles};
  }
  std::unreachable();
}
}  // namespace uring::qual::soak
