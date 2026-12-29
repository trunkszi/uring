#pragma once
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <format>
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
  std::int64_t fds = 0, ring_fds = 0, maps = 0, ring_maps = 0, mapped_kib = 0, locked_kib = 0, pinned_kib = 0;
  friend bool operator==(const HeldResources&, const HeldResources&) = default;
};

struct Growth {
  HeldResources held;
  std::int64_t rss_kib;
};

/** A defect committed once per cycle to prove that LeakGate notices it. */
enum class Leak : std::uint8_t { kNone, kRingFd, kRingMapping, kAnonymousMapping };

inline constexpr std::int64_t kLeakedRingKib = 4;
inline constexpr std::int64_t kLeakedAnonymousKib = 512;

/** Leaks one ring descriptor, one mapping of a ring, or one mapping without a file. */
inline void Commit(Leak leak) {
  if (leak == Leak::kNone) return;
  if (leak == Leak::kAnonymousMapping) {
    // Its pages stay untouched, so only the mapped size can reveal it.
    if (::mmap(nullptr, kLeakedAnonymousKib * 1024, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED)
      paced::Die({"map memory to leak", errno});
    return;
  }
  abi::IoUringParams params{};
  auto ring = sys::UniqueFd::Adopt(static_cast<int>(::syscall(__NR_io_uring_setup, 4, &params)));
  if (!ring) paced::Die({"set up a ring to leak", errno});
  if (leak == Leak::kRingFd) {
    static_cast<void>(ring->release());
    return;
  }
  // The mapping keeps the ring alive after its descriptor is closed.
  if (::mmap(nullptr, kLeakedRingKib * 1024, PROT_READ, MAP_SHARED, ring->get(), 0) == MAP_FAILED)
    paced::Die({"map a ring to leak", errno});
}

/** Whether held is exactly what committing leak in each of cycles cycles leaves behind. */
[[nodiscard]] constexpr bool Explains(Leak leak, std::int64_t cycles, const HeldResources& held) noexcept {
  switch (leak) {
    case Leak::kNone:
      return held == HeldResources{};
    case Leak::kRingFd:
      return held == HeldResources{.fds = cycles, .ring_fds = cycles};
    case Leak::kRingMapping:
      return held == HeldResources{.maps = cycles, .ring_maps = cycles, .mapped_kib = cycles * kLeakedRingKib};
    case Leak::kAnonymousMapping:
      // The kernel merges neighbours, so their number depends on the address layout.
      return held == HeldResources{.maps = held.maps, .mapped_kib = cycles * kLeakedAnonymousKib};
  }
  std::unreachable();
}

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
   * state that leak explains and otherwise returns the last one seen.
   */
  [[nodiscard]] Growth Settle(Leak leak, std::int64_t cycles) const {
    const auto deadline = std::chrono::steady_clock::now() + kSettle;
    while (true) {
      const auto growth = Compare(Capture());
      if (Explains(leak, cycles, growth.held) || std::chrono::steady_clock::now() >= deadline) return growth;
      std::this_thread::sleep_for(kRetry);
    }
  }

  /** Must not allocate: a block left on top of the heap between two cycles would keep the heap from shrinking. */
  [[nodiscard]] static bool Leaks(const Growth& growth) noexcept {
    return growth.held != HeldResources{} || growth.rss_kib > kResidentAllowanceKib;
  }

  [[nodiscard]] static std::string Describe(const Growth& growth) {
    const auto& held = growth.held;
    return std::format(
        "grew by fds {:+} (rings {:+}), mappings {:+} (rings {:+}) of {:+} KiB, locked {:+} KiB, pinned {:+} KiB, RSS {:+} KiB",
        held.fds, held.ring_fds, held.maps, held.ring_maps, held.mapped_kib, held.locked_kib, held.pinned_kib, growth.rss_kib);
  }

  [[nodiscard]] std::uint64_t StartRssKib() const noexcept { return start_.process.rss_kib; }

 private:
  static constexpr std::chrono::milliseconds kSettle{1000};
  static constexpr std::chrono::milliseconds kRetry{5};
  // New memory shows in the mapped size, which has no allowance. This one is for the file mappings of the program: they
  // span less than 5 MiB, and the kernel drops and reads back their pages at any time.
  static constexpr std::int64_t kResidentAllowanceKib = 5 * 1024;

  struct State {
    ProcSnapshot process;
    std::uint64_t mapped_kib;
  };

  /** Address space of the process, which counts pages that were never touched. */
  [[nodiscard]] static std::uint64_t MappedKib() {
    const auto file = sys::UniqueFd::Adopt(::open("/proc/self/statm", O_RDONLY | O_CLOEXEC));
    if (!file) paced::Die({"open /proc/self/statm", errno});
    std::array<char, 128> text;
    const auto got = ::read(file->get(), text.data(), text.size());
    if (got <= 0) paced::Die({"read /proc/self/statm", got < 0 ? errno : ENODATA});
    std::uint64_t pages = 0;
    if (std::from_chars(text.data(), text.data() + got, pages).ec != std::errc{} || pages == 0)
      paced::Die({"parse /proc/self/statm", EBADMSG});
    return pages * static_cast<std::uint64_t>(::sysconf(_SC_PAGESIZE)) / 1024;
  }
  [[nodiscard]] static State Capture() {
    const auto snapshot = CaptureProcSnapshot();
    if (!snapshot) paced::Die({"read /proc/self", static_cast<int>(snapshot.error())});
    return {*snapshot, MappedKib()};
  }
  [[nodiscard]] Growth Compare(const State& now) const noexcept {
    const auto grown = [&](std::uint64_t ProcSnapshot::* count) noexcept {
      return static_cast<std::int64_t>(now.process.*count - start_.process.*count);
    };
    return {.held = {.fds = grown(&ProcSnapshot::fds),
                     .ring_fds = grown(&ProcSnapshot::ring_fds),
                     .maps = grown(&ProcSnapshot::maps),
                     .ring_maps = grown(&ProcSnapshot::ring_maps),
                     .mapped_kib = static_cast<std::int64_t>(now.mapped_kib - start_.mapped_kib),
                     .locked_kib = grown(&ProcSnapshot::locked_kib),
                     .pinned_kib = grown(&ProcSnapshot::pinned_kib)},
            .rss_kib = grown(&ProcSnapshot::rss_kib)};
  }

  State start_{};
};
}  // namespace uring::qual::soak
