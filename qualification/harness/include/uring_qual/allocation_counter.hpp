#pragma once
#include <cstdint>

namespace uring::qual {
/**
 * Heap allocations made by the whole process so far, including C code and operator new.
 * Calling this links a replacement for malloc into the program. mmap is not counted, and ThreadSanitizer
 * does not report aligned_alloc or posix_memalign, so a zero-allocation gate belongs in the release profile.
 */
[[nodiscard]] std::uint64_t AllocationCount() noexcept;

/** Counts the heap allocations made since construction. */
class AllocationWindow {
 public:
  [[nodiscard]] std::uint64_t Count() const noexcept { return AllocationCount() - start_; }

 private:
  std::uint64_t start_ = AllocationCount();
};
}  // namespace uring::qual
