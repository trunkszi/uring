#include <atomic>
#include <bit>
#include <cerrno>
#include <cstddef>
#include <cstdlib>
#include <uarch/primitives.hpp>
#include <uring_qual/allocation_counter.hpp>
#include <uring_qual/sanitizer.hpp>

namespace {
constinit uarch::Isolated<std::atomic<std::uint64_t>> allocations{};

void CountAllocation() noexcept { allocations.value.fetch_add(1, std::memory_order_relaxed); }
}  // namespace

namespace uring::qual {
std::uint64_t AllocationCount() noexcept { return allocations.value.load(std::memory_order_relaxed); }
}  // namespace uring::qual

#if defined(__SANITIZE_THREAD__) || __has_feature(thread_sanitizer) || defined(__SANITIZE_ADDRESS__) || \
    __has_feature(address_sanitizer)
#include <sanitizer/allocator_interface.h>

namespace {
// The sanitizer runtime must keep its own malloc, so it reports allocations through hooks instead.
[[gnu::constructor]] void InstallHooks() noexcept {
  if (__sanitizer_install_malloc_and_free_hooks([](const volatile void*, std::size_t) { CountAllocation(); },
                                                [](const volatile void*) {}) == 0)
    std::abort();
}
}  // namespace
#else
extern "C" {
void* __libc_malloc(std::size_t) noexcept;
void* __libc_calloc(std::size_t, std::size_t) noexcept;
void* __libc_realloc(void*, std::size_t) noexcept;
void* __libc_memalign(std::size_t, std::size_t) noexcept;

void* malloc(std::size_t size) noexcept {
  CountAllocation();
  return __libc_malloc(size);
}
void* calloc(std::size_t count, std::size_t size) noexcept {
  CountAllocation();
  return __libc_calloc(count, size);
}
void* realloc(void* pointer, std::size_t size) noexcept {
  CountAllocation();
  return __libc_realloc(pointer, size);
}
void* memalign(std::size_t alignment, std::size_t size) noexcept {
  CountAllocation();
  return __libc_memalign(alignment, size);
}
void* aligned_alloc(std::size_t alignment, std::size_t size) noexcept { return memalign(alignment, size); }
int posix_memalign(void** out, std::size_t alignment, std::size_t size) noexcept {
  if (!std::has_single_bit(alignment) || alignment % sizeof(void*) != 0) return EINVAL;
  void* const pointer = memalign(alignment, size);
  if (pointer == nullptr) return ENOMEM;
  *out = pointer;
  return 0;
}
}
#endif
