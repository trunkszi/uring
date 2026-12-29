#pragma once
#include <dlfcn.h>

#include <cstdint>
#include <cstdlib>
#include <expected>
#include <string_view>
#include <utility>

namespace uring::qual {
enum class SyscallWindowError : std::uint8_t { kNotPreloaded, kNoCountFile };

/**
 * Limits the system call counts of the preloaded uring_fault_inject library to the lifetime of this object.
 * The library writes its totals to QUAL_SYSCALL_COUNT_FILE when the process exits, so a run has one window.
 * Every counted call costs a signal delivery, so measure latency in a separate run.
 */
class SyscallWindow {
 public:
  /** Clears the counts and starts counting. Fails if no call would be counted, so that never reads as zero calls. */
  [[nodiscard]] static std::expected<SyscallWindow, SyscallWindowError> Open() noexcept {
    const auto set_window = reinterpret_cast<SetWindow>(::dlsym(RTLD_DEFAULT, "qual_interposer_set_window"));
    const auto reset_counts = reinterpret_cast<ResetCounts>(::dlsym(RTLD_DEFAULT, "qual_interposer_reset_counts"));
    if (set_window == nullptr || reset_counts == nullptr) return std::unexpected(SyscallWindowError::kNotPreloaded);
    const char* const path = std::getenv("QUAL_SYSCALL_COUNT_FILE");
    if (path == nullptr || std::string_view(path).empty()) return std::unexpected(SyscallWindowError::kNoCountFile);
    set_window(0);
    reset_counts();
    set_window(1);
    return SyscallWindow(set_window);
  }
  SyscallWindow(SyscallWindow&& other) noexcept : set_window_(std::exchange(other.set_window_, nullptr)) {}
  SyscallWindow& operator=(SyscallWindow&&) = delete ("a run has one window");
  ~SyscallWindow() noexcept {
    if (set_window_ != nullptr) set_window_(0);
  }

 private:
  using SetWindow = void (*)(int);
  using ResetCounts = void (*)();
  explicit SyscallWindow(SetWindow set_window) noexcept : set_window_(set_window) {}

  SetWindow set_window_;
};
}  // namespace uring::qual
