#pragma once
#include <fcntl.h>

#include <string>
#include <uring/uring.hpp>
#include <utility>

#include "failure.hpp"

namespace uring::qual::paced {
/** A file without a name, so the kernel frees its blocks however the process ends. */
class ScratchFile {
 public:
  [[nodiscard]] static Outcome<ScratchFile> Create(const std::string& directory) {
    auto fd = sys::UniqueFd::Adopt(::open(directory.c_str(), O_TMPFILE | O_RDWR | O_CLOEXEC, 0600));
    if (!fd) return FailErrno("create a scratch file");
    return ScratchFile(*std::move(fd));
  }

  [[nodiscard]] int Fd() const noexcept { return fd_.get(); }
  /** Opens the same file again, with other flags, while this value lives. */
  [[nodiscard]] const char* Path() const noexcept { return path_.c_str(); }

 private:
  explicit ScratchFile(sys::UniqueFd fd) : fd_(std::move(fd)), path_("/proc/self/fd/" + std::to_string(fd_.get())) {}

  sys::UniqueFd fd_;
  std::string path_;
};
}  // namespace uring::qual::paced
