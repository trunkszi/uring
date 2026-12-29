#pragma once
#include <cerrno>
#include <expected>
#include <string>
#include <uring/uring.hpp>

namespace uring::qual::paced {
/** What went wrong while doing what. The error is an errno or a UringErrorCode, which share their numbers. */
struct Failure {
  const char* action;
  int error;

  [[nodiscard]] std::string Describe() const { return std::string(action) + ": " + UringCategory().message(error); }
};

template <class T>
using Outcome = std::expected<T, Failure>;

[[nodiscard]] inline std::unexpected<Failure> Fail(const char* action, int error) noexcept {
  return std::unexpected(Failure{action, error});
}
[[nodiscard]] inline std::unexpected<Failure> Fail(const char* action, UringErrorCode error) noexcept {
  return Fail(action, static_cast<int>(error));
}
/** For a libc call that has just failed. */
[[nodiscard]] inline std::unexpected<Failure> FailErrno(const char* action) noexcept { return Fail(action, errno); }
}  // namespace uring::qual::paced
