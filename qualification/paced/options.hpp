#pragma once
#include <charconv>
#include <chrono>
#include <string_view>
#include <system_error>

/** Values of command line options. Each function returns whether the whole text was valid. */
namespace uring::qual::paced {
template <class Number>
[[nodiscard]] bool Parse(const char* text, Number& out) {
  const std::string_view view(text);
  const auto [end, error] = std::from_chars(view.data(), view.data() + view.size(), out);
  return error == std::errc{} && end == view.data() + view.size();
}
/** Reads seconds, with a fraction if needed. */
[[nodiscard]] inline bool Parse(const char* text, std::chrono::nanoseconds& out) {
  double seconds = 0;
  if (!Parse(text, seconds) || !(seconds >= 0 && seconds <= 7 * 86'400)) return false;
  out = std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::duration<double>(seconds));
  return true;
}
}  // namespace uring::qual::paced
