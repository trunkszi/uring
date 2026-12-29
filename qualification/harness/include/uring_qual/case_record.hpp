#pragma once
#include <unistd.h>

#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cmath>
#include <concepts>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <system_error>
#include <uring_qual/latency_histogram.hpp>

namespace uring::qual {
enum class Engine : std::uint8_t { kUring, kLiburingC, kEpoll };
enum class CaseStatus : std::uint8_t { kPass, kFail, kNegCaught, kUnsupportedKernelFeature, kUnavailable, kSkippedSingleNuma };

[[nodiscard]] constexpr std::string_view Name(Engine engine) noexcept {
  switch (engine) {
    case Engine::kUring:
      return "uring";
    case Engine::kLiburingC:
      return "liburing-c";
    case Engine::kEpoll:
      return "epoll";
  }
  __builtin_trap();
}

[[nodiscard]] constexpr std::string_view Name(CaseStatus status) noexcept {
  switch (status) {
    case CaseStatus::kPass:
      return "PASS";
    case CaseStatus::kFail:
      return "FAIL";
    case CaseStatus::kNegCaught:
      return "NEG_CAUGHT";
    case CaseStatus::kUnsupportedKernelFeature:
      return "UNSUPPORTED_KERNEL_FEATURE";
    case CaseStatus::kUnavailable:
      return "UNAVAILABLE";
    case CaseStatus::kSkippedSingleNuma:
      return "SKIPPED_SINGLE_NUMA";
  }
  __builtin_trap();
}

/**
 * One JSON line describing a finished case. The Python runner adds the host, commit, command and mode
 * before the record enters the ledger.
 */
class CaseRecord {
 public:
  CaseRecord(std::string_view case_id, Engine engine, CaseStatus status, std::chrono::nanoseconds elapsed) {
    line_ = R"({"case_id":)";
    AppendQuoted(case_id);
    line_ += R"(,"engine":)";
    AppendQuoted(Name(engine));
    line_ += R"(,"status":)";
    AppendQuoted(Name(status));
    line_ += R"(,"elapsed_ms":)";
    AppendNumber(std::chrono::duration<double, std::milli>(elapsed).count());
    line_ += R"(,"metrics":{)";
    valid_ = valid_ && !case_id.empty() && elapsed.count() >= 0;
  }

  CaseRecord& Metric(std::string_view name, bool value) {
    AppendKey(name);
    line_ += value ? "true" : "false";
    return *this;
  }
  template <class Number>
    requires(std::integral<Number> || std::floating_point<Number>)
  CaseRecord& Metric(std::string_view name, Number value) {
    AppendKey(name);
    AppendNumber(value);
    return *this;
  }
  CaseRecord& Metric(std::string_view name, std::string_view value) {
    AppendKey(name);
    AppendQuoted(value);
    return *this;
  }
  // Without this overload a string literal would convert to bool.
  CaseRecord& Metric(std::string_view name, const char* value) { return Metric(name, std::string_view(value)); }

  CaseRecord& Latency(const LatencySummary& summary) {
    return Metric("samples", summary.samples)
        .Metric("p50_ns", summary.p50_ns)
        .Metric("p99_ns", summary.p99_ns)
        .Metric("p999_ns", summary.p999_ns)
        .Metric("p9999_ns", summary.p9999_ns)
        .Metric("max_ns", summary.max_ns);
  }

  /** The finished line, or invalid_argument after a repeated metric name, a non-finite number or an empty case. */
  [[nodiscard]] std::expected<std::string, std::errc> Serialize() const {
    if (!valid_) return std::unexpected(std::errc::invalid_argument);
    return line_ + "}}\n";
  }

  [[nodiscard]] std::expected<void, std::errc> WriteTo(int fd) const {
    const auto line = Serialize();
    if (!line) return std::unexpected(line.error());
    for (std::string_view rest = *line; !rest.empty();) {
      const auto written = ::write(fd, rest.data(), rest.size());
      if (written < 0 && errno == EINTR) continue;
      if (written < 0) return std::unexpected(static_cast<std::errc>(errno));
      rest.remove_prefix(static_cast<std::size_t>(written));
    }
    return {};
  }

 private:
  void AppendKey(std::string_view name) {
    std::string key;
    std::swap(key, line_);
    AppendQuoted(name);
    std::swap(key, line_);
    key += ':';
    // JSON readers keep the last of two equal keys, which would hide the first measurement.
    if (name.empty() || line_.contains('{' + key) || line_.contains(',' + key)) valid_ = false;
    if (!line_.ends_with('{')) line_ += ',';
    line_ += key;
  }
  template <class Number>
  void AppendNumber(Number value) {
    if constexpr (std::floating_point<Number>) {
      if (!std::isfinite(value)) valid_ = false;
    }
    std::array<char, 32> text;
    const auto [end, error] = std::to_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{}) valid_ = false;
    line_.append(text.data(), end);
  }
  void AppendQuoted(std::string_view text) {
    constexpr std::string_view kHex = "0123456789abcdef";
    line_ += '"';
    for (const char c : text) {
      const auto code = static_cast<unsigned char>(c);
      if (code < 0x20) {
        line_ += "\\u00";
        line_ += kHex[code >> 4];
        line_ += kHex[code & 15];
        continue;
      }
      if (c == '"' || c == '\\') line_ += '\\';
      line_ += c;
    }
    line_ += '"';
  }

  std::string line_;
  bool valid_ = true;
};
}  // namespace uring::qual
