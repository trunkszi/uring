#include <charconv>
#include <cstdio>
#include <optional>

#include "verify.hpp"

namespace uring::verify {
namespace {
constexpr std::uint64_t kDefaultIterations = 200'000;
constexpr int kDefaultCore = 2;
constexpr std::string_view kDefaultCpu = "o3-w8-rob448";

struct Options {
  Selection selection;
  std::uint64_t iterations = kDefaultIterations;
  int core = kDefaultCore;
  std::string_view cpu = kDefaultCpu;
};

void PrintUsage(std::FILE* stream) noexcept {
  std::fputs(
      "Usage: uring_verify pmu-gate  [--probe NAME]... [--iterations N] [--core N]\n"
      "       uring_verify gem5-gate [--probe NAME]... [--cpu PROFILE]\n"
      "       uring_verify gem5-gate --guest-probe NAME ITERATIONS\n"
      "       uring_verify <gate> --list | --help\n\n"
      "Without --probe a gate runs every probe. ITERATIONS is exactly ten decimal digits.\n"
      "PROFILE is o3-w8-rob448 (default) or o3-w6-rob320. gem5.opt comes from UARCH_GEM5_BIN or PATH.\n"
      "Exit codes: 0 passed, 1 gate failed, 2 invalid usage, 3 measurement unavailable on this host.\n",
      stream);
}

ExitCode UsageError(const char* reason, std::string_view argument) noexcept {
  std::fprintf(stderr, "uring_verify: %s: %.*s\n\n", reason, static_cast<int>(argument.size()), argument.data());
  PrintUsage(stderr);
  return ExitCode::kUsage;
}

template <class Integer>
std::optional<Integer> ParseInteger(std::string_view text) noexcept {
  Integer value{};
  const auto* end = text.data() + text.size();
  const auto parsed = std::from_chars(text.data(), end, value);
  if (text.empty() || parsed.ec != std::errc{} || parsed.ptr != end) return std::nullopt;
  return value;
}

ExitCode Run(std::span<char* const> arguments) noexcept {
  if (arguments.empty()) return UsageError("missing gate", "");
  const std::string_view gate = arguments.front();
  if (gate == "--help" || gate == "-h") {
    PrintUsage(stdout);
    return ExitCode::kPassed;
  }
  const bool pmu = gate == "pmu-gate";
  if (!pmu && gate != "gem5-gate") return UsageError("unknown gate", gate);

  Options options;
  for (std::size_t index = 1; index < arguments.size(); ++index) {
    const std::string_view name = arguments[index];
    if (name == "--help" || name == "-h") {
      PrintUsage(stdout);
      return ExitCode::kPassed;
    }
    if (name == "--list") {
      for (const auto& workload : Workloads())
        std::printf("%s%s%s\n", workload.probe.data(), workload.companion.empty() ? "" : " + ",
                    workload.companion.empty() ? "" : workload.companion.data());
      return ExitCode::kPassed;
    }
    if (!pmu && name == "--guest-probe") {
      if (arguments.size() != index + 3) return UsageError("expected NAME ITERATIONS after", name);
      return RunGuestProbe(arguments[index + 1], arguments[index + 2]);
    }
    const bool known = name == "--probe" || (pmu ? name == "--iterations" || name == "--core" : name == "--cpu");
    if (!known) return UsageError("unknown option", name);
    if (++index == arguments.size()) return UsageError("missing value for", name);
    const std::string_view value = arguments[index];
    if (name == "--probe") {
      const auto* workload = FindWorkload(value);
      if (workload == nullptr) return UsageError("unknown probe", value);
      options.selection.push_back(workload);
    } else if (name == "--cpu") {
      options.cpu = value;
    } else if (name == "--iterations") {
      const auto parsed = ParseInteger<std::uint64_t>(value);
      if (!parsed || *parsed == 0) return UsageError("iterations must be a positive integer", value);
      options.iterations = *parsed;
    } else {
      const auto parsed = ParseInteger<int>(value);
      if (!parsed || *parsed < 0) return UsageError("core must be a non-negative integer", value);
      options.core = *parsed;
    }
  }
  if (options.selection.empty())
    for (const auto& workload : Workloads()) options.selection.push_back(&workload);
  return pmu ? RunPmuGate(options.selection, options.iterations, options.core) : RunGem5Gate(options.selection, options.cpu);
}
}  // namespace
}  // namespace uring::verify

int main(int argc, char** argv) {
  const std::span<char* const> arguments{argv, static_cast<std::size_t>(argc)};
  return static_cast<int>(uring::verify::Run(arguments.empty() ? arguments : arguments.subspan(1)));
}
