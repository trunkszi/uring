#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <optional>
#include <string>

#include "verify.hpp"

extern char** environ;

namespace uring::verify {
namespace {
struct Point {
  std::uint64_t iterations;
  const char* text;
};
// Fixed-width arguments keep the guest's stack layout and parsing work identical at every point.
constexpr std::array kPoints{Point{512, "0000000512"}, Point{2560, "0000002560"}, Point{4608, "0000004608"}};
constexpr std::size_t kIterationDigits = 10;
constexpr double kMaximumSlopeDrift = 0.05;
constexpr double kMaximumBranchMissesPerOp = 0.005;
constexpr double kMaximumSlotSum = 1.05;

struct Profile {
  std::string_view name;
  double slot_width;
};
constexpr std::array kProfiles{Profile{"o3-w8-rob448", 8}, Profile{"o3-w6-rob320", 6}};

enum Counter : std::size_t { kCycles, kOps, kRenamed, kRenameIdle, kRenameSquash, kBranchMisses, kOrderViolations, kCounters };
using Counts = std::array<double, kCounters>;
// gem5 releases renamed several statistics; the first present alias wins.
constexpr std::array<std::array<std::string_view, 2>, kCounters> kStatNames{{
    {"system.cpu.numCycles", ""},
    {"system.cpu.commitStats0.numOps", "system.cpu.commit.opsCommitted::total"},
    {"system.cpu.rename.renamedInsts", ""},
    {"system.cpu.rename.idleCycles", "system.cpu.rename.status::Idle"},
    {"system.cpu.rename.squashCycles", "system.cpu.rename.status::Squashing"},
    {"system.cpu.commit.branchMispredicts", ""},
    {"system.cpu.iew.memOrderViolationEvents", ""},
}};

std::optional<std::string> ReadFile(const std::filesystem::path& path) noexcept {
  auto* file = std::fopen(path.c_str(), "re");
  if (file == nullptr) return std::nullopt;
  std::string text;
  std::array<char, 16384> buffer;
  std::size_t count = 0;
  while ((count = std::fread(buffer.data(), 1, buffer.size(), file)) != 0) text.append(buffer.data(), count);
  const bool complete = std::ferror(file) == 0;
  std::fclose(file);
  return complete ? std::optional{std::move(text)} : std::nullopt;
}

std::optional<double> FindStat(std::string_view stats, std::string_view name) noexcept {
  if (name.empty()) return std::nullopt;
  for (std::size_t at = stats.find(name); at != std::string_view::npos; at = stats.find(name, at + 1)) {
    const auto after = at + name.size();
    if ((at != 0 && stats[at - 1] != '\n') || after >= stats.size() || stats[after] != ' ') continue;
    const auto start = stats.find_first_not_of(' ', after);
    if (start == std::string_view::npos) return std::nullopt;
    double value = 0;
    const auto parsed = std::from_chars(stats.data() + start, stats.data() + stats.size(), value);
    if (parsed.ec != std::errc{} || !std::isfinite(value) || value < 0) return std::nullopt;
    return value;
  }
  return std::nullopt;
}

std::optional<Counts> ParseStats(std::string_view stats, std::string_view probe) noexcept {
  Counts counts{};
  for (std::size_t index = 0; index < kCounters; ++index) {
    auto value = FindStat(stats, kStatNames[index][0]);
    if (!value) value = FindStat(stats, kStatNames[index][1]);
    if (!value) {
      std::fprintf(stderr, "gem5-gate: %s: missing statistic %s\n", probe.data(), kStatNames[index][0].data());
      return std::nullopt;
    }
    counts[index] = *value;
  }
  return counts;
}

Counts Difference(const Counts& high, const Counts& low) noexcept {
  Counts delta{};
  for (std::size_t index = 0; index < kCounters; ++index) delta[index] = high[index] - low[index];
  return delta;
}

// Raw system calls and fixed-width digits keep stdio's data-dependent work out of the simulated guest.
template <std::size_t Digits>
void AppendDecimal(std::string& line, std::uint64_t value) noexcept {
  std::array<char, Digits> digits;
  for (auto digit = digits.rbegin(); digit != digits.rend(); ++digit) {
    *digit = static_cast<char>('0' + value % 10);
    value /= 10;
  }
  line.append(digits.data(), digits.size());
}

std::string GuestLine(std::string_view probe, std::uint64_t iterations, std::uint64_t checksum) noexcept {
  std::string line{"URING_VERIFY probe="};
  line.append(probe).append(" iterations=");
  AppendDecimal<kIterationDigits>(line, iterations);
  line.append(" checksum=");
  AppendDecimal<20>(line, checksum);
  line.push_back('\n');
  return line;
}

std::optional<pid_t> Simulate(const char* simulator, const std::filesystem::path& self, const std::filesystem::path& output,
                              std::string_view cpu, std::string_view probe, const Point& point) noexcept {
  std::array<std::string, 12> words{simulator,       "-d",
                                    output.string(), (self.parent_path() / "o3_sim.py").string(),
                                    "--cpu",         std::string{cpu},
                                    "--binary",      self.string(),
                                    "--probe",       std::string{probe},
                                    "--iterations",  point.text};
  std::array<char*, words.size() + 1> arguments{};
  std::ranges::transform(words, arguments.begin(), [](std::string& word) { return word.data(); });
  const auto log = (output / "simulation.log").string();
  posix_spawn_file_actions_t actions;
  if (::posix_spawn_file_actions_init(&actions) != 0) return std::nullopt;
  pid_t child = -1;
  int error = ::posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (error == 0) error = ::posix_spawn_file_actions_adddup2(&actions, STDOUT_FILENO, STDERR_FILENO);
  if (error == 0) error = ::posix_spawnp(&child, simulator, &actions, nullptr, arguments.data(), environ);
  ::posix_spawn_file_actions_destroy(&actions);
  if (error == 0) return child;
  std::fprintf(stderr, "gem5-gate: UNAVAILABLE, cannot start %s: %s; set UARCH_GEM5_BIN or extend PATH\n", simulator,
               std::strerror(error));
  return std::nullopt;
}

bool Succeeded(pid_t child) noexcept {
  int status = 0;
  while (::waitpid(child, &status, 0) < 0)
    if (errno != EINTR) return false;
  return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

std::optional<Counts> Collect(const std::filesystem::path& output, const Workload& workload, const Point& point) noexcept {
  const auto log = ReadFile(output / "simulation.log");
  const auto expected = GuestLine(workload.probe, point.iterations, ExpectedChecksum(workload, point.iterations));
  const auto found = log ? log->find(expected) : std::string::npos;
  if (found == std::string::npos || log->find("URING_VERIFY", found + 1) != std::string::npos) {
    std::fprintf(stderr, "gem5-gate: %s: guest checksum mismatch at %s; see %s\n", workload.probe.data(), point.text,
                 output.c_str());
    return std::nullopt;
  }
  const auto stats = ReadFile(output / "stats.txt");
  return stats ? ParseStats(*stats, workload.probe) : std::nullopt;
}

ExitCode Evaluate(const Workload& workload, const Profile& profile,
                  const std::array<Counts, kPoints.size()>& samples) noexcept {
  const auto first = Difference(samples[1], samples[0]);
  const auto second = Difference(samples[2], samples[1]);
  const double first_slope = first[kCycles] / static_cast<double>(kPoints[1].iterations - kPoints[0].iterations);
  const double operations = static_cast<double>(kPoints[2].iterations - kPoints[1].iterations);
  const double slope = second[kCycles] / operations;
  const double drift = first_slope > 0 ? std::abs(slope - first_slope) / first_slope : 1.0;
  const double misses = std::max(first[kBranchMisses], second[kBranchMisses]) / operations;
  const double violations = std::max(first[kOrderViolations], second[kOrderViolations]);
  const double slots = profile.slot_width * second[kCycles];
  const double retiring = second[kOps] / slots;
  const double speculation =
      (std::max(0.0, second[kRenamed] - second[kOps]) + profile.slot_width * second[kRenameSquash]) / slots;
  const double frontend = profile.slot_width * second[kRenameIdle] / slots;
  const double attributed = retiring + speculation + frontend;
  std::printf("%-32s %9.3f %7.2f %10.6f %8.0f %8.2f %8.2f %8.2f %8.2f\n", workload.probe.data(), slope, drift * 100, misses,
              violations, retiring * 100, speculation * 100, frontend * 100, std::max(0.0, 1.0 - attributed) * 100);

  auto verdict = ExitCode::kPassed;
  const auto require = [&](bool condition, const char* gate) noexcept {
    if (condition) return;
    std::fprintf(stderr, "gem5-gate: %s: %s\n", workload.probe.data(), gate);
    verdict = ExitCode::kFailed;
  };
  require(first[kCycles] > 0 && second[kCycles] > 0 && first[kOps] > 0 && second[kOps] > 0, "counters did not advance");
  require(drift <= kMaximumSlopeDrift, "adjacent cycles/op slopes differ by more than 5%");
  require(violations <= 0, "memory order violations in the differenced interval");
  require(misses <= kMaximumBranchMissesPerOp, "branch mispredicts/op exceed 0.005");
  require(attributed <= kMaximumSlotSum, "retiring, bad speculation and frontend slots exceed 105%");
  return verdict;
}

ExitCode Verify(const Workload& workload, const Profile& profile, const char* simulator,
                const std::filesystem::path& self) noexcept {
  std::array<std::optional<pid_t>, kPoints.size()> children;
  std::array<std::filesystem::path, kPoints.size()> outputs;
  bool started = true;
  for (std::size_t index = 0; index < kPoints.size() && started; ++index) {
    outputs[index] = self.parent_path() / "gem5" / profile.name / workload.probe / kPoints[index].text;
    std::error_code error;
    // Statistics left by an earlier run must never satisfy this one.
    std::filesystem::remove_all(outputs[index], error);
    if (!error) std::filesystem::create_directories(outputs[index], error);
    if (error) {
      std::fprintf(stderr, "gem5-gate: UNAVAILABLE, cannot prepare %s\n", outputs[index].c_str());
      started = false;
      break;
    }
    children[index] = Simulate(simulator, self, outputs[index], profile.name, workload.probe, kPoints[index]);
    started = children[index].has_value();
  }
  bool completed = true;
  for (std::size_t index = 0; index < kPoints.size(); ++index) {
    if (!children[index] || Succeeded(*children[index])) continue;
    std::fprintf(stderr, "gem5-gate: %s: simulation failed; see %s/simulation.log\n", workload.probe.data(),
                 outputs[index].c_str());
    completed = false;
  }
  if (!started) return ExitCode::kUnavailable;
  if (!completed) return ExitCode::kFailed;

  std::array<Counts, kPoints.size()> samples{};
  for (std::size_t index = 0; index < kPoints.size(); ++index) {
    const auto counts = Collect(outputs[index], workload, kPoints[index]);
    if (!counts) return ExitCode::kFailed;
    samples[index] = *counts;
  }
  return Evaluate(workload, profile, samples);
}
}  // namespace

ExitCode RunGuestProbe(std::string_view probe, std::string_view iterations) noexcept {
  // Every digit takes the same path: skipping leading zeros would start the counted loop at a different phase per point.
  std::uint64_t count = 0;
  bool valid = iterations.size() == kIterationDigits;
  for (const char digit : iterations) {
    const auto value = static_cast<std::uint64_t>(static_cast<unsigned char>(digit)) - '0';
    valid &= value < 10;
    count = count * 10 + value;
  }
  const auto* workload = FindWorkload(probe);
  if (workload == nullptr || !valid || count == 0) {
    std::fputs("uring_verify: --guest-probe needs a known probe and exactly ten decimal digits\n", stderr);
    return ExitCode::kUsage;
  }
  const auto line = GuestLine(probe, count, workload->run(count));
  const auto written = ::write(STDOUT_FILENO, line.data(), line.size());
  return written == static_cast<ssize_t>(line.size()) ? ExitCode::kPassed : ExitCode::kFailed;
}

ExitCode RunGem5Gate(const Selection& selection, std::string_view cpu) noexcept {
  const auto profile = std::ranges::find(kProfiles, cpu, &Profile::name);
  if (profile == kProfiles.end()) {
    std::fprintf(stderr, "gem5-gate: unknown profile %.*s\n", static_cast<int>(cpu.size()), cpu.data());
    return ExitCode::kUsage;
  }
  std::error_code error;
  const auto self = std::filesystem::read_symlink("/proc/self/exe", error);
  if (error) {
    std::fputs("gem5-gate: UNAVAILABLE, cannot resolve the runner through /proc/self/exe\n", stderr);
    return ExitCode::kUnavailable;
  }
  const char* configured = std::getenv("UARCH_GEM5_BIN");
  const char* simulator = configured != nullptr && *configured != '\0' ? configured : "gem5.opt";
  std::printf("gem5-gate: profile=%s points=512/2560/4608 (parametric O3 model, not vendor silicon)\n", profile->name.data());
  std::printf("%-32s %9s %7s %10s %8s %8s %8s %8s %8s\n", "probe", "cycles/op", "drift%", "brmiss/op", "memorder", "retire%",
              "badspec%", "front%", "back%");
  std::fflush(stdout);
  auto verdict = ExitCode::kPassed;
  for (const auto* workload : selection) {
    for (const auto& point : kPoints) {
      if (workload->run(point.iterations) == ExpectedChecksum(*workload, point.iterations)) continue;
      std::fprintf(stderr, "gem5-gate: %s: host checksum mismatch at %s\n", workload->probe.data(), point.text);
      return ExitCode::kFailed;
    }
    const auto result = Verify(*workload, *profile, simulator, self);
    std::fflush(stdout);
    if (result == ExitCode::kUnavailable) return result;
    if (result != ExitCode::kPassed) verdict = result;
  }
  std::printf("gem5-gate: %s (%zu workloads, host and guest checksums compared)\n",
              verdict == ExitCode::kPassed ? "PASS" : "FAIL", selection.size());
  return verdict;
}
}  // namespace uring::verify
