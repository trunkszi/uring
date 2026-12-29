#include <getopt.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <expected>
#include <format>
#include <optional>
#include <string>
#include <uring/uring.hpp>
#include <uring_qual/case_record.hpp>

#include "../paced/companion.hpp"
#include "../paced/options.hpp"
#include "leak_gate.hpp"
#include "session.hpp"

/** Mixed traffic with periodic teardown. Every teardown must give back all resources of the ring. */
namespace uring::qual::soak {
namespace {
struct Options {
  /** The run ends after either of them. */
  std::chrono::nanoseconds duration{};
  std::uint32_t cycles = 0;
  std::chrono::nanoseconds teardown_every{};
  unsigned cpu = 0, sq_cpu = 0, peer_cpu = 0;
  std::string io_dir;
  Leak leak = Leak::kNone;
};

struct Findings {
  std::uint32_t cycles = 0;
  /** Cycles after which the gate reported a leak. */
  std::uint32_t leaking_cycles = 0;
  Tally tally{};
  Growth growth{};
  std::uint64_t start_rss_kib = 0;
};

[[nodiscard]] Findings Soak(const Options& options) {
  PinOrDie(options.cpu);
  const auto store = CreateBlockStore(options.io_dir);
  FutexPeer peer(options.peer_cpu);
  std::uint32_t sessions = 0;
  const auto run_session = [&](std::uint32_t cycle, std::chrono::nanoseconds duration) {
    const auto mode = cycle % 2 == 0 ? ProactorMode::EventDriven() : ProactorMode::SqPoll({.thread_cpu = options.sq_cpu});
    return Session(mode, store, sessions++, peer).Run(duration);
  };
  for (std::uint32_t mode = 0; mode < 2; ++mode) static_cast<void>(run_session(mode, std::chrono::milliseconds(300)));

  const LeakGate gate;
  Findings findings{.start_rss_kib = gate.StartRssKib()};
  const auto began = std::chrono::steady_clock::now();
  const auto finished = [&] {
    return options.cycles != 0 ? findings.cycles == options.cycles
                               : std::chrono::steady_clock::now() - began >= options.duration;
  };
  while (!finished()) {
    findings.tally.Add(run_session(findings.cycles, options.teardown_every));
    ++findings.cycles;
    Commit(options.leak);
    findings.growth = gate.Settle(options.leak, findings.cycles);
    if (!LeakGate::Leaks(findings.growth)) continue;
    ++findings.leaking_cycles;
    if (options.leak == Leak::kNone) break;
  }
  return findings;
}

/** The status, or why the run failed. */
[[nodiscard]] std::expected<CaseStatus, std::string> Judge(const Findings& findings, Leak leak) {
  if (findings.cycles == 0) return std::unexpected("no cycle ran");
  if (leak == Leak::kNone) {
    if (LeakGate::Leaks(findings.growth))
      return std::unexpected(std::format("after cycle {}: {}", findings.cycles, LeakGate::Describe(findings.growth)));
    std::string idle;
    findings.tally.ForEach([&](std::string_view name, std::uint64_t count) {
      if (count == 0) idle += std::format(" {}", name);
    });
    // A soak without some kind of traffic would prove nothing about it.
    if (!idle.empty()) return std::unexpected("no traffic of kind:" + idle);
    return CaseStatus::kPass;
  }
  const bool exact = Explains(leak, findings.cycles, findings.growth.held);
  if (findings.leaking_cycles == findings.cycles && exact) return CaseStatus::kNegCaught;
  return std::unexpected(std::format("one leak per cycle was reported after {} of {} cycles: {}", findings.leaking_cycles,
                                     findings.cycles, LeakGate::Describe(findings.growth)));
}

[[nodiscard]] std::optional<Options> ParseOptions(int argc, char** argv) {
  static constexpr std::array kOptions{
      option{"duration-s", required_argument, nullptr, 'd'},
      option{"cycles", required_argument, nullptr, 'n'},
      option{"teardown-every-s", required_argument, nullptr, 't'},
      option{"cpu", required_argument, nullptr, 'c'},
      option{"sq-cpu", required_argument, nullptr, 's'},
      option{"peer-cpu", required_argument, nullptr, 'p'},
      option{"io-dir", required_argument, nullptr, 'i'},
      option{"neg-leak-fd", no_argument, nullptr, 'F'},
      option{"neg-leak-mmap", no_argument, nullptr, 'M'},
      option{"neg-leak-anon", no_argument, nullptr, 'A'},
      option{},
  };
  Options options;
  for (int flag; (flag = ::getopt_long(argc, argv, "", kOptions.data(), nullptr)) != -1;) {
    const bool valid = [&] {
      switch (flag) {
        case 'd':
          return Parse(optarg, options.duration);
        case 'n':
          return Parse(optarg, options.cycles);
        case 't':
          return Parse(optarg, options.teardown_every);
        case 'c':
          return Parse(optarg, options.cpu);
        case 's':
          return Parse(optarg, options.sq_cpu);
        case 'p':
          return Parse(optarg, options.peer_cpu);
        case 'i':
          options.io_dir = optarg;
          return true;
        case 'F':
          options.leak = Leak::kRingFd;
          return true;
        case 'M':
          options.leak = Leak::kRingMapping;
          return true;
        case 'A':
          options.leak = Leak::kAnonymousMapping;
          return true;
        default:
          return false;
      }
    }();
    if (!valid) return std::nullopt;
  }
  const bool bounded = (options.duration.count() != 0) != (options.cycles != 0);
  if (optind != argc || !bounded || options.teardown_every.count() == 0 || options.io_dir.empty()) return std::nullopt;
  return options;
}

int Main(int argc, char** argv) {
  const auto options = ParseOptions(argc, argv);
  if (!options) {
    std::fputs(
        "usage: mixed_soak (--duration-s S | --cycles N) --teardown-every-s S --cpu N --sq-cpu N --peer-cpu N\n"
        "         --io-dir DIR [--neg-leak-fd | --neg-leak-mmap | --neg-leak-anon]\n",
        stderr);
    return EXIT_FAILURE;
  }
  const auto began = std::chrono::steady_clock::now();
  const auto findings = Soak(*options);
  const auto verdict = Judge(findings, options->leak);
  CaseRecord record(options->leak == Leak::kNone ? "soak_mixed_stream" : "neg_ring_fd_or_mmap_leak", Engine::kUring,
                    verdict.value_or(CaseStatus::kFail), std::chrono::steady_clock::now() - began);
  findings.tally.ForEach([&](std::string_view name, std::uint64_t count) { record.Metric(name, count); });
  const auto& held = findings.growth.held;
  record.Metric("lost_frames", findings.tally.frames_sent - findings.tally.frames_verified)
      .Metric("cycles", findings.cycles)
      .Metric("leaking_cycles", findings.leaking_cycles)
      .Metric("fd_growth", held.fds)
      .Metric("ring_fd_growth", held.ring_fds)
      .Metric("mapping_growth", held.maps)
      .Metric("ring_mapping_growth", held.ring_maps)
      .Metric("mapped_kib_growth", held.mapped_kib)
      .Metric("locked_kib_growth", held.locked_kib)
      .Metric("pinned_kib_growth", held.pinned_kib)
      .Metric("rss_kib_growth", findings.growth.rss_kib)
      .Metric("start_rss_kib", findings.start_rss_kib);
  if (!verdict) record.Metric("reason", verdict.error());
  return record.WriteTo(STDOUT_FILENO) && verdict ? EXIT_SUCCESS : EXIT_FAILURE;
}
}  // namespace
}  // namespace uring::qual::soak

int main(int argc, char** argv) { return uring::qual::soak::Main(argc, argv); }
