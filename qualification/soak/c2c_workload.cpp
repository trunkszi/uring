#include <getopt.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <format>
#include <memory>
#include <optional>
#include <uring/uring.hpp>
#include <uring_qual/case_record.hpp>
#include <uring_qual/monotonic_clock.hpp>

#include "../paced/companion.hpp"
#include "../paced/failure.hpp"
#include "../paced/handoff.hpp"
#include "../paced/options.hpp"

/**
 * Cache-line traffic for perf c2c: a submission queue thread and its ring, and two threads that hand a futex
 * word back and forth. Each pair should span two L3 caches, so that every transfer is visible to the profiler.
 */
namespace uring::qual::soak {
namespace {
using namespace paced;

struct Options {
  std::chrono::nanoseconds duration{};
  unsigned ring_cpu = 0, sq_cpu = 0, futex_cpu = 0, peer_cpu = 0;
};

/** Spins before it sleeps, so that the words keep moving instead of the threads. */
class SpinningSignal {
 public:
  [[nodiscard]] Outcome<void> Turn(futex2::FutexWord32* wake, futex2::FutexWord32& wait, std::uint32_t seen) noexcept {
    if (wake != nullptr) {
      const auto target = futex2::MakeRef(*wake, futex2::FutexScope::kProcessPrivate);
      if (!target) return Fail("name a futex word", target.error());
      if (auto woken = futex2::Wake(*target); !woken) return Fail("wake with futex2", woken.error());
    }
    for (int spin = 0; spin < kSpins; ++spin) {
      if (futex2::LoadAcquire(wait) != seen) return {};
      __builtin_ia32_pause();
    }
    return sleeping_.Turn(nullptr, wait, seen);
  }

 private:
  static constexpr int kSpins = 2000;
  Futex2Signal sleeping_;
};

/** Keeps NOPs in flight through a submission queue thread until the deadline and returns how many finished. */
std::uint64_t DriveRing(unsigned sq_cpu, std::uint64_t deadline_ns) {
  constexpr std::size_t kInFlight = 32;
  auto opened = Proactor::Builder().Entries(2 * kInFlight).Mode(ProactorMode::SqPoll({.thread_cpu = sq_cpu})).Build();
  auto& proactor = OrDie(opened, "set up the ring");
  std::uint64_t finished = 0;
  auto dispatcher = MakeFnDispatcher([&](const Delivery& delivery) noexcept {
    if (delivery.completion.result < 0) Die({"complete a NOP", -delivery.completion.result});
    ++finished;
  });
  while (MonotonicNs() < deadline_ns) {
    while (proactor.InFlight() < kInFlight) {
      if (auto armed = proactor.Arm(std::uint8_t{1}, ops::PrepareNop()); !armed)
        Die({"arm a NOP", static_cast<int>(armed.error())});
    }
    if (auto ticked = proactor.Tick(dispatcher); !ticked) Die({"drive the ring", static_cast<int>(ticked.error())});
  }
  while (proactor.InFlight() != 0) {
    if (auto ticked = proactor.Tick(dispatcher); !ticked) Die({"drive the ring", static_cast<int>(ticked.error())});
  }
  if (auto closed = proactor.Shutdown(); !closed) Die({"shut the ring down", static_cast<int>(closed.error())});
  return finished;
}

std::optional<Options> ParseOptions(int argc, char** argv) {
  static constexpr std::array kOptions{
      option{"duration-s", required_argument, nullptr, 'd'}, option{"ring-cpu", required_argument, nullptr, 'r'},
      option{"sq-cpu", required_argument, nullptr, 's'},     option{"futex-cpu", required_argument, nullptr, 'f'},
      option{"peer-cpu", required_argument, nullptr, 'p'},   option{},
  };
  Options options;
  for (int flag; (flag = ::getopt_long(argc, argv, "", kOptions.data(), nullptr)) != -1;) {
    const bool valid = [&] {
      switch (flag) {
        case 'd':
          return Parse(optarg, options.duration);
        case 'r':
          return Parse(optarg, options.ring_cpu);
        case 's':
          return Parse(optarg, options.sq_cpu);
        case 'f':
          return Parse(optarg, options.futex_cpu);
        case 'p':
          return Parse(optarg, options.peer_cpu);
        default:
          return false;
      }
    }();
    if (!valid) return std::nullopt;
  }
  if (optind != argc || options.duration.count() == 0) return std::nullopt;
  return options;
}

int Main(int argc, char** argv) {
  const auto options = ParseOptions(argc, argv);
  if (!options) {
    std::fputs("usage: c2c_workload --duration-s S --ring-cpu N --sq-cpu N --futex-cpu N --peer-cpu N\n", stderr);
    return EXIT_FAILURE;
  }
  const auto began = MonotonicNs();
  const auto deadline = began + static_cast<std::uint64_t>(options->duration.count());
  const auto words = std::make_unique<HandoffWords>();
  std::uint64_t ring_operations = 0;
  auto ring = Companion(options->ring_cpu, [&] { ring_operations = DriveRing(options->sq_cpu, deadline); });
  auto peer = Companion(options->peer_cpu, [&] {
    SpinningSignal signal;
    OrDie(Respond(signal, *words));
  });
  PinOrDie(options->futex_cpu);
  SpinningSignal signal;
  Requester requester(signal, *words);
  std::uint64_t handoffs = 0;
  for (; MonotonicNs() < deadline; ++handoffs) OrDie(requester.Perform(handoffs));
  OrDie(requester.Stop());
  peer.join();
  ring.join();

  CaseRecord record("soak_c2c_hitm", Engine::kUring, CaseStatus::kPass, std::chrono::nanoseconds(MonotonicNs() - began));
  record.Metric("ring_operations", ring_operations)
      .Metric("futex_handoffs", handoffs)
      // Matches the cache lines of the profile to the words.
      .Metric("request_address", std::format("{:#x}", reinterpret_cast<std::uintptr_t>(&*words->request)))
      .Metric("answer_address", std::format("{:#x}", reinterpret_cast<std::uintptr_t>(&*words->answer)));
  return record.WriteTo(STDOUT_FILENO) ? EXIT_SUCCESS : EXIT_FAILURE;
}
}  // namespace
}  // namespace uring::qual::soak

int main(int argc, char** argv) { return uring::qual::soak::Main(argc, argv); }
