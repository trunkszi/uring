#include <fcntl.h>
#include <getopt.h>
#include <sched.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <uring/uring.hpp>
#include <uring_qual/case_record.hpp>
#include <utility>

#include "blocks.hpp"
#include "companion.hpp"
#include "engine_shape.hpp"
#include "epoll_engine.hpp"
#include "failure.hpp"
#include "handoff.hpp"
#include "liburing_c_engine.hpp"
#include "options.hpp"
#include "pace.hpp"
#include "scratch_file.hpp"
#include "stream.hpp"
#include "uring_engine.hpp"

/** Measures one engine under one paced workload and prints the outcome as one JSON line. */
namespace uring::qual::paced {
namespace {
enum class Workload : std::uint8_t { kNops, kNopsSqPoll, kTcp, kDirectReads, kDirectReadsPolled, kHandoff, kHandoffCrossNuma };

struct NamedWorkload {
  std::string_view case_id;
  Workload workload;
};
constexpr std::array kWorkloads{
    NamedWorkload{"paced_nop_event_driven", Workload::kNops},
    NamedWorkload{"paced_nop_sqpoll", Workload::kNopsSqPoll},
    NamedWorkload{"paced_tcp_pbuf_zc", Workload::kTcp},
    NamedWorkload{"paced_direct_fixed_io", Workload::kDirectReads},
    NamedWorkload{"paced_direct_iopoll", Workload::kDirectReadsPolled},
    NamedWorkload{"paced_futex2_same_ccx", Workload::kHandoff},
    NamedWorkload{"paced_futex2_cross_ccx", Workload::kHandoff},
    NamedWorkload{"paced_futex2_cross_numa", Workload::kHandoffCrossNuma},
};

struct Options {
  NamedWorkload workload{};
  std::optional<Engine> engine;
  Load load{};
  /** The paced thread, and the other thread: echo server, responder or submission queue thread. */
  unsigned cpu = 0, peer_cpu = 0;
  /** The build tree by default, because temporary directories are often in memory. */
  std::string io_dir = std::filesystem::read_symlink("/proc/self/exe").parent_path().parent_path() / "tmp";
  Instruments instruments;
};

struct Report {
  Measurement main;
  std::optional<Measurement> futex2_calls;
};

template <PacedEngine E>
Outcome<Measurement> MeasureWith(const Options& options, E&& engine) {
  return Measure(engine, options.load, options.instruments);
}

Outcome<Measurement> MeasureNops(const Options& options, RingMode mode) {
  switch (*options.engine) {
    case Engine::kUring: {
      UringRing ring(mode, options.peer_cpu);
      return MeasureWith(options, UringNops(*OrDie(ring.Get())));
    }
    case Engine::kLiburingC: {
      auto ring = OrDie(LiburingRing::Open(mode, options.peer_cpu));
      return MeasureWith(options, LiburingNops(ring));
    }
    case Engine::kEpoll: {
      EventRoundTrip round_trip(OrDie(EventCounter::Create()));
      return MeasureWith(options, Blocking(round_trip));
    }
  }
  __builtin_trap();
}

Outcome<Measurement> MeasureStream(const Options& options) {
  auto [client_socket, server_socket] = OrDie(ConnectLoopback());
  auto server = Companion(options.peer_cpu, [engine = *options.engine, socket = server_socket.get()] {
    switch (engine) {
      case Engine::kUring: {
        UringRing ring(RingMode::kEventDriven, 0);
        auto stream = OrDie(UringStream::Create(*OrDie(ring.Get()), socket));
        OrDie(Echo(stream));
        return OrDie(stream.Close());
      }
      case Engine::kLiburingC: {
        auto ring = OrDie(LiburingRing::Open(RingMode::kEventDriven, 0));
        auto stream = OrDie(LiburingStream::Create(ring, socket));
        OrDie(Echo(stream));
        return OrDie(stream.Close());
      }
      case Engine::kEpoll: {
        auto stream = OrDie(PolledStream::Create(socket));
        return OrDie(Echo(stream));
      }
    }
  });
  EchoClient client(std::move(client_socket));
  const auto measured = OrDie(MeasureWith(options, client));
  OrDie(client.Close());
  server.join();
  return measured;
}

/** Closes the engine after a failure too, since an unsupported feature is an expected outcome here. */
template <class E>
Outcome<Measurement> MeasureReads(const Options& options, Outcome<E> engine) {
  if (!engine) return std::unexpected(engine.error());
  const auto measured = MeasureWith(options, *engine);
  OrDie(engine->Close());
  return measured;
}

Outcome<Measurement> MeasureDirect(const Options& options, RingMode mode) {
  const auto file = BlockFile::Create(options.io_dir);
  if (!file) return std::unexpected(file.error());
  switch (*options.engine) {
    case Engine::kUring: {
      UringRing ring(mode, 0);
      const auto proactor = ring.Get();
      if (!proactor) return std::unexpected(proactor.error());
      return MeasureReads(options, UringDirectReads::Create(**proactor, file->Path()));
    }
    case Engine::kLiburingC: {
      auto ring = LiburingRing::Open(mode, 0);
      if (!ring) return std::unexpected(ring.error());
      return MeasureReads(options, LiburingDirectReads::Create(*ring, file->Path()));
    }
    case Engine::kEpoll: {
      auto reads = DirectPread::Create(file->Path());
      if (!reads) return std::unexpected(reads.error());
      return MeasureWith(options, Blocking(*reads));
    }
  }
  __builtin_trap();
}

/** Runs respond, which serves the words it gets with its own signal, against a requester that uses signal. */
template <HandoffSignal S, class Respond>
Measurement MeasureHandoffs(const Options& options, S&& signal, Respond respond) {
  HandoffWords words;
  auto responder = Companion(options.peer_cpu, [&words, respond] { respond(words); });
  Requester requester(signal, words);
  const auto measured = OrDie(MeasureWith(options, Blocking(requester)));
  OrDie(requester.Stop());
  responder.join();
  return measured;
}

Report MeasureFutexes(const Options& options) {
  switch (*options.engine) {
    case Engine::kUring: {
      UringRing ring(RingMode::kEventDriven, 0);
      Report report{.main = MeasureHandoffs(options, UringFutexSignal(*OrDie(ring.Get())),
                                            [](HandoffWords& words) {
                                              UringRing own(RingMode::kEventDriven, 0);
                                              UringFutexSignal signal(*OrDie(own.Get()));
                                              OrDie(Respond(signal, words));
                                            }),
                    .futex2_calls = std::nullopt};
      // The interposer supports one counting window per process.
      if (!options.instruments.count_syscalls)
        report.futex2_calls = MeasureHandoffs(options, Futex2Signal(), [](HandoffWords& words) {
          Futex2Signal signal;
          OrDie(Respond(signal, words));
        });
      return report;
    }
    case Engine::kLiburingC: {
      auto ring = OrDie(LiburingRing::Open(RingMode::kEventDriven, 0));
      return {MeasureHandoffs(options, LiburingFutexSignal(ring),
                              [](HandoffWords& words) {
                                auto own = OrDie(LiburingRing::Open(RingMode::kEventDriven, 0));
                                LiburingFutexSignal signal(own);
                                OrDie(Respond(signal, words));
                              }),
              std::nullopt};
    }
    case Engine::kEpoll: {
      auto requests = OrDie(EventCounter::Create());
      auto answers = OrDie(EventCounter::Create());
      return {MeasureHandoffs(options, EventSignal(answers, requests),
                              [&](HandoffWords& words) {
                                EventSignal signal(requests, answers);
                                OrDie(Respond(signal, words));
                              }),
              std::nullopt};
    }
  }
  __builtin_trap();
}

Outcome<Report> Run(const Options& options) {
  const auto single = [](Outcome<Measurement> measured) -> Outcome<Report> {
    if (!measured) return std::unexpected(measured.error());
    return Report{*measured, std::nullopt};
  };
  switch (options.workload.workload) {
    case Workload::kNops:
      return single(MeasureNops(options, RingMode::kEventDriven));
    case Workload::kNopsSqPoll:
      return single(MeasureNops(options, RingMode::kSqPoll));
    case Workload::kTcp:
      return single(MeasureStream(options));
    case Workload::kDirectReads:
      return single(MeasureDirect(options, RingMode::kEventDriven));
    case Workload::kDirectReadsPolled:
      return single(MeasureDirect(options, RingMode::kIoPoll));
    case Workload::kHandoff:
    case Workload::kHandoffCrossNuma:
      return MeasureFutexes(options);
  }
  __builtin_trap();
}

/** What the engine does for one operation. */
std::string_view Mechanism(Workload workload, Engine engine) {
  const bool readiness = engine == Engine::kEpoll;
  switch (workload) {
    case Workload::kNops:
      return readiness ? "eventfd write, epoll_wait, read" : "IORING_OP_NOP";
    case Workload::kNopsSqPoll:
      return readiness ? "eventfd write, epoll_wait, read" : "IORING_OP_NOP, SQPOLL";
    case Workload::kTcp:
      return readiness ? "epoll_wait, recv, send"
                       : "fixed file, multishot receive into a buffer ring, SEND_ZC from fixed buffers";
    case Workload::kDirectReads:
      return readiness ? "O_DIRECT pread" : "O_DIRECT READ_FIXED";
    case Workload::kDirectReadsPolled:
      return readiness ? "O_DIRECT pread" : "O_DIRECT READ_FIXED, IOPOLL";
    case Workload::kHandoff:
    case Workload::kHandoffCrossNuma:
      if (readiness) return "eventfd write, epoll_wait, read on both sides";
      return engine == Engine::kUring ? "FUTEX_WAKE and FUTEX_WAIT in one submission"
                                      : "FUTEX_WAKE and FUTEX_WAIT in one submission, SQEs filled by hand";
  }
  __builtin_trap();
}

/** Whether the error means that the device cannot poll, which only the polled reads themselves reveal. */
bool IsUnsupported(Workload workload, int error) {
  return workload == Workload::kDirectReadsPolled && (error == EINVAL || error == EOPNOTSUPP);
}

/** Asks the file system itself, so that an engine cannot pass its own invalid request off as a missing feature. */
bool SupportsDirectIoOrDie(const std::string& directory) {
  const auto file = OrDie(ScratchFile::Create(directory));
  if (sys::UniqueFd::Adopt(::open(file.Path(), O_RDONLY | O_DIRECT | O_CLOEXEC))) return true;
  if (errno != EINVAL) Die({"probe direct I/O", errno});
  return false;
}

/** Leaves the calling thread on cpu. */
unsigned NodeOfOrDie(unsigned cpu) {
  PinOrDie(cpu);
  unsigned current = 0, node = 0;
  if (::getcpu(&current, &node) != 0) Die({"look up a NUMA node", errno});
  return node;
}

bool ParseWorkload(const char* text, NamedWorkload& out) {
  for (const auto& candidate : kWorkloads)
    if (candidate.case_id == text) out = candidate;
  return out.case_id == text;
}
bool ParseEngine(const char* text, std::optional<Engine>& out) {
  for (const auto engine : {Engine::kUring, Engine::kLiburingC, Engine::kEpoll})
    if (Name(engine) == text) out = engine;
  return out && Name(*out) == text;
}

std::optional<Options> ParseOptions(int argc, char** argv) {
  static constexpr std::array kOptions{
      option{"workload", required_argument, nullptr, 'w'},     option{"engine", required_argument, nullptr, 'e'},
      option{"rate", required_argument, nullptr, 'r'},         option{"warmup-s", required_argument, nullptr, 'u'},
      option{"duration-s", required_argument, nullptr, 'd'},   option{"cpu", required_argument, nullptr, 'c'},
      option{"peer-cpu", required_argument, nullptr, 'p'},     option{"io-dir", required_argument, nullptr, 'i'},
      option{"count-syscalls", no_argument, nullptr, 's'},     option{"neg-inject-alloc", no_argument, nullptr, 'A'},
      option{"neg-inject-syscall", no_argument, nullptr, 'S'}, option{},
  };
  Options options;
  for (int flag; (flag = ::getopt_long(argc, argv, "", kOptions.data(), nullptr)) != -1;) {
    const bool valid = [&] {
      switch (flag) {
        case 'w':
          return ParseWorkload(optarg, options.workload);
        case 'e':
          return ParseEngine(optarg, options.engine);
        case 'r':
          return Parse(optarg, options.load.rate_ops_s);
        case 'u':
          return Parse(optarg, options.load.warmup);
        case 'd':
          return Parse(optarg, options.load.duration);
        case 'c':
          return Parse(optarg, options.cpu);
        case 'p':
          return Parse(optarg, options.peer_cpu);
        case 'i':
          options.io_dir = optarg;
          return true;
        case 's':
          return options.instruments.count_syscalls = true;
        case 'A':
          options.instruments.injection = Injection::kAllocation;
          return true;
        case 'S':
          options.instruments.injection = Injection::kSyscall;
          return true;
        default:
          return false;
      }
    }();
    if (!valid) return std::nullopt;
  }
  if (optind != argc || options.workload.case_id.empty() || !options.engine) return std::nullopt;
  return options;
}

void Describe(CaseRecord& record, const Report& report) {
  record.Latency(report.main.latency)
      .Metric("throughput_ops_s", report.main.throughput_ops_s)
      .Metric("offered_ops_s", report.main.offered_ops_s)
      .Metric("operations", report.main.operations)
      .Metric("steady_allocs", report.main.steady_allocs);
  if (const auto& calls = report.futex2_calls) {
    record.Metric("futex2_p50_ns", calls->latency.p50_ns)
        .Metric("futex2_p99_ns", calls->latency.p99_ns)
        .Metric("futex2_p999_ns", calls->latency.p999_ns)
        .Metric("futex2_p9999_ns", calls->latency.p9999_ns)
        .Metric("futex2_max_ns", calls->latency.max_ns)
        .Metric("futex2_throughput_ops_s", calls->throughput_ops_s)
        .Metric("futex2_steady_allocs", calls->steady_allocs);
  }
}

int Main(int argc, char** argv) {
  const auto parsed = ParseOptions(argc, argv);
  if (!parsed) {
    std::fputs(
        "usage: paced_bench --workload CASE --engine uring|liburing-c|epoll --rate OPS_PER_S --warmup-s S --duration-s S\n"
        "         --cpu N --peer-cpu N [--io-dir DIR] [--count-syscalls] [--neg-inject-alloc | --neg-inject-syscall]\n",
        stderr);
    return EXIT_FAILURE;
  }
  const auto& options = *parsed;
  const auto workload = options.workload.workload;
  const auto began = std::chrono::steady_clock::now();
  const bool one_node = workload == Workload::kHandoffCrossNuma && NodeOfOrDie(options.peer_cpu) == NodeOfOrDie(options.cpu);
  PinOrDie(options.cpu);

  const auto finish = [&](CaseStatus status, auto&& describe) {
    CaseRecord record(options.workload.case_id, *options.engine, status, std::chrono::steady_clock::now() - began);
    record.Metric("mechanism", Mechanism(workload, *options.engine));
    if (options.engine == Engine::kLiburingC) record.Metric("unmatched_configuration", LiburingRing::kUnmatchedConfiguration);
    describe(record);
    return record.WriteTo(STDOUT_FILENO) ? EXIT_SUCCESS : EXIT_FAILURE;
  };
  if (one_node)
    return finish(CaseStatus::kSkippedSingleNuma,
                  [](CaseRecord& record) { record.Metric("reason", "both CPUs belong to one NUMA node"); });
  if (workload == Workload::kDirectReads && !SupportsDirectIoOrDie(options.io_dir))
    return finish(CaseStatus::kUnsupportedKernelFeature,
                  [](CaseRecord& record) { record.Metric("reason", "the file system rejects O_DIRECT"); });
  const auto report = Run(options);
  if (report) return finish(CaseStatus::kPass, [&](CaseRecord& record) { Describe(record, *report); });
  if (!IsUnsupported(workload, report.error().error)) Die(report.error());
  return finish(CaseStatus::kUnsupportedKernelFeature,
                [&](CaseRecord& record) { record.Metric("reason", "cannot " + report.error().Describe()); });
}
}  // namespace
}  // namespace uring::qual::paced

int main(int argc, char** argv) { return uring::qual::paced::Main(argc, argv); }
