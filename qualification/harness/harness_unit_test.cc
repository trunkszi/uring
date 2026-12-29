#include <spawn.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <optional>
#include <random>
#include <string>
#include <uring/uring.hpp>
#include <uring_qual/affinity.hpp>
#include <uring_qual/allocation_counter.hpp>
#include <uring_qual/case_record.hpp>
#include <uring_qual/frame.hpp>
#include <uring_qual/latency_histogram.hpp>
#include <uring_qual/monotonic_clock.hpp>
#include <uring_qual/proc_snapshot.hpp>
#include <uring_qual/sanitizer.hpp>
#include <uring_qual/syscall_window.hpp>
#include <vector>

namespace {
using namespace uring::qual;

#if defined(__SANITIZE_THREAD__) || __has_feature(thread_sanitizer)
static_assert(kThreadSanitizer && !kAddressSanitizer);
#elif defined(__SANITIZE_ADDRESS__) || __has_feature(address_sanitizer)
static_assert(kAddressSanitizer && !kThreadSanitizer);
#else
static_assert(!kAddressSanitizer && !kThreadSanitizer);
#endif

bool Expect(bool condition, const char* what) noexcept {
  if (!condition) std::fprintf(stderr, "  expected: %s\n", what);
  return condition;
}

bool CrcMatchesReferenceVectors() {
  const auto digits = std::as_bytes(std::span("123456789", 9));
  bool ok = Expect(Crc32c(digits) == 0xe3069283U, "CRC-32C check value");
  ok &= Expect(Crc32c({}) == 0, "CRC-32C of no bytes");
  std::array<std::byte, 32> ones;
  ones.fill(std::byte{0xff});
  ok &= Expect(Crc32c(ones) == 0x62a8ab43U, "RFC 3720 vector of 32 bytes of ones");
  for (std::size_t split = 0; split <= digits.size(); ++split)
    ok &= Expect(Crc32c(digits.subspan(split), Crc32c(digits.first(split))) == 0xe3069283U, "split CRC-32C");
  return ok;
}

bool FrameRejectsAnyChangedByte() {
  std::array<std::byte, 64> storage{};
  const auto payload = std::as_bytes(std::span("frame payload", 13));
  const auto size = EncodeFrame(storage, 42, payload);
  if (!Expect(size == sizeof(FrameHeader) + payload.size(), "encoded size")) return false;
  const auto bytes = std::span(storage).first(*size);
  const auto frame = DecodeFrame(bytes);
  bool ok = Expect(frame && frame->seq == 42 && std::ranges::equal(frame->payload, payload), "round trip");
  for (auto& byte : bytes) {
    byte ^= std::byte{0x10};
    ok &= Expect(!DecodeFrame(bytes), "a changed byte is rejected");
    byte ^= std::byte{0x10};
  }
  ok &= Expect(DecodeFrame(bytes.first(15)).error() == FrameError::kTruncated, "short header");
  ok &= Expect(DecodeFrame(bytes.first(*size - 1)).error() == FrameError::kLengthMismatch, "short payload");
  ok &= Expect(EncodeFrame(bytes.first(*size - 1), 1, payload).error() == FrameError::kNoSpace, "small output buffer");
  return ok;
}

bool SequenceReportsLossAndReplay() {
  SequenceChecker stream;
  bool ok =
      Expect(stream.Observe(0) == SequenceVerdict::kInOrder && stream.Observe(1) == SequenceVerdict::kInOrder, "in order");
  ok &= Expect(stream.Observe(1) == SequenceVerdict::kReplay, "duplicate");
  ok &= Expect(stream.Observe(4) == SequenceVerdict::kGap, "loss");
  ok &= Expect(stream.Observe(3) == SequenceVerdict::kReplay, "late arrival");
  ok &= Expect(stream.Observe(5) == SequenceVerdict::kInOrder && stream.Next() == 6, "resume after a loss");
  return ok;
}

bool WithinBucket(std::uint64_t reported, std::uint64_t exact) noexcept {
  return reported >= exact && reported - exact <= exact / 1024;
}

bool HistogramMatchesSortedSamples() {
  static LatencyHistogram whole, left, right;
  bool ok = Expect(whole.Summarize().samples == 0 && whole.Summarize().p9999_ns == 0, "empty histogram");
  std::mt19937_64 random(20260801);
  std::vector<std::uint64_t> samples;
  for (int i = 0; i < 100'003; ++i) samples.push_back(random() >> (random() % 64));
  samples.insert(samples.end(), {0, 2047, 2048, 2049, std::numeric_limits<std::uint64_t>::max()});
  for (std::size_t i = 0; i < samples.size(); ++i) {
    whole.Record(samples[i]);
    (i % 3 == 0 ? left : right).Record(samples[i]);
  }
  left.Merge(right);
  std::ranges::sort(samples);
  const auto exact = [&](std::size_t per_myriad) { return samples[(samples.size() * per_myriad + 9999) / 10000 - 1]; };
  for (const auto& summary : {whole.Summarize(), left.Summarize()}) {
    ok &= Expect(summary.samples == samples.size() && summary.max_ns == samples.back(), "sample count and exact maximum");
    ok &= Expect(WithinBucket(summary.p50_ns, exact(5000)), "P50");
    ok &= Expect(WithinBucket(summary.p99_ns, exact(9900)), "P99");
    ok &= Expect(WithinBucket(summary.p999_ns, exact(9990)), "P99.9");
    ok &= Expect(WithinBucket(summary.p9999_ns, exact(9999)), "P99.99");
  }
  static LatencyHistogram small;
  for (std::uint64_t ns = 1; ns <= 100; ++ns) small.Record(ns);
  const auto summary = small.Summarize();
  ok &= Expect(summary.p50_ns == 50 && summary.p99_ns == 99 && summary.p999_ns == 100, "exact small values");
  return ok;
}

bool RecordEscapesAndRejectsBadInput() {
  using namespace std::chrono_literals;
  const auto make = [] { return CaseRecord("paced_nop_sqpoll", Engine::kLiburingC, CaseStatus::kPass, 1500us); };
  const auto line = make().Metric("note", "a\"b\\c\n").Metric("ok", true).Metric("ops", 7U).Metric("rate", 0.5).Serialize();
  bool ok = Expect(line == R"({"case_id":"paced_nop_sqpoll","engine":"liburing-c","status":"PASS","elapsed_ms":1.5,)"
                           R"("metrics":{"note":"a\"b\\c\u000a","ok":true,"ops":7,"rate":0.5}})"
                           "\n",
                   "serialized record");
  ok &= Expect(!make().Metric("ops", 1).Metric("ops", 2).Serialize(), "repeated metric");
  ok &= Expect(!make().Metric("rate", std::numeric_limits<double>::quiet_NaN()).Serialize(), "non-finite metric");
  ok &= Expect(!CaseRecord("", Engine::kUring, CaseStatus::kPass, 0ns).Serialize(), "missing case");
  ok &= Expect(make().WriteTo(-1).error() == std::errc::bad_file_descriptor, "write failure");
  const auto latency = make().Latency({3, 1, 2, 3, 4, 5}).Serialize();
  ok &= Expect(latency && latency->contains(R"({"samples":3,"p50_ns":1,"p99_ns":2,"p999_ns":3,"p9999_ns":4,"max_ns":5})"),
               "latency metric names");
  return ok;
}

bool SnapshotTracksLiveRing() {
  const auto before = CaptureProcSnapshot();
  if (!Expect(before && before->fds > 0 && before->maps > 0 && before->rss_kib > 0, "initial snapshot")) return false;
  bool ok = true;
  {
    auto engine = uring::Proactor::Builder().Entries(8).Build();
    if (!Expect(engine.has_value(), "a usable io_uring")) return false;
    const auto during = CaptureProcSnapshot();
    ok &= Expect(during && during->fds > before->fds && during->ring_fds == before->ring_fds + 1, "ring descriptor");
    ok &= Expect(during && during->ring_maps > before->ring_maps, "ring mapping");
    ok &= Expect(engine->Shutdown().has_value(), "shutdown");
  }
  const auto after = CaptureProcSnapshot();
  ok &= Expect(after && after->fds == before->fds && after->ring_fds == before->ring_fds, "descriptors return to baseline");
  ok &= Expect(after && after->ring_maps == before->ring_maps, "ring mappings return to baseline");
  return ok;
}

bool SnapshotSeesLockedPages() {
  constexpr std::size_t kBytes = 16384;
  void* const pages = ::mmap(nullptr, kBytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  // Sanitizer runtimes replace mlock() with a function that does nothing.
  if (!Expect(pages != MAP_FAILED && ::syscall(SYS_mlock, pages, kBytes) == 0, "lockable pages")) return false;
  const auto locked = CaptureProcSnapshot();
  const bool released = ::munmap(pages, kBytes) == 0;
  const auto after = CaptureProcSnapshot();
  return Expect(released && locked && after && locked->locked_kib == after->locked_kib + kBytes / 1024, "VmLck delta");
}

bool WindowCountsEveryAllocator() {
  bool ok = true;
  const auto counts = [&](const char* what, auto allocate) {
    const AllocationWindow window;
    void* const pointer = allocate();
    asm volatile("" : : "r"(pointer) : "memory");
    ok &= Expect(pointer != nullptr && window.Count() >= 1, what);
    return pointer;
  };
  ::operator delete(counts("operator new", [] { return ::operator new(24); }));
  ::operator delete(counts("aligned operator new", [] { return ::operator new(64, std::align_val_t{64}); }),
                    std::align_val_t{64});
  std::free(counts("calloc", [] { return std::calloc(3, 8); }));
  void* const grown = counts("malloc", [] { return std::malloc(8); });
  std::free(counts("realloc", [&] { return std::realloc(grown, 4096); }));
  if (!kThreadSanitizer) {
    std::free(counts("aligned_alloc", [] { return std::aligned_alloc(64, 128); }));
    std::free(counts("posix_memalign", [] {
      void* pointer = nullptr;
      return ::posix_memalign(&pointer, 4096, 100) == 0 ? pointer : nullptr;
    }));
  }
  static LatencyHistogram histogram;
  const AllocationWindow quiet;
  const auto start = MonotonicNs();
  const auto snapshot = CaptureProcSnapshot();
  histogram.Record(MonotonicNs() - start);
  ok &= Expect(snapshot && quiet.Count() == 0, "measurement helpers do not allocate");
  return ok;
}

bool PinningMovesTheThread() {
  cpu_set_t allowed;
  if (!Expect(::sched_getaffinity(0, sizeof(allowed), &allowed) == 0, "affinity mask")) return false;
  bool ok = Expect(!PinThread(CPU_SETSIZE), "a CPU outside the mask type is rejected");
  unsigned tried = 0;
  for (unsigned cpu = 0; cpu < CPU_SETSIZE && tried < 2; ++cpu) {
    if (!CPU_ISSET(cpu, &allowed)) continue;
    ++tried;
    ok &= Expect(PinThread(cpu) && ::sched_getcpu() == static_cast<int>(cpu), "the thread runs on the pinned CPU");
  }
  ok &= Expect(::sched_setaffinity(0, sizeof(allowed), &allowed) == 0 && tried > 0, "restored affinity");
  return ok;
}
bool WindowRequiresTheInterposer() {
  const auto window = SyscallWindow::Open();
  return Expect(!window && window.error() == SyscallWindowError::kNotPreloaded, "an error without the interposer");
}

#ifdef URING_QUAL_INTERPOSER
constexpr std::string_view kCountedRun = "counted-run";
constexpr int kWindowRefused = 3;

// The interposer acts from process start, so the counted calls need a program of their own.
int CountedRun() noexcept {
  const auto enter = [](int times) noexcept {
    while (times-- > 0) ::syscall(SYS_io_uring_enter, -1, 0, 0, 0, nullptr, 0);
  };
  enter(3);
  {
    const auto window = SyscallWindow::Open();
    if (!window) return window.error() == SyscallWindowError::kNoCountFile ? kWindowRefused : 1;
    enter(5);
  }
  enter(2);
  return 0;
}

int RunCounted(const std::string& program, const std::string& preload, const std::string& count_file) {
  std::string mode(kCountedRun), path = program, library = "LD_PRELOAD=" + preload;
  std::string counts = "QUAL_SYSCALL_COUNT_FILE=" + count_file;
  char* const arguments[] = {path.data(), mode.data(), nullptr};
  char* const environment[] = {library.data(), counts.data(), nullptr};
  pid_t child = -1;
  int status = -1;
  if (::posix_spawn(&child, path.c_str(), nullptr, nullptr, arguments, environment) != 0) return -1;
  if (::waitpid(child, &status, 0) != child || !WIFEXITED(status)) return -1;
  return WEXITSTATUS(status);
}

bool WindowCountsOnlySteadyCalls() {
  std::array<char, 4096> buffer;
  const auto size = ::readlink("/proc/self/exe", buffer.data(), buffer.size());
  if (!Expect(size > 0 && static_cast<std::size_t>(size) < buffer.size(), "program path")) return false;
  const std::string program(buffer.data(), static_cast<std::size_t>(size));
  const auto preload = program.substr(0, program.rfind('/') + 1) + URING_QUAL_INTERPOSER;
  bool ok = Expect(RunCounted(program, preload, "") == kWindowRefused, "an error without a count file");

  const auto file = uring::sys::UniqueFd::Adopt(::memfd_create("syscall-counts", MFD_CLOEXEC));
  if (!Expect(file.has_value(), "count file")) return false;
  const auto path = "/proc/" + std::to_string(::getpid()) + "/fd/" + std::to_string(file->get());
  ok &= Expect(RunCounted(program, preload, path) == 0, "a counted run");
  const auto length = ::pread(file->get(), buffer.data(), buffer.size(), 0);
  const std::string_view counts(buffer.data(), length > 0 ? static_cast<std::size_t>(length) : 0);
  ok &= Expect(counts.contains(R"("io_uring_enter": 5,)"), "exactly the five calls inside the window");
  ok &= Expect(counts.contains(R"("io_uring_setup": 0,)"), "no other io_uring call");
  return ok;
}
#endif
}  // namespace

int main([[maybe_unused]] int argc, [[maybe_unused]] char** argv) {
#ifdef URING_QUAL_INTERPOSER
  if (argc == 2 && argv[1] == kCountedRun) return CountedRun();
#endif
  constexpr struct {
    const char* name;
    bool (*run)();
  } kTests[] = {
      {"crc_matches_reference_vectors", CrcMatchesReferenceVectors},
      {"frame_rejects_any_changed_byte", FrameRejectsAnyChangedByte},
      {"sequence_reports_loss_and_replay", SequenceReportsLossAndReplay},
      {"histogram_matches_sorted_samples", HistogramMatchesSortedSamples},
      {"record_escapes_and_rejects_bad_input", RecordEscapesAndRejectsBadInput},
      {"snapshot_tracks_live_ring", SnapshotTracksLiveRing},
      {"snapshot_sees_locked_pages", SnapshotSeesLockedPages},
      {"window_counts_every_allocator", WindowCountsEveryAllocator},
      {"pinning_moves_the_thread", PinningMovesTheThread},
      {"window_requires_the_interposer", WindowRequiresTheInterposer},
#ifdef URING_QUAL_INTERPOSER
      {"window_counts_only_steady_calls", WindowCountsOnlySteadyCalls},
#endif
  };
  int failed = 0;
  for (const auto& test : kTests) {
    const bool passed = test.run();
    failed += !passed;
    std::printf("%s %s\n", passed ? "PASS" : "FAIL", test.name);
  }
  std::printf("%zu tests, %d failed\n", std::size(kTests), failed);
  return failed == 0 ? 0 : 1;
}
