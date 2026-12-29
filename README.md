# uring

A C++26 single-thread Proactor for completion-driven Linux applications. It uses
native `io_uring` and `futex2` UAPI, C++26 static reflection, and
[`uarch`](https://github.com/trunkszi/uarch) microarchitectural primitives.
Application code uses ordinary `noexcept` calls and explicit state transitions.
There is no executor, coroutine scheduler, exception handling, or RTTI.

[中文说明](README.zh-CN.md)

## Why a caller-owned Proactor?

One worker owns one ring, its operation slab, registered resources, dispatcher,
and business state. Socket, file, timer, and asynchronous futex operations share
that ring. The application decides when to publish work, harvest completions,
and advance its state machines. Completion callbacks run on the issuer thread;
callbacks may stage follow-up operations but must return before driving again.

C++ does not enforce thread confinement in the type system: keep the Proactor
and all its resources on their creating thread. SQPOLL optionally adds a kernel
submission thread; it does not add an application executor.

## Design

```mermaid
flowchart LR
  A[Worker state and dispatcher] --> B[Proactor: stage and drive]
  B --> C[SQ / kernel / CQ]
  C --> D[Copy CQEs and release CQ head]
  D --> A
  B --> E[Generation-checked operation slab]
  B --> F[Registered files and buffers]
```

Default capacity is 2047 active operations and 255 deferred SQE packs, shared
across subsystems. Large tables live in a startup `mmap` arena. Immediate
submissions encode directly into SQ memory. Completion copy-out is bounded to
16 CQEs per pass, and CQ space is released before callbacks run.

Multishot operations retain slots until the terminal CQE. Zero-copy sends retain
slots and storage through primary and notification completions. Cancellation
requests never release the original operation early. Unknown routes increment
`UnroutedCount()` and report `kNoEntry` after valid routes in that batch run.

## Quick start

```cpp
#include <uring/uring.hpp>
using namespace uring;

enum class Routes : std::uint8_t { kNetwork = 1, kStorage = 2 };
int main() {
  auto engine = Proactor::Builder().Entries(16).Build();
  if (!engine) return 1;
  unsigned completed = 0;
  auto dispatcher = MakeRouteDispatcher<Routes>(completed,
      [](Routes, unsigned& count, const Delivery& delivery) noexcept {
        if (delivery.completion.result == 0) ++count;
      });
  engine->BindDispatcher(dispatcher);
  if (!engine->Arm(1, ops::PrepareNop())) return 2;
  auto progress = engine->WaitCompletions(1, std::chrono::seconds(1), dispatcher);
  auto shutdown = engine->ShutdownWith(dispatcher);
  return progress && shutdown && completed == 1 ? 0 : 3;
}
```

`Build()` returns `Result<Proactor>` (`std::expected<Proactor, UringErrorCode>`);
operation and loop methods use `Result<T>` with `UringErrorCode`.
`SingleDispatcher`, `StaticDispatcher`, and `DynamicDispatcher` provide
single-subsystem, compile-time multi-subsystem, and runtime plugin routing.

`BuildScripted()` provides a bounded deterministic backend for tests. It defaults
to 32 SQ and 64 CQ entries and accepts power-of-two sizes up to 64. The CQ
defaults to twice the SQ, so `Entries(64)` also needs `CqEntries(64)`. Its
`ScriptedRing` reports `Fd() == -1` and `IsKernelBacked() == false`.

To adopt an existing `KernelRing`, call
`Proactor::CreateFromBackend(std::move(ring))`. It returns `Result<Proactor>`,
takes the mode and geometry from the ring, and reports `kBadRing` when the ring
has no usable descriptor.

## Four execution modes

| Mode | Builder argument | Loop and admission |
| --- | --- | --- |
| EventDriven | `ProactorMode::EventDriven()` | Kernel waits; sockets, files, timers, futexes. |
| SqPoll | `ProactorMode::SqPoll(SqPollConfig{})` | Kernel SQ thread; use nonblocking `Tick`. |
| IoPoll | `ProactorMode::IoPoll()` | Owner polls storage completions; restricted opcode set. |
| SqPollIoPoll | `ProactorMode::SqPollIoPoll(SqPollConfig{})` | Kernel SQ thread plus storage polling. |

`Entries`, `CqEntries`, `Geometry`, `ShutdownStallTimeout`, `SetupFlags`, and
`EnableOptimizations` configure construction. EventDriven negotiates optional
single-issuer/task-work flags with fallback; requested polling modes stay polling
modes. Inspect `Config().mode` and `Backend().Params().flags` for the requested
mode and negotiated kernel flags. A pinned SQ kernel thread cannot share the
owner's sole allowed CPU. Polling modes require optimizations enabled.

IOPOLL admits NOP, read/write variants including fixed buffers and vectored fixed
I/O, and device commands; socket, timer, futex, and cancellation opcodes are
rejected before consuming an operation slot. Actual storage polling requires an
O_DIRECT-capable device/filesystem with polling support.

## Five loop verbs

| Verb | Behavior |
| --- | --- |
| `Submit()` | Queue pending cancellations, replay deferred work, and submit; returns SQEs accepted by the kernel, or published SQEs under SQPOLL. |
| `PollCompletions(dispatcher)` | Harvest one bounded batch; flush flagged kernel task-work/overflow without submitting pending application SQEs. |
| `WaitCompletions(minimum, timeout, dispatcher)` | EventDriven submit/wait/harvest; minimum must fit the dispatch batch and CQ. |
| `Tick(dispatcher)` | Nonblocking submit/poll/harvest; an idle pass makes no syscall or SQ-tail store. |
| `ShutdownWith(dispatcher)` / `Shutdown()` | Cancel, drain, and close; the latter discards deliveries. |

Busy-poll modes reject blocking waits with `kBusy`; `(0, std::nullopt)` delegates
to `Tick`. Shutdown resets its stall deadline on harvested completions, defaulting
to 320 ms for EventDriven/SqPoll and 5 seconds for storage polling.
`ShutdownWith` also accepts a per-call stall budget and a step limit; exhausting
either returns `kTimedOut`. EventDriven idle drain waits use slices of at most
10 ms. A timeout leaves ownership pending: keep borrowed storage alive, continue
draining, and use pool quarantine/stall retention rather than recycling buffers
still accessible by the kernel.

## Reflected payloads and routes

```cpp
struct Header { std::uint8_t kind; std::uint16_t flags; std::uint32_t len; };
static_assert(PayloadEncodable<Header>);
constexpr auto encoded = EncodePayload(Header{0xff, 0xffff, 0xffffffff});
static_assert(encoded == 0x00ffffffffffffffULL);
static_assert(DecodePayload<Header>(encoded)->len == 0xffffffffU);
```

Unsigned integer fields pack in declaration order, most significant first, with
an exact total width of 1–56 bits. Signed fields, signed or 64-bit-underlying
enums, pointers, and oversized layouts are rejected at compile time; `bool` and
unsigned `enum class` (<=32-bit underlying) are accepted and validated on
decode. Decoding rejects bits outside
the destination layout. `SubsystemsEnum` proves `uint8_t` route values unique
and excludes reserved IDs 0 and 255. `MakeFnDispatcher` accepts a simple closure.
The payload codec is application metadata: tokens retain their framework-owned
slot/member/subsystem/generation encoding; keep payloads in caller-owned state.

## Owned I/O resources

- `FixedFileTable` allocates direct-descriptor slots. Use `ResourceRegistry` as
  the ring-global partition authority when several subsystems register resources.
  Registration turns off automatic slot allocation by the kernel; call
  `ConfigureKernelAllocRange` to give the kernel a nonempty range.
- `ProvidedBufferRing` gives selected receive buffers as move-only `BufferLease`.
  Hold a lease through any send that borrows its bytes. Incremental slices recycle
  only after the final kernel slice and all outstanding leases are released.
  Release every lease before destroying the ring: destruction unregisters it from
  the kernel and panics if a lease is still live. `AcquireBundleLease` rejects
  incremental rings with `kInvalid`.
- `FixedBufferPool::Create(ring, count, length)` owns aligned registered memory.
  `Checkout()` returns a generation-checked handle; `DirectFile::PrepareReadFixed`
  / `PrepareWriteFixed` validates alignment and marks it in flight. Call
  `CompleteInFlight` after the original terminal completion. It reserves the
  ring's complete fixed-buffer table and cannot share that registration with
  another buffer-table owner. If `Arm` fails, call `CancelInFlight` to return the
  buffer to the checked-out state. Destroying a pool with pending I/O never blocks
  on unregistration; the mapping and ring reference are retained instead.
- `DirectFile::Open(path, DirectAccess::kReadWrite)` requires O_DIRECT;
  `SupportsPolledIo()` queries device polling support before choosing IOPOLL.
- `CompletionSocketIo` owns generation-tagged sockets, selected receives, and
  retained send storage. Use `AdoptSocket`, `Receive(..., ReceiveMode::kMultishot)`,
  `Send` or `SendZeroCopy`, `TranslateBatch`, then `CloseSocket`. Creation rejects
  IOPOLL modes (`kIoPoll` and `kSqPollIoPoll`) with `kInvalid`.

  | Operation | Terminal completion |
  | --- | --- |
  | `Send` | `kSent`, `kFailed`, or `kCancelled`. The fixed send slot is released on that event. `Send` does not emit `kSendReleased`. |
  | `SendZeroCopy` | `kSent` on the primary CQE, then `kSendReleased` after both the primary CQE and `IORING_CQE_F_NOTIF` arrive. A failed or cancelled primary without `IORING_CQE_F_MORE` ends at `kFailed` or `kCancelled`. |
  | `CloseSocket` | `kClosed` once the descriptor is closed, or `kFailed` if the close operation reports an error. |
  | Connect | `CompletionSocketIo` has no connect operation and does not emit `kConnected`. |

  On an idle socket, `CloseSocket` arms the close and returns its token. With
  operations in flight it cancels them, returns `kNullToken`, and arms the close
  after the last one finishes. Keep the Proactor alive until then. If a
  cancellation fails, the error is returned and the socket keeps draining.

## Kernel coverage

| Category | Subfamilies |
| --- | --- |
| File and storage | read/write and vectored I/O; fixed/direct descriptors; open/close/fsync/stat; filesystem/xattr operations |
| Network | socket/connect/accept/bind/listen; send/recv/message I/O; multishot/provided/bundled receive; zero-copy send/receive |
| Control and resources | NOP/poll/timer; link/cancel/wait; registration/resource tables; device commands and ring geometry |
| Futex and IPC | synchronous Wake; Wait with absolute deadlines; Requeue; WaitAny vectors and asynchronous ring futex operations |

The UAPI mirror covers 65 operation and 38 registration opcode values. Linux
6.16 is the baseline; mixed rings and newer opcodes require the extended kernel
tier. Descriptor availability does not imply hardware/kernel feature support.
`futex2::sync` supports U32 and writable NUMA words, shared scope by default,
MONOTONIC/REALTIME deadlines, NUMA/MPOL flags, and explicit value-change/time-out
outcomes. For example, `futex2::Wait(futex2::MakeRef(word), expected)` requires
unwrapping the checked reference factory result first. `IsolatedFutexWord32` and
`IsolatedFutexNumaWord32` place a word in its own 128-byte aligned block to avoid
false sharing.

Repeating timers and device commands use `ops::PrepareTimeoutMultishot`,
`ops::PrepareUringCmdMultishot`, and `ops::PrepareUringCmd128Multishot`. The
command forms select buffers from a provided-buffer group. Setting a multishot
flag on the one-shot forms makes `Arm` and `ArmChain` return `kInvalid`.

## Build, test, and examples

CMake 4.0 or newer and reflection-enabled Clang/GCC are required.
The presets configure the compiler toolchain, vcpkg manifest dependencies,
overlay ports and a separate installed-package tree for each build.
`uarch` is required through `find_package(uarch CONFIG REQUIRED)`;
no sibling source checkout is needed. Release and debug presets cover
clang/gcc × glibc/musl; `asan-ubsan` presets cover clang/gcc on glibc only.
Builds use `-fno-exceptions -fno-rtti` and warnings as errors.

```sh
cmake --preset clang-glibc-release
cmake --build --preset clang-glibc-release --parallel 8
ctest --preset clang-glibc-release --output-on-failure --no-tests=error -j 8
```

`CompletionDelegate` is `uarch::Callback<void(std::span<const Delivery>)>`:
a non-owning, two-word callback. `Describe(subsystem)` creates a descriptor;
`uarch::bind<&Receiver::OnBatch>(receiver)` and `uarch::bind<&FreeBatch>()`
also bind directly. The receiver must outlive its registration, and the delivery
span is borrowed only during the call.

`<uring/uring.hpp>` is the facade, including `uring::prelude`.
`ProactorBuilder::Build()` returns `Result<Proactor>`. `Proactor` arm, handle,
and quiesce overloads take a `SubsystemsEnum`. `BasicCompletionSocketIo::MakeDispatcher`
builds a batch dispatcher. `PayloadEncodable` accepts `bool` and unsigned
`enum class` values as well as unsigned integer fields. Link
`uring::uring`; the package uses the header-only `uarch::primitives`
target.

```sh
./do test --preset clang-glibc-debug -t ring_test
./do test --preset clang-glibc-asan-ubsan -t ring_test
./do tidy --preset clang-glibc-debug -t ring_test
./do verify all --preset clang-glibc-debug --all
uv run --project scripts/cli --group dev --frozen pytest -q scripts/cli/tests
```

Routine CI builds the Clang glibc and GCC musl Debug presets, runs core tests on
Clang, and runs Tier 1 verification on both toolchains with
`./do verify all --preset <toolchain>-debug --all`. Documentation-only and
CLI-only pull requests use lightweight checks, but changes to the audit scripts
still run the native jobs. Weekly runs and manual runs with `full_suite` enabled
extend the build, tests, and Tier 1 to the full Debug matrix and add ASan/UBSan,
clang-tidy, and installed package consumer checks.

Jobs use GitHub-hosted runners by default. To move them to self-hosted runners,
set the `CI_RUNNER` repository variable to a JSON label list such as
`["self-hosted","Linux","X64","uring"]`.

| Runnable executable (`build/<preset>/`) | Demonstrates |
| --- | --- |
| `proactor_subsystems` | One thread, reflected routing/payloads, NOP and timer. |
| `fixed_files_and_buffer_ring_tcp_echo` | TCP loopback direct accept, selected receive, lease-backed echo. |
| `completion_socket_io` | Multishot receive, send events, translation and close. |
| `proactor_modes` | Four builders/loops plus aligned DirectFile/FixedBufferPool transfer. |

All four examples are CTest tests with bounded timeouts. Polling setup failures
caused by unavailable permissions/kernel support are printed explicitly by the
modes example; storage transfers use EventDriven when the device lacks polling.
The O_DIRECT transfer step explicitly skips filesystems that do not support it.

### Microarchitecture verification

Tier 1 statically audits the probe objects: LLVM IR signatures and arithmetic
(Clang builds only), register-only ABI, machine-code shape including integer
division, hot and cold section placement, and per-symbol LLVM MCA budgets on
three CPU models.

Tier 2 runs the native `uring_verify` tool, which replays hot paths and compares
their checksums with independently computed values:

```sh
./do verify gem5 -t uring_verify --preset clang-glibc-debug
./do verify pmu -t uring_verify --preset clang-glibc-debug
```

- `gem5` runs `gem5.opt` from `UARCH_GEM5_BIN` or `PATH` at three iteration
  counts and checks cycle linearity, memory-order violations, and branch
  mispredictions. It uses a parametric core model, not vendor silicon.
- `pmu` pins one core and reads hardware counters through `perf_event_open`.

Both gates fail when the simulator or the counters are unavailable. Static checks
do not certify Tier 2 results.
