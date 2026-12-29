# uring qualification

This directory checks the `uring` library against the running kernel, C
`liburing` and `epoll`. It is a separate CMake project: it reuses the headers
and the vcpkg manifest of the parent repository and changes neither. The same
cases, record format and litmus tests exist in `liburing-rs`, so results from
both libraries can be compared case by case.

## Quick start

Run these commands from the repository root.

```bash
# Probe tools and kernel features. This changes nothing on the host.
python3 -B qualification/scripts/prepare_host.py --check --json

# Run every suite and reconcile the results.
python3 -B qualification/scripts/run.py --suite all --mode quick \
  --prepare --strict-tools --out-dir qualification/out/quick

# Compare with the results of liburing-rs from the same host.
python3 -B qualification/scripts/compare_cross_lang.py \
  --rust <liburing-rs>/results.jsonl \
  --cpp qualification/out/quick/results.jsonl \
  --out qualification/out/compare.md
```

`run.py` exits with 0 only if every case in the selected suites has an accepted
result. A suite without an implementation reports `UNAVAILABLE`, and its
negative control then fails the run. The comparison exits with 0 only if both
files are complete and contain the `paced` suite.

## Layout

```text
specs/      case matrix, record schema and checksums of the shared files
harness/    C++26 support: records, frames, histogram, /proc, steady-state counts
model/      litmus tests for herd7 and models for GenMC
ub_dma/     sanitizer runs and buffers the kernel owns while they are protected
stress/     tiny rings, signal storms and injected system call failures
fuzz/       kernel ABI oracle and libFuzzer targets
paced/      open-loop latency against C liburing and epoll
soak/       false sharing, long mixed load and leak checks
scripts/    host probe, runner, reconciliation and comparison
```

A suite owns its directory and its `scripts/run_<suite>.py`. The top-level
`CMakeLists.txt` adds each suite directory that has a `CMakeLists.txt`.

## Building

| Preset | Purpose |
| :--- | :--- |
| `qual-clang-release` | Latency, stress, fault injection and the ABI oracle |
| `qual-clang-asan-fuzz` | AddressSanitizer, UndefinedBehaviorSanitizer and libFuzzer |
| `qual-clang-tsan` | ThreadSanitizer |

```bash
cd qualification
cmake --preset qual-clang-release
cmake --build --preset qual-clang-release --target qual_harness_unit
build/qual-clang-release/bin/qual_harness_unit
```

Build through the preset. It sets the environment that vcpkg needs if CMake has
to configure the tree again.

The presets need the `clang-glibc` toolchain below `$TOOLCHAIN_ROOT` or
`~/.local/toolchain`. Release programs carry no `RPATH`, link the C++ runtime
statically and contain no path below the home directory. `RunContext.build()`
checks this for every release target it builds.

## Records

Each line of `results.jsonl` describes one case measured with one engine.
`specs/result_schema.json` defines the fields, and `specs/matrix.json` lists the
required cases, engines, accepted statuses and time budgets.

| Status | Accepted when |
| :--- | :--- |
| `PASS` | The case is a positive case |
| `NEG_CAUGHT` | The case is a negative control, for which no other status is accepted |
| `SKIPPED_SINGLE_NUMA`, `UNSUPPORTED_KERNEL_FEATURE` | The matrix lists the status for the case |
| `UNAVAILABLE` | The case is positive and `--strict-tools` is absent |
| `FAIL` | Never |

A missing case, a second record for the same case and engine, or an undeclared
case also fails the run. `summary.json` holds the verdict and every reason for a
failure. A new run deletes both files before it does anything else.

`liburing-rs` holds identical copies of the matrix, the schema, the litmus tests,
`fuzz/abi_oracle_c.c` and `stress/interposer.c`. `specs/SHA256SUMS` records their
checksums, and each run stops if a file differs. Change them in both
repositories together.

## Adding a suite

`scripts/run_<suite>.py` defines `SUITE_NAME` and `run_suite(ctx)`, which
returns a list of records. `RunContext` in `scripts/ledger.py` provides these
operations:

- `build(profile, *targets)` builds named targets in one preset and returns the
  directory of the programs.
- `run(name, argv, timeout_s=...)` runs a child, saves its output and kills its
  process group on timeout. The child sees `LD_PRELOAD` only if `env` sets it.
- `adopt(execution)` turns the lines printed through
  `uring_qual/case_record.hpp` into complete records. After a timeout or a
  nonzero exit every record becomes `FAIL`, so a program must also exit with 0
  when it reports a missing kernel feature.
- `record(case_id, status, execution)` creates a record for a tool that does not
  print one. The suite must check the exit status itself.

Two harness types cover the steady state. `AllocationWindow` counts heap
allocations. `SyscallWindow` limits the counts of the preloaded
`uring_fault_inject` library and returns an error if that library or
`QUAL_SYSCALL_COUNT_FILE` is missing.

Heavy runs hold `/run/lock/uring-qual.lock`. The outermost script takes the lock
and sets `QUAL_LOCK_HELD=1`, so nested scripts do not wait for it.

## Tests

```bash
pytest -q qualification/scripts/test_scripts.py
```
