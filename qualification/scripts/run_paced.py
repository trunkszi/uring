"""Open-loop latency comparison of uring, the C liburing and epoll.

Every measurement is one process of paced_bench. Latency and allocations come from one run and system
calls from another, because the interposer turns each counted call into a signal delivery.
"""

import json
import os
import statistics
import sys
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from ledger import ENGINE, QUAL, Execution, RunContext, case_engines, load_matrix, suite_main

SUITE_NAME = "paced"
BASELINE = "liburing-c"
POLLED = "paced_direct_iopoll"
PERCENTILES = ("p50_ns", "p99_ns", "p999_ns", "p9999_ns")
MEASURED = (*PERCENTILES, "max_ns", "throughput_ops_s", "steady_allocs")
# io_uring_enter is how a ring works, so it is reported but not forbidden.
FORBIDDEN_CALLS = ("io_uring_setup", "io_uring_register", "mmap", "fcntl")
COUNTING_S = 1
SYSFS = Path("/sys/devices/system")


def io_dir() -> Path:
    """Directory for direct I/O. The build tree is on a disk, unlike many temporary directories."""
    path = QUAL / "build/qual-clang-release/tmp"
    path.mkdir(parents=True, exist_ok=True)
    return path


# --- placement ---


def parse_cpu_list(text: str) -> list[int]:
    cpus = []
    for part in filter(None, text.strip().split(",")):
        first, _, last = part.partition("-")
        cpus += range(int(first), int(last or first) + 1)
    return cpus


def _groups(cores: Iterable[int], key: Callable[[int], object]) -> list[list[int]]:
    groups = {}
    for core in cores:
        groups.setdefault(key(core), []).append(core)
    return list(groups.values())


def core_groups(sysfs: Path = SYSFS, allowed: Iterable[int] | None = None) -> tuple[list, list]:
    """Usable CPUs, one for each physical core, grouped by shared L3 cache and by NUMA node."""

    def listed(path):
        return parse_cpu_list(path.read_text()) if path.exists() else []

    allowed = sorted(os.sched_getaffinity(0) if allowed is None else allowed)
    cores, covered = [], set()
    for cpu in allowed:
        if cpu not in covered:
            cores.append(cpu)
            covered |= {cpu, *listed(sysfs / f"cpu/cpu{cpu}/topology/thread_siblings_list")}
    nodes = {cpu: path.name for path in sysfs.glob("node/node[0-9]*") for cpu in listed(path / "cpulist")}
    return (_groups(cores, lambda cpu: tuple(listed(sysfs / f"cpu/cpu{cpu}/cache/index3/shared_cpu_list"))),
            _groups(cores, nodes.get))


def choose_pairs(l3_domains: list, numa_nodes: list) -> dict[str, tuple[int, int] | None]:
    """Two cores that share an L3 cache, two that do not, two on different nodes. Absent pairs are None."""
    first, *shared = l3_domains[0]
    others = {"same_ccx": shared,
              "cross_ccx": [domain[0] for domain in l3_domains[1:]],
              "cross_numa": [node[0] for node in numa_nodes if first not in node]}
    return {name: (first, cores[0]) if cores else None for name, cores in others.items()}


def placement(case_id: str, pairs: Mapping) -> tuple[int, int] | None:
    if case_id.endswith("cross_numa"):
        # Without a second node the program itself establishes that and reports the skip.
        return pairs["cross_numa"] or pairs["same_ccx"]
    return pairs["cross_ccx" if case_id.endswith("cross_ccx") else "same_ccx"]


# --- verdict of the measurements ---


def violations(steady_allocs: int, steady_extra_syscalls: int) -> list[str]:
    """What breaks the steady-state contract. Positive and negative cases use this one gate."""
    found = []
    if steady_allocs > 0:
        found.append(f"{steady_allocs} heap allocations in the steady state")
    if steady_extra_syscalls > 0:
        found.append(f"{steady_extra_syscalls} setup, register, mmap or fcntl calls in the steady state")
    return found


def leg_order(engines: Iterable[str], rounds: int) -> list[str]:
    """ABBA order for any number of engines, so that slow drift hits all of them equally."""
    engines = list(engines)
    return (engines + engines[::-1]) * rounds


def summarize(legs: list[Mapping]) -> dict:
    """Combines the legs of one engine. The maximum stays a maximum, and the other latencies are medians."""
    return {name: round(statistics.median(leg[name] for leg in legs)) for name in PERCENTILES} | {
        "max_ns": max(leg["max_ns"] for leg in legs),
        "throughput_ops_s": statistics.median(leg["throughput_ops_s"] for leg in legs),
        "steady_allocs": sum(leg["steady_allocs"] for leg in legs),
    }


def paired_ratios(legs: list[Mapping], baseline: list[Mapping]) -> dict:
    """Median over the ABBA pairs of this engine's percentile divided by the baseline's."""
    return {name: round(statistics.median(leg[name] / other[name]
                                          for leg, other in zip(legs, baseline, strict=True)), 3)
            for name in PERCENTILES}


# --- measurements ---


@dataclass(frozen=True)
class Leg:
    """One process of the benchmark. A failure means that its outcome cannot be used."""

    execution: Execution
    status: str = "FAIL"
    metrics: Mapping | None = None
    calls: Mapping[str, int] | None = None
    failure: str | None = None

    @property
    def extra_syscalls(self) -> int:
        return sum(self.calls[name] for name in FORBIDDEN_CALLS)


def last_line(execution: Execution) -> str:
    return (execution.output.strip().splitlines() or ["no message"])[-1]


def read_calls(path: Path) -> dict[str, int]:
    """Totals of the interposer. It writes them at exit, so an absent or partial file is no evidence."""
    calls = json.loads(path.read_text())
    missing = [name for name in (*FORBIDDEN_CALLS, "io_uring_enter") if type(calls.get(name)) is not int]
    if missing:
        raise ValueError(f"no count of {', '.join(missing)}")
    return calls


def read_outcome(output: str, case_id: str, engine: str) -> dict:
    """The one record that a successful run prints."""
    rows = [json.loads(line) for line in output.splitlines() if line.startswith('{"case_id":')]
    if [(row["case_id"], row["engine"]) for row in rows] != [(case_id, engine)]:
        raise ValueError(f"expected one record of {case_id} for {engine}")
    return rows[0]


class Bench:
    """Runs paced_bench for one case."""

    def __init__(self, ctx: RunContext, bin_dir: Path, case: Mapping, cpus: tuple[int, int],
                 workload: str | None = None):
        self.ctx = ctx
        self.bin_dir = bin_dir
        self.case = case
        self.cpus = cpus
        self.workload = workload or case["case_id"]
        self.budget = case["budget"][ctx.mode]

    def leg(self, engine: str, label: str, *extra: str, counting: bool = False) -> Leg:
        name = f"{self.case['case_id']}-{engine}-{label}"
        command = [self.bin_dir / "paced_bench", "--workload", self.workload, "--engine", engine,
                   "--rate", self.budget["rate_ops_s"], "--warmup-s", self.budget["warmup_s"],
                   "--duration-s", COUNTING_S if counting else self.budget["duration_s"],
                   "--cpu", self.cpus[0], "--peer-cpu", self.cpus[1], "--io-dir", io_dir(), *extra]
        env = {}
        calls_path = self.ctx.out_dir / "calls" / f"{name}.json"
        if counting:
            command.append("--count-syscalls")
            calls_path.parent.mkdir(exist_ok=True)
            calls_path.unlink(missing_ok=True)
            env = {"LD_PRELOAD": str(self.bin_dir / "liburing_fault_inject.so"),
                   "QUAL_SYSCALL_COUNT_FILE": str(calls_path)}
        done = self.ctx.run(name, command, timeout_s=self.budget["timeout_s"], env=env)
        if done.returncode != 0:
            ending = "timed out" if done.returncode is None else f"exited with {done.returncode}"
            return Leg(done, failure=f"{engine} {label} {ending}: {last_line(done)}")
        try:
            outcome = read_outcome(done.output, self.workload, engine)
            calls = read_calls(calls_path) if counting else None
            return Leg(done, outcome["status"], outcome["metrics"], calls)
        except (OSError, ValueError, KeyError) as error:
            return Leg(done, failure=f"{engine} {label} left no usable outcome: {error}")

    def row(self, engine: str, legs: list[Leg], status: str, metrics: Mapping,
            reason: str | None = None) -> dict:
        """One record for all legs of an engine. The first leg names the command that reproduces it."""
        executions = [leg.execution for leg in legs]
        logs = [done.log_path for done in executions]
        return self.ctx.record(self.case["case_id"], status, executions[0], engine=engine,
                               metrics={**metrics, "logs": logs}, reason=reason) | {
            "elapsed_ms": sum(done.elapsed_ms for done in executions)}


def compare_engines(bench: Bench) -> list[dict]:
    """Measures every engine of a positive case and builds one row for each."""
    engines = case_engines(bench.case)
    legs = {engine: [] for engine in engines}
    for engine in leg_order(engines, bench.budget["abba_rounds"]):
        legs[engine].append(bench.leg(engine, f"leg{len(legs[engine]) + 1}"))
    counted = {engine: bench.leg(engine, "syscalls", counting=True) for engine in engines}
    comparable = all(leg.status == "PASS" for leg in legs[BASELINE])
    return expose_engine_faults([
        engine_row(bench, engine, legs[engine], counted[engine],
                   legs[BASELINE] if comparable and engine != BASELINE else None) for engine in engines])


def expose_engine_faults(rows: list[dict]) -> list[dict]:
    """Fails an engine that calls a feature missing although another engine used it on the same host.

    Polled reads are exempt, because epoll performs them without polling and proves nothing about it.
    """
    proof = [row["engine"] for row in rows if row["status"] == "PASS"]
    if not proof or rows[0]["case_id"] == POLLED:
        return rows
    return [row if row["status"] != "UNSUPPORTED_KERNEL_FEATURE" else row | {
        "status": "FAIL",
        "metrics": row["metrics"] | {"reason": f"{', '.join(proof)} passed, but: {row['metrics']['reason']}"},
    } for row in rows]


def engine_row(bench: Bench, engine: str, legs: list[Leg], counted: Leg, baseline: list[Leg] | None) -> dict:
    every = [*legs, counted]
    failures = [leg.failure for leg in every if leg.failure]
    if failures:
        return bench.row(engine, every, "FAIL", {}, "; ".join(failures))
    statuses = {leg.status for leg in every}
    if len(statuses) != 1:
        return bench.row(engine, every, "FAIL", {}, f"the legs disagree: {sorted(statuses)}")
    if statuses != {"PASS"}:
        return bench.row(engine, every, statuses.pop(), legs[0].metrics)

    measured = [leg.metrics for leg in legs]
    metrics = {
        **summarize(measured),
        "steady_extra_syscalls": counted.extra_syscalls,
        "ring_enter_calls": counted.calls["io_uring_enter"],
        "counted_operations": counted.metrics["operations"],
        "offered_ops_s": measured[0]["offered_ops_s"],
        "mechanism": measured[0]["mechanism"],
        "cpus": list(bench.cpus),
        "legs": [{name: leg[name] for name in MEASURED} for leg in measured],
    }
    # The uring engine also measures the futex2 system calls without a ring.
    direct = [{name: leg[f"futex2_{name}"] for name in MEASURED}
              for leg in measured if "futex2_p50_ns" in leg]
    if direct:
        metrics["futex2_syscalls"] = summarize(direct)
        metrics["steady_allocs"] += metrics["futex2_syscalls"]["steady_allocs"]
    if "unmatched_configuration" in measured[0]:
        metrics["unmatched_configuration"] = measured[0]["unmatched_configuration"]
    if baseline:
        metrics["ratio_to_liburing_c"] = paired_ratios(measured, [leg.metrics for leg in baseline])
    broken = violations(metrics["steady_allocs"], metrics["steady_extra_syscalls"])
    return bench.row(engine, every, "FAIL" if broken else "PASS", metrics, "; ".join(broken))


def catch_violations(bench: Bench) -> dict:
    """Commits one violation of each kind and requires the gate to report both."""
    allocating = bench.leg(ENGINE, "allocation", "--neg-inject-alloc")
    calling = bench.leg(ENGINE, "syscall", "--neg-inject-syscall", counting=True)
    legs = [allocating, calling]
    failures = [leg.failure or f"unexpected {leg.status}" for leg in legs if leg.status != "PASS"]
    if failures:
        return bench.row(ENGINE, legs, "FAIL", {}, "; ".join(failures))
    metrics = summarize([allocating.metrics]) | {"steady_extra_syscalls": calling.extra_syscalls}
    missed = [name for name, found in (
        ("the heap allocation", violations(metrics["steady_allocs"], 0)),
        ("the fcntl call", violations(0, metrics["steady_extra_syscalls"]))) if not found]
    if missed:
        return bench.row(ENGINE, legs, "FAIL", metrics, f"the gate missed {' and '.join(missed)}")
    return bench.row(ENGINE, legs, "NEG_CAUGHT", metrics)


def run_suite(ctx: RunContext) -> list[dict]:
    if not Path("/usr/lib/x86_64-linux-gnu/liburing.so").exists():
        return ctx.unavailable(SUITE_NAME, "the C liburing development files are not installed")
    bin_dir = ctx.build("release", "paced_bench", "uring_fault_inject")
    pairs = choose_pairs(*core_groups())
    rows = []
    for case in load_matrix()[SUITE_NAME]:
        cpus = placement(case["case_id"], pairs)
        if cpus is None:
            rows += [ctx.record(case["case_id"], "UNAVAILABLE", engine=engine,
                                reason="the host has no two cores in this relation")
                     for engine in case_engines(case)]
        elif case["negative_control"]:
            rows.append(catch_violations(Bench(ctx, bin_dir, case, cpus, workload="paced_nop_event_driven")))
        else:
            rows += compare_engines(Bench(ctx, bin_dir, case, cpus))
    return rows


if __name__ == "__main__":
    sys.exit(suite_main(SUITE_NAME, run_suite))
