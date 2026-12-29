"""Cache-line contention audit with perf c2c, and mixed long-running traffic with a leak gate."""

import json
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

import prepare_host
from ledger import RunContext, load_matrix, suite_main
from run_paced import core_groups, io_dir, last_line, read_outcome

SUITE_NAME = "soak"
CONTENTION = "soak_c2c_hitm"
MIXED = "soak_mixed_stream"
NEGATIVE = "neg_ring_fd_or_mmap_leak"
# Size of IsolatedFutexWord32: two lines, because the L2 prefetcher fetches them in pairs.
ISOLATED_BYTES = 128
NEGATIVE_CYCLE_S = 0.1
# Flags of mixed_soak that leak a ring descriptor, a ring mapping and an anonymous mapping in every cycle.
LEAKS = ("fd", "mmap", "anon")
PERF_DENIED = re.compile(r"permission|not permitted|not supported|perf_event_paranoid", re.IGNORECASE)


def budget(ctx: RunContext, case_id: str) -> Mapping:
    return next(case["budget"][ctx.mode] for case in load_matrix()[SUITE_NAME] if case["case_id"] == case_id)


# --- perf c2c ---


@dataclass
class SharedLine:
    """One line of the shared cache line table. Offsets are the bytes that were accessed."""

    address: int
    hitm: int
    offsets: set[int] = field(default_factory=set)


@dataclass
class C2cReport:
    local_hitm: int
    remote_hitm: int
    load_operations: int
    lines: list[SharedLine]

    @property
    def hitm(self) -> int:
        return self.local_hitm + self.remote_hitm


def parse_c2c_report(text: str) -> C2cReport:
    """Reads the totals, the shared line table and the accessed offsets from the --stdio output."""

    def total(name):
        match = re.search(rf"^\s*{name}\s*:\s*(\d+)\s*$", text, re.MULTILINE)
        if match is None:
            raise ValueError(f"the c2c report has no '{name}'")
        return int(match[1])

    head, separator, pareto = text.partition("Shared Cache Line Distribution Pareto")
    if not separator:
        raise ValueError("the c2c report has no line distribution")
    # Index, address, node, PA count, share of HITMs, total HITMs.
    row = r"^\s+(\d+)\s+0x([0-9a-f]+)\s+\S+\s+\d+\s+[\d.]+%\s+(\d+)\s"
    lines = {int(index): SharedLine(int(address, 16), int(hitm))
             for index, address, hitm in re.findall(row, head, re.MULTILINE)}
    current = None
    for line in pareto.splitlines():
        title = re.match(r"^\s+(\d+)(?:\s+\d+){5}\s+0x([0-9a-f]+)\s*$", line)
        access = re.match(r"^(?:\s+[\d.]+%){5}\s+0x([0-9a-f]+)\s", line)
        if title:
            current = lines.get(int(title[1]))
            if current is None or current.address != int(title[2], 16):
                raise ValueError(f"line {title[1]} differs between the tables of the c2c report")
        elif access and current:
            current.offsets.add(int(access[1], 16))
    return C2cReport(total("Load Local HITM"), total("Load Remote HITM"), total("Load Operations"),
                     list(lines.values()))


def word_accesses(report: C2cReport, address: int) -> dict[int, int]:
    """HITMs of the line by offset from the start of one isolated word, over both lines it occupies."""
    return {line.address - address + offset: line.hitm
            for line in report.lines if address <= line.address < address + ISOLATED_BYTES
            for offset in line.offsets}


def judge_contention(report: C2cReport, work: Mapping) -> str | None:
    """Explains why the profile does not show clean sharing, or returns None."""
    words = {name: word_accesses(report, int(work[f"{name}_address"], 16)) for name in ("request", "answer")}
    if not work["ring_operations"] or not work["futex_handoffs"]:
        return "the load did not run on both structures"
    if report.hitm == 0:
        return "perf sampled no HITM although two cores hand a word back and forth"
    absent = [name for name, accesses in words.items() if not accesses]
    if absent:
        return f"no shared line holds the {' or '.join(absent)} word, so the profile missed the load"
    for name, accesses in words.items():
        strays = sorted(offset for offset in accesses if offset != 0)
        if strays:
            return f"false sharing beside the {name} word at offsets {strays}"
    return None


def audit_contention(ctx: RunContext, bin_dir: Path, perf: Mapping, near: list[int], far: list[int]) -> dict:
    """Profiles a ring and a futex word whose users sit on different L3 caches."""
    if not perf["available"]:
        return ctx.record(CONTENTION, "UNAVAILABLE", reason=perf["detail"])
    limits = budget(ctx, CONTENTION)
    data = ctx.out_dir / "c2c.data"
    data.unlink(missing_ok=True)
    # Without -N perf copies every profiled binary to the home directory.
    record = [perf["path"], "c2c", "record", "-N", "-o"]
    # Errors of perf and of the profiled program look alike, so a program that cannot fail tries perf first.
    trial = ctx.run(f"{CONTENTION}-trial", [*record, "/dev/null", "--", "true"],
                    timeout_s=limits["timeout_s"])
    if trial.returncode != 0:
        status = "UNAVAILABLE" if trial.returncode and PERF_DENIED.search(trial.output) else "FAIL"
        return ctx.record(CONTENTION, status, trial, reason=f"perf c2c record: {last_line(trial)}")
    cpus = [near[0], far[0], near[1], far[1]]
    profiled = ctx.run(f"{CONTENTION}-record", [
        *record, data, "--", bin_dir / "c2c_workload", "--duration-s", limits["duration_s"],
        "--ring-cpu", cpus[0], "--sq-cpu", cpus[1], "--futex-cpu", cpus[2], "--peer-cpu", cpus[3]],
        timeout_s=limits["timeout_s"])
    if profiled.returncode != 0:
        return ctx.record(CONTENTION, "FAIL", profiled, reason=f"profiled workload: {last_line(profiled)}")
    listing = ctx.run(f"{CONTENTION}-report", [perf["path"], "c2c", "report", "-i", data, "--stdio"],
                      timeout_s=limits["timeout_s"], env={"LC_ALL": "C"})
    if listing.returncode != 0:
        return ctx.record(CONTENTION, "FAIL", listing, reason=f"perf c2c report: {last_line(listing)}")
    try:
        report = parse_c2c_report(listing.output)
        work = read_outcome(profiled.output, CONTENTION, "uring")["metrics"]
        problem = judge_contention(report, work)
    except (ValueError, KeyError) as error:
        return ctx.record(CONTENTION, "FAIL", profiled, reason=f"unusable profile: {error}")
    metrics = {
        "hitm": report.hitm,
        "hitm_local": report.local_hitm,
        "hitm_remote": report.remote_hitm,
        "load_operations": report.load_operations,
        "shared_lines": len(report.lines),
        "ring_operations": work["ring_operations"],
        "futex_handoffs": work["futex_handoffs"],
        "cpus": cpus,
        "report_log": listing.log_path,
    }
    for name in ("request", "answer"):
        accesses = word_accesses(report, int(work[f"{name}_address"], 16))
        metrics[f"{name}_word_hitm"] = max(accesses.values(), default=0)
    return ctx.record(CONTENTION, "FAIL" if problem else "PASS", profiled, metrics=metrics, reason=problem)


# --- mixed traffic ---


def run_mixed(ctx: RunContext, bin_dir: Path, case_id: str, label: str, cpus: tuple[int, int, int],
              *options: object) -> dict:
    """Runs mixed_soak once and returns its single row."""
    command = [bin_dir / "mixed_soak", "--cpu", cpus[0], "--sq-cpu", cpus[1], "--peer-cpu", cpus[2],
               "--io-dir", io_dir(), *options]
    done = ctx.run(label, command, timeout_s=budget(ctx, case_id)["timeout_s"])
    try:
        rows = ctx.adopt(done)
    except json.JSONDecodeError:
        rows = []
    if [row["case_id"] for row in rows] == [case_id]:
        return rows[0]
    ending = "timed out" if done.returncode is None else f"exited with {done.returncode}"
    return ctx.record(case_id, "FAIL", done,
                      reason=f"mixed_soak {ending} without a usable record: {last_line(done)}")


def merge_controls(parts: Mapping[str, Mapping]) -> dict:
    """The negative control holds only when the gate caught every kind of leak."""
    missed = [f"{kind}: {row['status']} {row['metrics'].get('reason', '')}".rstrip()
              for kind, row in parts.items() if row["status"] != "NEG_CAUGHT"]
    metrics = {kind: {**row["metrics"], "command": row["command"], "log": row["log_path"]}
               for kind, row in parts.items()}
    return {**next(iter(parts.values())), "status": "FAIL" if missed else "NEG_CAUGHT",
            "metrics": metrics | ({"reason": "; ".join(missed)} if missed else {}),
            "elapsed_ms": sum(row["elapsed_ms"] for row in parts.values())}


def run_suite(ctx: RunContext) -> list[dict]:
    near, *others = core_groups()[0]
    far = others[0] if others else near[2:]
    if len(near) < 2 or len(far) < 2:
        return ctx.unavailable(SUITE_NAME, "the suite needs four physical cores")
    bin_dir = ctx.build("release", "c2c_workload", "mixed_soak")
    rows = [audit_contention(ctx, bin_dir, prepare_host.probe_perf(), near, far)]
    cpus = (near[0], near[1], far[0])
    limits = budget(ctx, MIXED)
    rows.append(run_mixed(ctx, bin_dir, MIXED, MIXED, cpus, "--duration-s", limits["duration_s"],
                          "--teardown-every-s", limits["teardown_every_s"]))
    cycles = budget(ctx, NEGATIVE)["cycles"]
    rows.append(merge_controls({
        kind: run_mixed(ctx, bin_dir, NEGATIVE, f"{NEGATIVE}-{kind}", cpus, "--cycles", cycles,
                        "--teardown-every-s", NEGATIVE_CYCLE_S, f"--neg-leak-{kind}") for kind in LEAKS}))
    return rows


if __name__ == "__main__":
    sys.exit(suite_main(SUITE_NAME, run_suite))
