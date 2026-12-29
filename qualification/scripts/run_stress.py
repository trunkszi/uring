"""Entry point of the Pillar 3 stress and seccomp fault-injection suite."""

from __future__ import annotations

import errno
import json
import re
import sys
import time
from pathlib import Path

from ledger import QUAL, Execution, RunContext, load_matrix, suite_main

SUITE_NAME = "stress"
FAULT_OPS = ("io_uring_setup", "io_uring_register", "io_uring_enter", "mmap")
FAULT_ERRNOS = (("EINTR", errno.EINTR), ("ENOMEM", errno.ENOMEM), ("EPERM", errno.EPERM))
HIT_RE = re.compile(r"^hits=(\d+)\s*$")


def _budget(case_id: str, mode: str) -> dict:
    for case in load_matrix()[SUITE_NAME]:
        if case["case_id"] == case_id:
            return case["budget"][mode]
    raise KeyError(f"unknown stress case {case_id}")


def parse_hits_text(text: str) -> int | None:
    match = HIT_RE.match(text.strip())
    return int(match.group(1)) if match else None


def parse_fault_probe_output(output: str) -> dict | None:
    for line in output.splitlines():
        if line.startswith('{"fault_probe":'):
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                return None
            if isinstance(data, dict):
                return data
    return None


def evaluate_fault_point(
    op: str,
    errno_name: str,
    call_index: int,
    execution: Execution,
    hit_text: str | None,
) -> tuple[bool, int, str | None]:
    """Validates one seccomp-injected fault run. Any timeout, crash, zero hits, or leak fails."""
    tag = f"{op}/{errno_name}@{call_index}"
    if execution.returncode is None:
        return False, 0, f"{tag}: timed out (see {execution.log_path})"
    if execution.returncode != 0:
        return False, 0, f"{tag}: exited with {execution.returncode} (see {execution.log_path})"
    if hit_text is None:
        return False, 0, f"{tag}: missing QUAL_INJECT_HIT_FILE"
    hits = parse_hits_text(hit_text)
    if hits is None:
        return False, 0, f"{tag}: malformed hit file {hit_text!r}"
    if hits <= 0:
        return False, 0, f"{tag}: hits == 0 (injection never fired)"
    payload = parse_fault_probe_output(execution.output)
    if payload is None:
        return False, hits, f"{tag}: missing fault_probe JSON summary"
    if payload.get("leaked") is not False:
        return False, hits, (
            f"{tag}: resource leak fd_delta={payload.get('fd_delta')} "
            f"ring_fd_delta={payload.get('ring_fd_delta')} "
            f"map_delta={payload.get('map_delta')} ring_map_delta={payload.get('ring_map_delta')}"
        )
    for key in ("fd_delta", "ring_fd_delta", "map_delta", "ring_map_delta"):
        if payload.get(key) != 0:
            return False, hits, f"{tag}: non-zero {key}={payload.get(key)}"
    return True, hits, None


def _adopt_single(ctx: RunContext, case_id: str, done: Execution) -> dict:
    adopted = [row for row in ctx.adopt(done) if row["case_id"] == case_id]
    if len(adopted) == 1:
        return adopted[0]
    if done.returncode is None:
        reason = f"timed out without emitting {case_id}"
    elif done.returncode != 0:
        reason = f"exited with {done.returncode} without emitting {case_id}"
    else:
        reason = f"program exited 0 but emitted {len(adopted)} records for {case_id}"
    return ctx.record(case_id, "FAIL", done, reason=reason)


def _run_fault_injection_campaign(ctx: RunContext, bin_dir: Path, budget: dict) -> dict:
    case_id = "stress_fault_inject_setup_register"
    max_call_index = int(budget["max_call_index"])
    timeout_s = float(budget["timeout_s"])
    interposer = bin_dir / "liburing_fault_inject.so"
    probe = bin_dir / "mode_matrix_stress"
    hit_dir = ctx.out_dir / "fault_hits"
    hit_dir.mkdir(parents=True, exist_ok=True)

    cycles = max(max_call_index + 2, 6)
    per_run_timeout = max(10.0, min(30.0, timeout_s / max(1, len(FAULT_OPS) * len(FAULT_ERRNOS))))
    start = time.monotonic()

    points_total = 0
    points_passed = 0
    total_hits = 0
    failures: list[str] = []
    lines: list[str] = []

    for op in FAULT_OPS:
        for errno_name, errno_val in FAULT_ERRNOS:
            for call_index in range(1, max_call_index + 1):
                points_total += 1
                remaining = timeout_s - (time.monotonic() - start)
                if remaining <= 0:
                    failures.append(f"{op}/{errno_name}@{call_index}: campaign timeout exceeded")
                    lines.append(f"FAIL {op} {errno_name} at={call_index} reason=campaign_timeout")
                    continue
                hit_file = hit_dir / f"{op}_{errno_name}_{call_index}.txt"
                hit_file.unlink(missing_ok=True)
                env = {
                    "LD_PRELOAD": str(interposer),
                    "QUAL_INJECT_OP": op,
                    "QUAL_INJECT_AT": str(call_index),
                    "QUAL_INJECT_ERRNO": str(errno_val),
                    "QUAL_INJECT_HIT_FILE": str(hit_file),
                }
                if op == "mmap":
                    env["QUAL_INJECT_MMAP_FD_ONLY"] = "1"
                argv = [probe, "--fault-probe", "--target-op", op, "--cycles", str(cycles)]
                done = ctx.run(
                    f"fi-{op}-{errno_name}-{call_index}",
                    argv,
                    timeout_s=min(per_run_timeout, remaining),
                    env=env,
                )
                hit_text = hit_file.read_text(errors="replace") if hit_file.exists() else None
                ok, hits, reason = evaluate_fault_point(op, errno_name, call_index, done, hit_text)
                total_hits += hits
                if ok:
                    points_passed += 1
                    lines.append(f"PASS {op} {errno_name} at={call_index} hits={hits} log={done.log_path}")
                else:
                    failures.append(reason or f"{op}/{errno_name}@{call_index}: failed")
                    lines.append(f"FAIL {op} {errno_name} at={call_index} hits={hits} reason={reason}")

    summary_log = ctx.out_dir / "logs" / f"{case_id}.log"
    summary_log.parent.mkdir(parents=True, exist_ok=True)
    summary_log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    elapsed_ms = (time.monotonic() - start) * 1000.0
    summary_exec = Execution(
        command=f"LD_PRELOAD={interposer.name} {probe.name} --fault-probe (max_call_index={max_call_index})",
        log_path=str(summary_log.relative_to(ctx.out_dir)),
        elapsed_ms=elapsed_ms,
        returncode=0 if not failures else 1,
        output="",
    )
    metrics = {
        "points_total": points_total,
        "points_passed": points_passed,
        "total_hits": total_hits,
        "max_call_index": max_call_index,
        "ops_covered": len(FAULT_OPS),
        "errnos_covered": len(FAULT_ERRNOS),
    }
    if failures:
        return ctx.record(case_id, "FAIL", summary_exec, metrics=metrics, reason=failures[0])
    return ctx.record(case_id, "PASS", summary_exec, metrics=metrics)


def run_suite(ctx: RunContext) -> list[dict]:
    (QUAL / "build" / "qual-clang-release" / "tmp").mkdir(parents=True, exist_ok=True)
    bin_dir = ctx.build("release", "uring_fault_inject", "mode_matrix_stress", "signal_overflow_stress")
    work_dir = ctx.out_dir / "work"
    work_dir.mkdir(parents=True, exist_ok=True)
    records: list[dict] = []

    # 1. stress_mode_matrix
    b_matrix = _budget("stress_mode_matrix", ctx.mode)
    entries_arg = ",".join(str(x) for x in b_matrix["ring_entries"])
    done_matrix = ctx.run(
        "stress_mode_matrix",
        [
            bin_dir / "mode_matrix_stress",
            "--case",
            "stress_mode_matrix",
            "--entries",
            entries_arg,
            "--operations",
            str(b_matrix["operations"]),
            "--work-dir",
            str(work_dir),
        ],
        timeout_s=b_matrix["timeout_s"],
    )
    records.append(_adopt_single(ctx, "stress_mode_matrix", done_matrix))

    # 2. stress_signal_overflow
    b_sig = _budget("stress_signal_overflow", ctx.mode)
    sig_entries = ",".join(str(x) for x in b_sig["ring_entries"])
    done_sig = ctx.run(
        "stress_signal_overflow",
        [
            bin_dir / "signal_overflow_stress",
            "--entries",
            sig_entries,
            "--signal-hz",
            str(b_sig["signal_hz"]),
            "--duration-s",
            str(b_sig["duration_s"]),
        ],
        timeout_s=b_sig["timeout_s"],
    )
    records.append(_adopt_single(ctx, "stress_signal_overflow", done_sig))

    # 3. stress_fault_inject_setup_register
    b_fi = _budget("stress_fault_inject_setup_register", ctx.mode)
    records.append(_run_fault_injection_campaign(ctx, bin_dir, b_fi))

    # 4. neg_drop_enobufs_rearm
    b_neg = _budget("neg_drop_enobufs_rearm", ctx.mode)
    done_neg = ctx.run(
        "neg_drop_enobufs_rearm",
        [
            bin_dir / "mode_matrix_stress",
            "--case",
            "neg_drop_enobufs_rearm",
            "--neg-drop-enobufs-rearm",
            "--stall-ms",
            str(b_neg["stall_ms"]),
        ],
        timeout_s=b_neg["timeout_s"],
    )
    records.append(_adopt_single(ctx, "neg_drop_enobufs_rearm", done_neg))

    return records


if __name__ == "__main__":
    sys.exit(suite_main(SUITE_NAME, run_suite))
