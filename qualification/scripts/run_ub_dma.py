"""Require clean sanitizer runs and independently counted DMA lifetime evidence."""

import re
import sys

from ledger import Execution, RunContext, load_matrix, suite_main

SUITE_NAME = "ub_dma"
SAN_CASE = "ub_static_borrows_or_san"
SAN = "san_uring_ub_suite"
DMA = "poisoned_dma_probe"
EXPECTED_SAN_CHECKS = 7


def clean(done: Execution) -> bool:
    return done.returncode == 0 and not getattr(done, "timed_out", False)


def sanitizer_ok(done: Execution, profile: str, seed: int) -> bool:
    if not clean(done):
        return False
    match = re.fullmatch(rf"profile={re.escape(profile)} seed={seed} passed=([1-9][0-9]*)", done.output.strip())
    return match is not None and int(match.group(1)) >= EXPECTED_SAN_CHECKS


def dma_ok(done: Execution, case_id: str, iterations: int) -> bool:
    if not clean(done) or iterations <= 0:
        return False
    expected = f"case={case_id} iterations={iterations}"
    if case_id == "neg_early_release_on_cancel":
        expected += f" efault={iterations} canary={iterations}"
    return done.output.strip() == expected


def sanitizers(ctx: RunContext, case: dict) -> dict:
    key = case["case_id"]
    budget = case["budget"][ctx.mode]
    logs: list[str] = []
    elapsed = 0.0
    last_done: Execution | None = None
    profiles = (
        ("asan-fuzz", {"ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
                       "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1"}),
        ("tsan", {"TSAN_OPTIONS": "halt_on_error=1:second_deadlock_stack=1"}),
    )
    for profile, env in profiles:
        binary = ctx.build(profile, SAN) / SAN
        for seed in range(1, budget["seeds"] + 1):
            remaining = budget["timeout_s"] - elapsed / 1000.0
            if remaining <= 0:
                return ctx.record(key, "FAIL", last_done, metrics={"logs": logs},
                                  reason=f"{profile} seed {seed} exceeded suite timeout")
            done = ctx.run(f"{profile}-{seed}", [binary, seed], timeout_s=remaining, env=env)
            last_done = done
            elapsed += done.elapsed_ms
            logs.append(done.log_path)
            if not sanitizer_ok(done, profile, seed) or elapsed > budget["timeout_s"] * 1000.0:
                return ctx.record(key, "FAIL", done, metrics={"logs": logs},
                                  reason=f"{profile} seed {seed} failed or timed out, exit {done.returncode}")
    if last_done is None:
        return ctx.record(key, "FAIL", reason="no sanitizer runs executed")
    return ctx.record(key, "PASS", last_done,
                      metrics={"logs": logs, "seeds": budget["seeds"], "checks_per_run": EXPECTED_SAN_CHECKS}) | {
        "elapsed_ms": elapsed}


def run_suite(ctx: RunContext) -> list[dict]:
    cases = load_matrix()[SUITE_NAME]
    san = next(case for case in cases if case["case_id"] == SAN_CASE)
    dma = [case for case in cases if case["case_id"] != SAN_CASE]
    try:
        rows = [sanitizers(ctx, san)]
    except (OSError, RuntimeError, ValueError) as error:
        rows = [ctx.record(san["case_id"], "FAIL", reason=str(error))]
    try:
        binary = ctx.build("release", DMA) / DMA
    except (OSError, RuntimeError, ValueError) as error:
        return rows + [ctx.record(case["case_id"], "FAIL", reason=str(error)) for case in dma]
    for case in dma:
        key, budget = case["case_id"], case["budget"][ctx.mode]
        count = budget["iterations"]
        done = ctx.run(key, [binary, key, count], cwd=ctx.out_dir, timeout_s=budget["timeout_s"])
        if dma_ok(done, key, count):
            metrics = {"iterations": count}
            if case["negative_control"]:
                metrics.update(efault=count, canary=count)
            rows.append(ctx.record(key, case["accept"][0], done, metrics=metrics))
        else:
            rows.append(ctx.record(key, "FAIL", done, reason=f"missing DMA evidence or failed exit {done.returncode}"))
    return rows


if __name__ == "__main__":
    sys.exit(suite_main(SUITE_NAME, run_suite))
