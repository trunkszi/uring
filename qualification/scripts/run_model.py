"""Check architecture litmus outcomes and the corresponding C11 protocols."""

import re
import shutil
import sys
import time

from ledger import QUAL, Execution, RunContext, load_matrix, suite_main

SUITE_NAME = "model"
MODEL = QUAL / "model"
ARCH = {"x86": "x86_64", "arm64": "aarch64"}
PROTOCOLS = ("sq_tail_release", "cq_head_release", "sqpoll_wakeup_dekker",
             "pbuf_ring_tail_release", "futex2_wait_wake")


def genmc_ok(done: Execution, negative: bool) -> bool:
    if done.returncode is None or getattr(done, "timed_out", False):
        return False
    if not re.search(r"^GenMC v0\.20\.0 ", done.output, re.M):
        return False
    if negative:
        return (done.returncode == 42 and "Error: Non-atomic race!" in done.output
                and "Wna (sqe," in done.output and "Rna (sqe," in done.output)
    counts = re.findall(r"^Number of complete executions explored: (\d+)$", done.output, re.M)
    return (done.returncode == 0 and "No errors were detected." in done.output
            and "Error:" not in done.output and len(counts) == 1 and int(counts[0]) > 0)


def herd_ok(done: Execution, name: str, negative: bool) -> bool:
    if done.returncode != 0 or getattr(done, "timed_out", False):
        return False
    expected = "Sometimes" if negative else "Never"
    observations = re.findall(r"^Observation (\S+) (\w+) (\d+) (\d+)$", done.output, re.M)
    return (len(observations) == 1 and observations[0][:2] == (name, expected)
            and (int(observations[0][2]) > 0) == negative and int(observations[0][3]) > 0)


def commands(case_id: str, negative: bool):
    if negative or case_id.startswith("herd7_"):
        for prefix, arch in ARCH.items():
            if negative or case_id.startswith(f"herd7_{prefix}_"):
                name = case_id.removeprefix(f"herd7_{prefix}_")
                yield name, ["herd7", MODEL / "litmus" / arch / f"{name}.litmus"]
    if negative or case_id == "model_checker_protocol":
        # GenMC bounds apply only to SC. Explore these finite protocols exhaustively.
        for name in (case_id,) if negative else PROTOCOLS:
            for mode in ("--rc11", "--imm"):
                yield name, ["genmc", mode, MODEL / f"genmc_{name}.c"]


def expected_check_count(case_id: str, negative: bool) -> int:
    if negative:
        return len(ARCH) + 2
    if case_id == "model_checker_protocol":
        return len(PROTOCOLS) * 2
    return 1


def check_case(ctx: RunContext, case: dict) -> dict:
    key, negative = case["case_id"], case["negative_control"]
    timeout_s = case["budget"][ctx.mode]["timeout_s"]
    started = time.monotonic()
    deadline = started + timeout_s
    logs: list[str] = []
    failed: Execution | None = None
    last_done: Execution | None = None
    for index, (name, argv) in enumerate(commands(key, negative)):
        if not shutil.which(argv[0]):
            return ctx.record(key, "UNAVAILABLE", reason=f"{argv[0]} is missing")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return ctx.record(key, "FAIL", reason="case timed out", metrics={"logs": logs})
        done = ctx.run(f"{key}-{index}", argv, timeout_s=remaining)
        last_done = done
        logs.append(done.log_path)
        ok = genmc_ok(done, negative) if argv[0] == "genmc" else herd_ok(done, name, negative)
        if not ok and failed is None:
            failed = done
    if failed is not None:
        return ctx.record(key, "FAIL", failed, metrics={"logs": logs},
                          reason=f"unexpected outcome in {failed.log_path}, exit {failed.returncode}")
    want_checks = expected_check_count(key, negative)
    if last_done is None or len(logs) != want_checks:
        return ctx.record(key, "FAIL", last_done, metrics={"logs": logs},
                          reason=f"expected {want_checks} model checks, ran {len(logs)}")
    elapsed_ms = max(0.0, (time.monotonic() - started) * 1000.0)
    return ctx.record(key, "NEG_CAUGHT" if negative else "PASS", last_done,
                      metrics={"logs": logs, "checks": len(logs)}) | {"elapsed_ms": elapsed_ms}


def run_suite(ctx: RunContext) -> list[dict]:
    return [check_case(ctx, case) for case in load_matrix()[SUITE_NAME]]


if __name__ == "__main__":
    sys.exit(suite_main(SUITE_NAME, run_suite))
