"""Offline tests of the paced and soak verdicts. Child processes are replaced by their output."""

import json
from itertools import pairwise
from pathlib import Path

import pytest

import ledger
import prepare_host
import run_paced
import run_soak

NOP = "paced_nop_event_driven"
IOPOLL = "paced_direct_iopoll"
CROSS_NUMA = "paced_futex2_cross_numa"
VIOLATING = "neg_paced_alloc_or_syscall"
LEG = {"p50_ns": 100, "p99_ns": 200, "p999_ns": 300, "p9999_ns": 400, "max_ns": 500,
       "throughput_ops_s": 1000.0, "steady_allocs": 0, "offered_ops_s": 1000, "operations": 1000,
       "mechanism": "test"}
CALLS = {"io_uring_setup": 0, "io_uring_register": 0, "mmap": 0, "fcntl": 0, "io_uring_enter": 7}
WORK = {"ring_operations": 9, "futex_handoffs": 9, "request_address": "0x5916a1a57080",
        "answer_address": "0x5916a1a57100"}
# Taken from perf 6.8 on an AMD host, with fewer columns at the end of the rows and fewer lines.
C2C_REPORT = """\
=================================================
            Trace Event Information
=================================================
  Load Operations                   :       7586
  Load Local HITM                   :          2
  Load Remote HITM                  :        500
  LLC Misses to Remote cache (HITM) :      100.0%

=================================================
           Shared Data Cache Line Table
=================================================
#
# Index             Address  Node  PA cnt     Hitm    Total  LclHitm  RmtHitm  records    Loads   Stores
# .....  ..................  ....  ......  .......  .......  .......  .......  .......  .......  .......
#
      0      0x5916a1a57100     0       1   54.20%      271        0      271      287      284        3
      1      0x5916a1a57080     0       1   33.40%      167        0      167      198      197        1
      2  0xffff8c380b3b7000     0       5    0.60%        3        0        3       12       11        1

=================================================
      Shared Cache Line Distribution Pareto
=================================================
#
  ----------------------------------------------------------------------
      0      271        0        0        0        3      0x5916a1a57100
  ----------------------------------------------------------------------
          86.35%    0.00%    0.00%    0.00%    0.00%                 0x0     0       1      0x5916a1a4b1c5
          13.65%    0.00%    0.00%    0.00%  100.00%                 0x0     0       1      0x5916a1a4b0f2

  ----------------------------------------------------------------------
      1      167        0        0        0        1      0x5916a1a57080
  ----------------------------------------------------------------------
         100.00%    0.00%    0.00%    0.00%  100.00%                 0x0     0       1      0x5916a1a4b2d1

  ----------------------------------------------------------------------
      2        3        0        0        0        1  0xffff8c380b3b7000
  ----------------------------------------------------------------------
         100.00%    0.00%    0.00%    0.00%  100.00%                0x18     0       1  0xffffffff9a1b2c3d
"""


PERF = {"available": True, "path": "perf", "detail": ""}


@pytest.fixture
def ctx(tmp_path):
    return ledger.RunContext("quick", tmp_path)


@pytest.fixture
def children(monkeypatch):
    """Replaces every child. The answer gets the argument list and returns the exit code and the output."""

    def install(answer):
        def run(ctx, name, argv, *, timeout_s, env=None, cwd=None):
            argv = [str(arg) for arg in argv]
            code, output = answer(argv)
            assert ("LD_PRELOAD" in (env or {})) == ("--count-syscalls" in argv)
            if "--count-syscalls" in argv:
                calls = CALLS | {"fcntl": int("--neg-inject-syscall" in argv)}
                Path(env["QUAL_SYSCALL_COUNT_FILE"]).write_text(json.dumps(calls))
            return ledger.Execution(" ".join(argv), f"logs/{name}.log", 1.0, code, output)

        monkeypatch.setattr(ledger.RunContext, "run", run)

    return install


def printed(case_id, engine="uring", status="PASS", **metrics):
    return json.dumps({"case_id": case_id, "engine": engine, "status": status, "elapsed_ms": 1.0,
                       "metrics": metrics}, separators=(",", ":")) + "\n"


def paced_answer(status="PASS", **changes):
    def answer(argv):
        option = dict(pairwise(argv))
        metrics = LEG | changes | ({"steady_allocs": 1} if "--neg-inject-alloc" in argv else {})
        return 0, printed(option["--workload"], option["--engine"], status, **metrics)

    return answer


def paced_bench(ctx, case_id, workload=None):
    case = next(case for case in ledger.load_matrix()["paced"] if case["case_id"] == case_id)
    return run_paced.Bench(ctx, Path("bin"), case, (0, 1), workload)


def soak_row(status, **metrics):
    return {"status": status, "metrics": metrics, "command": "mixed_soak", "log_path": "log",
            "elapsed_ms": 1.0}


# --- paced ---


def by_engine(**answers):
    """Answers for some engines, and clean legs for the others."""
    def answer(argv):
        return answers.get(argv[argv.index("--engine") + 1].replace("-", "_"), paced_answer())(argv)

    return answer


def test_clean_legs_pass_for_every_engine(ctx, children):
    children(paced_answer())
    rows = run_paced.compare_engines(paced_bench(ctx, NOP))
    assert [(row["engine"], row["status"]) for row in rows] == [
        ("uring", "PASS"), ("liburing-c", "PASS"), ("epoll", "PASS")]
    for row in rows:
        ledger.validate_record(row)
        assert (row["metrics"]["steady_allocs"], row["metrics"]["steady_extra_syscalls"]) == (0, 0)
    assert rows[0]["metrics"]["ratio_to_liburing_c"]["p99_ns"] == 1


def test_steady_allocation_fails_the_case(ctx, children):
    children(paced_answer(steady_allocs=1))
    rows = run_paced.compare_engines(paced_bench(ctx, NOP))
    assert {row["status"] for row in rows} == {"FAIL"}
    assert "heap allocations" in rows[0]["metrics"]["reason"]


def test_direct_futex_allocation_fails(ctx, children):
    direct = {f"futex2_{name}": LEG[name] for name in run_paced.MEASURED}
    children(by_engine(uring=paced_answer(**direct)))
    bench = paced_bench(ctx, "paced_futex2_same_ccx")
    assert {row["status"] for row in run_paced.compare_engines(bench)} == {"PASS"}
    children(by_engine(uring=paced_answer(**direct | {"futex2_steady_allocs": 1})))
    row = run_paced.compare_engines(bench)[0]
    # Two latency legs measure the direct calls.
    assert (row["status"], row["metrics"]["steady_allocs"]) == ("FAIL", 2)


def test_ratio_divides_by_the_c_engine(ctx, children):
    children(by_engine(uring=paced_answer(p99_ns=50),
                       liburing_c=paced_answer(unmatched_configuration="no flag")))
    uring, baseline, epoll = (row["metrics"] for row in run_paced.compare_engines(paced_bench(ctx, NOP)))
    assert (uring["ratio_to_liburing_c"]["p99_ns"], epoll["ratio_to_liburing_c"]["p99_ns"]) == (0.25, 1)
    assert baseline["unmatched_configuration"] == "no flag"


def test_legs_must_agree_on_the_status(ctx, children):
    missing = paced_answer("UNSUPPORTED_KERNEL_FEATURE", reason="no polling")
    children(lambda argv: (missing if "--count-syscalls" in argv else paced_answer())(argv))
    rows = run_paced.compare_engines(paced_bench(ctx, IOPOLL))
    assert {row["status"] for row in rows} == {"FAIL"}


@pytest.mark.parametrize(("case_id", "status"), [
    ("paced_direct_fixed_io", "FAIL"), (IOPOLL, "UNSUPPORTED_KERNEL_FEATURE")])
def test_lone_missing_feature_is_an_engine_fault(ctx, children, case_id, status):
    children(by_engine(uring=paced_answer("UNSUPPORTED_KERNEL_FEATURE", reason="Invalid argument")))
    rows = run_paced.compare_engines(paced_bench(ctx, case_id))
    ledger.validate_record(rows[0])
    assert [row["status"] for row in rows] == [status, "PASS", "PASS"]
    assert "Invalid argument" in rows[0]["metrics"]["reason"]


@pytest.mark.parametrize("name", run_paced.FORBIDDEN_CALLS)
def test_steady_syscall_fails_the_case(ctx, children, monkeypatch, name):
    monkeypatch.setitem(CALLS, name, 1)
    children(paced_answer())
    monkeypatch.setattr(run_paced, "read_calls", lambda path: CALLS)
    rows = run_paced.compare_engines(paced_bench(ctx, NOP))
    assert {row["status"] for row in rows} == {"FAIL"}
    assert "1 setup, register, mmap or fcntl calls" in rows[0]["metrics"]["reason"]


@pytest.mark.parametrize(("case_id", "status"), [
    (IOPOLL, "UNSUPPORTED_KERNEL_FEATURE"), ("paced_direct_fixed_io", "UNSUPPORTED_KERNEL_FEATURE"),
    (CROSS_NUMA, "SKIPPED_SINGLE_NUMA")])
def test_host_limits_keep_their_status(ctx, children, case_id, status):
    children(paced_answer(status, reason="host limit"))
    row = run_paced.compare_engines(paced_bench(ctx, case_id))[0]
    ledger.validate_record(row)
    assert (row["status"], row["metrics"]["reason"]) == (status, "host limit")


@pytest.mark.parametrize("answer", [
    lambda argv: (None, printed(NOP, argv[4], **LEG)),
    lambda argv: (1, printed(NOP, argv[4], **LEG)),
    lambda argv: (0, "no record\n"),
    lambda argv: (0, printed(NOP, "epoll" if argv[4] == "uring" else "uring", **LEG))])
def test_unusable_leg_fails(ctx, children, answer):
    children(answer)
    assert {row["status"] for row in run_paced.compare_engines(paced_bench(ctx, NOP))} == {"FAIL"}


def test_missing_count_is_no_evidence(tmp_path):
    path = tmp_path / "calls.json"
    path.write_text(json.dumps({name: count for name, count in CALLS.items() if name != "mmap"}))
    with pytest.raises(ValueError, match="mmap"):
        run_paced.read_calls(path)


def test_paced_control_needs_both_violations(ctx, children, monkeypatch):
    children(paced_answer())
    row = run_paced.catch_violations(paced_bench(ctx, VIOLATING, NOP))
    ledger.validate_record(row)
    assert row["status"] == "NEG_CAUGHT"
    assert (row["metrics"]["steady_allocs"], row["metrics"]["steady_extra_syscalls"]) == (1, 1)
    monkeypatch.setattr(run_paced, "read_calls", lambda path: CALLS)
    missed = run_paced.catch_violations(paced_bench(ctx, VIOLATING, NOP))
    assert (missed["status"], missed["metrics"]["reason"]) == ("FAIL", "the gate missed the fcntl call")


def test_legs_combine_without_hiding_the_worst():
    fast, slow = LEG, LEG | {"p99_ns": 400, "max_ns": 9000, "steady_allocs": 2}
    combined = run_paced.summarize([fast, slow, fast])
    assert (combined["p99_ns"], combined["max_ns"], combined["steady_allocs"]) == (200, 9000, 2)
    assert run_paced.leg_order(["a", "b"], 2) == ["a", "b", "b", "a", "a", "b", "b", "a"]


@pytest.mark.parametrize(("numa_nodes", "expected"), [([[0, 1, 2, 3]], (0, 1)), ([[0, 1], [2, 3]], (0, 2))])
def test_placement_follows_the_topology(numa_nodes, expected):
    pairs = run_paced.choose_pairs([[0, 1], [2, 3]], numa_nodes)
    assert run_paced.placement("paced_futex2_same_ccx", pairs) == (0, 1)
    assert run_paced.placement("paced_futex2_cross_ccx", pairs) == (0, 2)
    assert run_paced.placement(CROSS_NUMA, pairs) == expected


def test_core_groups_skip_smt_siblings(tmp_path):
    for cpu, (siblings, l3) in enumerate([("0,2", "0,2"), ("1,3", "1,3"), ("0,2", "0,2"), ("1,3", "1,3")]):
        base = tmp_path / f"cpu/cpu{cpu}"
        for name, text in (("topology/thread_siblings_list", siblings), ("cache/index3/shared_cpu_list", l3)):
            (base / name).parent.mkdir(parents=True)
            (base / name).write_text(text + "\n")
    (tmp_path / "node/node0").mkdir(parents=True)
    (tmp_path / "node/node0/cpulist").write_text("0-3\n")
    assert run_paced.core_groups(tmp_path, [0, 1, 2, 3]) == ([[0], [1]], [[0, 1]])


# --- soak ---


def test_c2c_report_locates_shared_words():
    report = run_soak.parse_c2c_report(C2C_REPORT)
    assert (report.hitm, report.remote_hitm, report.load_operations, len(report.lines)) == (502, 500, 7586, 3)
    assert run_soak.word_accesses(report, 0x5916A1A57100) == {0: 271}
    assert run_soak.word_accesses(report, 0x5916A1A57080) == {0: 167}
    assert run_soak.judge_contention(report, WORK) is None


@pytest.mark.parametrize(("old", "new", "work", "reason"), [
    ("500\n", "0\n", {}, None),
    ("  Load Local HITM                   :          2\n  Load Remote HITM                  :        500",
     "  Load Local HITM                   :          0\n  Load Remote HITM                  :          0",
     {}, "no HITM"),
    (" 0x0     0       1      0x5916a1a4b2d1", "0x40     0       1      0x5916a1a4b2d1", {},
     "false sharing beside the request word"),
    ("", "", {"request_address": "0x1000", "answer_address": "0x2000"}, "the request or answer word"),
    ("", "", {"answer_address": "0x2000"}, "the answer word"),
    ("", "", {"futex_handoffs": 0}, "did not run")])
def test_contention_verdict_names_the_problem(old, new, work, reason):
    problem = run_soak.judge_contention(run_soak.parse_c2c_report(C2C_REPORT.replace(old, new)), WORK | work)
    assert problem is None if reason is None else reason in problem


@pytest.mark.parametrize("text", ["", C2C_REPORT.partition("      Shared Cache Line")[0],
                                  C2C_REPORT.replace("3      0x5916a1a57100", "3      0x5916a1a57140")])
def test_inconsistent_c2c_report_is_rejected(text):
    with pytest.raises(ValueError, match="c2c report"):
        run_soak.parse_c2c_report(text)


@pytest.mark.parametrize(("trial", "status"), [
    ((255, "Consider adjusting /proc/sys/kernel/perf_event_paranoid setting\n"), "UNAVAILABLE"),
    ((1, "failed to open the data file\n"), "FAIL"),
    ((None, "Permission denied\n"), "FAIL")])
def test_only_a_denied_perf_is_unavailable(ctx, children, trial, status):
    children(lambda argv: trial)
    row = run_soak.audit_contention(ctx, Path("bin"), PERF, [0, 1], [8, 9])
    ledger.validate_record(row)
    assert (row["status"], row["command"].split()[-1]) == (status, "true")


@pytest.mark.parametrize(("record", "report", "status"), [
    ((0, printed(run_soak.CONTENTION, **WORK)), (0, C2C_REPORT), "PASS"),
    ((1, "c2c_workload: cannot set up the ring: Operation not permitted\n"), None, "FAIL"),
    ((255, "Failed to collect 'ibs_op//' for the workload: Permission denied\n"), None, "FAIL"),
    ((None, ""), None, "FAIL"),
    ((0, printed(run_soak.CONTENTION, **WORK)), (0, "nothing"), "FAIL"),
    ((0, ""), (0, C2C_REPORT), "FAIL"),
    ((0, printed(run_soak.CONTENTION, **WORK)), (1, C2C_REPORT), "FAIL")])
def test_c2c_audit_status(ctx, children, record, report, status):
    children(lambda argv: report if "report" in argv else (0, "") if argv[-1] == "true" else record)
    row = run_soak.audit_contention(ctx, Path("bin"), PERF, [0, 1], [8, 9])
    ledger.validate_record(row)
    assert row["status"] == status


def test_absent_perf_is_unavailable(ctx):
    perf = {"available": False, "path": None, "detail": "no perf"}
    row = run_soak.audit_contention(ctx, Path("bin"), perf, [0, 1], [8, 9])
    assert (row["status"], row["metrics"]["reason"]) == ("UNAVAILABLE", "no perf")


@pytest.mark.parametrize(("code", "output", "status"), [
    (0, printed(run_soak.MIXED, cycles=10), "PASS"),
    (1, printed(run_soak.MIXED, status="FAIL", reason="leaked fds +1"), "FAIL"),
    (1, "mixed_soak: cannot verify the order of the frames: Protocol error\n", "FAIL"),
    (None, printed(run_soak.MIXED, cycles=10), "FAIL"),
    (0, "", "FAIL"),
    (0, '{"case_id": truncated', "FAIL"),
    (0, printed(run_soak.NEGATIVE, status="NEG_CAUGHT"), "FAIL")])
def test_mixed_soak_needs_its_own_record(ctx, children, code, output, status):
    children(lambda argv: (code, output))
    row = run_soak.run_mixed(ctx, Path("bin"), run_soak.MIXED, "soak", (0, 1, 8))
    ledger.validate_record(row)
    assert (row["case_id"], row["status"]) == (run_soak.MIXED, status)


@pytest.mark.parametrize("missed", [*run_soak.LEAKS, None])
def test_leak_control_needs_every_kind(missed):
    rows = {kind: soak_row("NEG_CAUGHT", cycles=20) for kind in run_soak.LEAKS}
    if missed:
        rows[missed] = soak_row("FAIL", reason="no leak at the end")
    merged = run_soak.merge_controls(rows)
    assert merged["status"] == ("FAIL" if missed else "NEG_CAUGHT")
    if missed:
        assert merged["metrics"]["reason"] == f"{missed}: FAIL no leak at the end"


def test_soak_suite_covers_the_matrix(ctx, children, monkeypatch):
    def answer(argv):
        if "c2c" in argv:
            return (0, printed(run_soak.CONTENTION, **WORK)) if "record" in argv else (0, C2C_REPORT)
        leaks = [arg for arg in argv if arg.startswith("--neg-leak-")]
        return 0, (printed(run_soak.NEGATIVE, status="NEG_CAUGHT", leaked=leaks) if leaks
                   else printed(run_soak.MIXED, cycles=1))

    children(answer)
    monkeypatch.setattr(ledger.RunContext, "build", lambda ctx, profile, *targets: Path("bin"))
    monkeypatch.setattr(prepare_host, "probe_perf", lambda: PERF)
    monkeypatch.setattr(run_soak, "core_groups", lambda: ([[0, 1], [8, 9]], [[0, 1, 8, 9]]))
    rows = run_soak.run_suite(ctx)
    assert [(row["case_id"], row["status"]) for row in rows] == [
        (run_soak.CONTENTION, "PASS"), (run_soak.MIXED, "PASS"), (run_soak.NEGATIVE, "NEG_CAUGHT")]
    assert [rows[2]["metrics"][kind]["leaked"] for kind in ("fd", "mmap", "anon")] == [
        ["--neg-leak-fd"], ["--neg-leak-mmap"], ["--neg-leak-anon"]]
    monkeypatch.setattr(run_soak, "core_groups", lambda: ([[0, 1, 2]], [[0, 1, 2]]))
    assert {row["status"] for row in run_soak.run_suite(ctx)} == {"UNAVAILABLE"}
