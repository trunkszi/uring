"""Offline unit tests for model-checking and UB/DMA qualification runners."""

from pathlib import Path

import pytest

import ledger
import run_model
import run_ub_dma

GENMC_OK_OUT = (
    "GenMC v0.20.0 (LLVM 20.1.2)\n"
    "No errors were detected.\n"
    "Number of complete executions explored: 3\n"
)
GENMC_NEG_OUT = (
    "GenMC v0.20.0 (LLVM 20.1.2)\n"
    "Error: Non-atomic race!\n"
    "\t(0, 2): Wna (sqe, 1) genmc_neg_missing_sq_release.c:10\n"
    "\t(1, 2): Rna (sqe, 1) [(0, 2)] genmc_neg_missing_sq_release.c:17\n"
)


@pytest.fixture
def ctx(tmp_path):
    return ledger.RunContext("quick", tmp_path / "out")


def execution(returncode: int | None = 0, output: str = "", log_path: str = "logs/run.log") -> ledger.Execution:
    return ledger.Execution("cmd", log_path, 2.0, returncode, output)


def parse_san_opts(raw: str) -> set[str]:
    return {item.strip() for item in raw.split(":") if item.strip()}


# --- model runner tests -----------------------------------------------------------------------


def test_genmc_ok_positive_and_negative():
    assert run_model.genmc_ok(execution(0, GENMC_OK_OUT), negative=False)
    assert not run_model.genmc_ok(execution(0, GENMC_OK_OUT.replace("explored: 3", "explored: 0")), negative=False)
    assert not run_model.genmc_ok(execution(1, GENMC_OK_OUT), negative=False)
    assert not run_model.genmc_ok(execution(None, GENMC_OK_OUT), negative=False)
    assert not run_model.genmc_ok(execution(0, GENMC_OK_OUT + "Error: race\n"), negative=False)
    assert not run_model.genmc_ok(execution(0, GENMC_OK_OUT.replace("v0.20.0", "v0.19.0")), negative=False)

    assert run_model.genmc_ok(execution(42, GENMC_NEG_OUT), negative=True)
    assert not run_model.genmc_ok(execution(0, GENMC_OK_OUT), negative=True)
    assert not run_model.genmc_ok(execution(None, GENMC_NEG_OUT), negative=True)
    assert not run_model.genmc_ok(execution(42, GENMC_NEG_OUT.replace("Wna (sqe,", "Wna (other,")), negative=True)


def test_herd_ok_positive_and_negative():
    never = "Test sq_tail_release Allowed\nObservation sq_tail_release Never 0 3\n"
    sometimes = "Test neg_missing_sq_release Allowed\nObservation neg_missing_sq_release Sometimes 1 3\n"
    assert run_model.herd_ok(execution(0, never), "sq_tail_release", negative=False)
    assert not run_model.herd_ok(execution(0, never), "other_test", negative=False)
    assert not run_model.herd_ok(execution(0, sometimes), "neg_missing_sq_release", negative=False)
    assert not run_model.herd_ok(execution(1, never), "sq_tail_release", negative=False)
    assert not run_model.herd_ok(execution(None, never), "sq_tail_release", negative=False)
    assert not run_model.herd_ok(execution(0, "Observation sq_tail_release Never 0 0\n"), "sq_tail_release", negative=False)

    assert run_model.herd_ok(execution(0, sometimes), "neg_missing_sq_release", negative=True)
    assert not run_model.herd_ok(
        execution(0, "Observation neg_missing_sq_release Never 0 3\n"), "neg_missing_sq_release", negative=True
    )


def test_model_checker_rejects_bad_genmc(ctx, monkeypatch):
    case = next(c for c in ledger.load_matrix()["model"] if c["case_id"] == "model_checker_protocol")
    monkeypatch.setattr(run_model.shutil, "which", lambda tool: f"/usr/bin/{tool}")
    invoked: list[tuple[str, str]] = []

    def ok_run(self, name, argv, *, timeout_s, env=None, cwd=None):
        del self, timeout_s, env, cwd
        assert argv[0] == "genmc"
        invoked.append((argv[1], Path(argv[2]).name))
        return execution(0, GENMC_OK_OUT, f"logs/{name}.log")

    # All 10 checks MUST cover all 5 distinct protocols across both --rc11 and --imm.
    monkeypatch.setattr(ledger.RunContext, "run", ok_run)
    ok_row = run_model.check_case(ctx, case)
    assert ok_row["status"] == "PASS" and ok_row["metrics"]["checks"] == 10
    expected_pairs = {
        (mode, f"genmc_{proto}.c")
        for proto in run_model.PROTOCOLS
        for mode in ("--rc11", "--imm")
    }
    assert len(invoked) == 10
    assert set(invoked) == expected_pairs

    # Any single failing / 0-execution / timed-out GenMC invocation MUST fail the case.
    for bad_exec in (
        execution(42, GENMC_NEG_OUT, "logs/bad.log"),
        execution(0, GENMC_OK_OUT.replace("explored: 3", "explored: 0"), "logs/zero.log"),
        execution(None, GENMC_OK_OUT, "logs/timeout.log"),
    ):
        def fake_run(self, name, argv, *, timeout_s, env=None, cwd=None, _bad=bad_exec):
            del self, argv, timeout_s, env, cwd
            if name.endswith("-7"):
                return _bad
            return execution(0, GENMC_OK_OUT, f"logs/{name}.log")

        monkeypatch.setattr(ledger.RunContext, "run", fake_run)
        bad_row = run_model.check_case(ctx, case)
        assert bad_row["status"] == "FAIL"


def test_model_suite_covers_both_arches(ctx, monkeypatch):
    monkeypatch.setattr(run_model.shutil, "which", lambda tool: f"/usr/bin/{tool}")
    seen_herd: list[tuple[str, str]] = []
    seen_genmc: list[tuple[str, str, str]] = []

    def fake_run(self, name, argv, *, timeout_s, env=None, cwd=None):
        del self, timeout_s, env, cwd
        case_id = name.rsplit("-", 1)[0]
        if argv[0] == "herd7":
            path = Path(argv[1])
            seen_herd.append((path.parent.name, path.name))
            verdict = "Sometimes 1 3" if case_id == "neg_missing_sq_release" else "Never 0 3"
            return execution(0, f"Observation {path.stem} {verdict}\n", f"logs/{name}.log")
        assert argv[0] == "genmc"
        seen_genmc.append((case_id, argv[1], Path(argv[2]).name))
        if case_id == "neg_missing_sq_release":
            return execution(42, GENMC_NEG_OUT, f"logs/{name}.log")
        return execution(0, GENMC_OK_OUT, f"logs/{name}.log")

    monkeypatch.setattr(ledger.RunContext, "run", fake_run)
    rows = run_model.run_suite(ctx)
    assert ledger.reconcile(rows, ["model"], "quick", strict=True) == []

    expected_herd = {
        (arch, f"{proto}.litmus")
        for arch in ("x86_64", "aarch64")
        for proto in (*run_model.PROTOCOLS, "neg_missing_sq_release")
    }
    assert len(seen_herd) == 12 and set(seen_herd) == expected_herd

    expected_genmc = {
        ("model_checker_protocol", mode, f"genmc_{proto}.c")
        for proto in run_model.PROTOCOLS
        for mode in ("--rc11", "--imm")
    } | {
        ("neg_missing_sq_release", mode, "genmc_neg_missing_sq_release.c")
        for mode in ("--rc11", "--imm")
    }
    assert len(seen_genmc) == 12 and set(seen_genmc) == expected_genmc


def test_model_negative_requires_four_checks(ctx, monkeypatch):
    case = next(c for c in ledger.load_matrix()["model"] if c["case_id"] == "neg_missing_sq_release")
    monkeypatch.setattr(run_model.shutil, "which", lambda tool: f"/usr/bin/{tool}")
    herd_hit = "Observation neg_missing_sq_release Sometimes 1 3\n"
    herd_miss = "Observation neg_missing_sq_release Never 0 3\n"

    def make_runner(miss_index: int | None):
        def fake_run(self, name, argv, *, timeout_s, env=None, cwd=None):
            del self, timeout_s, env, cwd
            idx = int(name.rsplit("-", 1)[1])
            if argv[0] == "herd7":
                out = herd_miss if idx == miss_index else herd_hit
                return execution(0, out, f"logs/{name}.log")
            if idx == miss_index:
                return execution(0, GENMC_OK_OUT, f"logs/{name}.log")
            return execution(42, GENMC_NEG_OUT, f"logs/{name}.log")

        return fake_run

    monkeypatch.setattr(ledger.RunContext, "run", make_runner(None))
    caught = run_model.check_case(ctx, case)
    assert caught["status"] == "NEG_CAUGHT" and caught["metrics"]["checks"] == 4

    # Missing ANY one of x86 herd7, arm64 herd7, GenMC RC11, or GenMC IMM MUST FAIL.
    for miss_index in range(4):
        monkeypatch.setattr(ledger.RunContext, "run", make_runner(miss_index))
        missed = run_model.check_case(ctx, case)
        assert missed["status"] == "FAIL"


def test_missing_tool_fails_strict(ctx, monkeypatch):
    monkeypatch.setattr(run_model.shutil, "which", lambda tool: None if tool == "genmc" else "/usr/bin/herd7")
    monkeypatch.setattr(
        ledger.RunContext,
        "run",
        lambda self, name, argv, *, timeout_s, env=None, cwd=None: execution(
            0, f"Observation {Path(argv[1]).stem} Never 0 3\n", f"logs/{name}.log"
        ),
    )
    rows = run_model.run_suite(ctx)
    by_id = {row["case_id"]: row for row in rows}
    assert by_id["model_checker_protocol"]["status"] == "UNAVAILABLE"
    assert by_id["neg_missing_sq_release"]["status"] == "UNAVAILABLE"
    problems = ledger.reconcile(rows, ["model"], "quick", strict=False)
    assert any("neg_missing_sq_release" in p for p in problems)
    strict_problems = ledger.reconcile(rows, ["model"], "quick", strict=True)
    assert any("model_checker_protocol" in p for p in strict_problems)


# --- ub_dma runner tests ----------------------------------------------------------------------


def test_sanitizer_ok_bounds():
    ok = execution(0, f"profile=asan-fuzz seed=1 passed={run_ub_dma.EXPECTED_SAN_CHECKS}\n")
    assert run_ub_dma.sanitizer_ok(ok, "asan-fuzz", 1)
    assert not run_ub_dma.sanitizer_ok(execution(0, "profile=asan-fuzz seed=1 passed=0\n"), "asan-fuzz", 1)
    assert not run_ub_dma.sanitizer_ok(execution(0, "profile=asan-fuzz seed=1 passed=1\n"), "asan-fuzz", 1)
    assert not run_ub_dma.sanitizer_ok(execution(1, ok.output), "asan-fuzz", 1)
    assert not run_ub_dma.sanitizer_ok(execution(None, ok.output), "asan-fuzz", 1)
    assert not run_ub_dma.sanitizer_ok(execution(0, "WARNING: leak\n" + ok.output), "asan-fuzz", 1)
    assert not run_ub_dma.sanitizer_ok(ok, "tsan", 1)


def test_sanitizer_runner_checks_profiles(ctx, tmp_path, monkeypatch):
    case = next(c for c in ledger.load_matrix()["ub_dma"] if c["case_id"] == run_ub_dma.SAN_CASE)
    seen_envs: list[tuple[str, dict]] = []
    monkeypatch.setattr(ledger.RunContext, "build", lambda self, profile, *targets: tmp_path / profile)

    def ok_run(self, name, argv, *, timeout_s, env=None, cwd=None):
        del self, argv, timeout_s, cwd
        profile, seed = name.rsplit("-", 1)
        seen_envs.append((profile, env or {}))
        return execution(0, f"profile={profile} seed={seed} passed={run_ub_dma.EXPECTED_SAN_CHECKS}\n", f"logs/{name}.log")

    monkeypatch.setattr(ledger.RunContext, "run", ok_run)
    row = run_ub_dma.sanitizers(ctx, case)
    assert row["status"] == "PASS"
    assert [p for p, _ in seen_envs] == ["asan-fuzz", "asan-fuzz", "tsan", "tsan"]
    for profile, env in seen_envs:
        if profile == "asan-fuzz":
            asan_opts = parse_san_opts(env.get("ASAN_OPTIONS", ""))
            ubsan_opts = parse_san_opts(env.get("UBSAN_OPTIONS", ""))
            assert {"detect_leaks=1", "halt_on_error=1"} <= asan_opts
            assert "halt_on_error=1" in ubsan_opts
        else:
            tsan_opts = parse_san_opts(env.get("TSAN_OPTIONS", ""))
            assert {"halt_on_error=1", "second_deadlock_stack=1"} <= tsan_opts

    # Non-zero exit, timeout, or 0 passed checks under TSan or ASan MUST fail.
    for bad in (
        execution(66, "ThreadSanitizer: data race\n", "logs/tsan-1.log"),
        execution(None, "", "logs/tsan-1.log"),
        execution(0, "profile=tsan seed=1 passed=0\n", "logs/tsan-1.log"),
    ):
        def bad_run(self, name, argv, *, timeout_s, env=None, cwd=None, _bad=bad):
            del self, argv, timeout_s, env, cwd
            if name == "tsan-1":
                return _bad
            profile, seed = name.rsplit("-", 1)
            return execution(
                0, f"profile={profile} seed={seed} passed={run_ub_dma.EXPECTED_SAN_CHECKS}\n", f"logs/{name}.log"
            )

        monkeypatch.setattr(ledger.RunContext, "run", bad_run)
        failed = run_ub_dma.sanitizers(ctx, case)
        assert failed["status"] == "FAIL"


def test_dma_ok_and_runner_verdicts(ctx, tmp_path, monkeypatch):
    assert run_ub_dma.dma_ok(execution(0, "case=poisoned_dma_cancel_wait iterations=200\n"), "poisoned_dma_cancel_wait", 200)
    assert not run_ub_dma.dma_ok(execution(1, "case=poisoned_dma_cancel_wait iterations=200\n"), "poisoned_dma_cancel_wait", 200)
    assert not run_ub_dma.dma_ok(execution(None, "case=poisoned_dma_cancel_wait iterations=200\n"), "poisoned_dma_cancel_wait", 200)

    neg_id = "neg_early_release_on_cancel"
    assert run_ub_dma.dma_ok(execution(0, f"case={neg_id} iterations=20 efault=20 canary=20\n"), neg_id, 20)
    for bad_out in (
        f"case={neg_id} iterations=20\n",
        f"case={neg_id} iterations=20 efault=20 canary=0\n",
        f"case={neg_id} iterations=20 efault=19 canary=20\n",
    ):
        assert not run_ub_dma.dma_ok(execution(0, bad_out), neg_id, 20)

    # End-to-end run_suite reconciles cleanly when all 4 cases produce exact evidence.
    monkeypatch.setattr(ledger.RunContext, "build", lambda self, profile, *targets: tmp_path / profile)

    def full_run(self, name, argv, *, timeout_s, env=None, cwd=None):
        del self, timeout_s, env, cwd
        if name.startswith(("asan-fuzz-", "tsan-")):
            profile, seed = name.rsplit("-", 1)
            return execution(
                0, f"profile={profile} seed={seed} passed={run_ub_dma.EXPECTED_SAN_CHECKS}\n", f"logs/{name}.log"
            )
        count = argv[2]
        if name == neg_id:
            return execution(0, f"case={name} iterations={count} efault={count} canary={count}\n", f"logs/{name}.log")
        return execution(0, f"case={name} iterations={count}\n", f"logs/{name}.log")

    monkeypatch.setattr(ledger.RunContext, "run", full_run)
    rows = run_ub_dma.run_suite(ctx)
    assert ledger.reconcile(rows, ["ub_dma"], "quick", strict=True) == []

    # Missing canary evidence or non-zero exit on negative control MUST emit FAIL (never NEG_CAUGHT).
    for bad_neg in (
        execution(0, f"case={neg_id} iterations=20 efault=20 canary=19\n", f"logs/{neg_id}.log"),
        execution(1, f"case={neg_id} iterations=20 efault=20 canary=20\n", f"logs/{neg_id}.log"),
        execution(None, "", f"logs/{neg_id}.log"),
    ):
        def partial_run(self, name, argv, *, timeout_s, env=None, cwd=None, _bad=bad_neg):
            if name == neg_id:
                return _bad
            return full_run(self, name, argv, timeout_s=timeout_s, env=env, cwd=cwd)

        monkeypatch.setattr(ledger.RunContext, "run", partial_run)
        rows = run_ub_dma.run_suite(ctx)
        by_id = {row["case_id"]: row for row in rows}
        assert by_id[neg_id]["status"] == "FAIL"


def test_dma_build_error_fails_closed(ctx, tmp_path, monkeypatch):
    def failing_build(self, profile, *targets):
        del self, targets
        if profile == "release":
            raise ledger.ContractError("poisoned_dma_probe: RPATH is set")
        return tmp_path / profile

    monkeypatch.setattr(ledger.RunContext, "build", failing_build)
    monkeypatch.setattr(
        ledger.RunContext,
        "run",
        lambda self, name, argv, *, timeout_s, env=None, cwd=None: execution(
            0,
            f"profile={name.rsplit('-', 1)[0]} seed={name.rsplit('-', 1)[1]} passed={run_ub_dma.EXPECTED_SAN_CHECKS}\n",
            f"logs/{name}.log",
        ),
    )
    rows = run_ub_dma.run_suite(ctx)
    by_id = {row["case_id"]: row for row in rows}
    assert by_id[run_ub_dma.SAN_CASE]["status"] == "PASS"
    for case_id in ("poisoned_dma_cancel_wait", "poisoned_dma_fixed_read_handoff", "neg_early_release_on_cancel"):
        assert by_id[case_id]["status"] == "FAIL"
        assert "RPATH" in by_id[case_id]["metrics"]["reason"]
