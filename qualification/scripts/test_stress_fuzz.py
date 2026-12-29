"""Offline unit tests for Pillar 3 (stress/fault-injection) and Pillar 4 (ABI oracle/fuzz)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

import ledger
import prepare_host
import run_fuzz
import run_stress


@pytest.fixture
def ctx(tmp_path: Path) -> ledger.RunContext:
    return ledger.RunContext("quick", tmp_path, strict_tools=True)


def _sample_abi() -> dict:
    constants = {name: idx + 1 for idx, name in enumerate(run_fuzz.REQUIRED_CONSTANTS)}
    constants["IORING_OP_LAST"] = 65
    constants["IORING_REGISTER_LAST"] = 38
    structs = {}
    for idx, (sname, fields) in enumerate(run_fuzz.REQUIRED_STRUCTS.items()):
        structs[sname] = {
            "align": 8,
            "size": 16 + idx * 8,
            "fields": {fname: fidx * 4 for fidx, fname in enumerate(fields)},
        }
    return {"constants": constants, "structs": structs}


def _mock_fuzz_env(monkeypatch, tmp_path: Path, handler):
    monkeypatch.setattr(prepare_host, "probe_uapi", lambda: {"available": True, "path": "/uapi", "detail": "7.3"})
    monkeypatch.setattr(ledger.RunContext, "build", lambda self, profile, *targets: tmp_path / profile)
    monkeypatch.setattr(ledger.RunContext, "run", handler)


# --- Pillar 3: fault-injection evaluation tests ---


def test_fault_zero_hits_fails():
    done = ledger.Execution(
        "probe",
        "logs/fi.log",
        5.0,
        0,
        '{"fault_probe":true,"fd_delta":0,"ring_fd_delta":0,"map_delta":0,"ring_map_delta":0,"leaked":false}\n',
    )
    ok, hits, reason = run_stress.evaluate_fault_point("io_uring_setup", "ENOMEM", 1, done, "hits=0\n")
    assert not ok and hits == 0 and reason and "hits == 0" in reason


def test_fault_bad_hit_file_fails():
    done = ledger.Execution(
        "probe",
        "logs/fi.log",
        5.0,
        0,
        '{"fault_probe":true,"fd_delta":0,"ring_fd_delta":0,"map_delta":0,"ring_map_delta":0,"leaked":false}\n',
    )
    ok_none, _, reason_none = run_stress.evaluate_fault_point("mmap", "ENOMEM", 2, done, None)
    assert not ok_none and reason_none and "missing" in reason_none
    ok_bad, _, reason_bad = run_stress.evaluate_fault_point("mmap", "ENOMEM", 2, done, "garbage")
    assert not ok_bad and reason_bad and "malformed" in reason_bad


@pytest.mark.parametrize(("returncode", "expected"), [(None, "timed out"), (125, "exited with 125"), (-11, "exited with -11")])
def test_fault_crash_or_timeout_fails(returncode, expected):
    done = ledger.Execution("probe", "logs/fi.log", 5.0, returncode, "")
    ok, _, reason = run_stress.evaluate_fault_point("io_uring_enter", "EINTR", 1, done, "hits=1\n")
    assert not ok and reason and expected in reason


def test_fault_leak_fails():
    done = ledger.Execution(
        "probe",
        "logs/fi.log",
        5.0,
        0,
        '{"fault_probe":true,"fd_delta":1,"ring_fd_delta":1,"map_delta":0,"ring_map_delta":0,"leaked":true}\n',
    )
    ok, hits, reason = run_stress.evaluate_fault_point("io_uring_register", "EPERM", 1, done, "hits=1\n")
    assert not ok and hits == 1 and reason and "leak" in reason


def test_fault_clean_point_passes():
    done = ledger.Execution(
        "probe",
        "logs/fi.log",
        5.0,
        0,
        '{"fault_probe":true,"fd_delta":0,"ring_fd_delta":0,"map_delta":0,"ring_map_delta":0,"leaked":false}\n',
    )
    ok, hits, reason = run_stress.evaluate_fault_point("io_uring_setup", "ENOMEM", 1, done, "hits=1\n")
    assert ok and hits == 1 and reason is None


# --- Pillar 4: ABI oracle & fuzzer evaluation tests ---


def test_abi_required_keyset_matches():
    abi = _sample_abi()
    ok, metrics, reason = run_fuzz.compare_abi_oracles(abi, copy.deepcopy(abi))
    assert ok and reason is None
    assert metrics["compared_structs"] >= 30
    assert metrics["compared_constants"] >= 150
    assert metrics["mismatches"] == 0


def test_abi_empty_intersection_fails():
    ok, _, reason = run_fuzz.compare_abi_oracles({"constants": {}, "structs": {}}, {"constants": {}, "structs": {}})
    assert not ok and reason


def test_abi_missing_key_fails():
    kernel = _sample_abi()
    missing_struct = copy.deepcopy(kernel)
    del missing_struct["structs"]["io_uring_params"]
    ok_s, _, reason_s = run_fuzz.compare_abi_oracles(kernel, missing_struct)
    assert not ok_s and reason_s and "io_uring_params" in reason_s

    missing_const = copy.deepcopy(kernel)
    del missing_const["constants"]["IORING_OP_URING_CMD128"]
    ok_c, _, reason_c = run_fuzz.compare_abi_oracles(kernel, missing_const)
    assert not ok_c and reason_c and "IORING_OP_URING_CMD128" in reason_c


def test_abi_corrupt_offset_fails():
    kernel = _sample_abi()
    corrupt = copy.deepcopy(kernel)
    corrupt["structs"]["io_uring_sqe"]["fields"]["user_data"] += 4
    ok, metrics, reason = run_fuzz.compare_abi_oracles(kernel, corrupt)
    assert not ok and metrics["mismatches"] >= 1 and reason and "io_uring_sqe.user_data" in reason


def test_fuzzer_eval_failures():
    done_ok = ledger.Execution("fuzz", "logs/f.log", 12.0, 0, "Done 20000 runs in 1 second(s)\n")
    ok, runs, reason = run_fuzz.evaluate_fuzzer_run("fuzz_uapi_cqe", done_ok, 20000)
    assert ok and runs == 20000 and reason is None

    done_short = ledger.Execution("fuzz", "logs/f.log", 1.0, 0, "Done 100 runs in 0 second(s)\n")
    ok_s, runs_s, reason_s = run_fuzz.evaluate_fuzzer_run("fuzz_uapi_cqe", done_short, 20000)
    assert not ok_s and runs_s == 100 and reason_s and "< required 20000" in reason_s

    done_crash = ledger.Execution("fuzz", "logs/f.log", 1.0, 77, "Done 500 runs in 0 second(s)\n")
    ok_c, _, reason_c = run_fuzz.evaluate_fuzzer_run("fuzz_uapi_cqe", done_crash, 20000)
    assert not ok_c and reason_c and "exited with 77" in reason_c

    done_to = ledger.Execution("fuzz", "logs/f.log", 900000.0, None, "")
    ok_t, _, reason_t = run_fuzz.evaluate_fuzzer_run("fuzz_uapi_cqe", done_to, 20000)
    assert not ok_t and reason_t and "timed out" in reason_t


# --- End-to-end mocked suite orchestration tests ---


def test_fuzz_suite_passes_quick(monkeypatch, ctx: ledger.RunContext, tmp_path: Path):
    abi = _sample_abi()
    corrupt = copy.deepcopy(abi)
    corrupt["structs"]["io_uring_sqe"]["fields"]["user_data"] += 4

    def fake_run(self, name, argv, *, timeout_s, env=None, cwd=None):
        log_path = f"logs/{name}.log"
        (self.out_dir / log_path).parent.mkdir(parents=True, exist_ok=True)
        if name in ("abi_oracle_c", "uapi_oracle_cpp"):
            out = json.dumps(abi)
        elif name == "uapi_oracle_cpp_corrupt":
            out = json.dumps(corrupt)
        else:
            out = "Done 20000 runs in 1 second(s)\nstat::number_of_executed_units: 20000\n"
        (self.out_dir / log_path).write_text(out)
        return ledger.Execution(" ".join(map(str, argv)), log_path, 5.0, 0, out)

    _mock_fuzz_env(monkeypatch, tmp_path, fake_run)
    rows = run_fuzz.run_suite(ctx)
    for row in rows:
        ledger.validate_record(row)
    assert ledger.reconcile(rows, ["fuzz"], "quick", strict=True) == []
    by_id = {row["case_id"]: row["status"] for row in rows}
    assert by_id == {
        "fuzz_uapi_abi_oracle": "PASS",
        "fuzz_stateful_targets": "PASS",
        "neg_uapi_offset_corrupt": "NEG_CAUGHT",
    }


def test_fuzz_missing_uapi_unavailable(monkeypatch, ctx: ledger.RunContext, tmp_path: Path):
    monkeypatch.setattr(prepare_host, "probe_uapi", lambda: {"available": False, "path": "", "detail": "missing 7.3"})
    monkeypatch.setattr(ledger.RunContext, "build", lambda self, profile, *targets: tmp_path / profile)

    def fake_run(self, name, argv, *, timeout_s, env=None, cwd=None):
        log_path = f"logs/{name}.log"
        (self.out_dir / log_path).parent.mkdir(parents=True, exist_ok=True)
        out = "Done 20000 runs in 1 second(s)\n"
        (self.out_dir / log_path).write_text(out)
        return ledger.Execution(" ".join(map(str, argv)), log_path, 5.0, 0, out)

    monkeypatch.setattr(ledger.RunContext, "run", fake_run)
    rows = run_fuzz.run_suite(ctx)
    for row in rows:
        ledger.validate_record(row)
    by_id = {row["case_id"]: row["status"] for row in rows}
    assert by_id["fuzz_uapi_abi_oracle"] == "UNAVAILABLE"
    assert by_id["neg_uapi_offset_corrupt"] == "UNAVAILABLE"
    assert by_id["fuzz_stateful_targets"] == "PASS"


def test_fuzz_abi_mismatch_fails(monkeypatch, ctx: ledger.RunContext, tmp_path: Path):
    kernel = _sample_abi()
    drifted = copy.deepcopy(kernel)
    drifted["structs"]["io_uring_params"]["size"] += 8
    corrupt = copy.deepcopy(kernel)
    corrupt["structs"]["io_uring_sqe"]["fields"]["user_data"] += 4

    def fake_run(self, name, argv, *, timeout_s, env=None, cwd=None):
        log_path = f"logs/{name}.log"
        (self.out_dir / log_path).parent.mkdir(parents=True, exist_ok=True)
        if name == "abi_oracle_c":
            out = json.dumps(kernel)
        elif name == "uapi_oracle_cpp":
            out = json.dumps(drifted)
        elif name == "uapi_oracle_cpp_corrupt":
            out = json.dumps(corrupt)
        else:
            out = "Done 20000 runs in 1 second(s)\n"
        (self.out_dir / log_path).write_text(out)
        return ledger.Execution(" ".join(map(str, argv)), log_path, 5.0, 0, out)

    _mock_fuzz_env(monkeypatch, tmp_path, fake_run)
    rows = run_fuzz.run_suite(ctx)
    by_id = {row["case_id"]: row for row in rows}
    assert by_id["fuzz_uapi_abi_oracle"]["status"] == "FAIL"
    assert "io_uring_params" in by_id["fuzz_uapi_abi_oracle"]["metrics"]["reason"]


def test_fuzz_uncaught_neg_fails(monkeypatch, ctx: ledger.RunContext, tmp_path: Path):
    abi = _sample_abi()

    def fake_run(self, name, argv, *, timeout_s, env=None, cwd=None):
        log_path = f"logs/{name}.log"
        (self.out_dir / log_path).parent.mkdir(parents=True, exist_ok=True)
        out = json.dumps(abi) if "oracle" in name else "Done 20000 runs in 1 second(s)\n"
        (self.out_dir / log_path).write_text(out)
        return ledger.Execution(" ".join(map(str, argv)), log_path, 5.0, 0, out)

    _mock_fuzz_env(monkeypatch, tmp_path, fake_run)
    rows = run_fuzz.run_suite(ctx)
    by_id = {row["case_id"]: row for row in rows}
    assert by_id["fuzz_uapi_abi_oracle"]["status"] == "PASS"
    assert by_id["neg_uapi_offset_corrupt"]["status"] == "FAIL"


@pytest.mark.parametrize("failing_oracle", ["abi_oracle_c", "uapi_oracle_cpp"])
def test_fuzz_oracle_nonzero_fails(monkeypatch, ctx: ledger.RunContext, tmp_path: Path, failing_oracle: str):
    abi = _sample_abi()

    def fake_run(self, name, argv, *, timeout_s, env=None, cwd=None):
        log_path = f"logs/{name}.log"
        (self.out_dir / log_path).parent.mkdir(parents=True, exist_ok=True)
        out = json.dumps(abi) if "oracle" in name else "Done 20000 runs in 1 second(s)\n"
        rc = 2 if name == failing_oracle else 0
        (self.out_dir / log_path).write_text(out)
        return ledger.Execution(" ".join(map(str, argv)), log_path, 5.0, rc, out)

    _mock_fuzz_env(monkeypatch, tmp_path, fake_run)
    rows = run_fuzz.run_suite(ctx)
    by_id = {row["case_id"]: row for row in rows}
    assert by_id["fuzz_uapi_abi_oracle"]["status"] == "FAIL"
    assert by_id["neg_uapi_offset_corrupt"]["status"] == "FAIL"


@pytest.mark.parametrize("neg_rc", [1, None])
def test_fuzz_neg_crash_timeout_fails(monkeypatch, ctx: ledger.RunContext, tmp_path: Path, neg_rc):
    abi = _sample_abi()
    corrupt = copy.deepcopy(abi)
    corrupt["structs"]["io_uring_sqe"]["fields"]["user_data"] += 4

    def fake_run(self, name, argv, *, timeout_s, env=None, cwd=None):
        log_path = f"logs/{name}.log"
        (self.out_dir / log_path).parent.mkdir(parents=True, exist_ok=True)
        if name in ("abi_oracle_c", "uapi_oracle_cpp"):
            out, rc = json.dumps(abi), 0
        elif name == "uapi_oracle_cpp_corrupt":
            out, rc = json.dumps(corrupt), neg_rc
        else:
            out, rc = "Done 20000 runs in 1 second(s)\n", 0
        (self.out_dir / log_path).write_text(out)
        return ledger.Execution(" ".join(map(str, argv)), log_path, 5.0, rc, out)

    _mock_fuzz_env(monkeypatch, tmp_path, fake_run)
    rows = run_fuzz.run_suite(ctx)
    by_id = {row["case_id"]: row for row in rows}
    assert by_id["fuzz_uapi_abi_oracle"]["status"] == "PASS"
    assert by_id["neg_uapi_offset_corrupt"]["status"] == "FAIL"


def test_fuzz_single_target_crash_fails(monkeypatch, ctx: ledger.RunContext, tmp_path: Path):
    abi = _sample_abi()
    corrupt = copy.deepcopy(abi)
    corrupt["structs"]["io_uring_sqe"]["fields"]["user_data"] += 4

    def fake_run(self, name, argv, *, timeout_s, env=None, cwd=None):
        log_path = f"logs/{name}.log"
        (self.out_dir / log_path).parent.mkdir(parents=True, exist_ok=True)
        if name in ("abi_oracle_c", "uapi_oracle_cpp"):
            out, rc = json.dumps(abi), 0
        elif name == "uapi_oracle_cpp_corrupt":
            out, rc = json.dumps(corrupt), 0
        elif name == "fuzz_slab_stateful":
            out, rc = "Done 512 runs in 0 second(s)\n", 77
        else:
            out, rc = "Done 20000 runs in 1 second(s)\n", 0
        (self.out_dir / log_path).write_text(out)
        return ledger.Execution(" ".join(map(str, argv)), log_path, 5.0, rc, out)

    _mock_fuzz_env(monkeypatch, tmp_path, fake_run)
    rows = run_fuzz.run_suite(ctx)
    by_id = {row["case_id"]: row for row in rows}
    assert by_id["fuzz_stateful_targets"]["status"] == "FAIL"
    assert by_id["fuzz_stateful_targets"]["metrics"]["targets_passed"] == 3
    assert "fuzz_slab_stateful" in by_id["fuzz_stateful_targets"]["metrics"]["reason"]


def test_stress_suite_passes_quick(monkeypatch, ctx: ledger.RunContext, tmp_path: Path):
    monkeypatch.setattr(ledger.RunContext, "build", lambda self, profile, *targets: tmp_path / profile)

    def fake_run(self, name, argv, *, timeout_s, env=None, cwd=None):
        log_path = f"logs/{name}.log"
        (self.out_dir / log_path).parent.mkdir(parents=True, exist_ok=True)
        if name.startswith("fi-"):
            Path(env["QUAL_INJECT_HIT_FILE"]).write_text("hits=1\n")
            out = (
                '{"fault_probe":true,"fd_delta":0,"ring_fd_delta":0,'
                '"map_delta":0,"ring_map_delta":0,"leaked":false}\n'
            )
        elif name == "neg_drop_enobufs_rearm":
            out = (
                '{"case_id":"neg_drop_enobufs_rearm","engine":"uring","status":"NEG_CAUGHT",'
                '"elapsed_ms":1001.0,"metrics":{"enobufs_seen":true,"stall_detected":true}}\n'
            )
        else:
            out = f'{{"case_id":"{name}","engine":"uring","status":"PASS","elapsed_ms":50.0,"metrics":{{"total_ops":20000}}}}\n'
        (self.out_dir / log_path).write_text(out)
        return ledger.Execution(" ".join(map(str, argv)), log_path, 10.0, 0, out)

    monkeypatch.setattr(ledger.RunContext, "run", fake_run)
    rows = run_stress.run_suite(ctx)
    for row in rows:
        ledger.validate_record(row)
    assert ledger.reconcile(rows, ["stress"], "quick", strict=True) == []


def test_stress_crash_after_pass_fails(monkeypatch, ctx: ledger.RunContext, tmp_path: Path):
    monkeypatch.setattr(ledger.RunContext, "build", lambda self, profile, *targets: tmp_path / profile)

    def fake_run(self, name, argv, *, timeout_s, env=None, cwd=None):
        log_path = f"logs/{name}.log"
        (self.out_dir / log_path).parent.mkdir(parents=True, exist_ok=True)
        if name.startswith("fi-"):
            Path(env["QUAL_INJECT_HIT_FILE"]).write_text("hits=1\n")
            out = '{"fault_probe":true,"fd_delta":0,"ring_fd_delta":0,"map_delta":0,"ring_map_delta":0,"leaked":false}\n'
            return ledger.Execution(" ".join(map(str, argv)), log_path, 10.0, 0, out)
        out = f'{{"case_id":"{name}","engine":"uring","status":"PASS","elapsed_ms":10.0,"metrics":{{}}}}\n'
        return ledger.Execution(" ".join(map(str, argv)), log_path, 10.0, -11 if name == "stress_mode_matrix" else 0, out)

    monkeypatch.setattr(ledger.RunContext, "run", fake_run)
    rows = run_stress.run_suite(ctx)
    by_id = {row["case_id"]: row for row in rows}
    assert by_id["stress_mode_matrix"]["status"] == "FAIL"
    assert "-11" in by_id["stress_mode_matrix"]["metrics"]["reason"]


def test_stress_single_fault_fail_accumulates(monkeypatch, ctx: ledger.RunContext, tmp_path: Path):
    monkeypatch.setattr(ledger.RunContext, "build", lambda self, profile, *targets: tmp_path / profile)

    def fake_run(self, name, argv, *, timeout_s, env=None, cwd=None):
        log_path = f"logs/{name}.log"
        (self.out_dir / log_path).parent.mkdir(parents=True, exist_ok=True)
        if name.startswith("fi-"):
            hits = "hits=0\n" if name == "fi-io_uring_register-ENOMEM-2" else "hits=1\n"
            Path(env["QUAL_INJECT_HIT_FILE"]).write_text(hits)
            out = '{"fault_probe":true,"fd_delta":0,"ring_fd_delta":0,"map_delta":0,"ring_map_delta":0,"leaked":false}\n'
        elif name == "neg_drop_enobufs_rearm":
            out = '{"case_id":"neg_drop_enobufs_rearm","engine":"uring","status":"NEG_CAUGHT","elapsed_ms":10.0,"metrics":{}}\n'
        else:
            out = f'{{"case_id":"{name}","engine":"uring","status":"PASS","elapsed_ms":10.0,"metrics":{{}}}}\n'
        (self.out_dir / log_path).write_text(out)
        return ledger.Execution(" ".join(map(str, argv)), log_path, 10.0, 0, out)

    monkeypatch.setattr(ledger.RunContext, "run", fake_run)
    rows = run_stress.run_suite(ctx)
    by_id = {row["case_id"]: row for row in rows}
    fi = by_id["stress_fault_inject_setup_register"]
    assert fi["status"] == "FAIL"
    assert fi["metrics"]["points_passed"] == fi["metrics"]["points_total"] - 1
    assert "io_uring_register/ENOMEM@2" in fi["metrics"]["reason"]


def test_stress_fail_before_trap_preserved(monkeypatch, ctx: ledger.RunContext, tmp_path: Path):
    monkeypatch.setattr(ledger.RunContext, "build", lambda self, profile, *targets: tmp_path / profile)
    detail = "SQPOLL signal phase stalled"

    def fake_run(self, name, argv, *, timeout_s, env=None, cwd=None):
        log_path = f"logs/{name}.log"
        (self.out_dir / log_path).parent.mkdir(parents=True, exist_ok=True)
        if name.startswith("fi-"):
            Path(env["QUAL_INJECT_HIT_FILE"]).write_text("hits=1\n")
            out = '{"fault_probe":true,"fd_delta":0,"ring_fd_delta":0,"map_delta":0,"ring_map_delta":0,"leaked":false}\n'
            return ledger.Execution(" ".join(map(str, argv)), log_path, 10.0, 0, out)
        if name == "stress_signal_overflow":
            out = (
                f'signal_overflow_stress: phase failed: reason="{detail}" in_flight=4 shutdown_error=timed out (110)\n'
                '{"case_id":"stress_signal_overflow","engine":"uring","status":"FAIL","elapsed_ms":5120.0,'
                f'"metrics":{{"reason":"{detail}","shutdown_failed":true,"shutdown_in_flight":4,'
                '"shutdown_error":"timed out","shutdown_error_code":110}}\n'
                "uring invariant: drain Proactor before destruction\n"
            )
            return ledger.Execution(" ".join(map(str, argv)), log_path, 5120.0, -4, out)
        if name == "neg_drop_enobufs_rearm":
            out = '{"case_id":"neg_drop_enobufs_rearm","engine":"uring","status":"NEG_CAUGHT","elapsed_ms":10.0,"metrics":{}}\n'
            return ledger.Execution(" ".join(map(str, argv)), log_path, 10.0, 0, out)
        out = f'{{"case_id":"{name}","engine":"uring","status":"PASS","elapsed_ms":10.0,"metrics":{{}}}}\n'
        return ledger.Execution(" ".join(map(str, argv)), log_path, 10.0, 0, out)

    monkeypatch.setattr(ledger.RunContext, "run", fake_run)
    rows = run_stress.run_suite(ctx)
    for row in rows:
        ledger.validate_record(row)
    by_id = {row["case_id"]: row for row in rows}
    sig = by_id["stress_signal_overflow"]
    assert sig["status"] == "FAIL"
    assert sig["metrics"]["reason"] == detail
    assert sig["metrics"]["shutdown_failed"] is True
    assert sig["metrics"]["shutdown_in_flight"] == 4
