"""Offline tests of the record contract, reconciliation, child handling and host probes."""

import copy
import fcntl
import json
import os
import shutil
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import compare_cross_lang
import ledger
import prepare_host
import run

SUITES = ["model", "ub_dma", "stress", "fuzz", "paced", "soak"]
NEGATIVES = {"neg_missing_sq_release", "neg_early_release_on_cancel", "neg_drop_enobufs_rearm",
             "neg_uapi_offset_corrupt", "neg_paced_alloc_or_syscall", "neg_ring_fd_or_mmap_leak"}
LATENCY = {"p50_ns": 100, "p99_ns": 200, "p999_ns": 300, "p9999_ns": 400, "max_ns": 500,
           "throughput_ops_s": 1000.0, "steady_allocs": 0, "steady_extra_syscalls": 0}


@pytest.fixture
def ctx(tmp_path):
    return ledger.RunContext("quick", tmp_path)


@pytest.fixture
def absent_suites(monkeypatch):
    """Replaces every suite, because the real ones build and run heavy programs."""
    for suite in SUITES:
        stub = SimpleNamespace(run_suite=lambda ctx, suite=suite: ctx.unavailable(suite, "absent"))
        monkeypatch.setitem(sys.modules, f"run_{suite}", stub)


def passing(ctx, suite, own="uring"):
    done = ledger.Execution("program", "logs/program.log", 1.5, 0, "")
    return [ctx.record(case["case_id"], case["accept"][0], done, engine=engine,
                       metrics=LATENCY if suite == "paced" else {"runs": 1})
            for case in ledger.load_matrix()[suite] for engine in ledger.case_engines(case, own)]


def test_matrix_has_one_negative_per_suite():
    matrix = ledger.load_matrix()
    cases = [case for suite in matrix.values() for case in suite]
    assert list(matrix) == SUITES
    assert len({case["case_id"] for case in cases}) == len(cases) == 35
    assert {case["case_id"] for case in cases if case["negative_control"]} == NEGATIVES
    assert all(sum(case["negative_control"] for case in suite) == 1 for suite in matrix.values())
    assert all(case["accept"] == ["NEG_CAUGHT"] for case in cases if case["negative_control"])
    assert all(case["budget"][mode]["timeout_s"] > 0 for case in cases for mode in ("quick", "full"))


def test_schema_checker_rejects_unknown_keyword():
    with pytest.raises(ledger.ContractError, match="oneOf"):
        ledger.schema_errors({}, {"oneOf": []})


@pytest.mark.parametrize(("value", "rule"), [
    (True, {"const": 1}), (True, {"type": "integer"}), (-1, {"minimum": 0}), ("", {"minLength": 1}),
    ("a/b", {"pattern": "^[a-z]+$"}), ({}, {"required": ["a"]}),
    ({"b": 1}, {"properties": {"a": {}}, "additionalProperties": False}),
    ({"a": 1}, {"allOf": [{"properties": {"a": {"type": "string"}}}]}),
    ({"a": 1}, {"if": {"required": ["a"]}, "then": {"required": ["b"]}}),
    ({}, {"if": {"required": ["a"]}, "else": {"required": ["b"]}}),
])
def test_schema_checker_applies_each_keyword(value, rule):
    assert ledger.schema_errors(value, rule)


@pytest.mark.parametrize("change", [
    {"schema_version": "2.0"}, {"engine": "tokio"}, {"mode": "soak"}, {"status": "OK"},
    {"negative_control": 0}, {"elapsed_ms": -1}, {"log_path": "/abs.log"}, {"log_path": "../up.log"},
    {"git_sha": "abc"}, {"host": {}}, {"metrics": {}}, {"extra": 1}, {"metrics": LATENCY | {"p50_ns": 0.5}},
])
def test_record_violations_are_rejected(ctx, change):
    record = passing(ctx, "paced")[0]
    ledger.validate_record(record)
    with pytest.raises(ledger.ContractError):
        ledger.validate_record(record | change)


@pytest.mark.parametrize("suite", SUITES)
def test_complete_suite_reconciles(ctx, suite):
    assert ledger.reconcile(passing(ctx, suite), [suite], "quick", strict=True) == []


def test_reconcile_requires_every_engine(ctx):
    records = [row for row in passing(ctx, "paced") if row["engine"] != "epoll"]
    problems = ledger.reconcile(records, ["paced"], "quick", strict=False)
    assert len(problems) == 8 and all("epoll: no record" in problem for problem in problems)


def test_reconcile_rejects_empty_results():
    assert ledger.reconcile([], [], "quick", strict=False)
    assert len(ledger.reconcile([], ["model"], "quick", strict=False)) == 12


def test_unavailable_passes_only_without_strict(ctx):
    records = passing(ctx, "soak")
    records[0] = ctx.record("soak_c2c_hitm", "UNAVAILABLE", reason="no perf")
    assert ledger.reconcile(records, ["soak"], "quick", strict=False) == []
    assert ledger.reconcile(records, ["soak"], "quick", strict=True) == ["soak/soak_c2c_hitm/uring: UNAVAILABLE no perf"]


@pytest.mark.parametrize("status", ["FAIL", "UNAVAILABLE"])
def test_uncaught_negative_always_fails(ctx, status):
    records = passing(ctx, "fuzz")
    records[-1] = ctx.record("neg_uapi_offset_corrupt", status, reason="missed")
    assert len(ledger.reconcile(records, ["fuzz"], "quick", strict=False)) == 1


@pytest.mark.parametrize("damage", [
    lambda rows: rows.append(copy.deepcopy(rows[0])),
    lambda rows: rows[0].update(mode="full"),
    lambda rows: rows[0].update(case_id="herd7_unknown"),
    lambda rows: rows[0].update(status="SKIPPED_SINGLE_NUMA", metrics={"reason": "one node"}),
])
def test_reconcile_rejects_damaged_ledger(ctx, damage):
    records = passing(ctx, "model")
    damage(records)
    assert ledger.reconcile(records, ["model"], "quick", strict=False)


def shared_copy(tmp_path):
    root = tmp_path / "qualification"
    for name in ("specs", "model/litmus"):
        shutil.copytree(ledger.QUAL / name, root / name)
    for name in ("fuzz/abi_oracle_c.c", ledger.INTERPOSER):
        (root / name).parent.mkdir()
        shutil.copy(ledger.QUAL / name, root / name)
    return root


def test_shared_files_match_their_checksums():
    ledger.verify_specs()


@pytest.mark.parametrize("name", [
    ledger.INTERPOSER, "fuzz/abi_oracle_c.c", "specs/matrix.json", "specs/result_schema.json",
    "model/litmus/x86_64/sq_tail_release.litmus",
])
def test_changed_shared_file_is_rejected(tmp_path, name):
    root = shared_copy(tmp_path)
    ledger.verify_specs(root)
    with (root / name).open("a") as stream:
        stream.write("\n")
    with pytest.raises(ledger.ContractError, match=Path(name).name):
        ledger.verify_specs(root)


def test_unlisted_shared_file_is_rejected(tmp_path):
    root = shared_copy(tmp_path)
    (root / "model/litmus/x86_64/extra.litmus").write_text("")
    with pytest.raises(ledger.ContractError, match="extra"):
        ledger.verify_specs(root)


@pytest.mark.parametrize("entry", ["suite", "all"])
def test_failed_start_discards_old_verdict(absent_suites, monkeypatch, tmp_path, entry):
    def reject():
        raise ledger.ContractError("changed")
    monkeypatch.setattr(ledger, "LOCK_PATH", tmp_path / "lock")
    monkeypatch.setattr(ledger, "verify_specs", reject)
    old = [tmp_path / "results.jsonl", tmp_path / "summary.json"]
    for path in old:
        path.write_text('{"verdict": "PASS"}')
    options = ["--out-dir", str(tmp_path)]
    with pytest.raises(ledger.ContractError, match="changed"):
        if entry == "suite":
            ledger.suite_main("soak", lambda ctx: passing(ctx, "soak"), options)
        else:
            run.main(["--suite", "all", *options])
    assert not any(path.exists() for path in old)


def test_missing_tool_discards_old_verdict(absent_suites, monkeypatch, tmp_path):
    monkeypatch.setattr(ledger, "LOCK_PATH", tmp_path / "lock")
    monkeypatch.setattr(prepare_host, "PROBES", {
        "genmc": (True, lambda: {"available": False, "path": "", "detail": "absent"})})
    (tmp_path / "summary.json").write_text('{"verdict": "PASS"}')
    argv = ["--suite", "all", "--prepare", "--strict-tools", "--out-dir", str(tmp_path)]
    assert run.main(argv) == 2
    assert not (tmp_path / "summary.json").exists()


def test_invalid_record_fails_its_suite(ctx):
    rows = passing(ctx, "soak")
    rows[0]["elapsed_ms"] = float("nan")
    assert ledger.qualify({"soak": lambda _: rows}, ctx) == 1
    assert (ctx.out_dir / "results.jsonl").read_text() == ""


def test_crashed_suite_keeps_other_results(ctx):
    def broken(_):
        raise RuntimeError("no build")
    runners = {"model": broken, "soak": lambda ctx: passing(ctx, "soak")}
    assert ledger.qualify(runners, ctx) == 1
    assert json.loads((ctx.out_dir / "summary.json").read_text())["verdict"] == "FAIL"
    rows = [json.loads(line) for line in (ctx.out_dir / "results.jsonl").read_text().splitlines()]
    assert {row["suite"] for row in rows} == {"soak"} and len(rows) == 3
    assert ledger.qualify({"soak": lambda ctx: passing(ctx, "soak")}, ctx) == 0
    summary = json.loads((ctx.out_dir / "summary.json").read_text())
    assert (summary["verdict"], summary["statuses"]) == ("PASS", {"NEG_CAUGHT": 1, "PASS": 2})


def test_unavailable_suites_fail_the_run(absent_suites, monkeypatch, tmp_path):
    monkeypatch.setattr(ledger, "LOCK_PATH", tmp_path / "lock")
    out = tmp_path / "out"
    assert run.main(["--suite", "all", "--out-dir", str(out)]) == 1
    rows = [json.loads(line) for line in (out / "results.jsonl").read_text().splitlines()]
    assert len(rows) == 51 and {row["status"] for row in rows} == {"UNAVAILABLE"}


def test_lock_is_exclusive_and_reentrant(monkeypatch, tmp_path):
    monkeypatch.setattr(ledger, "LOCK_PATH", tmp_path / "lock")
    monkeypatch.delenv("QUAL_LOCK_HELD", raising=False)
    with (tmp_path / "lock").open("a") as rival:
        with ledger.host_lock(), ledger.host_lock():
            assert os.environ["QUAL_LOCK_HELD"] == "1"
            with pytest.raises(BlockingIOError):
                fcntl.flock(rival, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert "QUAL_LOCK_HELD" not in os.environ
        fcntl.flock(rival, fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_preload_reaches_only_injected_children(monkeypatch, ctx):
    monkeypatch.setenv("LD_PRELOAD", "")
    show = [sys.executable, "-c", "import os; print(os.environ.get('LD_PRELOAD'))"]
    assert ctx.run("plain", show, timeout_s=30).output == "None\n"
    assert ctx.run("injected", show, timeout_s=30, env={"LD_PRELOAD": ""}).output == "\n"
    with pytest.raises(ValueError, match="already holds"):
        ctx.run("plain", show, timeout_s=30)


def test_timeout_kills_the_process_group(ctx):
    script = ("import subprocess, sys; "
              "print(subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']).pid, flush=True); "
              "import time; time.sleep(60)")
    done = ctx.run("hang", [sys.executable, "-c", script], timeout_s=2)
    assert done.returncode is None and done.elapsed_ms < 30_000
    stat = Path(f"/proc/{int(done.output)}/stat")
    deadline = time.monotonic() + 10
    # An orphan stays visible as a zombie until init reaps it.
    while stat.exists() and stat.read_text().rsplit(")", 1)[1].split()[0] != "Z":
        assert time.monotonic() < deadline
        time.sleep(0.01)


CLAIM = '{"case_id":"soak_mixed_stream","engine":"uring","status":"%s","elapsed_ms":7.5,"metrics":{"ops":3}}'


@pytest.mark.parametrize("status", ["PASS", "NEG_CAUGHT", "UNAVAILABLE", "UNSUPPORTED_KERNEL_FEATURE"])
@pytest.mark.parametrize(("ending", "timeout_s", "reason"), [
    ("os._exit(0)", 30, None), ("os._exit(3)", 30, "exited with 3"),
    ("os.kill(os.getpid(), signal.SIGSEGV)", 30, "exited with -11"), ("time.sleep(60)", 2, "timed out"),
])
def test_only_clean_exit_keeps_reported_status(ctx, status, ending, timeout_s, reason):
    script = f"import os, signal, time; print({CLAIM % status!r}, flush=True); {ending}"
    row, = ctx.adopt(ctx.run("probe", [sys.executable, "-c", script], timeout_s=timeout_s))
    assert row["metrics"]["ops"] == 3 and row["elapsed_ms"] == 7.5
    if reason is None:
        assert row["status"] == status
    else:
        assert row["status"] == "FAIL" and reason in row["metrics"]["reason"] and status in row["metrics"]["reason"]


def test_git_runs_without_inherited_preload(monkeypatch, tmp_path):
    seen = tmp_path / "seen"
    git = tmp_path / "git"
    git.write_text(f"#!{sys.executable}\nimport os\n"
                   f"open({str(seen)!r}, 'w').write(str(sorted(os.environ)))\nprint('0' * 40)\n")
    git.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("LD_PRELOAD", "")
    monkeypatch.setenv("QUAL_INJECT_OP", "mmap")
    assert ledger.git_sha.__wrapped__() == "0" * 40
    assert "PATH" in seen.read_text()
    assert "LD_PRELOAD" not in seen.read_text() and "QUAL_INJECT_OP" not in seen.read_text()


def test_repeated_build_keeps_every_log(monkeypatch, ctx, tmp_path):
    cmake = tmp_path / "bin/cmake"
    cmake.parent.mkdir()
    cmake.write_text(f"#!{sys.executable}\nimport sys\nprint(sys.argv[1:])\nsys.exit('broken' in sys.argv)\n")
    cmake.chmod(0o755)
    monkeypatch.setenv("PATH", str(cmake.parent))
    for _ in range(2):
        assert ctx.build("tsan", "shared_target") == ledger.QUAL / "build/qual-clang-tsan/bin"
    with pytest.raises(RuntimeError, match="logs/build-tsan-3.log"):
        ctx.build("tsan", "broken")
    logs = sorted((ctx.out_dir / "logs").iterdir())
    assert [log.name for log in logs] == [f"{step}-tsan-{n}.log" for step in ("build", "configure") for n in (1, 2, 3)]
    assert all("qual-clang-tsan" in log.read_text() for log in logs)


def test_elf_check_reports_private_paths():
    clean = " 0x1 (NEEDED) Shared library: [libc.so.6]\n"
    home = f"{Path.home()}/src/x.cc".encode()
    assert ledger._elf_problems(clean, b"/src/x.cc") == []
    assert ledger._elf_problems(clean, home)
    assert ledger._elf_problems(clean + " 0x1d (RUNPATH) Library runpath: [/opt]\n", b"")
    assert ledger._elf_problems(clean + " 0x1 (NEEDED) Shared library: [libc++.so.1]\n", b"")
    assert ledger._elf_problems("", b"")


def fake_perf(directory, body):
    directory.mkdir()
    path = directory / "perf"
    path.write_text(f"#!{sys.executable}\nimport sys\n{body}\n")
    path.chmod(0o755)
    return path


def test_perf_wrapper_is_not_accepted(monkeypatch, tmp_path):
    fake_perf(tmp_path / "bin", "print('WARNING: perf not found for kernel')")
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    pattern = str(tmp_path / "linux-tools-*/perf")
    assert not prepare_host.probe_perf(pattern)["available"]
    real = fake_perf(tmp_path / "linux-tools-6.8", "if '--version' in sys.argv: print('perf version 6.8.12')\n"
                                                   "else: print('Usage: perf c2c record'); sys.exit(129)")
    assert prepare_host.probe_perf(pattern) == {"available": True, "path": str(real), "detail": "perf version 6.8.12"}


def test_missing_required_tool_fails_the_check(monkeypatch, capsys):
    absent = {"available": False, "path": "", "detail": "absent"}
    monkeypatch.setattr(prepare_host, "PROBES", {"fio": (False, lambda: absent)})
    assert prepare_host.main(["--check"]) == 0
    monkeypatch.setattr(prepare_host, "PROBES", {"genmc": (True, lambda: absent)})
    assert prepare_host.main(["--check", "--json"]) == 1
    assert '"ok": false' in capsys.readouterr().out


def test_comparison_covers_all_four_engines(ctx, tmp_path):
    paths = {}
    for side, own in compare_cross_lang.SIDES.items():
        paths[side] = tmp_path / f"{side}.jsonl"
        paths[side].write_text("".join(json.dumps(row) + "\n" for row in passing(ctx, "paced", own)))
    out = tmp_path / "compare.md"
    argv = ["--rust", str(paths["rust"]), "--cpp", str(paths["cpp"]), "--out", str(out)]
    assert compare_cross_lang.main(argv) == 0
    section = out.read_text().split("## `paced_nop_sqpoll`")[1].split("##")[0]
    engines = [line.split("|")[1].strip() for line in section.splitlines() if line.startswith("| ")][2:]
    assert engines == ["liburing-rs (rust)", "uring (cpp)", "epoll (cpp)", "epoll (rust)",
                       "liburing-c (cpp)", "liburing-c (rust)"]


def test_comparison_rejects_different_hosts(ctx, tmp_path):
    ledgers = {side: passing(ctx, "soak", own) for side, own in compare_cross_lang.SIDES.items()}
    ledgers["cpp"] = [row | {"host": row["host"] | {"kernel": "other"}} for row in ledgers["cpp"]]
    with pytest.raises(ledger.ContractError, match="host"):
        compare_cross_lang.compare(ledgers)


def test_comparison_requires_latency_data(ctx, tmp_path):
    argv = ["--out", str(tmp_path / "compare.md")]
    for side, own in compare_cross_lang.SIDES.items():
        path = tmp_path / f"{side}.jsonl"
        path.write_text("".join(json.dumps(row) + "\n" for row in passing(ctx, "soak", own)))
        argv += [f"--{side}", str(path)]
    assert compare_cross_lang.main(argv) == 1
    assert "paced/paced_nop_sqpoll/uring: no record" in (tmp_path / "compare.md").read_text()


def test_comparison_reports_missing_cases(ctx):
    ledgers = {side: passing(ctx, "paced", own) + passing(ctx, "soak", own)
               for side, own in compare_cross_lang.SIDES.items()}
    ledgers["rust"].pop()
    report, problems = compare_cross_lang.compare(ledgers)
    assert problems == ["rust: soak/neg_ring_fd_or_mmap_leak/liburing-rs: no record"]
    assert "| `neg_ring_fd_or_mmap_leak` | no record | NEG_CAUGHT |" in report
