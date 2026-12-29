"""Result contract, case matrix, child processes and the host lock shared by every suite."""

import argparse
import fcntl
import hashlib
import json
import os
import platform
import re
import shlex
import signal
import subprocess
import sys
import time
import traceback
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

QUAL = Path(__file__).resolve().parents[1]
SCHEMA_PATH = QUAL / "specs/result_schema.json"
MATRIX_PATH = QUAL / "specs/matrix.json"
LOCK_PATH = Path("/run/lock/uring-qual.lock")
ENGINE = "uring"
RESULTS = "results.jsonl"
SUMMARY = "summary.json"
INTERPOSER = "stress/interposer.c"
SYSTEM_LIBRARIES = {"libc.so.6", "libm.so.6", "libdl.so.2", "libpthread.so.0", "librt.so.1",
                    "liburing.so.2", "ld-linux-x86-64.so.2"}


class ContractError(ValueError):
    """A record, specification or artifact breaks the qualification contract."""


@cache
def load_schema():
    return json.loads(SCHEMA_PATH.read_text())


@cache
def load_matrix():
    return json.loads(MATRIX_PATH.read_text())["suites"]


def verify_specs(root=QUAL):
    """Checks the files shared with liburing-rs against SHA256SUMS. Both repositories keep them identical."""
    recorded = {}
    for line in (root / "specs/SHA256SUMS").read_text().splitlines():
        # The interposer has another path in each repository, so a comment carries its checksum.
        if note := re.fullmatch(r"# interposer\.c ([0-9a-f]{64})", line):
            recorded[INTERPOSER] = note[1]
        elif entry := re.fullmatch(r"([0-9a-f]{64})  (\S+)", line):
            recorded[entry[2]] = entry[1]
        elif not line.startswith("#"):
            raise ContractError(f"unexpected line in SHA256SUMS: {line!r}")
    expected = {str(path.relative_to(root)) for path in root.glob("model/litmus/*/*.litmus")}
    expected |= {"specs/result_schema.json", "specs/matrix.json", "fuzz/abi_oracle_c.c", INTERPOSER}
    if recorded.keys() != expected:
        raise ContractError(f"SHA256SUMS lists the wrong files: {sorted(recorded.keys() ^ expected)}")
    changed = [name for name in sorted(recorded)
               if hashlib.sha256((root / name).read_bytes()).hexdigest() != recorded[name]]
    if changed:
        raise ContractError(f"shared files differ from SHA256SUMS: {changed}")


_TYPES = {"object": dict, "string": str, "boolean": bool, "integer": int, "number": (int, float)}


def _same(left, right):
    return type(left) is type(right) and left == right


def schema_errors(value, rule, where="record"):
    """Checks the JSON Schema keywords the contract uses. Any other keyword is an error, not a pass."""
    errors = []
    is_number = isinstance(value, (int, float)) and not isinstance(value, bool)
    for key, want in rule.items():
        if key in ("$schema", "title", "description", "then", "else"):
            continue
        if key == "const":
            ok = _same(value, want)
        elif key == "enum":
            ok = any(_same(value, item) for item in want)
        elif key == "type":
            ok = isinstance(value, _TYPES[want]) and (want == "boolean" or not isinstance(value, bool))
        elif key == "minimum":
            ok = not is_number or value >= want
        elif key == "minLength":
            ok = not isinstance(value, str) or len(value) >= want
        elif key == "pattern":
            ok = not isinstance(value, str) or re.search(want, value) is not None
        elif key == "required":
            ok = not isinstance(value, dict) or set(want) <= set(value)
        elif key == "additionalProperties" and want is False:
            ok = not isinstance(value, dict) or set(value) <= set(rule.get("properties", ()))
        elif key == "properties":
            ok = True
            if isinstance(value, dict):
                for name in want.keys() & value.keys():
                    errors += schema_errors(value[name], want[name], f"{where}.{name}")
        elif key == "allOf":
            ok = True
            for part in want:
                errors += schema_errors(value, part, where)
        elif key == "if":
            ok = True
            branch = "else" if schema_errors(value, want, where) else "then"
            errors += schema_errors(value, rule.get(branch, {}), where)
        else:
            raise ContractError(f"unsupported schema keyword {key!r}")
        if not ok:
            errors.append(f"{where}: {key} {want!r}")
    return errors


def validate_record(record):
    errors = schema_errors(record, load_schema())
    if errors:
        raise ContractError("; ".join(errors))
    json.dumps(record, allow_nan=False)


def case_engines(case, own=ENGINE):
    return [own if engine == "self" else engine for engine in case["engines"]]


def reconcile(records, suites, mode, *, strict, own=ENGINE):
    """Returns every reason why valid records do not prove the selected suites. No reason means success."""
    problems = [] if suites else ["no suite selected"]
    expected = {(suite, case["case_id"], engine): case
                for suite in suites for case in load_matrix()[suite] for engine in case_engines(case, own)}
    seen = set()
    for record in records:
        key = (record["suite"], record["case_id"], record["engine"])
        name, case, status = "/".join(key), expected.get(key), record["status"]
        if case is None:
            problems.append(f"{name}: not declared in the matrix")
            continue
        if key in seen:
            problems.append(f"{name}: reported twice")
        seen.add(key)
        if record["mode"] != mode:
            problems.append(f"{name}: ran in mode {record['mode']}, not {mode}")
        if record["negative_control"] != case["negative_control"]:
            problems.append(f"{name}: wrong negative_control")
        tolerated = status == "UNAVAILABLE" and not strict and not case["negative_control"]
        if status not in case["accept"] and not tolerated:
            problems.append(f"{name}: {status} {record['metrics'].get('reason', '')}".rstrip())
    return problems + ["/".join(key) + ": no record" for key in expected if key not in seen]


@cache
def host_facts():
    cpu = re.search(r"^model name\s*:\s*(.+)$", Path("/proc/cpuinfo").read_text(), re.MULTILINE)
    nodes = [p for p in Path("/sys/devices/system/node").glob("node*") if p.name[4:].isdigit()]
    return {"kernel": platform.release(), "cpu": cpu[1] if cpu else platform.machine(),
            "numa_nodes": max(1, len(nodes))}


def _git(*arguments):
    return subprocess.check_output(["git", "-C", QUAL, *arguments], text=True, env=child_env()).strip()


@cache
def git_sha():
    return _git("rev-parse", "HEAD")


def child_env(extra=None):
    """Drops an inherited preload and its settings, so only a child that asks for them is injected."""
    env = {key: value for key, value in os.environ.items()
           if key != "LD_PRELOAD" and not key.startswith(("QUAL_INJECT_", "QUAL_SYSCALL_"))}
    return env | (extra or {})


@contextmanager
def host_lock():
    """Serializes heavy runs on this host. Nested entry points see QUAL_LOCK_HELD and do not wait."""
    if os.environ.get("QUAL_LOCK_HELD") == "1":
        yield
        return
    with LOCK_PATH.open("a") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(f"waiting for {LOCK_PATH}", file=sys.stderr, flush=True)
            fcntl.flock(stream, fcntl.LOCK_EX)
        os.environ["QUAL_LOCK_HELD"] = "1"
        try:
            yield
        finally:
            del os.environ["QUAL_LOCK_HELD"]


@dataclass(frozen=True)
class Execution:
    command: str
    log_path: str
    elapsed_ms: float
    returncode: int | None  # None after a timeout.
    output: str


@dataclass(frozen=True)
class RunContext:
    mode: str
    out_dir: Path
    strict_tools: bool = False
    _logs: set = field(default_factory=set, repr=False)

    def run(self, name, argv, *, timeout_s, env=None, cwd=None):
        """Runs one child to completion and logs its output. A timeout kills its whole process group."""
        if name in self._logs:
            raise ValueError(f"log {name} already holds the output of another command")
        self._logs.add(name)
        argv = [str(arg) for arg in argv]
        path = self.out_dir / "logs" / f"{name}.log"
        path.parent.mkdir(parents=True, exist_ok=True)
        start = time.monotonic()
        with path.open("wb") as log:
            child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                     env=child_env(env), cwd=cwd, start_new_session=True)
            try:
                code = child.wait(timeout_s)
            except subprocess.TimeoutExpired:
                code = None
            finally:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait()
        return Execution(shlex.join(argv), str(path.relative_to(self.out_dir)),
                         (time.monotonic() - start) * 1000, code, path.read_text(errors="replace"))

    def build(self, profile, *targets):
        """Builds named targets in one preset and returns its bin directory. Release files must be clean."""
        preset = f"qual-clang-{profile}"
        tree = QUAL / "build" / preset
        # Suites share this context and may build the same target, so each call gets its own logs.
        number = 1 + sum(name.startswith(f"configure-{profile}-") for name in self._logs)
        # Presets carry the environment that a reconfiguration during the build needs.
        steps = {"configure": ["cmake", "--preset", preset],
                 "build": ["cmake", "--build", "--preset", preset, "--target", *targets]}
        for step, argv in steps.items():
            done = self.run(f"{step}-{profile}-{number}", argv, timeout_s=1800, cwd=QUAL)
            if done.returncode != 0:
                raise RuntimeError(f"{step} of {preset} failed, see {done.log_path}")
        if profile == "release":
            for target in targets:
                found = [p for p in (tree / "bin" / target, tree / "bin" / f"lib{target}.so") if p.exists()]
                problems = elf_problems(found[0]) if found else ["no output file"]
                if problems:
                    raise ContractError(f"{target}: {'; '.join(problems)}")
        return tree / "bin"

    def record(self, case_id, status, execution=None, *, engine=ENGINE, metrics=None, reason=None):
        """Completes one ledger record. Every status except PASS and NEG_CAUGHT needs a reason."""
        suite, case = next((suite, case) for suite, cases in load_matrix().items()
                           for case in cases if case["case_id"] == case_id)
        return {
            "schema_version": "1.0", "engine": engine, "mode": self.mode, "suite": suite,
            "case_id": case_id, "status": status, "negative_control": case["negative_control"],
            "elapsed_ms": execution.elapsed_ms if execution else 0,
            "metrics": (metrics or {}) | ({"reason": reason} if reason else {}),
            "command": execution.command if execution else "",
            "log_path": execution.log_path if execution else "",
            "host": host_facts(), "git_sha": git_sha(),
        }

    def adopt(self, execution):
        """Completes the records a harness program printed. The program must exit with 0.

        After a timeout or any other exit every record becomes FAIL: a crash or a leak found at exit
        can invalidate what the program reported earlier.
        """
        failure = None
        if execution.returncode is None:
            failure = "timed out"
        elif execution.returncode != 0:
            failure = f"exited with {execution.returncode}"
        records = []
        for line in execution.output.splitlines():
            if not line.startswith('{"case_id":'):
                continue
            row = json.loads(line)
            status, reason = row["status"], row["metrics"].get("reason")
            if failure and status != "FAIL":
                status, reason = "FAIL", f"the program {failure} after it reported {status}"
            elif status not in ("PASS", "NEG_CAUGHT"):
                reason = reason or "the program gave no reason"
            records.append(self.record(row["case_id"], status, execution, engine=row["engine"],
                                       metrics=row["metrics"], reason=reason) | {"elapsed_ms": row["elapsed_ms"]})
        return records

    def unavailable(self, suite, reason):
        return [self.record(case["case_id"], "UNAVAILABLE", engine=engine, reason=reason)
                for case in load_matrix()[suite] for engine in case_engines(case)]


def elf_problems(path):
    dynamic = subprocess.run(["llvm-readelf", "-d", path], capture_output=True, text=True, check=True,
                             env=child_env()).stdout
    return _elf_problems(dynamic, Path(path).read_bytes())


def _elf_problems(dynamic, content):
    problems = [f"{tag} is set" for tag in ("RPATH", "RUNPATH") if f"({tag})" in dynamic]
    needed = set(re.findall(r"\(NEEDED\).*?\[(.*?)\]", dynamic))
    if not needed:
        problems.append("no dynamic dependencies found")
    problems += [f"depends on {name}" for name in sorted(needed - SYSTEM_LIBRARIES)]
    if f"{Path.home()}/".encode() in content:
        problems.append("contains a path below the home directory")
    return problems


@contextmanager
def start_run(mode, out_dir, strict_tools=False):
    """Locks the host, discards the previous verdict and checks the shared files, in this order."""
    out_dir = out_dir.resolve()
    with host_lock():
        out_dir.mkdir(parents=True, exist_ok=True)
        for name in (RESULTS, SUMMARY):
            (out_dir / name).unlink(missing_ok=True)
        verify_specs()
        yield RunContext(mode, out_dir, strict_tools)


def qualify(runners, ctx):
    """Runs the suites, writes the ledger and its verdict, and returns the process exit status."""
    records, problems = [], []
    with (ctx.out_dir / RESULTS).open("w", encoding="utf-8") as stream:
        for suite, run_suite in runners.items():
            try:
                rows = run_suite(ctx)
                for row in rows:
                    validate_record(row)
            except Exception as error:  # noqa: BLE001  One broken suite must not hide the other results.
                traceback.print_exc()
                problems.append(f"{suite}: {type(error).__name__}: {error}")
                continue
            for row in rows:
                print(json.dumps(row, sort_keys=True), file=stream, flush=True)
                print(f"{row['status']:<12} {row['case_id']} [{row['engine']}]", flush=True)
            records += rows
    problems += reconcile(records, list(runners), ctx.mode, strict=ctx.strict_tools)
    summary = {
        "verdict": "FAIL" if problems else "PASS",
        "mode": ctx.mode,
        "suites": list(runners),
        "strict_tools": ctx.strict_tools,
        "statuses": dict(sorted(Counter(row["status"] for row in records).items())),
        "problems": problems,
        "host": host_facts(),
        "git_sha": git_sha(),
        "uncommitted_changes": bool(_git("status", "--porcelain")),
    }
    (ctx.out_dir / SUMMARY).write_text(json.dumps(summary, indent=2) + "\n")
    for problem in problems:
        print(f"FAILED {problem}", file=sys.stderr)
    print(f"{summary['verdict']}: {len(records)} records, {len(problems)} problems, see {ctx.out_dir / SUMMARY}")
    return 1 if problems else 0


def suite_arguments(description):
    parser = argparse.ArgumentParser(description=description, allow_abbrev=False)
    parser.add_argument("--mode", choices=["quick", "full"], default="quick")
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--strict-tools", action="store_true", help="treat UNAVAILABLE as a failure")
    return parser


def suite_main(suite, run_suite, argv=None):
    args = suite_arguments(f"Runs the {suite} suite.").parse_args(argv)
    with start_run(args.mode, args.out_dir, args.strict_tools) as ctx:
        return qualify({suite: run_suite}, ctx)
