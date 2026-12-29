"""Prove that each Tier 1 gate rejects its defect and that Tier 2 reaches the native runner."""

import json
import os
import re
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

from cli import probe_audit, verify_hooks
from cli.engine_contract import VerifyRequest

ROOT = Path(__file__).resolve().parents[3]
CLEAN_IR = """\
define noundef i64 @proactor_token_pack_probe(i32 noundef %0) local_unnamed_addr #0 {
  %2 = zext i32 %0 to i64
  ret i64 %2
}
define void @proactor_sqe_encode_probe(ptr noalias noundef %0) #0 {
  %2 = tail call i64 @_ZLocal(i64 7)
  tail call void @_ZPanic()
  ret void
}
define internal i64 @_ZLocal(i64 %0) #0 {
  %2 = lshr i64 %0, 3
  ret i64 %2
}
define internal void @_ZPanic() #1 {
  %1 = udiv i64 9, 3
  ret void
}
attributes #0 = { mustprogress nounwind }
attributes #1 = { cold noreturn nounwind }
"""
PROBES = ["proactor_token_pack_probe", "proactor_sqe_encode_probe", "_ZLocal"]


def _symbols(*entries):
    return "".join(
        f"  Symbol {{\n    Name: {name} (7)\n    Type: Function (0x2)\n    Section: {section} (0x4)\n  }}\n"
        for name, section in entries
    )


def test_ir_gate_accepts_clean_lowering():
    out = mock.Mock()
    probe_audit.audit_ir(CLEAN_IR, PROBES, out, "probe.o")
    rows = out.table.call_args.args[2]
    assert [row[1:] for row in rows] == [
        ["proactor_token_pack_probe", "register-only", "1"],
        ["proactor_sqe_encode_probe", "no sret/byval", "2"],
    ]


@pytest.mark.parametrize(
    ("original", "defect", "diagnostic"),
    (
        ("(i32 noundef %0)", "(ptr noundef %0)", r"through memory \(ptr\)"),
        ("(ptr noalias", "(ptr sret(%struct.S) noalias", r"memory \(sret\)"),
        ("(ptr noalias", "(ptr byval(%struct.S) noalias", r"memory \(byval\)"),
        ("lshr i64 %0, 3", "udiv i64 %0, 10", "IR udiv in _ZLocal reached from"),
        ("zext i32 %0 to i64", "srem i64 5, 3", "IR srem in proactor_token_pack"),
        ("@proactor_sqe_encode_probe", "@renamed", "no LLVM IR definition"),
    ),
)
def test_ir_gate_rejects_defect(original, defect, diagnostic):
    assert original in CLEAN_IR
    with pytest.raises(RuntimeError, match=diagnostic):
        probe_audit.audit_ir(
            CLEAN_IR.replace(original, defect), PROBES, mock.Mock(), "probe.o"
        )


def test_ir_listing_follows_object(monkeypatch, tmp_path):
    obj = tmp_path / "sample.cc.o"
    obj.touch()
    database = tmp_path / "compile_commands.json"
    database.write_text(
        json.dumps(
            [
                {
                    "directory": str(tmp_path),
                    "command": "clang++ -O3 -g -o sample.cc.o -c sample.cc",
                    "file": "sample.cc",
                }
            ]
        )
    )
    commands = probe_audit._load_compile_commands(tmp_path)
    runs = []

    def lower(command, cwd=None):
        runs.append([str(argument) for argument in command])
        Path(command[-1]).write_text(f"listing {len(runs)}")

    monkeypatch.setattr(probe_audit, "capture", lower)
    assert probe_audit.emit_llvm_ir(obj, commands) == "listing 1"
    assert "-c" not in runs[0] and "sample.cc.o" not in runs[0]
    assert runs[0][:4] == ["clang++", "-O3", "-g", "sample.cc"]
    assert probe_audit.emit_llvm_ir(obj, commands) == "listing 1"
    newer = (tmp_path / "sample.cc.o.ll").stat().st_mtime_ns + 1_000_000
    os.utime(obj, ns=(newer, newer))
    assert probe_audit.emit_llvm_ir(obj, commands) == "listing 2"
    with pytest.raises(RuntimeError, match="No compile command"):
        probe_audit.emit_llvm_ir(tmp_path / "stranger.o", commands)
    database.unlink()
    with pytest.raises(ValueError, match="compile_commands.json"):
        probe_audit._load_compile_commands(tmp_path)


def test_section_gate_separates_cold_code():
    panic = "_ZN5uring3sys5PanicEPKc"
    names = ["route_dispatch_probe", "invariant_panic_probe", panic, "main"]
    clean = {
        "route_dispatch_probe": ".text.route_dispatch_probe",
        "invariant_panic_probe": ".text.unlikely.invariant_panic_probe",
        panic: f".text.unlikely.{panic}",
        "main": ".text.startup.main",
    }
    out = mock.Mock()
    probe_audit.audit_sections(_symbols(*clean.items()), names, out, "probe.o")
    assert [row[2] for row in out.table.call_args.args[2]] == ["hot", "cold", "cold"]
    for name, section, diagnostic in (
        (panic, ".text", "Cold symbol"),
        ("invariant_panic_probe", ".text.invariant_panic_probe", "Cold symbol"),
        ("route_dispatch_probe", ".text.unlikely.", "Hot symbol"),
    ):
        misplaced = _symbols(*{**clean, name: section}.items())
        with pytest.raises(RuntimeError, match=diagnostic):
            probe_audit.audit_sections(misplaced, names, out, "probe.o")
    with pytest.raises(RuntimeError, match="No ELF section"):
        probe_audit.audit_sections("", names, out, "probe.o")


@pytest.mark.parametrize(
    ("compiler", "gcc"),
    (("clang++", False), ("x86_64-unknown-linux-gnu-g++", True), ("g++", True)),
)
def test_gcc_baseline_excludes_clang(monkeypatch, tmp_path, compiler, gcc):
    obj = tmp_path / "sample.cc.o"
    obj.write_bytes(b"\x7fELF")
    (tmp_path / "CMakeCache.txt").write_text(
        f"CMAKE_CXX_COMPILER:FILEPATH=/opt/bin/{compiler}\n"
    )
    reports = {
        "llvm-nm": "t2_advance T 0 1\n",
        "llvm-objdump": "<t2_advance>:\n  ret\n",
        "llvm-size": "text data bss dec\n1 0 0 1\n",
    }
    monkeypatch.setattr(probe_audit, "discover_probe_objects", lambda *_: [obj])
    monkeypatch.setattr(probe_audit, "_resolve_llvm_tool", lambda name: name)
    monkeypatch.setattr(
        probe_audit, "capture", lambda command: reports.get(command[0], "")
    )
    audit = mock.Mock()
    monkeypatch.setattr(probe_audit, "audit_disassembly", audit)
    probe_audit.audit_probe_objects(tmp_path, mock.Mock(), gate="mca-gate")
    assert audit.call_args.kwargs == {"gcc": gcc}


@pytest.mark.parametrize("transfer", ("jmp", "call"))
@pytest.mark.parametrize(
    ("probe", "defect", "diagnostic"),
    (
        ("proactor_sqe_encode_probe", "je 0x8", "branch-free.*via helper"),
        ("buffer_ring_lease_probe", "movabs rax, 0x100000000", "low-flag.*via helper"),
    ),
)
def test_outlined_defect_is_rejected(transfer, probe, defect, diagnostic):
    # The defect sits two transfers away, and every symbol the walk crosses is in the object.
    functions = {
        probe: [f"{transfer} middle", "ret"],
        "middle": [f"{transfer} 0x40 <helper>", "ret"],
        "helper": ["mov eax, edi", "ret"],
    }
    probe_audit.audit_instructions(functions, mock.Mock(), "probe.o")
    functions["helper"].insert(0, defect)
    with pytest.raises(RuntimeError, match=diagnostic):
        probe_audit.audit_instructions(functions, mock.Mock(), "probe.o")


@pytest.mark.parametrize(
    "transfer", ("jmp external", "call external", "jmp rax", "call qword ptr [rax]")
)
def test_unseen_callee_is_rejected(transfer):
    functions = {"proactor_sqe_encode_probe": [transfer, "ret"]}
    with pytest.raises(RuntimeError, match="cannot inspect"):
        probe_audit.audit_instructions(functions, mock.Mock(), "probe.o")


def test_cold_callee_is_exempt():
    panic = "_ZN5uring3sys5PanicEPKc"
    functions = {
        "buffer_ring_lease_probe": [f"call {panic}", "ret"],
        panic: ["movabs rax, 0x100000000", "ret"],
    }
    probe_audit.audit_instructions(functions, mock.Mock(), "probe.o")


def test_mca_reports_dominant_bottleneck():
    report = (
        "Cycles with backend pressure increase [ 90.62% ]\n"
        "Throughput Bottlenecks: \n"
        "  Resource Pressure       [ 12.00% ]\n"
        "  Data Dependencies:      [ 90.62% ]\n"
        "  - Register Dependencies [ 90.62% ]\n"
        "  - Memory Dependencies   [ 0.00% ]\n"
    )
    assert probe_audit._mca_bottleneck(report, "x") == "Register Dependencies 90.62%"


@pytest.mark.parametrize(
    ("gate", "extra", "expected"),
    (
        ("pmu", (), ["pmu-gate", "--core", "5"]),
        ("tma", ("--core", "7"), ["pmu-gate", "--core", "7"]),
        ("gem5", ("--help",), ["gem5-gate", "--help"]),
    ),
)
def test_tier2_invokes_native_runner(monkeypatch, tmp_path, gate, extra, expected):
    runner = tmp_path / "uring_verify"
    runner.touch()
    available = [("uring_verify", "phony"), ("uring_probes", "phony")]
    monkeypatch.setattr(verify_hooks, "list_ninja_targets", lambda _: available)
    monkeypatch.setattr(
        verify_hooks, "ninja_executable_map", lambda _: {"uring_verify": runner}
    )
    build = mock.Mock()
    monkeypatch.setattr(verify_hooks, "_build_targets", build)
    out = mock.Mock()
    request = VerifyRequest(
        ROOT,
        tmp_path,
        "clang-glibc-debug",
        gate,
        targets=("uring_verify",),
        core=5,
        extra_args=extra,
        out=out,
    )
    verify_hooks.uring_verify_hook(request)
    assert build.call_args.args[4] == ("uring_verify", "uring_probes")
    assert out.run_command.call_args.args[0] == [runner, *expected]


def test_static_gate_rejects_native_runner(monkeypatch, tmp_path):
    monkeypatch.setattr(
        verify_hooks, "list_ninja_targets", lambda _: [("uring_verify", "phony")]
    )
    request = VerifyRequest(
        ROOT,
        tmp_path,
        "clang-glibc-debug",
        "tier1",
        targets=("uring_verify",),
        out=SimpleNamespace(),
    )
    with pytest.raises(ValueError, match="only runs gem5-gate, pmu-gate"):
        verify_hooks.uring_verify_hook(request)


def test_ci_runs_tier1_with_one_overlay():
    workflow = (ROOT / ".github/workflows/ci.yml").read_text()
    script = (ROOT / ".github/scripts/setup-ci-deps.sh").read_text()
    pinned = re.search(r'TRUNKSZI_VCPKG_OVERLAY_REF: "([0-9a-f]{40})"', workflow)
    default = re.search(r'default_overlay_ref="([0-9a-f]{40})"', script)
    assert pinned and default and pinned[1] == default[1]
    step = re.search(r"- name: Verify native probes\n(.*?)\n\n", workflow, re.DOTALL)
    assert step and "./do verify all" in step[1] and "--all" in step[1]
    assert "if:" not in step[1]
