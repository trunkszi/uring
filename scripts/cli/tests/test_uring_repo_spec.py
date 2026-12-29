"""Check the repository policy and native probe gates."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import pytest
from typer.testing import CliRunner

from cli import preset, utils, verify_hooks
from cli.app import app
from cli.engine_contract import VerifyRequest
from cli.probe_audit import ABI_LEAF_PROBES, ABI_PROBES_BY_TARGET
from cli.repo_spec import REPO_SPEC
from cli.toolchains import get_toolchain_root


class TestProbeAudit(unittest.TestCase):
    def test_verify_audit_probe_objects_detects_clean_and_forbidden_symbols(self):
        from types import SimpleNamespace
        from unittest import mock

        from cli import probe_audit

        with tempfile.TemporaryDirectory(prefix="uring-verify-") as temporary:
            build = Path(temporary)
            probe_dir = build / "tests/CMakeFiles/native_smoke_probe.dir/unit"
            probe_dir.mkdir(parents=True)
            probe_obj = probe_dir / "smoke_test.cc.o"
            probe_obj.write_bytes(b"\x7fELF\x02\x01\x01\x00")

            tables = []
            infos = []
            out = SimpleNamespace(
                table=lambda title, cols, rows: tables.append((title, cols, rows)),
                info=lambda msg: infos.append(msg),
            )

            def clean_capture(cmd, cwd=None):
                tool = Path(cmd[0]).name
                if tool == "llvm-nm":
                    return "abi_cqe_echo T 0 10\n"
                if tool == "llvm-readobj":
                    return "Section {\n  Name: .text\n}\n"
                if tool == "llvm-objdump":
                    return "0000000000000000 <abi_cqe_echo>:\n  0: xor eax, eax\n  2: ret\n"
                if tool == "llvm-size":
                    return "   text    data     bss     dec     hex filename\n     16       0       0      16      10 smoke_test.cc.o\n"
                raise AssertionError(f"Unexpected tool: {tool}")

            with (
                mock.patch.object(
                    probe_audit,
                    "_resolve_llvm_tool",
                    side_effect=lambda name: f"/bin/{name}",
                ),
                mock.patch.object(probe_audit, "capture", side_effect=clean_capture),
            ):
                summaries = probe_audit.audit_probe_objects(build, out, gate="lint")
                self.assertEqual(len(summaries), 1)
                self.assertEqual(summaries[0]["text"], "16")
                self.assertTrue(tables)
                self.assertTrue(infos)

            def tainted_capture(cmd, cwd=None):
                tool = Path(cmd[0]).name
                if tool == "llvm-nm":
                    return "__asan_report_load8 U\nmain T 0 10\n"
                return clean_capture(cmd, cwd=cwd)

            with (
                mock.patch.object(
                    probe_audit,
                    "_resolve_llvm_tool",
                    side_effect=lambda name: f"/bin/{name}",
                ),
                mock.patch.object(probe_audit, "capture", side_effect=tainted_capture),
                self.assertRaisesRegex(RuntimeError, "Forbidden symbol '__asan'"),
            ):
                probe_audit.audit_probe_objects(build, out, gate="lint")

    def test_verify_requires_complete_abi_contract(self):
        from types import SimpleNamespace
        from unittest import mock

        from cli import probe_audit

        with tempfile.TemporaryDirectory() as temporary:
            obj = Path(temporary) / "probe.o"
            obj.write_bytes(b"\x7fELF")
            ir = "define i64 @abi_cqe_echo(i64 %0) {\n  ret i64 %0\n}\n"

            def output(command):
                tool = Path(command[0]).name
                if tool == "llvm-nm":
                    return "abi_cqe_echo T 0 1\n"
                if tool == "llvm-objdump":
                    return "<abi_cqe_echo>:\n  ret\n"
                if tool == "llvm-size":
                    return "text data bss dec\n1 0 0 1\n"
                return ""

            with (
                mock.patch.object(
                    probe_audit, "discover_probe_objects", return_value=[obj]
                ),
                mock.patch.object(
                    probe_audit, "_resolve_llvm_tool", side_effect=lambda name: name
                ),
                mock.patch.object(probe_audit, "capture", side_effect=output),
                mock.patch.object(probe_audit, "_load_compile_commands"),
                mock.patch.object(probe_audit, "emit_llvm_ir", return_value=ir),
                self.assertRaisesRegex(RuntimeError, "Missing contracted ABI probes"),
            ):
                probe_audit.audit_probe_objects(
                    Path(temporary),
                    SimpleNamespace(table=mock.Mock(), info=mock.Mock()),
                    gate="abi-check",
                )

    def test_verify_mca_rejects_symbol_budget_regression(self):
        from types import SimpleNamespace
        from unittest import mock

        from cli import probe_audit

        metrics = "Instructions: 100\nTotal Cycles: 100\nTotal uOps: 100\nBlock RThroughput: 1000.0\nNo resource or data dependency bottlenecks discovered.\n"
        with (
            mock.patch.object(
                probe_audit, "_resolve_llvm_tool", return_value="llvm-mca"
            ),
            mock.patch.object(
                probe_audit.subprocess,
                "run",
                return_value=SimpleNamespace(stdout=metrics),
            ),
            self.assertRaisesRegex(RuntimeError, "MCA budget exceeded.*abi_cqe_echo"),
        ):
            probe_audit.audit_mca(
                {"abi_cqe_echo": ["ret"]}, SimpleNamespace(table=mock.Mock()), "probe.o"
            )

    def test_verify_gate_specific_instruction_checks(self):
        from types import SimpleNamespace
        from unittest import mock

        from cli import probe_audit

        out = SimpleNamespace(table=mock.Mock(), info=mock.Mock())
        clean = {"abi_cqe_echo": ["mov rax, rdi", "ret"]}
        probe_audit.audit_abi(clean, out, "probe.o")
        probe_audit.audit_instructions(clean, out, "probe.o")
        for instructions in (
            ["push rbp", "ret"],
            ["sub rsp, 16", "ret"],
            ["mov qword ptr [rsp - 8], rax", "ret"],
        ):
            with self.assertRaisesRegex(RuntimeError, "Stack"):
                probe_audit.audit_abi({"abi_cqe_echo": instructions}, out, "probe.o")
        for jump in ("jmp external", "jmp rax", "jne external", "jmp 0x8 <other+0x8>"):
            with self.assertRaisesRegex(RuntimeError, "Tail jump"):
                probe_audit.audit_abi({"abi_cqe_echo": [jump]}, out, "probe.o")
        probe_audit.audit_abi(
            {"abi_cqe_echo": ["jmp 0x8 <abi_cqe_echo+0x8>", "ret"]}, out, "probe.o"
        )
        for name, instructions, diagnostic in (
            ("arbitrary_probe", ["idiv rcx"], "division"),
            ("arbitrary_probe", ["call __udivti3"], "division"),
            ("proactor_sqe_encode_probe", ["je 0x8", "ret"], "branch-free"),
            ("t2_fsm_next", ["movabs rax, 0x100000000"], "64-bit immediate"),
            ("abi_cqe_echo", ["call rax"], "Indirect"),
            ("proactor_static_dispatch_probe", ["call qword ptr [rax]"], "Indirect"),
        ):
            with self.assertRaisesRegex(RuntimeError, diagnostic):
                probe_audit.audit_instructions({name: instructions}, out, "probe.o")
        with mock.patch.object(probe_audit, "audit_mca") as mca:
            for gate in ("abi-check", "asm-check", "mca-gate", "all"):
                out.table.reset_mock()
                probe_audit.audit_disassembly(clean, out, "probe.o", gate)
                titles = [call.args[0] for call in out.table.call_args_list]
                self.assertEqual(
                    any("ABI" in title for title in titles),
                    gate in ("abi-check", "all"),
                )
                self.assertEqual(
                    any("Instruction" in title for title in titles),
                    gate in ("asm-check", "all"),
                )
            self.assertEqual(mca.call_count, 2)

    def test_verify_mca_executes_and_validates_metrics(self):
        from types import SimpleNamespace
        from unittest import mock

        from cli import probe_audit

        functions = {
            "abi_cqe_echo": ["mov rax, rdi", "jne 0x20 <abi_cqe_echo+0x20>", "ret"]
        }
        metrics = "Instructions: 300\nTotal Cycles: 105\nTotal uOps: 300\nBlock RThroughput: 1.0\nNo resource or data dependency bottlenecks discovered.\n"
        out = SimpleNamespace(table=mock.Mock())
        with (
            mock.patch.object(
                probe_audit, "_resolve_llvm_tool", return_value="llvm-mca"
            ),
            mock.patch.object(
                probe_audit.subprocess,
                "run",
                return_value=SimpleNamespace(stdout=metrics),
            ) as run,
        ):
            probe_audit.audit_mca(functions, out, "probe.o")
            self.assertEqual(
                [call.args[0][-1] for call in run.call_args_list],
                [f"--mcpu={cpu}" for cpu in ("znver4", "znver5", "sapphirerapids")],
            )
            for call in run.call_args_list:
                self.assertIn("--bottleneck-analysis", call.args[0])
            self.assertIn(".intel_syntax noprefix", run.call_args.kwargs["input"])
            self.assertIn("jne .Lmca_target", run.call_args.kwargs["input"])
            self.assertTrue(run.call_args.kwargs["check"])
            run.return_value.stdout = metrics.partition("No resource")[0]
            with self.assertRaisesRegex(RuntimeError, "bottleneck analysis"):
                probe_audit.audit_mca(functions, out, "probe.o")
            run.return_value.stdout = metrics.replace("1.0", "0.0")
            with self.assertRaisesRegex(RuntimeError, "throughput"):
                probe_audit.audit_mca(functions, out, "probe.o")
            run.return_value.stdout = "Instructions: 300\n"
            with self.assertRaisesRegex(RuntimeError, "metric"):
                probe_audit.audit_mca(functions, out, "probe.o")

    def test_verify_mca_checks_every_cpu_budget(self):
        from types import SimpleNamespace
        from unittest import mock

        from cli import probe_audit

        metrics = "Instructions: 100\nTotal Cycles: 100\nTotal uOps: 100\nBlock RThroughput: 1.0\nNo resource or data dependency bottlenecks discovered.\n"

        def result(command, **kwargs):
            return SimpleNamespace(
                stdout=metrics.replace("1.0", "1000.0")
                if command[-1] == "--mcpu=znver5"
                else metrics,
                stderr="",
            )

        with (
            mock.patch.object(
                probe_audit, "_resolve_llvm_tool", return_value="llvm-mca"
            ),
            mock.patch.object(probe_audit.subprocess, "run", side_effect=result),
            self.assertRaisesRegex(RuntimeError, "budget exceeded.*znver5"),
        ):
            probe_audit.audit_mca(
                {"abi_cqe_echo": ["ret"]}, SimpleNamespace(table=mock.Mock()), "probe.o"
            )

    def test_verify_mca_uring_symbol_budgets(self):
        from types import SimpleNamespace
        from unittest import mock

        from cli import probe_audit

        symbols = (
            (
                "_ZN5uring4caps10KernelCaps5ProbeINS0_18NativeProbeBackendEEESt8expectedIS1_NS_14UringErrorCodeEERKNS0_12RequiredCapsE",
                384.0,
            ),
            (
                "_ZN5uring4caps10KernelCaps5ProbeINS0_18NativeProbeBackendEEENSt3__18expectedIS1_NS_14UringErrorCodeEEERKNS0_12RequiredCapsE",
                384.0,
            ),
            ("_ZN5uring4caps19VerifyKernelVersionERKNS0_12RequiredCapsE", 128.0),
            ("_ZN5uring4caps18ParseKernelVersionEPKc", 32.0),
            ("_ZN5uring3sys5PanicEPKc", 64.0),
            ("unclassified_probe", 24.0),
        )
        for symbol, budget in symbols:
            with self.subTest(symbol=symbol):
                out = SimpleNamespace(table=mock.Mock())
                with mock.patch.object(probe_audit, "_mca_metrics") as metrics:
                    metrics.return_value = (
                        ["100", "100", "100", str(budget)],
                        "none",
                    )
                    probe_audit.audit_mca({symbol: ["ret"]}, out, "probe.o")
                    metrics.return_value = (
                        ["100", "100", "100", str(budget + 0.1)],
                        "none",
                    )
                    with self.assertRaisesRegex(RuntimeError, "MCA budget exceeded"):
                        probe_audit.audit_mca({symbol: ["ret"]}, out, "probe.o")

    def test_verify_mca_gcc_advance_baseline(self):
        from types import SimpleNamespace
        from unittest import mock

        from cli import probe_audit

        metrics = "Instructions: 100\nTotal Cycles: 100\nTotal uOps: 100\nBlock RThroughput: 25.5\nNo resource or data dependency bottlenecks discovered.\n"
        with (
            mock.patch.object(
                probe_audit, "_resolve_llvm_tool", return_value="llvm-mca"
            ),
            mock.patch.object(
                probe_audit.subprocess,
                "run",
                return_value=SimpleNamespace(stdout=metrics, stderr=""),
            ),
        ):
            out = SimpleNamespace(table=mock.Mock())
            with self.assertRaisesRegex(RuntimeError, "budget exceeded.*t2_advance"):
                probe_audit.audit_mca({"t2_advance": ["ret"]}, out, "probe.o")
            probe_audit.audit_mca({"t2_advance": ["ret"]}, out, "probe.o", gcc=True)

    def test_verify_mca_rejects_unknown_cpu(self):
        from types import SimpleNamespace
        from unittest import mock

        from cli import probe_audit

        metrics = "Instructions: 100\nTotal Cycles: 100\nTotal uOps: 100\nBlock RThroughput: 1.0\nNo resource or data dependency bottlenecks discovered.\n"
        warning = "'znver4' is not a recognized processor for this target (ignoring processor)"
        # llvm-mca releases disagree on whether an ignored CPU is a warning or a failure.
        for outcome in (
            {"return_value": SimpleNamespace(stdout=metrics, stderr=warning)},
            {"side_effect": subprocess.CalledProcessError(1, "mca", stderr=warning)},
        ):
            with (
                mock.patch.object(
                    probe_audit, "_resolve_llvm_tool", return_value="llvm-mca"
                ),
                mock.patch.object(probe_audit.subprocess, "run", **outcome) as run,
                self.assertRaisesRegex(RuntimeError, "required CPU znver4"),
            ):
                probe_audit.audit_mca(
                    {"abi_cqe_echo": ["ret"]},
                    SimpleNamespace(table=mock.Mock()),
                    "probe.o",
                )
            self.assertEqual(run.call_count, 1)
            self.assertNotIn("--mcpu=native", run.call_args.args[0])

    def test_verify_disassembly_extraction(self):
        from cli import probe_audit

        raw = "0000000000000000 <abi_cqe_echo>:\n  0: 48 89 f8 mov rax, rdi\n  3: c3 ret\n"
        plain = "<abi_cqe_echo>:\n  mov rax, rdi\n  ret\n"
        expected = {"abi_cqe_echo": ["mov rax, rdi", "ret"]}
        self.assertEqual(probe_audit.parse_disassembly(raw), expected)
        self.assertEqual(probe_audit.parse_disassembly(plain), expected)
        trampoline = (
            "<wrapper>:\n  jmp 0x5 <wrapper+0x5>\n\tR_X86_64_PLT32 target-0x4\n"
        )
        self.assertEqual(
            probe_audit.parse_disassembly(trampoline), {"wrapper": ["jmp target"]}
        )
        with self.assertRaisesRegex(RuntimeError, "No instructions"):
            probe_audit.parse_disassembly("garbage")


@pytest.fixture(autouse=True)
def clean_tool_overrides(monkeypatch):
    for name in (
        "TOOLCHAIN_ROOT",
        "UARCH_TOOLCHAIN_ROOT",
        "CLANG_TIDY_BIN",
        "CLANG_FORMAT_BIN",
        "URING_TOOLCHAIN_ROOT",
        "URING_CLANG_TIDY_BIN",
        "URING_CLANG_FORMAT_BIN",
    ):
        monkeypatch.delenv(name, raising=False)


def test_repository_policy():
    assert REPO_SPEC.name == "uring"
    assert REPO_SPEC.cmake_options == {
        "tests": "URING_BUILD_TESTS",
        "bench": "URING_BUILD_BENCHES",
        "tools": "URING_BUILD_TOOLS",
    }
    assert REPO_SPEC.sanitizer_cache_var == "URING_ENABLE_SANITIZERS"
    assert REPO_SPEC.toolchain_cache_var == "URING_TOOLCHAIN_NAME"
    assert not REPO_SPEC.supports_relwithdebinfo
    assert REPO_SPEC.verify_hook is verify_hooks.uring_verify_hook


@pytest.mark.parametrize(
    "compiler", ("clang-glibc", "gcc-glibc", "clang-musl", "gcc-musl")
)
def test_preset_chainloads_toolchain(compiler):
    modes = [("release", {}), ("debug", {"debug": True})]
    if compiler.endswith("-glibc"):
        modes.append(("asan-ubsan", {"dev": True}))
    for mode, options in modes:
        name = preset.resolve_preset(compiler=compiler, spec=REPO_SPEC, **options)
        assert name == f"{compiler}-{mode}"
        assert preset.get_preset_cache_variable(name, "CMAKE_CXX_COMPILER") is None
        assert preset.get_preset_toolchain_name(name, REPO_SPEC) == compiler
        assert preset.get_preset_cache_variable(name, "CMAKE_TOOLCHAIN_FILE").endswith(
            "/vcpkg.cmake"
        )
    assert (
        preset.get_preset_cache_variable("gcc-glibc-asan-ubsan", "VCPKG_TARGET_TRIPLET")
        == "x64-linux-gcc-glibc-asan"
    )


@pytest.mark.parametrize("compiler", ("clang-musl", "gcc-musl"))
def test_musl_has_no_sanitizer_preset(compiler):
    # The musl toolchains ship no sanitizer runtime, so the preset could never link.
    with pytest.raises(ValueError, match="Unknown preset"):
        preset.resolve_preset(compiler=compiler, spec=REPO_SPEC, dev=True)


def test_toolchain_and_home_overrides(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", "/srv/builder")
    assert (
        preset._expand("$penv{HOME}/.local/toolchain/clang-glibc/bin/clang++")
        == "/srv/builder/.local/toolchain/clang-glibc/bin/clang++"
    )
    assert preset._expand("$env{HOME}/bin") == "/srv/builder/bin"
    compiler = preset.get_expected_cxx_compiler("clang-glibc-release", REPO_SPEC)
    assert compiler.endswith("/clang-glibc/bin/clang++")
    monkeypatch.setenv("URING_TOOLCHAIN_ROOT", "/opt/sdk")
    assert get_toolchain_root(REPO_SPEC.tool_env_overrides["toolchain_root"]) == Path(
        "/opt/sdk"
    )
    env = utils.prepare_build_environment(tmp_path, REPO_SPEC, "clang-glibc-debug")
    assert env["TOOLCHAIN_ROOT"] == "/opt/sdk"
    assert all(env[key] == str(tmp_path / "tmp") for key in ("TMPDIR", "TMP", "TEMP"))


def test_clang_tool_override_and_fallback(monkeypatch, tmp_path):
    tool = tmp_path / "custom-clang-tidy"
    tool.touch(mode=0o755)
    monkeypatch.setenv("URING_CLANG_TIDY_BIN", str(tool))
    assert utils.find_clang_tool("clang-tidy", REPO_SPEC) == str(tool)
    monkeypatch.delenv("URING_CLANG_TIDY_BIN")
    monkeypatch.setenv("URING_TOOLCHAIN_ROOT", str(tmp_path))
    monkeypatch.setattr(
        utils.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name == "clang-tidy-23" else None,
    )
    assert utils.find_clang_tool("clang-tidy", REPO_SPEC) == "/usr/bin/clang-tidy-23"


@pytest.mark.parametrize("gate", ("pmu", "gem5"))
def test_tier2_cli_requires_runner(monkeypatch, tmp_path, gate):
    from cli import cmd_verify

    monkeypatch.setattr(cmd_verify, "_ensure_configured", lambda *a, **kw: tmp_path)
    monkeypatch.setattr(verify_hooks, "list_ninja_targets", lambda _: [])
    result = CliRunner().invoke(
        app, ["verify", gate, "--all", "--preset", "clang-glibc-debug"]
    )
    assert result.exit_code != 0
    assert isinstance(result.exception, ValueError)
    assert "not implemented in static probe mode" in str(result.exception)


def test_verify_selects_native_build_targets(monkeypatch, tmp_path):
    expected = (
        "uring_probes",
        "t1_abi_probes",
        "t2_codegen",
        "t4_ops_probes",
        "t5_futex_probes",
    )
    monkeypatch.setattr(
        verify_hooks,
        "list_ninja_targets",
        lambda _: [(target, "phony") for target in (*expected, "unrelated")],
    )
    build = mock.Mock()
    audit = mock.Mock(return_value=[{"object": "codegen_probe.cc.o"}])
    monkeypatch.setattr(verify_hooks, "_build_targets", build)
    monkeypatch.setattr(verify_hooks, "audit_probe_objects", audit)
    out = mock.Mock()
    request = VerifyRequest(
        Path.cwd(),
        tmp_path,
        "gcc-glibc-debug",
        "tier1",
        all_targets=True,
        jobs=2,
        out=out,
    )
    result = verify_hooks.uring_verify_hook(request)
    assert build.call_args.args[4] == expected
    assert audit.call_args.kwargs["gate"] == "all"
    assert result.artifacts == ("codegen_probe.cc.o",)

    build.reset_mock()
    request = VerifyRequest(
        Path.cwd(),
        tmp_path,
        "gcc-glibc-debug",
        "symbols",
        probes=("t2_codegen",),
        no_build=True,
        out=out,
    )
    verify_hooks.uring_verify_hook(request)
    build.assert_not_called()
    assert audit.call_args.kwargs == {"gate": "size-report", "targets": ("t2_codegen",)}


def test_verify_empty_selection_fails_closed(monkeypatch, tmp_path):
    monkeypatch.setattr(
        verify_hooks, "list_ninja_targets", lambda _: [("unrelated", "phony")]
    )
    with pytest.raises(ValueError, match="No configured native probe targets"):
        verify_hooks.uring_verify_hook(
            VerifyRequest(
                Path.cwd(),
                tmp_path,
                "clang-glibc-debug",
                "tier1",
                all_targets=True,
                out=mock.Mock(),
            )
        )


def test_full_abi_gate_requires_all_targets(monkeypatch, tmp_path):
    assert len(ABI_LEAF_PROBES) == 14
    assert sum(len(group) for group in ABI_PROBES_BY_TARGET.values()) == 14
    monkeypatch.setattr(
        verify_hooks, "list_ninja_targets", lambda _: [("t1_abi_probes", "phony")]
    )
    with pytest.raises(ValueError, match="Missing configured ABI probe targets"):
        verify_hooks.uring_verify_hook(
            VerifyRequest(
                Path.cwd(),
                tmp_path,
                "clang-glibc-debug",
                "abi",
                all_targets=True,
                out=mock.Mock(),
            )
        )
