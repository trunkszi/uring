"""Audit native probe object files with LLVM binary utilities or invoke uring_verify."""

import json
import math
import re
import shlex
import subprocess
from pathlib import Path

from .engine_contract import load_repo_spec
from .utils import _capture as capture
from .utils import _read_cmake_cache_value, find_clang_tool

FORBIDDEN_SYMBOL_PATTERNS = (
    "__asan",
    "__ubsan",
    "__cxa_throw",
    "__gxx_personality_v0",
    "_ZTI",
)
FORBIDDEN_SECTION_PATTERNS = (".gcc_except_table",)
SOFT_DIVISION = {"__udivti3", "__divti3", "__umodti3", "__modti3", "__udivmodti4"}
COLD_SECTION = ".text.unlikely"


def _resolve_llvm_tool(name: str) -> str:
    tool = find_clang_tool(name, load_repo_spec())
    if not tool:
        raise ValueError(f"Required LLVM utility is unavailable: {name}")
    return tool


def discover_probe_objects(
    build_dir: Path, targets: tuple[str, ...] = ()
) -> list[Path]:
    build_dir = Path(build_dir)
    return sorted(
        path
        for path in build_dir.rglob("*.o")
        if path.is_file()
        and (
            any(f"{target}.dir" in path.parts for target in targets)
            if targets
            else any("probe" in part for part in path.relative_to(build_dir).parts)
        )
    )


# These entry points promise register-only argument/return handling; larger engines may use a frame.
ABI_PROBES_BY_TARGET = {
    "t1_abi_probes": {
        "abi_cqe_echo",
        "abi_sqe_offset",
        "abi_cmd_store",
        "syscall_pid_probe",
    },
    "t2_codegen": {
        "t2_generation_delta",
        "t2_key_pair",
        "t2_completion_pair",
        "t2_fsm_next",
    },
    "t4_ops_probes": {"OpsAddressValue"},
    "t5_futex_probes": {
        "futex_ref_echo",
        "futex_load_probe",
        "futex_store_probe",
        "futex_add_probe",
    },
    "uring_probes": {"proactor_token_pack_probe"},
}
ABI_LEAF_PROBES = set().union(*ABI_PROBES_BY_TARGET.values())
# Every argument and result of these probes travels in registers, so their IR signature has no memory operand.
REGISTER_VALUE_PROBES = {
    "abi_cqe_echo",
    "t2_generation_delta",
    "t2_key_pair",
    "t2_completion_pair",
    "t2_fsm_next",
    "OpsAddressValue",
    "futex_ref_echo",
    "proactor_token_pack_probe",
    "proactor_fsm_step_probe",
}
BRANCHLESS_PROBES = ABI_LEAF_PROBES | {"proactor_sqe_encode_probe"}
# Their flag tests stay below bit 31 and must encode as imm32 instead of a 64-bit mask load.
# Slab completion is absent: clearing the header flag at bit 32 legitimately needs a 64-bit mask.
LOW_FLAG_PROBES = ABI_LEAF_PROBES | {"buffer_ring_lease_probe"}
# Process entry and invariant failure are not hot paths.
COLD_PROBES = {"main", "invariant_panic_probe"}


# Ceilings allow compiler/native-CPU variation while rejecting order-of-magnitude regressions.
MCA_CPUS = ("znver4", "znver5", "sapphirerapids")
MCA_RTHROUGHPUT_BUDGETS = {name: 12.0 for name in ABI_LEAF_PROBES}
MCA_RTHROUGHPUT_BUDGETS.update(
    {
        "syscall_pid_probe": 64.0,
        "futex_wake_probe": 64.0,
        "futex_add_probe": 64.0,
        "proactor_cq_reap_probe": 64.0,
        "proactor_static_dispatch_probe": 48.0,
        "proactor_fsm_step_probe": 32.0,
        "operation_slab_allocate_probe": 16.0,
        "operation_slab_complete_probe": 48.0,
        "deferred_queue_enqueue_probe": 16.0,
        "deferred_queue_pop_probe": 16.0,
        "sq_cursor_reserve_probe": 20.0,
        "buffer_ring_lease_probe": 40.0,
        "route_dispatch_probe": 12.0,
        "fixed_buffer_acquire_probe": 20.0,
        "fixed_buffer_recycle_probe": 20.0,
        "t2_advance": 16.0,
        "t2_retire": 12.0,
        "t2_token_roundtrip": 12.0,
        "OpsEncodeNop": 16.0,
        "OpsEncodeRead": 16.0,
        "OpsEncodeFutex": 16.0,
        "OpsEncodeMultishot": 16.0,
        "OpsEncodeCommand128": 16.0,
        # Cold capability discovery and invariant failure are not register-only hot probes.
        "main": 256.0,
        "invariant_panic_probe": 64.0,
    }
)


def parse_disassembly(disassembly: str) -> dict[str, list[str]]:
    functions: dict[str, list[str]] = {}
    current = None
    for line in disassembly.splitlines():
        symbol = re.match(r"^(?:[0-9a-fA-F]+ )?<([^>]+)>:$", line.strip())
        if symbol:
            current = functions.setdefault(symbol[1], [])
            continue
        relocation = re.search(r"R_X86_64_(?:PLT32|PC32)\s+(\S+)", line)
        if relocation and current and re.match(r"(?:j\w+|callq?)\b", current[-1]):
            target = re.sub(r"[-+]0x[0-9a-fA-F]+$", "", relocation[1])
            current[-1] = current[-1].split()[0] + " " + target
            continue
        instruction = re.match(
            r"^\s*[0-9a-fA-F]+:\s+(?:[0-9a-fA-F]{2}\s+)*([a-zA-Z].*)$", line
        )
        if instruction is None:
            instruction = re.match(r"^\s+([a-z][a-z0-9]*(?:\s+.*)?)$", line)
        if current is not None and instruction:
            current.append(instruction[1].strip())
    if not functions or not any(functions.values()):
        raise RuntimeError("No instructions found in probe disassembly")
    return functions


def _is_hot(symbol: str) -> bool:
    return not symbol.startswith("_Z") and symbol not in COLD_PROBES


def _is_cold(symbol: str) -> bool:
    return (
        symbol == "invariant_panic_probe"
        or symbol.startswith("_ZN5uring3sys5Panic")
        or symbol.endswith(".cold")
    )


def _leaves_function(name: str, instruction: str) -> bool:
    """Whether a jump targets another symbol, a register or memory."""
    jump = re.match(r"j\w+\s+(.*)$", instruction)
    if not jump:
        return False
    local = re.fullmatch(
        r"(?:0x)?[0-9a-fA-F]+(?:\s+<([^>+]+)(?:\+0x[0-9a-fA-F]+)?>)?", jump[1]
    )
    return local is None or local[1] not in {None, name}


def _indirect_call(instruction: str) -> bool:
    return bool(re.match(r"callq?\s+(?:r[a-z0-9]+\b|.*\[)", instruction))


def _reached_instructions(
    probe: str, functions: dict[str, list[str]], obj: str
) -> list[tuple[str, str]]:
    """Collect a probe's instructions with those of every hot callee, so outlining cannot hide a defect."""
    reached = []
    pending = [probe]
    seen = {probe}
    while pending:
        name = pending.pop()
        for instruction in functions[name]:
            reached.append((name, instruction))
            if not instruction.startswith("call") and not _leaves_function(
                name, instruction
            ):
                continue
            operand = instruction.split(maxsplit=1)[1]
            labelled = re.search(r"<([^>+]+)(?:\+0x[0-9a-fA-F]+)?>", operand)
            target = labelled[1] if labelled else operand
            # Local symbols are relocated against their own function section.
            target = re.sub(r"^\.text\.(?:(?:unlikely|hot)\.)?", "", target)
            if target in seen or _is_cold(target):
                continue
            if target not in functions:
                raise RuntimeError(
                    f"{probe} ({obj}) reaches code the audit cannot inspect: {instruction}"
                )
            seen.add(target)
            pending.append(target)
    return reached


def audit_abi(functions: dict[str, list[str]], out, obj: str) -> None:
    rows = []
    for name, instructions in functions.items():
        if name not in ABI_LEAF_PROBES:
            continue
        for instruction in instructions:
            if re.search(
                r"\b(?:push|pop)\b|\b(?:sub|add|and|mov|lea)\s+(?:rsp|rbp)\b|\[[^\]]*\b(?:rsp|rbp)\b",
                instruction,
            ):
                raise RuntimeError(
                    f"Stack use in register-only ABI probe {name} ({obj}): {instruction}"
                )
            if instruction.startswith("call"):
                raise RuntimeError(
                    f"Call in register-only ABI probe {name} ({obj}): {instruction}"
                )
            if _leaves_function(name, instruction):
                raise RuntimeError(
                    f"Tail jump leaves register-only ABI probe {name} ({obj}): {instruction}"
                )
        rows.append([obj, name, str(len(instructions)), "register-only"])
    out.table("ABI verification", ["Object", "Leaf probe", "Instructions", "ABI"], rows)


def audit_instructions(functions: dict[str, list[str]], out, obj: str) -> None:
    total = branches = calls = syscalls = 0
    for name, instructions in functions.items():
        # Leaf entry points and static dispatch must never acquire an indirect-call dependency.
        leaf = name in ABI_LEAF_PROBES
        for instruction in instructions:
            mnemonic = instruction.split()[0]
            if mnemonic in {
                "div",
                "idiv",
                "divb",
                "divw",
                "divl",
                "divq",
                "idivb",
                "idivw",
                "idivl",
                "idivq",
            } or SOFT_DIVISION.intersection(instruction.split()[1:]):
                raise RuntimeError(f"Integer division in {name} ({obj}): {instruction}")
            if (leaf or "static_dispatch" in name) and _indirect_call(instruction):
                raise RuntimeError(f"Indirect call in {name} ({obj}): {instruction}")
            total += 1
            branches += mnemonic.startswith(("j", "loop"))
            calls += mnemonic.startswith("call")
            syscalls += mnemonic == "syscall"
        branchless = name in BRANCHLESS_PROBES
        low_flag = name in LOW_FLAG_PROBES
        if not branchless and not low_flag:
            continue
        for owner, instruction in _reached_instructions(name, functions, obj):
            mnemonic = instruction.split()[0]
            if branchless and mnemonic.startswith("j") and mnemonic != "jmp":
                raise RuntimeError(
                    f"Conditional branch in branch-free {name} via {owner} ({obj}): {instruction}"
                )
            if low_flag and mnemonic.startswith("movabs"):
                raise RuntimeError(
                    f"64-bit immediate in low-flag {name} via {owner} ({obj}): {instruction}"
                )
    out.table(
        "Instruction audit",
        ["Object", "Instructions", "Branches", "Calls", "Syscalls"],
        [[obj, str(total), str(branches), str(calls), str(syscalls)]],
    )


def audit_sections(readobj: str, symbols: list[str], out, obj: str) -> None:
    """Keep invariant failure out of the hot instruction stream and hot probes out of the cold one."""
    sections = {
        match[1]: match[2]
        for match in re.finditer(
            r"^\s*Symbol \{\s*Name: (\S+).*?^\s*Section: (\S+)",
            readobj,
            re.MULTILINE | re.DOTALL,
        )
    }
    rows = []
    for name in symbols:
        cold = _is_cold(name)
        if not cold and not _is_hot(name):
            continue
        section = sections.get(name)
        if section is None:
            raise RuntimeError(f"No ELF section recorded for {name} ({obj})")
        if section.startswith(COLD_SECTION) != cold:
            raise RuntimeError(
                f"{'Cold' if cold else 'Hot'} symbol {name} ({obj}) is placed in {section}"
            )
        rows.append([obj, name, "cold" if cold else "hot", section])
    out.table("Section placement", ["Object", "Symbol", "Path", "Section"], rows)


def _load_compile_commands(build_dir: Path) -> dict[Path, tuple[Path, list[str]]]:
    database = build_dir / "compile_commands.json"
    if not database.is_file():
        raise ValueError(f"LLVM IR audit needs {database}; reconfigure the preset")
    commands = {}
    for entry in json.loads(database.read_text()):
        arguments = entry.get("arguments") or shlex.split(entry["command"])
        output = entry.get("output") or arguments[arguments.index("-o") + 1]
        directory = Path(entry["directory"])
        commands[(directory / output).resolve()] = (directory, arguments)
    return commands


def emit_llvm_ir(obj: Path, commands: dict[Path, tuple[Path, list[str]]]) -> str:
    """Lower the object's own translation unit to IR, reusing the listing until the object is rebuilt."""
    if obj.resolve() not in commands:
        raise RuntimeError(f"No compile command produces probe object {obj}")
    listing = obj.with_name(f"{obj.name}.ll")
    if not listing.is_file() or listing.stat().st_mtime_ns < obj.stat().st_mtime_ns:
        directory, original = commands[obj.resolve()]
        arguments = list(original)
        output = arguments.index("-o")
        del arguments[output : output + 2]
        arguments = [argument for argument in arguments if argument != "-c"]
        partial = listing.with_name(f"{listing.name}.tmp")
        capture(
            [*arguments, "-g0", "-S", "-emit-llvm", "-o", partial.resolve()],
            cwd=directory,
        )
        partial.replace(listing)
    return listing.read_text()


def parse_llvm_ir(ir: str) -> dict[str, tuple[str, list[str], bool]]:
    """Map each defined function to its signature, body and cold attribute."""
    cold_groups = {
        match[1]
        for match in re.finditer(r"^attributes (#\d+) = \{(.*)\}$", ir, re.MULTILINE)
        if "cold" in match[2].split()
    }
    functions = {}
    for match in re.finditer(
        r'^define ([^\n]*?@"?([\w.$]+)"?\([^\n]*)\{\n(.*?)^\}',
        ir,
        re.MULTILINE | re.DOTALL,
    ):
        signature, name, body = match.groups()
        cold = not cold_groups.isdisjoint(re.findall(r"#\d+", signature))
        functions[name] = (signature, body.splitlines(), cold)
    if not functions:
        raise RuntimeError("No function definitions found in probe LLVM IR")
    return functions


def audit_ir(ir: str, symbols: list[str], out, obj: str) -> None:
    functions = parse_llvm_ir(ir)
    rows = []
    for probe in filter(_is_hot, symbols):
        if probe.endswith(".cold"):
            continue
        if probe not in functions:
            raise RuntimeError(f"Probe {probe} ({obj}) has no LLVM IR definition")
        signature = functions[probe][0]
        forbidden = {"sret", "byval"}
        if probe in REGISTER_VALUE_PROBES:
            forbidden.add("ptr")
        lowered = forbidden.intersection(re.findall(r"[a-z_]\w*", signature))
        if lowered:
            raise RuntimeError(
                f"{probe} ({obj}) passes values through memory ({', '.join(sorted(lowered))}): {signature}"
            )
        # Inlining decisions must not hide arithmetic in a local callee; cold failure paths are exempt.
        pending = [probe]
        reached = {probe}
        while pending:
            name = pending.pop()
            for line in functions[name][1]:
                division = re.match(r"\s*%\S+ = (udiv|sdiv|urem|srem)\b", line)
                if division:
                    raise RuntimeError(
                        f"IR {division[1]} in {name} reached from {probe} ({obj}): {line.strip()}"
                    )
                for callee in re.findall(r'\bcall\b.*?@"?([\w.$]+)"?\(', line):
                    if (
                        callee in functions
                        and callee not in reached
                        and not functions[callee][2]
                    ):
                        reached.add(callee)
                        pending.append(callee)
        rows.append(
            [
                obj,
                probe,
                "register-only" if probe in REGISTER_VALUE_PROBES else "no sret/byval",
                str(len(reached)),
            ]
        )
    out.table(
        "LLVM IR audit (zero udiv/sdiv/urem/srem)",
        ["Object", "Probe", "Signature", "Functions"],
        rows,
    )


def _mca_bottleneck(report: str, obj: str) -> str:
    if "No resource or data dependency bottlenecks discovered." in report:
        return "none"
    pressures = re.findall(
        r"^\s*-?\s*(Resource Pressure|Register Dependencies|Memory Dependencies)\s+\[\s*([0-9.]+)%\s*\]",
        report,
        re.MULTILINE,
    )
    if not pressures:
        raise RuntimeError(f"Missing llvm-mca bottleneck analysis for {obj}")
    name, share = max(pressures, key=lambda pressure: float(pressure[1]))
    return f"{name} {share}%"


def _reject_unknown_cpu(stderr: str | None, cpu: str) -> None:
    # A substituted scheduling model would report plausible numbers for the wrong core.
    if re.search(
        r"not a recognized processor|(?:unknown|unsupported|unrecognized).*?cpu",
        stderr or "",
        re.IGNORECASE,
    ):
        raise RuntimeError(
            f"llvm-mca does not support required CPU {cpu}; install the pinned LLVM toolchain"
        )


def _mca_metrics(instructions: list[str], obj: str, cpu: str) -> tuple[list[str], str]:
    assembly = [".intel_syntax noprefix"]
    for instruction in instructions:
        instruction = re.sub(r"\s*<[^>]+>", "", instruction).split("#", 1)[0].strip()
        # llvm-mca models the instruction stream, not linked addresses or control flow.
        instruction = re.sub(
            r"^((?:j\w+|loop\w*|callq?)\s+)(?:0x)?[0-9a-fA-F]+$",
            r"\1.Lmca_target",
            instruction,
        )
        assembly.append(instruction)
    assembly.append(".Lmca_target:")
    try:
        result = subprocess.run(
            [
                _resolve_llvm_tool("llvm-mca"),
                "--bottleneck-analysis",
                f"--mcpu={cpu}",
            ],
            input="\n".join(assembly) + "\n",
            text=True,
            capture_output=True,
            check=True,
        )
    except subprocess.CalledProcessError as error:
        _reject_unknown_cpu(error.stderr, cpu)
        raise RuntimeError(
            f"llvm-mca rejected {obj} on {cpu}: {error.stderr}"
        ) from error
    _reject_unknown_cpu(getattr(result, "stderr", ""), cpu)
    metrics = []
    for key in ("Instructions", "Total Cycles", "Total uOps", "Block RThroughput"):
        match = re.search(rf"^{key}:\s+([0-9.]+)\s*$", result.stdout, re.MULTILINE)
        if not match:
            raise RuntimeError(f"Missing llvm-mca metric '{key}' for {obj}")
        value = float(match[1])
        if not math.isfinite(value) or value <= 0:
            raise RuntimeError(
                f"Invalid llvm-mca throughput/metric '{key}' for {obj}: {value}"
            )
        metrics.append(match[1])
    return metrics, _mca_bottleneck(result.stdout, obj)


def audit_mca(
    functions: dict[str, list[str]], out, obj: str, *, gcc: bool = False
) -> None:
    rows = []
    for name, instructions in functions.items():
        if not instructions:
            raise RuntimeError(f"Empty probe symbol {name} in {obj}")
        # Resolve local tail-call trampolines so the budget covers their implementation as well.
        modeled = list(instructions)
        seen = {name}
        target = instructions[-1].split() if len(instructions) == 1 else []
        while (
            len(target) == 2
            and target[0] == "jmp"
            and target[1] in functions
            and target[1] not in seen
        ):
            seen.add(target[1])
            body = functions[target[1]]
            modeled.extend(body)
            target = body[-1].split() if len(body) == 1 else []
        budget = MCA_RTHROUGHPUT_BUDGETS.get(
            name,
            384.0
            if name.startswith("_ZN5uring4caps10KernelCaps5Probe")
            else 128.0
            if name.startswith("_ZN5uring4caps19VerifyKernelVersion")
            else 32.0
            if name.startswith("_ZN5uring4caps18ParseKernelVersion")
            else 64.0
            if "CqCursor9ReapBatch" in name
            or "syscall" in name
            or "atomic" in name
            or name.startswith("_ZN5uring3sys5Panic")
            else 48.0
            if "OperationSlab" in name
            else 24.0,
        )
        # Clang stays <=16 on these CPUs; GCC emits 23.8 on Zen4/5 and 25.5 on Sapphire Rapids.
        if gcc and name == "t2_advance":
            budget = 28.0
        for cpu in MCA_CPUS:
            metrics, bottleneck = _mca_metrics(modeled, f"{obj}:{name}", cpu)
            if float(metrics[3]) > budget:
                raise RuntimeError(
                    f"MCA budget exceeded for {name} ({obj}) on {cpu}: {metrics[3]} > {budget}"
                )
            rows.append([obj, name, cpu, *metrics, str(budget), bottleneck])
    out.table(
        "llvm-mca throughput (per symbol and target CPU, linear stream)",
        [
            "Object",
            "Symbol",
            "CPU",
            "Instructions",
            "Total Cycles",
            "Total uOps",
            "Block RThroughput",
            "Budget",
            "Bottleneck",
        ],
        rows,
    )


def audit_disassembly(
    functions: dict[str, list[str]], out, obj: str, gate: str, *, gcc: bool = False
) -> None:
    if gate in {"all", "abi-check"}:
        audit_abi(functions, out, obj)
    if gate in {"all", "asm-check"}:
        audit_instructions(functions, out, obj)
    if gate in {"all", "mca-gate"}:
        audit_mca(functions, out, obj, gcc=gcc)


def audit_probe_objects(
    build_dir: Path, out, *, gate: str = "all", targets: tuple[str, ...] = ()
) -> list[dict[str, str]]:
    objects = discover_probe_objects(build_dir, targets)
    if not objects:
        raise ValueError(f"No probe object files found under {build_dir}")
    missing_targets = [
        target
        for target in targets
        if not any(f"{target}.dir" in obj.parts for obj in objects)
    ]
    if missing_targets:
        raise ValueError(
            f"No probe object files found for: {', '.join(missing_targets)}"
        )
    llvm_nm = _resolve_llvm_tool("llvm-nm")
    llvm_readobj = _resolve_llvm_tool("llvm-readobj")
    llvm_objdump = _resolve_llvm_tool("llvm-objdump")
    llvm_size = _resolve_llvm_tool("llvm-size")

    rows: list[list[str]] = []
    summaries: list[dict[str, str]] = []
    found_abi = set()
    compiler = (
        _read_cmake_cache_value(build_dir / "CMakeCache.txt", "CMAKE_CXX_COMPILER")
        or ""
    )
    compiler_name = Path(compiler).name
    gcc = compiler_name.endswith("g++") and "clang" not in compiler_name
    commands = {}
    if gate in {"all", "abi-check"}:
        if gcc:
            out.info(
                f"LLVM IR audit does not apply to {compiler_name}; machine code gates still run"
            )
        else:
            commands = _load_compile_commands(build_dir)
    for obj in objects:
        header = obj.read_bytes()[:4]
        if header != b"\x7fELF":
            raise RuntimeError(f"Probe object is not native ELF: {obj}")

        nm_out = capture([llvm_nm, "-S", "--format=posix", obj])
        readobj_out = capture([llvm_readobj, "--sections", "--symbols", obj])
        objdump_out = capture(
            [
                llvm_objdump,
                "-dr",
                "-M",
                "intel",
                "--no-show-raw-insn",
                "--no-leading-addr",
                obj,
            ]
        )
        size_out = capture([llvm_size, obj])

        combined = f"{nm_out}\n{readobj_out}\n{objdump_out}"
        for forbidden in FORBIDDEN_SYMBOL_PATTERNS:
            if forbidden in combined:
                raise RuntimeError(f"Forbidden symbol '{forbidden}' detected in {obj}")
        for section in FORBIDDEN_SECTION_PATTERNS:
            if section in readobj_out:
                raise RuntimeError(
                    f"Forbidden exception section '{section}' detected in {obj}"
                )

        defined_symbols = []
        for line in nm_out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1] in {"T", "t", "W", "w"}:
                defined_symbols.append(parts[0])
        if not defined_symbols:
            raise RuntimeError(f"No defined text symbols in probe object: {obj}")

        size_lines = [line.strip() for line in size_out.splitlines() if line.strip()]
        size_row = (
            size_lines[-1].split() if len(size_lines) >= 2 else ["0", "0", "0", "0"]
        )
        text_bytes, data_bytes, bss_bytes, total_bytes = (
            size_row + ["0", "0", "0", "0"]
        )[:4]
        rel_obj = (
            str(obj.relative_to(build_dir))
            if obj.is_relative_to(build_dir)
            else str(obj)
        )
        if gate in {"all", "abi-check", "asm-check", "mca-gate"}:
            functions = parse_disassembly(objdump_out)
            found_abi.update(name for name in defined_symbols if functions.get(name))
            audit_disassembly(functions, out, rel_obj, gate, gcc=gcc)
        if gate in {"all", "asm-check"}:
            audit_sections(readobj_out, defined_symbols, out, rel_obj)
        if gate in {"all", "abi-check"} and not gcc:
            audit_ir(emit_llvm_ir(obj, commands), defined_symbols, out, rel_obj)
        rows.append(
            [
                rel_obj,
                str(len(defined_symbols)),
                text_bytes,
                data_bytes,
                bss_bytes,
                total_bytes,
            ]
        )
        summaries.append(
            {
                "object": rel_obj,
                "symbols": str(len(defined_symbols)),
                "text": text_bytes,
                "data": data_bytes,
                "bss": bss_bytes,
                "total": total_bytes,
            }
        )

    if gate in {"all", "abi-check"}:
        required = (
            set().union(*(ABI_PROBES_BY_TARGET.get(target, ()) for target in targets))
            if targets
            else ABI_LEAF_PROBES
        )
        missing = required - found_abi
        if missing:
            raise RuntimeError(
                f"Missing contracted ABI probes: {', '.join(sorted(missing))}"
            )
    out.table(
        f"Native probe verification ({gate})",
        ["Object", "Symbols", "Text (B)", "Data (B)", "BSS (B)", "Total (B)"],
        rows,
    )
    out.info(
        f"Verified {len(objects)} native probe object(s) with zero sanitizer/exception/RTTI symbols"
    )
    return summaries
