"""Select uring probe targets and run their native gates."""

from .cmd_build import _build_targets
from .engine_contract import VerifyGateResult, VerifyRequest, load_repo_spec
from .probe_audit import ABI_PROBES_BY_TARGET, audit_probe_objects
from .utils import list_ninja_targets, ninja_executable_map

_PROBE_TARGETS = (
    "uring_probes",
    "native_smoke_probe",
    "t1_abi_probes",
    "t2_codegen",
    "t4_ops_probes",
    "t5_futex_probes",
)
_GATES = {
    "all",
    "lint",
    "abi-check",
    "asm-check",
    "mca-gate",
    "size-report",
    "pmu-gate",
    "gem5-gate",
}
_ALIASES = {
    "tier1": "all",
    "abi": "abi-check",
    "asm": "asm-check",
    "mca": "mca-gate",
    "size": "size-report",
    "symbols": "size-report",
    "pmu": "pmu-gate",
    "tma": "pmu-gate",
    "gem5": "gem5-gate",
    "o3": "gem5-gate",
}
_RUNNER = "uring_verify"
_TIER2_GATES = {"pmu-gate", "gem5-gate"}


def uring_verify_hook(request: VerifyRequest) -> VerifyGateResult:
    gate = _ALIASES.get(request.gate, request.gate)
    if gate not in _GATES:
        raise ValueError(
            f"Unknown verification gate; choose {', '.join(sorted(_GATES | _ALIASES.keys()))}"
        )
    if request.suite:
        raise ValueError("Select uring probe targets with -t, --probe, or --all")

    available = dict(list_ninja_targets(request.build_dir))
    probes = tuple(target for target in _PROBE_TARGETS if target in available)
    if request.list_only:
        listed = (_RUNNER,) if gate in _TIER2_GATES and _RUNNER in available else ()
        if gate not in _TIER2_GATES:
            listed = probes
        request.out.table(
            "Verification targets", ["Target"], [[name] for name in listed]
        )
        return VerifyGateResult(
            gate, request.preset, str(request.build_dir), summary={"targets": listed}
        )

    selection = request.targets or request.probes
    if gate in _TIER2_GATES or _RUNNER in selection:
        if _RUNNER not in available:
            raise ValueError(
                f"Tier 2 gate '{gate}' requires a hardware PMU or gem5 runner "
                "and is not implemented in static probe mode"
            )
        if gate not in _TIER2_GATES:
            raise ValueError(f"{_RUNNER} only runs {', '.join(sorted(_TIER2_GATES))}")
        if selection and selection != (_RUNNER,):
            raise ValueError(f"Select {_RUNNER} for native runner execution")
        targets = (_RUNNER, *(target for target in probes if target == "uring_probes"))
    else:
        if request.extra_args:
            raise ValueError("Extra arguments require the native verification runner")
        targets = selection or probes
        unknown = set(targets) - set(probes)
        if unknown:
            raise ValueError(
                f"Unknown native probe targets: {', '.join(sorted(unknown))}"
            )
        if not targets:
            raise ValueError(
                "No configured native probe targets; enable tests or tools"
            )
        if not selection and gate in {"all", "abi-check"}:
            missing = ABI_PROBES_BY_TARGET.keys() - set(targets)
            if missing:
                raise ValueError(
                    f"Missing configured ABI probe targets: {', '.join(sorted(missing))}"
                )

    if not request.no_build:
        _build_targets(
            request.build_dir,
            request.out,
            load_repo_spec(),
            request.preset,
            targets,
            request.jobs,
            request.verbose,
        )
    if targets[0] == _RUNNER:
        executable = ninja_executable_map(request.build_dir).get(_RUNNER)
        if executable is None or not executable.is_file():
            raise ValueError(f"Missing native verification runner: {_RUNNER}")
        pinning = (
            ("--core", str(request.core))
            if gate == "pmu-gate" and "--core" not in request.extra_args
            else ()
        )
        request.out.run_command([executable, gate, *pinning, *request.extra_args])
        return VerifyGateResult(
            gate, request.preset, str(request.build_dir), artifacts=(str(executable),)
        )

    rows = audit_probe_objects(
        request.build_dir, request.out, gate=gate, targets=targets
    )
    return VerifyGateResult(
        gate,
        request.preset,
        str(request.build_dir),
        artifacts=tuple(row["object"] for row in rows),
        summary={"objects": len(rows)},
    )
