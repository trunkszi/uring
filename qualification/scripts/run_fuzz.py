"""Entry point of the Pillar 4 UAPI ABI oracle and libFuzzer ASan/UBSan suite."""

from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path

import prepare_host
from ledger import QUAL, Execution, RunContext, load_matrix, suite_main

SUITE_NAME = "fuzz"
FUZZ_TARGETS = ("fuzz_uapi_cqe", "fuzz_slab_stateful", "fuzz_payload_route", "fuzz_buffer_ring")

# Mandatory non-empty struct keyset (>= 30 structs) and key fields checked against running kernel UAPI.
REQUIRED_STRUCTS: dict[str, tuple[str, ...]] = {
    "io_uring_sqe": (
        "opcode", "flags", "ioprio", "fd", "off", "addr", "len", "rw_flags",
        "user_data", "buf_index", "buf_group", "personality", "file_index", "addr3",
    ),
    "io_uring_cqe": ("user_data", "res", "flags"),
    "io_sqring_offsets": ("head", "tail", "ring_mask", "ring_entries", "flags", "dropped", "array", "user_addr"),
    "io_cqring_offsets": ("head", "tail", "ring_mask", "ring_entries", "overflow", "cqes", "flags", "user_addr"),
    "io_uring_params": (
        "sq_entries", "cq_entries", "flags", "sq_thread_cpu", "sq_thread_idle",
        "features", "wq_fd", "sq_off", "cq_off",
    ),
    "io_uring_region_desc": ("user_addr", "size", "flags", "id", "mmap_offset"),
    "io_uring_mem_region_reg": ("region_uptr", "flags"),
    "io_uring_rsrc_register": ("nr", "flags", "data", "tags"),
    "io_uring_rsrc_update": ("offset", "data"),
    "io_uring_rsrc_update2": ("offset", "data", "tags", "nr"),
    "io_uring_probe_op": ("op", "flags"),
    "io_uring_probe": ("last_op", "ops_len"),
    "io_uring_restriction": ("opcode", "register_op", "sqe_op", "sqe_flags"),
    "io_uring_clock_register": ("clockid",),
    "io_uring_clone_buffers": ("src_fd", "flags", "src_off", "dst_off", "nr"),
    "io_uring_buf": ("addr", "len", "bid", "resv"),
    "io_uring_buf_ring": ("resv1", "resv2", "resv3", "tail"),
    "io_uring_buf_reg": ("ring_addr", "ring_entries", "bgid", "flags", "min_left"),
    "io_uring_buf_status": ("buf_group", "head"),
    "io_uring_napi": ("busy_poll_to", "prefer_busy_poll", "opcode", "op_param"),
    "io_uring_getevents_arg": ("sigmask", "sigmask_sz", "min_wait_usec", "ts"),
    "io_uring_sync_cancel_reg": ("addr", "fd", "flags", "timeout", "opcode"),
    "io_uring_file_index_range": ("off", "len"),
    "io_uring_zcrx_rqe": ("off", "len"),
    "io_uring_zcrx_offsets": ("head", "tail", "rqes"),
    "io_uring_zcrx_area_reg": ("addr", "len", "rq_area_token", "flags", "dmabuf_fd"),
    "io_uring_zcrx_ifq_reg": (
        "if_idx", "if_rxq", "rq_entries", "flags", "area_ptr", "region_ptr",
        "offsets", "zcrx_id", "rx_buf_len",
    ),
    "io_uring_query_hdr": ("next_entry", "query_data", "query_op", "size", "result"),
    "io_uring_query_opcode": (
        "nr_request_opcodes", "nr_register_opcodes", "feature_flags", "ring_setup_flags",
        "enter_flags", "sqe_flags", "nr_query_opcodes",
    ),
    "futex_waitv": ("val", "uaddr", "flags", "__reserved"),
    "__kernel_timespec": ("tv_sec", "tv_nsec"),
}

# Mandatory non-empty constant keyset (>= 150 constants) covering all 65 opcodes and core flags.
REQUIRED_CONSTANTS: tuple[str, ...] = (
    # All 65 opcodes + IORING_OP_LAST
    "IORING_OP_NOP", "IORING_OP_READV", "IORING_OP_WRITEV", "IORING_OP_FSYNC",
    "IORING_OP_READ_FIXED", "IORING_OP_WRITE_FIXED", "IORING_OP_POLL_ADD", "IORING_OP_POLL_REMOVE",
    "IORING_OP_SYNC_FILE_RANGE", "IORING_OP_SENDMSG", "IORING_OP_RECVMSG", "IORING_OP_TIMEOUT",
    "IORING_OP_TIMEOUT_REMOVE", "IORING_OP_ACCEPT", "IORING_OP_ASYNC_CANCEL", "IORING_OP_LINK_TIMEOUT",
    "IORING_OP_CONNECT", "IORING_OP_FALLOCATE", "IORING_OP_OPENAT", "IORING_OP_CLOSE",
    "IORING_OP_FILES_UPDATE", "IORING_OP_STATX", "IORING_OP_READ", "IORING_OP_WRITE",
    "IORING_OP_FADVISE", "IORING_OP_MADVISE", "IORING_OP_SEND", "IORING_OP_RECV",
    "IORING_OP_OPENAT2", "IORING_OP_EPOLL_CTL", "IORING_OP_SPLICE", "IORING_OP_PROVIDE_BUFFERS",
    "IORING_OP_REMOVE_BUFFERS", "IORING_OP_TEE", "IORING_OP_SHUTDOWN", "IORING_OP_RENAMEAT",
    "IORING_OP_UNLINKAT", "IORING_OP_MKDIRAT", "IORING_OP_SYMLINKAT", "IORING_OP_LINKAT",
    "IORING_OP_MSG_RING", "IORING_OP_FSETXATTR", "IORING_OP_SETXATTR", "IORING_OP_FGETXATTR",
    "IORING_OP_GETXATTR", "IORING_OP_SOCKET", "IORING_OP_URING_CMD", "IORING_OP_SEND_ZC",
    "IORING_OP_SENDMSG_ZC", "IORING_OP_READ_MULTISHOT", "IORING_OP_WAITID", "IORING_OP_FUTEX_WAIT",
    "IORING_OP_FUTEX_WAKE", "IORING_OP_FUTEX_WAITV", "IORING_OP_FIXED_FD_INSTALL", "IORING_OP_FTRUNCATE",
    "IORING_OP_BIND", "IORING_OP_LISTEN", "IORING_OP_RECV_ZC", "IORING_OP_EPOLL_WAIT",
    "IORING_OP_READV_FIXED", "IORING_OP_WRITEV_FIXED", "IORING_OP_PIPE", "IORING_OP_NOP128",
    "IORING_OP_URING_CMD128", "IORING_OP_LAST",
    # Registration opcodes + IORING_REGISTER_LAST
    "IORING_REGISTER_BUFFERS", "IORING_UNREGISTER_BUFFERS", "IORING_REGISTER_FILES",
    "IORING_UNREGISTER_FILES", "IORING_REGISTER_EVENTFD", "IORING_UNREGISTER_EVENTFD",
    "IORING_REGISTER_FILES_UPDATE", "IORING_REGISTER_EVENTFD_ASYNC", "IORING_REGISTER_PROBE",
    "IORING_REGISTER_PERSONALITY", "IORING_UNREGISTER_PERSONALITY", "IORING_REGISTER_RESTRICTIONS",
    "IORING_REGISTER_ENABLE_RINGS", "IORING_REGISTER_FILES2", "IORING_REGISTER_FILES_UPDATE2",
    "IORING_REGISTER_BUFFERS2", "IORING_REGISTER_BUFFERS_UPDATE", "IORING_REGISTER_IOWQ_AFF",
    "IORING_UNREGISTER_IOWQ_AFF", "IORING_REGISTER_IOWQ_MAX_WORKERS", "IORING_REGISTER_RING_FDS",
    "IORING_UNREGISTER_RING_FDS", "IORING_REGISTER_PBUF_RING", "IORING_UNREGISTER_PBUF_RING",
    "IORING_REGISTER_SYNC_CANCEL", "IORING_REGISTER_FILE_ALLOC_RANGE", "IORING_REGISTER_PBUF_STATUS",
    "IORING_REGISTER_NAPI", "IORING_UNREGISTER_NAPI", "IORING_REGISTER_CLOCK",
    "IORING_REGISTER_CLONE_BUFFERS", "IORING_REGISTER_SEND_MSG_RING", "IORING_REGISTER_ZCRX_IFQ",
    "IORING_REGISTER_RESIZE_RINGS", "IORING_REGISTER_MEM_REGION", "IORING_REGISTER_QUERY",
    "IORING_REGISTER_ZCRX_CTRL", "IORING_REGISTER_BPF_FILTER", "IORING_REGISTER_LAST",
    "IORING_REGISTER_USE_REGISTERED_RING",
    # Setup / Enter / SQE / CQE / PBUF / ZCRX / Futex2 flags
    "IOSQE_FIXED_FILE", "IOSQE_IO_DRAIN", "IOSQE_IO_LINK", "IOSQE_IO_HARDLINK",
    "IOSQE_ASYNC", "IOSQE_BUFFER_SELECT", "IOSQE_CQE_SKIP_SUCCESS",
    "IORING_SETUP_IOPOLL", "IORING_SETUP_SQPOLL", "IORING_SETUP_SQ_AFF", "IORING_SETUP_CQSIZE",
    "IORING_SETUP_CLAMP", "IORING_SETUP_ATTACH_WQ", "IORING_SETUP_R_DISABLED",
    "IORING_SETUP_SUBMIT_ALL", "IORING_SETUP_COOP_TASKRUN", "IORING_SETUP_TASKRUN_FLAG",
    "IORING_SETUP_SQE128", "IORING_SETUP_CQE32", "IORING_SETUP_SINGLE_ISSUER",
    "IORING_SETUP_DEFER_TASKRUN", "IORING_SETUP_NO_MMAP", "IORING_SETUP_REGISTERED_FD_ONLY",
    "IORING_SETUP_NO_SQARRAY", "IORING_SETUP_HYBRID_IOPOLL", "IORING_SETUP_CQE_MIXED",
    "IORING_SETUP_SQE_MIXED", "IORING_SETUP_SQ_REWIND",
    "IORING_ENTER_GETEVENTS", "IORING_ENTER_SQ_WAKEUP", "IORING_ENTER_SQ_WAIT",
    "IORING_ENTER_EXT_ARG", "IORING_ENTER_REGISTERED_RING", "IORING_ENTER_ABS_TIMER",
    "IORING_ENTER_EXT_ARG_REG", "IORING_ENTER_NO_IOWAIT",
    "IORING_SQ_NEED_WAKEUP", "IORING_SQ_CQ_OVERFLOW", "IORING_SQ_TASKRUN",
    "IORING_CQE_F_BUFFER", "IORING_CQE_F_MORE", "IORING_CQE_F_SOCK_NONEMPTY",
    "IORING_CQE_F_NOTIF", "IORING_CQE_F_BUF_MORE", "IORING_CQE_F_SKIP", "IORING_CQE_F_32",
    "IORING_CQE_BUFFER_SHIFT",
    "IOU_PBUF_RING_MMAP", "IOU_PBUF_RING_INC",
    "IORING_ZCRX_AREA_SHIFT", "IORING_ZCRX_AREA_MASK", "IORING_ZCRX_AREA_DMABUF",
    "FUTEX2_SIZE_U8", "FUTEX2_SIZE_U16", "FUTEX2_SIZE_U32", "FUTEX2_SIZE_U64",
    "FUTEX2_NUMA", "FUTEX2_MPOL", "FUTEX2_PRIVATE", "FUTEX2_SIZE_MASK",
    "FUTEX_NO_NODE", "FUTEX_WAITV_MAX", "FUTEX_BITSET_MATCH_ANY",
)

EXPECTED_SENTINELS = {"IORING_OP_LAST": 65, "IORING_REGISTER_LAST": 38}
DONE_RUNS_RE = re.compile(r"Done\s+(\d+)\s+runs\s+in")
STAT_UNITS_RE = re.compile(r"stat::number_of_executed_units:\s+(\d+)")


def _budget(case_id: str, mode: str) -> dict:
    for case in load_matrix()[SUITE_NAME]:
        if case["case_id"] == case_id:
            return case["budget"][mode]
    raise KeyError(f"unknown fuzz case {case_id}")


def compare_abi_oracles(
    kernel_abi: dict,
    cpp_abi: dict,
    *,
    required_structs: dict[str, tuple[str, ...]] = REQUIRED_STRUCTS,
    required_constants: tuple[str, ...] = REQUIRED_CONSTANTS,
) -> tuple[bool, dict, str | None]:
    """Strictly validates C++ UAPI constants and struct layouts against running kernel UAPI headers."""
    if not isinstance(kernel_abi, dict) or not isinstance(cpp_abi, dict):
        return False, {"mismatches": 1}, "oracle payload must be a JSON object"
    k_consts = kernel_abi.get("constants")
    c_consts = cpp_abi.get("constants")
    k_structs = kernel_abi.get("structs")
    c_structs = cpp_abi.get("structs")
    if not all(isinstance(x, dict) for x in (k_consts, c_consts, k_structs, c_structs)):
        return False, {"mismatches": 1}, "oracle JSON missing constants or structs object"

    if len(required_structs) < 30 or len(required_constants) < 150:
        return False, {"mismatches": 1}, "required ABI keyset below contract minimum"

    mismatches: list[str] = []

    for name, expected in EXPECTED_SENTINELS.items():
        if k_consts.get(name) != expected:
            mismatches.append(f"kernel constant {name}={k_consts.get(name)!r} != {expected}")
        if c_consts.get(name) != expected:
            mismatches.append(f"cpp constant {name}={c_consts.get(name)!r} != {expected}")

    for name in required_constants:
        if name not in k_consts:
            mismatches.append(f"kernel missing required constant {name}")
        if name not in c_consts:
            mismatches.append(f"cpp missing required constant {name}")

    compared_constants = 0
    for name, c_val in sorted(c_consts.items()):
        if name not in k_consts:
            mismatches.append(f"cpp constant {name} absent from kernel oracle")
            continue
        compared_constants += 1
        if k_consts[name] != c_val:
            mismatches.append(f"constant {name}: kernel={k_consts[name]!r} cpp={c_val!r}")

    for sname, req_fields in required_structs.items():
        if sname not in k_structs:
            mismatches.append(f"kernel missing required struct {sname}")
        if sname not in c_structs:
            mismatches.append(f"cpp missing required struct {sname}")
            continue
        c_fields = c_structs[sname].get("fields", {})
        k_fields = k_structs.get(sname, {}).get("fields", {})
        for fname in req_fields:
            if fname not in k_fields:
                mismatches.append(f"kernel missing required field {sname}.{fname}")
            if fname not in c_fields:
                mismatches.append(f"cpp missing required field {sname}.{fname}")

    compared_structs = 0
    compared_fields = 0
    for sname, c_info in sorted(c_structs.items()):
        if sname not in k_structs:
            mismatches.append(f"cpp struct {sname} absent from kernel oracle")
            continue
        k_info = k_structs[sname]
        compared_structs += 1
        for prop in ("size", "align"):
            if k_info.get(prop) != c_info.get(prop):
                mismatches.append(f"struct {sname}.{prop}: kernel={k_info.get(prop)!r} cpp={c_info.get(prop)!r}")
        c_fields = c_info.get("fields", {})
        k_fields = k_info.get("fields", {})
        if not c_fields:
            mismatches.append(f"cpp struct {sname} reported zero fields")
        for fname, c_off in sorted(c_fields.items()):
            if fname not in k_fields:
                mismatches.append(f"field {sname}.{fname} absent from kernel oracle")
                continue
            compared_fields += 1
            if k_fields[fname] != c_off:
                mismatches.append(f"field {sname}.{fname}: kernel={k_fields[fname]!r} cpp={c_off!r}")

    if compared_structs < 30 or compared_constants < 150:
        mismatches.append(
            f"empty or insufficient intersection: structs={compared_structs} constants={compared_constants}"
        )

    metrics = {
        "compared_structs": compared_structs,
        "compared_fields": compared_fields,
        "compared_constants": compared_constants,
        "required_structs": len(required_structs),
        "required_constants": len(required_constants),
        "mismatches": len(mismatches),
    }
    if mismatches:
        return False, metrics, "; ".join(mismatches[:5])
    return True, metrics, None


def parse_fuzzer_runs(output: str) -> int | None:
    """Extracts executed unit count from libFuzzer output."""
    runs: list[int] = []
    for pattern in (DONE_RUNS_RE, STAT_UNITS_RE):
        for match in pattern.finditer(output):
            runs.append(int(match.group(1)))
    return max(runs) if runs else None


def evaluate_fuzzer_run(target: str, execution: Execution, min_runs: int) -> tuple[bool, int, str | None]:
    if execution.returncode is None:
        return False, 0, f"{target}: timed out (see {execution.log_path})"
    if execution.returncode != 0:
        return False, 0, f"{target}: exited with {execution.returncode} (see {execution.log_path})"
    executed = parse_fuzzer_runs(execution.output)
    if executed is None:
        return False, 0, f"{target}: missing libFuzzer executed unit count"
    if executed < min_runs:
        return False, executed, f"{target}: executed {executed} < required {min_runs} runs"
    return True, executed, None


def _run_abi_oracles(ctx: RunContext) -> list[dict]:
    uapi = prepare_host.probe_uapi()
    if not uapi["available"]:
        reason = f"running kernel UAPI headers unavailable: {uapi['detail']}"
        return [
            ctx.record("fuzz_uapi_abi_oracle", "UNAVAILABLE", reason=reason),
            ctx.record("neg_uapi_offset_corrupt", "UNAVAILABLE", reason=reason),
        ]

    b_abi = _budget("fuzz_uapi_abi_oracle", ctx.mode)
    b_neg = _budget("neg_uapi_offset_corrupt", ctx.mode)
    (QUAL / "build" / "qual-clang-release" / "tmp").mkdir(parents=True, exist_ok=True)
    rel_bin = ctx.build("release", "abi_oracle_c", "uapi_oracle_cpp")

    done_c = ctx.run("abi_oracle_c", [rel_bin / "abi_oracle_c"], timeout_s=b_abi["timeout_s"])
    done_cpp = ctx.run("uapi_oracle_cpp", [rel_bin / "uapi_oracle_cpp"], timeout_s=b_abi["timeout_s"])

    if done_c.returncode != 0 or done_cpp.returncode != 0:
        reason = f"oracle execution failed (c={done_c.returncode}, cpp={done_cpp.returncode})"
        return [
            ctx.record("fuzz_uapi_abi_oracle", "FAIL", done_cpp, reason=reason),
            ctx.record("neg_uapi_offset_corrupt", "FAIL", done_cpp, reason=reason),
        ]

    try:
        kernel_abi = json.loads(done_c.output)
        cpp_abi = json.loads(done_cpp.output)
    except json.JSONDecodeError as exc:
        reason = f"invalid oracle JSON: {exc}"
        return [
            ctx.record("fuzz_uapi_abi_oracle", "FAIL", done_cpp, reason=reason),
            ctx.record("neg_uapi_offset_corrupt", "FAIL", done_cpp, reason=reason),
        ]

    (ctx.out_dir / "abi_oracle_c.json").write_text(done_c.output, encoding="utf-8")
    (ctx.out_dir / "uapi_oracle_cpp.json").write_text(done_cpp.output, encoding="utf-8")

    ok, metrics, reason = compare_abi_oracles(kernel_abi, cpp_abi)
    abi_record = ctx.record(
        "fuzz_uapi_abi_oracle",
        "PASS" if ok else "FAIL",
        done_cpp,
        metrics=metrics,
        reason=reason,
    )

    done_neg = ctx.run(
        "uapi_oracle_cpp_corrupt",
        [rel_bin / "uapi_oracle_cpp", "--corrupt-offset"],
        timeout_s=b_neg["timeout_s"],
    )
    if done_neg.returncode is None:
        neg_record = ctx.record("neg_uapi_offset_corrupt", "FAIL", done_neg, reason="corrupt oracle timed out")
    elif done_neg.returncode != 0:
        neg_record = ctx.record(
            "neg_uapi_offset_corrupt",
            "FAIL",
            done_neg,
            reason=f"corrupt oracle exited with {done_neg.returncode}",
        )
    else:
        try:
            corrupt_abi = json.loads(done_neg.output)
        except json.JSONDecodeError as exc:
            neg_record = ctx.record("neg_uapi_offset_corrupt", "FAIL", done_neg, reason=f"corrupt JSON error: {exc}")
        else:
            neg_ok, neg_metrics, neg_reason = compare_abi_oracles(kernel_abi, corrupt_abi)
            if not neg_ok and neg_reason and "io_uring_sqe.user_data" in neg_reason:
                neg_record = ctx.record(
                    "neg_uapi_offset_corrupt",
                    "NEG_CAUGHT",
                    done_neg,
                    metrics=neg_metrics | {"caught_mismatch": neg_reason},
                )
            else:
                neg_record = ctx.record(
                    "neg_uapi_offset_corrupt",
                    "FAIL",
                    done_neg,
                    metrics=neg_metrics,
                    reason=neg_reason or "oracle failed to detect corrupted io_uring_sqe.user_data offset",
                )

    return [abi_record, neg_record]


def _run_fuzz_targets(ctx: RunContext) -> dict:
    case_id = "fuzz_stateful_targets"
    budget = _budget(case_id, ctx.mode)
    runs_per_target = int(budget["runs_per_target"])
    timeout_s = float(budget["timeout_s"])

    (QUAL / "build" / "qual-clang-asan-fuzz" / "tmp").mkdir(parents=True, exist_ok=True)
    fuzz_bin = ctx.build("asan-fuzz", *FUZZ_TARGETS)
    fuzz_work = ctx.out_dir / "fuzz_work"
    fuzz_work.mkdir(parents=True, exist_ok=True)

    start = time.monotonic()
    total_runs = 0
    target_runs: dict[str, int] = {}
    failures: list[str] = []
    lines: list[str] = []
    san_env = {
        "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1:halt_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1",
    }

    for target in FUZZ_TARGETS:
        remaining = timeout_s - (time.monotonic() - start)
        if remaining <= 0:
            failures.append(f"{target}: suite timeout exhausted before start")
            lines.append(f"FAIL {target} reason=timeout_exhausted")
            continue
        tdir = fuzz_work / target
        tdir.mkdir(parents=True, exist_ok=True)
        argv = [
            fuzz_bin / target,
            f"-runs={runs_per_target}",
            "-rss_limit_mb=1024",
            "-jobs=1",
            "-workers=1",
            "-print_final_stats=1",
        ]
        done = ctx.run(target, argv, timeout_s=remaining, env=san_env, cwd=tdir)
        ok, executed, reason = evaluate_fuzzer_run(target, done, runs_per_target)
        target_runs[target] = executed
        total_runs += executed
        if ok:
            lines.append(f"PASS {target} runs={executed} elapsed_ms={done.elapsed_ms:.1f} log={done.log_path}")
        else:
            failures.append(reason or f"{target}: failed")
            lines.append(f"FAIL {target} runs={executed} reason={reason} log={done.log_path}")

    summary_log = ctx.out_dir / "logs" / f"{case_id}.log"
    summary_log.parent.mkdir(parents=True, exist_ok=True)
    summary_log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    elapsed_ms = (time.monotonic() - start) * 1000.0
    summary_exec = Execution(
        command=f"libFuzzer ({', '.join(FUZZ_TARGETS)}) -runs={runs_per_target} -rss_limit_mb=1024",
        log_path=str(summary_log.relative_to(ctx.out_dir)),
        elapsed_ms=elapsed_ms,
        returncode=0 if not failures else 1,
        output="",
    )
    metrics = {
        "targets_total": len(FUZZ_TARGETS),
        "targets_passed": len(FUZZ_TARGETS) - len(failures),
        "runs_per_target": runs_per_target,
        "total_runs": total_runs,
    } | {f"runs_{name}": count for name, count in target_runs.items()}
    if failures:
        return ctx.record(case_id, "FAIL", summary_exec, metrics=metrics, reason=failures[0])
    return ctx.record(case_id, "PASS", summary_exec, metrics=metrics)


def run_suite(ctx: RunContext) -> list[dict]:
    abi_record, neg_record = _run_abi_oracles(ctx)
    fuzz_record = _run_fuzz_targets(ctx)
    return [abi_record, fuzz_record, neg_record]


if __name__ == "__main__":
    sys.exit(suite_main(SUITE_NAME, run_suite))
