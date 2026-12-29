"""Probes the tools and kernel features the suites need. It runs each tool and changes nothing on the host."""

import argparse
import ctypes
import json
import os
import platform
import resource
import shutil
import subprocess
import sys
from glob import glob
from pathlib import Path

from ledger import child_env, host_facts

UAPI = Path("/lib/modules") / platform.release() / "build/include/uapi/linux"
CAPABILITIES = {"ipc_lock": 14, "sys_admin": 21, "sys_nice": 23, "perfmon": 38}
SYS_IO_URING_SETUP = 425


def _output(*argv, statuses=(0,)):
    """The combined output of a command, or None if it cannot run or exits with another status."""
    try:
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, errors="replace", timeout=30, check=False,
                              env=child_env({"LC_ALL": "C"}))
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout.strip() if done.returncode in statuses else None


def _found(path, version):
    return {"available": True, "path": str(path), "detail": version}


def _missing(detail):
    return {"available": False, "path": "", "detail": detail}


def _tool(name, *version_flags, path=None):
    path = path or shutil.which(name)
    text = _output(path, *version_flags) if path else None
    return _found(path, text.splitlines()[0]) if text else _missing(f"{name} is absent or does not run")


def probe_perf(pattern="/usr/lib/linux-tools-*/perf"):
    # The distribution installs a perf wrapper that only prints a hint when no build matches the kernel.
    for path in filter(None, [shutil.which("perf"), *sorted(glob(pattern), reverse=True)]):
        version = _output(path, "--version")
        usage = _output(path, "c2c", "record", "--help", statuses=(0, 129))  # perf prints usage and exits with 129.
        if version and version.startswith("perf version") and usage and "perf c2c record" in usage:
            return _found(path, version.splitlines()[0])
    return _missing("no perf build runs both --version and c2c record")


def probe_genmc():
    path = shutil.which("genmc")
    lines = (_output(path, "--version") or "").splitlines() if path else []
    version = next((line.strip() for line in lines if "GenMC v" in line), None)
    return _found(path, version) if version else _missing("genmc is absent or does not run")


def probe_compiler():
    root = os.environ.get("TOOLCHAIN_ROOT") or Path.home() / ".local/toolchain"
    return _tool("clang++", "--no-default-config", "--version", path=Path(root) / "clang-glibc/bin/clang++")


def probe_liburing():
    try:
        library = ctypes.CDLL("liburing.so.2")
        version = f"{library.io_uring_major_version()}.{library.io_uring_minor_version()}"
    except (OSError, AttributeError):
        return _missing("liburing.so.2 with version symbols cannot be loaded")
    header = Path("/usr/include/liburing.h")
    return _found(header, version) if header.exists() else _missing("liburing.h is not installed")


def probe_uapi():
    needed = ("io_uring.h", "futex.h", "io_uring/query.h", "io_uring/zcrx.h")
    missing = [name for name in needed if not (UAPI / name).exists()]
    if missing:
        return _missing(f"headers of the running kernel lack {', '.join(missing)}")
    return _found(UAPI, platform.release())


def probe_io_uring():
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.syscall(SYS_IO_URING_SETUP, 4, ctypes.create_string_buffer(120))
    if fd < 0:
        return _missing(f"io_uring_setup: {os.strerror(ctypes.get_errno())}")
    os.close(fd)
    return _found("", "io_uring_setup works")


# name: (required, probe). An optional tool only limits what a suite can report.
PROBES = {
    "clang++": (True, probe_compiler),
    "cmake": (True, lambda: _tool("cmake", "--version")),
    "ninja": (True, lambda: _tool("ninja", "--version")),
    "ccache": (True, lambda: _tool("ccache", "--version")),
    "llvm-readelf": (True, lambda: _tool("llvm-readelf", "--version")),
    "herd7": (True, lambda: _tool("herd7", "-version")),
    "genmc": (True, probe_genmc),
    "perf": (True, probe_perf),
    "liburing": (True, probe_liburing),
    "kernel-uapi": (True, probe_uapi),
    "io_uring": (True, probe_io_uring),
    "fio": (False, lambda: _tool("fio", "--version")),
}


def _limits():
    effective = next(int(line.split()[1], 16) for line in Path("/proc/self/status").read_text().splitlines()
                     if line.startswith("CapEff:"))
    memlock = resource.getrlimit(resource.RLIMIT_MEMLOCK)[0]
    return {
        "memlock_bytes": None if memlock == resource.RLIM_INFINITY else memlock,
        "perf_event_paranoid": int(Path("/proc/sys/kernel/perf_event_paranoid").read_text()),
        "cpus": os.cpu_count(),
        "capabilities": {name: bool(effective >> bit & 1) for name, bit in CAPABILITIES.items()},
    }


def probe_host():
    tools = {name: {"required": required} | probe() for name, (required, probe) in PROBES.items()}
    return {"ok": all(tool["available"] or not tool["required"] for tool in tools.values()),
            "host": host_facts(), "limits": _limits(), "tools": tools}


def summary(report):
    lines = []
    for name, tool in report["tools"].items():
        state = "ok" if tool["available"] else "MISSING" if tool["required"] else "absent (optional)"
        lines.append(f"{name:<14} {state:<18} {tool['detail']}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--check", action="store_true", required=True, help="probe only; no other mode exists")
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    args = parser.parse_args(argv)
    report = probe_host()
    print(json.dumps(report, indent=2) if args.json else summary(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
