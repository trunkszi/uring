"""Build and verification policy for uring."""

from .engine_contract import RepoSpec
from .toolchains import get_toolchain_root
from .verify_hooks import uring_verify_hook


def _build_environment(_project_root, _build_dir, _preset, env):
    env.setdefault("TOOLCHAIN_ROOT", str(get_toolchain_root(("URING_TOOLCHAIN_ROOT",))))


REPO_SPEC = RepoSpec(
    name="uring",
    description="Build and verify the io_uring and futex2 proactor",
    cmake_options={
        "tests": "URING_BUILD_TESTS",
        "bench": "URING_BUILD_BENCHES",
        "tools": "URING_BUILD_TOOLS",
    },
    sanitizer_cache_var="URING_ENABLE_SANITIZERS",
    toolchain_cache_var="URING_TOOLCHAIN_NAME",
    supports_relwithdebinfo=False,
    tool_env_overrides={
        "clang-tidy": ("URING_CLANG_TIDY_BIN",),
        "clang-format": ("URING_CLANG_FORMAT_BIN",),
        "toolchain_root": ("URING_TOOLCHAIN_ROOT",),
    },
    format_roots=("include", "src", "tests", "benches", "examples"),
    doc_default_paths=("README.md", "README.zh-CN.md"),
    build_env_hook=_build_environment,
    verify_hook=uring_verify_hook,
)
