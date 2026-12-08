"""Check the toolchain and installed-package CMake contracts."""

import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


class TestCMakeContracts(unittest.TestCase):
    def test_clang_glibc_cfg_is_relocatable(self):
        with tempfile.TemporaryDirectory(prefix="uring-cfg-") as temporary:
            sdk = Path(temporary) / "clang-glibc"
            (sdk / "bin").mkdir(parents=True)
            script = Path(temporary) / "gen.cmake"
            toolchain = ROOT / "cmake" / "UringToolchain.cmake"
            script.write_text(
                f'include("{toolchain}")\n_uring_ensure_clang_glibc_cfg("{sdk}")\n'
            )
            result = subprocess.run(
                ["cmake", "-P", str(script)],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            for name in ("clang.cfg", "clang++.cfg"):
                text = (sdk / "bin" / name).read_text()
                self.assertIn("<CFGDIR>", text)
                self.assertNotIn(str(Path.home()), text)

    def test_package_config_defaults_module_scan_off(self):
        config = (ROOT / "cmake" / "uring-config.cmake.in").read_text()
        init_at = config.index("@PACKAGE_INIT@")
        guard_at = config.index("if(NOT DEFINED CMAKE_CXX_SCAN_FOR_MODULES)")
        self.assertLess(init_at, guard_at)
        self.assertIn("set(CMAKE_CXX_SCAN_FOR_MODULES OFF)", config)
        self.assertIn("find_dependency(uarch CONFIG REQUIRED)", config)
        with tempfile.TemporaryDirectory(prefix="uring-scan-") as temporary:
            script = Path(temporary) / "scan.cmake"
            script.write_text(
                "if(NOT DEFINED CMAKE_CXX_SCAN_FOR_MODULES)\n"
                "  set(CMAKE_CXX_SCAN_FOR_MODULES OFF)\n"
                "endif()\n"
                'if(NOT CMAKE_CXX_SCAN_FOR_MODULES STREQUAL "OFF")\n'
                '  message(FATAL_ERROR "module scan default is not OFF")\n'
                "endif()\n"
                "set(CMAKE_CXX_SCAN_FOR_MODULES ON)\n"
                "if(NOT DEFINED CMAKE_CXX_SCAN_FOR_MODULES)\n"
                "  set(CMAKE_CXX_SCAN_FOR_MODULES OFF)\n"
                "endif()\n"
                'if(NOT CMAKE_CXX_SCAN_FOR_MODULES STREQUAL "ON")\n'
                '  message(FATAL_ERROR "explicit module scan was overwritten")\n'
                "endif()\n"
            )
            result = subprocess.run(
                ["cmake", "-P", str(script)],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_subdirectory_skips_toolchain_provision_and_lock_is_shared(self):
        toolchain = ROOT / "cmake" / "UringToolchain.cmake"
        text = toolchain.read_text()
        provision = text[
            text.index("function(_uring_provision_sdk") : text.index(
                "\nfunction(uring_ensure_toolchain)"
            )
        ]
        uarch_lock = provision.index(".uarch-${sdk_name}.lock")
        uring_lock = provision.index(".uring-${sdk_name}.lock")
        download = provision.index("file(DOWNLOAD")
        self.assertLess(uarch_lock, uring_lock)
        self.assertLess(uring_lock, download)
        self.assertIn("string(RANDOM LENGTH 8 _stage_id)", provision)
        self.assertIn(".staging-${sdk_name}-${_stage_id}", provision)
        self.assertIn("${archive_path}.${_stage_id}.part", provision)
        rename_at = provision.index('file(RENAME "${archive_part}" "${archive_path}")')
        digest_at = provision.index('file(SHA256 "${archive_part}"')
        self.assertLess(digest_at, rename_at)
        ensure = text[text.index("function(uring_ensure_toolchain)") :]
        source_at = ensure.index(
            "if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)"
        )
        project_at = ensure.index(
            "if(DEFINED PROJECT_IS_TOP_LEVEL AND NOT PROJECT_IS_TOP_LEVEL)"
        )
        self.assertLess(source_at, project_at)
        self.assertEqual(
            ensure.count("if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)"),
            1,
        )
        self.assertIn("no SHA256 digest: ${digest_part}", provision)
        self.assertNotIn("no SHA256 digest: ${digest_path}", provision)
        self.assertNotIn("gnu-cross", text)
        self.assertNotIn("musl-cross", text)

        with tempfile.TemporaryDirectory(prefix="uring-spec-") as temporary:
            script = Path(temporary) / "spec.cmake"
            script.write_text(
                f'include("{toolchain}")\n'
                "foreach(name IN ITEMS clang-glibc clang-musl gcc-glibc gcc-musl)\n"
                '  _uring_toolchain_spec("${name}" repo prefix compiler)\n'
                '  message(STATUS "SPEC ${name} repo=${repo} prefix=${prefix} compiler=${compiler}")\n'
                "endforeach()\n"
            )
            spec_run = subprocess.run(
                ["cmake", "-P", str(script)],
                check=False,
                capture_output=True,
                text=True,
            )
            spec_output = spec_run.stdout + spec_run.stderr
            self.assertEqual(spec_run.returncode, 0, spec_output)
            specs = {}
            for line in spec_output.splitlines():
                if "SPEC " not in line:
                    continue
                payload = line.split("SPEC ", 1)[1]
                name, rest = payload.split(" repo=", 1)
                repo, rest = rest.split(" prefix=", 1)
                prefix, compiler = rest.split(" compiler=", 1)
                specs[name] = (repo, prefix, compiler)
            self.assertEqual(
                specs,
                {
                    "clang-glibc": (
                        "trunkszi/clang-cross",
                        "x86_64-unknown-linux-gnu",
                        "bin/clang++",
                    ),
                    "clang-musl": (
                        "trunkszi/clang-cross",
                        "x86_64-unknown-linux-musl",
                        "bin/x86_64-unknown-linux-musl-clang++",
                    ),
                    "gcc-glibc": (
                        "trunkszi/gcc-cross",
                        "x86_64-unknown-linux-gnu",
                        "bin/x86_64-unknown-linux-gnu-g++",
                    ),
                    "gcc-musl": (
                        "trunkszi/gcc-cross",
                        "x86_64-unknown-linux-musl",
                        "bin/x86_64-unknown-linux-musl-g++",
                    ),
                },
            )

        with tempfile.TemporaryDirectory(prefix="uring-subdir-") as temporary:
            parent = Path(temporary)
            sdk = parent / "missing-sdk"
            child = parent / "child"
            child.mkdir()
            (parent / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.30)\n"
                "project(parent LANGUAGES NONE)\n"
                'set(URING_AUTO_DOWNLOAD_TOOLCHAIN OFF CACHE BOOL "" FORCE)\n'
                'set(URING_BUILD_TESTS ON CACHE BOOL "" FORCE)\n'
                'set(URING_TOOLCHAIN_NAME "clang-glibc" CACHE STRING "" FORCE)\n'
                f'set(URING_TOOLCHAIN_ROOT "{sdk}" CACHE PATH "" FORCE)\n'
                "add_subdirectory(child)\n"
            )
            (child / "CMakeLists.txt").write_text(
                f'include("{toolchain}")\n'
                "uring_ensure_toolchain()\n"
                'message(STATUS "SUBDIR_TOOLCHAIN_SKIPPED")\n'
            )
            configured = subprocess.run(
                ["cmake", "-S", str(parent), "-B", str(parent / "build")],
                check=False,
                capture_output=True,
                text=True,
            )
            combined = configured.stdout + configured.stderr
            self.assertEqual(configured.returncode, 0, combined)
            self.assertIn("SUBDIR_TOOLCHAIN_SKIPPED", combined)
            self.assertNotIn("Toolchain compiler is missing", combined)

            script = parent / "top.cmake"
            script.write_text(
                f'include("{toolchain}")\n'
                'set(URING_AUTO_DOWNLOAD_TOOLCHAIN OFF CACHE BOOL "" FORCE)\n'
                'set(URING_BUILD_TESTS ON CACHE BOOL "" FORCE)\n'
                'set(URING_TOOLCHAIN_NAME "clang-glibc" CACHE STRING "" FORCE)\n'
                f'set(URING_TOOLCHAIN_ROOT "{sdk}" CACHE PATH "" FORCE)\n'
                'set(CMAKE_CXX_COMPILER "" CACHE FILEPATH "" FORCE)\n'
                "uring_ensure_toolchain()\n"
            )
            top = subprocess.run(
                ["cmake", "-P", str(script)],
                cwd=parent,
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(top.returncode, 0, top.stdout + top.stderr)
            self.assertIn("Toolchain compiler is missing", top.stdout + top.stderr)
