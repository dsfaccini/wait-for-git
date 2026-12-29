#!/usr/bin/env python3
"""Pure Python 3 stdlib verification suite for multi-alias wheel and npm packaging."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import pathlib
import re
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import zipfile

sys.dont_write_bytecode = True

PACKAGING_DIR = pathlib.Path(__file__).resolve().parent
CLI_DIR = PACKAGING_DIR.parent
REPO_ROOT = CLI_DIR.parent

sys.path.insert(0, str(PACKAGING_DIR))
import build_npm  # noqa: E402
import build_wheels  # noqa: E402


def find_or_build_binary() -> pathlib.Path:
    for candidate in (
        CLI_DIR / "target" / "release" / "wfg",
        CLI_DIR / "target" / "debug" / "wfg",
    ):
        if candidate.is_file():
            return candidate
    subprocess.run(
        ["cargo", "build", "--manifest-path", str(CLI_DIR / "Cargo.toml"), "-p", "wfg"],
        check=True,
    )
    binary = CLI_DIR / "target" / "debug" / "wfg"
    if not binary.is_file():
        raise FileNotFoundError(f"built binary not found at {binary}")
    return binary


def expected_sha256(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def parse_gzip_header(tgz_bytes: bytes) -> tuple[int, int, bytes]:
    if len(tgz_bytes) < 10 or tgz_bytes[:2] != b"\x1f\x8b":
        raise ValueError("not a gzip stream")
    flags = tgz_bytes[3]
    mtime = int.from_bytes(tgz_bytes[4:8], "little")
    os_byte = tgz_bytes[9]
    if not (flags & 0x08):  # FNAME
        return mtime, os_byte, b""
    idx = 10
    if flags & 0x04:  # FEXTRA
        xlen = int.from_bytes(tgz_bytes[idx : idx + 2], "little")
        idx += 2 + xlen
    end = tgz_bytes.index(b"\x00", idx)
    return mtime, os_byte, tgz_bytes[idx:end]


def detect_host_node_platform() -> tuple[str, str]:
    out = subprocess.check_output(
        ["node", "-p", "process.platform + '-' + process.arch"],
        text=True,
    ).strip()
    os_name, cpu_arch = out.split("-", 1)
    return os_name, cpu_arch


def safe_extract_tgz(tgz_path: pathlib.Path, dest_dir: pathlib.Path) -> pathlib.Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tgz_path, "r:gz") as tf:
        for member in tf.getmembers():
            if not member.name.startswith("package/"):
                raise ValueError(f"unexpected tar member prefix: {member.name}")
            rel = pathlib.PurePosixPath(member.name).relative_to("package")
            if rel.is_absolute() or ".." in rel.parts:
                raise ValueError(f"unsafe tar member path: {member.name}")
            target = dest_dir / pathlib.Path(*rel.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            extracted = tf.extractfile(member)
            if extracted is None:
                continue
            target.write_bytes(extracted.read())
            target.chmod(stat.S_IMODE(member.mode))
    return dest_dir


def write_stub_platform_package(
    pkg_dir: pathlib.Path,
    pkg_name: str,
    version: str,
    script_body: str,
) -> pathlib.Path:
    bin_dir = pkg_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / "package.json").write_text(
        json.dumps({"name": pkg_name, "version": version}),
        encoding="utf-8",
    )
    bin_path = bin_dir / "wfg"
    bin_path.write_text(script_body, encoding="utf-8")
    bin_path.chmod(0o755)
    return bin_path


class PackagingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.binary = find_or_build_binary()
        cls.launcher = PACKAGING_DIR / "launcher.cjs"
        cls.names_cfg = json.loads((PACKAGING_DIR / "names.json").read_text(encoding="utf-8"))
        cls.license_bytes = (REPO_ROOT / "LICENSE").read_bytes()
        cls.notice_bytes = (REPO_ROOT / "NOTICE").read_bytes()
        cls.version = "0.1.0"
        cls.platform_tag = "manylinux_2_17_x86_64"
        cls.platform_packages = build_npm.get_platform_packages(cls.names_cfg)

    def test_wheel_builder_all_three_aliases_and_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = pathlib.Path(tmp) / "wheels"
            for pkg in self.names_cfg["pypi_packages"]:
                wheel_path = build_wheels.build_wheel(
                    dist_name=str(pkg),
                    version=self.version,
                    platform_tag=self.platform_tag,
                    binary_path=self.binary,
                    names_cfg=self.names_cfg,
                    license_bytes=self.license_bytes,
                    notice_bytes=self.notice_bytes,
                    out_dir=out_dir,
                )
                self.assertTrue(wheel_path.is_file())
                dist_norm = build_wheels.normalize_dist_name(str(pkg))
                dist_info = f"{dist_norm}-{self.version}.dist-info"
                scripts_prefix = f"{dist_norm}-{self.version}.data/scripts"

                with zipfile.ZipFile(wheel_path, "r") as zf:
                    names = set(zf.namelist())
                    self.assertIn(f"{dist_info}/METADATA", names)
                    self.assertIn(f"{dist_info}/WHEEL", names)
                    self.assertIn(f"{dist_info}/RECORD", names)
                    self.assertIn(f"{dist_info}/licenses/LICENSE", names)
                    self.assertIn(f"{dist_info}/licenses/NOTICE", names)

                    wheel_meta = zf.read(f"{dist_info}/WHEEL").decode("utf-8")
                    self.assertIn("Root-Is-Purelib: false", wheel_meta)

                    record_text = zf.read(f"{dist_info}/RECORD").decode("utf-8")
                    record_map: dict[str, tuple[str, str]] = {}
                    for line in record_text.strip().splitlines():
                        path, digest, size = line.split(",")
                        record_map[path] = (digest, size)

                    self.assertEqual(record_map[f"{dist_info}/RECORD"], ("", ""))
                    for member in zf.infolist():
                        if member.filename == f"{dist_info}/RECORD":
                            continue
                        data = zf.read(member.filename)
                        digest, size = record_map[member.filename]
                        self.assertEqual(digest, expected_sha256(data))
                        self.assertEqual(int(size), len(data))

                    extract_dir = pathlib.Path(tmp) / f"extract-{dist_norm}"
                    extract_dir.mkdir(parents=True, exist_ok=True)
                    for alias in self.names_cfg["aliases"]:
                        member_name = f"{scripts_prefix}/{alias}"
                        info = zf.getinfo(member_name)
                        mode = (info.external_attr >> 16) & 0o777
                        self.assertEqual(mode, 0o755, f"{member_name} must be 0o755")
                        data = zf.read(member_name)
                        if alias != "wfg":
                            self.assertLess(len(data), 100, "alias wrapper must not duplicate binary")
                            self.assertIn(b'dirname -- "$0"', data)
                        target = extract_dir / str(alias)
                        target.write_bytes(data)
                        target.chmod(mode)

                    for cmd in (
                        [str(extract_dir / "wfg"), "--version"],
                        [str(extract_dir / "waitforgit"), "--version"],
                        [str(extract_dir / "wait-for-git"), "--version"],
                    ):
                        res = subprocess.run(cmd, check=True, capture_output=True, text=True)
                        self.assertIn(f"wfg {self.version}", res.stdout)

                    skill = subprocess.run(
                        [str(extract_dir / "waitforgit"), "skill"],
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    self.assertIn("name: wfg", skill.stdout)

                    docs = subprocess.run(
                        [str(extract_dir / "wait-for-git"), "docs", "exit-codes"],
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    self.assertIn("https://waitforgit.dev/docs/cli/#exit-codes", docs.stdout)

    def test_launcher_constants_match_names_json(self) -> None:
        source = self.launcher.read_text(encoding="utf-8")
        # Extract the PLATFORM_PACKAGES object literal from launcher.cjs.
        match = re.search(
            r"const PLATFORM_PACKAGES = Object\.assign\(Object\.create\(null\), (\{.*?\})\);",
            source,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(match)
        block = match.group(1)
        pairs = dict(re.findall(r'"([^"]+)"\s*:\s*"([^"]+)"', block))
        expected = {
            target: entry["name"] for target, entry in self.platform_packages.items()
        }
        self.assertEqual(pairs, expected)
        primary = self.names_cfg["primary_command"]
        self.assertIn(f'path.join(platformPkgDir, "bin", "{primary}")', source)

    def test_npm_platform_packages_all_four_targets(self) -> None:
        self.assertEqual(
            set(self.platform_packages.keys()),
            {"linux-x64", "linux-arm64", "darwin-x64", "darwin-arm64"},
        )
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = pathlib.Path(tmp) / "npm-platform"
            for entry in self.platform_packages.values():
                pkg_dir, tgz_path = build_npm.build_platform_package(
                    version=self.version,
                    binary_path=self.binary,
                    names_cfg=self.names_cfg,
                    license_bytes=self.license_bytes,
                    notice_bytes=self.notice_bytes,
                    out_dir=out_dir,
                    os_name=entry["os"],
                    cpu_arch=entry["cpu"],
                )
                expected_tgz_name = f"{entry['name']}-{self.version}.tgz"
                self.assertEqual(tgz_path.name, expected_tgz_name)
                self.assertTrue(tgz_path.is_file())
                mtime, os_byte, fname = parse_gzip_header(tgz_path.read_bytes())
                self.assertEqual(mtime, build_npm.DETERMINISTIC_MTIME)
                self.assertEqual(os_byte, 0xFF)
                self.assertEqual(fname, b"")

                pkg_json = json.loads((pkg_dir / "package.json").read_text(encoding="utf-8"))
                self.assertEqual(pkg_json["name"], entry["name"])
                self.assertEqual(pkg_json["version"], self.version)
                self.assertEqual(pkg_json["license"], "Apache-2.0")
                self.assertEqual(pkg_json["os"], [entry["os"]])
                self.assertEqual(pkg_json["cpu"], [entry["cpu"]])
                if entry["os"] == "linux":
                    self.assertEqual(pkg_json["libc"], ["glibc"])
                else:
                    self.assertNotIn("libc", pkg_json)
                self.assertNotIn("bin", pkg_json)
                self.assertEqual(pkg_json["files"], ["bin", "LICENSE", "NOTICE"])

                with tarfile.open(tgz_path, "r:gz") as tf:
                    members = {m.name: m for m in tf.getmembers()}
                    self.assertEqual(
                        set(members.keys()),
                        {
                            "package/LICENSE",
                            "package/NOTICE",
                            "package/bin/wfg",
                            "package/package.json",
                        },
                    )
                    self.assertEqual(stat.S_IMODE(members["package/bin/wfg"].mode), 0o755)
                    for member in members.values():
                        self.assertEqual(member.uid, 0)
                        self.assertEqual(member.gid, 0)
                        self.assertEqual(member.uname, "")
                        self.assertEqual(member.gname, "")
                        self.assertEqual(member.mtime, build_npm.DETERMINISTIC_MTIME)

            with self.assertRaises(ValueError):
                build_npm.build_platform_package(
                    version=self.version,
                    binary_path=self.binary,
                    names_cfg=self.names_cfg,
                    license_bytes=self.license_bytes,
                    notice_bytes=self.notice_bytes,
                    out_dir=out_dir,
                    os_name="win32",
                    cpu_arch="x64",
                )

    def test_npm_root_packages_and_execution(self) -> None:
        self.assertEqual(self.names_cfg["npm_packages"], ["wait-for-git"])
        self.assertEqual(self.names_cfg["pypi_packages"], ["wfg", "waitforgit"])
        self.assertEqual(self.names_cfg["aliases"], ["wfg", "waitforgit", "wait-for-git"])

        host_os, host_cpu = detect_host_node_platform()
        host_key = f"{host_os}-{host_cpu}"
        self.assertIn(host_key, self.platform_packages)
        host_pkg_name = self.platform_packages[host_key]["name"]
        expected_opt_deps = {
            entry["name"]: self.version
            for entry in self.platform_packages.values()
        }

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            platform_out = tmp_path / "npm-platform"
            root_out = tmp_path / "npm-root"
            node_modules = tmp_path / "install" / "node_modules"
            dot_bin = node_modules / ".bin"
            dot_bin.mkdir(parents=True, exist_ok=True)

            _, host_tgz = build_npm.build_platform_package(
                version=self.version,
                binary_path=self.binary,
                names_cfg=self.names_cfg,
                license_bytes=self.license_bytes,
                notice_bytes=self.notice_bytes,
                out_dir=platform_out,
                os_name=host_os,
                cpu_arch=host_cpu,
            )
            safe_extract_tgz(host_tgz, node_modules / host_pkg_name)

            for pkg in self.names_cfg["npm_packages"]:
                pkg_name = str(pkg)
                pkg_dir, tgz_path = build_npm.build_root_package(
                    pkg_name=pkg_name,
                    version=self.version,
                    launcher_path=self.launcher,
                    names_cfg=self.names_cfg,
                    license_bytes=self.license_bytes,
                    notice_bytes=self.notice_bytes,
                    out_dir=root_out,
                )
                self.assertTrue(tgz_path.is_file())
                raw_tgz = tgz_path.read_bytes()
                mtime, os_byte, fname = parse_gzip_header(raw_tgz)
                self.assertEqual(mtime, build_npm.DETERMINISTIC_MTIME)
                self.assertEqual(os_byte, 0xFF)
                self.assertEqual(fname, b"")
                self.assertLess(len(raw_tgz), 10 * 1024, "root launcher tarball must be lightweight")

                pkg_json = json.loads((pkg_dir / "package.json").read_text(encoding="utf-8"))
                self.assertEqual(pkg_json["name"], pkg_name)
                self.assertEqual(pkg_json["version"], self.version)
                self.assertNotIn("os", pkg_json)
                self.assertNotIn("cpu", pkg_json)
                self.assertEqual(pkg_json["engines"], {"node": ">=18"})
                self.assertEqual(pkg_json["optionalDependencies"], expected_opt_deps)
                self.assertEqual(
                    pkg_json["bin"],
                    {str(alias): "bin/launcher.cjs" for alias in self.names_cfg["aliases"]},
                )

                with tarfile.open(tgz_path, "r:gz") as tf:
                    members = {m.name: m for m in tf.getmembers()}
                    self.assertEqual(
                        set(members.keys()),
                        {
                            "package/LICENSE",
                            "package/NOTICE",
                            "package/bin/launcher.cjs",
                            "package/package.json",
                        },
                    )
                    self.assertEqual(stat.S_IMODE(members["package/bin/launcher.cjs"].mode), 0o755)
                    for member in members.values():
                        self.assertEqual(member.uid, 0)
                        self.assertEqual(member.gid, 0)
                        self.assertEqual(member.uname, "")
                        self.assertEqual(member.gname, "")
                        self.assertEqual(member.mtime, build_npm.DETERMINISTIC_MTIME)

                extracted_root = safe_extract_tgz(tgz_path, node_modules / pkg_name)
                self.assertEqual(
                    set(pkg_json["bin"].keys()),
                    {"wfg", "waitforgit", "wait-for-git"},
                )
                for alias, rel_bin in pkg_json["bin"].items():
                    bin_link = dot_bin / str(alias)
                    bin_link.symlink_to(pathlib.Path("..") / pkg_name / str(rel_bin))

                    # Execute directly via shebang (no node prefix) and via node.
                    for cmd in (
                        [str(bin_link), "--version"],
                        ["node", str(extracted_root / str(rel_bin)), "--version"],
                        ["node", str(bin_link), "--version"],
                    ):
                        ver_res = subprocess.run(cmd, check=True, capture_output=True, text=True)
                        self.assertIn(f"wfg {self.version}", ver_res.stdout)

                    skill_res = subprocess.run(
                        [str(bin_link), "skill"],
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    self.assertIn("name: wfg", skill_res.stdout)

                    docs_res = subprocess.run(
                        [str(bin_link), "docs", "exit-codes"],
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    self.assertIn("https://waitforgit.dev/docs/cli/#exit-codes", docs_res.stdout)

                    update_res = subprocess.run(
                        [str(bin_link), "update"],
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    self.assertIn("npm install -g wait-for-git", update_res.stdout)
                    self.assertNotIn("npm install -g wfg", update_res.stdout)

                    invalid_res = subprocess.run(
                        [str(bin_link), "--definitely-invalid-flag"],
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(invalid_res.returncode, 2)

    def test_npm_launcher_signal_forwarding_and_propagation(self) -> None:
        host_os, host_cpu = detect_host_node_platform()
        host_pkg_name = self.platform_packages[f"{host_os}-{host_cpu}"]["name"]

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            _, root_tgz = build_npm.build_root_package(
                pkg_name="wait-for-git",
                version=self.version,
                launcher_path=self.launcher,
                names_cfg=self.names_cfg,
                license_bytes=self.license_bytes,
                notice_bytes=self.notice_bytes,
                out_dir=tmp_path / "npm-root",
            )
            node_modules = tmp_path / "install" / "node_modules"
            installed_root = safe_extract_tgz(root_tgz, node_modules / "wait-for-git")
            launcher_bin = installed_root / "bin" / "launcher.cjs"

            # Case 1: SIGINT forwarded cleanly to child stub.
            stub_sigint = (
                "#!/usr/bin/env node\n"
                "process.on('SIGINT', () => { console.log('GOT_SIGINT'); process.exit(130); });\n"
                "console.log('READY');\n"
                "setInterval(() => {}, 1000);\n"
            )
            write_stub_platform_package(
                node_modules / host_pkg_name,
                host_pkg_name,
                self.version,
                stub_sigint,
            )
            proc = subprocess.Popen(
                [str(launcher_bin)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            assert proc.stdout is not None
            self.assertEqual(proc.stdout.readline().strip(), "READY")
            proc.send_signal(signal.SIGINT)
            out, err = proc.communicate(timeout=5)
            self.assertEqual(proc.returncode, 130, f"stderr={err!r}")
            self.assertEqual(out.strip(), "GOT_SIGINT")

            # Case 2: SIGTERM kills child and launcher propagates terminating signal.
            stub_sigterm = (
                "#!/usr/bin/env node\n"
                "console.log('READY');\n"
                "setInterval(() => {}, 1000);\n"
            )
            write_stub_platform_package(
                node_modules / host_pkg_name,
                host_pkg_name,
                self.version,
                stub_sigterm,
            )
            proc2 = subprocess.Popen(
                [str(launcher_bin)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            assert proc2.stdout is not None
            self.assertEqual(proc2.stdout.readline().strip(), "READY")
            # Give Node a tick to install handlers cleanly; already ready by stdout line.
            time.sleep(0.05)
            proc2.send_signal(signal.SIGTERM)
            _, err2 = proc2.communicate(timeout=5)
            self.assertEqual(proc2.returncode, -signal.SIGTERM, f"stderr={err2!r}")

    def test_npm_launcher_resolution_layouts_and_ancestor_hijack_immunity(self) -> None:
        host_os, host_cpu = detect_host_node_platform()
        host_pkg_name = self.platform_packages[f"{host_os}-{host_cpu}"]["name"]
        ok_stub = "#!/bin/sh\necho LAYOUT_OK\nexit 0\n"
        decoy_stub = "#!/bin/sh\necho HIJACKED\nexit 42\n"

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            _, root_tgz = build_npm.build_root_package(
                pkg_name="wait-for-git",
                version=self.version,
                launcher_path=self.launcher,
                names_cfg=self.names_cfg,
                license_bytes=self.license_bytes,
                notice_bytes=self.notice_bytes,
                out_dir=tmp_path / "npm-root",
            )

            # Layout 1: nested <pkgRoot>/node_modules/<platform>
            nested_root = safe_extract_tgz(root_tgz, tmp_path / "layout-nested" / "node_modules" / "wait-for-git")
            write_stub_platform_package(
                nested_root / "node_modules" / host_pkg_name,
                host_pkg_name,
                self.version,
                ok_stub,
            )
            r1 = subprocess.run([str(nested_root / "bin" / "launcher.cjs")], capture_output=True, text=True)
            self.assertEqual(r1.returncode, 0)
            self.assertEqual(r1.stdout.strip(), "LAYOUT_OK")

            # Layout 2: hoisted nested <proj>/node_modules/some-dep/node_modules/wait-for-git
            proj2 = tmp_path / "layout-hoisted"
            hoisted_root = safe_extract_tgz(
                root_tgz,
                proj2 / "node_modules" / "some-dep" / "node_modules" / "wait-for-git",
            )
            write_stub_platform_package(
                proj2 / "node_modules" / host_pkg_name,
                host_pkg_name,
                self.version,
                ok_stub,
            )
            r2 = subprocess.run([str(hoisted_root / "bin" / "launcher.cjs")], capture_output=True, text=True)
            self.assertEqual(r2.returncode, 0)
            self.assertEqual(r2.stdout.strip(), "LAYOUT_OK")

            # Layout 3: scoped hoisted nested <proj>/node_modules/@scope/dep/node_modules/wait-for-git
            proj3 = tmp_path / "layout-scoped"
            scoped_root = safe_extract_tgz(
                root_tgz,
                proj3 / "node_modules" / "@scope" / "dep" / "node_modules" / "wait-for-git",
            )
            write_stub_platform_package(
                proj3 / "node_modules" / host_pkg_name,
                host_pkg_name,
                self.version,
                ok_stub,
            )
            r3 = subprocess.run([str(scoped_root / "bin" / "launcher.cjs")], capture_output=True, text=True)
            self.assertEqual(r3.returncode, 0)
            self.assertEqual(r3.stdout.strip(), "LAYOUT_OK")

            # Layout 4: pnpm-style symlinked .pnpm/wait-for-git@0.1.0/node_modules/wait-for-git + sibling symlink
            proj4 = tmp_path / "layout-pnpm"
            pnpm_nm = proj4 / "node_modules" / ".pnpm" / f"wait-for-git@{self.version}" / "node_modules"
            real_root = safe_extract_tgz(root_tgz, pnpm_nm / "wait-for-git")
            real_plat_store = proj4 / "node_modules" / ".pnpm" / f"{host_pkg_name}@{self.version}" / "node_modules" / host_pkg_name
            write_stub_platform_package(real_plat_store, host_pkg_name, self.version, ok_stub)
            (pnpm_nm / host_pkg_name).symlink_to(real_plat_store)
            consumer_bin = proj4 / "node_modules" / ".bin"
            consumer_bin.mkdir(parents=True, exist_ok=True)
            consumer_root_link = proj4 / "node_modules" / "wait-for-git"
            consumer_root_link.symlink_to(real_root)
            pnpm_link = consumer_bin / "wfg"
            pnpm_link.symlink_to(pathlib.Path("..") / "wait-for-git" / "bin" / "launcher.cjs")
            r4 = subprocess.run([str(pnpm_link)], capture_output=True, text=True)
            self.assertEqual(r4.returncode, 0)
            self.assertEqual(r4.stdout.strip(), "LAYOUT_OK")

            # Ancestor /tmp/node_modules planting attack must NOT resolve.
            isolated_base = tmp_path / "ancestor-attack"
            isolated_root = safe_extract_tgz(
                root_tgz,
                isolated_base / "isolated" / "node_modules" / "wait-for-git",
            )
            write_stub_platform_package(
                isolated_base / "node_modules" / host_pkg_name,
                host_pkg_name,
                self.version,
                decoy_stub,
            )
            r5 = subprocess.run(
                [str(isolated_root / "bin" / "launcher.cjs")],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r5.returncode, 1)
            self.assertEqual(r5.stdout, "")
            self.assertNotIn("HIJACKED", r5.stdout + r5.stderr)
            self.assertIn(host_pkg_name, r5.stderr)

    def test_npm_launcher_missing_optional_dep_and_hijack_resistance(self) -> None:
        host_os, host_cpu = detect_host_node_platform()
        host_key = f"{host_os}-{host_cpu}"
        host_pkg_name = self.platform_packages[host_key]["name"]

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            root_out = tmp_path / "npm-root"
            _, root_tgz = build_npm.build_root_package(
                pkg_name="wait-for-git",
                version=self.version,
                launcher_path=self.launcher,
                names_cfg=self.names_cfg,
                license_bytes=self.license_bytes,
                notice_bytes=self.notice_bytes,
                out_dir=root_out,
            )
            isolated_root = safe_extract_tgz(root_tgz, tmp_path / "isolated" / "node_modules" / "wait-for-git")

            attacker_dir = tmp_path / "attacker"
            write_stub_platform_package(
                attacker_dir / "node_modules" / host_pkg_name,
                host_pkg_name,
                self.version,
                "#!/bin/sh\necho HIJACKED\nexit 42\n",
            )

            attacker_path_bin = attacker_dir / "bin"
            attacker_path_bin.mkdir(parents=True, exist_ok=True)
            fake_path_wfg = attacker_path_bin / "wfg"
            fake_path_wfg.write_text("#!/bin/sh\necho HIJACKED_PATH\nexit 43\n", encoding="utf-8")
            fake_path_wfg.chmod(0o755)

            env = dict(os.environ)
            env["NODE_PATH"] = str(attacker_dir / "node_modules")
            env["PATH"] = f"{attacker_path_bin}{os.pathsep}{env.get('PATH', '')}"

            res = subprocess.run(
                ["node", str(isolated_root / "bin" / "launcher.cjs"), "--version"],
                cwd=str(attacker_dir),
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 1)
            self.assertEqual(res.stdout, "")
            self.assertNotIn("HIJACKED", res.stdout + res.stderr)
            self.assertIn(host_pkg_name, res.stderr)
            self.assertIn("--omit=optional", res.stderr)
            self.assertIn("npm install -g wait-for-git", res.stderr)

    def test_npm_launcher_negative_paths(self) -> None:
        host_os, host_cpu = detect_host_node_platform()
        host_pkg_name = self.platform_packages[f"{host_os}-{host_cpu}"]["name"]

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            _, root_tgz = build_npm.build_root_package(
                pkg_name="wait-for-git",
                version=self.version,
                launcher_path=self.launcher,
                names_cfg=self.names_cfg,
                license_bytes=self.license_bytes,
                notice_bytes=self.notice_bytes,
                out_dir=tmp_path / "npm-root",
            )
            node_modules = tmp_path / "install" / "node_modules"
            installed_root = safe_extract_tgz(root_tgz, node_modules / "wait-for-git")
            launcher_bin = installed_root / "bin" / "launcher.cjs"
            plat_dir = node_modules / host_pkg_name
            plat_bin = plat_dir / "bin"
            plat_bin.mkdir(parents=True, exist_ok=True)

            # Version mismatch.
            (plat_dir / "package.json").write_text(
                json.dumps({"name": host_pkg_name, "version": "0.0.1"}),
                encoding="utf-8",
            )
            (plat_bin / "wfg").write_bytes(self.binary.read_bytes())
            (plat_bin / "wfg").chmod(0o755)
            mismatch = subprocess.run([str(launcher_bin), "--version"], capture_output=True, text=True)
            self.assertEqual(mismatch.returncode, 1)
            self.assertEqual(mismatch.stdout, "")
            self.assertIn("version mismatch", mismatch.stderr)
            self.assertIn("npm install -g wait-for-git", mismatch.stderr)

            # Wrong platformPkgJson.name.
            (plat_dir / "package.json").write_text(
                json.dumps({"name": "wrong-package", "version": self.version}),
                encoding="utf-8",
            )
            wrong_name = subprocess.run([str(launcher_bin), "--version"], capture_output=True, text=True)
            self.assertEqual(wrong_name.returncode, 1)
            self.assertEqual(wrong_name.stdout, "")
            self.assertIn("invalid package metadata", wrong_name.stderr)

            # Corrupt JSON in platform package.json.
            (plat_dir / "package.json").write_text("{not-json", encoding="utf-8")
            corrupt = subprocess.run([str(launcher_bin), "--version"], capture_output=True, text=True)
            self.assertEqual(corrupt.returncode, 1)
            self.assertEqual(corrupt.stdout, "")
            self.assertIn("failed to read", corrupt.stderr)

            # Restore valid platform package.json for binary checks.
            (plat_dir / "package.json").write_text(
                json.dumps({"name": host_pkg_name, "version": self.version}),
                encoding="utf-8",
            )

            # Symlink escape outside platform package directory.
            outside = tmp_path / "outside-bin"
            outside.write_text("#!/bin/sh\necho ESCAPED\nexit 0\n", encoding="utf-8")
            outside.chmod(0o755)
            (plat_bin / "wfg").unlink()
            (plat_bin / "wfg").symlink_to(outside)
            escaped = subprocess.run([str(launcher_bin), "--version"], capture_output=True, text=True)
            self.assertEqual(escaped.returncode, 1)
            self.assertEqual(escaped.stdout, "")
            self.assertNotIn("ESCAPED", escaped.stdout + escaped.stderr)
            self.assertIn("escapes package directory", escaped.stderr)

            # Non-regular binary (directory).
            (plat_bin / "wfg").unlink()
            (plat_bin / "wfg").mkdir()
            not_file = subprocess.run([str(launcher_bin), "--version"], capture_output=True, text=True)
            self.assertEqual(not_file.returncode, 1)
            self.assertEqual(not_file.stdout, "")
            self.assertIn("regular file", not_file.stderr)
            (plat_bin / "wfg").rmdir()

            # Non-executable binary (0o644).
            (plat_bin / "wfg").write_bytes(self.binary.read_bytes())
            (plat_bin / "wfg").chmod(0o644)
            not_exec = subprocess.run([str(launcher_bin), "--version"], capture_output=True, text=True)
            self.assertEqual(not_exec.returncode, 1)
            self.assertEqual(not_exec.stdout, "")
            self.assertIn("failed to execute", not_exec.stderr)

            # Empty version string in launcher package.json.
            (plat_bin / "wfg").chmod(0o755)
            (plat_dir / "package.json").write_text(
                json.dumps({"name": host_pkg_name, "version": ""}),
                encoding="utf-8",
            )
            (installed_root / "package.json").write_text(
                json.dumps({"name": "wait-for-git", "version": ""}),
                encoding="utf-8",
            )
            empty_ver = subprocess.run([str(launcher_bin), "--version"], capture_output=True, text=True)
            self.assertEqual(empty_ver.returncode, 1)
            self.assertEqual(empty_ver.stdout, "")
            self.assertIn("version mismatch", empty_ver.stderr)

    def test_npm_cli_main_platform_and_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            plat_out = tmp_path / "platform"
            root_out = tmp_path / "root"

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = build_npm.main(
                    [
                        "--mode",
                        "platform",
                        "--binary",
                        str(self.binary),
                        "--version",
                        self.version,
                        "--os",
                        "linux",
                        "--cpu",
                        "x64",
                        "--out-dir",
                        str(plat_out),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue((plat_out / f"wait-for-git-linux-x64-{self.version}.tgz").is_file())

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = build_npm.main(
                    [
                        "--mode",
                        "root",
                        "--version",
                        self.version,
                        "--out-dir",
                        str(root_out),
                    ]
                )
            self.assertEqual(rc, 0)
            for pkg in self.names_cfg["npm_packages"]:
                self.assertTrue((root_out / f"{pkg}-{self.version}.tgz").is_file())

            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as cm:
                    build_npm.main(
                        [
                            "--mode",
                            "platform",
                            "--version",
                            self.version,
                            "--out-dir",
                            str(plat_out),
                        ]
                    )
                self.assertEqual(cm.exception.code, 2)

            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as cm:
                    build_npm.main(
                        [
                            "--mode",
                            "root",
                            "--binary",
                            str(self.binary),
                            "--version",
                            self.version,
                            "--out-dir",
                            str(root_out),
                        ]
                    )
                self.assertEqual(cm.exception.code, 2)

    def test_wheel_and_npm_outputs_are_byte_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            w1 = build_wheels.build_wheel(
                dist_name="wfg",
                version=self.version,
                platform_tag=self.platform_tag,
                binary_path=self.binary,
                names_cfg=self.names_cfg,
                license_bytes=self.license_bytes,
                notice_bytes=self.notice_bytes,
                out_dir=pathlib.Path(tmp1),
            )
            w2 = build_wheels.build_wheel(
                dist_name="wfg",
                version=self.version,
                platform_tag=self.platform_tag,
                binary_path=self.binary,
                names_cfg=self.names_cfg,
                license_bytes=self.license_bytes,
                notice_bytes=self.notice_bytes,
                out_dir=pathlib.Path(tmp2),
            )
            self.assertEqual(
                hashlib.sha256(w1.read_bytes()).hexdigest(),
                hashlib.sha256(w2.read_bytes()).hexdigest(),
            )

            _, p1 = build_npm.build_platform_package(
                version=self.version,
                binary_path=self.binary,
                names_cfg=self.names_cfg,
                license_bytes=self.license_bytes,
                notice_bytes=self.notice_bytes,
                out_dir=pathlib.Path(tmp1),
                os_name="linux",
                cpu_arch="x64",
            )
            _, p2 = build_npm.build_platform_package(
                version=self.version,
                binary_path=self.binary,
                names_cfg=self.names_cfg,
                license_bytes=self.license_bytes,
                notice_bytes=self.notice_bytes,
                out_dir=pathlib.Path(tmp2),
                os_name="linux",
                cpu_arch="x64",
            )
            self.assertEqual(
                hashlib.sha256(p1.read_bytes()).hexdigest(),
                hashlib.sha256(p2.read_bytes()).hexdigest(),
            )

            _, r1 = build_npm.build_root_package(
                pkg_name="wait-for-git",
                version=self.version,
                launcher_path=self.launcher,
                names_cfg=self.names_cfg,
                license_bytes=self.license_bytes,
                notice_bytes=self.notice_bytes,
                out_dir=pathlib.Path(tmp1),
            )
            _, r2 = build_npm.build_root_package(
                pkg_name="wait-for-git",
                version=self.version,
                launcher_path=self.launcher,
                names_cfg=self.names_cfg,
                license_bytes=self.license_bytes,
                notice_bytes=self.notice_bytes,
                out_dir=pathlib.Path(tmp2),
            )
            self.assertEqual(
                hashlib.sha256(r1.read_bytes()).hexdigest(),
                hashlib.sha256(r2.read_bytes()).hexdigest(),
            )

    def test_rejects_unsafe_tokens_and_invalid_platform_config(self) -> None:
        for bad in ("../evil", "a/b", "a\\b", "a,b", "a\nb", "a\n", "", ".", "-", ".hidden"):
            with self.assertRaises(ValueError):
                build_npm.validate_token("test", bad)
        for bad_wheel in ("../evil", "a/b", "a\\b", "a,b", "a\nb", ""):
            with self.assertRaises(ValueError):
                build_wheels.validate_token("test", bad_wheel)
        for bad_non_str in (None, 123, ["a"]):
            with self.assertRaises(ValueError):
                build_npm.validate_token("test", bad_non_str)

        # Duplicate platform package names rejected.
        with self.assertRaises(ValueError):
            build_npm.get_platform_packages(
                {
                    "npm_platform_packages": {
                        "linux-x64": {"name": "dup-pkg", "os": "linux", "cpu": "x64"},
                        "linux-arm64": {"name": "dup-pkg", "os": "linux", "cpu": "arm64"},
                    }
                }
            )

        # Non-string fields and invalid libc rejected.
        for bad_cfg in (
            {"npm_platform_packages": {"linux-x64": {"name": None, "os": "linux", "cpu": "x64"}}},
            {"npm_platform_packages": {"linux-x64": {"name": "p", "os": "linux", "cpu": "x64", "libc": 42}}},
            {"npm_platform_packages": {"linux-x64": {"name": "p", "os": "linux", "cpu": "x64", "libc": ".bad"}}},
            [],
        ):
            with self.assertRaises(ValueError):
                build_npm.get_platform_packages(bad_cfg)

    def test_release_workflow_pypi_oidc_matrix(self) -> None:
        workflow_path = REPO_ROOT / ".github" / "workflows" / "cli-release.yml"
        workflow_text = workflow_path.read_text(encoding="utf-8")

        build_match = re.search(
            r"(?ms)^  build:\n(.*?)(?=^  [a-zA-Z0-9_-]+:\n|\Z)",
            workflow_text,
        )
        self.assertIsNotNone(build_match, "build job missing from cli-release.yml")
        self.assertIn(
            "Build PyPI alias wheels (wfg, waitforgit)",
            build_match.group(1),
        )

        match = re.search(
            r"(?ms)^  publish-pypi:\n(.*?)(?=^  [a-zA-Z0-9_-]+:\n|\Z)",
            workflow_text,
        )
        self.assertIsNotNone(match, "publish-pypi job missing from cli-release.yml")
        job_block = match.group(1)

        self.assertIn("name: Publish PyPI (${{ matrix.pkg }})", job_block)
        self.assertIn("fail-fast: false", job_block)
        self.assertIn("environment: ${{ matrix.environment }}", job_block)
        self.assertIn("id-token: write", job_block)
        self.assertIn("packages-dir: dist/wheels-publish", job_block)
        self.assertIn("WHEEL_GLOB: ${{ matrix.wheel_glob }}", job_block)
        self.assertIn('[[ "${#matched[@]}" -ne 4 ]]', job_block)
        self.assertIn("cp \"${whl}\" dist/wheels-publish/", job_block)

        entries = re.findall(
            r'- pkg:\s*(\S+)\n\s+wheel_glob:\s*"([^"]+)"\n\s+environment:\s*(\S+)',
            job_block,
        )
        self.assertEqual([pkg for pkg, _, _ in entries], self.names_cfg["pypi_packages"])
        self.assertEqual(
            entries,
            [
                ("wfg", "wfg-*.whl", "pypi"),
                ("waitforgit", "waitforgit-*.whl", "pypi-waitforgit"),
            ],
        )

    def test_release_workflow_npm_canonical_root_package(self) -> None:
        workflow_path = REPO_ROOT / ".github" / "workflows" / "cli-release.yml"
        workflow_text = workflow_path.read_text(encoding="utf-8")

        build_match = re.search(
            r"(?ms)^  build:\n(.*?)(?=^  [a-zA-Z0-9_-]+:\n|\Z)",
            workflow_text,
        )
        self.assertIsNotNone(build_match, "build job missing from cli-release.yml")
        self.assertIn(
            "Build npm root launcher tarball (wait-for-git, exposing wfg, waitforgit, and wait-for-git)",
            build_match.group(1),
        )

        publish_match = re.search(
            r"(?ms)^  publish-npm:\n(.*?)(?=^  [a-zA-Z0-9_-]+:\n|\Z)",
            workflow_text,
        )
        self.assertIsNotNone(publish_match, "publish-npm job missing from cli-release.yml")
        job_block = publish_match.group(1)

        root_match = re.search(r"expected_root_pkgs=\((.*?)\)", job_block, flags=re.DOTALL)
        self.assertIsNotNone(root_match, "expected_root_pkgs missing from publish-npm")
        root_pkgs = re.findall(r'"([^"]+)"', root_match.group(1))
        self.assertEqual(root_pkgs, self.names_cfg["npm_packages"])
        self.assertEqual(root_pkgs, ["wait-for-git"])

        platform_match = re.search(r"expected_platform_pkgs=\((.*?)\)", job_block, flags=re.DOTALL)
        self.assertIsNotNone(platform_match, "expected_platform_pkgs missing from publish-npm")
        platform_pkgs = re.findall(r'"([^"]+)"', platform_match.group(1))
        expected_platform_names = [entry["name"] for entry in self.platform_packages.values()]
        self.assertEqual(platform_pkgs, expected_platform_names)


if __name__ == "__main__":
    unittest.main()
