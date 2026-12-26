#!/usr/bin/env python3
"""Pure Python 3 stdlib verification suite for multi-alias wheel and npm packaging."""

from __future__ import annotations

import base64
import hashlib
import json
import pathlib
import stat
import subprocess
import sys
import tarfile
import tempfile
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


def gzip_header_filename(tgz_bytes: bytes) -> bytes:
    if len(tgz_bytes) < 10 or tgz_bytes[:2] != b"\x1f\x8b":
        raise ValueError("not a gzip stream")
    flags = tgz_bytes[3]
    if not (flags & 0x08):  # FNAME
        return b""
    idx = 10
    if flags & 0x04:  # FEXTRA
        xlen = int.from_bytes(tgz_bytes[idx : idx + 2], "little")
        idx += 2 + xlen
    end = tgz_bytes.index(b"\x00", idx)
    return tgz_bytes[idx:end]


class PackagingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.binary = find_or_build_binary()
        cls.names_cfg = json.loads((PACKAGING_DIR / "names.json").read_text(encoding="utf-8"))
        cls.license_bytes = (REPO_ROOT / "LICENSE").read_bytes()
        cls.notice_bytes = (REPO_ROOT / "NOTICE").read_bytes()
        cls.version = "0.1.0"
        cls.platform_tag = "manylinux_2_17_x86_64"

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
                    self.assertIn("https://waitforgit.dev/docs/exit-codes", docs.stdout)

    def test_npm_builder_all_three_aliases_and_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = pathlib.Path(tmp) / "npm"
            for pkg in self.names_cfg["npm_packages"]:
                pkg_dir, tgz_path = build_npm.build_npm_package(
                    pkg_name=str(pkg),
                    version=self.version,
                    binary_path=self.binary,
                    names_cfg=self.names_cfg,
                    license_bytes=self.license_bytes,
                    notice_bytes=self.notice_bytes,
                    out_dir=out_dir,
                )
                self.assertTrue(tgz_path.is_file())
                self.assertEqual(gzip_header_filename(tgz_path.read_bytes()), b"")
                pkg_json = json.loads((pkg_dir / "package.json").read_text(encoding="utf-8"))
                self.assertEqual(pkg_json["name"], pkg)
                self.assertEqual(pkg_json["os"], ["linux"])
                self.assertEqual(pkg_json["cpu"], ["x64"])
                self.assertEqual(
                    set(pkg_json["bin"].keys()),
                    set(self.names_cfg["aliases"]),
                )

                with tarfile.open(tgz_path, "r:gz") as tf:
                    members = {m.name: m for m in tf.getmembers()}
                    self.assertIn("package/LICENSE", members)
                    self.assertIn("package/NOTICE", members)
                    self.assertIn("package/package.json", members)
                    for alias in self.names_cfg["aliases"]:
                        member = members[f"package/bin/{alias}"]
                        self.assertEqual(stat.S_IMODE(member.mode), 0o755)
                        if alias != "wfg":
                            self.assertLess(member.size, 100)

                for alias in self.names_cfg["aliases"]:
                    res = subprocess.run(
                        [str(pkg_dir / "bin" / str(alias)), "--version"],
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    self.assertIn(f"wfg {self.version}", res.stdout)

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

            _, t1 = build_npm.build_npm_package(
                pkg_name="wfg",
                version=self.version,
                binary_path=self.binary,
                names_cfg=self.names_cfg,
                license_bytes=self.license_bytes,
                notice_bytes=self.notice_bytes,
                out_dir=pathlib.Path(tmp1),
            )
            _, t2 = build_npm.build_npm_package(
                pkg_name="wfg",
                version=self.version,
                binary_path=self.binary,
                names_cfg=self.names_cfg,
                license_bytes=self.license_bytes,
                notice_bytes=self.notice_bytes,
                out_dir=pathlib.Path(tmp2),
            )
            self.assertEqual(
                hashlib.sha256(t1.read_bytes()).hexdigest(),
                hashlib.sha256(t2.read_bytes()).hexdigest(),
            )

    def test_rejects_unsafe_tokens(self) -> None:
        for bad in ("../evil", "a/b", "a\\b", "a,b", "a\nb", ""):
            with self.assertRaises(ValueError):
                build_wheels.validate_token("test", bad)
            with self.assertRaises(ValueError):
                build_npm.validate_token("test", bad)


if __name__ == "__main__":
    unittest.main()
