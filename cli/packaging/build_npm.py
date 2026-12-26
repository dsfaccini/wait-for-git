#!/usr/bin/env python3
"""Pure Python 3 stdlib npm tarball builder for platform binaries and root launchers."""

from __future__ import annotations

import argparse
import gzip
import io
import json
import pathlib
import re
import sys
import tarfile

DETERMINISTIC_MTIME = 1767225600  # 2026-01-01T00:00:00Z
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\Z")
DESCRIPTION = "Wait on GitHub events via push and coalesced digests instead of polling."
REPOSITORY = {
    "type": "git",
    "url": "https://github.com/dsfaccini/wait-for-git.git",
}
LAUNCHER_FILENAME = "launcher.cjs"


def validate_token(label: str, value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or ".." in value
        or "/" in value
        or "\\" in value
        or "," in value
        or "\n" in value
        or "\r" in value
        or not SAFE_TOKEN_RE.match(value)
    ):
        raise ValueError(f"invalid {label}: {value!r}")
    return value


def add_tar_bytes(tf: tarfile.TarFile, arcname: str, data: bytes, mode: int) -> None:
    info = tarfile.TarInfo(name=arcname)
    info.size = len(data)
    info.mode = mode
    info.mtime = DETERMINISTIC_MTIME
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    tf.addfile(info, io.BytesIO(data))


def get_platform_packages(names_cfg: object) -> dict[str, dict[str, str]]:
    if not isinstance(names_cfg, dict):
        raise ValueError("names config must be an object")
    raw = names_cfg.get("npm_platform_packages")
    if not isinstance(raw, dict) or not raw:
        raise ValueError("npm_platform_packages must be a non-empty object")
    result: dict[str, dict[str, str]] = {}
    seen_names: set[str] = set()
    for target_key, entry in raw.items():
        validated_key = validate_token("platform target", target_key)
        if not isinstance(entry, dict):
            raise ValueError(f"npm_platform_packages[{validated_key!r}] must be an object")
        name = validate_token("platform package name", entry.get("name"))
        os_name = validate_token("os", entry.get("os"))
        cpu_arch = validate_token("cpu", entry.get("cpu"))
        expected_key = f"{os_name}-{cpu_arch}"
        if validated_key != expected_key:
            raise ValueError(
                f"npm_platform_packages key {validated_key!r} does not match {expected_key!r}"
            )
        if name in seen_names:
            raise ValueError(f"duplicate platform package name: {name!r}")
        seen_names.add(name)
        parsed_entry: dict[str, str] = {"name": name, "os": os_name, "cpu": cpu_arch}
        if "libc" in entry:
            parsed_entry["libc"] = validate_token("libc", entry.get("libc"))
        result[expected_key] = parsed_entry
    return result


def build_platform_package_json(
    pkg_name: str,
    version: str,
    os_name: str,
    cpu_arch: str,
    libc: str | None = None,
) -> bytes:
    validate_token("pkg_name", pkg_name)
    validate_token("version", version)
    validate_token("os", os_name)
    validate_token("cpu", cpu_arch)
    payload: dict[str, object] = {
        "name": pkg_name,
        "version": version,
        "description": DESCRIPTION,
        "license": "Apache-2.0",
        "os": [os_name],
        "cpu": [cpu_arch],
        "repository": REPOSITORY,
        "files": ["bin", "LICENSE", "NOTICE"],
    }
    if libc is not None:
        payload["libc"] = [validate_token("libc", libc)]
    return (json.dumps(payload, indent=2) + "\n").encode("utf-8")


def build_root_package_json(
    pkg_name: str,
    version: str,
    aliases: list[str],
    platform_packages: dict[str, dict[str, str]],
) -> bytes:
    validate_token("pkg_name", pkg_name)
    validate_token("version", version)
    optional_deps = {
        entry["name"]: version
        for entry in sorted(platform_packages.values(), key=lambda item: item["name"])
    }
    payload = {
        "name": pkg_name,
        "version": version,
        "description": DESCRIPTION,
        "license": "Apache-2.0",
        "repository": REPOSITORY,
        "engines": {"node": ">=18"},
        "bin": {alias: f"bin/{LAUNCHER_FILENAME}" for alias in aliases},
        "optionalDependencies": optional_deps,
        "files": ["bin", "LICENSE", "NOTICE"],
    }
    return (json.dumps(payload, indent=2) + "\n").encode("utf-8")


def write_deterministic_tgz(
    out_dir: pathlib.Path,
    pkg_name: str,
    version: str,
    files: list[tuple[str, bytes, int]],
) -> tuple[pathlib.Path, pathlib.Path]:
    sorted_files = sorted(files, key=lambda item: item[0])
    pkg_dir = out_dir / pkg_name
    pkg_dir.mkdir(parents=True, exist_ok=True)

    for rel, data, mode in sorted_files:
        dest = pkg_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        dest.chmod(mode)

    tgz_path = out_dir / f"{pkg_name}-{version}.tgz"
    # Write gzip with empty filename and fixed mtime so .tgz is byte-deterministic
    # and never embeds local build paths in the gzip header.
    with tgz_path.open("wb") as raw_out:
        with gzip.GzipFile(
            filename="",
            mode="wb",
            fileobj=raw_out,
            mtime=DETERMINISTIC_MTIME,
        ) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
                for rel, data, mode in sorted_files:
                    add_tar_bytes(tf, f"package/{rel}", data, mode)

    return pkg_dir, tgz_path


def build_platform_package(
    version: str,
    binary_path: pathlib.Path,
    names_cfg: object,
    license_bytes: bytes,
    notice_bytes: bytes,
    out_dir: pathlib.Path,
    os_name: str,
    cpu_arch: str,
) -> tuple[pathlib.Path, pathlib.Path]:
    if not isinstance(names_cfg, dict):
        raise ValueError("names config must be an object")
    validate_token("version", version)
    validate_token("os", os_name)
    validate_token("cpu", cpu_arch)
    primary = validate_token("primary_command", names_cfg.get("primary_command"))
    platform_packages = get_platform_packages(names_cfg)
    target_key = f"{os_name}-{cpu_arch}"
    entry = platform_packages.get(target_key)
    if entry is None:
        supported = ", ".join(sorted(platform_packages.keys()))
        raise ValueError(
            f"unsupported platform target {target_key!r}; expected one of: {supported}"
        )
    pkg_name = entry["name"]
    binary_bytes = binary_path.read_bytes()
    pkg_json_bytes = build_platform_package_json(
        pkg_name,
        version,
        os_name,
        cpu_arch,
        libc=entry.get("libc"),
    )
    files: list[tuple[str, bytes, int]] = [
        ("LICENSE", license_bytes, 0o644),
        ("NOTICE", notice_bytes, 0o644),
        (f"bin/{primary}", binary_bytes, 0o755),
        ("package.json", pkg_json_bytes, 0o644),
    ]
    return write_deterministic_tgz(out_dir, pkg_name, version, files)


def build_root_package(
    pkg_name: str,
    version: str,
    launcher_path: pathlib.Path,
    names_cfg: object,
    license_bytes: bytes,
    notice_bytes: bytes,
    out_dir: pathlib.Path,
) -> tuple[pathlib.Path, pathlib.Path]:
    if not isinstance(names_cfg, dict):
        raise ValueError("names config must be an object")
    validate_token("pkg_name", pkg_name)
    validate_token("version", version)
    raw_aliases = names_cfg.get("aliases")
    if not isinstance(raw_aliases, list) or not raw_aliases:
        raise ValueError("aliases must be a non-empty list")
    aliases = [validate_token("alias", a) for a in raw_aliases]
    platform_packages = get_platform_packages(names_cfg)
    launcher_bytes = launcher_path.read_bytes()
    pkg_json_bytes = build_root_package_json(pkg_name, version, aliases, platform_packages)
    files: list[tuple[str, bytes, int]] = [
        ("LICENSE", license_bytes, 0o644),
        ("NOTICE", notice_bytes, 0o644),
        (f"bin/{LAUNCHER_FILENAME}", launcher_bytes, 0o755),
        ("package.json", pkg_json_bytes, 0o644),
    ]
    return write_deterministic_tgz(out_dir, pkg_name, version, files)


def main(argv: list[str] | None = None) -> int:
    packaging_dir = pathlib.Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description="Build platform binary and multi-alias root launcher npm packages for wfg."
    )
    parser.add_argument("--mode", required=True, choices=("platform", "root"))
    parser.add_argument("--version", required=True)
    parser.add_argument("--out-dir", required=True, type=pathlib.Path)
    parser.add_argument("--binary", type=pathlib.Path)
    parser.add_argument("--os", dest="os_name")
    parser.add_argument("--cpu", dest="cpu_arch")
    parser.add_argument(
        "--names",
        type=pathlib.Path,
        default=packaging_dir / "names.json",
    )
    parser.add_argument(
        "--launcher",
        type=pathlib.Path,
        default=packaging_dir / LAUNCHER_FILENAME,
    )
    parser.add_argument(
        "--repo-root",
        type=pathlib.Path,
        default=packaging_dir.parents[1],
    )
    args = parser.parse_args(argv)

    names_cfg = json.loads(args.names.read_text(encoding="utf-8"))
    if not isinstance(names_cfg, dict):
        raise ValueError("names config must be an object")
    license_bytes = (args.repo_root / "LICENSE").read_bytes()
    notice_bytes = (args.repo_root / "NOTICE").read_bytes()

    if args.mode == "platform":
        missing = [
            flag
            for flag, value in (
                ("--binary", args.binary),
                ("--os", args.os_name),
                ("--cpu", args.cpu_arch),
            )
            if not value
        ]
        if missing:
            parser.error(f"--mode platform requires {', '.join(missing)}")
        _, tgz_path = build_platform_package(
            version=args.version,
            binary_path=args.binary,
            names_cfg=names_cfg,
            license_bytes=license_bytes,
            notice_bytes=notice_bytes,
            out_dir=args.out_dir,
            os_name=args.os_name,
            cpu_arch=args.cpu_arch,
        )
        print(tgz_path)
        return 0

    unexpected = [
        flag
        for flag, value in (
            ("--binary", args.binary),
            ("--os", args.os_name),
            ("--cpu", args.cpu_arch),
        )
        if value is not None
    ]
    if unexpected:
        parser.error(f"--mode root does not accept {', '.join(unexpected)}")

    raw_packages = names_cfg.get("npm_packages")
    if not isinstance(raw_packages, list) or not raw_packages:
        raise ValueError("npm_packages must be a non-empty list")
    for pkg in raw_packages:
        pkg_name = validate_token("npm_package", pkg)
        _, tgz_path = build_root_package(
            pkg_name=pkg_name,
            version=args.version,
            launcher_path=args.launcher,
            names_cfg=names_cfg,
            license_bytes=license_bytes,
            notice_bytes=notice_bytes,
            out_dir=args.out_dir,
        )
        print(tgz_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
