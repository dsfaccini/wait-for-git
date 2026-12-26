#!/usr/bin/env python3
"""Pure Python 3 stdlib npm tarball builder for wfg, waitforgit, and wait-for-git."""

from __future__ import annotations

import argparse
import io
import json
import pathlib
import sys
import tarfile

WRAPPER_SCRIPT = b'#!/bin/sh\nexec "$(dirname "$0")/wfg" "$@"\n'
DETERMINISTIC_MTIME = 1767225600  # 2026-01-01T00:00:00Z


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


def build_package_json(pkg_name: str, version: str, aliases: list[str]) -> bytes:
    payload = {
        "name": pkg_name,
        "version": version,
        "description": "Wait on GitHub events via push and coalesced digests instead of polling.",
        "license": "Apache-2.0",
        "repository": {
            "type": "git",
            "url": "https://github.com/dsfaccini/wait-for-git.git",
        },
        "bin": {alias: f"bin/{alias}" for alias in aliases},
        "files": ["bin", "LICENSE", "NOTICE"],
    }
    return (json.dumps(payload, indent=2) + "\n").encode("utf-8")


def build_npm_package(
    pkg_name: str,
    version: str,
    binary_path: pathlib.Path,
    names_cfg: dict[str, object],
    license_bytes: bytes,
    notice_bytes: bytes,
    out_dir: pathlib.Path,
) -> tuple[pathlib.Path, pathlib.Path]:
    primary = str(names_cfg["primary_command"])
    aliases = [str(a) for a in names_cfg["aliases"]]  # type: ignore[union-attr]
    binary_bytes = binary_path.read_bytes()

    pkg_dir = out_dir / pkg_name
    bin_dir = pkg_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)

    pkg_json_bytes = build_package_json(pkg_name, version, aliases)
    files: list[tuple[str, bytes, int]] = [
        ("LICENSE", license_bytes, 0o644),
        ("NOTICE", notice_bytes, 0o644),
        (f"bin/{primary}", binary_bytes, 0o755),
        ("package.json", pkg_json_bytes, 0o644),
    ]
    for alias in aliases:
        if alias != primary:
            files.append((f"bin/{alias}", WRAPPER_SCRIPT, 0o755))
    files.sort(key=lambda item: item[0])

    for rel, data, mode in files:
        dest = pkg_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        dest.chmod(mode)

    tgz_path = out_dir / f"{pkg_name}-{version}.tgz"
    with tarfile.open(tgz_path, mode="w:gz") as tf:
        for rel, data, mode in files:
            add_tar_bytes(tf, f"package/{rel}", data, mode)

    return pkg_dir, tgz_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build multi-alias npm packages for wfg.")
    parser.add_argument("--binary", required=True, type=pathlib.Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--out-dir", required=True, type=pathlib.Path)
    parser.add_argument(
        "--names",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent / "names.json",
    )
    parser.add_argument(
        "--repo-root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parents[2],
    )
    args = parser.parse_args(argv)

    names_cfg = json.loads(args.names.read_text(encoding="utf-8"))
    license_bytes = (args.repo_root / "LICENSE").read_bytes()
    notice_bytes = (args.repo_root / "NOTICE").read_bytes()

    for pkg in names_cfg["npm_packages"]:
        _, tgz_path = build_npm_package(
            pkg_name=str(pkg),
            version=args.version,
            binary_path=args.binary,
            names_cfg=names_cfg,
            license_bytes=license_bytes,
            notice_bytes=notice_bytes,
            out_dir=args.out_dir,
        )
        print(tgz_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
