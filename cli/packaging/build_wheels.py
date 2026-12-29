#!/usr/bin/env python3
"""Pure Python 3 stdlib PEP 427 wheel builder for wfg and waitforgit (exposing wfg, waitforgit, and wait-for-git)."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import pathlib
import re
import stat
import sys
import zipfile

DETERMINISTIC_ZIP_DATE = (2026, 1, 1, 0, 0, 0)
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def validate_token(label: str, value: str) -> str:
    if (
        not value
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


def make_wrapper_script(primary: str) -> bytes:
    validate_token("primary_command", primary)
    return f'#!/bin/sh\nexec "$(dirname -- "$0")/{primary}" "$@"\n'.encode("utf-8")


def normalize_dist_name(name: str) -> str:
    validate_token("package name", name)
    return name.replace("-", "_").replace(".", "_").lower()


def sha256_record_digest(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    encoded = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"sha256={encoded}"


def add_zip_entry(
    zf: zipfile.ZipFile,
    arcname: str,
    data: bytes,
    mode: int = 0o644,
) -> tuple[str, str, int]:
    info = zipfile.ZipInfo(filename=arcname, date_time=DETERMINISTIC_ZIP_DATE)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3  # Unix
    info.external_attr = ((stat.S_IFREG | mode) << 16) & 0xFFFFFFFF
    zf.writestr(info, data)
    return (arcname, sha256_record_digest(data), len(data))


def build_metadata(dist_name: str, version: str, primary: str, aliases: list[str]) -> bytes:
    alias_list = ", ".join(aliases)
    text = (
        "Metadata-Version: 2.1\n"
        f"Name: {dist_name}\n"
        f"Version: {version}\n"
        "Summary: Wait on GitHub events via push and coalesced digests instead of polling.\n"
        "License: Apache-2.0\n"
        "Requires-Python: >=3.9\n"
        "\n"
        f"`{dist_name}` installs `{primary}` and alias wrappers ({alias_list}) "
        "without duplicating the compiled binary.\n"
    )
    return text.encode("utf-8")


def build_wheel_file(platform_tag: str) -> bytes:
    text = (
        "Wheel-Version: 1.0\n"
        "Generator: wfg-build-wheels\n"
        "Root-Is-Purelib: false\n"
        f"Tag: py3-none-{platform_tag}\n"
    )
    return text.encode("utf-8")


def build_wheel(
    dist_name: str,
    version: str,
    platform_tag: str,
    binary_path: pathlib.Path,
    names_cfg: dict[str, object],
    license_bytes: bytes,
    notice_bytes: bytes,
    out_dir: pathlib.Path,
) -> pathlib.Path:
    validate_token("dist_name", dist_name)
    validate_token("version", version)
    validate_token("platform_tag", platform_tag)
    primary = validate_token("primary_command", str(names_cfg["primary_command"]))
    raw_aliases = names_cfg["aliases"]
    if not isinstance(raw_aliases, list):
        raise ValueError("aliases must be a list")
    aliases = [validate_token("alias", str(a)) for a in raw_aliases]
    wrapper = make_wrapper_script(primary)

    dist_norm = normalize_dist_name(dist_name)
    dist_info = f"{dist_norm}-{version}.dist-info"
    data_scripts = f"{dist_norm}-{version}.data/scripts"
    wheel_filename = f"{dist_norm}-{version}-py3-none-{platform_tag}.whl"
    wheel_path = out_dir / wheel_filename

    binary_bytes = binary_path.read_bytes()
    entries: list[tuple[str, bytes, int]] = [
        (f"{data_scripts}/{primary}", binary_bytes, 0o755),
    ]
    for alias in aliases:
        if alias != primary:
            entries.append((f"{data_scripts}/{alias}", wrapper, 0o755))

    entries.extend(
        [
            (f"{dist_info}/METADATA", build_metadata(dist_name, version, primary, aliases), 0o644),
            (f"{dist_info}/WHEEL", build_wheel_file(platform_tag), 0o644),
            (f"{dist_info}/licenses/LICENSE", license_bytes, 0o644),
            (f"{dist_info}/licenses/NOTICE", notice_bytes, 0o644),
        ]
    )
    entries.sort(key=lambda item: item[0])

    out_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(wheel_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        records: list[tuple[str, str, int]] = []
        for arcname, data, mode in entries:
            records.append(add_zip_entry(zf, arcname, data, mode))
        record_arcname = f"{dist_info}/RECORD"
        record_lines = [f"{name},{digest},{size}" for name, digest, size in records]
        record_lines.append(f"{record_arcname},,")
        record_bytes = ("\n".join(record_lines) + "\n").encode("utf-8")
        add_zip_entry(zf, record_arcname, record_bytes, 0o644)

    return wheel_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build multi-alias PEP 427 wheels for wfg.")
    parser.add_argument("--binary", required=True, type=pathlib.Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--platform-tag", required=True)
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

    built: list[pathlib.Path] = []
    for pkg in names_cfg["pypi_packages"]:
        built.append(
            build_wheel(
                dist_name=str(pkg),
                version=args.version,
                platform_tag=args.platform_tag,
                binary_path=args.binary,
                names_cfg=names_cfg,
                license_bytes=license_bytes,
                notice_bytes=notice_bytes,
                out_dir=args.out_dir,
            )
        )
    for path in built:
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
