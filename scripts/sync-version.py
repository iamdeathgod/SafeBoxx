#!/usr/bin/env python3
"""Verify or update SafeBox version strings from Cargo.toml as the single source of truth."""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def read_workspace_version() -> str:
    cargo_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(
        r'^\[workspace\.package\][^\[]*?^version\s*=\s*"(\d+\.\d+\.\d+)"',
        cargo_toml,
        re.MULTILINE | re.DOTALL,
    )
    if not m:
        raise RuntimeError("Could not find [workspace.package] version in Cargo.toml")
    return m.group(1)


def expected_patterns(version: str) -> list[tuple[pathlib.Path, str, str]]:
    major, minor, patch = version.split(".")
    comma_ver = f"{major},{minor},{patch},0"
    return [
        (
            ROOT / "installer" / "safebox.iss",
            r'#define MyAppVersion "(\d+\.\d+\.\d+)"',
            f'#define MyAppVersion "{version}"',
        ),
        (
            ROOT / "assets" / "safebox_cli.rc",
            r"FILEVERSION (\d+,\d+,\d+,\d+)",
            f"FILEVERSION {comma_ver}",
        ),
        (
            ROOT / "assets" / "safebox_cli.rc",
            r"PRODUCTVERSION (\d+,\d+,\d+,\d+)",
            f"PRODUCTVERSION {comma_ver}",
        ),
        (
            ROOT / "assets" / "safebox_cli.rc",
            r'VALUE "FileVersion", "(\d+\.\d+\.\d+)"',
            f'VALUE "FileVersion", "{version}"',
        ),
        (
            ROOT / "assets" / "safebox_cli.rc",
            r'VALUE "ProductVersion", "(\d+\.\d+\.\d+)"',
            f'VALUE "ProductVersion", "{version}"',
        ),
        (
            ROOT / "assets" / "safebox_gui.rc",
            r"FILEVERSION (\d+,\d+,\d+,\d+)",
            f"FILEVERSION {comma_ver}",
        ),
        (
            ROOT / "assets" / "safebox_gui.rc",
            r"PRODUCTVERSION (\d+,\d+,\d+,\d+)",
            f"PRODUCTVERSION {comma_ver}",
        ),
        (
            ROOT / "assets" / "safebox_gui.rc",
            r'VALUE "FileVersion", "(\d+\.\d+\.\d+)"',
            f'VALUE "FileVersion", "{version}"',
        ),
        (
            ROOT / "assets" / "safebox_gui.rc",
            r'VALUE "ProductVersion", "(\d+\.\d+\.\d+)"',
            f'VALUE "ProductVersion", "{version}"',
        ),
        (
            ROOT / "README.md",
            r"SafeBox-Setup-(\d+\.\d+\.\d+)\.exe",
            f"SafeBox-Setup-{version}.exe",
        ),
        (
            ROOT / ".github" / "workflows" / "release.yml",
            r'\$tag = "v(\d+\.\d+\.\d+)"',
            f'$tag = "v{version}"',
        ),
    ]


def check_cargo_lock(version: str) -> list[str]:
    errors: list[str] = []
    lock_text = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
    for pkg in ("safebox-cli", "safebox-core", "safebox-gui", "safebox-probe"):
        m = re.search(
            rf'\[\[package\]\]\s+name = "{re.escape(pkg)}"\s+version = "(\d+\.\d+\.\d+)"',
            lock_text,
        )
        if not m:
            errors.append(f"Cargo.lock: package '{pkg}' not found")
        elif m.group(1) != version:
            errors.append(
                f"Cargo.lock: package '{pkg}' has version {m.group(1)}, expected {version}"
            )
    return errors


def check_all(version: str) -> int:
    errors: list[str] = []
    for path, pattern, expected in expected_patterns(version):
        text = path.read_text(encoding="utf-8")
        m = re.search(pattern, text)
        if not m:
            errors.append(f"{path.relative_to(ROOT)}: pattern not found: {pattern}")
        elif m.group(0) != expected:
            errors.append(
                f"{path.relative_to(ROOT)}: found '{m.group(0)}', expected '{expected}'"
            )
    errors.extend(check_cargo_lock(version))
    if errors:
        print(f"Version sync check FAILED (expected {version}):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print(f"Version sync check OK: all files match {version}")
    return 0


def set_all(version: str) -> int:
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        print(f"Invalid semantic version '{version}' (expected X.Y.Z)", file=sys.stderr)
        return 1

    cargo_path = ROOT / "Cargo.toml"
    cargo_text = cargo_path.read_text(encoding="utf-8")
    new_cargo, count = re.subn(
        r'(^\[workspace\.package\][^\[]*?^version\s*=\s*")\d+\.\d+\.\d+(")',
        rf"\g<1>{version}\g<2>",
        cargo_text,
        count=1,
        flags=re.MULTILINE | re.DOTALL,
    )
    if count != 1:
        print("Failed to update Cargo.toml [workspace.package] version", file=sys.stderr)
        return 1
    cargo_path.write_text(new_cargo, encoding="utf-8")

    # Apply per-file replacements cleanly.
    by_file: dict[pathlib.Path, list[tuple[str, str]]] = {}
    for path, pattern, expected in expected_patterns(version):
        by_file.setdefault(path, []).append((pattern, expected))
    for path, replacements in by_file.items():
        text = path.read_text(encoding="utf-8")
        for pattern, expected in replacements:
            new_text, n = re.subn(pattern, expected, text, count=1)
            if n != 1:
                print(
                    f"Failed to update {path.relative_to(ROOT)} for pattern: {pattern}",
                    file=sys.stderr,
                )
                return 1
            text = new_text
        path.write_text(text, encoding="utf-8")

    print(
        f"Updated version to {version}. Run `cargo update --workspace --offline` to refresh Cargo.lock."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true", help="Verify all files match Cargo.toml")
    group.add_argument("--set", metavar="X.Y.Z", help="Update all version strings to X.Y.Z")
    args = parser.parse_args()

    if args.set:
        return set_all(args.set)
    return check_all(read_workspace_version())


if __name__ == "__main__":
    raise SystemExit(main())
