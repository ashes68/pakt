#!/usr/bin/env python3
"""Validate crates.io publishing metadata for the PAKT-1 library crates.

Requires Python 3.11+ (uses ``tomllib``).
This is a fast, offline preflight gate. It checks the workspace manifests,
license/readme copies, and the file list cargo would package. Actual
`cargo publish` still requires the release token and the bottom-up publication
order (pakt-spec -> pakt-crypto -> pakt-filters -> pakt-scheduler -> pakt-engine).
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PUBLISH_CRATES = ("pakt-spec", "pakt-crypto", "pakt-filters", "pakt-scheduler", "pakt-engine")
NON_PUBLISH_CRATES = ("pakt-cli", "pakt-conformance", "pakt-fuzz", "pakt-engine-smoke")
ALLOWED_INTERNAL_DEPS = {
    "pakt-spec": set(),
    "pakt-crypto": {"pakt-spec"},
    "pakt-filters": {"pakt-spec"},
    "pakt-scheduler": {"pakt-spec"},
    "pakt-engine": {"pakt-spec", "pakt-crypto", "pakt-filters", "pakt-scheduler"},
}
REQUIRED_PACKAGE_FILES = {
    "Cargo.toml",
    "README.md",
    "LICENSE-MIT",
    "LICENSE-APACHE",
    "NOTICE",
    "src/lib.rs",
}
FORBIDDEN_PACKAGE_PREFIXES = ("vectors/", "target/", ".git/", ".worktrees/")


def fail(message: str) -> None:
    raise SystemExit(f"publish metadata check failed: {message}")


def load_toml(path: Path) -> dict:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def inherited(package: dict, key: str, workspace_package: dict):
    value = package.get(key)
    if isinstance(value, dict) and value.get("workspace") is True:
        return workspace_package.get(key)
    return value


def check_metadata(workspace_package: dict, version: str) -> None:
    for crate in PUBLISH_CRATES:
        crate_dir = ROOT / "crates" / crate
        manifest = load_toml(crate_dir / "Cargo.toml")["package"]
        if manifest.get("name") != crate:
            fail(f"{crate}: package name mismatch")
        if inherited(manifest, "version", workspace_package) != version:
            fail(f"{crate}: version must inherit workspace version {version}")
        if manifest.get("publish") is False:
            fail(f"{crate}: publish must not be false")
        description = manifest.get("description", "")
        if not isinstance(description, str) or not description.strip():
            fail(f"{crate}: missing description")
        if "in progress" in description or "TODO" in description:
            fail(f"{crate}: stale description: {description!r}")
        for key in ("license", "repository", "readme"):
            value = inherited(manifest, key, workspace_package)
            if not isinstance(value, str) or not value.strip():
                fail(f"{crate}: missing {key}")
        if manifest.get("documentation") != f"https://docs.rs/{crate}":
            fail(f"{crate}: documentation must point at docs.rs/{crate}")
        keywords = manifest.get("keywords", [])
        if not isinstance(keywords, list) or not (1 <= len(keywords) <= 5):
            fail(f"{crate}: keywords must contain 1..=5 entries")
        for keyword in keywords:
            if not isinstance(keyword, str) or not (1 <= len(keyword) <= 20):
                fail(f"{crate}: invalid keyword {keyword!r}")
        categories = manifest.get("categories", [])
        if not isinstance(categories, list) or not categories:
            fail(f"{crate}: missing categories")

        deps = load_toml(crate_dir / "Cargo.toml").get("dependencies", {})
        internal = {name for name in deps if name in PUBLISH_CRATES}
        if internal != ALLOWED_INTERNAL_DEPS[crate]:
            fail(f"{crate}: internal dependencies {sorted(internal)} != allowed set")
        for name in internal:
            spec = deps[name]
            if not isinstance(spec, dict):
                fail(f"{crate}: dependency {name} must be a detailed table")
            if spec.get("version") != f"={version}":
                fail(f"{crate}: dependency {name} must pin version ={version}")
            expected_path = (ROOT / "crates" / name).resolve()
            actual_path = (crate_dir / spec.get("path", "")).resolve()
            if actual_path != expected_path:
                fail(f"{crate}: dependency {name} path does not resolve to {expected_path}")

        for filename in ("LICENSE-MIT", "LICENSE-APACHE", "NOTICE"):
            root_bytes = (ROOT / filename).read_bytes()
            crate_bytes = (crate_dir / filename).read_bytes()
            if crate_bytes != root_bytes:
                fail(f"{crate}: {filename} differs from repository root copy")

    for crate in NON_PUBLISH_CRATES:
        manifest = load_toml(ROOT / "crates" / crate / "Cargo.toml")["package"]
        if manifest.get("publish") is not False:
            fail(f"{crate}: workspace-internal crate must set publish = false")


def check_package_file_lists(cargo: str, allow_dirty: bool) -> dict[str, int]:
    counts: dict[str, int] = {}
    for crate in PUBLISH_CRATES:
        command = [
            cargo,
            "package",
            "--list",
            "-p",
            crate,
            "--locked",
            "--offline",
            "--registry",
            "crates-io",
        ]
        if allow_dirty:
            command.append("--allow-dirty")
        result = subprocess.run(command, cwd=ROOT, text=True, capture_output=True)
        if result.returncode != 0:
            fail(f"cargo package --list failed for {crate}:\n{result.stderr.strip()}")
        files = [line.strip() for line in result.stdout.splitlines() if line.strip()]
        missing = sorted(REQUIRED_PACKAGE_FILES - set(files))
        if missing:
            fail(f"{crate}: packaged file list missing {missing}")
        forbidden = [name for name in files if name.startswith(FORBIDDEN_PACKAGE_PREFIXES)]
        if forbidden:
            fail(f"{crate}: packaged file list contains forbidden paths {forbidden}")
        counts[crate] = len(files)
    return counts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cargo", default="cargo", help="cargo executable (default: cargo)")
    parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="pass --allow-dirty to cargo package (for pre-commit local checks)",
    )
    args = parser.parse_args()

    workspace = load_toml(ROOT / "Cargo.toml")["workspace"]["package"]
    version = workspace["version"]
    check_metadata(workspace, version)
    counts = check_package_file_lists(args.cargo, args.allow_dirty)
    for crate in PUBLISH_CRATES:
        print(f"OK {crate} {version}: metadata and {counts[crate]} packaged files checked")
    print(
        "OK publication order: "
        + " -> ".join(PUBLISH_CRATES)
        + " (actual publish still requires the crates.io token)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())