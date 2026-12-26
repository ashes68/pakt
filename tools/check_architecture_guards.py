#!/usr/bin/env python3
"""Lightweight architecture boundary guards for the Pakt workspace.

No third-party dependencies. Run from the repository root:
    python tools/check_architecture_guards.py
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ENGINE = ROOT / "crates" / "pakt-engine"
SCHED = ROOT / "crates" / "pakt-scheduler"


def fail(message: str, errors: list[str]) -> None:
    errors.append(message)


def main() -> int:
    errors: list[str] = []

    for crate, display in ((ENGINE, "pakt-engine"), (SCHED, "pakt-scheduler")):
        lib = crate / "src" / "lib.rs"
        if not lib.is_file():
            fail(f"{display}: missing src/lib.rs", errors)
            continue
        if "#![forbid(unsafe_code)]" not in lib.read_text(encoding="utf-8"):
            fail(f"{display}: lib.rs must keep #![forbid(unsafe_code)]", errors)
        for path in (crate / "src").rglob("*.rs"):
            text = path.read_text(encoding="utf-8")
            if re.search(r"\bunsafe\s*\{", text) or re.search(r"\bunsafe\s+fn\b", text):
                fail(f"{display}: unsafe code found in {path.relative_to(ROOT)}", errors)

    sched_toml = (SCHED / "Cargo.toml").read_text(encoding="utf-8")
    deps_block = re.search(r"(?ms)^\[dependencies\]\s*(.*?)(?=^\[|\Z)", sched_toml)
    if not deps_block:
        fail("pakt-scheduler: missing [dependencies]", errors)
    else:
        deps = [
            line.split("=", 1)[0].strip()
            for line in deps_block.group(1).splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        if deps != ["pakt-spec"]:
            fail(f"pakt-scheduler: dependencies must be only pakt-spec, got {deps}", errors)

    engine_toml = (ENGINE / "Cargo.toml").read_text(encoding="utf-8")
    root_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    workspace_version_match = re.search(
        r'(?ms)^\[workspace\.package\]\s*.*?^version\s*=\s*"([^"]+)"', root_toml
    )
    if not workspace_version_match:
        fail("workspace: missing [workspace.package] version", errors)
    else:
        expected_pin = f'pakt-scheduler = {{ version = "={workspace_version_match.group(1)}"'
        if expected_pin not in engine_toml:
            fail("pakt-engine: pakt-scheduler must stay exact-version pinned to the workspace version", errors)
    if "tokio" in engine_toml.lower() or "tokio" in sched_toml.lower():
        fail("workspace crates must not introduce an async runtime dependency", errors)

    pipeline = (ENGINE / "src" / "pipeline.rs").read_text(encoding="utf-8")
    for name, expected in (
        ("DEFAULT_READ_THREADS", "1"),
        ("DEFAULT_WRITE_THREADS", "1"),
    ):
        if not re.search(rf"pub const {name}: usize = {expected};", pipeline):
            fail(f"pipeline.rs: {name} must stay {expected}", errors)

    stream = (ENGINE / "src" / "stream.rs").read_text(encoding="utf-8")
    for module in ("manifest", "read", "unlock", "verify"):
        if not re.search(rf"(?m)^mod {module};\s*$", stream):
            fail(f"stream.rs: missing `mod {module};`", errors)
        if not (ENGINE / "src" / "stream" / f"{module}.rs").is_file():
            fail(f"stream: missing submodule file {module}.rs", errors)

    if not (ENGINE / "src" / "resources.rs").is_file():
        fail("engine: missing resources.rs (single resource descriptor source)", errors)
    if not (ENGINE / "src" / "codec_policy.rs").is_file():
        fail("engine: missing codec_policy.rs (separated encode strategy)", errors)

    engine_lib = (ENGINE / "src" / "lib.rs").read_text(encoding="utf-8")
    if not re.search(r'#\[cfg\(feature = "async"\)\]\s*pub mod future;', engine_lib):
        fail("engine: future module must stay gated by feature = \"async\"", errors)
    if not re.search(r"(?m)^async\s*=\s*\[\s*\]\s*$", engine_toml):
        fail("engine: async feature must stay dependency-free (`async = []`)", errors)
    if not (ENGINE / "src" / "future.rs").is_file():
        fail("engine: missing future.rs (std-only async facade)", errors)

    if errors:
        print("architecture guard FAILED:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print("architecture guards OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())