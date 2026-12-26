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
SCHEDULER = ENGINE / "src" / "scheduler"
SCHEDULER_FILES = ("mod.rs", "limits.rs", "ordered.rs", "scoped.rs")


def fail(message: str, errors: list[str]) -> None:
    errors.append(message)


def main() -> int:
    errors: list[str] = []

    lib = ENGINE / "src" / "lib.rs"
    if not lib.is_file():
        fail("pakt-engine: missing src/lib.rs", errors)
    elif "#![forbid(unsafe_code)]" not in lib.read_text(encoding="utf-8"):
        fail("pakt-engine: lib.rs must keep #![forbid(unsafe_code)]", errors)
    for path in (ENGINE / "src").rglob("*.rs"):
        text = path.read_text(encoding="utf-8")
        if re.search(r"\bunsafe\s*\{", text) or re.search(r"\bunsafe\s+fn\b", text):
            fail(f"pakt-engine: unsafe code found in {path.relative_to(ROOT)}", errors)

    # The scheduler is an internal engine module, not a separately published crate.
    if (ROOT / "crates" / "pakt-scheduler").exists():
        fail("legacy crates/pakt-scheduler must stay removed (internal module only)", errors)
    root_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    if "pakt-scheduler" in root_toml:
        fail("workspace Cargo.toml must not reference pakt-scheduler", errors)
    engine_toml = (ENGINE / "Cargo.toml").read_text(encoding="utf-8")
    if "pakt-scheduler" in engine_toml:
        fail("pakt-engine: must not depend on the historical pakt-scheduler crate", errors)
    if not re.search(r"(?m)^mod scheduler;\s*$", lib.read_text(encoding="utf-8")):
        fail("lib.rs: missing private `mod scheduler;` declaration", errors)
    for filename in SCHEDULER_FILES:
        if not (SCHEDULER / filename).is_file():
            fail(f"engine: missing scheduler/{filename}", errors)
    scheduler_text = "\n".join(
        (SCHEDULER / filename).read_text(encoding="utf-8")
        for filename in SCHEDULER_FILES
        if (SCHEDULER / filename).is_file()
    )
    if re.search(
        r"\bcrate::(archive|codec|stream|layout|resources|schedule|tuning)\b",
        scheduler_text,
    ):
        fail("scheduler module must not depend on archive/codec/I/O engine internals", errors)
    if re.search(r"\bpakt_(crypto|filters|scheduler)\b", scheduler_text):
        fail("scheduler module may only use pakt-spec error types, not other workspace crates", errors)

    if "tokio" in engine_toml.lower():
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

    if not re.search(r'#\[cfg\(feature = "async"\)\]\s*pub mod future;', lib.read_text(encoding="utf-8")):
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