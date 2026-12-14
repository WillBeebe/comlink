#!/usr/bin/env python3
"""Documentation link integrity and binary/tool parity checker for Comlink."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXCLUDED_PARTS = {".git", "node_modules", "third_party", "_build", "deps", "dist"}
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")


def iter_markdown_files() -> list[Path]:
    out: list[Path] = []
    for p in ROOT.rglob("*.md"):
        if set(p.relative_to(ROOT).parts) & EXCLUDED_PARTS:
            continue
        out.append(p)
    return sorted(out)


def check_links(mds: list[Path]) -> list[str]:
    errors: list[str] = []
    for f in mds:
        rel_src = f.relative_to(ROOT).as_posix()
        for line_no, line in enumerate(f.read_text(errors="ignore").splitlines(), 1):
            for m in LINK_RE.finditer(line):
                raw_target = m.group(1).strip()
                target = raw_target.split("#", 1)[0].strip()
                if not target or target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (f.parent / target).resolve()
                if resolved.is_relative_to(ROOT) and not resolved.exists():
                    errors.append(f"broken link: {rel_src}:{line_no} -> {raw_target}")
    return errors


def check_scratch_paths(mds: list[Path]) -> list[str]:
    errors: list[str] = []
    for f in mds:
        rel = f.relative_to(ROOT).as_posix()
        for line_no, line in enumerate(f.read_text(errors="ignore").splitlines(), 1):
            if "/private/tmp/" in line or "file://" in line:
                errors.append(f"non-portable path: {rel}:{line_no}")
    return errors


def check_binaries() -> list[str]:
    arch = ROOT / "docs/ARCHITECTURE.md"
    if not arch.exists():
        return ["missing docs/ARCHITECTURE.md"]
    text = arch.read_text(errors="ignore")
    bins = {p.name for p in (ROOT / "cmd").iterdir() if p.is_dir() and not p.name.startswith(".")}
    if (ROOT / "exchange" / "mix.exs").exists():
        bins.add("comlink_switch")
    return [f"undocumented binary in docs/ARCHITECTURE.md: {b}" for b in sorted(bins) if b not in text]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict", action="store_true", help="Fail on any link, scratch path, or binary parity error")
    args = parser.parse_args()

    mds = iter_markdown_files()
    errs = check_links(mds) + check_scratch_paths(mds) + check_binaries()
    print(f"Checked {len(mds)} markdown files; issues={len(errs)}")
    for err in errs[:50]:
        print(f"  - {err}")
    return 1 if (errs and args.strict) else 0


if __name__ == "__main__":
    raise SystemExit(main())
