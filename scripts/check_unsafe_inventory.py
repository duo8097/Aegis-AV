#!/usr/bin/env python3
"""Fail if unsafe appears outside allowlisted modules or allowlisted files are missing from inventory."""
from __future__ import annotations
import pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
ALLOWLIST = {
    "crates/aegis-common/src/win32.rs",
    "crates/aegis-common/src/win32_pipe.rs",
    "crates/aegis-common/src/win32_service.rs",
    "crates/aegis-common/src/win32_watch.rs",
}
# files that may mention unsafe in comments/docs but contain no unsafe blocks
IGNORE = set()

def is_unsafe_code_line(line: str) -> bool:
    s = line.strip()
    if s.startswith("//") or s.startswith("///") or s.startswith("//!") or s.startswith("*"):
        return False
    if "unsafe_code" in s:
        # lint attributes/comments like allow(unsafe_code) are not unsafe blocks
        return False
    # actual unsafe usage: unsafe fn/impl/trait/extern/block or unsafe { ... }
    return bool(re.search(r"\bunsafe\b", s))

def main() -> int:
    offenders = []
    for path in ROOT.rglob("*.rs"):
        rel = path.relative_to(ROOT).as_posix()
        if "target/" in rel or "fuzz/" in rel:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        has = any(is_unsafe_code_line(l) for l in text.splitlines())
        if has and rel not in ALLOWLIST:
            offenders.append(rel)
        if (not has) and rel in ALLOWLIST:
            # allowlisted file should actually contain unsafe; otherwise stale allowlist
            offenders.append(f"ALLOWLIST_BUT_NO_UNSAFE:{rel}")
    if offenders:
        print("unsafe inventory check failed:")
        for o in offenders:
            print(f" - {o}")
        return 1

    inv = (ROOT / "docs/development/unsafe-inventory.md").read_text(encoding="utf-8", errors="replace")
    missing = [a for a in sorted(ALLOWLIST) if a not in inv]
    if missing:
        print("unsafe inventory missing allowlisted module entries:")
        for m in missing:
            print(f" - {m}")
        return 1
    print("unsafe inventory check: OK")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
