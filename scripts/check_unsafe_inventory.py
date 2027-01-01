#!/usr/bin/env python3
"""Fail closed if unsafe appears outside allowlist or inventory is missing/stale."""
from __future__ import annotations
import pathlib, re, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
ALLOWLIST = {
    "crates/aegis-common/src/win32.rs",
    "crates/aegis-common/src/win32_pipe.rs",
    "crates/aegis-common/src/win32_service.rs",
    "crates/aegis-common/src/win32_watch.rs",
}


def is_unsafe_code_line(line: str) -> bool:
    s = line.strip()
    if s.startswith("//") or s.startswith("///") or s.startswith("//!") or s.startswith("*"):
        return False
    if "unsafe_code" in s:
        # lint attributes like allow(unsafe_code) are not unsafe blocks
        return False
    return bool(re.search(r"\bunsafe\b", s))


def scan_rs_files(root: pathlib.Path) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for path in root.rglob("*.rs"):
        rel = path.relative_to(root).as_posix()
        if "/target/" in f"/{rel}/" or rel.startswith("fuzz/"):
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception as e:
            raise RuntimeError(f"failed to read {rel}: {e}") from e
        hits = [f"{rel}:{i+1}:{line.strip()}" for i, line in enumerate(lines) if is_unsafe_code_line(line)]
        if hits:
            found[rel] = hits
    return found


def collect_source_blob(root: pathlib.Path) -> str:
    parts = []
    for p in sorted(root.rglob("*.rs")):
        rel = p.relative_to(root).as_posix()
        if rel.startswith("fuzz/") or "/target/" in f"/{rel}/":
            continue
        parts.append(p.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(parts)


def check(root: pathlib.Path, inventory_text: str) -> list[str]:
    errors: list[str] = []
    try:
        found = scan_rs_files(root)
    except Exception as e:
        return [f"parse/scan error (fail closed): {e}"]
    for rel in sorted(found):
        if rel not in ALLOWLIST:
            errors.append(f"unsafe outside allowlist: {rel}")
    for rel in sorted(ALLOWLIST):
        if rel not in found:
            errors.append(f"allowlisted file has no unsafe code (stale allowlist?): {rel}")
        if rel not in inventory_text:
            errors.append(f"inventory missing allowlisted module: {rel}")

    # require key function names mentioned for M3 modules
    required = [
        ("create_pipe_server_instance", "fn create_pipe_server_instance"),
        ("pipe_client_identity", "fn pipe_client_identity"),
        ("sddl_dacl_has_unprivileged_allow_ace", "fn sddl_dacl_has_unprivileged_allow_ace"),
        ("DirWatcher::open", "fn open"),
        ("DirWatcher::poll", "fn poll"),
        ("parse_notify", "fn parse_notify"),
        ("ctrl_handler", "fn ctrl_handler"),
        ("run_service_dispatcher", "fn run_service_dispatcher"),
    ]
    source_blob = collect_source_blob(root)
    for name, source_token in required:
        if name not in inventory_text:
            errors.append(f"inventory missing required function/name: {name}")
        if source_token not in source_blob:
            errors.append(f"inventory names function not found in source: {name} (missing token {source_token})")
    return errors


def run_self_test() -> int:
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        (root / "crates/aegis-common/src").mkdir(parents=True)
        (root / "docs/development").mkdir(parents=True)
        (root / "crates/aegis-common/src/win32.rs").write_text("pub unsafe fn f() {}\n", encoding="utf-8")
        (root / "crates/aegis-common/src/win32_pipe.rs").write_text(
            "pub unsafe fn create_pipe_server_instance() {}\npub unsafe fn pipe_client_identity() {}\n",
            encoding="utf-8",
        )
        (root / "crates/aegis-common/src/win32_service.rs").write_text(
            "pub unsafe fn ctrl_handler() {}\npub unsafe fn run_service_dispatcher() {}\npub unsafe fn sddl_dacl_has_unprivileged_allow_ace() {}\n",
            encoding="utf-8",
        )
        (root / "crates/aegis-common/src/win32_watch.rs").write_text(
            "pub struct DirWatcher;\nimpl DirWatcher { pub unsafe fn open() {} pub unsafe fn poll() {} }\npub unsafe fn parse_notify() {}\n",
            encoding="utf-8",
        )
        good_inv = "\n".join([
            "crates/aegis-common/src/win32.rs",
            "crates/aegis-common/src/win32_pipe.rs",
            "crates/aegis-common/src/win32_service.rs",
            "crates/aegis-common/src/win32_watch.rs",
            "create_pipe_server_instance",
            "pipe_client_identity",
            "sddl_dacl_has_unprivileged_allow_ace",
            "DirWatcher::open",
            "DirWatcher::poll",
            "parse_notify",
            "ctrl_handler",
            "run_service_dispatcher",
        ])
        (root / "docs/development/unsafe-inventory.md").write_text(good_inv, encoding="utf-8")

        # case 1: missing inventory entry for required function
        bad_missing = good_inv.replace("parse_notify", "")
        errs = check(root, bad_missing)
        if not any("inventory missing required function/name: parse_notify" in e for e in errs):
            print(f"self-test failed: missing inventory entry not detected: {errs}")
            return 1

        # case 2: inventory names function that no longer exists (source token missing)
        (root / "crates/aegis-common/src/win32_watch.rs").write_text(
            "pub struct DirWatcher;\nimpl DirWatcher { pub unsafe fn open() {} pub unsafe fn poll() {} }\n",
            encoding="utf-8",
        )
        errs2 = check(root, good_inv)
        if not any("inventory names function not found in source: parse_notify" in e for e in errs2):
            print(f"self-test failed: stale function name not detected: {errs2}")
            return 1

        # case 3: unsafe outside allowlist
        (root / "crates/aegis-common/src/evil.rs").write_text("pub unsafe fn boom() {}\n", encoding="utf-8")
        # restore watch file so only outside-allowlist triggers
        (root / "crates/aegis-common/src/win32_watch.rs").write_text(
            "pub struct DirWatcher;\nimpl DirWatcher { pub unsafe fn open() {} pub unsafe fn poll() {} }\npub unsafe fn parse_notify() {}\n",
            encoding="utf-8",
        )
        errs3 = check(root, good_inv)
        if not any("unsafe outside allowlist" in e for e in errs3):
            print(f"self-test failed: outside-allowlist unsafe not detected: {errs3}")
            return 1

        print("self-test: OK")
        return 0


def main() -> int:
    args = sys.argv[1:]
    if args == ["--self-test"]:
        try:
            return run_self_test()
        except Exception as e:
            print(f"self-test error (fail closed): {e}", file=sys.stderr)
            return 2
    if args:
        print(f"unknown args: {args}", file=sys.stderr)
        return 2
    inv_path = ROOT / "docs/development/unsafe-inventory.md"
    try:
        inv = inv_path.read_text(encoding="utf-8", errors="replace")
    except Exception as e:
        print(f"failed to read inventory: {e}", file=sys.stderr)
        return 2
    try:
        errs = check(ROOT, inv)
    except Exception as e:
        print(f"check failed to parse/run (fail closed): {e}", file=sys.stderr)
        return 2
    if errs:
        print("unsafe inventory check failed:")
        for e in errs:
            print(f" - {e}")
        return 1
    print("unsafe inventory check: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
