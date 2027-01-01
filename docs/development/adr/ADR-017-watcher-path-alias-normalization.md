# ADR-017: Watcher path alias normalization (trailing dot/space)

## Status
Accepted (M3 slice 1 hardening)

## Context
Windows Win32 path parsing strips trailing dots/spaces from non-verbatim path components and resolves some aliases. Watcher deny guards must not become a bypass and must not exempt attacker-controlled directories.

Two directions:
- (a) **User-supplied / config root spellings**: a trailing dot/space on a non-verbatim component (e.g. `C:\ProgramData\Aegis.`) aliases the real directory under Win32 rules. If accepted literally, guard setup can miss the real root.
- (b) **Watcher event paths (real on-disk names)**: a directory literally named `Aegis.` can exist when created via a verbatim `\\?\` path. If we normalize by stripping dots/spaces, we would treat it as the data dir and exclude it from scanning (scan exemption).

## Decision
- **Config/root spellings (a):** roots are canonicalized once at host startup (`host::watcher_denied_prefixes`). Canonicalization resolves Win32 aliases; unresolved data_dir fails closed (service enters safe mode / refuses watcher start). No raw user-spelled root is trusted without canonicalization.
- **Watcher event paths (b):** deny matching uses `aegis_quarantine::path_is_within` lexical+canonical comparison **without stripping trailing dots/spaces** from components. A literal name like `Aegis.` / `Aegis ` is treated as a different path component and is **not excluded** by the deny guard. This may cause extra scan/noise if an alias spelling is observed, but must not exempt a real differently-named directory from scanning.
- **Event-derived file open (slice 2 wiring requirement):** when watcher is wired to scanner, open event-derived paths in verbatim form (`\\?\`) or by file identity and verify the opened handle's final path matches the event path before scanning. This prevents Win32 normalization from opening a different file than named.

## Consequences
- Slight availability/noise risk: an event path that is only a Win32 alias spelling of a denied root may not be denied lexically (but canonicalized comparison may catch it when path exists). This is preferred over scan exemption.
- M2 `normalized_components` / `is_protected` behavior is unchanged.
