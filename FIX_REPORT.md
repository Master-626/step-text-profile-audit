# STEP Text Profile Audit fixes · 2026-12-29

All four RC2 failures reproduced and now pass. Split comments preserve `2;1`, 46 raw non-ASCII bytes and exit 1 for all 33 ASCII controls. Both label cases report `string` for `#7=PRODUCT` without exposing embedded text. PAGE apostrophes in descriptions preserve `4;1` and exit 0.

The lexer skips controls for syntax and consumes escapes left to right. Hashes, locations, counts and UTF-8 checks use original bytes. Added checks for header order, section boundaries and named DATA parameters. Buffering as bytes prevents stray stderr diagnostics on allocation failure.

## Local results

Linux CPython 3.10.22, 3.12.16 and 3.13.5 gave identical results against the fixed copy.

| Suite | Default | `STEP_AUDIT_STRICT=1` |
|---|---|---|
| Original tests, unchanged, run separately | 39 passed | 39 passed |
| Package with 15 new regressions | 54 passed | 54 passed |
| Dec 28 independent | 40 passed, 10 unexpected successes, exit 1 | 50 passed |
| Dec 29 independent | 46 passed, 4 unexpected successes, 2 skipped, exit 1 | 50 passed, 2 skipped |

Both unmodified independent suites exited 1 by default solely because expected failures now pass. Only a fixture import changed in existing package tests to support discovery with `-t .`.

All 40 evidence files match RC2. All 38 checksums and 24 byte-for-byte CLI replays with exit codes verified. Under a 240 MiB cap, 128 and 256 MiB returned clean `MemoryError` JSON. Uncapped, 256 MiB exited 0 and one byte more exited 2.

## Verification limits

The Dec 29 suite ran without Git to prevent `git init`. Manual CRLF simulation passed 54/54. The ZIP comparison skipped here and passed separately on a copy of the original RC2 tree. Actual Git checkout, hosted CI, native Windows and fresh FreeCAD runs remain unverified.
