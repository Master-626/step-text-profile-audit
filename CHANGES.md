# New package only — 2026-12-27
- New dependency-free raw STEP byte/header profile checker, with bounded redacted JSON and exit codes.
- Six independent FreeCAD-generated synthetic native/derived cases, two native runs, labels and shape measurements, and per-profile reports. Two label defects with otherwise valid solids; checker intentionally exposes but does not catch the ASCII quote truncation.
- 27 tests (including 100 deterministic byte-count comparisons and actual CLI calls), locally passing on Linux Python 3.12.16 and 3.13.5. Proposed six-job GitHub Actions matrix unrun.
- No old GitHub repositories touched. No upstream patch. No third-party CAD files included.

## 2026-12-28 — release candidate after independent NO-GO review

- Normalize physical CR/LF only for lexing; map logical token boundaries back to raw bytes. Recognize split comments, keywords, apostrophe strings and opaque angle-bracket URI/anchor tokens. Restrict FILE_DESCRIPTION to the ordered, terminated header. Bound simple DATA entity identifiers/types to 128 bytes per field.
- Read the CLI input in 64 KiB chunks into a capped buffer; verify UTF-8 incrementally; count LF offsets monotonically; handle allocation failure as exit 2. In summary mode suppress UTF-8 error offsets. This is not a constant-memory parser.
- Preserve evidence through Git with `evidence/** -text`. CI's unittest discovery now verifies both native runs, all 38 SHA-256 entries and all 24 CLI JSON reports. Archived evidence bytes are unchanged.
- Added 12 release-regression cases, including Linux-only constrained-memory smoke test. Original 27 tests and separate independent 50-case strict suite pass on Linux 3.12 and 3.13. Hosted Windows/Ubuntu CI and independent post-fix acceptance remain pending.
