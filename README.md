> **Beta Notice (v0.1.0-beta.1):** This release is a public beta. Text-profile parsing and audit rules have been verified against the bundled fixture suite (54 tests / 288 subtests), while broader real-world CAD STEP exports are still being evaluated.

# STEP Text Profile Audit

**Read-only preflight for multilingual STEP handoffs.** Catch raw non-ASCII bytes inconsistent with a declared legacy Part 21 text profile, and flag byte streams that do not decode as UTF-8. An otherwise valid solid can still carry a damaged product name.

The checker requires Python 3.10+ and runs offline with the standard library. Local tests cover Linux with Python 3.10, 3.12 and 3.13. The native reproduction is separate and requires FreeCAD.

## Why this exists

FreeCAD issue [#33914](https://github.com/FreeCAD/FreeCAD/issues/33914) describes compatibility problems for raw multilingual STEP strings. The underlying [OCCT PR #1742](https://github.com/Open-Cascade-SAS/OCCT/pull/1742) proposes matching the header to UTF-8 output, adding an escaped-string mode, and correcting wrapping/reader behavior. The PR was **open** when checked on 2026-12-27. That is upstream work by its contributors, not a fix implemented here. The issue reporter tested newer OCCT 8.0.1; this package independently reproduces related behavior on an available older native FreeCAD 1.0.0 / OCCT 7.8.1 build, not on 8.0.1, SolidWorks, CATIA, or a patched version.

ISO 10303-21:2016 permits UTF-8. The *encoding implementation level* is not the application protocol (AP214/AP242). The 2016 levels `4;1`, `4;2`, and `4;3` support the modern encoding; compatibility with pre-2016 syntax can use escaped text (`\X2\...\X0\`, `\X4\...\X0\`). We do **not** assert that Unicode in every AP214 file is invalid. The optional ASCII-only receiving-tool profile is deliberately stricter. See [ISO edition summary](https://www.iso.org/standard/63141.html), [Part 21 clauses 5.2, 6.4.3, 8.2.2](https://www.steptools.com/stds/step/IS_final_p21e3.html), and [Library of Congress format description](https://www.loc.gov/preservation/digital/formats/fdd/fdd000448.shtml).

## Run

```sh
python step_text_audit.py evidence/native-run-1/native-unicode.stp
python step_text_audit.py evidence/native-run-1/derived-modern-header.stp
python step_text_audit.py evidence/native-run-1/derived-modern-header.stp --profile legacy-ascii
python -m unittest discover -s tests -v
```

The default `declared` profile recognizes the legacy levels `1`, `2`, `3`, `1;1`, `2;1`, `3;1`, `3;2`, and modern `4;1`, `4;2`, `4;3`. For other/missing levels the result is inconclusive. Use `--profile legacy-ascii` for a receiver that requires ASCII bytes even if a file declares modern encoding. A successful return is limited to the raw-byte check.

- **0:** no raw-byte profile mismatch found, basic marker/header check completed and strict UTF-8 decoding succeeded. This **does not** validate geometry, labels, EXPRESS entities, or compatibility with a particular CAD product.
- **1:** raw non-ASCII bytes found under an ASCII-only profile, strict UTF-8 decoding succeeded.
- **2:** inconclusive (e.g., unrecognized implementation level, broken quoted token, invalid UTF-8, file unreadable or above the 256 MiB input limit). Investigate before relying on the exchange. An older non-UTF-8 codepage is not automatically diagnosed as corruption.

### Reading the report

The JSON report includes SHA-256, raw non-ASCII byte and span counts, the number of strings containing raw non-ASCII bytes, findings and errors. Hashes, counts, UTF-8 validation and locations use the original bytes. Offsets start at zero. Lines and byte columns start at one, with LF delimiting lines.

Findings omit file names and literal string values. Simple DATA entity IDs and types are limited to 128 ASCII bytes each. Uncertain or overlong fields are null. The default limit is 100 findings, with no fixed limit on JSON bytes. Use `--max-findings 0` to omit locations, including UTF-8 error offsets. Review structural details before sharing reports.

### Scope of the scan

The lexer ignores ASCII controls `0x00–0x1F` and `0x7F` even inside keywords and comment delimiters. Space is the only whitespace separator. Comments do not nest. The lexer skips quoted and angle-bracketed content when looking for declarations and entities. In strings it recognizes doubled apostrophes, doubled backslashes and the character following `\S\` (PAGE), including an apostrophe.

The scanner checks section order and requires one recognized `FILE_DESCRIPTION` in a terminated header. It checks the relative order of `FILE_DESCRIPTION`, `FILE_NAME` and `FILE_SCHEMA` when present. The latter two records are optional for this check. It accepts plain DATA markers and named DATA markers with a string and a nonempty list of schema strings. It tolerates a redundant `ENDSEC` within DATA before a simple entity if a closing `ENDSEC` follows. Full header and section contents, complex entity syntax and escape semantics remain outside the check.

The read-only CLI buffers the input in 64 KiB chunks up to 256 MiB. It checks UTF-8 incrementally and can allocate a second buffer to remove controls. File and resource errors return a short JSON report with status, exit code and errors.

## Independent native evidence

Reproduction uses a synthetic 10 × 20 × 30 mm box, exported by FreeCAD's native `Import.export` with AP214 preference. Imported each sample into a fresh FreeCAD document; recorded `Label`, `Shape.isValid()`, count of solids and volume. Repeated with a fresh output directory. Results are identical across two native runs; raw file hashes can differ with the exported timestamp. All six cases imported a valid single solid with volume 6000 mm³, but two imported labels changed. Same volume and valid shape **do not establish geometric equality**.

| Input | Declared level | Raw bytes | Default exit | ASCII profile exit | Exact label after native import |
|---|---|---:|---:|---:|---|
| Native short Chinese/Japanese/Korean/Greek label | `2;1` | 46 | 1 | 1 | Yes |
| Native ASCII label | `2;1` | 0 | 0 | 0 | Yes |
| Derived escaped short-label control | `2;1` | 0 | 0 | 0 | Yes |
| Derived modern-header short-label control | `4;1` | 46 | 0 | 1 | Yes |
| Native long Chinese label | `2;1` | 240 | 2 | 2 | **No** (UTF-8 byte sequence split by line wrapping) |
| Native ASCII `Part 'A', rev 2` label | `2;1` | 0 | 0 | 0 | **No** (import truncated to `Part 'A'`) |

The last case deliberately shows the limitation: a simple ASCII profile check cannot detect loss of punctuation/order or labels already changed in the exporter. Use an independent source/receiver label comparison and CAD validation for consequential handoffs. The two derived controls are intentionally generated by changing only known strings/header in a **synthetic sample**; they are not claimed to be native outputs of a patched CAD version, safe general-purpose STEP repairs, or evidence of commercial CAD compatibility.

### Reproduce native cases

Run the source script in an isolated FreeCAD-capable Python environment; it only creates synthetic box documents and output files. It sets the STEP schema in the running FreeCAD session. Use a temporary profile/home and do not run it inside your working CAD session. Example for the tested Debian-style installed module path (adapt for your installation):

```sh
mkdir -p .repro-home .repro-cache
PYTHONPATH=/usr/lib/freecad/lib LD_LIBRARY_PATH=/usr/lib/freecad/lib \
  HOME="$PWD/.repro-home" XDG_CACHE_HOME="$PWD/.repro-cache" \
  /usr/bin/python3 evidence/reproduce_freecad.py evidence/generated
```

`evidence/native-run-1/` and `evidence/native-run-2/` contain complete source-generated STEP witnesses, native label/shape summaries, and JSON reports. `evidence/SHA256SUMS` fingerprints the archived evidence. Unit tests verify the exact 38-file manifest and SHA-256 digests, both native summaries, and all 24 archived CLI reports with matching exit codes and byte-identical JSON (only Windows stdout line endings are normalized). They replay these exact files, not FreeCAD itself. Git attributes preserve evidence bytes on checkout. `evidence/reproduce_freecad.py` is not included in the dependency-free test matrix. The GitHub Actions matrix succeeded in all 6 jobs on commit [`3682169`](https://github.com/Master-626/step-text-profile-audit/commit/36821695806e2d11f2ef0822f5ae04fd5bb734d1) ([run](https://github.com/Master-626/step-text-profile-audit/actions/runs/52477197250); Linux-only address-space tests were skipped on Windows); Windows native FreeCAD reproduction is also unverified.

## Alternatives / intended use

[NIST STEP File Analyzer and Viewer](https://www.nist.gov/services-resources/software/step-file-analyzer-and-viewer) already offers much broader syntax, PMI and validation-property analysis; use it or a CAD receiver for full checks. This small offline CLI is intentionally only a deterministic early check for raw byte/header compatibility in multilingual transfer pipelines and a replayable regression witness. It is not a CAD conformance certification, geometry validator, a general STEP converter, or a replacement for upstream fixes.

License: MIT for this independent tool and synthetic evidence.
