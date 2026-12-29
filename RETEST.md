# 2026-12-28 post-audit release candidate (private handoff)

**Not published.** Original 2026-12-27 ZIP SHA-256:
`d1d785c8129b5570da8a572eb67c5cbb93869e78cb234d63ae4668b1da69d181`.
Independent review ZIP SHA-256:
`1fc2994bce9582acdc180e3fae83c517739e04271f46f404acc2b4df0a005298`.

The revised source was extracted from the original, not from a modified review copy.
No archived STEP, archived JSON, manifest, reproduction script, or original baseline test was edited.
The independent 50-case test file was run unmodified with STEP_AUDIT_STRICT=1.

## Results

| Check | Result |
|---|---|
| Linux Python 3.12.16 | original 27/27 + new 12/12; independent strict 50/50 |
| Linux Python 3.13.5 | original 27/27 + new 12/12; independent strict 50/50 |
| Archived evidence | all 38 original manifest digests unchanged; 24/24 CLI byte-for-byte stdout matches and correct exits |
| Git CRLF simulation | temporary local Git repository checkout with core.autocrlf=true: all 38 digests preserved, 39/39 tests passed |
| 6,809-byte ASCII sample, 240 MiB RLIMIT_AS | exit 0, 577-byte JSON; no MemoryError |
| 72,621-byte long-context sample, 320 MiB cap | exit 1, 19,589-byte JSON (previously 6,572,989 bytes) |
| 2,104,237-byte long-context sample, 320 MiB cap | exit 1, 19,991-byte JSON; no MemoryError |
| Real size boundary | 268,435,456 bytes exit 0; 268,435,457 bytes exit 2 |

The input is read in 64 KiB chunks into a bounded buffer; lexical normalization can still require an additional buffer. Not a constant-memory parser. UTF-8 validation is incremental and report offsets always refer to original bytes. The 128-byte context limit omits overlength fields rather than leaking/truncating text.

The malformed cross-line comment now consistently preserves 2;1 and exit 1 (LF, CRLF, CR). URI/anchor and quoted literal text is not interpreted as entity context. Added header/section marker regressions, including missing separators, misordered header and DATA, legal marker whitespace, and print controls. This remains a conservative raw-byte profile checker; not complete Part 21 syntax validation, and it cannot detect native ASCII label truncation.

## Independent release gate

Run in a freshly extracted candidate root:

```sh
python -B -m unittest discover -s tests -v
# In Linux, with the original independent test_adversarial.py copied to e.g. /tmp/independent:
PYTHONPATH="$PWD" STEP_AUDIT_STRICT=1 python -B -m unittest discover -s /tmp/independent -v
```

Grok/Codex/Antigravity should repeat the independent tests, including additional malformed header/URI cases. Python 3.10 and native Windows were not available for this post-fix check. The six proposed hosted CI jobs have not run; the Windows address-space smoke test is Linux-only and skipped on Windows. Do not infer native Windows FreeCAD reproduction or upstream correction. Retain the NO-GO hold until independent post-fix acceptance and the hosted matrix are verified.
