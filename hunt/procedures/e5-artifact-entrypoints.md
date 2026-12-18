---
name: e5-artifact-entrypoints
description: Inventory entry points in acquired mobile, desktop, firmware, on-prem, or source artifacts with version and hash evidence.
phase: enum
---

# E5 — artifact entry points

Input: one indexed `mobile-android`, `mobile-ios`, `desktop`, `firmware`, `on-prem`, or `source`
asset and its locally acquired artifact or source tree. This is offline analysis. A string match
is a candidate; an entry point fact requires a parsed manifest, descriptor, route declaration,
or inspected handler. E2, E3, and E4 map inputs, auth, and objects after this pass.

1. Read `applicability.md` and `artifacts/MANIFEST.md`. Check that the file or tree exists and
   that its version and SHA-256 match the manifest. Run `file "$ARTIFACT"` and
   `shasum -a 256 "$ARTIFACT"` for a file; for a source tree, record the checked-out revision
   and hash its manifest or archive. Save command and output under
   `enum/raw/artifacts/`. **Pass:** the exact build is identified. **Block:** artifact missing,
   unsupported, or hash mismatch; do not analyze a different build as a substitute.

2. Use a parser suited to the observed type. For Android, run `apktool` for manifest/resources
   and `jadx` for handlers, then inspect exported components, deep links, IPC and network route
   declarations. For source, inspect route, CLI, IPC, message, and file-handler declarations in
   the checked-out revision. For iOS, desktop, firmware, or on-prem artifacts, first inspect
   format and available manifests or descriptors; use an installed parser only after its output
   is verified. Save unedited tool output and exit codes. **Pass:** every parser required for
   this artifact completed and its entry-point declarations were read. **Block:** no trustworthy
   parser or any required parser error. Successful partial output may support individual facts,
   but not a complete E5 pass or a `none_found` claim.

3. For each observed entry point, ingest a fact with `area: "entrypoints"`, `asset`, `surface`,
   a key naming component or operation, value naming type and location, and an exact evidence
   path. Pipe JSONL through `recon-ingest.py --type fact --source e5`. If a complete parse found
   none, ingest `entrypoints/none_found` with the parser output path. A hostname discovered in an
   artifact returns to R0 for attribution before active testing. **Pass:** ingest counts match
   the observed declarations. **Block:** attribution or ingest failure.

4. Record `e5-artifact-entrypoints` complete with `--enum-pass-procedure`, asset, surface, and
   evidence path. A different build version is a new pass and must be reconciled with the index.
   On failure, record `status: blocked` with the exact error; no negative fact is allowed.
