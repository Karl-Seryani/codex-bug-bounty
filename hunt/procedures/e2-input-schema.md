---
name: e2-input-schema
description: Map observed input fields and request schemas for each entry point without treating parser guesses as facts.
phase: enum
---

# E2 — inputs and schemas

Input: one indexed asset/surface and its completed E1 endpoint or E5 artifact entry-point pass.
Use only program-owned test accounts and saved responses. This procedure maps inputs; it does
not try values intended to exploit them. Repeat it when a new endpoint or entry point appears.

1. Read every confirmed `endpoints` or `entrypoints` fact for this asset/surface. Collect observed
   forms, query strings, JSON bodies, GraphQL operations, gRPC descriptors, protocol files, and
   decompiled input handlers from their saved evidence. Record the exact path and field spelling.
   **Pass:** every recorded entry point has an inspected input source. **Block:** source evidence
   is missing or unreadable.

2. For a verified HTTP GET endpoint, a parameter scanner may supply candidates only if its
   target requests can be routed through Caido within the recorded rate. Preflight the exact
   target first; save the scanner command, exit code, and raw output. If its proxy route is
   unavailable, leave the scanner method blocked rather than sending direct traffic. Reissue a
   candidate with a harmless marker through Caido, then read the response and a same-endpoint
   control without the marker. A scanner name alone is a lead. Do not send guessed values to
   state-changing methods. **Pass:** an accepted field has saved request/response and control.
   **Block:** a scanner or control failure; no negative claim.

3. For local artifacts, use the observed parser, form, intent, IPC, CLI, or file reader code to
   identify field names and expected types. Mark static-only facts as `source_observed`; do not
   claim server acceptance without a request. For each entry point, ingest an `inputs` fact with
   its exact entry-point key, field names/types or `none_found: true`, and the saved evidence path.
   Pipe JSONL to `recon-ingest.py --type fact --source e2`. **Pass:** every entry point has a
   fact or an explicit negative from completed inspection. **Block:** an entry point was skipped.

4. Record `e2-input-schema` as complete with `--enum-pass-procedure`, asset, surface, and evidence
   path. A newly recorded endpoint or entry point later than this pass reopens E2 in the index.
   On failure, record `status: blocked` with the exact obstacle and preserve the raw output.
