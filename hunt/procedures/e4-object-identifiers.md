---
name: e4-object-identifiers
description: Director-only mapping of object identifier formats and ownership using test-owned objects.
phase: enum
---

# E4 — object identifiers (director only)

The director performs this procedure after E1/E5 and E3. Input: one asset/surface, observed
operations, and the operator's test accounts. This is mapping, not an authorization bypass test. Only use
objects owned by test accounts and the minimum response needed to establish their format.

1. Inspect each observed operation for path, query, body, GraphQL, gRPC, intent, or file fields
   that identify an object. Record the exact field name and operation with source evidence. If
   no object-scoped operation exists after all entry points are inspected, ingest an
   `objects/none_found` fact with evidence. **Pass:** every observed entry point was checked.
   **Block:** an entry point or schema cannot be read.

2. For each identifier field, obtain a test-owned object through normal program behaviour. Save
   the creation or listing response and a read of the same object. Record its observed format
   (for example UUID, integer, opaque string), where it appears, which test role owns it, and
   whether the field is client supplied. Do not infer the format from a sample in documentation.
   **Pass:** an actual request/response proves the example and owner. **Block:** no test-owned
   object can be obtained; do not substitute another user's object.

3. Ingest `objects` facts with `asset`, `surface`, key as operation plus field, value containing
   format and test-owner role, and `evidence` pointing to the saved pair. Pipe JSONL through
   `recon-ingest.py --type fact --source e4`. A suspected access-control weakness is only a lead
   for the director's later hypothesis gate. **Pass:** every object identifier has a fact or an
   explicit negative. **Block:** ingest failure or ambiguous ownership.

4. Record `e4-object-identifiers` complete with `--enum-pass-procedure`, asset, surface, and
   evidence path. A later new entry point reopens E4. On any failure, record a blocked pass with
   the exact obstacle and preserve the raw output.
