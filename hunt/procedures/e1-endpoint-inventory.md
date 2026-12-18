---
name: e1-endpoint-inventory
description: Confirm web and API endpoints from observed responses and program documentation, retaining requests and responses.
phase: enum
---

# E1 — endpoint inventory

Input: one indexed `web` or `api` asset, its R4/R5 observations, the program's recorded request
rate, and the current `exclusions.md`. Work from the repo root. This procedure inventories
endpoints; it does not test whether authorization is enforced. An endpoint mentioned in a script,
documentation, or scanner output is a candidate until a request is run and read.

1. Check `applicability.md`, the official listed target or other ownership basis, and the R4 response path and SHA-256.
   Gather candidates from recorded HTTP URLs, R5 `js/endpoint` facts, and official API documents
   saved under `enum/raw/`. Preserve each source path. **Pass:** each candidate has an exact source
   and URL. **Block:** the starting evidence is missing or its response hash differs.

2. For every candidate host, run `python3 workflow/tools/recon-ingest.py --program "$PROGRAM"
   --check-target "$URL"` and compare the resolved IPs with the policy exclusions. Do not follow
   redirects. Choose a positive interval of at least `1 / RATE` seconds between requests. Save
   the exact request, response headers, body, status, and URL under `enum/raw/endpoints/`. Use a
   safe read method such as GET or HEAD. For a GET, use `curl --proxy http://127.0.0.1:8080 --insecure --silent --show-error --max-time 20
   --trace-ascii "$TRACE" --dump-header "$HEADERS" --output "$BODY" --write-out '%{http_code}'
   "$URL"`, then read the trace, status, headers, and body. A method advertised by documentation but not run remains
   a lead. **Pass:** every confirmed endpoint has a read response, including 401 or 403. **Block:**
   ownership, exclusion, DNS, rate, or request failure; record the exact error and stop under the
   three-attempt rule.

3. Run one random nonexistent path on the same verified host as a control before interpreting an
   otherwise unlinked 200 or a soft 404 as an endpoint. Compare status, headers, and body. A
   control that behaves the same leaves the candidate unconfirmed. Save both responses. **Pass:**
   each claimed endpoint differs from the control or was explicitly linked by observed evidence.
   **Block:** no clean control for an inferred endpoint.

4. Ingest a fact for each confirmed URL and observed method: `asset` is the indexed asset
   identifier, `surface` is `web` or `api`, `area` is `endpoints`, `key` names the method and URL,
   `value` is the observed status and URL, and `evidence` names the saved request/response. Use
   `python3 workflow/tools/recon-ingest.py --program "$PROGRAM" --type fact --source e1` with
   JSONL input. A new hostname goes back to R0 attribution; it is not automatically requested.
   **Pass:** ingest counts account for every confirmed observation. **Block:** an ingest error.

5. If all eligible sources and controls completed but no endpoint was confirmed, ingest one
   `endpoints/none_found` fact with the raw evidence path. Record a completed pass:

   ```sh
   python3 workflow/tools/recon-ingest.py --program "$PROGRAM" \
     --enum-pass-procedure e1-endpoint-inventory --target "$ASSET" \
     --surface "$SURFACE" --status complete --evidence "$EVIDENCE"
   ```

   **Pass:** the fact and pass are present. **Block:** a failed source or control is recorded with
   `--status blocked --blocker "$EXACT_ERROR"` and the evidence path, never as `none_found`.
