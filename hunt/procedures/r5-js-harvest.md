---
name: r5-js-harvest
description: Harvest JavaScript bundles from verified web responses and record endpoints and secret leads with evidence.
phase: recon
---

# R5 — JavaScript harvest

Input: program slug, one scope-verified web host, its R4 response rows, and a director-reviewed
list of bundle URLs. A third-party script URL is a research lead until attribution is checked; it
is never silently added as a program asset. Run from the repo root with `set -o pipefail`.

1. Check the official listed target or other recorded ownership basis and R4's saved response path and SHA-256. Run
   `python3 workflow/tools/recon-js-links.py --response "$RESPONSE" --base-url "$PAGE_URL"
   --sha256 "$SHA256" > "$P/recon/raw/js-candidates.txt"`. It extracts `<script src>` from the
   observed response and resolves relative URLs. The director checks each candidate against the
   policy, exclusions, and ownership evidence, then writes `recon/raw/verified-bundles.txt`.
   **Pass:** every candidate has a disposition and the list is reviewed. **Block:** response is
   missing, hash differs, or ownership is unclear.

2. Run `python3 workflow/tools/recon-ingest.py --program "$PROGRAM" --check-target "$BUNDLE_URL"` before each active
   fetch. Fetch each verified bundle with `curl --proxy http://127.0.0.1:8080 --insecure --max-time 20 --silent --show-error --dump-header
   <headers-file> --output <body-file> --write-out '%{http_code}' "$BUNDLE_URL"`; omit `--location`
   so redirects are not followed. Save headers, status, and body under `recon/raw/js/`, keyed by
   a SHA-256 of its URL. Check the returned HTTP status and nonempty
   body before parsing. A redirect to an unverified host is a lead, not a fetch instruction.
   **Pass:** a bundle body and its source URL/status are recorded. **Block:** network or response
   failure; preserve the exact curl error. If no bundle exists in a successful page, write a
   `js/none_found` fact with that response's evidence path.

3. Run `jsluice urls <bundle-file>` on every saved body and preserve its JSONL under
   `recon/raw/js/`. A controlled local run returned `url`, `type`, `method`, and `filename` fields;
   it emitted duplicate paths, so deduplicate by the fact id in the ingest command. Convert each
   observed URL to a fact with `area: "js"`, `key: "endpoint"`, `value` as the extracted URL,
   `asset` as the verified host, `surface` as the R4 surface, and `evidence` as the bundle path.
   Pipe the JSONL through `recon-ingest.py --type fact --source jsluice`. **Pass:** every emitted URL is either stored or
   counted as a duplicate. **Block:** parser error or malformed JSONL.

4. Run `jsluice secrets <bundle-file>` and `trufflehog --no-verification --json filesystem
   <bundle-directory>`; save their raw outputs under `recon/raw/`. A scanner hit is only a lead.
   Record detector, file path, and location without copying another person's secret value into
   a committed file. **Pass:** both commands completed and each hit has a lead or a documented
   dismissal. **Block:** scanner failure; do not call an empty result proof that no secrets exist.

5. Record the R5 pass with the exact number of newly attributed hosts revealed by the bundles.
   Any such host returns to R0 ownership and then R1 for that host. An endpoint fact may move the
   asset to enum; it is never itself a vulnerability finding.

   Use `python3 workflow/tools/recon-ingest.py --program "$PROGRAM" --pass-procedure
   r5-js-harvest --target "$HOST" --status complete --new-assets "$ADDED"`.
