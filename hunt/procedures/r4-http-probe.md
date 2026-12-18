---
name: r4-http-probe
description: Probe a verified HTTP target at the program rate, store every status and raw response, and index its hash.
phase: recon
---

# R4 — HTTP probe

Input: program slug, one scope-verified host, scheme and port from R3, and the director's
numeric request rate. Build the exact URL from those inputs. Do not follow redirects to another
host during this procedure. Run from the repo root with `set -o pipefail`.

1. Confirm the official listed target or other recorded ownership basis. Run
   `python3 workflow/tools/recon-ingest.py --program "$PROGRAM" --check-target "$URL"` and save
   its resolved IPs. **Pass:** exit 0. **Block:** attribution, exclusion, or DNS check failed.

2. Run `httpx -u "$URL" -j -sc -title -td -ip -sr -srd "$P/recon/raw" -rl
   "$RATE" -t 1 -retries 0 -nfs -http-proxy http://127.0.0.1:8080` and save stdout as
   `recon/raw/httpx-<target>.jsonl`. Do not use `-favicon`: it makes extra same-host requests
   outside the measured-URL pacing and can exceed a 1 request/second host limit. If a favicon
   matters, preflight and fetch it separately at the host's rate. Read the process exit code and
   JSONL. A controlled local 403 response produced `url`, `status_code: 403`, `title`, `tech`,
   and `stored_response_path`. Compare any reported IP with the saved preflight addresses and
   exclusions. Keep 401, 403, redirects, and other statuses; never filter to 200.
   **Pass:** a non-failed response row and saved response file exist. **Block:** tool failure,
   malformed output, or missing saved response; capture the exact error.

3. Convert each successful probe row with:

   ```sh
   jq -c 'select(.failed != true and .status_code != null and .stored_response_path != null) |
     {url, status:.status_code, title, tech, favicon, response_path:.stored_response_path}' \
     "$HTTPX_JSONL" |
     python3 workflow/tools/recon-ingest.py --program "$PROGRAM" --type http \
       --surface "$SURFACE" --source httpx
   ```

   The ingest command verifies that each response is under `recon/raw/`, computes raw and body
   SHA-256 hashes, and copies it to a content-addressed raw snapshot. The JSONL row stores that
   snapshot's relative path. **Pass:** its added/skipped count accounts for every successful JSON
   probe. **Block:** an ingest error. A successful probe with no HTTP response gets an explicit
   `http/none_found` fact only after the raw tool output has been read.

4. Record a completed R4 pass with `new_assets: 0`. HTTP response changes are retained as new
   observations when their status or response hash changes. A redirect location or body that
   reveals a new hostname is a lead for attribution and R1/R2 re-entry, never an automatic active
   probe of that hostname.

   Use `python3 workflow/tools/recon-ingest.py --program "$PROGRAM" --pass-procedure
   r4-http-probe --target "$URL" --status complete --new-assets 0`.
