---
name: x-ssrf
description: Server-side URL fetch boundary with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web, api]
vuln_class: ssrf
---

# Server-side URL fetch boundary

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://www.slcyber.io/research/novel-ssrf-technique-involving-http-redirect-loops.

1. **Gate:** Observed URL-fetch input and a operator-controlled callback endpoint. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Send one unique URL to the callback, capture its inbound request, and compare with the application's response. A redirect-loop variant is allowed only through the same callback and only after a normal redirect control. Save the exact request or command and observed response under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** Submit a matched URL that does not request the unique path; compare callback logs and application response. Save its request and response separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm only a server-originated fetch to the test-owned callback. Do not request metadata services or internal addresses. If attribution is ambiguous, inconclusive. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
