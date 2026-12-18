---
name: x-cache-boundary
description: Cache and origin boundary with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web, api]
vuln_class: cache_boundary
---

# Cache and origin boundary

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://portswigger.net/web-security/web-cache-deception.

1. **Gate:** Two test sessions, private test-owned content, and observed cache behavior. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Use one uniquely keyed URL to request A's private test content; then request that URL as B. For path confusion, vary one suffix after recording normal path behavior. Save the exact request or command and observed response under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** A direct private URL as B is denied; a public cacheable URL behaves normally. Capture cache headers and response body hashes. Save its request and response separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm only if B receives A's private test content from a cache hit. A shared response without a demonstrable cache boundary is inconclusive. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
