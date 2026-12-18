---
name: x-xxe
description: XML external entity boundary with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web, api]
vuln_class: xxe
---

# XML external entity boundary

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://portswigger.net/web-security/xxe.

1. **Gate:** Observed XML parser and test-owned callback endpoint. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Submit one XML document with a unique external reference to the callback; capture the parser response and callback request. Save the exact request or command and observed response under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** Submit the same XML with the external reference disabled or replaced by an internal literal. Save its request and response separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm only if the parser resolves the external reference to the test-owned callback. Do not request local files or internal network addresses. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
