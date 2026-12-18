---
name: x-open-redirect
description: Open redirect with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web, api]
vuln_class: open_redirect
---

# Open redirect

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/11-Client-side/04-Client-side_URL_Redirect/.

1. **Gate:** Observed redirect parameter and test-owned destination. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Change only the destination to a test-owned URL; save the response without automatically following it. Save the exact request or command and observed response under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** The normal same-origin destination produces the expected redirect; a malformed destination is rejected. Save its request and response separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm only if the Location or equivalent navigation leaves the trusted origin to the chosen test-owned destination despite the documented boundary. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
