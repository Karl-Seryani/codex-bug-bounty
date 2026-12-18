---
name: x-csrf
description: Cross-site request forgery with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web, api]
vuln_class: csrf
---

# Cross-site request forgery

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://portswigger.net/web-security/csrf.

1. **Gate:** Test-owned state-changing action, browser session, and benign reversible setting. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Reproduce the action from a second test origin without a valid anti-CSRF token, then read the test-owned setting. Save the exact request or command and observed response under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** Same-origin authorized action succeeds; a request without the victim session fails. Save its request and response separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm only if the cross-origin request changes the test-owned setting. Restore it through the normal app flow after evidence is saved. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
