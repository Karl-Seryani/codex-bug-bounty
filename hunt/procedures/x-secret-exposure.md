---
name: x-secret-exposure
description: Secret exposure with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web, api, firmware, source]
vuln_class: secret_exposure
---

# Secret exposure

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://portswigger.net/web-security/information-disclosure.

1. **Gate:** Observed public response or exact artifact version; use a test-owned or already-public value. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Read only the nominated response or local artifact and record the exact location and value type. For a suspected hardcoded credential, verify against an isolated test deployment only. Save the exact request or command and observed response under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** Compare a public view with a test-authenticated view or the same artifact path without the suspected secret. Save its request and response separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm exposure only when the value is accessible beyond its intended boundary and its sensitivity is demonstrated without using another person's credential. Otherwise record inconclusive. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
