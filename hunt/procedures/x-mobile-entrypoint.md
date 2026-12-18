---
name: x-mobile-entrypoint
description: Mobile deep-link authorization with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [mobile-android, mobile-ios]
vuln_class: mobile_entrypoint
---

# Mobile deep-link authorization

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://mas.owasp.org/MASTG/tests/.

1. **Gate:** Exact test APK or IPA, isolated device, and test-owned account. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Invoke the nominated exported intent or URL scheme with one test-owned object reference; save app state and platform logs. Save the exact request or command and observed response under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** The same action through normal in-app navigation succeeds; a logged-out invocation must fail. Save its request and response separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm only if the external entry point performs a protected test action without the required in-app authorization. Do not inspect another user's content. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
