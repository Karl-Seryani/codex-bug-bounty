---
name: x-auth-session
description: Authentication and session boundaries with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web, api]
vuln_class: auth_session
---

# Authentication and session boundaries

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://portswigger.net/web-security/authentication.

1. **Gate:** Observed login, reset, MFA, or logout flow and two test-owned sessions. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Replay only the chosen test account's protected request after the nominated authentication transition. For MFA, compare pre-factor with post-factor. For logout/reset, compare old session with a fresh valid session. Save the exact request or command and observed response under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** A valid test session must still reach the same test-owned resource; an unauthenticated or expired baseline must fail. Save its request and response separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm only if the wrong session reaches the protected test-owned resource. Rule out the exact transition if it is rejected while the valid control succeeds. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
