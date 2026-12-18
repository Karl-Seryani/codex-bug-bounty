---
name: x-identity-parser
description: OAuth and SAML identity boundaries with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web, api]
vuln_class: identity_parser
---

# OAuth and SAML identity boundaries

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://portswigger.net/research/the-fragile-lock.

1. **Gate:** Two test accounts, observed OAuth or SAML flow, and signed test assertions where applicable. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Capture a normal test login and determine the identity the validator checks and the identity the app consumes. Change one nominated parser or binding feature in a test-only flow; never forge a third-party identity. Save the exact request or command and observed response under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** A valid unmodified login succeeds; an intentionally invalid signature or binding is rejected. Save its request and response separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm only if a modified assertion or callback is accepted as the wrong test identity while the invalid control fails. Parser-difference research alone is a lead. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
