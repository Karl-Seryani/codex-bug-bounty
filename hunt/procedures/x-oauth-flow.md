---
name: x-oauth-flow
description: OAuth/OIDC authorization-flow binding (redirect_uri, state, code, PKCE, token audience) with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web, api]
vuln_class: oauth_flow
---

# OAuth authorization-flow binding

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://portswigger.net/web-security/oauth.

1. **Gate:** An observed authorization flow on an in-scope host, a test-owned client or first-party client, and two test-owned user identities. Identity-assertion parser confusion belongs to `x-identity-parser`. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Capture one normal authorization round trip. Change exactly one binding: `redirect_uri` (path, subdomain, encoding, parameter pollution, open-redirect hop on an allowed host), missing or reused `state`, code reuse or cross-client redemption, missing PKCE verifier, or a token accepted by a different audience. Only test-owned callbacks may receive codes or tokens. Save the exact request or command and observed response under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** The unmodified flow issues a code or token to the registered callback; a clearly invalid redirect, state, or verifier is rejected. Save its request and response separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm only if a code, token, or authenticated session for the second test identity reaches an origin or client it was not issued to, or a forged flow logs the victim test identity into the attacker test account. A permissive redirect without code or token delivery is a lead for chaining. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
