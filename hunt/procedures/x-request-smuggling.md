---
name: x-request-smuggling
description: HTTP request smuggling and desync between front-end and back-end parsers with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web, api]
vuln_class: request_smuggling
---

# HTTP request smuggling

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://portswigger.net/web-security/request-smuggling.

1. **Gate:** An in-scope host with an observed proxy or CDN chain and a program policy that permits low-rate parser testing. Never affect other users' requests: use only timing or self-contained detection, and never a poisoning payload on a shared connection. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Send one detection request for the nominated variant (CL.TE, TE.CL, TE.TE obfuscation, CL.0, H2 downgrade) through Caido with connection reuse controlled, then a follow-up request on the same connection. Save the exact bytes and responses under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** The same pair with consistent framing returns the normal response with normal timing. Save it separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm a desync only if the follow-up response on the attacker's own connection is reliably altered by the smuggled prefix, at least twice, while the control is clean. Impact on another user requires a separately approved, test-owned victim connection; otherwise park with that trigger. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
