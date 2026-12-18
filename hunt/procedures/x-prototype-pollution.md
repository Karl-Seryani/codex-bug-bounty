---
name: x-prototype-pollution
description: Client- or server-side JavaScript prototype pollution reaching a gadget, with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web, api]
vuln_class: prototype_pollution
---

# Prototype pollution

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://portswigger.net/web-security/prototype-pollution.

1. **Gate:** A saved first-party script or JSON endpoint that merges attacker-controlled keys (query, hash, JSON body), and a named gadget the polluted property would reach. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Send one `__proto__` or `constructor.prototype` payload setting a unique inert property, then read it back (browser console on a test session, or a reflected server property or status change). Then set only the property the named gadget reads. Save the exact request or URL and the observed result under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** The same request with an ordinary key leaves `Object.prototype` unchanged and the gadget idle. Save it separately. Never send server-side payloads that could change shared process state for other users; use a unique inert property and stop. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm only if pollution reaches the gadget with a security consequence for the victim test identity (script execution, authorization change, or data exposure). Pollution without a gadget is a lead. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
