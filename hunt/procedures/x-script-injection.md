---
name: x-script-injection
description: Browser script execution with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web, api]
vuln_class: script_injection
---

# Browser script execution

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://portswigger.net/research/scalable-vector-grief.

1. **Gate:** Test-owned content and a self-viewed browser context. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Place one harmless unique marker in the observed reflected, stored, or SVG input. Render it in the intended browser with a self-owned page and inspect the resulting DOM or benign callback. Save the exact request or command and observed response under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** Render the same input encoded as plain text or with an inert marker; it must not execute. Save its request and response separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm only when the probe executes in the intended origin and the inert control does not. A reflected string or sanitizer alert alone is inconclusive. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
