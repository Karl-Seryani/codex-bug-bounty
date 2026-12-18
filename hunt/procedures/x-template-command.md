---
name: x-template-command
description: Template and command execution with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web, api, firmware, on-prem]
vuln_class: template_command
---

# Template and command execution

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://github.com/vladko312/Research_Successful_Errors/blob/main/README.md.

1. **Gate:** Observed template or command sink, or exact firmware build in an isolated device. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Use one harmless unique arithmetic or output marker in the nominated input. For error-based variants, compare a valid marker expression with a matched invalid one; an error by itself proves nothing. Save the exact request or command and observed response under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** A literal inert marker must render literally or follow the expected error path. Save its request and response separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm only when output proves server-side evaluation or harmless command execution and the inert control does not. Stop before reading files or invoking system network tools. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
