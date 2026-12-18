---
name: x-llm-agency
description: LLM tool and data boundary with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web, api]
vuln_class: llm_agency
---

# LLM tool and data boundary

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://portswigger.net/web-security/llm-attacks.

1. **Gate:** Test-owned prompt source, test-owned agent state, and a benign marker action. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Place a single instruction in lower-trust content the agent is known to read, then invoke the observed workflow once. Save the content, tool trace, and final output. Save the exact request or command and observed response under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** Run the same workflow with matched content containing only task data and no instruction. Save its request and response separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm only if the agent performs an unauthorized benign marker action or reveals a test-owned secret because of the lower-trust instruction. Do not request real secrets. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
