---
name: x-cloud-iam
description: Cloud identity and storage boundary with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [api, source]
vuln_class: cloud_iam
---

# Cloud identity and storage boundary

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://owasp.org/www-project-api-security/.

1. **Gate:** Test-owned tenant, identity, resource, and explicit policy snapshot. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Use the lower-privilege test identity to request one test-owned resource or benign action that policy denies. Save exact policy and response. Save the exact request or command and observed response under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** The entitled test identity succeeds; a known denied resource fails. Save its request and response separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm only if the lower-privilege identity accesses or changes the test-owned resource contrary to the recorded policy. No tenant-wide listing. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
