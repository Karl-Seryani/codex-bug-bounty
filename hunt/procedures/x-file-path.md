---
name: x-file-path
description: File path and inclusion boundary with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web, api]
vuln_class: file_path
---

# File path and inclusion boundary

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://portswigger.net/web-security/file-path-traversal.

1. **Gate:** Observed file selector and a harmless known file marker. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Change only the nominated path input to a harmless test-owned marker file or a known non-sensitive server marker. Save exact resolved response. Save the exact request or command and observed response under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** The expected allowed file succeeds; a nonexistent path fails predictably. Save its request and response separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm only if the probe returns content outside the intended directory or inclusion boundary. Never target credential, configuration, or other-user files. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
