---
name: x-file-upload
description: Upload handling with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web, api]
vuln_class: file_upload
---

# Upload handling

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://portswigger.net/web-security/file-upload.

1. **Gate:** Test-owned upload area, harmless file, and observed retrieval path. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Upload one benign unique file, then request its nominated public or private URL with a test account. If an SVG parser is involved, use x-script-injection as a separate hypothesis. Save the exact request or command and observed response under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** Allowed file and type are stored as intended; a blocked type is rejected. Save its request and response separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm only a specific boundary failure, such as unintended public access or execution of a harmless marker. Merely accepting a file is inconclusive. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
