# Default bug-bounty report profile

Use this profile for every new report unless the operator or the current program explicitly requires a different format. Once a report filed in this shape has been accepted, point to it here as the gold-standard example and reuse its reporting decisions and level of detail, never its product-specific facts, identifiers, payloads, scores, or claims.

## Default report shape

1. **Title:** Name the legitimate attacker role, the crossed authority boundary, and the demonstrated consequence. Prefer a concrete verb such as read, create, update, delete, or execute.
2. **Summary:** In one compact paragraph, state the attacker's legitimate starting position, the direct control that proves the restriction, the vulnerable action, the independent postcondition, and whether a protected credential or victim action is unnecessary.
3. **Attack prerequisites:** List only real gates. Include the role, existing victim or administrator state, controlled fixture requirements, and required sessions. State important non-requirements such as no token theft or victim interaction when demonstrated.
4. **Authority matrix:** When roles or service credentials matter, include a compact table comparing the owner or victim authority with the attacker's authority. Use product-native permission names.
5. **Automated PoC:** For an HTTP or API finding with more than a trivial request sequence, default to one attached `poc.sh` implemented with Bash and curl when the program accepts scripts. Explain how to run it, its inputs, proxy behavior, controlled side effects, restoration behavior, and rerun consequence before the manual steps.
6. **Step-by-step manual reproduction:** Present every request made by the PoC in the same order. Name the actor in every step, show exact commands with environment placeholders, state the expected relevant response, and immediately explain what that result proves.
7. **Evidence placement:** Put each selected screenshot marker directly after the response or postcondition it proves. Follow it with one plain sentence explaining the security significance. Use only the minimum distinct screenshot set needed for the boundary, control, and consequence.
8. **Attack scenario:** Keep this short. State who abuses which legitimate access and which server-side authority is crossed. If the platform has a separate Impact field, do not duplicate the consequence there.
9. **Severity:** Label every calculator and version. Explain only genuinely debatable metrics using the demonstrated prerequisites and consequence. Keep VRT/CWE form selections out of the reviewer-facing report body unless the program requires them.
10. **Remediation:** Identify the missing server-side check, where it must apply, and the security outcome. Allow equivalent secure designs.

Write for a competent triager. Keep the main causal sequence visible: restriction -> exploit -> persistent or independently verified consequence. Do not include internal workflow vocabulary, broad speculation, unrelated negative tests, or setup tutorials in the report body.

## Default PoC profile for HTTP and API findings

When automation improves reproducibility and the program permits an attached script, produce exactly one canonical `poc.sh` plus the exact manual curl commands in the report. Do not default to Python, a hosted Gist, an archive, or a custom HTTP client.

The script must:

- use Bash and curl only unless the protocol makes that technically unsuitable;
- use `#!/usr/bin/env bash` for shell PoCs and avoid macOS-only commands, zsh behavior, BSD-only flags, GUI helpers, and undeclared utilities;
- run directly without source edits;
- prompt for every missing environment-specific value and show a tested non-secret example;
- accept the same inputs through environment variables for controlled reruns;
- hide cookies, CSRF values, authorization material, and other session input while entered;
- default `PROXY` to `http://127.0.0.1:8080` and route every target request through the selected proxy;
- contain no live credentials, sessions, account-specific required values, or Partner/API tokens;
- keep request order, actors, payloads, and comments identical to the manual reproduction;
- validate inputs before the first state change;
- snapshot any mutable starting state and restore it through `trap`, `finally`, or equivalent logic on success, error, and interruption;
- clearly warn about any intentionally persistent test-only object and the effect of rerunning the proof;
- use safe controlled values and the smallest demonstrated effect;
- pass syntax validation, at least two mocked or controlled reruns, failure-path restoration, payload parsing, and automated-versus-manual request parity checks; and
- run without a proxy by default and accept an optional `--proxy URL`, and pass `workflow/tools/poc-run.py` (two runs, canary printed) on a currently supported Ubuntu LTS environment with the documented dependencies, recording the release, architecture, Bash version, curl version, exit status, request count, and restoration result; and
- have one canonical SHA-256 shared by the report package and uploaded attachment.

Ubuntu is a required release target, not an optional compatibility claim. A macOS-only mocked run is insufficient. Prefer a clean Ubuntu VM or container; do not claim compatibility from static inspection. The script must not depend on Homebrew paths, `pbcopy`, Keychain, AppleScript, macOS `sed` behavior, zsh, or files from the researcher's workstation. If a standard package beyond Bash and curl is truly necessary, declare the exact Ubuntu installation command and verify it in the same environment.

For one or two simple requests, or when the program disallows scripts, exact manual commands remain sufficient. For a non-HTTP protocol, use the closest standard client and preserve the same prompt, proxy/capture, parity, restoration, rerun, and secret-free properties where applicable.

## Default handoff bundle

Prepare these together:

- `report.md`: reviewer-facing content only;
- `poc.sh`: one canonical attached script when the profile calls for automation;
- `submission-guide.md`: exact live form values, pasted-versus-attached distinction, current weakness option, labeled scores, attachment names and platform IDs, and final filing checklist;
- `self-check.md`: explicit verification of the evidence, PoC tests, screenshot review, platform draft, and final attachment state; and
- `submission-review.json`: the machine-checked final draft manifest required by `submission-gate.py`.

The operator performs the final submission. The agent prepares and verifies the complete draft and attachment state so the operator is not asked to discover formatting, score, weakness, secret-redaction, PoC, or marker problems during filing.
