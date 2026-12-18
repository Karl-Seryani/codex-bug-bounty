---
name: report-finding
description: Draft a concise, submittable report from a validated bug bounty finding, using the smallest reproduction that preserves the proof. Use after validate-finding and before the operator files.
---

# Report a finding

Input: one `confirmed` attempt or chain, its validation note under `validation/`, its probe and
separate control evidence under `exploit/raw/`, and its completed reviewer-facing package under
`findings/evidence/<attempt-id>/`, plus a passing
`validation/<attempt-id>.gate.json`. Read `hunt/exploit-procedure-contract.md`,
`hunt/finding-evidence-package.md`, `hunt/finding-readiness-gate.md`, and
`hunt/submission-readiness-gate.md` for the evidence and final-filing contracts. Report readiness
and final submission readiness are separate checks. Read
`references/default-report-profile.md` for the operator's default report, PoC, and handoff shape.

**The operator files. Never file, comment, disclose, or contact a program.**

## Procedure

1. **Gate the finding.** Confirm that the attempt and validation decision are `confirmed`. Run
   `python3 workflow/tools/finding-gate.py check --program <program> --attempt <attempt-id>`.
   Stop and return to validation on any error; do not repair a missing real attack path with prose.
   Read the probe, clean control, attacker model, affected population, business consequence,
   capability/object provenance, counterfactual, privilege delta, escalation matrix, fixed-point
   chain review, severity estimate, and evidence-package index. Inspect the reviewer-facing
   artifacts at readable size. Do not reconstruct missing evidence from memory. Return to
   validation if the package does not visibly prove the decisive sequence.

2. **Apply the operator's default profile.** Read `references/default-report-profile.md`, then read the
   program's `scope.md` report-format section and any later explicit preference the operator supplied.
   Start from the operator's profile. A program requirement or the operator's later direction overrides only the
   conflicting part; preserve the rest of the profile.

3. **Resolve material uncertainty.** Run only a bounded safe test that can change validity,
   attacker prerequisites, affected users, or severity. Record active tests through
   `exploit-ingest.py`. Do not seek destructive impact, persistence, mass data, or a broader
   chain solely to strengthen the report.

4. **Choose the smallest sufficient reproduction.** Use the decision rules below. For an HTTP or
   API finding with a non-trivial request sequence, the operator's default is one attached Bash-and-curl
   `poc.sh` plus exact manual curl commands when the program permits scripts.

5. **Draft the main report for a two-minute technical read.** Lead with the decisive boundary
   and consequence. Keep environment provisioning subordinate to the exploit.

6. **Self-check and hand off.** Write the report under
   `hunt/programs/<program>/findings/` and record the supporting attempt and chain IDs in its
   frontmatter or index sidecar. Prepare the exact submission fields, evidence artifacts, and
   attachment instructions as described below. Do not upload or externally host a PoC unless the operator
   explicitly asks for that external write after the readiness gate passes. Stop there.

7. **Gate the saved platform draft.** After the operator asks to prepare or update the external draft,
   inspect the live program submission form, create `submission-review.json`, and run
   `python3 workflow/tools/submission-gate.py check --program <program> --attempt <attempt-id>`.
   A report can be validated before this step, but it is not ready for the operator to file until the
   submission gate passes. The operator, not the agent, clicks the final Submit action.

## Select the PoC form

Choose the least complex form that lets a competent triager reproduce the evidence while retaining
The operator's default profile:

1. **Bash-and-curl `poc.sh` plus identical manual commands** is the default for an HTTP or API
   finding with more than a trivial request sequence when the program accepts scripts. Keep one
   canonical attachment and show every request in the same order in the report.
2. **Manual commands only** are appropriate for one or two simple requests, or when the program
   disallows scripts. Show the exact control, exploit, and consequence commands with expected results.
3. **A short inline code snippet** is appropriate when a transformation is easy to get wrong,
   such as cryptographic decoding or request signing. Include only the ambiguous operation.
4. **A non-shell attached script** is appropriate only when Bash, curl, and standard protocol
   clients are technically unsuitable. Keep the main report focused on the decisive steps and
   explain the dependency.
5. **An inline automated PoC section** is used only when the operator or the program explicitly asks
   for one.

Do not write a protocol client when a standard client can send the validated command. Do not
replace four clear commands with hundreds of lines of automation. Automation must reduce triage
work rather than move the exploit out of view.

When a script is justified, prefer Bash and curl for HTTP/API work. It must be cross-platform,
self-contained, and free of hard-coded required hosts, accounts, tokens, or IDs. Prompt for
environment-specific values and show tested non-secret examples. Hide session-bearing input.
Prefer standard tools. State one dependency-install command only when the dependency removes real
complexity.

Support explicit proxy configuration and route every target request through it. Accept interactive
prompts plus environment-variable overrides so the same artifact is usable manually and in a
rerun. Snapshot mutable starting state and restore it through `trap`, `finally`, or an equivalent
failure-and-interrupt path. Test at least two mocked or controlled reruns. Independently compare
every automated request with the manual command and original captured evidence. Keep one canonical
hashed artifact. Never embed cookies, CSRF values, Authorization headers, API tokens, or live
sessions. Do not externally host the PoC unless the operator explicitly requests hosting; if so,
revision-pin the secret-free artifact and retain the reviewed attachment and manual fallback.

Ubuntu is a required release target for every attached PoC. Run the final canonical artifact with
`workflow/tools/poc-run.py --program <p> --attempt <id> --poc <path> --expect <canary>` (Docker
`ubuntu:24.04` by default, or `--runner local` on an Ubuntu LTS host). The PoC runs without a proxy
by default and takes an optional `--proxy URL`; the runner always passes Caido and runs it twice.
A browser-only proof (XSS, postMessage, UI flow) is recorded with `workflow/tools/browser.py replay`
(a Python `run(page)` script, two runs, screenshots, HAR). `submission-gate.py` accepts only the poc-run record, for the current script hash, with both runs exiting 0
and printing the canary. Run it in a currently supported Ubuntu LTS VM or container with its
documented dependencies. Record the Ubuntu
release and architecture, Bash and curl versions when relevant, exit status, request count, and
restoration result. Static review or a macOS-only run does not establish Ubuntu compatibility. For
shell PoCs use `#!/usr/bin/env bash` and avoid macOS-only commands, zsh behavior, BSD-only flags,
GUI helpers, workstation files, and undeclared packages.

Build every command, payload, and script from the saved evidence. Never invent it from product
documentation or memory.

## Layer setup separately from exploitation

The main report must contain enough setup to establish the tested boundary. Usually this is a
small prerequisite list or permission matrix, not a console tutorial.

Use three layers when setup is substantial:

- **Summary:** the failed boundary and achieved consequence.
- **Core reproduction:** the minimum control, exploit, and consequence sequence.
- **Setup appendix:** click-by-click provisioning, account creation, basic product navigation,
  and other supporting environment details.

Create a setup appendix only when the finding depends on a non-obvious role matrix, tenant mode,
integration, or service configuration that a triager starting from an empty account could not
reasonably infer. Reference and attach the appendix. Do not let provisioning dominate the main
report.

Keep setup in the main report when it fits in a compact table or a few steps. Do not create an
appendix for its own sake.

## Main report structure

Use this default order unless the operator or the program specifies another format.

### 1. Summary

One short paragraph: as `<role>`, I performed `<action>`, which caused `<result>`, and the impact
is `<demonstrated consequence>`.

### 2. Attack Prerequisites

Bullets with only the conditions that gate the attack: privilege, access, and required state.

Add a compact product-native authority matrix when roles, permission sets, or a stored service
credential are central to the boundary.

### 3. Automated PoC when applicable

Name the single canonical `poc.sh`, state that it uses Bash and curl, show `bash poc.sh`, explain
prompt and environment inputs, proxy behavior, safe side effects, restoration, and rerun behavior,
then state that the manual commands below are identical to the script.

### 4. Step-by-step Manual Reproduction

Present the decisive sequence:

1. Establish the victim boundary or negative control.
2. Execute the exploit.
3. Verify the consequence with an independent postcondition.

Label steps `Step 1`, `Step 2`, and so on. Name the actor in each step, such as **As attacker**
or **As victim admin**. Put each URL only in the step that uses it. Use angle-bracket placeholders
for environment-specific values and include a short example when useful.

Include a compact setup matrix before the exploit when the boundary needs specific roles or
objects. Link a setup appendix instead of inserting a long provisioning guide.

### 5. Attack Scenario

Name who attacks whom, the prerequisite they already hold, the boundary they cross, and the abuse
action. When the submission platform has a separate Impact field, keep the detailed consequence in
that field and do not duplicate it in Attack Scenario. Do not borrow a broader population or
higher impact from a VRT label.

For a multi-part chain, emphasize the combination that produces the consequence. Do not present
one harmless component as the whole finding.

### 6. Severity

Label every vector and score with its calculator and version. A program-specific calculator score
and HackerOne CVSS score may differ; show both explicitly when both appear in the live form, never
as one unlabeled “CVSS” number. Explain only the metrics a triager can reasonably dispute, especially
confidentiality, integrity, availability, scope, privileges, and attack complexity.

Keep the VRT selection in the internal validation and submission guide/form fields, not the
reviewer-facing report body. The demonstrated authorization impact and real prerequisites control severity.
Do not promote a validated P3 to P2 to satisfy a hunt target. Preserve the honest rating for
The operator and continue the hunt when the active goal requires P1/P2.

### 7. Remediation

Name the missing check, affected component, and required security outcome. Name a known patch when
one exists. Allow equivalent secure designs unless the evidence proves that only one design can
work.

Do not prescribe a specific architecture merely because it is one valid fix. The non-negotiable
result is that the demonstrated lower-privilege actor can no longer achieve the consequence.

## Tone and evidence discipline

**Banned phrases.** Run `python3 workflow/tools/report-lint.py <report.md> [<comment.md> ...]` on
the report, every platform form field, and every comment or follow-up before the operator posts it. The
list lives in `hunt/report-banned-phrases.json`. The worst offenders are negative disclaimers
("does not claim", "I am not claiming", "No availability impact is claimed", "No real money
moved", "the attacker never needs to"), self-justification ("I deliberately", "only to avoid",
"is defensible", "The key finding is"), AI vocabulary ("notably", "robust", "leverage",
"underscores"), em dashes, and chatbot closings ("Let me know if"). State what was shown and stop.
Say a metric is None through the vector, not a sentence. The report contains only confirmed
facts: never mention untested, parked, blocked, or hypothetical paths, bridges that failed, or
work not done. Lead with the confirmed chain from the attacker's starting position. `submission-gate.py check` fails on any
hit; rewrite the sentence instead of finding a synonym.

- Concise, direct, and technical.
- One idea per sentence. Use active voice and present tense where possible.
- Use the same term for the same actor or object throughout.
- State only demonstrated facts in the title, summary, severity, and impact language.
- Keep the decisive chain visible: control -> exploit -> consequence.
- Do not list unrelated negative attempts or speculative escalation.
- Do not add hedge or disclaimer paragraphs. Resolve a material question, or remove the claim.
- Do not turn the report into a beginner tutorial for the underlying product.
- Never include internal workflow provenance in reviewer-facing text. Caido row IDs, highlight colors, attempt/finding IDs, hashes, local paths, evidence-package structure, internal filenames, and tool-specific capture terminology belong only in internal records. A prior platform submission ID may be included when it is directly relevant to a resubmission or appeal.
- Place each screenshot in the relevant reproduction step. For operator-facing Markdown handoffs, use a standalone `{{Screenshot N}}` marker at the exact insertion point and keep `N` aligned with the renamed attachment filename. These numbered markers are intentional embedding instructions, not missing evidence; never leave vague or unnumbered screenshot placeholders.
- Explain in one sentence what each screenshot proves, and show the decisive actor, request or
  command, and result. A screenshot is supporting proof, not a substitute for exact reproduction
  text.
- Before upload, inspect each screenshot at readable size and remove or redact request `Cookie`,
  response `Set-Cookie`, CSRF, Authorization, API-token, one-time-code, and other live session
  material. Test-owned credentials do not make a live session safe to publish. Preserve the
  unredacted original internally and record the reviewed derivative's hash.

Keep hostnames, paths, endpoints, payloads, headers, identifiers, commands, raw responses, CVSS
vectors, and VRT category names exact. Simplified prose rules do not permit changing evidence.

## Package the submission for the operator

Read the program's current attachment and report-body rules before preparing files. Distinguish
clearly between content the operator must **paste** into the submission form and files the operator must
**attach**.

Create a short submission guide beside the report when the operator needs field-by-field instructions.
Include the exact target, title, VRT path, proposed priority, CVSS version/vector/score, affected
asset, discovery date, report-body source, and attachment list.

Read the current live platform selector before naming a CWE or weakness. Program-specific
HackerOne forms may hide globally valid options. Record the exact selectable label and evidence
of the live form; do not substitute a remembered or globally valid CWE.

Do not treat the report Markdown file as an attachment when the program expects its contents in
the description field. Use the evidence-package index to select the smallest accepted artifact
set that visibly proves execution. Screenshots are the default reviewer-facing artifact when the
program accepts them. Do not attach internal validation notes, finding records, self-checks,
raw evidence, policy files, checkpoints, credentials, or environment configs unless the program
specifically requests one of them.

Do not use `Attachments: none` merely because the text is reproducible. If the program accepts
screenshots as an exception, include the evidence-driven screenshot set. If the program forbids
all attachments, keep the package for follow-up, put concise exact transcript excerpts in the
body, and explain that restriction in the submission guide. Never manufacture evidence or attach
an unrequested video, binary, archive, or downloadable script.

Track one canonical local source and SHA-256 for every uploaded artifact, the live filename and
`F` identifier, and whether it renders in final preview. Upload and verify a replacement before
removing a stale attachment. Deleting a cloud attachment, Gist, or other externally stored artifact
is destructive and requires the operator's explicit instruction even when the draft itself is authorized.
The final report may contain only resolved `{{F<number>}}` markers, and those markers must exactly
match attachments classified for embedding.

When the operator asks for a Desktop handoff, create one clearly named folder and copy only the clean
submission report plus the human-facing submission guide. Tell the operator which file to open or paste,
which files to attach, and which internal artifacts must remain private.

## Self-check before handing over

Answer each item explicitly. A `no` means the report is not ready.

- Does the summary state the role, action, result, and demonstrated impact?
- Are the prerequisites limited to real gates?
- Can a competent triager understand the finding and core proof in about two minutes?
- Is the main report centered on control -> exploit -> consequence?
- Does the completed evidence package visibly prove that sequence, with exact lineage to the raw
  originals?
- Is the selected PoC form the smallest one that preserves the validated evidence?
- For a non-trivial HTTP/API sequence, did the report default to one Bash-and-curl `poc.sh` plus
  exact manual curl commands, or record the concrete program or technical reason not to?
- If automation is included, does it materially reduce ambiguity or repetition?
- Did the report avoid implementing a custom client when a standard tool is sufficient?
- Does each reproduction step have a named actor and expected result?
- Does the report contain enough setup to establish the boundary without becoming a console tutorial?
- If setup is lengthy, is it moved to a referenced appendix?
- Does each numbered `{{Screenshot N}}` marker sit at the exact insertion point and match the attachment filename and evidence description?
- Is each selected screenshot or recording allowed by the current program policy and classified
  correctly in the evidence-package index?
- Does the attack scenario state who attacks whom and what they gain or change?
- Does it show a real product-supported or captured path from the attacker's legitimate starting
  position to the victim, rather than an invented attacker-operated service or supplied link?
- Does the attacker gain net-new authority over the counterfactual, with object and capability
  provenance and principal separation proved?
- Did the structured gate pass against the current state digest after the final escalation and
  chain-search round?
- Does the priority follow the validated prerequisites, affected population, and consequence?
- Does the VRT wording avoid treating its default as the severity decision?
- Does remediation require the correct security outcome while permitting equivalent secure designs?
- Does every command, payload, response, vector, and identifier match the saved evidence?
- Does the finding metadata point to the supporting attempt and chain?
- Does the submission guide distinguish pasted report text from actual attachments?
- Does the attachment list comply with the program and exclude internal evidence and credentials?
- Does every impact claim used in the title, summary, severity, Attack scenario, or Impact field map
  to a `demonstrated` structured impact claim with control, exploit, and postcondition evidence?
- Were the exact live weakness option and every score/calculator/version checked in the current form?
- Does the PoC prompt for environment-specific inputs, support a proxy, restore state on failure or
  interrupt, pass rerun and manual-parity tests, and contain no live session material?
- Did the final canonical PoC pass a native currently supported Ubuntu LTS run with the environment,
  versions, exit status, request count, and restoration result saved as evidence?
- Were all screenshots reviewed for Cookie, Set-Cookie, CSRF, Authorization, API-token, one-time
  code, and personal-data exposure?
- Does `report-lint.py` pass on the report, form fields, and any comment draft?
- Does `submission-gate.py check` pass against the final saved preview and exact uploaded artifacts?
