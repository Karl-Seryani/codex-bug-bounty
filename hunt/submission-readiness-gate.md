# Submission readiness gate

The finding-readiness gate proves that a vulnerability is real. This separate gate proves that the exact report package the operator is about to file is accurate, reproducible, safe to review, and synchronized with the live platform form.

Create `findings/<attempt-id>/submission-review.json` after the report, evidence package, PoC, and saved platform draft are final, then run:

```bash
python3 workflow/tools/submission-gate.py check --program <program> --attempt <attempt-id>
```

The gate intentionally cannot pass before the saved draft has been inspected. `{{Screenshot N}}` is a valid drafting marker, but every final report marker must be the uploaded platform identifier `{{F<number>}}`, must map to exactly one attachment classified `embed`, and must visibly render in the final preview.

## Impact claims

The submission review names only `impact_claims` from the finding gate whose status is `demonstrated`. Reaching a resolver, business-rule guard, permission check, or mutation code path is not a successful integrity effect. An inferred, blocked, or parked effect cannot drive the title, summary, impact field, attack scenario, or severity. A demonstrated claim requires separate control, exploit, and postcondition evidence.

## Platform fields and scores

Read the current live submission form. Record the exact available weakness label selected in that program; never assume a globally valid CWE is enabled in a program-specific selector. Record every score with its calculator, version, vector, score, and UI surface. When a program calculator and HackerOne CVSS produce different values, label both explicitly rather than presenting one unlabeled number as “the CVSS.”

Keep the platform's Attack scenario field to the abuse path: attacker role, crossed boundary, and action. Keep the detailed consequence in the Impact field. The final draft review must confirm those fields are not duplicated.

## PoC contract

Manual commands remain the default. An attached script is ready only when it:

- materially reduces triage friction;
- prompts for or accepts environment-specific IDs and sessions rather than hard-coding the researcher's organization;
- supports an explicit proxy option and routes every target request through it;
- contains no cookies, CSRF values, authorization headers, API tokens, passwords, or other live session material;
- snapshots mutable starting state and restores it through `trap`, `finally`, or an equivalent failure-and-interrupt path;
- is safe to rerun and has at least two mocked or controlled reruns;
- runs without a proxy by default and accepts an optional `--proxy URL` documented in `--help`;
- has a passing `workflow/tools/poc-run.py` record for its current hash (two Ubuntu LTS runs through
  Caido, both exit 0 and print the canary);
- has been executed natively on a currently supported Ubuntu LTS VM or container, with the release,
  architecture, relevant runtime/tool versions, exit status, request count, and restoration result
  preserved as evidence;
- has every request independently matched to the manual reproduction and saved original evidence; and
- is handed off as one canonical, hashed file.

For a shell PoC, use `#!/usr/bin/env bash` and avoid macOS-only commands, zsh behavior, BSD-only
flags, GUI helpers, workstation files, and undeclared utilities. Static inspection and macOS-only
testing do not establish Ubuntu compatibility.

Do not externally host a PoC by default. External hosting requires the operator's explicit request after validation. If requested, use a revision-pinned artifact with no secrets and keep the reviewed attachment and manual reproduction as fallbacks. Platform, architecture, VM, and internal test chatter belongs in the internal review unless it is a genuine triager prerequisite.

## Screenshot and attachment contract

Before upload, inspect every reviewer-facing screenshot at readable size. Cookie request headers, `Set-Cookie` response headers, CSRF tokens, Authorization values, API tokens, and one-time secrets must be absent or redacted even for test accounts, unless the secret itself is the vulnerability and the program explicitly needs it. Personal data must be absent, redacted, or a necessary test-owned marker.

Record each local source file and SHA-256, intended disposition, uploaded filename and `F` identifier, and whether it renders in the final preview. Upload the replacement before removing a stale attachment. Removing a cloud attachment, Gist, or other externally stored artifact is destructive and still requires the operator's explicit instruction; standing hunt authorization does not cover deletion.

## Final draft review

The final review must establish all of the following:

- the saved description matches the local report;
- the weakness and severity fields match the current live form;
- every demonstrated title, summary, severity, and impact claim maps to the structured finding gate;
- the Attack scenario and Impact fields are separate and non-duplicative;
- every selected attachment renders, every `F` marker resolves, and no stale attachment remains;
- the sole canonical PoC hash matches the uploaded file;
- no internal provenance or session material appears in reviewer-facing content; and
- The operator, not the agent, performs the final submission.

Use `workflow/tools/submission-gate.py` errors as the structured contract. Do not turn a failed check into prose or a self-attested “ready” statement.
