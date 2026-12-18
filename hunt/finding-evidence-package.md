# Finding evidence package

Validation and submission evidence are one workflow. A finding is not ready merely because its
raw probe and control exist or its prose is reproducible. Every confirmed finding must also have
a small reviewer-facing evidence package that makes the executed control, exploit, and consequence
quickly verifiable.

Create the package at
`hunt/programs/<program>/findings/evidence/<attempt-id>/`. Keep the directory small enough to
review directly and commit it with the finding. Its `index.md` must identify the finding and
attempt, list each artifact in review order, state the single claim each artifact proves, and map
it to the exact raw source, command or Caido history ID, actor, timestamp, and capture method.
Include a SHA-256 digest when the reviewer-facing artifact is derived from a saved transcript or
other raw source.

## Required proof

Use an evidence-driven set rather than a fixed count. The package must make these facts visible
when they are material to the claim:

1. The attacker's actual identity, legitimate starting role, and authority.
2. Object and capability provenance, including a real product-supported or captured path to any
   victim, token, key, request body, or protected object the exploit requires.
3. A clean denial or other control that establishes the protected state and the attacker's
   counterfactual baseline.
4. The exploit action and successful result.
5. The net-new authority and independent consequence or postcondition when it is distinct from
   the exploit response.

Combine facts in one artifact when they remain legible. Do not create one screenshot per setup
command or repeat the same output in multiple formats merely to make the package look larger.

## Artifact rules

- Preserve the original raw request, response, command transcript, tool output, version, and exit
  status in the phase `raw/` directory. The package is a reviewer-facing view of that evidence,
  not a replacement for it.
- Prefer screenshots for fast review when the program accepts them. Show the exact command or
  request, the relevant actor or session, and the decisive result in the same frame when practical.
  Crop irrelevant UI, but never crop out context that changes the meaning of the result.
- For Caido evidence, use original history rows. Give every screenshot-worthy row a unique
  highlight color and record its row ID, color, and exported byte-exact pair in the internal
  package index only. Do not put capture-tool provenance in the screenshot, report caption, or
  reviewer-facing report.
- For CLI or native-protocol evidence, save a machine-readable or plain-text transcript during
  execution and capture the decisive terminal state. If a screenshot is later rendered from a
  saved transcript, label it as a rendering rather than a live terminal capture and record the
  source digest. Never retype expected output and present it as execution evidence.
- Create a short recording only when timing, state transition, or a UI sequence cannot be proved
  clearly with still images and logs. Keep it internal unless the program specifically permits or
  requests video. A program prohibition on video always controls.
- Do not expose another person's credentials or data. Use test-owned markers and the minimum
  response content needed to prove the boundary. The operator's designated test credentials follow
  `AGENTS.md`, but showing a password rarely adds proof.
- Reviewer-facing screenshots must omit or redact request `Cookie`, response `Set-Cookie`, CSRF,
  Authorization, API-token, one-time-code, and other live session material even when the account is
  test-owned. Preserve the unredacted original internally, hash the reviewed derivative, and record
  the redaction review in the package index. A session value may remain visible only when that value
  is itself indispensable proof and the submission plan explicitly records rotation or invalidation.

## Submission handoff

The package index must classify each artifact as `attach`, `embed`, `hold-for-request`, or
`internal-only` under the program's current policy. Screenshots accepted as an exception to a
general attachment prohibition are eligible for `attach` or `embed`. Raw internal evidence,
credentials, environment files, validation notes, and unrequested videos remain internal unless
the program explicitly asks for them.

If the program forbids all attachments, keep the package, place concise exact transcript excerpts
in the report body, and state in the submission guide which proof can be supplied on request. Do
not silently reduce an executed PoC to unsupported prose.
