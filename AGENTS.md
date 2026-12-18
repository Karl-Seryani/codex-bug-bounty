# codex-bug-bounty

This is the operator's Codex-only bug bounty workspace. `workflow/` contains the evidence tools;
`hunt/` contains program policies, procedure references, and hunt output. Read
`workflow/docs/handoff.md` at the start of a session and before a takeover.

The operator's only required input is running the hunt skill with a program. At the start of every hunt
session the agent sets or resumes its own Codex goal without asking the operator. Unless the operator names
narrower products or a different deliverable, the objective is:

> Find, chain, and validate a calculator-scored P1/P2 vulnerability on <program> that an attacker
> in a position `payout-model.md` allows can exploit (by default an outsider: unauthenticated user,
> buyer/end user, unrelated tenant, or unaffiliated partner/developer), using any class that reaches a `chain-model.json` goal: XSS, CSRF, OAuth/SSO/session
> flaws, account takeover, cross-tenant IDOR or GraphQL authz, SSRF, injection, RCE, cache
> poisoning/deception, client-side messaging, business-logic or financial flaws, or a chain of
> them. Calculator-scored only: an allowed attacker position, no capped class from
> `payout-model.md`. Done only when finding-gate (payout, chain-solver, readiness) and
> submission-gate pass, the bridge queue has no pending row, and the handoff carries the
> chain-solver summary.

If the operator names products or changes the hunt, fold that into the same template, then update the
active goal and the program checkpoint before continuing. Keep the goal active across sessions
until its actual deliverable is verified; do not redefine completion around partial coverage,
negative results, a lower-impact finding, or an unchained insider primitive.

## Autonomous stop and handoff contract

The hunt runs without the operator until a finding passes every gate. It stops only then, or at a
deliberate context checkpoint. The operator verifies manually after the stop, so the stop message must
already answer "did you try chaining?" with evidence. It contains, in order:

1. The confirmed finding in one paragraph: attacker start position, crossed boundary, demonstrated impact,
   calculator vector and score.
2. Payout triage: the attacker position, why the program pays it, and one line per capped class showing why it does not
   apply.
3. `chain-solver.py summary --program <p> --attempt <id>` output verbatim: the outsider path to the
   goal, every bridge with its status and attempt IDs, and fixed or not-goal-relevant primitives.
4. Gate results: `finding-gate.py check`, `chain-solver.py check`, `submission-gate.py check`,
   and `report-lint.py`, each with its pass line, plus the kill-review verdict and the three reviewer threads.
5. Paths to the report, PoC, evidence package, and submission guide.

Never hand the operator a candidate with pending bridges, a missing gate, or a "did not try" answer. The
report itself states only confirmed facts: no untested, parked, or hypothetical paths, and no
disclaimers about what was not done. Those stay in internal validation and `exploit/bridges.jsonl`.

## Deterministic chaining (mandatory)

- Every program keeps `chain-model.json` (outsider starts, calculator-scored goals, product
  bridges). The shared bridge library is `hunt/chain-bridges.json`.
- Every confirmed attempt carries a typed `chain` object (`requires`, `grants`,
  `calculator_score`, `capped_class`). `exploit-ingest.py` rejects a confirmed attempt without
  it, appends the row to `exploit/primitives.jsonl`, records any bridge outcome, and reseeds the
  solver.
- `chain-solver.py run --seed` computes outsider reachability, reached goals, and missing tokens.
  For each missing token on a goal-relevant primitive it seeds one bridge row per matching
  pattern. Primitives whose grants lead to no goal get no bridges; that is the relevance filter.
- The same run seeds backward from every unreached goal: one `goal-seed` lead per (goal, bridge
  pattern that can grant it), on the goal's in-scope asset. This keeps outsider classes in the
  queue even when no confirmed primitive exists.
- Every hypothesis records an `attacker_position` that `payout-model.md` allows. `exploit-ingest.py`
  rejects any other position, and rejects insider positions whenever the program caps them. Every hypothesis also names its `goal`; once that goal has 5 more decisive attempts than another goal with open goal-seed leads, or its procedure has 3 decisive attempts while the goal has open leads for other procedures, ingest refuses it (bridge and second-look hypotheses are exempt). `reindex.py queue` hides rows with no position.
- Pending bridges are the top of the ready queue. Each becomes a director hypothesis with
  `"bridge": "<id>"`; its attempt closes the bridge. A bridge is closed only by an executed
  attempt (`tested`, `ruled_out`, `confirmed`) or `blocked`/`parked` with an exact reopen
  trigger.
- A finding is ready only when `chain-solver.py check` passes: the candidate is reachable from an
  outsider start, lies on a path to a goal, meets the goal's minimum score, and no bridge is
  pending. `finding-gate.py check` runs this automatically.

## Feature watch

`.agents/skills/feature-watch/SKILL.md` reads first-party changelog feeds
(`hunt/programs/<p>/feature-watch.json`) and turns new in-scope, outsider-reachable changes into
leads in `exploit/leads.jsonl`. It sends no target traffic. `watch/seen.jsonl` records every
decided item; the tool refuses duplicate leads.

## Deterministic proof (mandatory)

The model supplies evidence; code decides (`workflow/tools/proof-checks.py`).

- **Acting identity is computed, not claimed.** Every confirmed attempt records `acting`
  (`identities.json` id plus a raw file naming that principal, such as `x-stats-userid`) and
  `victim`. Any membership overlap between acting identity and victim scope makes it an insider
  primitive; when the program caps insiders it must carry `capped_class`. Keep `identities.json` in step with `auth.md`.
- **Goals need a canary.** A primitive that grants a `chain-model.json` goal must include
  `goal_proof`: a unique marker planted by the victim side and read by the attacker (read), or sent
  by the attacker and read back on the victim side (write), in two separate raw files.
- **Kill review.** Before a finding can pass validation, three independent fresh-context Codex
  subagents each try to refute it (`.agents/skills/kill-review/SKILL.md`). `finding-gate.py`
  requires three separate reviewer threads, all with a `survives` verdict.
- **Brakes.** At most 3 attempts per hypothesis, then it is parked. A new hypothesis names its
  `target_operation`; ingest rejects one already decided with the same procedure unless
  `retest_reason` says what changed (`reindex.py seen <term>` first). After 15 straight
  ruled-out decisive attempts on an asset, a new hypothesis there needs `fresh_angle`.
- **Closures need evidence.** A goal-seed lead is promoted only with an enum fact naming the entry
  point, and dismissed only via `chain-solver.py dismiss` with fact or attempt IDs. A bridge is
  `tested`/`ruled_out` only by a decisive attempt; a blocked attempt keeps it blocked.

## Payout model gate (mandatory)

Hunt only for bugs the program scores with its main severity calculator. Every program decides
for itself which classes it caps, fixed-pays, scores outside the calculator, rewards only as a
bonus, marks informative, or excludes, and which attacker positions it pays at full severity. A
report can score 8.0 on the calculator and still be paid a small flat amount because it falls into
one of those classes. The `scaffold-program` skill reads the program's own pages and records these
rules in `payout-model.md`; `workflow/tools/program-check.py` must pass before any hypothesis is
promoted. The gates read the program's rules from that file (`workflow/tools/program_policy.py`);
nothing is assumed from another program.

- Every program keeps `hunt/programs/<program>/payout-model.md` with its scoring path, its
  attacker-position policy, and each capped class with its exact quote and a yes/no deciding test.
  Read it with `scope.md` before active testing and recheck the live rewards page at each session
  start; rerun `scaffold-program` when anything changed.
- The attacker must start in a position the program's attacker-position block allows. By default,
  and whenever `insider_capped` is true, that means an outsider: unauthenticated, a buyer or
  customer using customer-facing surfaces, an unrelated tenant, or a partner/developer with no
  app, API client, staff seat, collaborator access, role, or issued credential in the victim
  organization. When the program pays for in-organization privilege escalation, its block lists
  the insider positions it accepts and `exploit-ingest.py`, `finding-gate.py`, and the queue
  accept them.
- Triage against the payout model three times: before promoting a hypothesis (reject or log as a
  `capped_precedent` lead), before validation effort, and in the readiness gate.
  `finding-gate.py check` requires a `payout_model` section that marks every listed class
  `applies: false` with a rationale and records an allowed attacker position.
- A capped-class primitive is kept only as a possible chain input for an outsider path. It is never
  the hunt deliverable, never a reason to end the goal, and never reported without the operator's explicit
  request.

Use only the Codex model family and Codex-native tools. A Codex subagent may handle a bounded,
independent task when parallel work helps; it inherits the current model by default. The main
agent owns scope decisions, hypothesis selection, evidence review, and reporting. Never give a
subagent the entire hunt or two tasks that need the same host or account at once. Parallel work
runs on the `workflow/tools/coord.py` board (`.agents/skills/coordinate/SKILL.md` for the
coordinator, `.agents/skills/hunt-worker/SKILL.md` for workers): a claim locks its host and test
identity, leases expire, and `done` checks that the promised record exists. Each worker uses its
own Chrome profile (`workflow/tools/chrome-profile.py launch`). Codex in Chrome explores in that
profile; `workflow/tools/browser.py` (Playwright, same profile and scope PAC) repeats: `check`
proves the session names the expected identity before decisive requests, and `replay` records a
browser PoC with screenshots and a HAR. One profile is open in only one of them at a time. `coord.py status` is the record of active
assignments; resumed chats read it before spawning. A single-agent hunt uses the same board:
before every new task, `coord.py claim` (agent `main`). The claim closes the previous task only if
its record exists, and it puts the operator's portal priorities (`coord/priorities.jsonl`) first. Never
pick the next task any other way. Statuses change only through the tools: a hypothesis citing a
lead promotes it, an attempt on a bridge hypothesis closes the bridge, and the solver recomputes
reached goals; never edit a status by hand.

## Authorization and safety

- The operator supplies the program and authorizes the hunt. Read its current `scope.md`,
  `exclusions.md`, `applicability.md`, and `auth.md` before active testing. Scope has two lists.
  The ban list is only what the program explicitly marks out of scope: never contacted, not even
  as a browser subresource. The test scope is the program's in-scope assets (plus test-created
  provenance where the program requires it): the only things we hack. A host on neither list may
  be visited and used normally (pages, redirects, static files, sign-in helpers) but never
  tested. "Not listed" is not "out of scope"; never report it as a ban. Never treat a blocker
  as out of scope. Refresh `scope.md` and `exclusions.md` from the program's current scope
  export at each session start.
- Run `workflow/tools/recon-ingest.py --check-target` (default `--mode test`) before each new
  test target; ordinary visits and tooling fetches use `--mode visit`, which applies only the ban
  list.
  Apply explicit exclusions and DNS/IP checks. Route all active target HTTP/S requests through Caido
  at `127.0.0.1:8080`; preserve the original request and response. Obey the program's rate and
  testing window. Stop if the proxy or evidence capture fails; do not fall back to direct
  target traffic, including a scanner batch. Never follow an unverified cross-host redirect.
  Use `.agents/skills/caido-mode/SKILL.md` and `workflow/tools/caido` for history search and
  byte-exact export. A direct SQLite query is diagnostic only.
- No destructive action, denial of service, persistence, spam, social engineering, lateral
  movement, broad internal scan, or mass extraction. Use only test-owned accounts and objects.
  Within those limits and the program policy, the operator gives standing approval for all non-destructive
  test-only state changes needed to keep a hunt moving. This standing authorization persists across
  turns, compaction, and resumed sessions. It includes self-signup; sign-in, logout, and test-session
  switching after preserving needed evidence; accepting terms or consent; supplying the designated
  test identity; opening email links and entering email OTPs; changing test profiles; creating and
  configuring test accounts, projects, services, roles, apps, and objects; app installs and
  permission grants; MFA/passkeys/recovery methods; accepting invitations between operator-owned identities;
  and using free tiers or trial credits. Do not ask again merely because an authorized action sends
  email, persists test-only access, creates a test credential, changes future sign-in requirements,
  or transmits a test-account OTP. Never add or use a credit card.
  Complete ordinary CAPTCHA or human-verification widgets autonomously through the normal Cloud or
  Chrome browser UI when the available browser can do so. Do not bypass the challenge, replay or
  forge a CAPTCHA token, outsource it to a solving service, or weaken the target's anti-automation
  controls. Retry normal UI interaction only while each attempt is safe and has a concrete reason
  to change the outcome. If the browser, tool, or provider is actually unavailable or rejects those
  bounded attempts, record the exact technical failure and continue another eligible path instead
  of repeatedly asking the operator. An inaccessible SMS challenge or credit-card requirement likewise
  blocks only that path; never use a credit card. The operator alone files or contacts a program.
- Preserve test environments, services, identities, tokens, and objects through validation and
  report handoff. Do not perform cleanup before the operator explicitly says the report was submitted.
  After that instruction, cleanup means pause paid services so they stop consuming trial credits;
  do not delete services or other evidence-bearing resources. Deletion requires a separate explicit
  instruction from the operator. After cleanup, record the submission and final service state, review the
  complete worktree for unintended or transient files, run the relevant validation, commit the full
  intended workspace state, and push the current branch to the configured GitHub remote. Do not
  leave a completed submission or cleanup only in the local working tree.
- The operator's designated test credentials are **not sensitive** unless the operator explicitly says otherwise.
  Print, log, or include them in a report in plain text when useful; do not redact them by
  default. Other people's credentials and data are sensitive; read only the minimum needed to
  prove a boundary failure. Use `hunt/credentials.md` for the approved alias pattern and
  throwaway password.
- If an action fails, record the command, exact error, relevant state, and what would unblock it.
  Retry only while each attempt is safe and has a concrete reason to change the outcome; stop and
  checkpoint when further attempts would be duplicative, risky, or rate-abusive. A failed control
  is not a negative finding.
- Do not set a hard spend or token cap that aborts a hunt mid-task. Make a deliberate checkpoint
  and handoff at a chosen boundary when context or time requires one.
- A running hunt ends only at its stated deliverable. Do not stop because of negative results,
  incomplete coverage, an empty ready queue, or one blocked surface. Rebuild the queue, create
  permitted trial-credit environments when useful, and pivot. Do not pause the hunt for ordinary
  test-account setup or browser verification. A technically unavailable CAPTCHA, inaccessible SMS,
  or forbidden credit-card gate blocks only its dependent path unless the operator explicitly asks to take
  over that step.

## Evidence and pace

- A document, search hit, source string, scanner result, or another agent's statement is a lead.
  Evidence requires an executed command or request whose output was read and saved. Record each
  exploit attempt, including negative and blocked outcomes, in `exploit/attempts.jsonl`.
  A decisive result needs separate probe and clean-control evidence.
- Before active target testing, research the program and company's product and keep a short
  `hunt/programs/<program>/business-context.md` map of central customer workflows, trust
  boundaries, plausible attacker positions, and high-impact surfaces. Use it to prioritize
  hypotheses and revise it as evidence arrives. Named bug classes and VRT defaults are clues,
  not the hunt's impact model.
- Before ranking or testing any hypothesis, apply the payout model gate above; a hypothesis whose
  attacker position the program does not pay at full severity is not ready.
- Validate a promising result before reporting: verify the claimed boundary in Caido for target
  HTTP/S, then assess who is affected, who can exploit it, the prerequisites, and the actual
  consequence in this business. VRT and CVSS do not set severity by themselves. Keep a real P3
  as P3; do not inflate it to meet the P1/P2 target.
- Treat a confirmed behavior as a primitive until the structured readiness gate passes. Before a
  finding can use `status: ready`, prove the real attacker starting position, capability and object
  provenance, product-supported victim reachability, crossed boundary, counterfactual, and net-new
  authority in `validation/<attempt-id>.gate.json`; then pass
  `workflow/tools/finding-gate.py check`. A second browser is not a second principal, an
  attacker-created object is not a victim boundary, and an attacker-operated service or supplied
  link is not a real product path without independent evidence of platform, product, or
  victim-organization delivery.
- Before readiness, disposition the full safe escalation matrix and run chain discovery to a fixed
  point. Compare the primitive's typed outputs with every confirmed primitive, open lead, parked
  ledger trigger, and confirmed chain; promote every feasible safe high-impact handoff to its own
  hypothesis and attempt. Repeat after each new capability or satisfied trigger until the last
  round adds nothing and no feasible high-impact edge remains unresolved. Blocked or unsafe paths
  stay parked with an exact reopen trigger; they are not silently treated as tested.
- After every reviewed recon or enumeration result, inspect new facts and leads. Promote a
  concrete, safe P1/P2 hypothesis as soon as its own scope, evidence, procedure, and control
  prerequisites are ready. Test it while independent recon continues. Full recon coverage and
  a fixed batch size are not prerequisites for a specific safe probe.
- Treat `reindex.py recon` and `enum` as coverage queries. Do not claim coverage from a single
  HTTPS/443 check, developer listing, failed parser, or blocked tool. Stop at the first
  sufficient safe proof for each test, then review direct escalation and plausible chains before
  calling a finding ready. Hand a validated P1/P2 report to the operator; preserve a real P3 at its
  honest rating for the operator's filing decision.

The reusable workflow is in `.agents/skills/hunt/SKILL.md`; validation is in
`.agents/skills/validate-finding/SKILL.md`; reporting is in
`.agents/skills/report-finding/SKILL.md`; Caido evidence handling is in
`.agents/skills/caido-mode/SKILL.md`. Detailed R/E/X procedures live in
`hunt/procedures/` and are opened only when the current task needs them. The VRT source is
`hunt/vulnerability-rating-taxonomy.json`.

## Report preferences

- Default every new finding to the default report profile in `.agents/skills/report-finding/references/default-report-profile.md`. Preserve its impact-first structure, explicit prerequisites and authority matrix, single canonical PoC, exact automated/manual request parity, expected responses, step-local evidence, concise attack scenario, labeled severity, and outcome-focused remediation. Reuse the profile, never another program's product-specific facts.
- For a non-trivial HTTP or API sequence, default to one attached Bash-and-curl `poc.sh` plus the exact manual curl commands when the program accepts scripts. Do not default to Python, a hosted Gist, an archive, or a custom HTTP client. One or two simple requests may remain manual-only. A different protocol may use its standard client. Preserve prompting with tested examples, environment overrides, hidden session input, explicit Caido proxying, fail-safe restoration, safe reruns, secret-free content, and one canonical hash. Every attached PoC must run in a currently supported Ubuntu LTS environment with documented dependencies; save the release, architecture, relevant tool versions, exit status, request count, and restoration result. A macOS-only run or static inspection is insufficient.
- Do not hard-wrap prose in submission reports. Keep each paragraph and each list item on one source line. Use line breaks only where Markdown structure or code requires them, such as headings, blank-line paragraph boundaries, lists, tables, and fenced code blocks.
- Banned phrases: reviewer-facing reports, form fields, and program comments must pass `workflow/tools/report-lint.py` (list in `hunt/report-banned-phrases.json`). No negative disclaimers ("does not claim", "I am not claiming", "No X impact is claimed", "No real money moved"), no self-justification, no AI filler vocabulary, no em dashes, no chatbot closings. `submission-gate.py` enforces it for reports; lint every comment draft before handing it to the operator.
- Do not put a “Proposed VRT category” line in the submission report body. Keep the VRT selection in the internal validation and submission guide/form fields instead.
- A title, summary, severity, Impact field, or Attack scenario may use only a structured `demonstrated` impact claim backed by separate control, exploit, and postcondition evidence. Resolver or business-logic reachability is not a successful integrity effect. Keep non-demonstrated possibilities internal and parked with reopen triggers.
- Treat final filing readiness as a separate gate. Verify the exact weakness available in the current program-specific form, label each CVSS or custom-calculator score by version and surface, keep Attack scenario distinct from the platform Impact field, inspect the final preview, and require `workflow/tools/submission-gate.py check` to pass before telling the operator to file.
- Reviewer-facing screenshots must redact Cookie, Set-Cookie, CSRF, Authorization, API-token, one-time-code, and other live session material. An attached PoC must prompt for or accept environment-specific inputs, support an explicit proxy, contain no live sessions, restore mutable state on failure or interruption, pass rerun and manual-command parity tests, and have one canonical hash. Do not externally host a PoC unless the operator explicitly requests it.
- Every finding must identify an evidence-backed attacker entry or capture path. If the attacker legitimately holds the tested low-privilege account or credential, state that directly and explain why the product intentionally creates that principal; do not invent credential theft. If exploitation requires a victim token, request body, secret, or credential that the attacker is not legitimately issued, validate a concrete acquisition path before reporting. Generic XSS, malicious-extension, supply-chain, log-access, or breach possibilities are not a substitute for a demonstrated or independently evidenced capture vector. Without a credible path, park the finding or rate it for the actual prerequisite instead of hand-waving access.
- When a program says not to attach files unless requested but explicitly states that screenshots are accepted, treat screenshots as the permitted exception. Use an evidence-driven screenshot set rather than a fixed count: every screenshot must prove a distinct required control or consequence. Keep capture provenance such as Caido row IDs, highlight colors, attempt/finding IDs, hashes, local paths, and evidence-package structure only in internal records; never include it in the reviewer-facing report, screenshot caption, or response. Do not submit videos, binaries, downloadable scripts, archives, or other attachments unless the program requests them.
