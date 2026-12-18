# Phase contract

How a hunt advances. Read with `AGENTS.md` and `.agents/skills/hunt/SKILL.md`.

**A phase belongs to an `(asset, surface)` pair, not to a program.** One host can be in exploit
while another is still in recon. If a phase belonged to the program, the director would stall every
asset behind the slowest one.

## The pipeline

```
recon   -> assets + surfaces
enum    -> surface facts
             |
        [DIRECTOR: facts + leads -> ranked hypotheses]      judgement; plan challenges
             |
exploit -> attempts (result + evidence) + leads
             |
        [MAIN AGENT: confirmed attempts -> chains]          judgement, read-only challenge
             |
validate -> verified claim + business-risk assessment
             |
report  -> findings
```

Recon and enum produce **facts**. Exploit consumes **hypotheses**. A worker never invents a
hypothesis; it executes a named procedure against one. That is "procedures for verification,
judgement for selection" made mechanical.

The recon and enum `ADVANCE READY` queries measure coverage. They do not gate a specific
exploit procedure once its own evidence, scope, and clean-control prerequisites are satisfied.
The director may approve that hypothesis while recon and enum continue on the same or other
assets, subject to host/account resource and rate limits.

## Advance conditions

An advance condition is a **query against state**, never an agent's opinion. "Recon is done" means
the query returns nothing outstanding.

### recon

- **in:** `scope.md`, `exclusions.md`, `applicability.md`
- **out:** asset, port, HTTP, fact, and pass rows in JSONL
- **advance when:** `reindex.py recon` reports `ADVANCE READY: yes`: R0 is complete, each host's
  R1 discovery has converged, no asset lacks required evidence, no recon pass is blocked, and the
  latest discovery pass added no new assets. A scan with no open ports or no JavaScript writes an
  explicit `none_found` fact. A missing row never means none.
- **re-enter when:** a new hostname appears from a TLS certificate SAN, a JavaScript bundle, or
  history. Recon is a loop. Re-entry reopens recon for the new asset only, not for the program.
- **role:** main agent or a bounded Codex subagent for independent work

### enum

- **in:** assets with `surface` set
- **out:** evidence-backed `surface_fact` rows and completed or blocked `enum_pass` rows
- **advance when:** `reindex.py enum` reports `ADVANCE READY: yes`. Each indexed asset/surface
  needs an E1 or E5 entry-point inventory, E2 inputs, E3 authentication, and E4 objects. A
  completed pass and a positive or explicit `none_found` fact are required for each area. If
  authentication exists, E3 also records a role matrix. `applicability.md` must decide each
  surface; a declared present surface needs an asset. A blocked pass cannot count as a negative.
- **re-enter when:** a new asset or a new endpoint appears
- **role:** main agent or a bounded Codex subagent, except `roles` and `objects` which the main agent reviews — they are the
  foundation of every authorization finding

For `web` and `api`, the entry-point area is `endpoints`. For `mobile-android`, `mobile-ios`,
`desktop`, `firmware`, `on-prem`, and `source`, it is `entrypoints`. E2, E3, and E4 apply to all
surfaces, with explicit negative facts when an area is absent after completed inspection. The
index reopens those passes when a later entry-point fact is recorded. A new artifact version also
requires a new E5 review; the director checks `artifacts/MANIFEST.md` for that version change.

### hypothesis gate (not a phase)

- **in:** surface facts, open leads, the VRT, and `business-context.md`
- **out:** `hypothesis` rows, each with basis fact or lead IDs, a rationale, a rank, and one installed procedure
- **rank by:** observed boundary, plausible attacker position, real customer/business consequence,
  reachability, and readiness for a safe probe/control; the vulnerability name alone is insufficient
- **advance when:** `reindex.py queue` lists the director's open hypotheses, or no candidate has been approved
- **role:** the main agent approves and ingests each evidence-backed hypothesis. An independent
  Codex read-only challenge may run alongside a safe probe and at later review points;
  its pending or rate-limited response is not an approval gate for that probe. The non-destructive,
  test-only state changes listed in `AGENTS.md` are already approved and must not be relabeled as
  consequential merely because they send email, persist test access, create a test credential, or
  change future sign-in. A materially different action outside that standing authorization requires
  the operator's exact direction before dispatch; scope expansion, third-party state, destructive effects,
  credit-card use, and filing or contacting a program remain forbidden by this harness.

The rationale is mandatory and is the novelty audit trail: it records *why* this asset and this
class might be vulnerable, so you can later see which reasoning produced P1s and which produced
nothing.

### exploit

- **in:** one hypothesis and its named procedure
- **out:** `attempt` rows with `confirmed`, `ruled_out`, `blocked` or `inconclusive`, plus evidence
  and any `lead` rows
- **advance when:** no approved hypothesis remains open, and every `blocked`
  attempt has been escalated. `inconclusive` also remains open for director review.
- **re-enter when:** a new hypothesis is created, or a blocker is resolved
- **role:** main agent or a bounded Codex subagent

`blocked` is **not** `ruled_out`. A blocked attempt returns to the queue once the blocker is fixed.
Conflating them turns a harness failure permanently into "no vulnerability here".

### chain

- **in:** confirmed attempts, open leads, `exploit/primitives.jsonl`, and `exploit/bridges.jsonl`
- **out:** tested combinations as attempts and verified `chain` rows; parked combinations as
  `blocked`/`parked` bridge rows with a specific reopen trigger; ordered fixed-point rounds in the
  candidate's readiness gate
- **advance when:** every relevant confirmed capability has a documented typed-output/input review
  against every other confirmed primitive, open lead, confirmed chain, and parked trigger; every
  feasible safe high-impact edge has its own attempt; and the last round adds no capability,
  satisfies no reopen trigger, and leaves no feasible high-impact edge unresolved
- **role:** main agent, with an independent Codex review when useful

### validate

- **in:** a promising attempt or chain, its original probe and separate control, and program policy
- **out:** an internal note under `validation/` with the verified claim, affected population,
  attacker position, object/capability provenance, product-supported reachability, counterfactual,
  net-new authority, business consequence, VRT path, and justified severity estimate; a structured
  `validation/<attempt-id>.gate.json` for a reportable candidate
- **advance when:** the behavior and relevant controls are verified, the real attack path is
  evidenced, every report-driving consequence is a structured demonstrated impact claim with
  control, exploit, and postcondition evidence, every escalation dimension is disposed, the fixed-point chain review passes
  `workflow/tools/finding-gate.py check`, and the evidence package is reviewed; otherwise record
  the exact blocker, park condition, or uncertainty. P1/P2 is a target, not a reason to inflate a
  valid P3
- **role:** main agent uses `.agents/skills/validate-finding/SKILL.md`

### report

- **in:** a confirmed attempt or chain with a risk-calibrated validation note, reviewed evidence
  package, and passing structured readiness gate
- **out:** a finding in `findings/`, written by the `report-finding` skill
- **advance when:** the finding satisfies the `report-finding` self-check, including a PoC that
  prompts for anything machine-specific, supports a proxy, restores mutable state on failure, and
  matches the manual commands; `reindex.py build` accepts its `status: ready`; and the final saved
  platform draft passes `workflow/tools/submission-gate.py check` with live weakness/score fields,
  redacted attachments, resolved `F` markers, and an inspected final preview
- **role:** main agent drafts and checks with the `report-finding` skill. The operator files.

## Record schemas

**Do not read the ingest tool to learn field names.** Run:

```bash
python3 workflow/tools/recon-ingest.py --schema
```

It prints the required fields per `--type`, the destination file, and the conditional rules, and
it needs no other argument. `source`, `first_seen` and `id` are filled for you.


Structured state is JSONL. One object occupies one line. The files below are committed and are the
source of truth; `workflow/tools/reindex.py build` creates a disposable SQLite projection. Program
name comes from the directory and is not manually copied into each row. Every row has `source` and
`first_seen`. An asset's identifier is its hostname or URL; the index uses `(kind, identifier,
surface)` within a program so one host can have web and API work separately. There is no assigned
asset number. Other records carry a stable `id` where the row has no natural key.

| File | Required fields | Purpose |
|---|---|---|
| `recon/assets.jsonl` | `kind`, `identifier`, `surface`, `source`, `first_seen` | hosts, URLs, apps, repos, binaries |
| `recon/ports.jsonl` | `asset`, `port`, `protocol`, `source`, `first_seen` | open service observations |
| `recon/http.jsonl` | `url`, `asset`, `surface`, `status`, `response_path`, `sha256`, `body_sha256`, `source`, `first_seen` | HTTP observations, including 401 and 403 |
| `recon/passes.jsonl` | `id`, `procedure`, `target`, `status`, `new_assets`, `source`, `first_seen`; `blocker` when blocked | completed or blocked procedure passes |
| `enum/facts.jsonl` | `id`, `asset`, `area`, `key`, `value` or `none_found`, `source`, `first_seen`; `surface` for JS and enum areas | positive and explicit negative facts |
| `enum/passes.jsonl` | `id`, `procedure`, `target`, `surface`, `status`, `evidence`, `source`, `first_seen`; `blocker` when blocked | completed or blocked enumeration passes |
| `exploit/hypotheses.jsonl` | `id`, `asset`, `surface`, `vuln_class`, `procedure`, `rank`, `rationale`, `basis` (fact or lead IDs), `created_by: director`, `source`, `first_seen` | director's ranked work |
| `exploit/attempts.jsonl` | `id`, `hypothesis`, `procedure`, `asset`, `surface`, `result`, `observation`, `evidence`, `model`, `source`, `first_seen`; separate `control_evidence` for decisive results, exact `blocker` when blocked, and typed `capability_output` for confirmed results | verified attempts, typed chain outputs, and blockers |
| `exploit/leads.jsonl` | `id`, `asset`, `observation`, `status` | observations outside a worker procedure |
| `exploit/chains.jsonl` | `id`, `title`, `impact` | director's confirmed chains |

Among observation records, only findings are Markdown; policy and context files such as
`scope.md`, `exclusions.md`, and `applicability.md` also remain Markdown. A finding's frontmatter
holds its `id`, program, severity, VRT id, status, and the IDs of supporting attempts or chains.
Its body follows the `report-finding` skill.
Supporting raw responses live under `recon/raw/` and are gitignored; the JSONL row carries their
relative path and SHA-256. A `blocked` attempt records the exact blocker. It remains eligible for
retry after the blocker is fixed and is never rewritten as `ruled_out`.

Exploit raw requests, responses, and local artifact output live under `exploit/raw/` and are
gitignored. The attempt row references program-relative files there. The index rejects a decisive
attempt without a separate control evidence file; the worker still has to inspect the actual
responses before declaring a result. A confirmed or ruled-out attempt closes its hypothesis.

### Writing recon rows

Use `workflow/tools/recon-ingest.py` as a streaming gate. It reads tool output from stdin, verifies
the dated `exclusions.md`, normalises natural keys, rejects excluded identifiers, and appends only
new rows. A failed input validation appends no rows. For plain hostname output:

```sh
subfinder -d example.com -silent |
  python3 workflow/tools/recon-ingest.py --program example --type asset --format plain \
    --kind host --surface web --source subfinder
```

For ports, HTTP observations, facts, leads, and pass results, pipe one JSON object per line with
the required fields in the table. `http` ingestion checks that `response_path` exists under the
program's `recon/raw/`, computes raw `sha256` for evidence and `body_sha256` for deduplication,
and copies the response to a content-addressed snapshot so a later probe cannot overwrite it.
The ingest summary reports added and skipped
rows. A run that fails or returns no records must be recorded as a blocked pass or explicit
`none_found` fact only after its command output has been read.

For a completed procedure pass, run `python3 workflow/tools/recon-ingest.py --program "$PROGRAM"
--pass-procedure "$PROCEDURE" --target "$TARGET" --status complete --new-assets "$ADDED"`.
For a blocked pass, use `--status blocked --new-assets 0 --blocker "$EXACT_ERROR"`. Read the
summary; a new pass must report `added 1`.

### Writing enum rows

Enum facts use the same ingest command with `--type fact` and require `asset`, `surface`, `area`,
`key`, `evidence`, and either `value` or `none_found: true`. Use areas `endpoints`, `entrypoints`,
`inputs`, `auth`, `roles`, and `objects`. The evidence path names an observed request/response,
parsed declaration, role matrix, or completed negative inspection; a tool suggestion is a lead.
Record a completed or blocked pass with `--enum-pass-procedure`, `--target`, `--surface`,
`--status`, and `--evidence`; a blocked pass also needs `--blocker` with the exact failure. Build
the index, then run `workflow/tools/reindex.py enum --program "$PROGRAM"` to see what remains.

`exclusions.md` is the policy gate for explicit target exclusions. For an `allowlist` program,
its `policy_allowlist` rule encodes exact hosts, wildcard suffixes and CIDRs from the official
in-scope list; unknown hosts/IPs are rejected rather than treated as ownership. Cross-host
excluded URL paths use `url_path_prefix`, and explicit host/CIDR carve-outs still apply.
`scope.md` preserves the verbatim target list and attribution source. An exact or wildcard
listed target supplies the allowlist ownership basis without a per-host fact; a discovered
hostname remains a candidate until its match, exclusions, and DNS/IP preflight are checked.

### Writing exploit rows

Read `exploit-procedure-contract.md` and choose a specific `x-*` procedure from the
director-approved hypothesis. Pipe one JSON object per line into
`workflow/tools/exploit-ingest.py --program "$PROGRAM" --type hypothesis|attempt --source "$SOURCE"`.
The hypothesis must cite existing fact or lead IDs, and the procedure must match its surface and
vulnerability class. Attempts inherit asset, surface, and procedure from the hypothesis. The
command filters explicit exclusions, checks evidence files, and deduplicates hypotheses. Build
the index and read `reindex.py queue` and `reindex.py blocked` after ingestion.

## Procedures

A procedure is a reference under `hunt/procedures/<name>.md`. Frontmatter includes `phase: recon`
or `phase: enum` for those references. Exploit procedures also include `surface` and `vuln_class`; an
approved hypothesis naming one of those procedures enters the exploit queue. The assigned agent executes each step and records its pass or fail
signal. Steps that assert an observed response must come from a captured response, not from a
tool manual or an inference.
