# codex-bug-bounty

An agent workflow for authorized bug bounty hunting with OpenAI Codex. The model proposes and gathers evidence. Deterministic Python code decides whether a finding is real, in scope, worth reporting, and ready to file.

I built it after several months of hunting with AI agents taught me two things. First, models are good at finding leads and bad at judging them: they overrate severity, treat a second browser as a second user, and call a bug "cross-tenant" when the attacker owned both tenants. Second, a technically severe bug can still pay a small fixed amount if it falls into one of the program's capped classes, and every program caps different things. Both problems are cheaper to solve in code than in prompts.

## What the code enforces

- **One worker per task.** A coordinator agent turns hypotheses and open chain links into tasks on a shared board (`coord.py`) and launches a short-lived Codex worker for each one. A worker claims one task, which locks its host and test identity, runs it in its own Chrome profile, records the attempt with raw evidence, and stops. A ruled-out attempt on a goal gets a second look from a different agent.
- **Program scaffolding.** The `scaffold-program` skill reads each program's own policy, rewards table, severity calculator, and precedents or non-qualifying lists, and writes them into `payout-model.md` with exact quotes: how the program scores bugs, which attacker positions it pays at full severity, and every class it caps, fixed-pays, or excludes, each with a yes/no test. `program-check.py` refuses to start a hunt until that is complete.
- **Payout model gate.** Hypotheses are triaged against the program's payout model before testing, before validation, and at readiness. A finding cannot pass `finding-gate.py` unless every capped class is marked as not applying, with a reason.
- **Attacker positions per program.** Some programs cap any bug where the attacker already holds a role in the victim's organization; others pay full severity for exactly that kind of privilege escalation. Each program's `payout-model.md` declares which it is, and `exploit-ingest.py`, `finding-gate.py`, and the queue enforce that program's rule. Without a declaration, only outsider positions are allowed.
- **Computed identity, not claimed identity.** Each confirmed attempt names the acting identity and points to a raw response that proves it. Any overlap between the acting identity and the victim's scope makes the result an insider primitive.
- **Canary proofs.** A finding that reaches a goal must show a unique marker planted on one side and read on the other, in two separate raw files.
- **Deterministic chaining.** Each confirmed primitive records what it `requires` and `grants`. `chain-solver.py` computes what an outsider can reach, seeds "bridge" tasks for missing links, and blocks readiness while any bridge is open.
- **Brakes.** At most three attempts per hypothesis, no retesting a decided operation without a stated reason, and a required fresh angle after 15 straight negative results on one asset.
- **Kill review.** Three independent fresh-context subagents each try to refute the finding before it can pass validation. One `fail` from any of them sends it back.
- **Submission gate and report lint.** `submission-gate.py` checks the final report package. `report-lint.py` rejects AI filler, negative disclaimers, and other phrasing that reads as unreviewed model output.

The test suite (`workflow/tests/`, 100 tests) covers these gates.

## Layout

```
AGENTS.md                 Operating rules for the agent (scope, safety, gates, reporting)
.agents/skills/           Codex skills: scaffold-program, hunt, hunt-worker, coordinate,
                          validate-finding, kill-review, report-finding, feature-watch, caido-mode
hunt/procedures/          Recon (r*), enumeration (e*) and exploit (x*) procedures, loaded on demand
hunt/programs/_template/  Copy this for each program: scope, exclusions, payout model, auth, chain model
hunt/chain-bridges.json   Shared library of chain bridge patterns
workflow/tools/           Ingest, gates, chain solver, coordination board, browser and Caido helpers
workflow/portal/          Local read-only dashboard for a running hunt
workflow/tests/           Unit tests
```

## Getting started

1. Run the `scaffold-program` skill with the program's name and URL. It copies `hunt/programs/_template/` and fills in scope, exclusions, payout model, business context, chain goals, and test identities from the program's own pages, then runs `python3 workflow/tools/program-check.py <program>` until it passes.
2. Fill `hunt/credentials.md` with your test-account alias pattern. Keep it private.
3. Start Caido on `127.0.0.1:8080`. All active target traffic goes through it so every finding has original request and response evidence.
4. Open the repository as a Codex workspace and run the `hunt` skill with the program name.

Run the tests with `python3 -m unittest discover -s workflow/tests -v`. Setup sends no target traffic.

Hunt data (recon, attempts, evidence, reports) is written under `hunt/programs/<program>/`. If you hunt with this, use a private fork.

## Rules of use

Use this only on programs and assets you are authorized to test, within each program's policy. The agent rules forbid destructive actions, denial of service, social engineering, mass data extraction, and testing anything outside the recorded scope, and the agent never files or contacts a program itself.

## License

MIT, see `LICENSE`. The Caido scripts in `.agents/skills/caido-mode/` keep their own MIT license from Caido Labs.
