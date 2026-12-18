---
name: r0-scope-and-ownership
description: Establish program policy, explicit exclusions, seed assets, ownership evidence, and scan rate before active recon.
phase: recon
---

# R0 — scope and ownership

The director supplies the program slug, platform, official policy location, and any seed assets.
This step requires judgement about attribution, so the director resolves ownership; a worker may
collect the evidence but must not declare a host owned from a tool hit alone. Work from the repo
root. `exclusions.md` is the only blacklist. `scope.md` is a starting point, never an allowlist.

1. Copy `hunt/programs/_template/` to `hunt/programs/<program>/` if the program directory does not
   exist. Read the current official policy and any program asset export. Record exact wording,
   source, and date in `scope.md`. Run `bbscope <platform> --oos -o tdu` as a cross-check when that
   platform is supported; the command has no program selector, so select the intended program by
   its URL before using any row. Save its output under `recon/raw/`. **Pass:** the official policy
   and selected export are identified. **Block:** policy or export cannot be read, or they conflict
   in a way that changes authorization; record the exact conflict for the operator.

2. Replace `Read: YYYY-MM-DD` in `exclusions.md`. For every explicit exclusion, add one object to
   its `jsonl` block with `type`, `value`, and exact `quote`. Leave the block empty if there are
   none. Run the ingest command on empty input to validate the block:

   ```sh
   python3 workflow/tools/recon-ingest.py --program "$PROGRAM" --type asset \
     --format plain --kind host --surface web --source policy < /dev/null
   ```

   **Pass:** exit 0 and `added 0`. **Block:** parse or date error; do not enumerate until fixed.

3. Put official seed hostnames in `recon/raw/seed-hosts.txt`, one per line. Pipe them through the
   same ingest command with that file on stdin. **Pass:** the reported `added` and `skipped`
   counts account for every nonblank seed. **Block:** invalid identifier or exclusion mismatch.

4. For an explicit `policy_allowlist`, the official exact target, wildcard, or network entry
   in `scope.md` is the ownership basis. Apply exclusions and DNS/IP preflight; do not require a
   manually fed ownership fact for every listed child. For a blacklist or provenance program,
   verify each seed domain or IP against the program identity and creation evidence. `asnmap`
   may assist attribution but a shared IP, CDN address, or search hit alone is not ownership.
   Save executed output under `recon/raw/` and record the basis in `scope.md`. Where ownership
   depends on an observed fact, write it through the ingest command:

   ```sh
   jq -nc --arg a "$HOST" --arg e "scope.md:<line or source>" \
     '{asset:$a,area:"ownership",key:"verified",value:true,evidence:$e}' |
     python3 workflow/tools/recon-ingest.py --program "$PROGRAM" --type fact --source r0
   ```

   **Pass:** the official listed-target basis or an ownership fact exists with evidence.
   **Block:** attribution is unresolved; leave the asset as a candidate rather than testing it.

5. Record the policy's rate limit, testing windows, and any special conditions verbatim in
   `scope.md`. The director supplies a numeric rate for later active tools. If the policy gives no
   number, the director chooses a rate and records the reason. Mark this pass complete in
   `recon/passes.jsonl` with `procedure: "r0-scope-and-ownership"`, `target` as the program slug,
   `status: "complete"`, and the seed ingest's exact `added` count. **Pass:** scope, exclusions,
   applicability, the appropriate ownership basis, and rate are recorded. Otherwise mark `blocked` with the exact
   obstacle and stop.

   Use `python3 workflow/tools/recon-ingest.py --program "$PROGRAM" --pass-procedure
   r0-scope-and-ownership --target "$PROGRAM" --status complete --new-assets "$ADDED"`.
