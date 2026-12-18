---
name: r1-subdomain-enum
description: Run passive and gated brute-force hostname discovery, preserve raw output, and ingest only non-excluded candidates.
phase: recon
---

# R1 — subdomain enumeration

Input from the director: program slug, discovery apex, the exact official wildcard target
citation or other verified ownership basis, numeric request/DNS rates, and the dated
`exclusions.md`. Run from the repo root. Use `set -o pipefail` so a failed discovery tool
cannot look like a successful empty result. Discovery of child names is research, not active
testing of the apex. The apex itself may be excluded from active testing even when its children
match a listed wildcard. New names are candidates until scope preflight and R0 verify each one;
R3 and R4 will refuse active observations without that evidence.

1. Check R0's completed pass and the exact `scope.md` wildcard entry naming this apex, or a
   separate evidence-backed apex ownership record under a scope model without explicit wildcard
   targets. **Pass:** both exist with evidence. **Block:** either is absent; do not continue on
   an assumed apex. Do not create a testable apex asset merely to run passive discovery; a
   wildcard authorizing child hosts need not authorize requests to the apex itself.

2. Run `subfinder -d "$APEX" -silent -rl "$RATE"` and `amass enum -d "$APEX" -o
   "$P/recon/raw/amass.txt" -dns-qps "$DNS_RATE"`. Save the subfinder stream to
   `recon/raw/subfinder.txt`. Read exit codes and stderr separately. Pipe each resulting hostname
   file through `recon-ingest.py --type asset --format plain --kind host --surface web`, with the
   appropriate `--source`. **Pass:** each command exited 0 and the ingest summary accounts for its
   nonblank lines. **Block:** an error; record the command and exact output, then escalate under
   the three-attempt rule. Zero results is a measured result only if the command completed.

3. Check wildcard DNS before brute force. Generate three random names under the apex and query
   them with `dnsx -a -resp -j -rl "$DNS_RATE"` using the supplied DNS rate. Save the JSONL and read all three
   responses. If arbitrary names resolve to a common answer, record a `wildcard` fact and skip
   the brute-force track for this apex. If the probe fails or its meaning is unclear, mark the
   brute-force track blocked; never ingest millions of possible wildcard matches.

4. If no wildcard was observed, require nonempty public and trusted resolver files. The operator deferred
   creating these, so a missing file blocks only this track and must be reported. Do not run
   active `--check-target` on the research-only apex: a child wildcard may leave the apex itself
   out of scope. Ingest candidates through the program's exclusion filter, then preflight each
   interesting child host and re-run R0 attribution before any active probe.
   `puredns bruteforce <wordlist> "$APEX" --resolvers "$PUBLIC" --resolvers-trusted "$TRUSTED"
   --rate-limit "$DNS_RATE" --write "$OUTPUT"` for, in order, the 5k, 20k, 110k, and
   `dns-Jhaddix.txt` lists in `~/SecLists/Discovery/DNS/`. `puredns` also performs its own
   wildcard filtering and trusted validation. Read each exit code and the written result before
   piping it to the asset ingest command with `--source puredns`. **Pass:** every attempted tier
   completed and its ingest counts were read. **Block:** resolver or tool failure; stop this track
   and preserve the raw output.

5. `gungnir -r <root-domain-file> -j` is a continuous CT monitor. Run it only as a separately
   supervised pass with a chosen stop boundary and raw JSONL capture; it is not a finite command
   whose silence means no names. Review its actual output fields and ownership before ingest.
   Record a pass row for each finite track with its exact added count. Re-run R0 attribution for
   every new host before active probes.

   Use `python3 workflow/tools/recon-ingest.py --program "$PROGRAM" --pass-procedure
   r1-subdomain-enum --target "$APEX" --status complete --new-assets "$ADDED"` after all required
   tracks complete. A missing resolver records a blocked pass with `--status blocked --new-assets 0
   --blocker "$EXACT_ERROR"` and is escalated; passive results already captured remain available.
