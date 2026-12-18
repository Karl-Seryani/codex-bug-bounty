---
name: feature-watch
description: Daily passive triage of new first-party product changes into deduplicated, payout-eligible leads for the active program.
---

# Feature watch

Run on demand or from a scheduled Codex automation. It reads public changelog feeds only. It never
sends a request to a target host, creates accounts, or changes target state; testing a lead is the
hunt's job, through Caido.

## Steps

1. `python3 workflow/tools/feature-watch.py fetch --program <p>`. It drops items already decided,
   items whose link or title is already in the program records, and the same feature posted on a
   second feed. Feed failures print `FEED FAILED`; record them in the digest, do not retry in a loop.
   It needs network access; if the sandbox blocks it, record that and stop.
2. Read `payout-model.md`, `chain-model.json`, `scope.md`, and the top of `business-context.md`.
   Then `feature-watch.py inbox --program <p>` and decide **every** pending item:
   - **lead** when the change adds or alters an in-scope surface that an attacker position allowed by
     `payout-model.md` can reach and a plausible bug class leads to a `chain-model.json` goal. Typical signals: new
     redirect/`return_to`/callback parameters, new sign-in or account-linking flows, new
     unauthenticated or buyer-facing endpoints, new embeds, iframes, postMessage or WebMCP/agent
     tools, new file/URL fetchers (SSRF), new rich-text or HTML rendering, new tokens, OAuth or
     app-transfer flows, cross-tenant sharing, new cache or CDN behavior, new payment or credit
     logic a buyer can drive.
     `feature-watch.py lead --program <p> --item <id> --asset <in-scope host> --goal <goal token>
     --position <position payout-model.md allows> --classes <existing hunt/procedures x-* names> --observation "<what changed
     and why it can cross a boundary>" --first-probe "<one bounded probe with its clean control>"`.
     The observation names the concrete change; the first probe names what to send and what
     result would confirm or rule it out. You may read the linked vendor docs page for
     details; that is documentation, not target traffic.
   - **merge** when an existing lead or hypothesis already covers it (the `lead` command prints
     the ID when it detects one): `feature-watch.py merge --item <id> --into <id> --reason ...`.
   - **skip** for everything else with a one-line reason: reachable only from a position the program
     does not pay for (see the attacker-positions block in `payout-model.md`), a capped class,
     an out-of-scope asset, a region/hardware/marketing change, hardening that removes surface, or
     no path from an allowed position.
3. `feature-watch.py digest --program <p>`. It exits non-zero while any item is pending; finish
   the inbox first. The digest is the run's final message.

## Rules

- No duplicate records. The tool refuses a second lead for the same feature or an open lead with
  the same asset and a matching description; use `merge` rather than rewording.
- Do not edit `business-context.md` or `checkpoint.md`; the hunt folds accepted leads in when it
  promotes them. Leads stay `status: new` until the hunt promotes or dismisses them.
- A lead is not evidence. Never call a feed item a vulnerability.
- Reviewer-facing rules do not apply; still write plain observations without filler.
