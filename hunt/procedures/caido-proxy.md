---
name: caido-proxy
description: Capture in-scope requests and responses through the local Caido proxy when a hunt needs live HTTP evidence.
---

# Caido evidence route

Read `AGENTS.md`, `.agents/skills/caido-mode/SKILL.md`, and the program policy first. A target HTTP/S request that did not pass through
Caido cannot support a finding. Its local HTTP proxy is `http://127.0.0.1:8080` unless the operator's
current setup states otherwise. Check that the process is reachable locally before an active request.
A reachable proxy is not target authorization; run `recon-ingest.py --check-target` for the
exact target and obey the program rate/window.

For a bounded request, use an explicit proxy and save headers/body without following redirects:

```bash
curl --proxy http://127.0.0.1:8080 --insecure --silent --show-error \
  --max-time 20 --dump-header <headers-path> --output <body-path> \
  --write-out '%{http_code}' '<preflighted-url>'
```

Set the method, headers, and test-account cookie only as the approved procedure requires. A
browser used for signup or testing must also use Caido; see
`workflow/docs/browser-caido.md` for the Codex Playwright setup and verification.
Save the command or request inputs. Query the original request through `workflow/tools/caido`
history, then export its unmodified request and response with `raw <id> --out <path>` and
`raw <id> --response --out <path>` under the program's `recon/raw/`, `enum/raw/`, or
`exploit/raw/` directory, and read the response. Record its history ID when available. The
saved curl body alone does not prove what Caido received. Read-only SQLite inspection can
diagnose Caido state, but use the Caido API for normal evidence retrieval. If history or export is unavailable,
record an exact blocker; do not call the request confirmed evidence. Do not replay or alter a
request just to produce a better-looking record.

Keep the probe and clean control in separate files. After `validate-finding` confirms a result,
create a Caido finding on the **original** request and group its original history entries in a
named collection or replay session when the current Caido interface supports it. Mark the
original confirmed request red for the operator's screenshot if the UI supports this, verify the visible
colour, and give the operator the finding title, collection name, history IDs, and local evidence paths.
Never recolour an unconfirmed row or present a modified replay as original evidence. If a UI
operation is unavailable, record that limitation; the saved original evidence still determines
validation.

Do not send a bulk target HTTP/S scanner directly. Bound and proxy its requests within the
program rate when possible; otherwise leave that scanner method blocked and use narrower
proxied probes. Passive third-party research and DNS lookups are distinct from target HTTP/S
requests. A direct scanner hit is only a lead, never a validated target response.
