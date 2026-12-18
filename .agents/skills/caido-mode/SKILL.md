---
name: caido-mode
description: Query and export original Caido HTTP history, reuse captured authentication for proxied tests, and organize confirmed evidence in named findings and replay collections. Use during an authorized hunt when target HTTP evidence is needed.
---

# Caido mode

Read `AGENTS.md`, the program policy, and `hunt/procedures/caido-proxy.md` first. Use the
Codex-local CLI at `workflow/tools/caido` for Caido API actions. Its dependencies are pinned in
`.agents/skills/caido-mode/scripts/package-lock.json`; run `npm ci` there if missing. The CLI
uses the current Caido instance and keeps its authentication under `~/.codex/caido/`, outside
the repo. Never print a Caido access token or put a PAT in a command argument. If auth must be
configured again, use `workflow/tools/caido setup --stdin` with the PAT supplied on stdin.

## Original evidence

Send every active target HTTP/S request, including browser requests, through the Caido proxy.
For browser work, read `workflow/docs/browser-caido.md` and verify that the specific browser
instance is proxied before target navigation.
Run target preflight and respect program rate and exclusions before sending. Query history with
`workflow/tools/caido search '<HTTPQL>' --compact`, inspect the chosen row with
`workflow/tools/caido get <id>` and `get-response <id>`, and export its original request and
response bytes with `workflow/tools/caido raw <id> --out <request-path>` and
`workflow/tools/caido raw <id> --response --out <response-path>` to the program's phase `raw/`
directory. Confirm host, method, path, status, and that
the row is original. A curl output or SQLite query alone does not establish the original Caido
history pair. Keep the probe and clean control as separate original pairs.

Use `workflow/tools/caido auth-status` or `health` to check the local connection. If the API is
unavailable, record the exact blocker; do not silently fall back to
direct target traffic or fabricate a history ID. Read-only SQLite inspection can diagnose Caido
state, but it is not the normal evidence API.

For a test that needs captured auth, `workflow/tools/caido export-curl <id> --config` creates a
static internal curl config containing the proxy and captured identity headers. Use it only for
the same authorized test account and target. Supply each request's correct content type. Save
the request and response; check the new original history ID after the proxied curl. Do not hand
The operator a PoC that depends on your local config path. `report-finding` requires a self-contained
reproduction, using standard-client commands by default and a portable script only when the
validated sequence genuinely needs automation.

## Handoff

After `validate-finding` confirms a result, create a Caido finding for the original request.
Put supporting requests in named replay sessions and a named collection when available. For each
screenshot-worthy original row, assign a distinct highlight color, capture a legible view of the
request or response that proves its one material fact, and record the color, history ID, saved
image, and byte-exact request/response paths in the finding evidence-package index. Inspect the
saved image before handoff. A replayed or edited request is never described as the original
evidence.

Use `workflow/tools/caido --help` for command flags. Do not use the CLI's broad fuzzing or
intercept features as a shortcut around the program policy or the Caido-only route.
