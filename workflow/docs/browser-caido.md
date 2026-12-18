# Codex browser through Caido

Use only the two guarded routes for target work. Both use one profile per test identity under
`~/.codex-bb-chrome/` and a ban-list PAC: hosts the program explicitly marks out of scope (such as
`cdn.example.com`) are blocked inside the browser; everything else goes through Caido at
127.0.0.1:8080. Only in-scope hosts are tested.

- Codex in Chrome: `python3 workflow/tools/chrome-profile.py launch --program <p> --identity <id>`,
  with the Codex extension installed in that profile.
- Playwright: `python3 workflow/tools/browser.py check|replay ...` (headless, installed Chrome).

Do not use the Playwright MCP server or any other browser with a plain `--proxy-server` flag: it
loads excluded and telemetry hosts. One profile is open in only one browser at a time. Run the
program's target preflight before navigation, obey its rate and exclusions, and do not follow an
unverified cross-host redirect.

Verify the route once with an authorized, bounded page load: read the browser
result, then query `workflow/tools/caido search` for the same host and path at
the matching time. Export the original request and response with
`workflow/tools/caido raw`. If no matching pair appears, the browser route is
blocked; do not treat a browser screenshot or Playwright network log as Caido
evidence. An ordinary CAPTCHA may be completed autonomously through the normal
Cloud or Chrome UI, but the resulting target request still needs its matching
Caido pair. Never bypass, forge, replay, or outsource the CAPTCHA. Retry only
while each attempt is safe and has a concrete reason to change the outcome. If
the available browser or provider still cannot complete it, record that exact
technical blocker and pivot.

This is setup guidance, not confirmation that the current Playwright server
has been restarted or that its browser traffic has been captured. The Caido
CLI's `auth-status` checks its API connection; it does not prove a browser is
using the proxy.
