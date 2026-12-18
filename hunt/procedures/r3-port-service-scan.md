---
name: r3-port-service-scan
description: Confirm a verified HTTPS service through Caido without claiming a full port inventory.
phase: recon
---

# R3 — Caido-routed service confirmation

Input: program slug, one scope-verified HTTPS host, and the program's request rate.
Read the policy rate from `scope.md`; never substitute a tool's much higher default. Run from the
repo root with `set -o pipefail`.

### HTTPS website

Do **not** run `naabu` or `nmap` outside the proxy. When the official target itself is an
`https://HOST` website, this route gives a **443-only** service confirmation. It is not a scan
of other ports and does not establish the service's product/version.

1. Confirm the official listed target or other recorded ownership basis. Preflight
   `https://HOST/` with `recon-ingest.py --check-target`; retain its resolved IPs and
   verify that no listed exclusion applies. A bare wildcard-root is not an HTTPS target.
2. Send exactly one `GET https://HOST/` through Caido using
   `curl -x http://127.0.0.1:8080 -k --silent --show-error --max-time 20`,
   with `--dump-header`, `--output`, and `--write-out '%{http_code}'` directed
   to `recon/raw/` evidence. Do not use `--location`, retry, or any parallelism.
   Find the original request in Caido history and save its request and response bytes
   under `recon/raw/`. A target-origin HTTP response over the successful TLS tunnel
   confirms reachable TCP/443; a proxy CONNECT alone does not. Compare the preflight
   IPs with policy exclusions. If the response is absent, blocked, or redirected to an
   unlisted host, retain the status and stop without following that host.
3. Ingest one `port` row with `asset: HOST`, `port: 443`, `protocol: tcp`,
   `service: https`, and an `evidence` path to the captured Caido request/response;
   leave `version` absent. Record `r3-port-service-scan` complete for HOST with
   `new_assets: 0`. If no target-origin response was obtained, record a blocked pass
   with the exact error instead of asserting a negative or fabricated service.

For other ports or non-HTTP services, record the precise coverage block. Do not route around
Caido with a direct packet scan, and do not call the HTTPS confirmation a full inventory.
