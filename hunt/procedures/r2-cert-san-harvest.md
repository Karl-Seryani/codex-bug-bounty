---
name: r2-cert-san-harvest
description: Extract certificate SAN leads only from an origin certificate captured through an authorized transport; block when Caido exposes only its own certificate.
phase: recon
---

# R2 — origin certificate SANs

Input: one scope-verified host and a saved origin certificate chain. Preflight the host first.
Caido may terminate TLS and present its own certificate; that certificate says nothing about
the target's SANs. Do not run a direct TLS client to route around a Caido-only requirement.

1. Verify that the saved certificate is from the target origin, not Caido or another proxy.
   Record the capture method, exact command or request, exit code, and certificate bytes under
   `recon/raw/`. If origin provenance cannot be established through the authorized route,
   record R2 `blocked` with the exact limitation. Do not infer `none_found`.
2. Parse the certificate with a local tool and save unedited output. Read the SAN list. Each
   concrete hostname is a lead until the main agent compares it with the program's scope and
   exclusions; a SAN on a shared certificate is not ownership evidence.
3. Ingest eligible candidate assets with the observed certificate path as evidence. Run R0
   scope/ownership checks before any active request to a newly discovered host. Record a
   complete R2 pass only when the origin capture and parse both completed; otherwise record
   the exact blocked pass. The ingest count must match the accepted candidates.
