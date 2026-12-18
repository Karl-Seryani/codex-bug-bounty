---
name: e3-auth-roles
description: Director-only authentication and role matrix mapping with test accounts and observed access outcomes.
phase: enum
---

# E3 — authentication and roles (director only)

The director performs this procedure. Input: one indexed asset/surface, the operator's program-issued
test accounts, its E1/E5 entry points, and the current policy. Never delegate role interpretation
to a bulk parser. Record account aliases and throwaway passwords in `auth.md` as the repository
instructions require. Other people's records remain sensitive.

1. Inventory the observed login, logout, token, cookie, refresh, MFA, and SSO paths for this
   asset/surface. Read the response evidence. If no authentication exists after all entry points
   are inspected, ingest `auth/none_found` with the evidence path. **Pass:** the presence or
   absence is observed. **Block:** a broken login, missing test account, or uncertain auth boundary.

2. If authentication exists, establish each available test role and save its own session request
   and response under `enum/raw/auth/`. Record role, account alias, session location, token format
   and lifetime, and any bypass needed to reach the surface in `auth.md`. Keep raw session tokens
   out of committed JSONL; `auth.md` holds only the documented format and the throwaway account
   credentials. **Pass:** each role's session works on its own account. **Block:** a role cannot
   log in; record the exact failure rather than treating it as denied access.

3. Build a role matrix in `auth.md`: one row per observed read operation and one column per test
   role, plus unauthenticated. Run each cell on the same resource owned by the operator's test account,
   save the exact request, status, and minimum response needed to show the boundary. A 401/403 is
   an observed result, not a vulnerability. Never read another person's record to fill a cell.
   **Pass:** every tested cell links to raw evidence; untested cells are marked blocked with a
   reason. **Block:** a required cell is missing or an account fails.

4. Ingest `auth` facts for the observed mechanism and a `roles` fact whose value points to the
   completed matrix in `auth.md`; each fact includes `asset`, `surface`, `area`, `key`, and
   `evidence`. Pipe JSONL through `recon-ingest.py --type fact --source e3`. If auth was absent,
   a roles fact is not required. **Pass:** ingestion accounts for the matrix and mechanism.

5. Record `e3-auth-roles` complete with `--enum-pass-procedure`, asset, surface, and evidence
   path. If a new entry point is recorded later, the enum gate reopens E3. A failed session or
   incomplete matrix is `blocked` with exact state, never `none_found`.
