---
name: test-accounts
description: Create and record the test accounts a program needs before authenticated testing, using the operator's platform alias identity. Use during R0, and whenever a procedure reports a missing account or role prerequisite.
---

# Test accounts

Read `hunt/credentials.md` for the identity and the alias pattern. Those credentials are **not
sensitive** and are recorded in full on purpose, so no agent stalls guessing at them.

Run this during R0 to establish account status, and again whenever a procedure records `blocked`
for a missing account or role. Account setup does not hold up independent public work.

## Procedure

1. **Gate.** `programs/<program>/exclusions.md` and ownership evidence must already exist from R0.
   A credential being usable is not authorization. If scope is unrecorded, stop.

2. **Decide the roles the program actually has.** Read the application's own role model, not a
   guess. Record an owner, member, outsider, or other role only when the program exposes it.
   If public signup offers one ordinary role, record that role and mark other roles unverified
   unless the program's observed role model proves they are unavailable to testers.

3. **Use an existing operator-confirmed account when one is available.** For a new account, pick a
   descriptive alias from the pattern in `credentials.md`, using the program and role, for
   example `<handle>+<program>-member@<platform-alias-domain>`. Use the standing throwaway password
   recorded in `credentials.md` unless the operator supplied another for that program. Never a bare counter.

4. **Create the accounts the eligible procedures need.** Ordinary self-signup with the designated
   identity and password is authorized after the scope check. The operator's standing authorization also
   covers accepting terms/consent, supplying the designated test identity, test-profile changes,
   invitations between operator-owned identities, email links and OTPs, app installs and permission
   grants on test-owned resources, logout/session switching after preserving needed evidence, and
   MFA/passkey/recovery enrollment on test accounts. This authorization persists across turns and
   resumed sessions; do not ask again because the setup sends email, persists access, creates a
   credential, changes later sign-in, or transmits a test OTP. Submit only the data needed for the
   test. Complete ordinary CAPTCHA widgets through the normal Cloud or Chrome browser UI when the
   available browser supports them; do not bypass, forge, replay, or outsource a CAPTCHA. Never add
   or use a credit card; free tiers and trial credits are authorized.
   A verified account permits its own
   authenticated enumeration and single-account controls; public work needs no account. For a
   procedure that compares two users or their objects, use two independent test accounts. If a
   second account cannot be created, record the exact blocker for that procedure only. Do not
   treat a missing second account as a block on unrelated recon or enumeration.

5. **If a verification link or code is required,** use only a mailbox the operator authorized for this
   program. Complete an accessible email verification autonomously. If the mailbox is unavailable,
   record the exact blocker and continue another eligible path. For a CAPTCHA, use the normal browser
   UI and retry only while each attempt is safe and has a concrete reason to change the outcome. If
   the tool or provider cannot complete it, record that technical failure and pivot without repeatedly
   asking the operator. An inaccessible SMS challenge blocks only the dependent
   account path. Do not retry or switch addresses to dodge a verification gate. Independent work
   continues.

6. **Record every account in `programs/<program>/auth.md`:** alias, role, how it was created,
   token format and lifetime, where the session lives, and anything that invalidates it. Record
   any bypass that was needed to reach the surface, including how it was done, so the next agent
   does not escalate on a solved problem.

7. **Create test-owned objects when needed.** Record each identifier in `auth.md`. A
   cross-account object procedure needs objects owned separately by the two test accounts;
   single-account work can use an object owned by that account. Only ever act on test-owned
   objects. Free development stores, tenants, apps, installations, grants, and credentials covered
   by the standing authorization are ordinary fixtures. Complete their normal browser confirmation
   screens autonomously. Do not ask the operator to confirm them again or mark the hunt goal blocked merely
   because the fixture persists; only an actual technical, policy, SMS, credit-card, destructive,
   or third-party-state requirement blocks its dependent path.

## Done when

`auth.md` lists the observed accounts and roles, their session mechanics, any test-owned objects,
and exact account or role prerequisites still unavailable. Public and single-account work can
proceed. Only procedures requiring an unavailable second identity, role, or separately owned
object record `blocked`.
