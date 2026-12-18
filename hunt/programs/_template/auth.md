# Authentication

Identity, alias pattern, and standing throwaway password: `hunt/credentials.md`.
Procedure reference: `hunt/procedures/test-accounts.md`.
Record the accounts and roles this program actually provides. One verified account permits
single-account authenticated work; public work needs no account. A cross-account procedure
requires a second independent account and its separately owned test objects. If unavailable,
block that procedure with the exact reason and continue other eligible work.

The operator's standing authorization covers non-destructive test-only setup, terms/consent, designated
identity data, test-profile changes, email links and OTPs, invitations between operator-owned identities,
test-session switching, app installs and grants, test-account MFA/recovery setup, and free-tier or
trial-credit environments. It persists across turns and resumed sessions; do not re-ask merely
because authorized setup sends email, persists access, creates a test credential, or changes future
sign-in. Complete ordinary CAPTCHA widgets through the normal Cloud or Chrome browser UI when
supported, without bypassing, forging, replaying, or outsourcing the challenge. A technically
unavailable CAPTCHA or inaccessible SMS blocks only that path. Never add or use a credit card;
checkpoint any setup blocker and continue an independent eligible path.
Preserve the environment and all evidence-bearing test resources until the operator says the report was
submitted. At that point pause paid services; deletion needs a separate explicit instruction.


How to get a session for each role this program has.

For each account: role, how it was created, which program-issued email alias it uses, and the
throwaway password. **These are not sensitive** and are recorded in full so an agent never stalls
on credentials.

Also record: token format and lifetime, where the session lives (cookie, header, storage), MFA or
SSO behaviour, and anything that breaks a session.

If a bypass was needed to reach the surface at all -- certificate pinning, a root check, a device
check -- record the bypass itself, not just that the obstacle exists. An unrecorded bypass makes
the next agent escalate on a solved problem.

## Role matrix

For each observed read operation, record the test-owned resource used and each test role's
observed status with its raw evidence path. Include an unauthenticated column. Mark a cell
`blocked` with its exact reason if the session or request failed; a blocked cell is not a deny.
The E3 `roles` fact points to this matrix when authentication is present.
