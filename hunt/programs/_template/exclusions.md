# Exclusions

**This file is the policy gate for what is out of scope.** For a `blacklist` program, an
otherwise attributable asset is in scope unless an explicit exclusion below matches. For an
`allowlist` program, encode the policy's listed exact hosts, wildcard suffixes and network
ranges in a `policy_allowlist` rule; unlisted targets remain out of scope. Provenance programs
may use a policy target set that requires evidence of customer creation.

Replace the date below with the day the program policy was read. Put one JSON object per explicit
restriction in the block, with `type`, `value`, and the exact `quote` from the policy. Supported
types are `host` (exact), `domain` (domain and descendants), `url_prefix`,
`url_path_prefix` (same path on every eligible host), `cidr`, `identifier` (exact),
`policy_allowlist`, and `policy_target_set`. Leave the block empty if there are none.
If an exclusion cannot be represented, stop automated ingestion and amend the contract
before testing.

Read: YYYY-MM-DD

```jsonl

```

Do not add an entry because something looks risky, looks unrelated, or returned an error. A block
is a harness failure, not an exclusion.
