# Applicability

## Scope model

```
scope_model: <blacklist | allowlist | provenance>
```

- `blacklist` — everything the program owns is in scope unless `exclusions.md` names it.
- `allowlist` — only what `scope.md` lists is testable, because the program says so.
- `provenance` — an asset is in scope because we created it under the program's stated
  conditions, for example a managed service instance in our own account.

Quote the policy sentence that decides it. Getting this wrong in the permissive direction is an
authorization violation, not an untidiness.


Which surfaces this program actually has. Read this first and skip what is marked absent. The tree
is identical for every program, so an empty directory means "not applicable here", never "not done
yet".

| Surface | Present | Note |
|---|---|---|
| web | ? | websites and web apps |
| api | ? | REST, GraphQL, websockets, gRPC |
| mobile-android | ? | APK available from where |
| mobile-ios | ? | IPA available from where |
| desktop | ? | installed client, thick client |
| firmware | ? | device images |
| on-prem | ? | self-hosted server, appliance, jar |
| source | ? | public repositories, packages |

Replace each `?` with yes or no. For every `no`, give one line saying why, so nobody re-checks it.
The enum gate reads this table. A `yes` needs an indexed asset on that surface; an indexed asset
marked `no` is a contradiction to resolve. This table describes surfaces, not an asset allowlist.
