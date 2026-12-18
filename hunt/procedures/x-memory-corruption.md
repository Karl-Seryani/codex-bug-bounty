---
name: x-memory-corruption
description: Validate a memory-corruption candidate with exact target artifact and command reachability plus an isolated vulnerable probe and patched control when the production trigger risks denial of service.
phase: exploit
surface: [api, on-prem]
vuln_class: memory_corruption
---

# Memory-corruption validation

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis must name the exact artifact, affected operation, attacker position, expected security consequence, and why executing the unsafe trigger on the target is prohibited.

1. **Gate:** Confirm target scope, ownership, exact component version or build identifier, loaded state, and the caller's ability to reach the affected command using only non-destructive test-owned data. If the target artifact or command family cannot be identified, record `blocked` or `inconclusive` with the missing item.
2. **Target-safe probe:** Save the exact target version and a harmless command in the affected family that proves the test principal can reach the relevant parser or mutator. Do not send a payload documented or reasonably expected to crash, corrupt, persist on, or execute code in a target service. For target HTTP/S portions, preflight the host, route the request through Caido, and preserve the original pair.
3. **Isolated vulnerable probe:** Reproduce the smallest published or source-derived trigger only in a disposable local instance of the exact affected artifact. Preserve the image or artifact digest, platform, module/build version, input, output, exit state, and logs. Stop at the first output that distinguishes the vulnerable behavior; do not develop persistence or unrelated post-exploitation.
4. **Patched control:** Run the same input in the first fixed artifact under matched local conditions. Preserve the same evidence fields. A decisive result requires a clean vulnerable-versus-patched distinction. If the control is unavailable or behaves the same, record `inconclusive`.
5. **Decision:** Confirm only the boundary supported by the combined evidence: the target runs the identified affected artifact and exposes the affected operation to the tested principal, while the isolated version differential demonstrates the defect. Keep any target code-execution consequence sourced from an official advisory separate from behavior directly executed on the target. Record architecture or backport uncertainty explicitly and never present a local shell or crash as target execution.
