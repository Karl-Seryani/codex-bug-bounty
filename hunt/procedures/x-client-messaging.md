---
name: x-client-messaging
description: Cross-origin client-side messaging (postMessage, message channels, embedded-app bridges) with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web]
vuln_class: client_messaging
---

# Cross-origin client-side messaging

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://portswigger.net/web-security/dom-based/controlling-the-web-message-source.

1. **Gate:** A saved first-party script with a `message` listener or a sender that targets `*`, the exact handler and the sink or action it reaches, and a test-owned page on an attacker origin. The target page must be frameable or openable by that origin. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** From the test attacker origin, frame or open the target page signed in as the victim test identity and send one message with the nominated type and payload, or listen for messages the target posts to the opener or parent. Save the exact page source, the sent or received message, and the resulting request or DOM change under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** The same message from the legitimate first-party origin produces the expected behavior, and the handler's origin check (if any) is shown in the saved script. Save it separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm only if the attacker-origin message reaches a script sink, a state-changing action, or a token or private data for the victim test identity. A missing origin check without a reachable sink or action is a lead. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
