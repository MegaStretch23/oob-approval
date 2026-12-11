# oob-approval

A Python library and CLI that gates an agent action on a human approval given out of band.

The agent calls `request_approval(action, details)`. The request goes to a channel the agent
cannot sign on (an ntfy push to the approver's phone). The call blocks until a decision token
comes back. The token is an Ed25519 signature over the request id, the SHA-256 hash of the exact
action and details, the decision, and an expiry. An altered, replayed, expired or
wrong-action token fails verification, and an unanswered request times out closed.

## Install

```
uv add git+https://github.com/MegaStretch23/oob-approval
```

## Example

```python
from oob_approval import ApprovalDenied, NtfyChannel, load_public_key, request_approval

channel = NtfyChannel("req-REPLACE-WITH-LONG-RANDOM", "resp-REPLACE-WITH-LONG-RANDOM")
pub = load_public_key("approver.pub")
try:
    request_approval("send_wire", {"to": "ACME", "usd": 1200}, channel=channel, public_key=pub, ttl=300)
except ApprovalDenied:
    raise SystemExit("denied by approver")
# Reached only with a valid signed approval (timeouts and bad tokens raise instead).
send_wire(to="ACME", usd=1200)  # your action, with the same action and details that were approved
```

Setup: `oob-approval keygen --private approver.key --public approver.pub`. Copy `approver.pub`
to the agent host. Keep `approver.key` on the approver device only.

## What is in this release

- `request_approval`: sends the request, polls the channel, returns the approval payload, or raises
  `ApprovalDenied` / `ApprovalTimeout`. Invalid tokens are ignored and counted.
- `sign_decision` and the `oob-approval approve` command: the approver side. They produce the token
  for a request's `approval_block`.
- `verify_token` and the `oob-approval verify` command: check a saved token against the public key,
  optionally with the request id, action and details.
- `NtfyChannel`: publishes the request to one ntfy topic and reads tokens from a second topic.
- `ConsumedLog`: an optional single-use ledger of request ids. It is single host only.

**Not in this release:** a phone app or web page that produces the signature. The approver must run
`oob-approval approve` (or call `sign_decision` from their own tool) and post the token to the
response topic.

## Tests

`uv run pytest`: 19 tests. They cover approve, deny, timeout (with a fake clock), a tampered
decision, tampered details, an action swap, a replayed token from an earlier request, an expired
token, a wrong public key, garbage on the channel, an oversized request, the expired-request refusal
in the approver, canonical hashing, and the CLI keygen and verify paths. Four more tests cover
`NtfyChannel`: approve, deny and timeout run over HTTP against a local stand-in for ntfy, with a
thread playing the approver, and a fourth checks that the request and response topics must differ.

## Threat model

**What it stops**

- An agent that does not hold the approver's private key cannot produce an approval. Ed25519
  signatures are checked against the public key.
- Any change to a signed token, including flipping `deny` to `approve`, fails the signature check.
- An approval for one action or one set of details does not verify for another (the hash covers
  the canonical JSON of action and details).
- A token from an earlier request does not verify for a new one (each request gets a fresh id,
  which is inside the signature).
- A token past its expiry is rejected. A request with no answer before its deadline raises
  `ApprovalTimeout`, so the caller fails closed.
- Requests are never truncated. A request longer than 3500 bytes is refused, so the approver sees
  the full details or nothing.

**What it does NOT stop**

- **A human approving a misleading description.** The approval proves the approver signed the hash
  of the text they were shown. It does not prove they read it or understood it. If the agent writes
  the details, a prompt-injected agent can write a misleading one. Build `details` from trusted
  inputs where you can.
- **A compromised approver device or a leaked private key.** Anyone holding the key can approve
  anything until the key is replaced. There is no revocation list in this release.
- **Code that skips the gate.** The library proves an approval exists. It does not force the caller
  to run the approved action. The caller must run the approved action with the approved details.
- **Replay across processes** unless the caller passes a `ConsumedLog` on one host. Within one call
  each request id is fresh, so a stale token still fails.
- **Reading the channel.** The agent reads the response topic to get its token, so it can read
  approvals addressed to it. It cannot forge one. On ntfy.sh the topic name is the only secret: anyone
  who knows the request topic can read the action details. Use long random names, or self-host ntfy.
- **Clock skew.** Expiry uses each side's clock. Large skew shortens or lengthens the window.
- **Availability.** If ntfy is down, every gated action times out. That is by design (fail closed).
- **Agent behaviour.** This is not behavioural detection and not a same-screen check. It does not
  judge what the agent is doing, only whether a human signed this exact request.

**Not yet tested:** delivery through the real ntfy.sh service and a phone push. The HTTP shape in
`NtfyChannel` follows ntfy's documented publish and poll API, and the tests exercise it against a
local stand-in server, not ntfy.sh.

## License

MIT. See LICENSE.
