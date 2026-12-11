import base64
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from oob_approval import (
    ApprovalDenied,
    ApprovalError,
    ApprovalTimeout,
    ConsumedLog,
    RequestTooLarge,
    TokenRejected,
    action_hash,
    request_approval,
    sign_decision,
    verify_token,
)
from oob_approval.cli import main as cli_main
from oob_approval.core import load_private_key

ACTION = "send_wire"
DETAILS = {"to": "ACME", "usd": 1200}


class Clock:
    """Fake clock: sleep() advances time, so timeouts run instantly and deterministically."""

    def __init__(self, t: float = 1_000_000):
        self.t = t

    def __call__(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.t += seconds


class FakeChannel:
    """Stands in for the human. ``reply(request)`` returns the tokens the approver sends back."""

    def __init__(self, reply=None):
        self.sent = []
        self.reply = reply
        self.queue: list[str] = []

    def send(self, request):
        self.sent.append(request)
        if self.reply is not None:
            self.queue.extend(self.reply(request))

    def poll(self, request):
        out, self.queue = self.queue, []
        return out


def approver(priv, decision="approve", clock=None, ttl=300):
    def reply(request):
        return [sign_decision(priv, request.approval_block(), decision, ttl=ttl, clock=clock or (lambda: 1_000_000))]

    return reply


def gate(channel, pub, clock, **kw):
    return request_approval(
        ACTION,
        DETAILS,
        channel=channel,
        public_key=pub,
        ttl=kw.pop("ttl", 60),
        poll_interval=2.0,
        clock=clock,
        sleep=clock.sleep,
        **kw,
    )


@pytest.fixture
def keys():
    priv = Ed25519PrivateKey.generate()
    return priv, priv.public_key()


def _decode(token):
    head, sig = token.split(".")
    pad = lambda s: s + "=" * (-len(s) % 4)  # noqa: E731
    return json.loads(base64.urlsafe_b64decode(pad(head))), base64.urlsafe_b64decode(pad(sig))


def _encode(payload, sig):
    enc = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()  # noqa: E731
    return enc(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()) + "." + enc(sig)


def test_approve_returns_signed_payload(keys):
    priv, pub = keys
    clock = Clock()
    channel = FakeChannel(approver(priv, "approve", clock))
    payload = gate(channel, pub, clock)
    assert payload["decision"] == "approve"
    assert payload["action_hash"] == action_hash(ACTION, DETAILS)
    assert payload["request_id"] == channel.sent[0].request_id


def test_deny_raises_denied(keys):
    priv, pub = keys
    clock = Clock()
    channel = FakeChannel(approver(priv, "deny", clock))
    with pytest.raises(ApprovalDenied) as info:
        gate(channel, pub, clock)
    assert info.value.payload["decision"] == "deny"


def test_timeout_fails_closed(keys):
    _, pub = keys
    clock = Clock()
    channel = FakeChannel(reply=None)  # approver never answers
    with pytest.raises(ApprovalTimeout):
        gate(channel, pub, clock, ttl=60)
    assert clock.t >= 1_000_000 + 60  # waited out the full window, then gave up


def test_tampered_decision_rejected(keys):
    priv, pub = keys
    clock = Clock()

    tampered: list[str] = []

    def tamper(req):
        # A genuine signed DENY, with the decision flipped to approve but the signature kept.
        payload, sig = _decode(sign_decision(priv, req.approval_block(), "deny", clock=clock))
        payload["decision"] = "approve"
        tampered.append(_encode(payload, sig))
        return [tampered[-1]]

    channel = FakeChannel(reply=tamper)
    with pytest.raises(ApprovalTimeout):  # the tampered token is ignored, never approves
        gate(channel, pub, clock)

    token = tampered[0]
    with pytest.raises(TokenRejected) as info:
        verify_token(token, pub, request_id=channel.sent[0].request_id, action=ACTION, details=DETAILS, now=clock())
    assert info.value.reason == "bad signature"


def test_tampered_details_rejected(keys):
    priv, pub = keys
    clock = Clock()
    channel = FakeChannel(approver(priv, "approve", clock))
    gate(channel, pub, clock)  # a genuine approval for the original details
    token = sign_decision(priv, channel.sent[0].approval_block(), "approve", clock=clock)
    with pytest.raises(TokenRejected) as info:
        verify_token(token, pub, action=ACTION, details={"to": "ACME", "usd": 99999}, now=clock())
    assert info.value.reason == "action mismatch"


def test_action_swap_rejected(keys):
    priv, pub = keys
    clock = Clock()
    block = {"request_id": "r1", "action_hash": action_hash("delete_repo", {}), "expires_at": 2_000_000}
    token = sign_decision(priv, block, "approve", clock=clock)
    with pytest.raises(TokenRejected) as info:
        verify_token(token, pub, action=ACTION, details=DETAILS, now=clock())
    assert info.value.reason == "action mismatch"


def test_replayed_token_from_earlier_request_rejected(keys):
    priv, pub = keys
    clock = Clock()
    first = FakeChannel(approver(priv, "approve", clock))
    gate(first, pub, clock)
    old_token = sign_decision(priv, first.sent[0].approval_block(), "approve", clock=clock)

    # A second, identical request: the old approval must not satisfy it.
    second = FakeChannel(reply=lambda req: [old_token])
    with pytest.raises(ApprovalTimeout):
        gate(second, pub, clock, ttl=30)
    with pytest.raises(TokenRejected) as info:
        verify_token(old_token, pub, request_id=second.sent[0].request_id, action=ACTION, details=DETAILS, now=clock())
    assert info.value.reason == "request_id mismatch"


def test_consumed_log_refuses_second_use(tmp_path):
    log = ConsumedLog(tmp_path / "consumed.txt")
    assert log.consume("req-1") is True
    assert log.consume("req-1") is False
    assert ConsumedLog(tmp_path / "consumed.txt").consume("req-1") is False  # survives a restart


def test_expired_token_rejected(keys):
    priv, pub = keys
    clock = Clock()
    token = sign_decision(priv, {"request_id": "r", "action_hash": action_hash(ACTION, DETAILS), "expires_at": 2_000_000}, "approve", ttl=30, clock=clock)
    verify_token(token, pub, action=ACTION, details=DETAILS, now=clock())  # fine now
    with pytest.raises(TokenRejected) as info:
        verify_token(token, pub, action=ACTION, details=DETAILS, now=clock() + 31)
    assert info.value.reason == "expired"


def test_wrong_public_key_rejected(keys):
    priv, _ = keys
    other_pub = Ed25519PrivateKey.generate().public_key()
    token = sign_decision(priv, {"request_id": "r", "action_hash": action_hash(ACTION, DETAILS), "expires_at": 2_000_000}, "approve", clock=Clock())
    with pytest.raises(TokenRejected):
        verify_token(token, other_pub, now=1_000_001)


def test_garbage_on_channel_never_approves(keys):
    _, pub = keys
    clock = Clock()
    channel = FakeChannel(reply=lambda req: ["junk", "a.b", "", "x" * 50 + ".y"])
    with pytest.raises(ApprovalTimeout) as info:
        gate(channel, pub, clock, ttl=10)
    assert "rejected" in str(info.value)


def test_request_too_large_is_refused_not_truncated(keys):
    _, pub = keys
    clock = Clock()
    channel = FakeChannel()
    with pytest.raises(RequestTooLarge):
        request_approval(ACTION, {"blob": "x" * 5000}, channel=channel, public_key=pub, clock=clock, sleep=clock.sleep)
    assert channel.sent == []  # nothing was pushed


def test_approver_will_not_sign_an_expired_request(keys):
    priv, _ = keys
    with pytest.raises(ApprovalError, match="expired"):
        sign_decision(priv, {"request_id": "r", "action_hash": "sha256:x", "expires_at": 10}, "approve", clock=lambda: 11)


def test_action_hash_is_canonical_and_bound():
    assert action_hash("a", {"x": 1, "y": 2}) == action_hash("a", {"y": 2, "x": 1})
    assert action_hash("a", {"x": 1}) != action_hash("b", {"x": 1})
    assert action_hash("a", {"x": 1}) != action_hash("a", {"x": 2})


def test_cli_keygen_verify_roundtrip(tmp_path):
    priv_path = tmp_path / "approver.key"
    pub_path = tmp_path / "approver.pub"
    assert cli_main(["keygen", "--private", str(priv_path), "--public", str(pub_path)]) == 0
    assert oct(priv_path.stat().st_mode & 0o777) == "0o600"
    assert cli_main(["keygen", "--private", str(priv_path), "--public", str(pub_path)]) == 2  # never overwrites

    priv = load_private_key(priv_path)
    block = {"request_id": "r9", "action_hash": action_hash(ACTION, DETAILS), "expires_at": 2_000_000_000}
    token = sign_decision(priv, block, "approve", ttl=600)
    token_file = tmp_path / "token.txt"
    token_file.write_text(token)

    args = [str(token_file), "--public", str(pub_path), "--request-id", "r9", "--action", ACTION, "--details-json", json.dumps(DETAILS)]
    assert cli_main(["verify", *args]) == 0

    token_file.write_text(_encode(*_tampered(token)))
    assert cli_main(["verify", *args]) == 1


def _tampered(token):
    payload, sig = _decode(token)
    payload["action_hash"] = action_hash("drain_account", {})
    return payload, sig
