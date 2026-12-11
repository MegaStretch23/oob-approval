"""Core of oob-approval: requests, Ed25519-signed decisions, verification, and the gate.

The agent never holds the signing key. It publishes a request (action + details, hashed),
waits on a channel the agent cannot sign on, and accepts only a decision token whose
Ed25519 signature checks out against the approver's public key AND is bound to this
request's id, this exact action hash, and an unexpired window.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

VERSION = 1
DOMAIN = b"oob-approval/v1\n"  # domain separation: a signature here cannot be reused elsewhere
MAX_REQUEST_BYTES = 3500  # fits one ntfy message; a longer request is refused, never truncated
DECISIONS = ("approve", "deny")


class ApprovalError(Exception):
    """Base class for approval failures."""


class ApprovalDenied(ApprovalError):
    """A validly signed denial arrived for this request."""

    def __init__(self, payload: dict):
        super().__init__(f"denied (request {payload.get('request_id')})")
        self.payload = payload


class ApprovalTimeout(ApprovalError):
    """No valid signed decision arrived before the request expired. Fail closed."""


class TokenRejected(ApprovalError):
    """A token failed verification. ``reason`` says which check failed."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class RequestTooLarge(ApprovalError):
    """The request does not fit one message, so it was not created. Nothing is truncated."""


def canonical(obj: Any) -> bytes:
    """Deterministic JSON bytes: sorted keys, no whitespace, no NaN/Infinity."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def action_hash(action: str, details: Any) -> str:
    """SHA-256 over the canonical JSON of {action, details}. Any change to either changes it."""
    if not isinstance(action, str) or not action.strip():
        raise ValueError("action must be a non-empty string")
    return "sha256:" + hashlib.sha256(canonical({"action": action, "details": details})).hexdigest()


def _raw_public(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id(public_key: Ed25519PublicKey) -> str:
    """Short stable id of a public key; every token carries it so a wrong key is named, not guessed."""
    return hashlib.sha256(_raw_public(public_key)).hexdigest()[:16]


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@dataclass(frozen=True)
class Request:
    request_id: str
    action: str
    details: Any
    action_hash: str
    created_at: int
    expires_at: int

    def approval_block(self) -> dict:
        """The part an approver signs against. Contains no secret."""
        return {
            "request_id": self.request_id,
            "action_hash": self.action_hash,
            "expires_at": self.expires_at,
        }

    def message(self) -> str:
        """Text sent to the human. It shows the full details, never a truncation."""
        shown = json.dumps(self.details, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False)
        block = canonical(self.approval_block()).decode("utf-8")
        return f"APPROVAL NEEDED: {self.action}\n{shown}\n\napproval_block: {block}"


def new_request(
    action: str,
    details: Any,
    *,
    ttl: int = 300,
    clock: Callable[[], float] = time.time,
) -> Request:
    if int(ttl) <= 0:
        raise ValueError("ttl must be a positive number of seconds")
    digest = action_hash(action, details)  # raises TypeError/ValueError on bad input
    created = int(clock())
    req = Request(
        request_id=secrets.token_urlsafe(16),
        action=action,
        details=details,
        action_hash=digest,
        created_at=created,
        expires_at=created + int(ttl),
    )
    if len(req.message().encode("utf-8")) > MAX_REQUEST_BYTES:
        raise RequestTooLarge(f"request is over {MAX_REQUEST_BYTES} bytes; shorten the details")
    return req


def sign_decision(
    private_key: Ed25519PrivateKey,
    block: dict,
    decision: str,
    *,
    ttl: int = 300,
    clock: Callable[[], float] = time.time,
) -> str:
    """Approver side. Returns a token string: base64url(payload) + "." + base64url(signature)."""
    if decision not in DECISIONS:
        raise ValueError(f"decision must be one of {DECISIONS}")
    now = int(clock())
    if now >= int(block["expires_at"]):
        raise ApprovalError("request already expired; not signing it")
    payload = {
        "v": VERSION,
        "kid": key_id(private_key.public_key()),
        "request_id": block["request_id"],
        "action_hash": block["action_hash"],
        "decision": decision,
        "issued_at": now,
        "expires_at": now + int(ttl),
    }
    body = canonical(payload)
    signature = private_key.sign(DOMAIN + body)
    return _b64e(body) + "." + _b64e(signature)


def verify_token(
    token: str,
    public_key: Ed25519PublicKey,
    *,
    request_id: Optional[str] = None,
    action: Optional[str] = None,
    details: Any = None,
    now: Optional[float] = None,
    clock: Callable[[], float] = time.time,
) -> dict:
    """Return the signed payload if every check passes; raise TokenRejected naming the first failure."""
    try:
        head, sig_text = token.strip().split(".")
        body = _b64d(head)
        signature = _b64d(sig_text)
        payload = json.loads(body)
    except (ValueError, TypeError, AttributeError):
        raise TokenRejected("malformed") from None
    try:
        public_key.verify(signature, DOMAIN + body)  # over the exact bytes, so any edit breaks it
    except InvalidSignature:
        raise TokenRejected("bad signature") from None
    if not isinstance(payload, dict) or payload.get("v") != VERSION:
        raise TokenRejected("unsupported version")
    if payload.get("kid") != key_id(public_key):
        raise TokenRejected("wrong key")
    if request_id is not None and payload.get("request_id") != request_id:
        raise TokenRejected("request_id mismatch")
    if action is not None and payload.get("action_hash") != action_hash(action, details):
        raise TokenRejected("action mismatch")
    if payload.get("decision") not in DECISIONS:
        raise TokenRejected("bad decision")
    current = clock() if now is None else now
    if current >= payload.get("expires_at", 0):
        raise TokenRejected("expired")
    return payload


class ConsumedLog:
    """Single-use ledger of request ids, one per line. Single host only (no cross-process lock)."""

    def __init__(self, path: str | os.PathLike):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def consume(self, request_id: str) -> bool:
        """True the first time an id is seen, False on every later call."""
        seen = set()
        if self.path.exists():
            seen = {line.strip() for line in self.path.read_text(encoding="utf-8").splitlines()}
        if request_id in seen:
            return False
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(request_id + "\n")
        return True


class Channel(Protocol):
    """Transport to the approver. The agent can publish and read here; it cannot sign."""

    def send(self, request: Request) -> None: ...

    def poll(self, request: Request) -> list[str]:
        """Return token strings received since the last poll for this request (may be empty)."""
        ...


def request_approval(
    action: str,
    details: Any,
    *,
    channel: Channel,
    public_key: Ed25519PublicKey,
    ttl: int = 300,
    poll_interval: float = 2.0,
    consumed: Optional[ConsumedLog] = None,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
) -> dict:
    """Block until a signed approval (returns its payload), a signed denial (raises
    ApprovalDenied), or the deadline (raises ApprovalTimeout). Invalid tokens are ignored
    and counted; they never approve anything."""
    req = new_request(action, details, ttl=ttl, clock=clock)
    channel.send(req)
    rejected = 0
    while True:
        now = clock()
        for token in channel.poll(req):
            try:
                payload = verify_token(
                    token,
                    public_key,
                    request_id=req.request_id,
                    action=action,
                    details=details,
                    now=now,
                )
                if consumed is not None and not consumed.consume(req.request_id):
                    raise TokenRejected("replayed")
            except TokenRejected:
                rejected += 1
                continue
            if payload["decision"] == "deny":
                raise ApprovalDenied(payload)
            return payload
        if now >= req.expires_at:
            raise ApprovalTimeout(
                f"no signed decision for request {req.request_id} within {ttl}s "
                f"({rejected} token(s) rejected)"
            )
        sleep(max(0.0, min(poll_interval, req.expires_at - now)))


def generate_keypair(private_path: str | os.PathLike, public_path: str | os.PathLike) -> None:
    """Write a new keypair as hex. The private file is created exclusively with mode 0600."""
    priv = Ed25519PrivateKey.generate()
    raw_priv = priv.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    fd = os.open(os.fspath(private_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(raw_priv.hex() + "\n")
    Path(public_path).write_text(_raw_public(priv.public_key()).hex() + "\n", encoding="utf-8")


def load_private_key(path: str | os.PathLike) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(Path(path).read_text(encoding="utf-8").strip()))


def load_public_key(path: str | os.PathLike) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(Path(path).read_text(encoding="utf-8").strip()))
