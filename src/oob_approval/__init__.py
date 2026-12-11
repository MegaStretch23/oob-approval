"""Out-of-band, Ed25519-signed approval gate for agent actions."""

from .core import (
    ApprovalDenied,
    ApprovalError,
    ApprovalTimeout,
    Channel,
    ConsumedLog,
    Request,
    RequestTooLarge,
    TokenRejected,
    action_hash,
    generate_keypair,
    load_private_key,
    load_public_key,
    new_request,
    request_approval,
    sign_decision,
    verify_token,
)
from .ntfy import NtfyChannel

__version__ = "0.1.0"

__all__ = [
    "ApprovalDenied",
    "ApprovalError",
    "ApprovalTimeout",
    "Channel",
    "ConsumedLog",
    "NtfyChannel",
    "Request",
    "RequestTooLarge",
    "TokenRejected",
    "action_hash",
    "generate_keypair",
    "load_private_key",
    "load_public_key",
    "new_request",
    "request_approval",
    "sign_decision",
    "verify_token",
]
