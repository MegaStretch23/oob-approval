"""oob-approval CLI.

  oob-approval keygen  --private approver.key --public approver.pub
  oob-approval approve --private approver.key --block '<approval_block JSON>' [--decision deny] [--ttl 300]
  oob-approval verify  TOKEN_FILE --public approver.pub [--request-id ID] [--action A --details-json J]

``verify`` exits 0 for a valid token and 1 for a rejected one, printing the reason.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import (
    ApprovalError,
    TokenRejected,
    generate_keypair,
    load_private_key,
    load_public_key,
    sign_decision,
    verify_token,
)


def _read_text_arg(value: str) -> str:
    """Accept a literal string, or ``@path`` to read it from a file. ``-`` reads stdin."""
    if value == "-":
        return sys.stdin.read()
    if value.startswith("@"):
        return Path(value[1:]).read_text(encoding="utf-8")
    return value


def cmd_keygen(args: argparse.Namespace) -> int:
    generate_keypair(args.private, args.public)
    print(f"private key -> {args.private} (mode 0600, keep it on the approver device only)")
    print(f"public key  -> {args.public}")
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    key = load_private_key(args.private)
    block = json.loads(_read_text_arg(args.block))
    token = sign_decision(key, block, args.decision, ttl=args.ttl)
    print(token)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    public = load_public_key(args.public)
    token = sys.stdin.read() if args.token_file == "-" else Path(args.token_file).read_text(encoding="utf-8")
    details = json.loads(args.details_json) if args.details_json is not None else None
    try:
        payload = verify_token(
            token,
            public,
            request_id=args.request_id,
            action=args.action,
            details=details,
        )
    except TokenRejected as exc:
        print(f"REJECTED: {exc.reason}")
        return 1
    print(json.dumps(payload, indent=2, sort_keys=True))
    if payload["decision"] == "approve":
        print("VALID: signed approval")
        return 0
    print("VALID SIGNATURE, but the decision is deny: not an approval")
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="oob-approval", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)

    kg = sub.add_parser("keygen", help="create an Ed25519 approver keypair")
    kg.add_argument("--private", required=True)
    kg.add_argument("--public", required=True)
    kg.set_defaults(func=cmd_keygen)

    ap = sub.add_parser("approve", help="sign a decision for a request (approver device)")
    ap.add_argument("--private", required=True)
    ap.add_argument("--block", required=True, help="approval_block JSON, or @file, or - for stdin")
    ap.add_argument("--decision", choices=["approve", "deny"], default="approve")
    ap.add_argument("--ttl", type=int, default=300)
    ap.set_defaults(func=cmd_approve)

    vf = sub.add_parser("verify", help="check a saved token against the public key")
    vf.add_argument("token_file", help="file containing the token, or - for stdin")
    vf.add_argument("--public", required=True)
    vf.add_argument("--request-id")
    vf.add_argument("--action")
    vf.add_argument("--details-json")
    vf.set_defaults(func=cmd_verify)
    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ApprovalError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
