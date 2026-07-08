from __future__ import annotations

import argparse
import json
import logging
import os
import sys

from .core import Action, PromptInjectionFirewall, __version__
from .rule_pack import (
    RulePackError,
    generate_keypair,
    load_rule_pack,
    sign_rule_pack,
)

# Exit codes double as a CI gate for the `inspect` command.
EXIT_OK = 0            # allow / redact
EXIT_ERROR = 1         # operational failure
EXIT_REVIEW = 2        # inspect: decision == review
EXIT_QUARANTINE = 3    # inspect: decision == quarantine


def _passphrase_from_env(var: str | None) -> bytes | None:
    if not var:
        return None
    value = os.environ.get(var)
    if value is None:
        raise RulePackError(f"Environment variable {var} is not set.")
    return value.encode("utf-8")


def _cmd_generate_keys(args) -> int:
    generate_keypair(
        args.private,
        args.public,
        passphrase=_passphrase_from_env(args.passphrase_env),
        overwrite=args.force,
    )
    print("Keypair generated.")
    return EXIT_OK


def _cmd_sign(args) -> int:
    sign_rule_pack(
        args.rules,
        args.private,
        args.out,
        passphrase=_passphrase_from_env(args.passphrase_env),
    )
    print("Rule pack signed.")
    return EXIT_OK


def _cmd_verify(args) -> int:
    # Do not require the signature here, so we can report True/False cleanly
    # rather than raising when verification fails.
    loaded = load_rule_pack(
        args.rules, args.public, args.sig, require_signature=False
    )
    print(f"Verified: {loaded.verified}")
    return EXIT_OK if loaded.verified else EXIT_ERROR


def _cmd_inspect(args) -> int:
    loaded = load_rule_pack(
        args.rules, args.public, args.sig,
        require_signature=not args.allow_unsigned,
    )
    firewall = PromptInjectionFirewall(rules=loaded.rules, metadata=loaded.metadata)
    with open(args.input, "r", encoding="utf-8", errors="replace") as f:
        text = f.read()
    result = firewall.inspect_and_clean(text, document_id=args.input)
    summary = {
        "document_id": result.document_id,
        "decision": result.decision.action.value,
        "risk_score": result.risk_score,
        "findings": [
            {"rule_id": x.rule_id, "name": x.name, "severity": x.severity.value,
             "action": x.action.value, "source": x.source}
            for x in result.findings
        ],
    }
    print(json.dumps(summary, indent=2))
    return {
        Action.ALLOW: EXIT_OK,
        Action.REDACT: EXIT_OK,
        Action.REVIEW: EXIT_REVIEW,
        Action.QUARANTINE: EXIT_QUARANTINE,
    }[result.decision.action]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser("prompt-firewall")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--verbose", action="store_true", help="Enable info logging.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    keys = sub.add_parser("generate-keys")
    keys.add_argument("--private", required=True)
    keys.add_argument("--public", required=True)
    keys.add_argument("--force", action="store_true", help="Overwrite existing keys.")
    keys.add_argument("--passphrase-env", help="Env var holding the key passphrase.")
    keys.set_defaults(func=_cmd_generate_keys)

    sign = sub.add_parser("sign")
    sign.add_argument("--rules", required=True)
    sign.add_argument("--private", required=True)
    sign.add_argument("--out", required=True)
    sign.add_argument("--passphrase-env", help="Env var holding the key passphrase.")
    sign.set_defaults(func=_cmd_sign)

    verify = sub.add_parser("verify")
    verify.add_argument("--rules", required=True)
    verify.add_argument("--public", required=True)
    verify.add_argument("--sig", required=True)
    verify.set_defaults(func=_cmd_verify)

    inspect = sub.add_parser("inspect", help="Run the firewall over a file (CI gate).")
    inspect.add_argument("--rules", required=True)
    inspect.add_argument("--public", required=True)
    inspect.add_argument("--sig", required=True)
    inspect.add_argument("--input", required=True)
    inspect.add_argument("--allow-unsigned", action="store_true")
    inspect.set_defaults(func=_cmd_inspect)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    try:
        return args.func(args)
    except (RulePackError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
