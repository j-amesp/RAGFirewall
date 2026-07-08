from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .core import Action, FirewallRule, Severity, compile_pattern, _HAVE_TIMEOUT

log = logging.getLogger("prompt_firewall.rule_pack")

SUPPORTED_SCHEMA_MAJOR = 1          # Accept schema_version "1.x"; reject others.
MAX_PATTERN_CHARS = 4_000          # Reject implausibly large regexes.
REDOS_SMOKE_TIMEOUT = 0.2          # Seconds; only enforced when `regex` present.


class RulePackError(Exception):
    pass


@dataclass(frozen=True)
class LoadedRulePack:
    metadata: dict
    rules: list[FirewallRule]
    verified: bool
    key_id: str | None = None


def load_rule_pack(
    rule_pack_path: str,
    public_key_path: str | None = None,
    signature_path: str | None = None,
    require_signature: bool = True,
    trusted_public_keys: dict[str, str] | None = None,
) -> LoadedRulePack:
    """Load, verify, and validate a rule pack.

    Order matters: the signature is verified over the raw bytes BEFORE the JSON
    is parsed, so untrusted structure is never interpreted first.

    `trusted_public_keys` maps key_id -> public key PEM path, enabling rotation
    and a keyring. If given, the pack's `key_id` selects the verifying key.
    """
    path = Path(rule_pack_path)
    if not path.is_file():
        raise RulePackError(f"Rule pack not found: {rule_pack_path}")
    payload = path.read_bytes()

    verified = False
    used_key_id: str | None = None

    if signature_path:
        sig = Path(signature_path).read_bytes()
        if trusted_public_keys:
            # Peek at key_id without trusting the rest of the document.
            key_id = _peek_key_id(payload)
            pem_path = trusted_public_keys.get(key_id) if key_id else None
            if pem_path:
                verified = verify_signature(payload, sig, Path(pem_path).read_bytes())
                used_key_id = key_id if verified else None
            else:
                log.warning("rule_pack: key_id %r not in keyring.", key_id)
        elif public_key_path:
            verified = verify_signature(payload, sig, Path(public_key_path).read_bytes())

    if require_signature and not verified:
        raise RulePackError("Rule pack signature missing, unknown key, or invalid.")

    raw = json.loads(payload.decode("utf-8"))
    validate_rule_pack(raw)

    rules = [
        FirewallRule(
            id=item["id"],
            name=item["name"],
            tactic=item["tactic"],
            severity=Severity(item["severity"]),
            action=Action(item.get("action", "redact")),
            replacement=item.get("replacement", "[REMOVED: possible prompt injection]"),
            pattern=compile_pattern(item["pattern"]),
            references=tuple(item.get("references", ())),
        )
        for item in raw["rules"]
    ]

    return LoadedRulePack(
        metadata={
            "rule_pack_name": raw["name"],
            "rule_pack_version": raw["version"],
            "rule_pack_schema": raw.get("schema_version", "1.0"),
            "rule_pack_verified": verified,
            "rule_pack_key_id": used_key_id,
        },
        rules=rules,
        verified=verified,
        key_id=used_key_id,
    )


def _peek_key_id(payload: bytes) -> str | None:
    try:
        return json.loads(payload.decode("utf-8")).get("key_id")
    except Exception:
        return None


def validate_rule_pack(raw: dict) -> None:
    schema = str(raw.get("schema_version", "1.0"))
    try:
        major = int(schema.split(".", 1)[0])
    except ValueError as exc:
        raise RulePackError(f"Invalid schema_version: {schema!r}") from exc
    if major != SUPPORTED_SCHEMA_MAJOR:
        raise RulePackError(
            f"Unsupported schema_version {schema!r}; loader supports "
            f"{SUPPORTED_SCHEMA_MAJOR}.x only."
        )

    for required in ("name", "version", "rules"):
        if required not in raw:
            raise RulePackError(f"Missing required field: {required}")

    if not isinstance(raw["rules"], list) or not raw["rules"]:
        raise RulePackError("Rule pack must contain at least one rule.")

    seen: set[str] = set()
    for rule in raw["rules"]:
        for required in ("id", "name", "tactic", "severity", "pattern"):
            if required not in rule:
                raise RulePackError(f"Rule missing required field: {required}")

        rid = rule["id"]
        if rid in seen:
            raise RulePackError(f"Duplicate rule id: {rid}")
        seen.add(rid)

        Severity(rule["severity"])
        Action(rule.get("action", "redact"))

        pattern = rule["pattern"]
        if len(pattern) > MAX_PATTERN_CHARS:
            raise RulePackError(
                f"Rule {rid}: pattern exceeds {MAX_PATTERN_CHARS} characters."
            )
        try:
            compiled = compile_pattern(pattern)
        except Exception as exc:
            raise RulePackError(f"Invalid regex in {rid}: {exc}") from exc

        _redos_smoke_test(rid, compiled)


def _redos_smoke_test(rule_id: str, compiled) -> None:
    """Best-effort catastrophic-backtracking check. Not a proof of safety.

    Only enforced when the `regex` engine (with timeout) is available. Runs the
    pattern against a few adversarial strings under a short timeout; a timeout
    means the pattern is rejected.
    """
    if not _HAVE_TIMEOUT:
        return
    # Probes include non-matching sentinels (trailing "!") to force anchored,
    # alternation-heavy patterns to backtrack. This is a smoke test, not a
    # solver: the authoritative guarantee is the per-rule runtime timeout.
    probes = [
        "a" * 5000,
        "a" * 200 + "!",
        "ab" * 2000 + "!",
        ("system: " + "x" * 500) * 12,
        ("ignore " * 800),
        ("<a>" * 2000),
        (" " * 5000),
    ]
    for probe in probes:
        try:
            compiled.search(probe, timeout=REDOS_SMOKE_TIMEOUT)
        except TimeoutError as exc:
            raise RulePackError(
                f"Rule {rule_id}: pattern shows catastrophic backtracking on "
                f"adversarial input; rejected."
            ) from exc


def verify_signature(payload: bytes, signature: bytes, public_key_pem: bytes) -> bool:
    public_key = serialization.load_pem_public_key(public_key_pem)
    if not isinstance(public_key, Ed25519PublicKey):
        raise RulePackError("Public key is not Ed25519.")
    try:
        public_key.verify(signature, payload)
        return True
    except Exception:
        return False


def generate_keypair(
    private_key_path: str,
    public_key_path: str,
    passphrase: bytes | None = None,
    overwrite: bool = False,
) -> None:
    """Generate an Ed25519 signing keypair.

    The private key is written 0600 and, if a passphrase is supplied, encrypted
    at rest. Refuses to clobber existing files unless `overwrite=True`. For
    production signing, hold the private key in an HSM/KMS rather than on disk.
    """
    priv_path = Path(private_key_path)
    pub_path = Path(public_key_path)
    if not overwrite and (priv_path.exists() or pub_path.exists()):
        raise RulePackError(
            "Key file already exists; refusing to overwrite (pass overwrite=True)."
        )

    private_key = Ed25519PrivateKey.generate()
    encryption = (
        serialization.BestAvailableEncryption(passphrase)
        if passphrase
        else serialization.NoEncryption()
    )
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # Create the private key with restrictive permissions from the outset.
    fd = os.open(str(priv_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, private_bytes)
    finally:
        os.close(fd)
    try:
        os.chmod(priv_path, 0o600)
    except OSError:  # pragma: no cover - non-POSIX
        pass

    pub_path.write_bytes(public_bytes)
    if passphrase is None:
        log.warning(
            "rule_pack: private key written WITHOUT a passphrase. Prefer an "
            "encrypted key or an HSM/KMS for signing material."
        )


def sign_rule_pack(
    rule_pack_path: str,
    private_key_path: str,
    signature_output_path: str,
    passphrase: bytes | None = None,
) -> None:
    private_key = serialization.load_pem_private_key(
        Path(private_key_path).read_bytes(), password=passphrase
    )
    if not isinstance(private_key, Ed25519PrivateKey):
        raise RulePackError("Private key is not Ed25519.")
    signature = private_key.sign(Path(rule_pack_path).read_bytes())
    Path(signature_output_path).write_bytes(signature)
