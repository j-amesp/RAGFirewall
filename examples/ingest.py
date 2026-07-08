from __future__ import annotations

import logging

from prompt_firewall import PromptInjectionFirewall, Action, save_audit_record
from prompt_firewall.rule_pack import load_rule_pack

log = logging.getLogger("ingest")

# Load a signed rule pack. With a keyring you would pass trusted_public_keys
# instead of a single public_key_path, enabling rotation.
loaded = load_rule_pack(
    rule_pack_path="./rules/prompt_rules.json",
    public_key_path="./rules/rule_pack_public.pem",
    signature_path="./rules/prompt_rules.sig",
    require_signature=True,
)

firewall = PromptInjectionFirewall(rules=loaded.rules, metadata=loaded.metadata)


def ingest_document(raw_text: str, document_id: str, store) -> None:
    """Fail-closed ingestion: any firewall error quarantines, never vectorises."""
    # Seal the raw evidence first, so forensics survive whatever follows.
    store.save_raw_evidence(document_id, raw_text, sealed=True)

    try:
        result = firewall.inspect_and_clean(raw_text, document_id=document_id)
    except Exception as exc:  # belt-and-braces; the firewall also fails closed
        log.exception("ingest: firewall failed on %s: %s", document_id, exc)
        store.mark_quarantined(document_id, {"error": type(exc).__name__})
        return

    save_audit_record(result, f"./audit/{document_id}.prompt_firewall.json")

    if result.decision.action == Action.QUARANTINE:
        store.mark_quarantined(document_id, result.audit_record())
        return

    if result.decision.action == Action.REVIEW:
        # Persist the clean text but hold it out of the index until reviewed.
        store.save_document_text(document_id, result.clean_text, result.audit_record())
        store.queue_for_review(document_id)
        return

    # ALLOW or REDACT: safe to persist and vectorise.
    store.save_document_text(document_id, result.clean_text, result.audit_record())
    store.vectorise_document(document_id, result.clean_text)
