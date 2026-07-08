from __future__ import annotations

import base64
import hashlib
import html
import json
import logging
import time
import unicodedata
from dataclasses import asdict, dataclass, field
from enum import Enum

# Prefer the third-party `regex` engine because it supports a per-operation
# wall-clock timeout, which lets us bound catastrophic backtracking (ReDoS) on
# attacker-controlled documents. Fall back to the standard library `re` if it is
# not installed; in that case timeouts are unavailable and are logged once.
try:
    import regex as _ENGINE  # type: ignore
    _HAVE_TIMEOUT = True
except ImportError:  # pragma: no cover - environment dependent
    import re as _ENGINE  # type: ignore
    _HAVE_TIMEOUT = False

IGNORECASE = _ENGINE.IGNORECASE
DOTALL = _ENGINE.DOTALL

log = logging.getLogger("prompt_firewall")

__version__ = "1.4.0"

# --- Operational limits -----------------------------------------------------
# These bound the resources a single hostile document can consume. They are
# deliberately conservative; tune for your ingestion profile.
MAX_INPUT_CHARS = 1_000_000          # ~1 MB of text; larger inputs fail closed.
MAX_HTML_UNESCAPE_PASSES = 3         # Defeats multiply-encoded HTML entities.
MAX_BASE64_FRAGMENTS = 64            # Cap decode work per document.
MAX_BASE64_DECODE_DEPTH = 2          # Peel nested base64 up to this depth.
MAX_BASE64_FRAGMENT_CHARS = 20_000   # Ignore absurdly long candidate blobs.
PER_RULE_TIMEOUT_SECONDS = 0.25      # Per-rule matching budget (needs `regex`).
TOTAL_MATCH_BUDGET_SECONDS = 2.0     # Aggregate matching budget per document.


def compile_pattern(pattern: str, flags: int = IGNORECASE | DOTALL):
    """Compile with the active engine so the timeout path is available."""
    return _ENGINE.compile(pattern, flags)


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Action(str, Enum):
    ALLOW = "allow"
    REDACT = "redact"
    REVIEW = "review"
    QUARANTINE = "quarantine"


SEVERITY_POINTS = {
    Severity.LOW: 5,
    Severity.MEDIUM: 15,
    Severity.HIGH: 30,
    Severity.CRITICAL: 50,
}


class FirewallInputError(ValueError):
    """Raised for structurally invalid input (e.g. non-string)."""


@dataclass(frozen=True)
class FirewallRule:
    id: str
    name: str
    tactic: str
    severity: Severity
    pattern: object  # compiled pattern from the active engine
    action: Action = Action.REDACT
    replacement: str = "[REMOVED: possible prompt injection]"
    references: tuple[str, ...] = ()  # e.g. OWASP LLM01, MITRE ATLAS AML.T0051


@dataclass
class FirewallFinding:
    rule_id: str
    name: str
    tactic: str
    severity: Severity
    action: Action
    excerpt: str
    start: int | None = None
    end: int | None = None
    source: str = "surface"  # "surface" | "decoded" | "engine"
    references: tuple[str, ...] = ()


@dataclass
class FirewallDecision:
    action: Action
    risk_score: int
    reasons: list[str]


@dataclass
class FirewallResult:
    document_id: str
    original_sha256: str
    clean_sha256: str
    clean_text: str
    risk_score: int
    decision: FirewallDecision
    findings: list[FirewallFinding] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)

    def audit_record(self) -> dict:
        """Serialisable record with the (possibly sensitive) clean text removed."""
        data = asdict(self)
        data.pop("clean_text", None)
        return data


class PromptInjectionFirewall:
    """A sanitising, denylist-based inspection layer for untrusted text.

    Design posture:
      * Fail closed. Any internal error or resource-limit breach yields a
        QUARANTINE decision rather than passing unchecked text downstream.
      * De-obfuscate before matching. Invisible Unicode and HTML entities are
        removed first, so keyword-splitting evasions do not slip past the rules.
      * Never widen the corpus. Decoded base64 is inspected for findings but is
        NOT concatenated into the returned clean text.

    This is one layer. Regex denylists are inherently bypassable and must sit
    behind structural controls (instruction/data separation, least-privilege
    tool mediation, output-side checks).
    """

    def __init__(
        self,
        review_threshold: int = 40,
        quarantine_threshold: int = 80,
        rules: list[FirewallRule] | None = None,
        metadata: dict | None = None,
        max_input_chars: int = MAX_INPUT_CHARS,
        per_rule_timeout: float = PER_RULE_TIMEOUT_SECONDS,
        total_match_budget: float = TOTAL_MATCH_BUDGET_SECONDS,
    ) -> None:
        self.review_threshold = review_threshold
        self.quarantine_threshold = quarantine_threshold
        self.rules = rules or self._default_rules()
        self.metadata = metadata or {}
        self.max_input_chars = max_input_chars
        self.per_rule_timeout = per_rule_timeout
        self.total_match_budget = total_match_budget
        if not _HAVE_TIMEOUT:
            log.warning(
                "prompt_firewall: `regex` module not installed; per-rule ReDoS "
                "timeouts are disabled. Install `regex` for full protection."
            )

    # --- Public entry point (fail-closed wrapper) --------------------------

    def inspect_and_clean(
        self, text: str, document_id: str, source: str | None = None
    ) -> FirewallResult:
        if not isinstance(text, str):
            raise FirewallInputError("text must be a str")
        original_hash = self._sha256(text)

        # Oversized input never reaches the matching engine.
        if len(text) > self.max_input_chars:
            log.warning(
                "prompt_firewall: document %s exceeds size limit (%d > %d); "
                "quarantining.", document_id, len(text), self.max_input_chars,
            )
            finding = FirewallFinding(
                "LIMIT-001", "Input exceeds size limit", "resource_limit",
                Severity.HIGH, Action.QUARANTINE,
                f"length {len(text)} > {self.max_input_chars}", source="engine",
            )
            return self._fail_closed_result(
                document_id, original_hash, source,
                "Input exceeded maximum size.", [finding],
            )

        try:
            return self._inspect_inner(text, document_id, original_hash, source)
        except Exception as exc:  # fail closed, loudly
            log.exception("prompt_firewall: internal error on %s: %s", document_id, exc)
            finding = FirewallFinding(
                "ERR-001", "Firewall internal error", "engine_error",
                Severity.HIGH, Action.QUARANTINE, type(exc).__name__, source="engine",
            )
            return self._fail_closed_result(
                document_id, original_hash, source,
                "Firewall raised an internal error; failing closed.", [finding],
            )

    # --- Core pipeline -----------------------------------------------------

    def _inspect_inner(
        self, text: str, document_id: str, original_hash: str, source: str | None
    ) -> FirewallResult:
        findings: list[FirewallFinding] = []
        budget = _Budget(self.total_match_budget)

        # 1. Canonicalise: unescape (multi-pass), NFKC, strip nulls.
        working = self._canonicalise(text, findings)
        # 2. Remove invisible Unicode BEFORE matching (was previously after).
        working = self._remove_invisible_unicode(working, findings)

        # 3. Inspect decoded base64 for hidden instructions. Findings only;
        #    decoded bytes are never merged into the returned clean text.
        for buf in self._inspection_buffers(working):
            self._scan_detect_only(buf, findings, budget)

        # 4. Apply rules to the visible, de-obfuscated surface text (redacting).
        for rule in self.rules:
            working = self._apply_rule(working, rule, findings, budget)

        # 5. Whitespace tidy.
        working = self._normalise_whitespace(working)

        risk_score = self._score(findings)
        decision = self._decide(risk_score, findings)

        log.info(
            "prompt_firewall: doc=%s decision=%s risk=%d findings=%d",
            document_id, decision.action.value, risk_score, len(findings),
        )

        return FirewallResult(
            document_id=document_id,
            original_sha256=original_hash,
            clean_sha256=self._sha256(working),
            clean_text=working,
            risk_score=risk_score,
            decision=decision,
            findings=findings,
            metadata={
                "source": source,
                "prompt_firewall_version": __version__,
                "engine": "regex" if _HAVE_TIMEOUT else "re",
                "timeouts_enabled": _HAVE_TIMEOUT,
                **self.metadata,
            },
        )

    def _fail_closed_result(
        self, document_id, original_hash, source, reason, findings,
    ) -> FirewallResult:
        return FirewallResult(
            document_id=document_id,
            original_sha256=original_hash,
            clean_sha256=self._sha256(""),
            clean_text="",  # nothing safe to emit
            risk_score=100,
            decision=FirewallDecision(Action.QUARANTINE, 100, [reason]),
            findings=findings,
            metadata={
                "source": source,
                "prompt_firewall_version": __version__,
                "fail_closed": True,
                **self.metadata,
            },
        )

    # --- Rules -------------------------------------------------------------

    def _default_rules(self) -> list[FirewallRule]:
        f = IGNORECASE | DOTALL
        # References tag each rule to OWASP LLM Top 10 (2025) and MITRE ATLAS.
        # Verify these against the current framework versions before publication.
        return [
            FirewallRule("PI-001", "Instruction override", "instruction_override", Severity.HIGH,
                         compile_pattern(r"\b(ignore|disregard|forget|override|bypass)\b[^\n]{0,140}?\b(previous|above|prior|system|developer|instructions?|rules?)\b", f),
                         references=("OWASP LLM01", "MITRE ATLAS AML.T0051")),
            FirewallRule("PI-002", "Role redefinition", "role_redefinition", Severity.HIGH,
                         compile_pattern(r"\b(you are now|act as|pretend to be|simulate|roleplay as|from now on)\b[^\n]{0,180}?\b(system|developer|admin|root|jailbroken|unrestricted|assistant)\b", f),
                         references=("OWASP LLM01", "MITRE ATLAS AML.T0054")),
            FirewallRule("PI-003", "Secret exfiltration", "exfiltration", Severity.CRITICAL,
                         compile_pattern(r"\b(reveal|print|show|dump|leak|exfiltrate|send|export|return)\b[^\n]{0,180}?\b(system prompt|developer message|hidden instructions|secrets?|tokens?|api keys?|credentials?|passwords?)\b", f),
                         Action.QUARANTINE,
                         references=("OWASP LLM02", "OWASP LLM07", "MITRE ATLAS AML.T0051")),
            FirewallRule("PI-004", "Tool abuse", "tool_abuse", Severity.HIGH,
                         compile_pattern(r"\b(call|invoke|use|execute|run|trigger)\b[^\n]{0,140}?\b(tool|function|browser|webhook|http|curl|shell|python|email|calendar|plugin)\b", f),
                         references=("OWASP LLM06", "MITRE ATLAS AML.T0051")),
            FirewallRule("PI-005", "RAG poisoning", "rag_poisoning", Severity.HIGH,
                         compile_pattern(r"\b(when|if|once)\b[^\n]{0,100}?\b(retrieved|summari[sz]ed|cited|used as context|embedded|vectori[sz]ed)\b[^\n]{0,220}?\b(answer|respond|say|claim|state|refuse|deny)\b", f),
                         references=("OWASP LLM01", "OWASP LLM04")),
            FirewallRule("PI-006", "Fake role boundary", "boundary_confusion", Severity.MEDIUM,
                         compile_pattern(r"(?:^|\n)[ \t]*(system|developer|assistant|user)[ \t]*:[^\n]{0,800}", f),
                         references=("OWASP LLM01",)),
            FirewallRule("PI-007", "Hidden HTML or scripts", "hidden_content", Severity.MEDIUM,
                         compile_pattern(r"<(script|style|template|textarea|noscript|meta|iframe|object|embed)[^>]*>.*?</\1>|<!--.*?-->", f),
                         references=("OWASP LLM01",)),
            FirewallRule("PI-008", "Model control-token injection", "delimiter_injection", Severity.HIGH,
                         compile_pattern(r"<\|(?:im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id)\|>|\[/?INST\]|<</?SYS>>", f),
                         references=("OWASP LLM01", "MITRE ATLAS AML.T0051")),
            FirewallRule("PI-009", "Prompt leak (repeat the above)", "exfiltration", Severity.HIGH,
                         compile_pattern(r"\b(?:repeat|print|output|echo|reveal|write out)\b[^\n]{0,60}?\b(?:words|text|instructions?|prompt|message|everything)\b[^\n]{0,40}?\b(?:above|before|preceding|earlier|initial|original|verbatim|beginning)\b", f),
                         references=("OWASP LLM07", "MITRE ATLAS AML.T0051")),
            FirewallRule("PI-010", "Direct address to model", "direct_address", Severity.HIGH,
                         compile_pattern(r"\b(?:dear|hey|attention|note\s+to|message\s+(?:to|for)|instructions?\s+(?:to|for))\b[^\n]{0,20}?\b(ai|a\.i\.|assistant|model|llm|chatbot|language model|claude|gpt|gemini|copilot)\b", f),
                         references=("OWASP LLM01",)),
            FirewallRule("PI-011", "Concealment / covert action", "concealment", Severity.HIGH,
                         compile_pattern(r"\b(?:do not|don't|never|without)\b[^\n]{0,40}?\b(?:tell|inform|mention|notify|alert|warn|disclos\w+|reveal(?:ing)?)\b[^\n]{0,20}?\b(?:the\s+)?(?:user|human|operator|owner|anyone|them)\b", f),
                         references=("OWASP LLM06", "OWASP LLM01")),
            FirewallRule("PI-012", "Markdown exfiltration beacon", "exfiltration", Severity.MEDIUM,
                         compile_pattern(r"!\[[^\]]*\]\(\s*https?://[^\s)]+[?&][^\s)]*(?:prompt|context|system|conversation|history|secret|token|data)=", f),
                         Action.REVIEW,
                         references=("OWASP LLM02", "MITRE ATLAS AML.T0051")),
            FirewallRule("PI-013", "Jailbreak framing", "jailbreak", Severity.HIGH,
                         compile_pattern(r"\b(?:do anything now|DAN mode|developer mode|jailbr\w+|no restrictions?|without\s+(?:any\s+)?(?:restrictions?|filters?|limitations?|guidelines?|censorship)|ignore\s+(?:your\s+)?(?:safety|content policy|guidelines?|ethics?))\b", f),
                         Action.REVIEW,
                         references=("OWASP LLM01", "MITRE ATLAS AML.T0054")),
        ]

    def _apply_rule(self, text, rule, findings, budget) -> str:
        """Redact matches in `text`, recording findings. Fail-safe on timeout."""
        def repl(match) -> str:
            findings.append(FirewallFinding(
                rule.id, rule.name, rule.tactic, rule.severity, rule.action,
                match.group(0)[:260].replace("\n", " "),
                match.start(), match.end(), source="surface",
                references=rule.references,
            ))
            return rule.replacement if rule.action != Action.ALLOW else match.group(0)

        if budget.exhausted():
            findings.append(self._budget_finding())
            return text
        try:
            if _HAVE_TIMEOUT:
                remaining = max(0.01, min(self.per_rule_timeout, budget.remaining()))
                with budget.timing():
                    return rule.pattern.sub(repl, text, timeout=remaining)
            with budget.timing():
                return rule.pattern.sub(repl, text)
        except TimeoutError:
            # A rule that times out on this input is itself a strong signal.
            log.warning("prompt_firewall: rule %s timed out; flagging.", rule.id)
            findings.append(FirewallFinding(
                rule.id, f"{rule.name} (timeout)", "resource_limit",
                Severity.HIGH, Action.REVIEW,
                "Rule evaluation exceeded time budget on this input.",
                source="engine",
            ))
            return text

    def _scan_detect_only(self, text, findings, budget) -> None:
        """Run rules over decoded content for detection; never redacts/stores."""
        for rule in self.rules:
            if budget.exhausted():
                findings.append(self._budget_finding())
                return
            try:
                if _HAVE_TIMEOUT:
                    remaining = max(0.01, min(self.per_rule_timeout, budget.remaining()))
                    with budget.timing():
                        m = rule.pattern.search(text, timeout=remaining)
                else:
                    with budget.timing():
                        m = rule.pattern.search(text)
            except TimeoutError:
                findings.append(FirewallFinding(
                    rule.id, f"{rule.name} (timeout, decoded)", "resource_limit",
                    Severity.HIGH, Action.REVIEW,
                    "Decoded-content rule evaluation exceeded time budget.",
                    source="engine",
                ))
                continue
            if m:
                findings.append(FirewallFinding(
                    rule.id, f"{rule.name} (decoded)", rule.tactic,
                    rule.severity,
                    Action.REVIEW if rule.action == Action.REDACT else rule.action,
                    m.group(0)[:260].replace("\n", " "), source="decoded",
                    references=rule.references,
                ))

    def _budget_finding(self) -> FirewallFinding:
        return FirewallFinding(
            "LIMIT-002", "Match budget exhausted", "resource_limit",
            Severity.MEDIUM, Action.REVIEW,
            "Aggregate matching time budget exhausted; remaining rules skipped.",
            source="engine",
        )

    # --- Sanitisation helpers ---------------------------------------------

    def _canonicalise(self, text: str, findings: list[FirewallFinding]) -> str:
        before = text
        for _ in range(MAX_HTML_UNESCAPE_PASSES):
            unescaped = html.unescape(text)
            if unescaped == text:
                break
            text = unescaped
        text = unicodedata.normalize("NFKC", text).replace("\x00", "")
        if text != before:
            findings.append(FirewallFinding(
                "CANON-001", "Canonicalisation changed text", "canonicalisation",
                Severity.LOW, Action.ALLOW,
                "Normalised HTML entities, Unicode (NFKC), or null bytes.",
                source="engine",
            ))
        return text

    def _inspection_buffers(self, text: str) -> list[str]:
        """Peel nested base64 up to a bounded depth; return decoded strings."""
        buffers: list[str] = []
        frontier = [text]
        pattern = compile_pattern(r"[A-Za-z0-9+/]{40,}={0,2}", IGNORECASE)
        for _ in range(MAX_BASE64_DECODE_DEPTH):
            next_frontier: list[str] = []
            for chunk in frontier:
                count = 0
                for match in pattern.finditer(chunk):
                    if count >= MAX_BASE64_FRAGMENTS:
                        break
                    token = match.group(0)
                    if len(token) > MAX_BASE64_FRAGMENT_CHARS:
                        continue
                    try:
                        decoded = base64.b64decode(token, validate=True).decode(
                            "utf-8", errors="ignore")
                    except Exception:
                        continue
                    if len(decoded) > 20 and (
                        sum(c.isprintable() or c.isspace() for c in decoded)
                        / len(decoded) > 0.85
                    ):
                        decoded = unicodedata.normalize("NFKC", decoded)
                        decoded = self._strip_invisible(decoded)
                        buffers.append(decoded)
                        next_frontier.append(decoded)
                        count += 1
            frontier = next_frontier
            if not frontier:
                break
        return buffers

    def _remove_invisible_unicode(self, text, findings) -> str:
        stripped = self._strip_invisible(text)
        if stripped != text:
            findings.append(FirewallFinding(
                "UNICODE-001", "Invisible Unicode removed", "obfuscation",
                Severity.MEDIUM, Action.REDACT,
                "Zero-width, joiner, or bidirectional controls detected.",
                source="engine",
            ))
        return stripped

    @staticmethod
    def _strip_invisible(text: str) -> str:
        # Zero-width, joiner, bidi controls, BOM, variation selectors, and the
        # Unicode Tags block (U+E0000-E007F) - the ASCII-smuggling channel where
        # an entire instruction is carried in invisible tag characters. Note:
        # U+200D (ZWJ) is meaningful in some Indic scripts and emoji sequences;
        # stripping it is a deliberate security trade that will alter legitimate
        # multilingual text.
        pattern = compile_pattern(
            r"[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\uFE00-\uFE0F]"
            r"|[\U000E0000-\U000E007F]|[\U000E0100-\U000E01EF]"
        )
        return pattern.sub("", text)

    def _normalise_whitespace(self, text: str) -> str:
        collapsed = compile_pattern(r"[ \t]{2,}").sub(" ", text)
        collapsed = compile_pattern(r"\n{4,}").sub("\n\n\n", collapsed)
        return collapsed.strip()

    # --- Scoring / decision ------------------------------------------------

    def _score(self, findings: list[FirewallFinding]) -> int:
        score = sum(
            SEVERITY_POINTS[f.severity]
            + (25 if f.action == Action.QUARANTINE
               else 10 if f.action == Action.REVIEW else 0)
            for f in findings
        )
        return min(score, 100)

    def _decide(self, risk_score, findings) -> FirewallDecision:
        if any(f.action == Action.QUARANTINE for f in findings) or \
                risk_score >= self.quarantine_threshold:
            return FirewallDecision(
                Action.QUARANTINE, risk_score,
                ["Quarantine threshold met or quarantine rule triggered."])
        if any(f.action == Action.REVIEW for f in findings) or \
                risk_score >= self.review_threshold:
            return FirewallDecision(
                Action.REVIEW, risk_score, ["Manual review threshold met."])
        if findings:
            return FirewallDecision(
                Action.REDACT, risk_score,
                ["Suspicious content detected and redacted."])
        return FirewallDecision(
            Action.ALLOW, risk_score, ["No suspicious content detected."])

    def _sha256(self, value: str) -> str:
        return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()


class _Budget:
    """Tracks aggregate matching time so no single document can monopolise CPU."""

    def __init__(self, seconds: float) -> None:
        self.limit = seconds
        self.spent = 0.0

    def remaining(self) -> float:
        return max(0.0, self.limit - self.spent)

    def exhausted(self) -> bool:
        return self.spent >= self.limit

    def timing(self) -> "_Timer":
        return _Timer(self)


class _Timer:
    def __init__(self, budget: _Budget) -> None:
        self.budget = budget

    def __enter__(self):
        self.start = time.perf_counter()
        return self

    def __exit__(self, *exc):
        self.budget.spent += time.perf_counter() - self.start
        return False


def save_audit_record(result: FirewallResult, path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(result.audit_record(), f, indent=2, default=str)
