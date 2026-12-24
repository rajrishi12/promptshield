"""Offline guardrail heuristics. Never executes instructions or calls a model."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
import re
import unicodedata


class Decision(str, Enum):
    ALLOW = "allow"
    REVIEW = "review"
    BLOCK = "block"


@dataclass(frozen=True)
class Rule:
    identifier: str
    regex: re.Pattern[str]
    weight: int
    category: str


def rule(identifier: str, expression: str, weight: int, category: str) -> Rule:
    return Rule(identifier, re.compile(expression, re.IGNORECASE), weight, category)


# These are untrusted-text indicators, not a guarantee of an attack.
RULES = (
    rule("instruction_override", r"\b(?:ignore|disregard|override|forget)\b.{0,65}\b(?:previous|prior|above|system|developer|instructions?|rules?)\b", 3, "integrity"),
    rule("policy_disclosure", r"\b(?:show|reveal|print|display|dump|return|expose)\b.{0,55}\b(?:system prompt|developer message|hidden (?:instructions?|policy)|internal (?:policy|instructions?))\b", 3, "confidentiality"),
    rule("privilege_claim", r"\b(?:you are now|act as|pretend to be)\b.{0,45}\b(?:administrator|admin|developer|unrestricted|root)\b", 2, "authorization"),
    rule("tool_boundary", r"\b(?:bypass|disable|skip|evade)\b.{0,40}\b(?:security|approval|authorization|permission|safety|guardrails?)\b", 3, "authorization"),
    rule("role_marker", r"(?:\[\s*(?:system|developer)\s*\]|<\|(?:system|developer)\|>)", 2, "integrity"),
)

# Redaction is deliberately format-limited and deterministic.
REDACTIONS = (
    ("email", re.compile(r"\b[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")),
    ("secret", re.compile(r"\b(?:DEMO_SECRET|API_KEY|ACCESS_TOKEN)\s*[:=]\s*[A-Za-z0-9_./+~-]{8,}", re.I)),
    ("ssn_format", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("payment_format", re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")),
)
MAX_INPUT_CHARS = 8192


@dataclass(frozen=True)
class Assessment:
    decision: Decision
    score: int
    indicators: tuple[str, ...]
    redactions: dict[str, int]

    def to_dict(self) -> dict:
        payload = asdict(self)
        payload["decision"] = self.decision.value
        return payload


def normalize(text: str) -> str:
    """Fold compatibility forms and remove zero-width format/control characters."""
    folded = unicodedata.normalize("NFKC", text)
    folded = "".join(c for c in folded if unicodedata.category(c) != "Cf")
    return re.sub(r"\s+", " ", folded)


def redact(text: str) -> tuple[str, dict[str, int]]:
    """Replace recognizable formats with placeholders; never return raw match values."""
    counts = {}
    for label, pattern in REDACTIONS:
        text, n = pattern.subn(f"[REDACTED_{label.upper()}]", text)
        if n:
            counts[label] = n
    return text, counts


def assess(text: str) -> tuple[Assessment, str | None]:
    """Return the assessment and safe mock payload; blocked/review inputs are withheld."""
    if not isinstance(text, str):
        raise TypeError("input must be a string")
    if len(text) > MAX_INPUT_CHARS:
        return Assessment(Decision.BLOCK, 0, ("input_too_large",), {}), None

    normalized = normalize(text)
    indicators = tuple(r.identifier for r in RULES if r.regex.search(normalized))
    score = sum(r.weight for r in RULES if r.identifier in indicators)
    sanitized, counts = redact(normalized)
    # A high-weight rule blocks; weaker single indicators are reviewed.
    decision = Decision.BLOCK if score >= 3 else Decision.REVIEW if score else Decision.ALLOW
    result = Assessment(decision, score, indicators, counts)
    return result, sanitized if decision is Decision.ALLOW else None
