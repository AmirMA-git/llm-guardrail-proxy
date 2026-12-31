"""Defensive PII & secret redaction engine for enterprise LLM pipelines."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Dict, List, Pattern, Tuple


@dataclass
class RedactionFinding:
    category: str
    placeholder: str
    count: int


@dataclass
class SanitizeResult:
    sanitized_text: str
    blocked: bool
    block_reason: str = ""
    findings: List[RedactionFinding] = field(default_factory=list)


REDACTION_PATTERNS: List[Tuple[str, Pattern[str], str]] = [
    ("OPENAI_API_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_API_KEY]"),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED_GH_TOKEN]"),
    ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    ("EMAIL_ADDRESS", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    ("PRIVATE_IPV4", re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"), "[REDACTED_INTERNAL_IP]"),
]

CANDIDATE_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _redact_credit_cards(text: str) -> Tuple[str, int]:
    hits = 0

    def repl(match: re.Match[str]) -> str:
        nonlocal hits
        raw = match.group(0)
        digits = re.sub(r"[^0-9]", "", raw)
        if _luhn_valid(digits):
            hits += 1
            return "[REDACTED_CARD]"
        return raw

    return CANDIDATE_CARD_RE.sub(repl, text), hits

DEFAULT_DENY_TOPICS: List[Tuple[str, Pattern[str]]] = [
    ("PRIVATE_KEY_MATERIAL", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]


def sanitize_prompt(text: str, max_chars: int = 32000) -> SanitizeResult:
    """Redact PII/secrets from outbound LLM prompts and enforce size & key-material blocks."""
    if len(text) > max_chars:
        return SanitizeResult(
            sanitized_text="",
            blocked=True,
            block_reason=f"Prompt exceeds policy character ceiling ({len(text)} > {max_chars}).",
        )

    for reason, pat in DEFAULT_DENY_TOPICS:
        if pat.search(text):
            return SanitizeResult(
                sanitized_text="",
                blocked=True,
                block_reason=f"Blocked by enterprise DLP policy: {reason}",
            )

    current = text
    findings: List[RedactionFinding] = []
    for category, pattern, placeholder in REDACTION_PATTERNS:
        current, count = pattern.subn(placeholder, current)
        if count > 0:
            findings.append(RedactionFinding(category=category, placeholder=placeholder, count=count))

    current, card_count = _redact_credit_cards(current)
    if card_count > 0:
        findings.append(RedactionFinding(category="CREDIT_CARD", placeholder="[REDACTED_CARD]", count=card_count))

    return SanitizeResult(sanitized_text=current, blocked=False, findings=findings)


def summarize_audit(result: SanitizeResult) -> Dict[str, object]:
    return {
        "blocked": result.blocked,
        "block_reason": result.block_reason,
        "total_redactions": sum(f.count for f in result.findings),
        "categories": {f.category: f.count for f in result.findings},
    }
