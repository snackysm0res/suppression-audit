from __future__ import annotations

import re

DEFAULT_JUSTIFICATION_PATTERNS: list["re.Pattern[str]"] = [
    re.compile(r"\b[A-Z][A-Z0-9]+-\d+\b"),  # e.g. JIRA-123, SEC-4521
    re.compile(r"#\d+\b"),  # e.g. GitHub issue reference
]

_LEADING_PUNCTUATION_RE = re.compile(r'^[\s\-:*/#"\'.]+')


def _clean_trailing_comment(trailing_comment: str) -> str:
    text = trailing_comment.rstrip()
    text = _LEADING_PUNCTUATION_RE.sub("", text)
    return text.strip()


def detect_justification(
    trailing_comment: str,
    ticket_patterns: list["re.Pattern[str]"],
    min_length: int,
) -> tuple[bool, str | None]:
    cleaned = _clean_trailing_comment(trailing_comment)

    for pattern in ticket_patterns:
        match = pattern.search(cleaned)
        if match:
            return True, f"ticket-reference:{match.group(0)}"

    if len(cleaned) >= min_length:
        return True, "free-text"

    return False, None
