from __future__ import annotations

import pytest

from suppression_audit.justification import DEFAULT_JUSTIFICATION_PATTERNS, detect_justification


@pytest.mark.parametrize(
    "trailing_comment,expected_has_justification,expected_reason_prefix",
    [
        ("", False, None),
        ("   ", False, None),
        ("- JIRA-123 approved by security team", True, "ticket-reference:"),
        ("see #456 for context", True, "ticket-reference:"),
        ("- this is a long enough explanation", True, "free-text"),
        ("- short", False, None),
        ("B602", False, None),
    ],
)
def test_detect_justification(
    trailing_comment: str, expected_has_justification: bool, expected_reason_prefix: str | None
) -> None:
    has_justification, reason = detect_justification(
        trailing_comment, DEFAULT_JUSTIFICATION_PATTERNS, min_length=8
    )
    assert has_justification == expected_has_justification
    if expected_reason_prefix is None:
        assert reason is None
    else:
        assert reason is not None and reason.startswith(expected_reason_prefix)
