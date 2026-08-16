from __future__ import annotations

from datetime import date, datetime, timezone
from pathlib import Path

from suppression_audit.config import (
    ConfigError,
    apply_allowlist,
    compile_allowlist,
    compile_custom_patterns,
    load_config_file,
    validate_config,
)
from suppression_audit.models import Suppression

NOW = datetime(2026, 8, 16, tzinfo=timezone.utc)


def test_load_valid_yaml_round_trip(tmp_path: Path) -> None:
    config_path = tmp_path / ".suppression-audit.yml"
    config_path.write_text(
        """
        version: 1
        stale_days: 90
        exclude:
          - "vendor/**"
        """
    )
    raw = load_config_file(config_path)
    assert raw["stale_days"] == 90
    assert raw["exclude"] == ["vendor/**"]


def test_load_malformed_yaml_raises_config_error(tmp_path: Path) -> None:
    config_path = tmp_path / ".suppression-audit.yml"
    config_path.write_text("key: [unbalanced")
    try:
        load_config_file(config_path)
        assert False, "expected ConfigError"
    except ConfigError:
        pass


def test_unknown_top_level_key_is_warning_not_error() -> None:
    messages = validate_config({"totally_unknown_key": True})
    assert any(m.startswith("WARNING:") for m in messages)
    assert not any(m.startswith("ERROR:") for m in messages)


def test_invalid_custom_pattern_regex_is_hard_error() -> None:
    raw = {"custom_patterns": [{"id": "bad-one", "pattern": "["}]}
    messages = validate_config(raw)
    errors = [m for m in messages if m.startswith("ERROR:")]
    assert any("bad-one" in m for m in errors)


def test_allowlist_entry_missing_reason_is_hard_error() -> None:
    raw = {"allowlist": [{"file": "x.py", "line": 1}]}
    messages = validate_config(raw)
    errors = [m for m in messages if m.startswith("ERROR:")]
    assert any("reason" in m for m in errors)


def test_valid_config_has_no_errors() -> None:
    raw = {
        "stale_days": 90,
        "custom_patterns": [{"id": "custom-1", "pattern": r"#\s*ignore-me"}],
        "allowlist": [{"file": "x.py", "reason": "reviewed", "re_review_by": "2027-01-01"}],
    }
    messages = validate_config(raw)
    assert not any(m.startswith("ERROR:") for m in messages)


def test_compile_custom_patterns() -> None:
    raw = {"custom_patterns": [{"id": "vendor-ignore", "pattern": r"#\s*vendor-ignore"}]}
    specs = compile_custom_patterns(raw)
    assert len(specs) == 1
    assert specs[0].id == "vendor-ignore"
    assert specs[0].pattern.search("x = 1  # vendor-ignore")


def test_apply_allowlist_marks_matching_suppression() -> None:
    raw = {"allowlist": [{"file": "src/legacy.py", "line": 5, "reason": "reviewed 2025"}]}
    entries = compile_allowlist(raw)

    suppression = Suppression(
        file=Path("src/legacy.py"), line_no=5, directive_id="python-nosec", directive_label="# nosec"
    )
    apply_allowlist([suppression], entries, NOW)

    assert suppression.is_allowlisted is True
    assert suppression.allowlist_reason == "reviewed 2025"


def test_expired_allowlist_entry_does_not_suppress() -> None:
    raw = {
        "allowlist": [
            {"file": "src/legacy.py", "line": 5, "reason": "reviewed", "re_review_by": "2020-01-01"}
        ]
    }
    entries = compile_allowlist(raw)
    assert entries[0].re_review_by == date(2020, 1, 1)

    suppression = Suppression(
        file=Path("src/legacy.py"), line_no=5, directive_id="python-nosec", directive_label="# nosec"
    )
    apply_allowlist([suppression], entries, NOW)

    assert suppression.is_allowlisted is False


def test_allowlist_wildcard_fields_match_anything() -> None:
    raw = {"allowlist": [{"file": None, "reason": "org-wide accepted risk"}]}
    entries = compile_allowlist(raw)

    suppression = Suppression(
        file=Path("anywhere.py"), line_no=1, directive_id="python-nosec", directive_label="# nosec"
    )
    apply_allowlist([suppression], entries, NOW)

    assert suppression.is_allowlisted is True
