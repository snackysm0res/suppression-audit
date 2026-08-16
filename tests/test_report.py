from __future__ import annotations

import io
import json
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console

from suppression_audit.justification import DEFAULT_JUSTIFICATION_PATTERNS
from suppression_audit.models import ScanConfig, Suppression
from suppression_audit.report import (
    build_summary,
    render_summary_block,
    render_table,
    sort_suppressions,
    to_json,
)
from suppression_audit.scanner import DEFAULT_MAX_FILE_SIZE_BYTES

NOW = datetime(2026, 8, 16, tzinfo=timezone.utc)


def _config(**overrides) -> ScanConfig:
    defaults = dict(
        paths=[],
        exclude_globs=[],
        use_default_excludes=True,
        max_file_size_bytes=DEFAULT_MAX_FILE_SIZE_BYTES,
        custom_patterns=[],
        disabled_directive_ids=set(),
        justification_patterns=DEFAULT_JUSTIFICATION_PATTERNS,
        min_justification_length=8,
        stale_days=180,
        allowlist=[],
        since_ref=None,
        no_blame=True,
        fail_on_unjustified=False,
        fail_on_stale_days=None,
        output_format="table",
        sort_by="age",
        now=NOW,
    )
    defaults.update(overrides)
    return ScanConfig(**defaults)


def _items() -> list[Suppression]:
    return [
        Suppression(
            file=Path("a.py"),
            line_no=1,
            directive_id="python-nosec",
            directive_label="# nosec",
            has_justification=False,
            age_days=200,
            is_stale=True,
            author="alice",
        ),
        Suppression(
            file=Path("b.py"),
            line_no=2,
            directive_id="python-noqa",
            directive_label="# noqa",
            has_justification=True,
            age_days=5,
            is_stale=False,
            author="bob",
        ),
        Suppression(
            file=Path("c.py"),
            line_no=3,
            directive_id="python-nosec",
            directive_label="# nosec",
            has_justification=False,
            age_days=None,
            is_stale=False,
        ),
    ]


def test_sort_by_age_oldest_first() -> None:
    items = sort_suppressions(_items(), "age")
    assert [i.file.name for i in items] == ["a.py", "b.py", "c.py"]


def test_sort_by_file() -> None:
    items = sort_suppressions(_items(), "file")
    assert [i.file.name for i in items] == ["a.py", "b.py", "c.py"]


def test_build_summary_math() -> None:
    summary = build_summary(_items(), since_active=False)
    assert summary.total == 3
    assert summary.unjustified == 2
    assert summary.stale == 1
    assert summary.oldest.file.name == "a.py"
    assert summary.by_directive == {"python-nosec": 2, "python-noqa": 1}


def test_to_json_round_trips() -> None:
    items = _items()
    summary = build_summary(items, since_active=False)
    payload = json.loads(to_json(items, summary, meta={"version": "0.1.0"}))
    assert payload["summary"]["total"] == 3
    assert len(payload["suppressions"]) == 3
    assert payload["suppressions"][0]["file"] == "a.py"


def test_render_table_contains_expected_content() -> None:
    console = Console(file=io.StringIO(), force_terminal=False, width=200)
    render_table(_items(), _config(), console)
    output = console.file.getvalue()
    assert "a.py" in output
    assert "python-nosec" in output


def test_render_summary_block_contains_totals() -> None:
    console = Console(file=io.StringIO(), force_terminal=False, width=200)
    summary = build_summary(_items(), since_active=False)
    render_summary_block(summary, _config(), console)
    output = console.file.getvalue()
    assert "Total suppressions" in output
    assert "3" in output
