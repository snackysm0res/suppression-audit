from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.table import Table

from suppression_audit.models import ScanConfig, ScanSummary, Suppression


def sort_suppressions(items: list[Suppression], sort_by: str) -> list[Suppression]:
    if sort_by == "file":
        return sorted(items, key=lambda s: (s.file.as_posix(), s.line_no))
    if sort_by == "directive":
        return sorted(items, key=lambda s: (s.directive_id, s.file.as_posix(), s.line_no))
    # "age": oldest/most-stale first; items with unknown age sort last.
    return sorted(
        items,
        key=lambda s: (s.age_days is None, -(s.age_days or 0)),
    )


def build_summary(items: list[Suppression], since_active: bool) -> ScanSummary:
    non_allowlisted = [s for s in items if not s.is_allowlisted]
    unjustified = sum(1 for s in non_allowlisted if not s.has_justification)
    stale = sum(1 for s in non_allowlisted if s.is_stale)

    new_since = None
    if since_active:
        new_since = sum(1 for s in items if s.is_new_since)

    oldest = None
    dated = [s for s in items if s.age_days is not None]
    if dated:
        oldest = max(dated, key=lambda s: s.age_days or 0)

    by_directive: dict[str, int] = {}
    by_file: dict[str, int] = {}
    for s in items:
        by_directive[s.directive_id] = by_directive.get(s.directive_id, 0) + 1
        key = s.file.as_posix()
        by_file[key] = by_file.get(key, 0) + 1

    return ScanSummary(
        total=len(items),
        unjustified=unjustified,
        stale=stale,
        new_since=new_since,
        oldest=oldest,
        by_directive=by_directive,
        by_file=by_file,
    )


def _row_style(item: Suppression) -> str:
    if item.is_allowlisted:
        return "dim"
    if not item.has_justification and item.is_stale:
        return "bold red"
    if not item.has_justification:
        return "red"
    if item.is_stale:
        return "yellow"
    return ""


def _age_cell(item: Suppression) -> str:
    if item.blame_error:
        return "?"
    if item.is_uncommitted:
        return "uncommitted"
    if item.age_days is None:
        return "-"
    return f"{item.age_days}d"


def render_table(items: list[Suppression], config: ScanConfig, console: Console) -> None:
    table = Table(show_lines=False)
    table.add_column("File")
    table.add_column("Line", justify="right")
    table.add_column("Directive")
    table.add_column("Codes")
    table.add_column("Justified")
    table.add_column("Age")
    table.add_column("Author")
    if config.since_ref:
        table.add_column("New")

    for item in items:
        row = [
            item.file.as_posix(),
            str(item.line_no),
            item.directive_id,
            ",".join(item.rule_codes) or "-",
            "yes" if item.has_justification else "no",
            _age_cell(item),
            item.author or "-",
        ]
        if config.since_ref:
            row.append("yes" if item.is_new_since else "no")
        table.add_row(*row, style=_row_style(item))

    console.print(table)


def render_summary_block(summary: ScanSummary, config: ScanConfig, console: Console) -> None:
    console.print()
    console.print(f"[bold]Total suppressions:[/bold] {summary.total}")
    if summary.total:
        pct_unjustified = 100 * summary.unjustified / summary.total
        console.print(f"[bold]Unjustified:[/bold] {summary.unjustified} ({pct_unjustified:.0f}%)")
        console.print(f"[bold]Stale (>= {config.stale_days}d):[/bold] {summary.stale}")
    if summary.oldest is not None:
        console.print(
            f"[bold]Oldest:[/bold] {summary.oldest.file.as_posix()}:{summary.oldest.line_no} "
            f"({summary.oldest.age_days}d, {summary.oldest.author or 'unknown'})"
        )
    if summary.new_since is not None:
        console.print(f"[bold]New since {config.since_ref}:[/bold] {summary.new_since}")
    if summary.by_directive:
        breakdown = ", ".join(f"{k}={v}" for k, v in sorted(summary.by_directive.items()))
        console.print(f"[bold]By directive:[/bold] {breakdown}")


def _json_default(obj: object) -> object:
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, Path):
        return obj.as_posix()
    raise TypeError(f"cannot serialize {type(obj).__name__}")


def to_json(items: list[Suppression], summary: ScanSummary, meta: dict) -> str:
    payload = {
        "meta": meta,
        "summary": {
            "total": summary.total,
            "unjustified": summary.unjustified,
            "stale": summary.stale,
            "new_since": summary.new_since,
            "by_directive": summary.by_directive,
            "by_file": summary.by_file,
        },
        "suppressions": [
            {
                "file": item.file,
                "line": item.line_no,
                "directive_id": item.directive_id,
                "directive_label": item.directive_label,
                "rule_codes": item.rule_codes,
                "has_justification": item.has_justification,
                "justification_reason": item.justification_reason,
                "commit_hash": item.commit_hash,
                "author": item.author,
                "author_email": item.author_email,
                "author_date": item.author_date,
                "age_days": item.age_days,
                "is_stale": item.is_stale,
                "is_uncommitted": item.is_uncommitted,
                "is_untracked_file": item.is_untracked_file,
                "blame_error": item.blame_error,
                "is_new_since": item.is_new_since,
                "is_allowlisted": item.is_allowlisted,
                "allowlist_reason": item.allowlist_reason,
            }
            for item in items
        ],
    }
    return json.dumps(payload, indent=2, default=_json_default)
