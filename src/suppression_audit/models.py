from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path


@dataclass(frozen=True)
class DirectiveSpec:
    id: str
    language: str
    pattern: "re.Pattern[str]"
    description: str = ""


@dataclass
class Suppression:
    file: Path
    line_no: int
    directive_id: str
    directive_label: str
    rule_codes: list[str] = field(default_factory=list)
    raw_text: str = ""
    trailing_comment: str = ""
    has_justification: bool = False
    justification_reason: str | None = None

    commit_hash: str | None = None
    author: str | None = None
    author_email: str | None = None
    author_date: datetime | None = None
    age_days: int | None = None
    is_stale: bool = False
    is_uncommitted: bool = False
    is_untracked_file: bool = False
    blame_error: str | None = None

    is_new_since: bool | None = None

    is_allowlisted: bool = False
    allowlist_reason: str | None = None


@dataclass
class AllowlistEntry:
    file_glob: str | None
    line: int | None
    directive_id: str | None
    rule_code: str | None
    reason: str
    re_review_by: date | None = None


@dataclass
class ScanConfig:
    paths: list[Path]
    exclude_globs: list[str]
    use_default_excludes: bool
    max_file_size_bytes: int
    custom_patterns: list[DirectiveSpec]
    disabled_directive_ids: set[str]
    justification_patterns: list["re.Pattern[str]"]
    min_justification_length: int
    stale_days: int
    allowlist: list[AllowlistEntry]
    since_ref: str | None
    no_blame: bool
    fail_on_unjustified: bool
    fail_on_stale_days: int | None
    output_format: str
    sort_by: str
    now: datetime


@dataclass
class ScanSummary:
    total: int
    unjustified: int
    stale: int
    new_since: int | None
    oldest: Suppression | None
    by_directive: dict[str, int]
    by_file: dict[str, int]
