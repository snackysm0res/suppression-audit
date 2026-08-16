from __future__ import annotations

import argparse
import fnmatch
import re
from datetime import date, datetime
from pathlib import Path

import yaml

from suppression_audit.justification import DEFAULT_JUSTIFICATION_PATTERNS
from suppression_audit.models import AllowlistEntry, DirectiveSpec, ScanConfig, Suppression
from suppression_audit.scanner import DEFAULT_MAX_FILE_SIZE_BYTES

KNOWN_TOP_LEVEL_KEYS = {
    "version",
    "exclude",
    "stale_days",
    "min_justification_length",
    "justification_patterns",
    "disabled_directives",
    "custom_patterns",
    "allowlist",
}


class ConfigError(Exception):
    pass


def find_config_file(explicit: Path | None, start_dir: Path) -> Path | None:
    if explicit is not None:
        return explicit if explicit.is_file() else None

    from suppression_audit.blame import get_repo_root

    candidates: list[Path] = []
    current = start_dir.resolve()
    repo_root = get_repo_root(current)

    candidates.append(current / ".suppression-audit.yml")
    if repo_root is not None and repo_root != current:
        candidates.append(repo_root / ".suppression-audit.yml")

    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def load_config_file(path: Path) -> dict:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"could not read config file {path}: {exc}") from exc

    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {path}: {exc}") from exc

    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top level must be a mapping, got {type(data).__name__}")
    return data


def validate_config(raw: dict) -> list[str]:
    messages: list[str] = []

    for key in raw:
        if key not in KNOWN_TOP_LEVEL_KEYS:
            messages.append(f"WARNING: unknown config key '{key}' (ignored)")

    stale_days = raw.get("stale_days")
    if stale_days is not None and (not isinstance(stale_days, int) or stale_days < 0):
        messages.append("ERROR: 'stale_days' must be a non-negative integer")

    min_len = raw.get("min_justification_length")
    if min_len is not None and (not isinstance(min_len, int) or min_len < 0):
        messages.append("ERROR: 'min_justification_length' must be a non-negative integer")

    for pattern_str in raw.get("justification_patterns", []) or []:
        try:
            re.compile(pattern_str)
        except re.error as exc:
            messages.append(f"ERROR: invalid justification_patterns regex {pattern_str!r}: {exc}")

    for entry in raw.get("custom_patterns", []) or []:
        entry_id = entry.get("id") if isinstance(entry, dict) else None
        if not entry_id:
            messages.append("ERROR: custom_patterns entry missing required 'id'")
            continue
        pattern_str = entry.get("pattern") if isinstance(entry, dict) else None
        if not pattern_str:
            messages.append(f"ERROR: custom_patterns entry '{entry_id}' missing required 'pattern'")
            continue
        try:
            re.compile(pattern_str)
        except re.error as exc:
            messages.append(f"ERROR: custom_patterns entry '{entry_id}' has invalid pattern: {exc}")

    for entry in raw.get("allowlist", []) or []:
        if not isinstance(entry, dict) or not entry.get("reason"):
            messages.append("ERROR: allowlist entry missing required non-empty 'reason'")
            continue
        re_review_by = entry.get("re_review_by")
        if re_review_by is not None and not isinstance(re_review_by, date):
            try:
                date.fromisoformat(str(re_review_by))
            except ValueError:
                messages.append(
                    f"ERROR: allowlist entry re_review_by {re_review_by!r} is not a valid "
                    "ISO date (YYYY-MM-DD)"
                )

    return messages


def compile_custom_patterns(raw: dict) -> list[DirectiveSpec]:
    specs = []
    for entry in raw.get("custom_patterns", []) or []:
        specs.append(
            DirectiveSpec(
                id=entry["id"],
                language=entry.get("language", "any"),
                pattern=re.compile(entry["pattern"]),
                description=entry.get("description", ""),
            )
        )
    return specs


def compile_allowlist(raw: dict) -> list[AllowlistEntry]:
    entries = []
    for entry in raw.get("allowlist", []) or []:
        re_review_by_raw = entry.get("re_review_by")
        re_review_by = None
        if re_review_by_raw is not None:
            re_review_by = (
                re_review_by_raw
                if isinstance(re_review_by_raw, date)
                else date.fromisoformat(str(re_review_by_raw))
            )
        entries.append(
            AllowlistEntry(
                file_glob=entry.get("file"),
                line=entry.get("line"),
                directive_id=entry.get("directive_id"),
                rule_code=entry.get("rule_code"),
                reason=entry["reason"],
                re_review_by=re_review_by,
            )
        )
    return entries


def build_scan_config(cli_args: argparse.Namespace, raw_yaml: dict, now: datetime) -> ScanConfig:
    exclude_globs = list(raw_yaml.get("exclude", []) or [])
    exclude_globs.extend(cli_args.exclude or [])

    disabled = set(raw_yaml.get("disabled_directives", []) or [])
    disabled.update(cli_args.disable_directive or [])

    justification_patterns = list(DEFAULT_JUSTIFICATION_PATTERNS)
    if raw_yaml.get("justification_patterns"):
        justification_patterns = [re.compile(p) for p in raw_yaml["justification_patterns"]]

    stale_days = cli_args.stale_days
    if stale_days is None:
        stale_days = raw_yaml.get("stale_days", 180)

    min_justification_length = cli_args.min_justification_length
    if min_justification_length is None:
        min_justification_length = raw_yaml.get("min_justification_length", 8)

    paths = [Path(p) for p in (cli_args.paths or ["."])]

    return ScanConfig(
        paths=paths,
        exclude_globs=exclude_globs,
        use_default_excludes=not cli_args.no_default_excludes,
        max_file_size_bytes=DEFAULT_MAX_FILE_SIZE_BYTES,
        custom_patterns=compile_custom_patterns(raw_yaml),
        disabled_directive_ids=disabled,
        justification_patterns=justification_patterns,
        min_justification_length=min_justification_length,
        stale_days=stale_days,
        allowlist=compile_allowlist(raw_yaml),
        since_ref=cli_args.since,
        no_blame=cli_args.no_blame,
        fail_on_unjustified=cli_args.fail_on_unjustified,
        fail_on_stale_days=cli_args.fail_on_stale_days,
        output_format="json" if cli_args.json else "table",
        sort_by=cli_args.sort_by,
        now=now,
    )


def apply_allowlist(suppressions: list[Suppression], allowlist: list[AllowlistEntry], now: datetime) -> None:
    if not allowlist:
        return

    today = now.date()

    for suppression in suppressions:
        relpath = suppression.file.as_posix()
        for entry in allowlist:
            if entry.file_glob is not None and not fnmatch.fnmatch(relpath, entry.file_glob):
                continue
            if entry.line is not None and entry.line != suppression.line_no:
                continue
            if entry.directive_id is not None and entry.directive_id != suppression.directive_id:
                continue
            if entry.rule_code is not None and entry.rule_code not in suppression.rule_codes:
                continue

            if entry.re_review_by is not None and entry.re_review_by < today:
                # Expired allowlist entry: does NOT suppress the finding.
                continue

            suppression.is_allowlisted = True
            suppression.allowlist_reason = entry.reason
            break
