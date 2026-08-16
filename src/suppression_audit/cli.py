from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console

from suppression_audit import __version__
from suppression_audit.blame import annotate_with_blame
from suppression_audit.config import (
    ConfigError,
    apply_allowlist,
    build_scan_config,
    find_config_file,
    load_config_file,
    validate_config,
)
from suppression_audit.diffmode import DiffModeError, annotate_new_since
from suppression_audit.patterns import get_active_directive_specs
from suppression_audit.report import (
    build_summary,
    render_summary_block,
    render_table,
    sort_suppressions,
    to_json,
)
from suppression_audit.scanner import scan_paths

EXIT_OK = 0
EXIT_GATE_FAILED = 1
EXIT_USAGE_ERROR = 2


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="suppression-audit",
        description=(
            "Scan a codebase for inline lint/security suppression comments "
            "(# nosec, # noqa, // nolint, // nosemgrep, ...) and audit them for "
            "hygiene using git blame — flagging unjustified or stale suppressions."
        ),
    )
    parser.add_argument("paths", nargs="*", default=None, help="Files/directories to scan (default: .)")

    scan = parser.add_argument_group("scan")
    scan.add_argument("--config", type=Path, default=None, help="Explicit config file path")
    scan.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="Additional exclude glob (repeatable)")
    scan.add_argument("--no-default-excludes", action="store_true", help="Disable built-in default excludes")
    scan.add_argument("--disable-directive", action="append", default=[], metavar="ID", help="Disable a built-in directive id (repeatable)")
    scan.add_argument("--stale-days", type=int, default=None, help="Age threshold (days) for staleness (default 180)")
    scan.add_argument("--min-justification-length", type=int, default=None, help="Free-text justification length floor (default 8)")
    scan.add_argument("--no-blame", action="store_true", help="Skip git blame (detection + justification only)")

    diff = parser.add_argument_group("diff mode")
    diff.add_argument("--since", default=None, metavar="REF", help="Only report suppressions new since REF")

    output = parser.add_argument_group("output")
    output.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    output.add_argument("--sort-by", choices=["age", "file", "directive"], default="age")
    output.add_argument("-q", "--quiet", action="store_true", help="Suppress summary block")
    output.add_argument("-v", "--verbose", action="store_true", help="Per-file scan diagnostics to stderr")

    gating = parser.add_argument_group("gating (for CI)")
    gating.add_argument("--fail-on-unjustified", action="store_true", help="Exit 1 if any non-allowlisted suppression lacks justification")
    gating.add_argument("--fail-on-stale-days", type=int, default=None, metavar="N", help="Exit 1 if any non-allowlisted suppression's age >= N")

    parser.add_argument("--version", action="version", version=f"suppression-audit {__version__}")

    return parser


def determine_exit_code(items: list, config) -> int:
    candidates = [s for s in items if not s.is_allowlisted]

    if config.fail_on_unjustified and any(not s.has_justification for s in candidates):
        return EXIT_GATE_FAILED

    if config.fail_on_stale_days is not None:
        if any((s.age_days or 0) >= config.fail_on_stale_days for s in candidates):
            return EXIT_GATE_FAILED

    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    err_console = Console(stderr=True)
    out_console = Console()

    start_dir = Path(args.paths[0]) if args.paths else Path(".")
    config_path = find_config_file(args.config, start_dir)

    raw_yaml: dict = {}
    if config_path is not None:
        try:
            raw_yaml = load_config_file(config_path)
        except ConfigError as exc:
            err_console.print(f"[red]suppression-audit: {exc}[/red]")
            return EXIT_USAGE_ERROR

        messages = validate_config(raw_yaml)
        errors = [m for m in messages if m.startswith("ERROR:")]
        warnings = [m for m in messages if m.startswith("WARNING:")]
        for warning in warnings:
            err_console.print(f"[yellow]suppression-audit: {warning}[/yellow]")
        if errors:
            for error in errors:
                err_console.print(f"[red]suppression-audit: {error}[/red]")
            return EXIT_USAGE_ERROR

    now = datetime.now(timezone.utc)
    try:
        scan_config = build_scan_config(args, raw_yaml, now)
    except (ValueError, KeyError, TypeError) as exc:
        err_console.print(f"[red]suppression-audit: invalid configuration: {exc}[/red]")
        return EXIT_USAGE_ERROR

    if args.verbose and config_path is not None:
        err_console.print(f"suppression-audit: using config {config_path}")

    missing_paths = [p for p in scan_config.paths if not p.exists()]
    if missing_paths:
        for p in missing_paths:
            err_console.print(f"[red]suppression-audit: path does not exist: {p}[/red]")
        return EXIT_USAGE_ERROR

    specs = get_active_directive_specs(scan_config)

    try:
        items = scan_paths(scan_config, specs)
    except OSError as exc:
        err_console.print(f"[red]suppression-audit: scan failed: {exc}[/red]")
        return EXIT_USAGE_ERROR

    if not scan_config.no_blame:
        annotate_with_blame(items, scan_config)

    if scan_config.since_ref:
        try:
            annotate_new_since(items, scan_config)
        except DiffModeError as exc:
            err_console.print(f"[red]suppression-audit: {exc}[/red]")
            return EXIT_USAGE_ERROR

    apply_allowlist(items, scan_config.allowlist, scan_config.now)

    items = sort_suppressions(items, scan_config.sort_by)
    summary = build_summary(items, since_active=bool(scan_config.since_ref))

    if scan_config.output_format == "json":
        meta = {
            "version": __version__,
            "generated_at": now.isoformat(),
            "since_ref": scan_config.since_ref,
        }
        print(to_json(items, summary, meta))
    else:
        render_table(items, scan_config, out_console)
        if not args.quiet:
            render_summary_block(summary, scan_config, out_console)

    return determine_exit_code(items, scan_config)


if __name__ == "__main__":
    sys.exit(main())
