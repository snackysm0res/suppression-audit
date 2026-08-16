from __future__ import annotations

import fnmatch
import os
import re
from collections.abc import Iterator
from pathlib import Path

from suppression_audit.justification import detect_justification
from suppression_audit.models import DirectiveSpec, ScanConfig, Suppression

DEFAULT_EXCLUDE_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        "vendor",
        ".venv",
        "venv",
        "env",
        "dist",
        "build",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".tox",
        "target",
        ".idea",
        ".eggs",
        ".ruff_cache",
    }
)

DEFAULT_MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024  # 5 MiB

_CODE_SPLIT_RE = re.compile(r"[,\s]+")


def _relpath_posix(path: Path, root: Path) -> str:
    try:
        rel = path.relative_to(root)
    except ValueError:
        rel = path
    return rel.as_posix()


def _matches_any_glob(relpath: str, globs: list[str]) -> bool:
    return any(fnmatch.fnmatch(relpath, pattern) for pattern in globs)


def iter_target_files(config: ScanConfig) -> Iterator[Path]:
    for root_path in config.paths:
        root_path = root_path.resolve()

        if root_path.is_file():
            yield root_path
            continue

        for dirpath, dirnames, filenames in os.walk(root_path, topdown=True):
            current_dir = Path(dirpath)

            pruned = []
            for dirname in dirnames:
                if config.use_default_excludes and dirname in DEFAULT_EXCLUDE_DIR_NAMES:
                    continue
                candidate = current_dir / dirname
                relpath = _relpath_posix(candidate, root_path)
                if _matches_any_glob(relpath, config.exclude_globs):
                    continue
                pruned.append(dirname)
            dirnames[:] = pruned

            for filename in filenames:
                file_path = current_dir / filename
                relpath = _relpath_posix(file_path, root_path)
                if _matches_any_glob(relpath, config.exclude_globs):
                    continue
                yield file_path


def _looks_binary(path: Path, sniff_bytes: int = 1024) -> bool:
    try:
        with path.open("rb") as f:
            chunk = f.read(sniff_bytes)
    except OSError:
        return True
    return b"\x00" in chunk


def scan_file(path: Path, specs: list[DirectiveSpec], config: ScanConfig) -> list[Suppression]:
    try:
        if path.stat().st_size > config.max_file_size_bytes:
            return []
    except OSError:
        return []

    if _looks_binary(path):
        return []

    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []

    findings: list[Suppression] = []

    for line_no, line in enumerate(lines, start=1):
        for spec in specs:
            match = spec.pattern.search(line)
            if not match:
                continue

            codes_raw = match.group("codes") or "" if "codes" in spec.pattern.groupindex else ""
            rule_codes = [c for c in _CODE_SPLIT_RE.split(codes_raw.strip()) if c]

            trailing_comment = line[match.end() :].strip()

            has_justification, justification_reason = detect_justification(
                trailing_comment,
                config.justification_patterns,
                config.min_justification_length,
            )

            findings.append(
                Suppression(
                    file=path,
                    line_no=line_no,
                    directive_id=spec.id,
                    directive_label=match.group(0).strip(),
                    rule_codes=rule_codes,
                    raw_text=line.rstrip(),
                    trailing_comment=trailing_comment,
                    has_justification=has_justification,
                    justification_reason=justification_reason,
                )
            )

    return findings


def scan_paths(config: ScanConfig, specs: list[DirectiveSpec]) -> list[Suppression]:
    all_findings: list[Suppression] = []
    for file_path in iter_target_files(config):
        all_findings.extend(scan_file(file_path, specs, config))
    return all_findings
