from __future__ import annotations

import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from suppression_audit.models import ScanConfig, Suppression

UNCOMMITTED_SHA = "0000000000000000000000000000000000000000"

_HEADER_RE = re.compile(r"^([0-9a-f]{40}) (\d+) (\d+)(?: (\d+))?$")
_GIT_TIMEOUT_SECONDS = 30


@dataclass
class CommitMeta:
    sha: str
    author: str
    author_email: str
    author_date: datetime


def run_git(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=_GIT_TIMEOUT_SECONDS,
        check=False,
        shell=False,
    )


def get_repo_root(start_path: Path) -> Path | None:
    cwd = start_path if start_path.is_dir() else start_path.parent
    try:
        result = run_git(["rev-parse", "--show-toplevel"], cwd=cwd)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return Path(result.stdout.strip())


def is_file_tracked(relpath: str, repo_root: Path) -> bool:
    try:
        result = run_git(["ls-files", "--error-unmatch", "--", relpath], cwd=repo_root)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def _parse_porcelain(output: str) -> dict[int, CommitMeta | None]:
    lines = output.split("\n")
    commits: dict[str, CommitMeta] = {}
    result: dict[int, CommitMeta | None] = {}

    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        header_match = _HEADER_RE.match(line)
        if not header_match:
            i += 1
            continue

        sha = header_match.group(1)
        final_line_no = int(header_match.group(3))
        i += 1

        pending: dict[str, str] = {}
        while i < n and not lines[i].startswith("\t"):
            field_line = lines[i]
            if " " in field_line:
                key, _, value = field_line.partition(" ")
                pending[key] = value
            i += 1

        if i < n:
            i += 1  # consume the tab-prefixed content line

        if pending:
            try:
                author_time = int(pending.get("author-time", ""))
            except ValueError:
                author_time = None
            if author_time is not None:
                meta = CommitMeta(
                    sha=sha,
                    author=pending.get("author", "unknown"),
                    author_email=pending.get("author-mail", "").strip("<>"),
                    author_date=datetime.fromtimestamp(author_time, tz=timezone.utc),
                )
                commits[sha] = meta

        result[final_line_no] = commits.get(sha)

    return result


def blame_file(path: Path, repo_root: Path) -> dict[int, CommitMeta | None]:
    relpath = path.resolve().relative_to(repo_root).as_posix()
    try:
        result = run_git(["blame", "--porcelain", "--", relpath], cwd=repo_root)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return {}
    if result.returncode != 0:
        return {}
    return _parse_porcelain(result.stdout)


def compute_age_days(author_date: datetime, now: datetime) -> int:
    delta = now - author_date
    return max(delta.days, 0)


def annotate_with_blame(suppressions: list[Suppression], config: ScanConfig) -> None:
    if not suppressions:
        return

    repo_roots: dict[Path, Path | None] = {}
    blame_cache: dict[Path, dict[int, CommitMeta | None]] = {}
    warned_no_repo = False

    for suppression in suppressions:
        file_path = suppression.file.resolve()
        parent = file_path.parent

        if parent not in repo_roots:
            repo_roots[parent] = get_repo_root(parent)
        repo_root = repo_roots[parent]

        if repo_root is None:
            suppression.blame_error = "not inside a git repository (or git not installed)"
            if not warned_no_repo:
                print(
                    "suppression-audit: warning: not inside a git repository "
                    "(or git not installed) — staleness/author info unavailable",
                    file=sys.stderr,
                )
                warned_no_repo = True
            continue

        relpath = file_path.relative_to(repo_root).as_posix()
        if not is_file_tracked(relpath, repo_root):
            suppression.is_untracked_file = True
            suppression.blame_error = "file is not tracked by git"
            continue

        if file_path not in blame_cache:
            blame_cache[file_path] = blame_file(file_path, repo_root)
        line_meta = blame_cache[file_path]

        meta = line_meta.get(suppression.line_no)
        if meta is None:
            suppression.blame_error = "git blame produced no metadata for this line"
            continue

        if meta.sha == UNCOMMITTED_SHA:
            suppression.is_uncommitted = True
            continue

        suppression.commit_hash = meta.sha
        suppression.author = meta.author
        suppression.author_email = meta.author_email
        suppression.author_date = meta.author_date
        suppression.age_days = compute_age_days(meta.author_date, config.now)
        suppression.is_stale = suppression.age_days >= config.stale_days
