from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from suppression_audit.blame import get_repo_root, run_git
from suppression_audit.models import ScanConfig, Suppression


class DiffModeError(Exception):
    pass


@dataclass
class DiffRange:
    start: int
    length: int

    def contains(self, line_no: int) -> bool:
        return self.start <= line_no < self.start + self.length


_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_PLUS_HEADER_RE = re.compile(r"^\+\+\+ (?:b/(?P<path>.+)|/dev/null)$")


def resolve_merge_base(base_ref: str, repo_root: Path) -> str:
    try:
        result = run_git(["merge-base", base_ref, "HEAD"], cwd=repo_root)
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise DiffModeError(f"failed to run git merge-base: {exc}") from exc
    if result.returncode != 0:
        raise DiffModeError(
            f"could not resolve merge-base for {base_ref!r} against HEAD "
            f"(invalid ref, unrelated histories, or a shallow clone missing history — "
            f"in CI use 'fetch-depth: 0'). git said: {result.stderr.strip()}"
        )
    return result.stdout.strip()


def get_changed_line_ranges(
    merge_base: str, paths: list[Path], repo_root: Path
) -> dict[Path, list[DiffRange]]:
    relpaths = []
    for path in paths:
        path = path.resolve()
        try:
            relpaths.append(path.relative_to(repo_root).as_posix())
        except ValueError:
            continue

    args = ["diff", "--no-renames", "--unified=0", merge_base, "--"]
    args += relpaths if relpaths else ["."]

    try:
        result = run_git(args, cwd=repo_root)
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise DiffModeError(f"failed to run git diff: {exc}") from exc
    if result.returncode != 0:
        raise DiffModeError(f"git diff failed: {result.stderr.strip()}")

    ranges: dict[Path, list[DiffRange]] = {}
    current_file: Path | None = None

    for line in result.stdout.split("\n"):
        plus_match = _PLUS_HEADER_RE.match(line)
        if plus_match:
            path_str = plus_match.group("path")
            current_file = (repo_root / path_str).resolve() if path_str else None
            continue

        hunk_match = _HUNK_RE.match(line)
        if hunk_match and current_file is not None:
            start = int(hunk_match.group(1))
            length = int(hunk_match.group(2)) if hunk_match.group(2) is not None else 1
            if length == 0:
                # A pure deletion hunk (no added lines) — nothing new to flag.
                continue
            ranges.setdefault(current_file, []).append(DiffRange(start=start, length=length))

    return ranges


def file_existed_at_ref(relpath: str, ref: str, repo_root: Path) -> bool:
    try:
        result = run_git(["cat-file", "-e", f"{ref}:{relpath}"], cwd=repo_root)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def annotate_new_since(suppressions: list[Suppression], config: ScanConfig) -> None:
    if config.since_ref is None or not suppressions:
        return

    repo_roots: dict[Path, Path | None] = {}
    merge_bases: dict[Path, str] = {}
    ranges_by_repo: dict[Path, dict[Path, list[DiffRange]]] = {}
    existed_cache: dict[tuple[Path, str], bool] = {}

    for suppression in suppressions:
        file_path = suppression.file.resolve()
        parent = file_path.parent

        if parent not in repo_roots:
            repo_roots[parent] = get_repo_root(parent)
        repo_root = repo_roots[parent]

        if repo_root is None:
            raise DiffModeError(
                "--since requires running inside a git repository (or git not installed)"
            )

        if repo_root not in merge_bases:
            merge_bases[repo_root] = resolve_merge_base(config.since_ref, repo_root)
        merge_base = merge_bases[repo_root]

        if repo_root not in ranges_by_repo:
            ranges_by_repo[repo_root] = get_changed_line_ranges(
                merge_base, config.paths, repo_root
            )
        file_ranges = ranges_by_repo[repo_root].get(file_path, [])

        relpath = file_path.relative_to(repo_root).as_posix()
        cache_key = (repo_root, relpath)
        if cache_key not in existed_cache:
            existed_cache[cache_key] = file_existed_at_ref(relpath, merge_base, repo_root)
        existed_at_base = existed_cache[cache_key]

        if not existed_at_base:
            suppression.is_new_since = True
        else:
            suppression.is_new_since = any(
                r.contains(suppression.line_no) for r in file_ranges
            )
