from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import pytest


def _git(args: list[str], cwd: Path, env: dict[str, str] | None = None) -> None:
    result = subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert result.returncode == 0, f"git {args} failed: {result.stderr}"


@dataclass
class GitRepoHelper:
    root: Path

    def write_and_commit(self, relpath: str, content: str, when: datetime, message: str = "test") -> None:
        target = self.root / relpath
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

        _git(["add", relpath], cwd=self.root)

        iso = when.isoformat()
        env = {
            "GIT_AUTHOR_DATE": iso,
            "GIT_COMMITTER_DATE": iso,
            "GIT_AUTHOR_NAME": "Test Author",
            "GIT_AUTHOR_EMAIL": "test-author@example.com",
            "GIT_COMMITTER_NAME": "Test Author",
            "GIT_COMMITTER_EMAIL": "test-author@example.com",
        }
        env = {**os.environ, **env}
        _git(["commit", "-m", message], cwd=self.root, env=env)

    def modify_uncommitted(self, relpath: str, content: str) -> None:
        target = self.root / relpath
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    def head_sha(self) -> str:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=self.root, capture_output=True, text=True, check=True
        )
        return result.stdout.strip()


@pytest.fixture
def tmp_git_repo(tmp_path: Path) -> GitRepoHelper:
    _git(["init", "-q"], cwd=tmp_path)
    _git(["config", "--local", "user.name", "Test Author"], cwd=tmp_path)
    _git(["config", "--local", "user.email", "test-author@example.com"], cwd=tmp_path)
    _git(["config", "--local", "commit.gpgsign", "false"], cwd=tmp_path)
    return GitRepoHelper(root=tmp_path)
