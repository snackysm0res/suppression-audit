from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from suppression_audit.blame import annotate_with_blame, get_repo_root
from suppression_audit.models import Suppression
from tests.conftest import GitRepoHelper

NOW = datetime(2026, 8, 16, tzinfo=timezone.utc)


def _make_config(now: datetime = NOW, stale_days: int = 180):
    from suppression_audit.justification import DEFAULT_JUSTIFICATION_PATTERNS
    from suppression_audit.models import ScanConfig
    from suppression_audit.scanner import DEFAULT_MAX_FILE_SIZE_BYTES

    return ScanConfig(
        paths=[],
        exclude_globs=[],
        use_default_excludes=True,
        max_file_size_bytes=DEFAULT_MAX_FILE_SIZE_BYTES,
        custom_patterns=[],
        disabled_directive_ids=set(),
        justification_patterns=DEFAULT_JUSTIFICATION_PATTERNS,
        min_justification_length=8,
        stale_days=stale_days,
        allowlist=[],
        since_ref=None,
        no_blame=False,
        fail_on_unjustified=False,
        fail_on_stale_days=None,
        output_format="table",
        sort_by="age",
        now=now,
    )


def test_old_suppression_is_flagged_stale(tmp_git_repo: GitRepoHelper) -> None:
    when = NOW - timedelta(days=300)
    tmp_git_repo.write_and_commit("f.py", "x = 1  # nosec\n", when=when)

    suppression = Suppression(
        file=tmp_git_repo.root / "f.py",
        line_no=1,
        directive_id="python-nosec",
        directive_label="# nosec",
    )
    config = _make_config()
    annotate_with_blame([suppression], config)

    assert suppression.is_stale is True
    assert suppression.age_days is not None and suppression.age_days >= 299
    assert suppression.author == "Test Author"
    assert suppression.commit_hash is not None
    assert suppression.blame_error is None


def test_recent_suppression_is_not_stale(tmp_git_repo: GitRepoHelper) -> None:
    when = NOW - timedelta(days=10)
    tmp_git_repo.write_and_commit("f.py", "x = 1  # nosec\n", when=when)

    suppression = Suppression(
        file=tmp_git_repo.root / "f.py",
        line_no=1,
        directive_id="python-nosec",
        directive_label="# nosec",
    )
    annotate_with_blame([suppression], _make_config())

    assert suppression.is_stale is False
    assert suppression.age_days == 10


def test_uncommitted_line_is_not_stale(tmp_git_repo: GitRepoHelper) -> None:
    when = NOW - timedelta(days=300)
    tmp_git_repo.write_and_commit("f.py", "x = 1\n", when=when)
    tmp_git_repo.modify_uncommitted("f.py", "x = 1  # nosec\n")

    suppression = Suppression(
        file=tmp_git_repo.root / "f.py",
        line_no=1,
        directive_id="python-nosec",
        directive_label="# nosec",
    )
    annotate_with_blame([suppression], _make_config())

    assert suppression.is_uncommitted is True
    assert suppression.is_stale is False
    assert suppression.age_days is None


def test_not_a_git_repo_sets_blame_error(tmp_path: Path) -> None:
    (tmp_path / "f.py").write_text("x = 1  # nosec\n")
    suppression = Suppression(
        file=tmp_path / "f.py",
        line_no=1,
        directive_id="python-nosec",
        directive_label="# nosec",
    )
    assert get_repo_root(tmp_path) is None

    annotate_with_blame([suppression], _make_config())

    assert suppression.blame_error is not None
    assert suppression.commit_hash is None
    assert suppression.is_stale is False


def test_untracked_file_sets_blame_error(tmp_git_repo: GitRepoHelper) -> None:
    tmp_git_repo.write_and_commit("committed.py", "y = 1\n", when=NOW - timedelta(days=1))
    (tmp_git_repo.root / "untracked.py").write_text("x = 1  # nosec\n")

    suppression = Suppression(
        file=tmp_git_repo.root / "untracked.py",
        line_no=1,
        directive_id="python-nosec",
        directive_label="# nosec",
    )
    annotate_with_blame([suppression], _make_config())

    assert suppression.is_untracked_file is True
    assert suppression.blame_error is not None


def test_multiple_lines_from_same_commit_get_correct_metadata(tmp_git_repo: GitRepoHelper) -> None:
    when = NOW - timedelta(days=50)
    content = "\n".join(f"x{i} = {i}  # nosec" for i in range(1, 6)) + "\n"
    tmp_git_repo.write_and_commit("many.py", content, when=when)

    suppressions = [
        Suppression(
            file=tmp_git_repo.root / "many.py",
            line_no=line_no,
            directive_id="python-nosec",
            directive_label="# nosec",
        )
        for line_no in range(1, 6)
    ]
    annotate_with_blame(suppressions, _make_config())

    for s in suppressions:
        assert s.blame_error is None, s.blame_error
        assert s.commit_hash is not None
        assert s.author == "Test Author"
        assert s.age_days == 50


def test_blame_file_called_once_per_distinct_file(tmp_git_repo: GitRepoHelper, monkeypatch) -> None:
    when = NOW - timedelta(days=5)
    content = "a = 1  # nosec\nb = 2  # nosec\nc = 3  # nosec\n"
    tmp_git_repo.write_and_commit("multi.py", content, when=when)

    import suppression_audit.blame as blame_module

    call_count = 0
    original = blame_module.blame_file

    def counting_blame_file(path, repo_root):
        nonlocal call_count
        call_count += 1
        return original(path, repo_root)

    monkeypatch.setattr(blame_module, "blame_file", counting_blame_file)

    suppressions = [
        Suppression(
            file=tmp_git_repo.root / "multi.py",
            line_no=line_no,
            directive_id="python-nosec",
            directive_label="# nosec",
        )
        for line_no in (1, 2, 3)
    ]
    blame_module.annotate_with_blame(suppressions, _make_config())

    assert call_count == 1
