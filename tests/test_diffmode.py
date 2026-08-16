from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from suppression_audit.diffmode import DiffModeError, annotate_new_since, resolve_merge_base
from suppression_audit.justification import DEFAULT_JUSTIFICATION_PATTERNS
from suppression_audit.models import ScanConfig, Suppression
from suppression_audit.scanner import DEFAULT_MAX_FILE_SIZE_BYTES
from tests.conftest import GitRepoHelper

NOW = datetime(2026, 8, 16, tzinfo=timezone.utc)


def _make_config(since_ref: str, paths: list):
    return ScanConfig(
        paths=paths,
        exclude_globs=[],
        use_default_excludes=True,
        max_file_size_bytes=DEFAULT_MAX_FILE_SIZE_BYTES,
        custom_patterns=[],
        disabled_directive_ids=set(),
        justification_patterns=DEFAULT_JUSTIFICATION_PATTERNS,
        min_justification_length=8,
        stale_days=180,
        allowlist=[],
        since_ref=since_ref,
        no_blame=True,
        fail_on_unjustified=False,
        fail_on_stale_days=None,
        output_format="table",
        sort_by="age",
        now=NOW,
    )


def test_new_since_flags_only_newly_added_suppression(tmp_git_repo: GitRepoHelper) -> None:
    tmp_git_repo.write_and_commit(
        "f.py", "a = 1  # nosec\n", when=NOW - timedelta(days=100), message="base"
    )
    base_sha = tmp_git_repo.head_sha()

    tmp_git_repo.write_and_commit(
        "f.py",
        "a = 1  # nosec\nb = 2  # nosec\n",
        when=NOW - timedelta(days=1),
        message="add new suppression",
    )

    pre_existing = Suppression(
        file=tmp_git_repo.root / "f.py", line_no=1, directive_id="python-nosec", directive_label="# nosec"
    )
    new_one = Suppression(
        file=tmp_git_repo.root / "f.py", line_no=2, directive_id="python-nosec", directive_label="# nosec"
    )

    config = _make_config(since_ref=base_sha, paths=[tmp_git_repo.root])
    annotate_new_since([pre_existing, new_one], config)

    assert pre_existing.is_new_since is False
    assert new_one.is_new_since is True


def test_new_since_flags_uncommitted_addition(tmp_git_repo: GitRepoHelper) -> None:
    tmp_git_repo.write_and_commit("f.py", "a = 1\n", when=NOW - timedelta(days=100), message="base")
    base_sha = tmp_git_repo.head_sha()

    tmp_git_repo.modify_uncommitted("f.py", "a = 1\nb = 2  # nosec\n")

    new_one = Suppression(
        file=tmp_git_repo.root / "f.py", line_no=2, directive_id="python-nosec", directive_label="# nosec"
    )
    config = _make_config(since_ref=base_sha, paths=[tmp_git_repo.root])
    annotate_new_since([new_one], config)

    assert new_one.is_new_since is True


def test_new_since_brand_new_file_counts_entirely_new(tmp_git_repo: GitRepoHelper) -> None:
    tmp_git_repo.write_and_commit(
        "base.py", "a = 1\n", when=NOW - timedelta(days=100), message="base"
    )
    base_sha = tmp_git_repo.head_sha()

    tmp_git_repo.write_and_commit(
        "new_file.py", "b = 2  # nosec\n", when=NOW - timedelta(days=1), message="new file"
    )

    suppression = Suppression(
        file=tmp_git_repo.root / "new_file.py",
        line_no=1,
        directive_id="python-nosec",
        directive_label="# nosec",
    )
    config = _make_config(since_ref=base_sha, paths=[tmp_git_repo.root])
    annotate_new_since([suppression], config)

    assert suppression.is_new_since is True


def test_invalid_ref_raises_diff_mode_error(tmp_git_repo: GitRepoHelper) -> None:
    tmp_git_repo.write_and_commit("f.py", "a = 1  # nosec\n", when=NOW - timedelta(days=1))

    suppression = Suppression(
        file=tmp_git_repo.root / "f.py", line_no=1, directive_id="python-nosec", directive_label="# nosec"
    )
    config = _make_config(since_ref="totally-not-a-real-ref", paths=[tmp_git_repo.root])

    with pytest.raises(DiffModeError):
        annotate_new_since([suppression], config)


def test_resolve_merge_base_returns_sha(tmp_git_repo: GitRepoHelper) -> None:
    tmp_git_repo.write_and_commit("f.py", "a = 1\n", when=NOW - timedelta(days=1))
    head = tmp_git_repo.head_sha()
    assert resolve_merge_base(head, tmp_git_repo.root) == head
