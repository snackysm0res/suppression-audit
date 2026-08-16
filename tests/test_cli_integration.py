from __future__ import annotations

import json
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

from suppression_audit.cli import main
from tests.conftest import GitRepoHelper
from tests.test_blame import NOW


def test_clean_repo_exits_zero(tmp_path: Path, capsys) -> None:
    (tmp_path / "clean.py").write_text("x = 1\n")
    exit_code = main([str(tmp_path)])
    assert exit_code == 0


def test_fail_on_unjustified_exits_one(tmp_path: Path, capsys) -> None:
    (tmp_path / "risky.py").write_text("x = 1  # nosec\n")
    exit_code = main([str(tmp_path), "--fail-on-unjustified", "--no-blame"])
    assert exit_code == 1


def test_justified_suppression_does_not_fail_gate(tmp_path: Path, capsys) -> None:
    (tmp_path / "risky.py").write_text("x = 1  # nosec B602 - JIRA-1 reviewed by appsec\n")
    exit_code = main([str(tmp_path), "--fail-on-unjustified", "--no-blame"])
    assert exit_code == 0


def test_json_output_is_valid_json(tmp_path: Path, capsys) -> None:
    (tmp_path / "risky.py").write_text("x = 1  # nosec\n")
    exit_code = main([str(tmp_path), "--json", "--no-blame"])
    assert exit_code == 0
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["summary"]["total"] == 1


def test_nonexistent_path_exits_two_not_silently_zero(tmp_path: Path, capsys) -> None:
    missing = tmp_path / "does_not_exist"
    exit_code = main([str(missing)])
    assert exit_code == 2
    assert "does not exist" in capsys.readouterr().err


def test_invalid_config_yaml_exits_two(tmp_path: Path, capsys) -> None:
    (tmp_path / ".suppression-audit.yml").write_text("key: [unbalanced")
    (tmp_path / "f.py").write_text("x = 1\n")
    exit_code = main([str(tmp_path)])
    assert exit_code == 2


def test_since_mode_end_to_end(tmp_git_repo: GitRepoHelper, capsys) -> None:
    tmp_git_repo.write_and_commit(
        "f.py", "a = 1  # nosec\n", when=NOW - timedelta(days=100), message="base"
    )
    base_sha = tmp_git_repo.head_sha()
    tmp_git_repo.write_and_commit(
        "f.py",
        "a = 1  # nosec\nb = 2  # nosec\n",
        when=NOW - timedelta(days=1),
        message="add new",
    )

    exit_code = main(
        [str(tmp_git_repo.root), "--since", base_sha, "--json", "--no-blame"]
    )
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    new_flags = {item["line"]: item["is_new_since"] for item in payload["suppressions"]}
    assert new_flags[1] is False
    assert new_flags[2] is True


def test_entry_point_via_subprocess(tmp_path: Path) -> None:
    (tmp_path / "risky.py").write_text("x = 1  # nosec\n")
    result = subprocess.run(
        [sys.executable, "-m", "suppression_audit", str(tmp_path), "--json", "--no-blame"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload["summary"]["total"] == 1
