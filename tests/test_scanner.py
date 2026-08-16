from __future__ import annotations

import shutil
from datetime import datetime, timezone
from pathlib import Path

from suppression_audit.justification import DEFAULT_JUSTIFICATION_PATTERNS
from suppression_audit.models import ScanConfig
from suppression_audit.patterns import DEFAULT_PATTERNS, get_active_directive_specs
from suppression_audit.scanner import DEFAULT_MAX_FILE_SIZE_BYTES, scan_paths

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _make_config(paths: list[Path], **overrides) -> ScanConfig:
    defaults = dict(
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
        since_ref=None,
        no_blame=True,
        fail_on_unjustified=False,
        fail_on_stale_days=None,
        output_format="table",
        sort_by="age",
        now=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    defaults.update(overrides)
    return ScanConfig(**defaults)


def test_scan_python_fixture_counts() -> None:
    config = _make_config([FIXTURES_DIR / "python_sample.py"])
    items = scan_paths(config, DEFAULT_PATTERNS)
    assert len(items) == 6
    justified = [i for i in items if i.has_justification]
    assert len(justified) == 1
    assert justified[0].directive_id == "python-nosec"
    assert justified[0].line_no == 5


def test_scan_js_fixture_counts() -> None:
    config = _make_config([FIXTURES_DIR / "js_sample.js"])
    items = scan_paths(config, DEFAULT_PATTERNS)
    assert len(items) == 3
    assert all(not i.has_justification for i in items)
    assert {i.directive_id for i in items} == {
        "eslint-disable-next-line",
        "eslint-disable-line",
        "eslint-disable-block",
    }


def test_scan_ts_fixture_scoped_rule_name() -> None:
    config = _make_config([FIXTURES_DIR / "ts_sample.ts"])
    items = scan_paths(config, DEFAULT_PATTERNS)
    assert len(items) == 1
    assert items[0].rule_codes == ["@typescript-eslint/no-explicit-any"]


def test_scan_go_fixture_counts() -> None:
    config = _make_config([FIXTURES_DIR / "go_sample.go"])
    items = scan_paths(config, DEFAULT_PATTERNS)
    assert len(items) == 1
    assert items[0].directive_id == "go-nolint"
    assert items[0].rule_codes == ["gosec"]


def test_scan_generic_fixture_counts() -> None:
    config = _make_config([FIXTURES_DIR / "generic_sample.txt"])
    items = scan_paths(config, DEFAULT_PATTERNS)
    assert len(items) == 2
    assert {i.directive_id for i in items} == {"semgrep-nosemgrep", "generic-nosonar"}


def test_scan_whole_fixtures_dir() -> None:
    config = _make_config([FIXTURES_DIR])
    items = scan_paths(config, DEFAULT_PATTERNS)
    assert len(items) == 6 + 3 + 1 + 1 + 2


def test_default_excludes_prune_node_modules(tmp_path: Path) -> None:
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.js").write_text("// eslint-disable-line no-unused-vars\n")
    (tmp_path / "real.js").write_text("// eslint-disable-line no-unused-vars\n")

    config = _make_config([tmp_path])
    items = scan_paths(config, DEFAULT_PATTERNS)
    assert len(items) == 1
    assert items[0].file.name == "real.js"


def test_custom_exclude_glob(tmp_path: Path) -> None:
    (tmp_path / "legacy").mkdir()
    (tmp_path / "legacy" / "old.py").write_text("x = 1  # nosec\n")
    (tmp_path / "new.py").write_text("x = 1  # nosec\n")

    config = _make_config([tmp_path], exclude_globs=["legacy/*"])
    items = scan_paths(config, DEFAULT_PATTERNS)
    assert len(items) == 1
    assert items[0].file.name == "new.py"


def test_binary_file_is_skipped(tmp_path: Path) -> None:
    binary_path = tmp_path / "data.bin"
    binary_path.write_bytes(b"\x00\x01# nosec\x00")

    config = _make_config([tmp_path])
    items = scan_paths(config, DEFAULT_PATTERNS)
    assert items == []


def test_oversized_file_is_skipped(tmp_path: Path) -> None:
    big_file = tmp_path / "big.py"
    big_file.write_text("x = 1  # nosec\n")

    config = _make_config([tmp_path], max_file_size_bytes=1)
    items = scan_paths(config, DEFAULT_PATTERNS)
    assert items == []


def test_disabled_directive_id_removed_from_active_specs() -> None:
    config = _make_config([FIXTURES_DIR], disabled_directive_ids={"python-nosec"})
    specs = get_active_directive_specs(config)
    assert "python-nosec" not in {s.id for s in specs}


def test_scan_single_file_path(tmp_path: Path) -> None:
    shutil.copy(FIXTURES_DIR / "python_sample.py", tmp_path / "copy.py")
    config = _make_config([tmp_path / "copy.py"])
    items = scan_paths(config, DEFAULT_PATTERNS)
    assert len(items) == 6
