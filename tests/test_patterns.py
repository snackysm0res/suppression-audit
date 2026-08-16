from __future__ import annotations

import pytest

from suppression_audit.patterns import DEFAULT_PATTERNS

_BY_ID = {spec.id: spec for spec in DEFAULT_PATTERNS}


@pytest.mark.parametrize(
    "directive_id,line,expected_codes",
    [
        ("python-nosec", "x = 1  # nosec", []),
        ("python-nosec", "x = 1  # nosec B602", ["B602"]),
        ("python-nosec", "x = 1  # nosec B602, B603", ["B602", "B603"]),
        ("python-noqa", "x = 1  # noqa", []),
        ("python-noqa", "x = 1  # noqa: E731", ["E731"]),
        ("python-pylint-disable", "import foo  # pylint: disable=unused-import", ["unused-import"]),
        ("python-type-ignore", "x = f()  # type: ignore", []),
        ("python-type-ignore", "x = f()  # type: ignore[no-any-return]", ["no-any-return"]),
        ("eslint-disable-next-line", "// eslint-disable-next-line no-eval", ["no-eval"]),
        (
            "eslint-disable-next-line",
            "// eslint-disable-next-line @typescript-eslint/no-explicit-any",
            ["@typescript-eslint/no-explicit-any"],
        ),
        ("eslint-disable-line", "x = 1; // eslint-disable-line no-unused-vars", ["no-unused-vars"]),
        ("eslint-disable-block", "/* eslint-disable no-console */", ["no-console"]),
        ("go-nolint", "foo() //nolint:gosec", ["gosec"]),
        ("go-nolint", "foo() // nolint", []),
        ("semgrep-nosemgrep", "x = 1  # nosemgrep: python.lang.security", ["python.lang.security"]),
        ("semgrep-nosemgrep", "x = 1  // nosemgrep", []),
        ("generic-nosonar", "x = 1  # NOSONAR", []),
        ("generic-nosonar", "x = 1  // NOSONAR", []),
    ],
)
def test_directive_matches(directive_id: str, line: str, expected_codes: list[str]) -> None:
    spec = _BY_ID[directive_id]
    match = spec.pattern.search(line)
    assert match is not None, f"{directive_id} should match: {line!r}"
    if "codes" in spec.pattern.groupindex:
        raw = (match.group("codes") or "").strip()
        codes = [c for c in raw.replace(",", " ").split() if c] if raw else []
        assert codes == expected_codes


def test_eslint_disable_block_does_not_match_next_line_variant() -> None:
    block_spec = _BY_ID["eslint-disable-block"]
    line = "// eslint-disable-next-line no-eval"
    assert block_spec.pattern.search(line) is None


def test_eslint_disable_block_does_not_match_line_variant() -> None:
    block_spec = _BY_ID["eslint-disable-block"]
    line = "x = 1; // eslint-disable-line no-unused-vars"
    assert block_spec.pattern.search(line) is None


def test_only_one_directive_matches_a_real_world_next_line_comment() -> None:
    line = "  // eslint-disable-next-line no-eval"
    matches = [spec.id for spec in DEFAULT_PATTERNS if spec.pattern.search(line)]
    assert matches == ["eslint-disable-next-line"]
