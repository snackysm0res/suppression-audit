from __future__ import annotations

import re

from suppression_audit.models import DirectiveSpec, ScanConfig


def _spec(id_: str, language: str, pattern: str, description: str) -> DirectiveSpec:
    return DirectiveSpec(
        id=id_,
        language=language,
        pattern=re.compile(pattern),
        description=description,
    )


DEFAULT_PATTERNS: list[DirectiveSpec] = [
    _spec(
        "python-nosec",
        "python",
        r"#\s*nosec\b(?:\s+(?P<codes>[A-Z]\d{3}(?:[,\s]+[A-Z]\d{3})*))?",
        "Bandit security suppression",
    ),
    _spec(
        "python-noqa",
        "python",
        r"#\s*noqa\b(?::\s*(?P<codes>[A-Z]\d+(?:[,\s]+[A-Z]\d+)*))?",
        "flake8/pycodestyle suppression",
    ),
    _spec(
        "python-pylint-disable",
        "python",
        r"#\s*pylint:\s*disable=(?P<codes>[\w\-,\s]+)",
        "pylint suppression",
    ),
    _spec(
        "python-type-ignore",
        "python",
        r"#\s*type:\s*ignore(?:\[(?P<codes>[\w,\-]+)\])?",
        "mypy suppression",
    ),
    _spec(
        "eslint-disable-next-line",
        "javascript",
        r"(?://|/\*)\s*eslint-disable-next-line\s*(?P<codes>[\w\-/,\s@]*?)\s*(?:\*/)?$",
        "eslint suppression, following line",
    ),
    _spec(
        "eslint-disable-line",
        "javascript",
        r"//\s*eslint-disable-line\s*(?P<codes>[\w\-/,\s@]*)",
        "eslint suppression, same line",
    ),
    _spec(
        "eslint-disable-block",
        "javascript",
        r"(?://|/\*)\s*eslint-disable(?!-)\s*(?P<codes>[\w\-/,\s@]*?)\s*(?:\*/)?$",
        "eslint block-disable (bare)",
    ),
    _spec(
        "go-nolint",
        "go",
        r"//\s*nolint(?::(?P<codes>[\w\-,]+))?",
        "golangci-lint suppression",
    ),
    _spec(
        "semgrep-nosemgrep",
        "any",
        r"(?://|#)\s*nosemgrep\b(?::\s*(?P<codes>[\w\-.,\s]+))?",
        "semgrep suppression",
    ),
    _spec(
        "generic-nosonar",
        "any",
        r"(?://|#)\s*NOSONAR\b",
        "SonarQube/SonarCloud suppression",
    ),
]


def get_active_directive_specs(config: ScanConfig) -> list[DirectiveSpec]:
    built_ins = [
        spec for spec in DEFAULT_PATTERNS if spec.id not in config.disabled_directive_ids
    ]
    return built_ins + list(config.custom_patterns)
