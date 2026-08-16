# suppression-audit

A cross-language scanner and git-blame-based hygiene auditor for inline lint/security suppression comments — `# nosec`, `# noqa`, `// nolint`, `// nosemgrep`, `// eslint-disable`, `// NOSONAR`, and more.

## Why

Codebases accumulate suppression comments over time. Individually each one is a reasonable call — a false positive, an accepted risk, a temporary workaround. Collectively, with no visibility into who added them, why, or how long ago, they become an unmanaged pile of accepted risk. Some linters (`gosec`, `semgrep`) have partial, single-tool support for requiring a justification. Nothing combines cross-language detection with git-blame-based age tracking and justification enforcement in one place — that's the gap this tool fills.

`suppression-audit` scans your codebase for these directives, uses `git blame` to find who added each one and how old it is, and flags the ones that have no justification text or have gone stale. It can gate CI on either condition, and a `--since` mode lets it act as a PR check that only flags *newly introduced* suppressions instead of dumping your entire legacy backlog on every pull request.

## Design principles

- **Offline by design.** This tool runs over your source code, some of it possibly private or sensitive. It never makes a network call, never phones home, never sends telemetry. You can verify this yourself — there is no networking code anywhere in this package.
- **Minimal dependencies.** Only `rich` (output formatting) and `PyYAML` (config parsing) are runtime dependencies. No CLI framework, no schema-validation library, no plugin-loading machinery that executes third-party code. Security engineers are going to `pip install` this and point it at private code — the dependency tree should be small enough to actually read.

## Install

```bash
pip install suppression-audit
```

Or for local development:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Quickstart

```bash
suppression-audit .
```

```
┏━━━━━━━━━━━━┳━━━━━┳━━━━━━━━━━━━━━━┳━━━━━━┳━━━━━━━━━━━┳━━━━━━┳━━━━━━━━┓
┃ File       ┃ Line┃ Directive     ┃ Codes┃ Justified ┃ Age  ┃ Author ┃
┡━━━━━━━━━━━━╇━━━━━╇━━━━━━━━━━━━━━━╇━━━━━━╇━━━━━━━━━━━╇━━━━━━╇━━━━━━━━┩
│ api/db.py  │ 42  │ python-nosec  │ B608 │ no        │ 214d │ alice  │
│ web/app.js │ 108 │ eslint-...    │ ...  │ no        │ 12d  │ bob    │
└────────────┴─────┴───────────────┴──────┴───────────┴──────┴────────┘

Total suppressions: 2
Unjustified: 2 (100%)
Stale (>= 180d): 1
Oldest: api/db.py:42 (214d, alice)
```

## Supported directives

| Directive ID | Language | Matches |
| --- | --- | --- |
| `python-nosec` | Python | `# nosec`, `# nosec B602` |
| `python-noqa` | Python | `# noqa`, `# noqa: E731` |
| `python-pylint-disable` | Python | `# pylint: disable=unused-import` |
| `python-type-ignore` | Python | `# type: ignore`, `# type: ignore[no-any-return]` |
| `eslint-disable-next-line` | JS/TS | `// eslint-disable-next-line no-eval` |
| `eslint-disable-line` | JS/TS | `// eslint-disable-line no-unused-vars` |
| `eslint-disable-block` | JS/TS | `/* eslint-disable no-console */` |
| `go-nolint` | Go | `//nolint:gosec` |
| `semgrep-nosemgrep` | any | `# nosemgrep: rule-id`, `// nosemgrep` |
| `generic-nosonar` | any | `// NOSONAR`, `# NOSONAR` |

Add your own via `custom_patterns` in the config file (see below).

## Configuration

`suppression-audit` looks for `.suppression-audit.yml` in the scanned directory (or the git repo root). Example:

```yaml
version: 1

exclude:
  - "**/vendor/**"
  - "**/node_modules/**"
  - "**/*.min.js"

stale_days: 180
min_justification_length: 8

justification_patterns:
  - '\b[A-Z][A-Z0-9]+-\d+\b'   # e.g. JIRA-123, SEC-4521
  - '#\d+\b'                    # e.g. GitHub issue reference

disabled_directives:
  - generic-nosonar

custom_patterns:
  - id: custom-vendor-ignore
    language: any
    pattern: '#\s*vendor-ignore\b(?::\s*(?P<codes>[\w,]+))?'
    description: Internal vendor tooling suppression

allowlist:
  - file: src/legacy/parser.py
    line: 42
    directive_id: python-nosec
    reason: "Reviewed by security team 2025-01-10, tracked in SEC-4521"
    re_review_by: "2026-06-01"
```

An allowlist entry with a `re_review_by` date in the past stops suppressing the finding — allowlisting is time-bounded, not a permanent silence.

## PR mode (`--since`)

```bash
suppression-audit --since origin/main --fail-on-unjustified
```

Only suppressions introduced since the given ref are reported, so reviewers see what's new in a PR instead of the entire legacy backlog. Under the hood this resolves the merge-base between the ref and `HEAD`, then diffs against the working tree.

**Important:** if you run this in CI, use `fetch-depth: 0` when checking out. Shallow clones don't have the history needed for `git blame` or the merge-base diff, and will fail with a clear error rather than silently giving wrong answers.

## CI gating example (GitHub Actions)

```yaml
name: Suppression Audit
on: [pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0   # required: shallow clones break git blame + --since diffing
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install suppression-audit
      - run: >
          suppression-audit --since origin/${{ github.base_ref }}
          --fail-on-unjustified --fail-on-stale-days 180
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean — no configured gate was breached |
| `1` | A configured gate was breached (`--fail-on-unjustified` or `--fail-on-stale-days`) |
| `2` | Usage, config, or git error (bad `--since` ref, invalid YAML, etc.) |

## CLI reference

```
suppression-audit [PATHS...] [options]

scan:
  --config PATH                  Explicit config file (default: auto-discover .suppression-audit.yml)
  --exclude GLOB                 Additional exclude glob (repeatable)
  --no-default-excludes          Disable built-in default excludes (node_modules/, vendor/, ...)
  --disable-directive ID         Disable a built-in directive id (repeatable)
  --stale-days N                 Age threshold in days for staleness (default 180)
  --min-justification-length N   Free-text justification length floor (default 8)
  --no-blame                     Skip git blame entirely (detection + justification only)

diff mode:
  --since REF                    Only report suppressions new since REF

output:
  --json                         Emit machine-readable JSON
  --sort-by {age,file,directive} Default: age
  -q, --quiet                    Suppress summary block
  -v, --verbose                  Per-file scan diagnostics to stderr

gating:
  --fail-on-unjustified          Exit 1 if any non-allowlisted suppression lacks justification
  --fail-on-stale-days N         Exit 1 if any non-allowlisted suppression's age >= N
```

## Limitations

These are deliberate v1 tradeoffs, not oversights:

- **Detection is regex/line-based, not AST-aware.** A directive token inside a string literal or docstring will be misdetected as a real suppression. This keeps the tool dependency-free and portable across languages instead of requiring a parser per language.
- **Only same-line justification text is read.** A justification comment on the line *before* a suppression isn't picked up.
- **Block-disable regions aren't fully modeled.** For `/* eslint-disable */ ... /* eslint-enable */`, only the directive line itself is flagged — not every line the block silently covers.
- **No auto-fix.** This tool never modifies the codebase it scans.
- **No GitHub API calls.** CI integration is exit-code gating and `--json` output only — no PR-comment-posting bot, keeping "no network I/O" true without exception.
- **Renames are treated as delete+add** in `--since` mode (`--no-renames` is used deliberately to keep diff parsing simple).
- **No plugin system.** Custom detectors are declarative regex in YAML only — this tool never executes third-party plugin code.
- Linux-only CI matrix for now; the code uses `pathlib` throughout, so Windows support is a plausible fast-follow rather than a rewrite.

## Contributing

Issues and PRs welcome. Run the test suite with:

```bash
pip install -e ".[dev]"
pytest -q
```

## License

MIT — see [LICENSE](LICENSE).
