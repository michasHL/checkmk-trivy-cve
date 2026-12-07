# Contributing

Thank you for your interest in contributing to this Checkmk Extension Package (MKP)!

## Code of Conduct

All contributors and maintainers are expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Checkmk API Compatibility Guidelines

This package targets **Checkmk 2.4.0+** and **2.5.0+**. All code contributions must use only the modern, supported Checkmk plugin APIs:

- **Agent sections & check plugins:** `cmk.agent_based.v2` (`cmk_addons_plugins/<pkg>/agent_based/`)
- **Setup rulesets & form specs:** `cmk.rulesets.v1` (`cmk_addons_plugins/<pkg>/rulesets/`)
- **Metrics, graphs & perfometers:** `cmk.graphing.v1` (`cmk_addons_plugins/<pkg>/graphing/`)
- **Special agents & active checks:** `cmk.server_side_calls.v1` (`cmk_addons_plugins/<pkg>/server_side_calls/` + `libexec/`)

Please **do not** use deprecated APIs (`cmk.base.plugins.agent_based.agent_based_api.v1`, `cmk.gui.plugins.wato`, `cmk.gui.plugins.metrics`) or private Checkmk internals (`cmk.base.*`, `cmk.gui.*`, `cmk.utils.*`).

### Agent Plugin Guidelines
- Shell agent plugins (`agents/plugins/mk_*`) must be POSIX `#!/bin/sh` compatible and pass `shellcheck` with no warnings.
- Python agent plugins must use only the Python 3 standard library.
- Never emit credentials, API tokens, or private keys in agent output.

## Development Setup & Local Verification

No running Checkmk instance is required to run the unit tests locally (tests use the lightweight `cmk.agent_based.v2` shim):

```bash
# Run unit tests (pytest or stdlib unittest)
pytest -v
# or
python3 -m unittest discover -s tests -p 'test_*.py' -v

# Lint Python code
ruff check .
ruff format --check .

# Lint shell agent plugins (if present)
shellcheck agents/plugins/mk_*

# Build and verify deterministic .mkp archive
python3 build_mkp.py --source-dir . --out-dir dist .
```

When testing on a live Checkmk 2.4+ / 2.5+ site:

```bash
mkp inspect dist/<package>-<version>.mkp
mkp add dist/<package>-<version>.mkp
mkp enable <package> <version>
cmk -IIv <test-host>
cmk -nv <test-host>
```

## Testing Release Candidates

Pull request builds upload the deterministic `.mkp` as a short-lived Actions
artifact. Maintainers can give a named tester that artifact without creating a
public tag or prerelease. This is the default path for external testing.

GitHub Releases are created only from version tags after the normal CI checks
pass. The release job uses the `release` environment, and repository
administrators must configure that environment with a maintainer reviewer.
Version tags (`v*`) should be protected by a repository ruleset, with only the
approved release identity allowed to create, update, or delete them. Do not
publish a prerelease from a pull request branch.

## AI-Assisted Contributions

AI coding tools and agents are welcome when used responsibly, provided you follow these rules:

- **Human accountability:** You are 100% responsible for every line in your pull request. You must personally review, test, and be able to explain all submitted code in your own words.
- **No blind submissions:** Unreviewed agent output, drive-by multi-file refactors, or weakened tests designed solely to make CI pass will be closed.
- **Disclosure:** Disclose substantial AI assistance (such as generated functions, debugging, or drafted PRs) using the checkbox in the pull request template. Minor IDE autocomplete does not require disclosure.
- **Agent instructions:** Coding agents working in this repository should read [AGENTS.md](AGENTS.md) before making changes.

## Pull Request Checklist

Before opening a pull request:
1. Fork the repository and create a feature or bugfix branch from `main`.
2. Add or update unit tests in `tests/` covering your change (including edge cases and malformed input).
3. Ensure `ruff`, `shellcheck` (if applicable), and all unit tests pass.
4. Update `README.md` if you added or changed services, rulesets, metrics, or agent configuration options.
5. Add an entry under `[Unreleased]` in `CHANGELOG.md` for user-visible changes.
6. Confirm that no real hostnames, IP addresses, or secrets appear in code, tests, or documentation.

## License

By contributing to this repository, you agree that your contributions will be licensed under the **GNU General Public License v2.0** (see [LICENSE](LICENSE)). Include the standard header on new source files:

```python
#!/usr/bin/env python3
# Copyright (C) <year> <Author> - License: GNU General Public License v2
```
