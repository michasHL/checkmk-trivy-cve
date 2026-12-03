# Agent Instructions

This repository contains a community Checkmk Extension Package (`.mkp`) for Checkmk 2.4+ / 2.5+, licensed under **GPLv2**.

## Hard Rules

- **Checkmk APIs only:** Use only supported public Checkmk 2.4+ / 2.5+ APIs:
  - `cmk.agent_based.v2` (`cmk_addons_plugins/<pkg>/agent_based/`)
  - `cmk.rulesets.v1` (`cmk_addons_plugins/<pkg>/rulesets/`)
  - `cmk.graphing.v1` (`cmk_addons_plugins/<pkg>/graphing/`)
  - `cmk.server_side_calls.v1` (`cmk_addons_plugins/<pkg>/server_side_calls/` + `libexec/`)
- **No legacy or private APIs:** Never import `cmk.base.*`, `cmk.gui.*`, `cmk.utils.*`, `agent_based_api.v1`, or `ValueSpec`.
- **Zero-dependency agent plugins:**
  - Shell agent plugins (`agents/plugins/mk_*`) must be POSIX `#!/bin/sh`, use LF line endings, and pass `shellcheck` with 0 warnings.
  - Python agent plugins must use only the Python 3 standard library.
- **No secrets or real infrastructure data:** Never emit credentials, private keys, preshared keys, or API tokens in agent output. Use only sanitized examples (RFC 5737 IPs, generic hostnames) in tests and docs. For special agents, use Checkmk's `Password` / `Secret` APIs.
- **Keep docs & changelog in sync:** Update `README.md` for any new service, metric, ruleset, or config option, and add user-visible changes under `[Unreleased]` in `CHANGELOG.md`.
- **Plain, human-sounding docs:** Apply `.agents/skills/unslop/SKILL.md` (vendored from [cursor/plugins `pstack/skills/unslop`](https://github.com/cursor/plugins/blob/main/pstack/skills/unslop/SKILL.md), MIT License, Copyright (c) 2026 Lauren Tan) when writing or editing `README.md`, release notes, or Checkmk Exchange descriptions.

## Verification Commands

Run all applicable checks before committing or opening a PR:

```bash
# Unit tests
pytest -v

# Python lint & formatting
ruff check .
ruff format --check .

# Shell script lint (if shell agent plugins exist)
shellcheck agents/plugins/mk_*

# Deterministic .mkp build check
python3 build_mkp.py --source-dir . --out-dir dist .
```

## Versioning & Releases

- Follow SemVer (`X.Y.Z`). Keep `manifest.json` `"version"`, `CHANGELOG.md`, and `vX.Y.Z` release tags aligned.
- Never commit built `*.mkp` archives or `dist/` artifacts to git.
