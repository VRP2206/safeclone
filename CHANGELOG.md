# Changelog

## 0.1.0 (2026-12-14)

First public release.

- `safeclone git clone <url>`: clone into a Docker sandbox behind a logging allowlist proxy, optionally run
  commands (`--exec`), write `report.txt` / `report.json` with a PASS / WARN / FAIL / NOT TESTED verdict, and
  copy the pristine pre-run clone only after confirmation (never on FAIL).
- Network evidence: proxy log of every request, packet logger for DNS and proxy-bypass attempts (sinkholed),
  isolated gateway on Docker 27.1+.
- Static scan with `file:line` findings: auto-run hooks (npm scripts, setup.py, editor/devcontainer config,
  git attributes, submodules), known-bad code patterns, obfuscation and hidden Unicode, committed binaries,
  risky dependencies and OSV `MAL-` advisories.
- Safe copy-out: rejects case/Unicode collisions, writes through symlinks, Windows-reserved names; strips git
  hooks and rewrites `.git/config`. Warns when Windows refuses to create symlinks.
- Claude Code integration: `/safeclone` skill, `safeclone-runner` agent limited to the `sandbox_exec` /
  `sandbox_read` MCP tools, `safeclone setup-claude`, step-by-step `safeclone session` commands.
- Tested on Linux and on Windows 11 with Docker Desktop.
