# Project Instructions

Canonical instructions for AI coding agents working in this repository. Claude Code reads this file directly as project memory. Other agents (Cursor, Codex, etc.) reach it via the one-line `AGENTS.md` pointer.

## This repository
Read-only Model Context Protocol server exposing a personal Microsoft account's OneDrive to Claude. Runs in two modes: stdio (Claude Desktop / Claude Code) and Streamable HTTP behind a single-user OAuth 2.1 gateway (claude.ai web and mobile, exposed via Tailscale Funnel).
See `README.md` for setup, layout, and usage.

## Internal architecture

[`docs/architecture.mmd`](docs/architecture.mmd) is a hand-authored Mermaid diagram of this repo's own internal structure (entrypoint dispatch, Graph auth, the stdio/HTTP transports, the OAuth gateway, external dependencies). Update it in the same PR as any material structural change (a tool added/removed, a transport reworked, a module split or renamed) — same anti-staleness contract as this repo's own `.fleet.toml` `description` field. It is hand-authored, not generated.

## Verification gate

```powershell
$env:PYTHONPATH = "src"; & .\.venv\Scripts\python.exe scripts\run_ratchets.py --tests .\.venv\Scripts\python.exe -m pytest -q
```

Runs the tests, then the security ratchet (`.fleet.toml` `[security_ratchet]`, baseline `.ratchets/security.json`, kept empty; `docs/security-ratchet.md`). The ratchet needs `ruff` in `.venv` and `semgrep`, `pip-audit` and `gitleaks` on `PATH`, plus network.
