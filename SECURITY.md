# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately via GitHub Security Advisories: https://github.com/greegorij/obsidian-web-mcp/security/advisories/new — do not open public issues.

## Automated security gates (security testing framework, since 2026-11-20)

Every change passes automated checks (framework: vault project „Rama testów bezpieczeństwa”):

- **Secrets** — Gitleaks (pattern-based) on commit and on push. Configuration: `.pre-commit-config.yaml`, `.gitleaks.toml` (exception only for values carrying an explicit test marker).
- **Known baseline** — `.bezpieczenstwo/stan-zastany-*.json` lists findings that existed when the gates were introduced (secret fingerprints, vulnerable dependencies, code-pattern findings). A server-side merge gate scans every pull request (secrets, vulnerable dependencies, code patterns) and reports a required-check result; only findings outside the baseline fail it. Blocking merges on that result is being enabled repository by repository. Baseline findings are tracked with deadlines (critical 24 h, high 7 days, medium 30 days).
- **Coding agents** — `AGENTS.md` and `.cursor/rules/bezpieczny-kod.mdc` carry the mandatory secure-coding rules for Codex, Cursor and other agents (canonical copy outside the repo; do not edit here).

Install the hooks with `python3 -m pre_commit install --hook-type pre-commit --hook-type pre-push`. This requires gitleaks to be installed on the system; if the tool is missing, saving is blocked.
