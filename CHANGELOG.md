# Changelog

## 1.0.0

First release.

- Findings in YAML to HTML, DOCX and PDF reports in a professional standard layout: cover with logo and classification,
  document control (version history, contacts, distribution, disclaimer), table of contents, executive summary,
  scope and methodology, risk rating methodology, summary and detailed findings, remediation roadmap, appendices,
  running header and "Page X of Y" footer
- A published input standard: field specification (`fields.py`), `reportiq -g` guide, `-i` annotated template,
  `--schema` JSON Schema for editors, `docs/FINDINGS-FORMAT.md`, unknown-field detection with suggestions,
  and `reportiq -c` quality advice
- `--demo` runs a built-in sample from anywhere; reports go to `./reports` and are named after the findings file
- CVSS v3.1 base score calculator, validated against FIRST / NVD reference scores
- Flag-based command line: `-s` scan, `-c` check, `-i` init, `--cvss`, with a grouped help menu
- Start-up banner, colour-coded results table in the terminal, `--full`, `--quiet`, `--open`, `--strict`
- Executive summary, severity chart, evidence screenshots, remediation tracker
- CWE / OWASP / MITRE ATT&CK tagging
- Standard installer: `sudo ./install.sh` installs to `/opt/reportiq` and adds `reportiq` to `/usr/local/bin`
- Security hardening: untrusted-input handling (path traversal, YAML aliases, size limits, control and bidi characters),
  strict Content-Security-Policy in reports, credential lint, owner-only output files, terminal-escape sanitising
- CI (tests, Ruff, Bandit, pip-audit, Gitleaks, CodeQL), Dependabot, pre-commit hooks, Docker image
- 136 tests, including security regression tests
