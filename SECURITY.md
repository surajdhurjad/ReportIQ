# Security Policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Please **do not open a public issue** for security problems.
Use GitHub's private reporting: **Security tab, then "Report a vulnerability"**.
Include the affected version, a minimal report file that reproduces the problem, and the impact you see.
You will get an acknowledgement within 7 days.

## Scope

ReportIQ reads a YAML file and writes HTML / DOCX / PDF files. In scope: path traversal, arbitrary file read or write,
injection into generated reports, resource exhaustion from crafted input, and unsafe handling of sensitive data.
See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for what is protected and how.

## Handling client data

Pentest reports contain sensitive findings. Never commit real reports to a public repository.
`/output` and `/reports` are git-ignored, and generated files are written with owner-only permissions (0600).
