# ReportIQ

[![CI](https://github.com/yourname/ReportIQ/actions/workflows/ci.yml/badge.svg)](https://github.com/yourname/ReportIQ/actions)
[![CodeQL](https://github.com/yourname/ReportIQ/actions/workflows/codeql.yml/badge.svg)](https://github.com/yourname/ReportIQ/security/code-scanning)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Platform](https://img.shields.io/badge/platform-Kali%20%7C%20Debian%20%7C%20Ubuntu-557C94)
![License](https://img.shields.io/badge/license-MIT-green)

**Turn your pentest findings into a structured, professional-looking report report with one command.**

Write findings in a simple YAML file. ReportIQ checks it against a published standard, calculates the CVSS v3.1 scores, shows the results in your terminal, and writes a **structured HTML / DOCX / PDF report**: cover page, document control, table of contents, executive summary, risk methodology, detailed findings with evidence, a remediation roadmap and appendices.

<p align="center">
  <img src="docs/terminal-scan.png" width="80%" alt="ReportIQ running in a terminal">
</p>

## What the report looks like

The same structure in HTML (also the source for PDF) and in Word:

<p align="center"><img src="docs/report-html.png" alt="HTML report: cover, executive summary, finding"></p>
<p align="center"><img src="docs/report-docx.png" alt="Word report: cover, executive summary, finding"></p>

> The sample report in [`examples/`](examples) is fictional and was produced against a self-built lab. Try it without any file: `reportiq --demo`.

### Report structure

| Section | Contents |
|---|---|
| **Cover** | Logo, company, classification, title, client, version, issue date, author, reviewer, testing window |
| **Document Control** | Document details, version history, contacts, distribution list, confidentiality and disclaimer |
| **Table of Contents** | Every section and every finding, linked (Word: update the field to add page numbers) |
| **1 Executive Summary** | Generated risk statement, your summary, severity chart, key findings, strategic recommendations |
| **2 Scope and Methodology** | In and out of scope, approach, standards followed, methodology, limitations |
| **3 Risk Rating Methodology** | CVSS v3.1 bands, what each rating means, recommended fix times |
| **4 Summary of Findings** | One table of every finding |
| **5 Detailed Findings** | Severity band, CVSS vector, classification (CWE / OWASP / ATT&CK), description, impact, steps to reproduce, evidence, remediation, references |
| **6 Remediation Roadmap** | Findings grouped by priority (Immediate, Short term, Medium term, Long term) with owner, status and first action |
| **Appendices** | A: tools used. B: CVSS metric breakdown per finding |

Every page after the cover carries the report title, the classification and "Page X of Y". Your logo and brand colour (`accent_color`) are applied throughout.

## Features

- **One command:** `reportiq -s engagement.yaml` reads, scores, checks, prints the results and writes the reports.
- **A published input standard.** The findings file has a documented format ([docs/FINDINGS-FORMAT.md](docs/FINDINGS-FORMAT.md)), an in-terminal guide (`reportiq -g`), a fully commented template (`reportiq -i`) and a JSON Schema for editor auto-complete (`reportiq --schema`). All four are generated from one definition, so they cannot disagree.
- **Mistakes are caught with advice.** Typos get "did you mean ...?", every problem is listed at once, and `reportiq -c` tells you what is missing from the professional standard (impact, evidence, remediation detail, scope, and more).
- **CVSS v3.1 calculator** written from the FIRST specification and tested against published reference scores. You supply the vector, ReportIQ computes score and severity, so they can never disagree.
- **Results in the terminal** on every run, with a colour-coded table (`--full` prints every finding).
- **Secure by design:** untrusted-input handling, path-traversal protection, escaped output, a strict CSP in the report, credential lint and owner-only output files. See [Security](#security).

## Installation

### Kali Linux, Debian, Ubuntu (recommended)

```bash
git clone https://github.com/surajdhurjad/ReportIQ.git
cd ReportIQ
sudo ./install.sh
```

That is all. The installer:

- puts ReportIQ and its requirements in their own folder, `/opt/reportiq`, so the system Python is never touched (no `externally-managed-environment` error)
- adds the commands `reportiq` and `Reportiq` to `/usr/local/bin`, so they work from any folder and any user
- does not need the downloaded folder afterwards

```bash
reportiq -V                     # check it works
reportiq --demo                 # build the built-in sample report
sudo ./install.sh --pdf         # optional: add PDF export (installs two small system libraries)
sudo ./install.sh --uninstall   # remove everything
```

<details>
<summary>Other ways to install</summary>

```bash
# pipx (no root, per-user). Standard for Python command-line tools:
sudo apt install -y pipx && pipx ensurepath
pipx install git+https://github.com/yourname/ReportIQ.git

# Docker
docker build -t reportiq .
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD":/work reportiq -s engagement.yaml

# Development, inside a virtual environment
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```
</details>

## Usage

Running `reportiq` with no arguments, or `reportiq -h`, prints the banner and the help:

<p align="center">
  <img src="docs/terminal-help.png" width="80%" alt="reportiq -h">
</p>

The workflow, from nothing to a finished report:

```bash
reportiq -g                                # 1. learn the findings file format
reportiq -i engagement.yaml                # 2. create a fully commented template
nano engagement.yaml                       # 3. fill it in
reportiq -c engagement.yaml                # 4. check it and get advice on what is missing
reportiq -s engagement.yaml --open         # 5. scan it: results here, report files in ./reports, browser opens
```

### Options

| Flag | Meaning |
|---|---|
| **Actions (choose one)** | |
| `-s`, `--scan FILE` | Read a findings file, show the results, write the report |
| `-c`, `--check FILE` | Check a findings file for mistakes and get advice (writes nothing) |
| `-i`, `--init [FILE]` | Create a fully commented starter findings file (default `report.yaml`) |
| `-g`, `--guide` | Explain the findings file format: fields, rules and an example |
| `--demo` | Run the built-in sample report (no file needed) |
| `--schema` | Print the JSON Schema for editor auto-complete and validation |
| `--cvss VECTOR` | Calculate a CVSS v3.1 score, e.g. `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| **Output (with `-s` and `--demo`)** | |
| `-o`, `--output DIR` | Folder for the report files (default `reports`) |
| `-n`, `--name NAME` | File name without extension (default: the findings file's name, so `acme.yaml` gives `acme.html`) |
| `-f`, `--format FMT...` | `html`, `docx`, `pdf` (default `html docx`) |
| `--open` | Open the HTML report in your browser |
| **Display and safety** | |
| `--full` | Also print every finding in full in the terminal |
| `-q`, `--quiet` | Print only the saved file names (good for scripts) |
| `--no-banner` | Do not print the banner |
| `--strict` | Treat warnings, such as credentials found in the text, as errors |
| **Other** | |
| `--force` | Overwrite an existing file (with `-i`) |
| `-V`, `--version` | Show the version |
| `-h`, `--help` | Show the help |

The banner appears on a real terminal only, so piped output and scripts stay clean. Colours switch off automatically when piped or when `NO_COLOR` is set. Exit status: `0` success, `1` error (bad input, validation failure, `--strict` warning), `2` usage error. Reports go to `./reports/` in the folder you run the command from, never next to your findings file.

### Examples

```bash
reportiq -s engagement.yaml                    # results in the terminal + HTML and DOCX in ./reports
reportiq -s engagement.yaml -f html docx pdf   # choose the formats
reportiq -s engagement.yaml -n acme-q3 -o out  # out/acme-q3.html, out/acme-q3.docx
reportiq -s engagement.yaml --full             # read every finding in the terminal
reportiq -s engagement.yaml --strict           # use in CI: fail if a password or key slipped into the text
reportiq --cvss AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H
```

### Troubleshooting

| Problem | Fix |
|---|---|
| `reportiq: command not found` | Run `sudo ./install.sh` again, then open a new terminal. Check with `ls -l /usr/local/bin/reportiq` |
| `Python venv support is missing` | `sudo apt install python3-venv`, then run the installer again |
| `error: externally-managed-environment` | Don't use plain `pip install` on Kali. Use `sudo ./install.sh` |
| `PDF export needs WeasyPrint` | `sudo ./install.sh --pdf`, or open the HTML report and use Print, then Save as PDF |
| `[-] error: Validation failed ...` | Read the list. Every problem is reported at once, with the finding it belongs to. See the table of messages in [docs/FINDINGS-FORMAT.md](docs/FINDINGS-FORMAT.md) |
| `unknown field 'x' (did you mean ...)` | A field name is misspelled. `reportiq -g` lists every allowed field |
| `Matplotlib is building the font cache` | Harmless, first run only |

## The findings file standard

Before you write a findings file, learn the format. It takes five minutes and the tool then does the rest.

| Want to... | Do this |
|---|---|
| Read the field reference in the terminal | `reportiq -g` |
| Read it with examples and writing guidance | [docs/FINDINGS-FORMAT.md](docs/FINDINGS-FORMAT.md) |
| Start from a commented template | `reportiq -i engagement.yaml` |
| Look at a complete example | [examples/sample-report.yaml](examples/sample-report.yaml) |
| Get auto-complete and live errors in VS Code | the template already contains the schema line. Or `reportiq --schema` |
| Find out what is missing from a draft | `reportiq -c engagement.yaml` |

```yaml
engagement:
  title: External Web Application Penetration Test
  client: Example Corp
  tester: Your Name, OSCP
  report_date: 2026-03-09
  scope: ["https://app.example.com"]
  standards: [OWASP WSTG v4.2, PTES]

executive_summary: |
  A plain-language summary for management.

findings:
  - title: SQL Injection in Login Form
    cvss_vector: AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H     # severity is calculated: Critical (9.8)
    affected: ["https://app.example.com/login (parameter: user)"]
    description: |
      What the issue is and why it exists.
    impact: |
      What an attacker could achieve.
    steps_to_reproduce: |
      1. Intercept the login request.
      2. Submit the payload and observe the result.
    remediation: |
      - Use parameterized queries for every database call.
```

<p align="center">
  <img src="docs/terminal-check.png" width="80%" alt="reportiq -c showing advice for a thin findings file">
</p>

Findings are sorted automatically (severity, then score) and given IDs `F-01`, `F-02`, and so on.

## How it works

```mermaid
flowchart LR
    Y[report.yaml] --> L[loader.py<br/>parse + validate]
    L --> C[cvss.py<br/>score + severity]
    C --> M[(Report model)]
    L --> M
    M --> H[render_html.py<br/>Jinja2 template]
    M --> D[render_docx.py<br/>python-docx]
    H --> P[render_pdf.py<br/>WeasyPrint, optional]
    H --> OH[report.html]
    D --> OD[report.docx]
    P --> OP[report.pdf]
    CH[charts.py<br/>matplotlib] --> H
    CH --> D
```

```
src/reportiq/
  cli.py           flag-based command line interface and help menu
  fields.py        the findings-file format, defined once (loader, guide, schema, docs)
  guide.py         `reportiq -g` terminal guide
  advice.py        quality advice (`reportiq -c`)
  banner.py        start-up banner
  terminal.py      results table, --full view, status lines
  cvss.py          CVSS v3.1 parser and calculator
  loader.py        YAML to validated Report model
  models.py        Engagement / Finding / Report dataclasses
  textblocks.py    paragraph / list / code parser shared by all renderers
  charts.py        severity chart (matplotlib, headless)
  render_html.py   HTML renderer (Jinja2, autoescaped)
  render_docx.py   DOCX renderer (python-docx)
  render_pdf.py    optional PDF export
  security.py      input/output hardening and credential lint
  templates/       report.html.j2, starter.yaml (the annotated template)
  sample/          the built-in sample report used by --demo
install.sh         system-wide installer / uninstaller
schema/            report.schema.json (generated from fields.py)
docs/              FINDINGS-FORMAT.md (the input standard), THREAT_MODEL.md
tests/             136 unit tests (including security regression tests)
examples/          sample input, evidence, generated sample output
```
### Design decisions

- **The input format is defined once.** `fields.py` drives the loader's checks, the terminal guide, the JSON Schema and the docs tests, so the standard people read is the standard the tool enforces.
- **Advice is separate from errors.** Errors stop a build. Advice (`[i]`) and warnings (`[!]`) do not, unless you ask with `--strict`.
- **Reports never land next to your findings.** They go to `./reports`, and `--demo` works from a temporary copy, so input folders stay clean.
- **One parser, several renderers.** HTML and DOCX share `textblocks.py`, so formatting behaves identically in both and a new output format only needs a renderer.
- **Validation before rendering.** Errors are collected and reported together, so you fix a bad file in one pass.
- **Severity is derived, not typed.** Removing the chance to mislabel a finding is the point of automating CVSS.
- **No network, no external services.** Reports contain sensitive data. Everything runs locally and the HTML embeds its own images and CSS.
- **Manual numbering in DOCX.** Word's built-in numbered style shares one counter across the document, which would make step numbers leak between findings.

## Development

```bash
pip install -e ".[dev]"
pytest -v          # 136 tests; also runnable with: python -m unittest discover -s tests
ruff check src tests          # includes flake8-bandit security rules
bandit -r src -ll -c pyproject.toml
pip-audit -r requirements.txt
pre-commit install            # secret scanning and lint before every commit
```

The CVSS tests check the calculator against published reference scores (for example 9.8, 10.0, 9.9, 6.1, 3.7) and cover boundary rounding and malformed vectors.

## Roadmap

- [ ] JSON / Markdown export
- [ ] Import from Nmap XML and Nuclei JSON as draft findings
- [ ] CVSS v4.0 support
- [ ] Custom branding (logo, colors) via config file
- [ ] Retest report that diffs two engagements

## Security

A report file is treated as **untrusted input**, and reports are **sensitive output**. The full analysis is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Summary:

| Risk | Control |
|---|---|
| Arbitrary file read through `evidence` paths | Must resolve inside the report's folder (symlinks followed), PNG/JPEG/GIF only, checked by file signature, 10 MB cap. SVG rejected |
| Writing outside the output folder (`--name ../x`, symlinks) | Allow-listed names, symlink targets refused, nothing written if validation fails |
| Script injection into reports | Jinja2 autoescape, escaped text formatter, strict Content-Security-Policy, no scripts in output |
| Code execution or resource exhaustion via YAML | `safe_load` only; aliases rejected; 5 MB / 500-finding limits; control characters stripped |
| Real credentials pasted into findings | Lint for keys, tokens, JWTs, NTLM/Kerberos hashes and `password: value`; warns without echoing the value; `--strict` makes it fatal |
| Leaked report files | Output written as owner-only (0600) |
| Supply chain | Version-bounded dependencies, Dependabot, `pip-audit`, CodeQL, Bandit, Gitleaks, least-privilege CI tokens |

Each row is covered by a regression test in [`tests/test_security.py`](tests/test_security.py). Found a vulnerability? See [SECURITY.md](SECURITY.md).

**Recommended repository settings** (Settings, then Code security): enable *Secret scanning* with *Push protection*, *Dependabot alerts*, and *Private vulnerability reporting*; protect `main` (require PR review and passing CI).

## Responsible use

`reportiq` only formats data you give it. It performs no scanning or exploitation. Never commit real client reports or credentials to a public repository. Keep client data out of git (`/output` and `/reports` are ignored by default, and `reportiq -c report.yaml --strict` warns when a finding appears to contain credentials). All sample data in this repo is fictional and comes from a self-hosted lab.

## License

[MIT](LICENSE)
