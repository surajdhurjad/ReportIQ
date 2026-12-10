# ReportIQ findings file format

A findings file is a plain-text **YAML** file that describes one engagement and its findings. ReportIQ reads it and writes the report. This page is the standard: follow it and your reports will be consistent, complete and ready for a client.

> **Quick start.** `reportiq -i report.yaml` creates a fully commented template. `reportiq -g` explains every field in the terminal. `reportiq -c report.yaml` checks your file and tells you what is missing.

## 1. YAML in 60 seconds

If you have never written YAML, these six rules cover everything you need.

| Rule | Example |
|---|---|
| Indent with **2 spaces**, never tabs. Indentation shows what belongs to what | `engagement:` then `  title: My Test` |
| `key: value` sets a field. There must be a space after the colon | `client: Acme Corp` |
| A list is lines starting with `- ` | `scope:` then `  - https://app.example.com` |
| Long text: write `\|` and indent the text under it. Blank lines make paragraphs | `description: \|` then indented lines |
| **Quote** any text that contains a colon followed by a space, or starts with a special character | `"https://app/login (parameter: user)"` |
| **Quote versions** and write dates as `YYYY-MM-DD` | `version: "1.0"`, `report_date: 2026-03-09` |

Lines starting with `#` are comments and are ignored.

## 2. File layout

```yaml
engagement:            # who, what, when, scope, method   (required)
  ...
executive_summary: |   # for management                    (recommended)
  ...
key_recommendations:   # the 3 to 5 most important actions  (optional)
  - ...
findings:              # one entry per issue                (required, at least one)
  - title: ...
    ...
```

Any other top-level key is rejected, so typos are caught: `findings:` spelled `finding:` gives *unknown field 'finding' (did you mean 'findings'?)*. To keep your own notes in the file, start the key with `x-` (for example `x-ticket: JIRA-123`). Those keys are ignored.

## 3. Field reference

**Required** fields must be present. *Recommended* fields are not enforced, but `reportiq -c` will advise you to add them because a professional report has them.

### Top level

| Field | Required | Type | What to put in it |
|---|---|---|---|
| `engagement` | **yes** | mapping | Details of the engagement: who, what, when, scope and method. |
| `executive_summary` | recommended | rich text | Plain-language summary for management: what was tested, overall posture, top priorities. |
| `key_recommendations` | optional | list | The three to five most important actions, in priority order, shown in the executive summary. Example: `Fix the SQL injection (F-01) before go-live` |
| `findings` | **yes** | list of mappings | One entry per vulnerability or observation. At least one. |

### `engagement`

| Field | Required | Type | What to put in it |
|---|---|---|---|
| `title` | **yes** | text | Name of the engagement, shown on the cover. Example: `External Web Application Penetration Test` |
| `client` | **yes** | text | The organisation the report is written for. Example: `Acme Corp` |
| `tester` | **yes** | text | Lead tester, with certifications. Example: `Jane Doe, OSCP, CEH` |
| `company` | optional | text | Your company or team name (shown on the cover). Example: `Independent Security Research` |
| `report_date` | recommended | date | Date the report was issued (YYYY-MM-DD). Example: `2026-03-09` |
| `start_date` | optional | date | First day of testing (YYYY-MM-DD). Example: `2026-03-02` |
| `end_date` | optional | date | Last day of testing (YYYY-MM-DD). Example: `2026-03-06` |
| `version` | optional | version | Document version. Always quote it: "1.0" (1.10 would become 1.1). Example: `"1.0"` |
| `classification` | optional | text | Handling label printed on every page. Default: Confidential. Example: `Confidential` |
| `reviewer` | optional | text | Person who quality-reviewed the report. Example: `John Smith, Technical Lead` |
| `testing_approach` | optional | text | Black box, grey box or white box, and what access was given. Example: `Grey box (standard user credentials provided)` |
| `standards` | recommended | list | Standards and frameworks the testing followed. Example: `OWASP WSTG v4.2` |
| `scope` | recommended | list | Everything that was in scope: hosts, URLs, ranges. Example: `https://app.example.com` |
| `out_of_scope` | optional | list | Anything explicitly excluded. Example: `Denial-of-service testing` |
| `methodology` | optional | rich text | How the testing was carried out, phase by phase. |
| `tools` | optional | list | Tools used, with versions or purpose. Example: `Nmap 7.94 (port scanning)` |
| `limitations` | optional | rich text | Constraints and assumptions that affect how far the results can be relied on. |
| `contacts` | optional | mapping list | People involved: name (required), role, email. |
| `distribution` | optional | list | Who is allowed to receive this report. Example: `Acme CISO` |
| `version_history` | optional | mapping list | Document history: version (required), date, author, changes. |
| `disclaimer` | optional | rich text | Replaces the standard confidentiality and liability statement. |
| `logo` | optional | path | Your logo: a PNG, JPEG or GIF next to the YAML file. Example: `logo.png` |
| `accent_color` | optional | color | Brand colour for headings and tables, as #RRGGBB. Example: `#12263F` |

#### `engagement.contacts[]`

| Field | Required | Type | What to put in it |
|---|---|---|---|
| `name` | **yes** | text | Full name. |
| `role` | optional | text | Job title or role in the engagement. |
| `email` | optional | text | Email address. |

#### `engagement.version_history[]`

| Field | Required | Type | What to put in it |
|---|---|---|---|
| `version` | **yes** | version | Version number, quoted: "0.1". |
| `date` | optional | date | Date of this version (YYYY-MM-DD). |
| `author` | optional | text | Who made the change. |
| `changes` | optional | text | One line describing the change. |

### `findings[]`

| Field | Required | Type | What to put in it |
|---|---|---|---|
| `title` | **yes** | text | Short, specific name of the issue. Example: `SQL Injection in Login Form` |
| `cvss_vector` | **yes** | cvss | CVSS v3.1 base vector. Score and severity are calculated for you. Not needed for Informational findings. Example: `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| `severity` | optional | enum | Leave out. It is derived from cvss_vector. Only use `severity: Informational` for findings without a score. Example: `Informational` |
| `affected` | recommended | list | Where the issue exists: URLs, hosts, parameters, accounts. Example: `https://app.example.com/login (parameter: user)` |
| `description` | **yes** | rich text | What the issue is and why it exists. |
| `impact` | recommended | rich text | What an attacker could achieve, in business terms. |
| `steps_to_reproduce` | recommended | rich text | Numbered steps and exact requests so the client can reproduce it. |
| `evidence` | optional | mapping list | Screenshots: path (required) and caption. PNG, JPEG or GIF. |
| `remediation` | **yes** | rich text | Specific, actionable fix, not generic advice. |
| `cwe` | optional | list | CWE identifiers. Example: `CWE-89` |
| `owasp` | optional | list | OWASP Top 10 category. Example: `A03:2021 Injection` |
| `mitre_attack` | optional | list | MITRE ATT&CK technique IDs. Example: `T1190` |
| `references` | optional | list | Links to advisories, standards or write-ups. Example: `https://owasp.org/Top10/A03_2021-Injection/` |
| `owner` | optional | text | Team responsible for the fix (feeds the remediation roadmap). Example: `Web Team` |
| `status` | optional | enum | One of: Open, In Progress, Fixed, Accepted Risk, Retest Needed. Default: Open. Example: `Open` |

#### `findings[].evidence[]`

| Field | Required | Type | What to put in it |
|---|---|---|---|
| `path` | **yes** | path | Image file, relative to the YAML file. |
| `caption` | optional | text | Figure caption, e.g. Figure 1: sqlmap output. |

Severity values: `Critical`, `High`, `Medium`, `Low`, `Informational`. Status values: `Open`, `In Progress`, `Fixed`, `Accepted Risk`, `Retest Needed`.

## 4. Scoring: the CVSS vector

Give each finding a CVSS v3.1 **base vector**. ReportIQ calculates the score and the severity, so you never type them (and they can never disagree).

```bash
reportiq --cvss AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H     # 9.8 Critical
```

| Metric | Values |
|---|---|
| `AV` Attack Vector | `N` Network, `A` Adjacent, `L` Local, `P` Physical |
| `AC` Attack Complexity | `L` Low, `H` High |
| `PR` Privileges Required | `N` None, `L` Low, `H` High |
| `UI` User Interaction | `N` None, `R` Required |
| `S` Scope | `U` Unchanged, `C` Changed |
| `C` / `I` / `A` Confidentiality, Integrity, Availability impact | `H` High, `L` Low, `N` None |

All eight metrics are required. A finding with no meaningful score (a best-practice observation) uses `severity: Informational` instead of `cvss_vector`.

| Rating | CVSS range | Recommended fix time |
|---|---|---|
| Critical | 9.0 - 10.0 | within 7 days |
| High | 7.0 - 8.9 | within 30 days |
| Medium | 4.0 - 6.9 | within 90 days |
| Low | 0.1 - 3.9 | within 180 days |
| Informational | not scored | as resources permit |

## 5. Writing to the professional standard

The fields are the structure. The writing is what clients judge you on.

| Field | Weak | Good |
|---|---|---|
| `title` | "XSS" | "Reflected Cross-Site Scripting in Search Parameter" |
| `description` | "The app is vulnerable." | What the flaw is, **where** it is, and **why** it exists, in one or two short paragraphs |
| `impact` | "Bad things can happen." | What an attacker achieves in business terms: "read any customer's invoices without logging in" |
| `steps_to_reproduce` | "Use Burp." | Numbered steps with the exact request or payload, so the client can verify the fix |
| `remediation` | "Sanitise input." | "Use parameterized queries for every database call in `login.php`; apply least-privilege database accounts" |
| `executive_summary` | Tool names, payloads, jargon | Three to six sentences a manager can act on: overall risk, the top priorities, no commands |

Checklist for a finding:

- [ ] One issue per finding, with a specific title
- [ ] `affected` names the exact URL, host or parameter
- [ ] A reader can reproduce it from the steps alone
- [ ] Every High and Critical finding has at least one screenshot
- [ ] Remediation says what to change and where
- [ ] Classified with a `cwe` or `owasp` reference

## 6. Text formatting inside fields

| Write | Result |
|---|---|
| a blank line | new paragraph |
| lines starting `- ` | bullet list |
| lines starting `1. `, `2. ` | numbered steps (numbers are kept, even after a code block) |
| `` `text` `` | `inline code` |
| a fenced block (three backticks on their own lines) | preformatted code or command output |

Everything is escaped, so `<script>` in a finding is shown as text and can never run in the report.

## 7. Evidence and logo images

- Paths are **relative to the YAML file** and must stay inside its folder (`../` is refused).
- PNG, JPEG or GIF only, up to 10 MB. SVG is rejected because it can contain scripts.
- Redact secrets in screenshots before you add them.

```yaml
evidence:
  - path: evidence/sqli-login.png
    caption: "Figure 1: sqlmap confirming the injection"
```

## 8. Check before you hand over

```bash
reportiq -c report.yaml            # errors, warnings and advice, nothing written
reportiq -s report.yaml --strict   # also fails if a password, key or token is in the text
```

- **Errors** stop the build. Every problem is listed at once with the finding it belongs to.
- **Warnings** (`[!]`) mean a credential-like value was found in the text. Redact it. `--strict` turns warnings into errors.
- **Advice** (`[i]`) lists what is missing from the professional standard. It never blocks a build.

### Common messages

| Message | Fix |
|---|---|
| `unknown field 'cvss_vecter' (did you mean 'cvss_vector'?)` | Fix the spelling |
| `'description' is required` | Add the missing field |
| `severity 'Low' does not match CVSS score 9.8 (Critical)` | Delete the `severity:` line. It is calculated for you |
| `provide 'cvss_vector', or set severity: Informational` | Add the vector, or mark the finding Informational |
| `list items must be plain text but YAML parsed ... as a mapping` | Put quotes around the line that contains `: ` |
| `evidence path escapes the report directory` | Move the image next to the YAML file |
| `engagement.accent_color must look like #12263F` | Use a six-digit hex colour, in quotes |

## 9. Editor help (auto-complete and live validation)

ReportIQ publishes a JSON Schema, generated from the same definition the tool uses.

```bash
reportiq --schema > report.schema.json
```

**VS Code** (with the *YAML* extension by Red Hat): the template created by `reportiq -i` already starts with a `# yaml-language-server: $schema=...` line, so fields auto-complete and mistakes are underlined as you type. For an existing file, add that line yourself, pointing at the schema.

## 10. Complete example

- `reportiq -i report.yaml` writes a small, fully commented template.
- [`examples/sample-report.yaml`](../examples/sample-report.yaml) is a complete engagement with six findings, evidence, version history and contacts. `reportiq --demo` builds it.
