# Threat Model

**Assets:** confidential findings and evidence in reports; the integrity of the machine running ReportIQ.

**Trust boundary:** the report YAML and anything it references are *untrusted input*. A report file may come from a colleague, a shared repository, or a template download.

| # | Threat | Mitigation | Verified by test |
|---|---|---|---|
| 1 | **Arbitrary file read.** `evidence: path: ~/.ssh/id_rsa` embeds a local file into a report that is then shared | Evidence must resolve (after symlinks) inside the YAML's directory, have a PNG/JPEG/GIF extension **and** matching file signature, and be under 10 MB. SVG is rejected because it can carry scripts | `EvidencePathTests` |
| 2 | **Output path traversal / overwrite.** `--name ../../x` or a pre-placed symlink writes outside the output directory | Output names are allow-listed (`[A-Za-z0-9._-]`); destinations are resolved before anything is written; symlink targets are refused | `OutputTests` |
| 3 | **Script injection into the report.** `<script>` in a title or finding runs when the HTML is opened | Jinja2 autoescape on everything; the text formatter escapes before adding markup; report ships a Content-Security-Policy (`default-src 'none'`) and contains no scripts | `HtmlSafetyTests` |
| 4 | **Code execution via YAML** (`!!python/object`) | `yaml.safe_load` only | by design |
| 5 | **Resource exhaustion.** YAML alias bombs, huge files, thousands of findings | Aliases rejected; input limited to 5 MB and 500 findings | `InputLimitTests` |
| 6 | **Corrupted output / hidden content** via control characters | Control characters stripped from all text | `test_control_characters_are_stripped` |
| 7 | **Accidental secret disclosure.** Real credentials, keys or hashes pasted into findings | Lint for AWS keys, private keys, GitHub/Slack tokens, JWTs, NTLM/Kerberos hashes and `password: value` patterns. Warns without echoing the value; `--strict` makes it fatal (used in CI) | `SecretLintTests` |
| 8 | **Report leakage from the filesystem.** World-readable output | Outputs written with mode 0600 | `test_outputs_are_owner_only` |
| 9 | **Vulnerable or malicious dependencies** | Version-bounded deps, Dependabot, `pip-audit`, CodeQL, Bandit | CI |
| 10 | **Committed secrets** | Gitleaks in CI, `detect-private-key` pre-commit hook | CI |
| 11 | **CSS or HTML injection through the printed page header and footer.** The title and classification are placed inside a CSS string in the report | Text is stripped of quotes, braces, semicolons, angle brackets and backslashes before it enters the stylesheet; `accent_color` must match `#RRGGBB`; the report has no scripts and a strict CSP | `HtmlReportTests.test_page_header_text_cannot_inject_css_or_html`, `NewFieldTests` |
| 12 | **Arbitrary file read through the logo path** (same risk as the evidence images) | `engagement.logo` goes through the same image checks: inside the YAML's folder, PNG/JPEG/GIF by signature, size cap | `NewFieldTests.test_logo_goes_through_the_image_checks` |
| 13 | **Silent mistakes in the input** (a misspelled `cvss_vecter` is ignored and the finding loses its score) | Unknown fields are errors with a suggestion; `x-` keys are the only free-form notes | `UnknownFieldTests` |
| 14 | **Writing next to, or over, source files** (`--demo` or reports landing in the sample folder) | `--demo` copies the sample to a temporary folder first; reports always go to `--output` | `DemoAndNamingTests` |
| 15 | **Container breakout / excess privilege** | Non-root user, no login shell, `--network none --read-only --cap-drop ALL` recommended (see README) | manual |

**Out of scope:** a user who already controls the machine; the confidentiality of reports once the user shares them; macros or active content that a recipient adds to the DOCX afterwards.
