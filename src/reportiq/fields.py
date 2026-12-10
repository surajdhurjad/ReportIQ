"""The findings-file format, defined once.

Everything that describes the YAML format is generated from this module, so the
loader's checks, the terminal guide (`reportiq -g`), the JSON Schema
(`reportiq --schema`) and the documentation can never disagree with each other.
"""
from __future__ import annotations

from dataclasses import dataclass

STATUS_VALUES = ["Open", "In Progress", "Fixed", "Accepted Risk", "Retest Needed"]
SEVERITY_VALUES = ["Critical", "High", "Medium", "Low", "Informational"]
COLOR_PATTERN = r"^#[0-9A-Fa-f]{6}$"


@dataclass(frozen=True)
class Field:
    name: str
    kind: str          # text | rich text | list | date | version | path | color | enum | cvss | mapping list
    required: str      # "yes", "no", or "recommended"
    description: str
    example: str = ""


TOP_LEVEL = (
    Field("engagement", "mapping", "yes", "Details of the engagement: who, what, when, scope and method."),
    Field("executive_summary", "rich text", "recommended",
          "Plain-language summary for management: what was tested, overall posture, top priorities."),
    Field("key_recommendations", "list", "no",
          "The three to five most important actions, in priority order, shown in the executive summary.",
          "Fix the SQL injection (F-01) before go-live"),
    Field("findings", "list of mappings", "yes", "One entry per vulnerability or observation. At least one."),
)

ENGAGEMENT = (
    Field("title", "text", "yes", "Name of the engagement, shown on the cover.",
          "External Web Application Penetration Test"),
    Field("client", "text", "yes", "The organisation the report is written for.", "Acme Corp"),
    Field("tester", "text", "yes", "Lead tester, with certifications.", "Jane Doe, OSCP, CEH"),
    Field("company", "text", "no", "Your company or team name (shown on the cover).", "Independent Security Research"),
    Field("report_date", "date", "recommended", "Date the report was issued (YYYY-MM-DD).", "2026-03-09"),
    Field("start_date", "date", "no", "First day of testing (YYYY-MM-DD).", "2026-03-02"),
    Field("end_date", "date", "no", "Last day of testing (YYYY-MM-DD).", "2026-03-06"),
    Field("version", "version", "no", 'Document version. Always quote it: "1.0" (1.10 would become 1.1).', '"1.0"'),
    Field("classification", "text", "no", "Handling label printed on every page. Default: Confidential.",
          "Confidential"),
    Field("reviewer", "text", "no", "Person who quality-reviewed the report.", "John Smith, Technical Lead"),
    Field("testing_approach", "text", "no", "Black box, grey box or white box, and what access was given.",
          "Grey box (standard user credentials provided)"),
    Field("standards", "list", "recommended", "Standards and frameworks the testing followed.",
          "OWASP WSTG v4.2"),
    Field("scope", "list", "recommended", "Everything that was in scope: hosts, URLs, ranges.",
          "https://app.example.com"),
    Field("out_of_scope", "list", "no", "Anything explicitly excluded.", "Denial-of-service testing"),
    Field("methodology", "rich text", "no", "How the testing was carried out, phase by phase."),
    Field("tools", "list", "no", "Tools used, with versions or purpose.", "Nmap 7.94 (port scanning)"),
    Field("limitations", "rich text", "no",
          "Constraints and assumptions that affect how far the results can be relied on."),
    Field("contacts", "mapping list", "no", "People involved: name (required), role, email."),
    Field("distribution", "list", "no", "Who is allowed to receive this report.", "Acme CISO"),
    Field("version_history", "mapping list", "no", "Document history: version (required), date, author, changes."),
    Field("disclaimer", "rich text", "no", "Replaces the standard confidentiality and liability statement."),
    Field("logo", "path", "no", "Your logo: a PNG, JPEG or GIF next to the YAML file.", "logo.png"),
    Field("accent_color", "color", "no", "Brand colour for headings and tables, as #RRGGBB.", "#12263F"),
)

CONTACT = (
    Field("name", "text", "yes", "Full name."),
    Field("role", "text", "no", "Job title or role in the engagement."),
    Field("email", "text", "no", "Email address."),
)

VERSION_ENTRY = (
    Field("version", "version", "yes", 'Version number, quoted: "0.1".'),
    Field("date", "date", "no", "Date of this version (YYYY-MM-DD)."),
    Field("author", "text", "no", "Who made the change."),
    Field("changes", "text", "no", "One line describing the change."),
)

FINDING = (
    Field("title", "text", "yes", "Short, specific name of the issue.", "SQL Injection in Login Form"),
    Field("cvss_vector", "cvss", "yes",
          "CVSS v3.1 base vector. Score and severity are calculated for you. Not needed for Informational findings.",
          "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    Field("severity", "enum", "no",
          "Leave out. It is derived from cvss_vector. Only use `severity: Informational` for findings without a score.",
          "Informational"),
    Field("affected", "list", "recommended", "Where the issue exists: URLs, hosts, parameters, accounts.",
          "https://app.example.com/login (parameter: user)"),
    Field("description", "rich text", "yes", "What the issue is and why it exists."),
    Field("impact", "rich text", "recommended", "What an attacker could achieve, in business terms."),
    Field("steps_to_reproduce", "rich text", "recommended",
          "Numbered steps and exact requests so the client can reproduce it."),
    Field("evidence", "mapping list", "no", "Screenshots: path (required) and caption. PNG, JPEG or GIF."),
    Field("remediation", "rich text", "yes", "Specific, actionable fix, not generic advice."),
    Field("cwe", "list", "no", "CWE identifiers.", "CWE-89"),
    Field("owasp", "list", "no", "OWASP Top 10 category.", "A03:2021 Injection"),
    Field("mitre_attack", "list", "no", "MITRE ATT&CK technique IDs.", "T1190"),
    Field("references", "list", "no", "Links to advisories, standards or write-ups.",
          "https://owasp.org/Top10/A03_2021-Injection/"),
    Field("owner", "text", "no", "Team responsible for the fix (feeds the remediation roadmap).", "Web Team"),
    Field("status", "enum", "no", f"One of: {', '.join(STATUS_VALUES)}. Default: Open.", "Open"),
)

EVIDENCE_ENTRY = (
    Field("path", "path", "yes", "Image file, relative to the YAML file."),
    Field("caption", "text", "no", "Figure caption, e.g. Figure 1: sqlmap output."),
)

SECTIONS = (
    ("Top level", TOP_LEVEL),
    ("engagement", ENGAGEMENT),
    ("engagement.contacts[]", CONTACT),
    ("engagement.version_history[]", VERSION_ENTRY),
    ("findings[]", FINDING),
    ("findings[].evidence[]", EVIDENCE_ENTRY),
)


def names(fields: tuple[Field, ...]) -> set[str]:
    return {f.name for f in fields}


ALLOWED_TOP = names(TOP_LEVEL)
ALLOWED_ENGAGEMENT = names(ENGAGEMENT)
ALLOWED_CONTACT = names(CONTACT)
ALLOWED_VERSION_ENTRY = names(VERSION_ENTRY)
ALLOWED_FINDING = names(FINDING)
ALLOWED_EVIDENCE = names(EVIDENCE_ENTRY)

TIPS = (
    "Severity is calculated from cvss_vector. Do not type it. A severity that disagrees with the score is an error.",
    "Quote any text that contains a colon followed by a space, e.g. \"https://app/login (parameter: user)\".",
    "Quote versions (\"1.0\") and write dates as YYYY-MM-DD.",
    "Evidence paths are relative to the YAML file and must stay inside its folder. PNG, JPEG or GIF only.",
    "Text fields accept paragraphs, '- ' bullets, '1. ' numbered steps, `inline code` and ``` code blocks.",
    "Never put real passwords, keys or hashes in the text. Use --strict to enforce this.",
    "Add your own notes with keys that start with x- (for example x-ticket: JIRA-123). They are ignored.",
    "Write the executive summary for managers: no jargon, no commands, lead with the overall risk.",
    "Make remediation specific: say what to change and where, not just 'sanitise input'.",
)


# ---------------------------------------------------------------------------
# JSON Schema (for editor validation and auto-complete)
# ---------------------------------------------------------------------------
_TYPE_SCHEMA = {
    "text": {"type": "string"},
    "rich text": {"type": "string"},
    "date": {"type": "string"},
    "path": {"type": "string"},
    "version": {"type": ["string", "number"]},
    "cvss": {
        "type": "string",
        "pattern": r"^(CVSS:3\.[01]/)?AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[HLN]/I:[HLN]/A:[HLN]$",
    },
    "color": {"type": "string", "pattern": COLOR_PATTERN},
    "list": {"type": "array", "items": {"type": "string"}},
}


def _property(spec: Field, nested: dict[str, dict]) -> dict:
    if spec.name in nested:
        schema = nested[spec.name]
    elif spec.kind == "enum":
        values = STATUS_VALUES if spec.name == "status" else ["Informational"]
        schema = {"enum": values}
    else:
        schema = dict(_TYPE_SCHEMA[spec.kind])
    return {**schema, "description": spec.description}


def _object(
    specs: tuple[Field, ...], nested: dict[str, dict] | None = None, required: list[str] | None = None
) -> dict:
    nested = nested or {}
    required = required if required is not None else [f.name for f in specs if f.required == "yes"]
    schema = {
        "type": "object",
        "properties": {f.name: _property(f, nested) for f in specs},
        "patternProperties": {"^x-": {}},
        "additionalProperties": False,
    }
    if required:
        schema["required"] = required
    return schema


def json_schema() -> dict:
    """Build the JSON Schema for a findings file from the field specification."""
    contacts = {"type": "array", "items": _object(CONTACT)}
    history = {"type": "array", "items": _object(VERSION_ENTRY)}
    evidence = {"type": "array", "items": _object(EVIDENCE_ENTRY)}
    finding = _object(FINDING, {"evidence": evidence}, required=["title", "description", "remediation"])
    # cvss_vector is mandatory unless the finding is explicitly Informational
    finding["if"] = {"properties": {"severity": {"const": "Informational"}}, "required": ["severity"]}
    finding["else"] = {"required": ["cvss_vector"]}
    engagement = _object(ENGAGEMENT, {"contacts": contacts, "version_history": history})
    top = _object(TOP_LEVEL, {
        "engagement": engagement,
        "key_recommendations": {"type": "array", "items": {"type": "string"}},
        "findings": {"type": "array", "minItems": 1, "items": finding},
    })
    top["$schema"] = "http://json-schema.org/draft-07/schema#"
    top["title"] = "ReportIQ findings file"
    top["description"] = "YAML findings file read by ReportIQ (reportiq -s FILE)."
    return top
