"""Load and strictly validate a findings file."""
from __future__ import annotations

import datetime as dt
import difflib
import re
from pathlib import Path

import yaml

from . import advice, fields, security
from . import cvss as cvsslib
from .models import (
    DEFAULT_ACCENT,
    SEVERITY_ORDER,
    Contact,
    Engagement,
    Evidence,
    Finding,
    Report,
    VersionEntry,
)

VALID_STATUS = set(fields.STATUS_VALUES)
_COLOR = re.compile(fields.COLOR_PATTERN)


class ReportError(ValueError):
    """Raised with a readable message listing every problem found in the input."""


def _as_list(value, name: str = "value") -> list[str]:
    if value is None:
        return []
    items = value if isinstance(value, (list, tuple)) else [value]
    for item in items:
        if isinstance(item, (dict, list)):
            raise ReportError(
                f"{name}: list items must be plain text but YAML parsed {item!r} as a "
                f"{'mapping' if isinstance(item, dict) else 'list'}. "
                "If the text contains ': ' or starts with a special character, wrap it in quotes."
            )
    return [_as_str(v) for v in items if _as_str(v)]


def _as_str(value) -> str:
    if isinstance(value, (dt.date, dt.datetime)):
        return value.strftime("%d %B %Y")
    return security.clean_text("" if value is None else str(value).strip())


def _check_keys(raw: dict, allowed: set[str], label: str, errors: list[str]) -> None:
    """Report unknown fields (typos) with a suggestion. Keys starting with 'x-' are free-form notes."""
    for key in raw:
        name = str(key)
        if name in allowed or name.startswith("x-"):
            continue
        close = difflib.get_close_matches(name, sorted(allowed), n=1, cutoff=0.6)
        hint = f" (did you mean '{close[0]}'?)" if close else " (run: reportiq -g to see the allowed fields)"
        errors.append(f"{label}: unknown field '{name}'{hint}")


def _secret_warnings(label: str, texts: list[str]) -> list[str]:
    kinds = security.scan_secrets("\n".join(texts))
    return [f"{label}: possible {kind} in report text; redact it before sharing" for kind in kinds]


def _mapping_list(value, label: str, allowed: set[str], required: str, errors: list[str]) -> list[dict]:
    """Validate a list of mappings (contacts, version_history). Returns the valid entries."""
    if value is None:
        return []
    if not isinstance(value, list):
        errors.append(f"{label} must be a list")
        return []
    entries = []
    for number, item in enumerate(value, start=1):
        where = f"{label}[{number}]"
        if not isinstance(item, dict):
            errors.append(f"{where} must be a mapping with at least '{required}'")
            continue
        _check_keys(item, allowed, where, errors)
        if not _as_str(item.get(required)):
            errors.append(f"{where}: '{required}' is required")
            continue
        entries.append(item)
    return entries


def _read_yaml(path: Path) -> dict:
    if not path.is_file():
        raise ReportError(f"Input file not found: {path}")
    if path.stat().st_size > security.MAX_INPUT_BYTES:
        raise ReportError(f"Input file is larger than {security.MAX_INPUT_BYTES // (1024 * 1024)} MB")
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ReportError("Input file must be UTF-8 encoded text") from exc
    try:
        security.reject_yaml_aliases(text)
    except security.SecurityError as exc:
        raise ReportError(str(exc)) from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ReportError(f"Invalid YAML in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ReportError("Top level of the YAML file must be a mapping with 'engagement' and 'findings'")
    return data


def _load_engagement(eng_raw: dict, base_dir: Path, errors: list[str]) -> Engagement:
    _check_keys(eng_raw, fields.ALLOWED_ENGAGEMENT, "engagement", errors)
    for key in ("title", "client", "tester"):
        if not _as_str(eng_raw.get(key)):
            errors.append(f"engagement.{key} is required")

    logo = ""
    if _as_str(eng_raw.get("logo")):
        try:
            logo = str(security.check_image(_as_str(eng_raw["logo"]), base_dir))
        except security.SecurityError as exc:
            errors.append(f"engagement.logo: {exc}")

    accent = _as_str(eng_raw.get("accent_color")) or DEFAULT_ACCENT
    if not _COLOR.match(accent):
        errors.append(f"engagement.accent_color must look like #12263F (got '{accent}')")
        accent = DEFAULT_ACCENT

    contacts = [
        Contact(_as_str(c["name"]), _as_str(c.get("role")), _as_str(c.get("email")))
        for c in _mapping_list(eng_raw.get("contacts"), "engagement.contacts", fields.ALLOWED_CONTACT, "name", errors)
    ]
    history = [
        VersionEntry(_as_str(v["version"]), _as_str(v.get("date")), _as_str(v.get("author")), _as_str(v.get("changes")))
        for v in _mapping_list(eng_raw.get("version_history"), "engagement.version_history",
                               fields.ALLOWED_VERSION_ENTRY, "version", errors)
    ]
    return Engagement(
        title=_as_str(eng_raw.get("title")),
        client=_as_str(eng_raw.get("client")),
        tester=_as_str(eng_raw.get("tester")),
        start_date=_as_str(eng_raw.get("start_date")),
        end_date=_as_str(eng_raw.get("end_date")),
        report_date=_as_str(eng_raw.get("report_date")),
        company=_as_str(eng_raw.get("company")),
        version=_as_str(eng_raw.get("version")) or "1.0",
        classification=_as_str(eng_raw.get("classification")) or "Confidential",
        reviewer=_as_str(eng_raw.get("reviewer")),
        testing_approach=_as_str(eng_raw.get("testing_approach")),
        standards=_as_list(eng_raw.get("standards"), "engagement.standards"),
        methodology=_as_str(eng_raw.get("methodology")),
        scope=_as_list(eng_raw.get("scope"), "engagement.scope"),
        out_of_scope=_as_list(eng_raw.get("out_of_scope"), "engagement.out_of_scope"),
        tools=_as_list(eng_raw.get("tools"), "engagement.tools"),
        limitations=_as_str(eng_raw.get("limitations")),
        contacts=contacts,
        distribution=_as_list(eng_raw.get("distribution"), "engagement.distribution"),
        version_history=history,
        disclaimer=_as_str(eng_raw.get("disclaimer")),
        logo=logo,
        accent_color=accent,
    )


def _load_finding(raw: dict, idx: int, base_dir: Path, errors: list[str]) -> Finding:
    title = _as_str(raw.get("title"))
    label = f"findings[{idx}] ({title or 'untitled'})"
    _check_keys(raw, fields.ALLOWED_FINDING, label, errors)
    for key in ("title", "description", "remediation"):
        if not _as_str(raw.get(key)):
            errors.append(f"{label}: '{key}' is required")

    result = None
    severity = _as_str(raw.get("severity")).title()
    vector = _as_str(raw.get("cvss_vector"))
    if vector:
        try:
            result = cvsslib.calculate(vector)
        except cvsslib.CVSSError as exc:
            errors.append(f"{label}: {exc}")
        else:
            if severity and severity != result.severity:
                errors.append(
                    f"{label}: severity '{severity}' does not match CVSS score "
                    f"{result.base_score} ({result.severity}). Remove 'severity' to derive it automatically."
                )
            severity = result.severity
    elif severity != "Informational":
        errors.append(f"{label}: provide 'cvss_vector', or set severity: Informational")
        severity = severity or "Informational"
    if severity not in SEVERITY_ORDER:
        errors.append(f"{label}: invalid severity '{severity}'")
        severity = "Informational"

    status = _as_str(raw.get("status")) or "Open"
    if status not in VALID_STATUS:
        errors.append(f"{label}: status must be one of {sorted(VALID_STATUS)}")

    evidence: list[Evidence] = []
    for ev in raw.get("evidence") or []:
        if not isinstance(ev, dict) or not ev.get("path"):
            errors.append(f"{label}: each evidence entry needs a 'path'")
            continue
        _check_keys(ev, fields.ALLOWED_EVIDENCE, f"{label}: evidence", errors)
        try:
            ev_path = security.check_image(str(ev["path"]), base_dir)
        except security.SecurityError as exc:
            errors.append(f"{label}: {exc}")
            continue
        evidence.append(Evidence(path=str(ev_path), caption=_as_str(ev.get("caption"))))

    return Finding(
        id="",
        title=title,
        severity=severity,
        affected=_as_list(raw.get("affected"), f"{label}: affected"),
        description=_as_str(raw.get("description")),
        remediation=_as_str(raw.get("remediation")),
        impact=_as_str(raw.get("impact")),
        steps_to_reproduce=_as_str(raw.get("steps_to_reproduce")),
        cvss=result,
        cwe=_as_list(raw.get("cwe"), f"{label}: cwe"),
        owasp=_as_list(raw.get("owasp"), f"{label}: owasp"),
        mitre_attack=_as_list(raw.get("mitre_attack"), f"{label}: mitre_attack"),
        references=_as_list(raw.get("references"), f"{label}: references"),
        evidence=evidence,
        status=status,
        owner=_as_str(raw.get("owner")),
    )


def _early(message: str, errors: list[str]) -> str:
    """A structural error, plus any typo hints already found (e.g. 'finding' for 'findings')."""
    if not errors:
        return message
    return "Validation failed:\n  - " + "\n  - ".join([message, *errors])


def load_report(path: str | Path) -> Report:
    path = Path(path)
    data = _read_yaml(path)
    base_dir = path.resolve().parent
    errors: list[str] = []
    _check_keys(data, fields.ALLOWED_TOP, "top level", errors)

    eng_raw = data.get("engagement")
    if not isinstance(eng_raw, dict):
        raise ReportError(_early("Missing 'engagement' section", errors))
    engagement = _load_engagement(eng_raw, base_dir, errors)

    raw_findings = data.get("findings")
    if not isinstance(raw_findings, list) or not raw_findings:
        raise ReportError(_early("'findings' must be a non-empty list", errors))
    if len(raw_findings) > security.MAX_FINDINGS:
        raise ReportError(f"Too many findings (maximum {security.MAX_FINDINGS})")

    findings: list[Finding] = []
    warnings: list[str] = []
    for idx, raw in enumerate(raw_findings, start=1):
        if not isinstance(raw, dict):
            errors.append(f"findings[{idx}] must be a mapping")
            continue
        finding = _load_finding(raw, idx, base_dir, errors)
        findings.append(finding)
        warnings.extend(_secret_warnings(
            f"findings[{idx}] ({finding.title or 'untitled'})",
            [finding.title, finding.description, finding.impact, finding.steps_to_reproduce,
             finding.remediation, finding.owner, *finding.affected, *finding.references],
        ))

    recommendations = _as_list(data.get("key_recommendations"), "key_recommendations")
    if errors:
        raise ReportError("Validation failed:\n  - " + "\n  - ".join(errors))

    # Highest risk first; stable alphabetical tie-break. IDs assigned after sorting.
    findings.sort(key=lambda f: (SEVERITY_ORDER.index(f.severity), -f.score, f.title.lower()))
    for n, finding in enumerate(findings, start=1):
        finding.id = f"F-{n:02d}"

    executive_summary = _as_str(data.get("executive_summary"))
    for label, texts in (
        ("executive_summary", [executive_summary, *recommendations]),
        ("engagement.methodology", [engagement.methodology, engagement.limitations, engagement.disclaimer]),
    ):
        warnings.extend(_secret_warnings(label, texts))

    report = Report(
        engagement=engagement,
        executive_summary=executive_summary,
        findings=findings,
        key_recommendations=recommendations,
        warnings=warnings,
    )
    report.advice = advice.collect(report)
    return report
