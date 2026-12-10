"""Quality advice: what is missing to bring a report up to the professional standard.

Advice never blocks a build. It is shown by `reportiq -c FILE` (all of it) and,
briefly, by `reportiq -s FILE`.
"""
from __future__ import annotations

from .models import Report

MIN_DESCRIPTION = 40
MIN_REMEDIATION = 25


def collect(report: Report) -> list[str]:
    eng = report.engagement
    tips: list[str] = []
    if not report.executive_summary:
        tips.append("top level: add 'executive_summary', a plain-language summary for management")
    if not eng.scope:
        tips.append("engagement: add 'scope' so the client can see exactly what was tested")
    if not eng.standards and not eng.methodology:
        tips.append("engagement: add 'standards' (e.g. OWASP WSTG, PTES) or a 'methodology'")
    if not eng.issue_date:
        tips.append("engagement: add 'report_date' (YYYY-MM-DD)")

    for f in report.findings:
        label = f"{f.id} ({f.title})"
        if not f.affected:
            tips.append(f"{label}: add 'affected' (where the issue exists)")
        if len(f.description) < MIN_DESCRIPTION:
            tips.append(f"{label}: the description is very short. Explain what the issue is and why it exists")
        if len(f.remediation) < MIN_REMEDIATION:
            tips.append(f"{label}: the remediation is very short. Say what to change and where")
        if f.severity == "Informational":
            continue
        if not f.impact:
            tips.append(f"{label}: add 'impact' (what an attacker could achieve)")
        if not f.steps_to_reproduce:
            tips.append(f"{label}: add 'steps_to_reproduce' so the client can verify the fix")
        if not (f.cwe or f.owasp):
            tips.append(f"{label}: add a 'cwe' or 'owasp' classification")
        if f.severity in ("Critical", "High") and not f.evidence:
            tips.append(f"{label}: add 'evidence' (a screenshot) for {f.severity} findings")
    return tips
