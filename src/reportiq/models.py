"""Data models for engagements and findings."""
from __future__ import annotations

from dataclasses import dataclass, field

from .cvss import CVSSResult

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]
SEVERITY_COLORS = {
    "Critical": "#b71c1c",
    "High": "#e65100",
    "Medium": "#f9a825",
    "Low": "#2e7d32",
    "Informational": "#1565c0",
}
DEFAULT_ACCENT = "#12263F"

# Recommended remediation timeframes by severity: (priority label, target)
TIMEFRAMES = {
    "Critical": ("Immediate", "within 7 days"),
    "High": ("Short term", "within 30 days"),
    "Medium": ("Medium term", "within 90 days"),
    "Low": ("Long term", "within 180 days"),
    "Informational": ("Best practice", "as resources permit"),
}

SEVERITY_DEFINITIONS = {
    "Critical": "Trivially exploitable and leads to full compromise or large-scale data loss. Fix immediately.",
    "High": "Exploitable with limited effort and gives significant access or data exposure.",
    "Medium": "Exploitable under specific conditions, or with limited impact. Plan a fix.",
    "Low": "Hard to exploit or of minor impact. Fix as part of normal maintenance.",
    "Informational": "No direct risk. A hardening or best-practice observation.",
}
CVSS_RANGES = {
    "Critical": "9.0 - 10.0",
    "High": "7.0 - 8.9",
    "Medium": "4.0 - 6.9",
    "Low": "0.1 - 3.9",
    "Informational": "0.0 / not scored",
}


@dataclass
class Evidence:
    path: str          # resolved absolute path
    caption: str = ""


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    affected: list[str]
    description: str
    remediation: str
    impact: str = ""
    steps_to_reproduce: str = ""
    cvss: CVSSResult | None = None
    cwe: list[str] = field(default_factory=list)
    owasp: list[str] = field(default_factory=list)
    mitre_attack: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    status: str = "Open"
    owner: str = ""

    @property
    def score(self) -> float:
        return self.cvss.base_score if self.cvss else 0.0

    @property
    def priority(self) -> str:
        return TIMEFRAMES[self.severity][0]

    @property
    def target(self) -> str:
        return TIMEFRAMES[self.severity][1]


@dataclass
class Contact:
    name: str
    role: str = ""
    email: str = ""


@dataclass
class VersionEntry:
    version: str
    date: str = ""
    author: str = ""
    changes: str = ""


@dataclass
class Engagement:
    title: str
    client: str
    tester: str
    start_date: str = ""
    end_date: str = ""
    report_date: str = ""
    company: str = ""
    version: str = "1.0"
    classification: str = "Confidential"
    reviewer: str = ""
    testing_approach: str = ""
    standards: list[str] = field(default_factory=list)
    methodology: str = ""
    scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    tools: list[str] = field(default_factory=list)
    limitations: str = ""
    contacts: list[Contact] = field(default_factory=list)
    distribution: list[str] = field(default_factory=list)
    version_history: list[VersionEntry] = field(default_factory=list)
    disclaimer: str = ""
    logo: str = ""                     # resolved absolute path, validated image
    accent_color: str = DEFAULT_ACCENT  # validated #RRGGBB

    @property
    def issue_date(self) -> str:
        return self.report_date or self.end_date

    @property
    def disclaimer_text(self) -> str:
        return self.disclaimer or (
            f"This report has been prepared solely for {self.client}. It describes the security posture of the "
            "systems tested during the testing window only and is not a guarantee that no other vulnerabilities "
            "exist. Testing was performed within the agreed scope and rules of engagement. The information in this "
            "document is confidential and must not be disclosed to any third party without written permission."
        )


@dataclass
class Report:
    engagement: Engagement
    executive_summary: str
    findings: list[Finding]
    key_recommendations: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    advice: list[str] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        result = {sev: 0 for sev in SEVERITY_ORDER}
        for f in self.findings:
            result[f.severity] += 1
        return result

    def overall_risk(self) -> str:
        counts = self.counts()
        for sev in SEVERITY_ORDER[:4]:
            if counts[sev]:
                return sev
        return "Informational"

    def key_findings(self, limit: int = 5) -> list[Finding]:
        """The findings management must know about: Critical and High first."""
        serious = [f for f in self.findings if f.severity in ("Critical", "High")]
        return (serious or self.findings)[:limit]

    def risk_statement(self) -> str:
        """One generated sentence summarising the result, for the executive summary."""
        counts = self.counts()
        parts = [f"{n} {sev}" for sev, n in counts.items() if n]
        total = len(self.findings)
        noun = "finding was" if total == 1 else "findings were"
        top = self.findings[0]
        text = (
            f"The overall risk rating is {self.overall_risk()}. {total} {noun} identified ({', '.join(parts)}). "
        )
        if top.cvss:
            text += f"The most significant issue is {top.id}, {top.title} (CVSS {top.score:.1f})."
        return text

    def roadmap(self) -> list[tuple[str, str, list[Finding]]]:
        """Findings grouped by remediation priority: [(priority, target, findings)]."""
        groups = []
        for sev in SEVERITY_ORDER:
            items = [f for f in self.findings if f.severity == sev]
            if items:
                priority, target = TIMEFRAMES[sev]
                groups.append((priority, target, items))
        return groups

    def toc(self) -> list[tuple[int, str, str, str]]:
        """Table of contents entries: (level, number, title, anchor)."""
        entries = [
            (1, "1", "Executive Summary", "s1"),
            (1, "2", "Scope and Methodology", "s2"),
            (1, "3", "Risk Rating Methodology", "s3"),
            (1, "4", "Summary of Findings", "s4"),
            (1, "5", "Detailed Findings", "s5"),
        ]
        for n, f in enumerate(self.findings, start=1):
            entries.append((2, f"5.{n}", f"{f.id}: {f.title}", f.id))
        entries += [
            (1, "6", "Remediation Roadmap", "s6"),
            (1, "A", "Appendix A: Tools Used", "appA"),
            (1, "B", "Appendix B: CVSS Metric Breakdown", "appB"),
        ]
        return entries
