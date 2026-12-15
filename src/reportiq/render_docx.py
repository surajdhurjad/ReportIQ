"""DOCX renderer built on python-docx: the same professional standard layout as the HTML report."""
from __future__ import annotations

import io
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Mm, Pt, RGBColor
from PIL import Image

from . import __version__
from .charts import severity_chart_png
from .models import (
    CVSS_RANGES,
    SEVERITY_COLORS,
    SEVERITY_DEFINITIONS,
    SEVERITY_ORDER,
    TIMEFRAMES,
    Report,
)
from .render_html import first_line
from .textblocks import parse_blocks

TEXT_WIDTH_MM = 170          # A4 (210 mm) minus 20 mm margins
SOFT = "F2F5F8"
MUTED = RGBColor(0x5D, 0x6B, 0x7A)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
DARK = RGBColor(0x1D, 0x27, 0x33)
RED = RGBColor(0xB7, 0x1C, 0x1C)

# pPr / tcPr children that must come after a newly inserted pBdr / shd (schema order)
_AFTER_PBDR = ("w:shd", "w:tabs", "w:suppressAutoHyphens", "w:spacing", "w:ind", "w:contextualSpacing", "w:jc",
               "w:outlineLvl", "w:rPr")
_AFTER_SHD = ("w:tabs", "w:suppressAutoHyphens", "w:spacing", "w:ind", "w:contextualSpacing", "w:jc",
              "w:outlineLvl", "w:rPr")


def _on_severity(severity: str) -> RGBColor:
    """Readable text colour on a severity fill (dark on the amber Medium)."""
    return DARK if severity == "Medium" else WHITE


def _rgb(hex_color: str) -> RGBColor:
    h = hex_color.lstrip("#")
    return RGBColor(int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))


# ---------------------------------------------------------------------------
# low-level helpers
# ---------------------------------------------------------------------------
def _shade_cell(cell, fill: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill.lstrip("#"))
    tc_pr.append(shd)


def _shade_paragraph(paragraph, fill: str) -> None:
    ppr = paragraph._p.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    ppr.insert_element_before(shd, *_AFTER_SHD)


def _bottom_border(style_or_paragraph_pr, color: str, size: int = 12) -> None:
    border = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), str(size))
    bottom.set(qn("w:space"), "2")
    bottom.set(qn("w:color"), color.lstrip("#"))
    border.append(bottom)
    style_or_paragraph_pr.insert_element_before(border, *_AFTER_PBDR)


def _field(paragraph, instruction: str, placeholder: str = "1", size: float | None = None) -> None:
    """Insert a Word field (PAGE, NUMPAGES, ...) with a cached placeholder result."""
    def run_with(element):
        run = paragraph.add_run()
        if size:
            run.font.size = Pt(size)
        run._r.append(element)
        return run

    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    run_with(begin)
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = f" {instruction} "
    run_with(instr)
    separate = OxmlElement("w:fldChar")
    separate.set(qn("w:fldCharType"), "separate")
    run_with(separate)
    shown = paragraph.add_run(placeholder)
    if size:
        shown.font.size = Pt(size)
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    run_with(end)


def _fixed_row(row, header: bool = False) -> None:
    pr = row._tr.get_or_add_trPr()
    pr.append(OxmlElement("w:cantSplit"))
    if header:
        pr.append(OxmlElement("w:tblHeader"))


def _cell_text(cell, text: str, bold: bool = False, color: RGBColor | None = None, size: float = 9,
               mono: bool = False) -> None:
    cell.text = ""
    paragraph = cell.paragraphs[0]
    paragraph.paragraph_format.space_after = Pt(1)
    paragraph.paragraph_format.space_before = Pt(1)
    run = paragraph.add_run(text)
    run.bold = bold
    run.font.size = Pt(size)
    if color is not None:
        run.font.color.rgb = color
    if mono:
        run.font.name = "Consolas"


def _set_widths(table, fractions: list[float]) -> None:
    table.autofit = False
    total = TEXT_WIDTH_MM
    for index, fraction in enumerate(fractions):
        width = Mm(total * fraction)
        table.columns[index].width = width
        for row in table.rows:
            row.cells[index].width = width


class _Builder:
    def __init__(self, report: Report) -> None:
        self.report = report
        self.eng = report.engagement
        self.accent = self.eng.accent_color
        self.accent_rgb = _rgb(self.accent)
        self.doc = Document()
        self._page_setup()
        self._styles()

    # ---- document setup -------------------------------------------------
    def _page_setup(self) -> None:
        section = self.doc.sections[0]
        section.page_width, section.page_height = Mm(210), Mm(297)
        section.left_margin = section.right_margin = Mm(20)
        section.top_margin, section.bottom_margin = Mm(24), Mm(22)
        section.different_first_page_header_footer = True  # no header/footer on the cover
        eng = self.eng

        header = section.header.paragraphs[0]
        header.style = self.doc.styles["Normal"]
        header.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        run = header.add_run(eng.title)
        run.font.size = Pt(8)
        run.font.color.rgb = MUTED

        footer = section.footer.paragraphs[0]
        footer.style = self.doc.styles["Normal"]  # the default Footer style carries its own tab stops
        footer.paragraph_format.tab_stops.add_tab_stop(Mm(TEXT_WIDTH_MM), WD_TAB_ALIGNMENT.RIGHT)
        run = footer.add_run(f"{eng.classification}  |  {eng.client}\tPage ")
        run.font.size = Pt(8)
        run.font.color.rgb = MUTED
        _field(footer, "PAGE", "1", 8)
        tail = footer.add_run(" of ")
        tail.font.size = Pt(8)
        tail.font.color.rgb = MUTED
        _field(footer, "NUMPAGES", "1", 8)

        props = self.doc.core_properties
        props.title = eng.title
        props.author = eng.tester
        props.subject = f"Prepared for {eng.client}"
        props.keywords = "penetration test, security assessment, ReportIQ"
        props.comments = f"Generated with ReportIQ {__version__}"

    def _styles(self) -> None:
        styles = self.doc.styles
        normal = styles["Normal"]
        normal.font.name = "Calibri"
        normal.font.size = Pt(10.5)
        normal.paragraph_format.space_after = Pt(6)
        normal.paragraph_format.line_spacing = 1.12
        heading_specs = (("Heading 1", 17, 0, 10), ("Heading 2", 13, 16, 6), ("Heading 3", 11.5, 12, 4))
        for name, size, before, after in heading_specs:
            style = styles[name]
            style.font.name = "Calibri"
            style.font.size = Pt(size)
            style.font.bold = True
            style.font.color.rgb = self.accent_rgb
            style.paragraph_format.space_before = Pt(before)
            style.paragraph_format.space_after = Pt(after)
            style.paragraph_format.keep_with_next = True
        _bottom_border(styles["Heading 1"].element.get_or_add_pPr(), self.accent)

    # ---- generic building blocks -----------------------------------------
    def heading(self, text: str, level: int = 1, page_break: bool = False) -> None:
        if page_break:
            self.doc.add_page_break()
        self.doc.add_heading(text, level)

    def front_heading(self, text: str) -> None:
        """Heading that is not part of the table of contents."""
        paragraph = self.doc.add_paragraph()
        paragraph.paragraph_format.space_after = Pt(10)
        paragraph.paragraph_format.keep_with_next = True
        run = paragraph.add_run(text)
        run.bold = True
        run.font.size = Pt(17)
        run.font.color.rgb = self.accent_rgb
        _bottom_border(paragraph._p.get_or_add_pPr(), self.accent)

    def label(self, text: str) -> None:
        paragraph = self.doc.add_paragraph()
        paragraph.paragraph_format.space_before = Pt(9)
        paragraph.paragraph_format.space_after = Pt(2)
        paragraph.paragraph_format.keep_with_next = True
        run = paragraph.add_run(text.upper())
        run.bold = True
        run.font.size = Pt(8.5)
        run.font.color.rgb = self.accent_rgb

    def inline(self, paragraph, text: str, size: float | None = None) -> None:
        for index, chunk in enumerate(text.split("`")):
            if not chunk:
                continue
            run = paragraph.add_run(chunk)
            if size:
                run.font.size = Pt(size)
            if index % 2 == 1:
                run.font.name = "Consolas"
                run.font.size = Pt(9.5)

    def blocks(self, text: str) -> None:
        for kind, payload in parse_blocks(text):
            if kind == "p":
                self.inline(self.doc.add_paragraph(), payload)
            elif kind == "ul":
                for item in payload:
                    self.inline(self.doc.add_paragraph(style="List Bullet"), item)
            elif kind == "ol":
                # Manual numbering: Word's "List Number" style shares one counter across the whole
                # document, so numbers would leak from one finding into the next.
                start, entries = payload
                for offset, item in enumerate(entries):
                    para = self.doc.add_paragraph()
                    para.paragraph_format.left_indent = Inches(0.35)
                    para.paragraph_format.first_line_indent = Inches(-0.25)
                    para.paragraph_format.space_after = Pt(3)
                    self.inline(para, f"{start + offset}.\t{item}")
            else:
                para = self.doc.add_paragraph()
                para.paragraph_format.space_after = Pt(6)
                run = para.add_run(payload)
                run.font.name = "Consolas"
                run.font.size = Pt(8.5)
                _shade_paragraph(para, SOFT)

    def bullets(self, items: list[str], mono: bool = False) -> None:
        for item in items:
            para = self.doc.add_paragraph(style="List Bullet")
            run = para.add_run(item)
            if mono:
                run.font.name = "Consolas"
                run.font.size = Pt(9.5)

    def table(self, headers: list[str], rows: list[list], fractions: list[float], severity_col: int | None = None,
              size: float = 9) -> None:
        table = self.doc.add_table(rows=1, cols=len(headers))
        table.style = "Table Grid"
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        for cell, text in zip(table.rows[0].cells, headers, strict=True):
            _cell_text(cell, text.upper(), bold=True, color=WHITE, size=8)
            _shade_cell(cell, self.accent)
        _fixed_row(table.rows[0], header=True)
        for values in rows:
            row = table.add_row()
            _fixed_row(row)
            for index, (cell, value) in enumerate(zip(row.cells, values, strict=True)):
                if index == severity_col and str(value) in SEVERITY_COLORS:
                    _cell_text(cell, str(value), bold=True, color=_on_severity(str(value)), size=8.5)
                    _shade_cell(cell, SEVERITY_COLORS[str(value)])
                else:
                    _cell_text(cell, str(value), size=size)
        _set_widths(table, fractions)
        self.doc.add_paragraph().paragraph_format.space_after = Pt(2)

    @staticmethod
    def _keep_together(table) -> None:
        """Ask Word to keep every row of a table on the same page as the next one."""
        for row in table.rows:
            for cell in row.cells:
                for para in cell.paragraphs:
                    para.paragraph_format.keep_with_next = True

    def kv_table(self, rows: list[tuple[str, str]], mono_keys: tuple[str, ...] = (), keep: bool = False) -> None:
        table = self.doc.add_table(rows=0, cols=2)
        table.style = "Table Grid"
        for key, value in rows:
            row = table.add_row()
            _fixed_row(row)
            _cell_text(row.cells[0], key, bold=True, size=9)
            _shade_cell(row.cells[0], SOFT)
            _cell_text(row.cells[1], value, size=9, mono=key in mono_keys)
        _set_widths(table, [0.28, 0.72])
        if keep:
            self._keep_together(table)
        self.doc.add_paragraph().paragraph_format.space_after = Pt(2)

    # ---- sections ---------------------------------------------------------
    def cover(self) -> None:
        eng = self.eng
        bar = self.doc.add_table(rows=1, cols=1)
        bar.rows[0].height = Mm(3)
        _shade_cell(bar.rows[0].cells[0], self.accent)
        _set_widths(bar, [1.0])
        self.doc.add_paragraph()
        if eng.logo:
            self._picture(eng.logo, max_width_in=2.2, align=WD_ALIGN_PARAGRAPH.LEFT)
        if eng.company:
            run = self.doc.add_paragraph().add_run(eng.company)
            run.bold = True
            run.font.size = Pt(13)
            run.font.color.rgb = self.accent_rgb
        for _ in range(4):
            self.doc.add_paragraph()
        tag = self.doc.add_paragraph().add_run(eng.classification.upper())
        tag.bold = True
        tag.font.size = Pt(9.5)
        tag.font.color.rgb = RED
        title = self.doc.add_paragraph()
        title.paragraph_format.space_after = Pt(4)
        run = title.add_run(eng.title)
        run.bold = True
        run.font.size = Pt(30)
        run.font.color.rgb = self.accent_rgb
        sub = self.doc.add_paragraph().add_run(f"Prepared for {eng.client}")
        sub.font.size = Pt(15)
        sub.font.color.rgb = MUTED
        self.doc.add_paragraph()
        rows = [("Version", eng.version)]
        if eng.issue_date:
            rows.append(("Issue date", eng.issue_date))
        rows.append(("Prepared by", eng.tester))
        if eng.reviewer:
            rows.append(("Reviewed by", eng.reviewer))
        if eng.start_date:
            rows.append(("Testing window", eng.start_date + (f" to {eng.end_date}" if eng.end_date else "")))
        for key, value in rows:
            para = self.doc.add_paragraph()
            para.paragraph_format.space_after = Pt(2)
            key_run = para.add_run(f"{key}\t")
            key_run.font.color.rgb = MUTED
            para.paragraph_format.tab_stops.add_tab_stop(Mm(38))
            para.add_run(value)
        for _ in range(7):
            self.doc.add_paragraph()
        note = self.doc.add_paragraph().add_run(
            f"{eng.classification}. This document contains confidential information intended only for {eng.client}."
        )
        note.font.size = Pt(8.5)
        note.font.color.rgb = MUTED

    def document_control(self) -> None:
        eng = self.eng
        self.doc.add_page_break()
        self.front_heading("Document Control")
        rows = [("Document title", eng.title), ("Client", eng.client), ("Version", eng.version)]
        if eng.issue_date:
            rows.append(("Issue date", eng.issue_date))
        rows.append(("Classification", eng.classification))
        rows.append(("Author", eng.tester + (f", {eng.company}" if eng.company else "")))
        if eng.reviewer:
            rows.append(("Reviewer", eng.reviewer))
        if eng.start_date:
            rows.append(("Testing window", eng.start_date + (f" to {eng.end_date}" if eng.end_date else "")))
        self.kv_table(rows)
        if eng.version_history:
            self.heading("Version History", 3)
            self.table(["Version", "Date", "Author", "Changes"],
                       [[v.version, v.date, v.author, v.changes] for v in eng.version_history],
                       [0.12, 0.2, 0.22, 0.46])
        if eng.contacts:
            self.heading("Contacts", 3)
            self.table(["Name", "Role", "Email"], [[c.name, c.role, c.email] for c in eng.contacts], [0.3, 0.3, 0.4])
        if eng.distribution:
            self.heading("Distribution", 3)
            self.bullets(eng.distribution)
        self.heading("Confidentiality and Disclaimer", 3)
        self.blocks(eng.disclaimer_text)

    def table_of_contents(self) -> None:
        self.doc.add_page_break()
        self.front_heading("Table of Contents")
        entries = self.report.toc()
        last = len(entries) - 1
        for index, (level, number, title, _anchor) in enumerate(entries):
            para = self.doc.add_paragraph()
            para.paragraph_format.space_after = Pt(3)
            para.paragraph_format.left_indent = Mm(0 if level == 1 else 8)
            if index == 0:  # open the TOC field; the entries below are its cached result
                for kind, text in (("begin", None), ("instr", ' TOC \\o "1-2" \\h \\z \\u '), ("separate", None)):
                    run = para.add_run()
                    if kind == "instr":
                        element = OxmlElement("w:instrText")
                        element.set(qn("xml:space"), "preserve")
                        element.text = text
                    else:
                        element = OxmlElement("w:fldChar")
                        element.set(qn("w:fldCharType"), kind)
                    run._r.append(element)
            run = para.add_run(f"{number}   {title}")
            run.bold = level == 1
            run.font.size = Pt(10.5 if level == 1 else 9.5)
            if index == last:
                end = OxmlElement("w:fldChar")
                end.set(qn("w:fldCharType"), "end")
                para.add_run()._r.append(end)
        note = self.doc.add_paragraph()
        note.paragraph_format.space_before = Pt(10)
        run = note.add_run("In Word: right-click the list above and choose Update Field to add page numbers.")
        run.italic = True
        run.font.size = Pt(8)
        run.font.color.rgb = MUTED

    def executive_summary(self) -> None:
        report = self.report
        self.heading("1  Executive Summary", 1, page_break=True)
        self.heading("1.1  Overview", 2)
        callout = self.doc.add_paragraph()
        callout.add_run(report.risk_statement())
        _shade_paragraph(callout, SOFT)
        if report.executive_summary:
            self.blocks(report.executive_summary)
        self.heading("1.2  Risk Overview", 2)
        para = self.doc.add_paragraph()
        para.add_run("Overall risk rating: ")
        badge = para.add_run(f" {report.overall_risk().upper()} ")
        badge.bold = True
        badge.font.color.rgb = _on_severity(report.overall_risk())
        shading = OxmlElement("w:shd")
        shading.set(qn("w:val"), "clear")
        shading.set(qn("w:color"), "auto")
        shading.set(qn("w:fill"), SEVERITY_COLORS[report.overall_risk()].lstrip("#"))
        badge._r.get_or_add_rPr().append(shading)
        para.add_run(f"   {len(report.findings)} finding(s)")
        self.doc.add_picture(io.BytesIO(severity_chart_png(report.counts())), width=Inches(4.4))
        self.doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
        counts = report.counts()
        self.table(["Severity", "CVSS v3.1 range", "Findings"],
                   [[sev, CVSS_RANGES[sev], counts[sev]] for sev in SEVERITY_ORDER], [0.3, 0.45, 0.25], severity_col=0)
        self.heading("1.3  Key Findings", 2)
        self.table(["ID", "Finding", "Severity", "CVSS", "Fix"],
                   [[f.id, f.title, f.severity, f"{f.score:.1f}" if f.cvss else "N/A", f.target]
                    for f in report.key_findings()], [0.08, 0.42, 0.14, 0.09, 0.27], severity_col=2)
        if report.key_recommendations:
            self.heading("1.4  Strategic Recommendations", 2)
            for number, item in enumerate(report.key_recommendations, start=1):
                para = self.doc.add_paragraph()
                para.paragraph_format.left_indent = Inches(0.35)
                para.paragraph_format.first_line_indent = Inches(-0.25)
                para.add_run(f"{number}.\t{item}")

    def scope_and_method(self) -> None:
        eng = self.eng
        self.heading("2  Scope and Methodology", 1, page_break=True)
        self.heading("2.1  Scope", 2)
        self.label("In scope")
        if eng.scope:
            self.bullets(eng.scope, mono=True)
        else:
            self.doc.add_paragraph("Not specified.")
        if eng.out_of_scope:
            self.label("Out of scope")
            self.bullets(eng.out_of_scope)
        self.heading("2.2  Approach and Standards", 2)
        rows = []
        if eng.testing_approach:
            rows.append(("Testing approach", eng.testing_approach))
        if eng.start_date:
            rows.append(("Testing window", eng.start_date + (f" to {eng.end_date}" if eng.end_date else "")))
        rows.append(("Standards followed", ", ".join(eng.standards) or "Not specified."))
        rows.append(("Tester", eng.tester))
        self.kv_table(rows)
        if eng.methodology:
            self.heading("2.3  Methodology", 2)
            self.blocks(eng.methodology)
        self.heading("2.4  Limitations", 2)
        self.bullets([
            "This is a point-in-time assessment. Systems and threats change after the testing window closes.",
            "Testing covers the scope above only, and a clean result does not prove the absence of other "
            "vulnerabilities.",
        ])
        if eng.limitations:
            self.blocks(eng.limitations)

    def risk_methodology(self) -> None:
        self.heading("3  Risk Rating Methodology", 1)
        self.doc.add_paragraph(
            "Each finding is scored with the Common Vulnerability Scoring System (CVSS) version 3.1 base metrics, "
            "published by FIRST. The score reflects how easily the issue can be exploited and how much damage it can "
            "cause. The qualitative rating and the recommended remediation timeframe follow from the score."
        )
        self.table(["Rating", "CVSS v3.1", "Meaning", "Fix"],
                   [[sev, CVSS_RANGES[sev], SEVERITY_DEFINITIONS[sev], TIMEFRAMES[sev][1]] for sev in SEVERITY_ORDER],
                   [0.15, 0.17, 0.5, 0.18], severity_col=0)

    def summary_of_findings(self) -> None:
        self.heading("4  Summary of Findings", 1)
        self.table(["ID", "Finding", "Severity", "CVSS", "Status"],
                   [[f.id, f.title, f.severity, f"{f.score:.1f}" if f.cvss else "N/A", f.status]
                    for f in self.report.findings], [0.08, 0.42, 0.15, 0.09, 0.26], severity_col=2)

    def detailed_findings(self) -> None:
        self.heading("5  Detailed Findings", 1, page_break=True)
        for number, f in enumerate(self.report.findings, start=1):
            self.heading(f"5.{number}  {f.id}: {f.title}", 2)
            banner = self.doc.add_table(rows=1, cols=3)
            banner.style = "Table Grid"
            _cell_text(banner.rows[0].cells[0], f.severity.upper(), bold=True, color=_on_severity(f.severity), size=10)
            _shade_cell(banner.rows[0].cells[0], SEVERITY_COLORS[f.severity])
            _cell_text(banner.rows[0].cells[1], f"CVSS {f.score:.1f}" if f.cvss else "Not scored", bold=True, size=10)
            _cell_text(banner.rows[0].cells[2], f"Fix: {f.priority} ({f.target})", size=9)
            for cell in banner.rows[0].cells[1:]:
                _shade_cell(cell, SOFT)
            _set_widths(banner, [0.2, 0.2, 0.6])
            self._keep_together(banner)
            spacer = self.doc.add_paragraph()
            spacer.paragraph_format.space_after = Pt(0)
            spacer.paragraph_format.keep_with_next = True
            rows = []
            if f.affected:
                rows.append(("Affected", "\n".join(f.affected)))
            if f.cvss:
                rows.append(("CVSS vector", f.cvss.vector))
            tags = f.cwe + f.owasp + f.mitre_attack
            if tags:
                rows.append(("Classification", ", ".join(tags)))
            rows.append(("Owner / status", f"{f.owner or 'Unassigned'} / {f.status}"))
            self.kv_table(rows, mono_keys=("CVSS vector",), keep=True)
            self.label("Description")
            self.blocks(f.description)
            if f.impact:
                self.label("Impact")
                self.blocks(f.impact)
            if f.steps_to_reproduce:
                self.label("Steps to reproduce")
                self.blocks(f.steps_to_reproduce)
            for ev in f.evidence:
                self._picture(ev.path, max_width_in=6.2)
                if ev.caption:
                    cap = self.doc.add_paragraph()
                    run = cap.add_run(ev.caption)
                    run.italic = True
                    run.font.size = Pt(8.5)
                    run.font.color.rgb = MUTED
            self.label("Remediation")
            self.blocks(f.remediation)
            if f.references:
                self.label("References")
                self.bullets(f.references)

    def roadmap(self) -> None:
        self.heading("6  Remediation Roadmap", 1, page_break=True)
        self.doc.add_paragraph(
            "Findings are grouped by recommended priority. Timeframes are counted from the date this report is issued."
        )
        for priority, target, items in self.report.roadmap():
            self.heading(f"{priority} ({target})", 3)
            self.table(["ID", "Finding", "First action", "Owner", "Status"],
                       [[f.id, f.title, first_line(f.remediation), f.owner or "Unassigned", f.status] for f in items],
                       [0.08, 0.24, 0.38, 0.16, 0.14])

    def appendices(self) -> None:
        self.heading("Appendix A: Tools Used", 1, page_break=True)
        if self.eng.tools:
            self.bullets(self.eng.tools)
        else:
            self.doc.add_paragraph("Not specified.")
        self.heading("Appendix B: CVSS Metric Breakdown", 1)
        rows = []
        for f in self.report.findings:
            if f.cvss:
                m = dict(f.cvss.describe())
                rows.append([f.id, m["Attack Vector"], m["Attack Complexity"], m["Privileges Required"],
                             m["User Interaction"], m["Scope"], m["Confidentiality"], m["Integrity"],
                             m["Availability"], f"{f.score:.1f}"])
        headers = ["ID", "Vector", "Complexity", "Privileges", "User int.", "Scope", "C", "I", "A", "Score"]
        if rows:
            self.table(headers, rows, [0.07, 0.12, 0.12, 0.12, 0.11, 0.13, 0.07, 0.07, 0.07, 0.07 + 0.05], size=8)
        else:
            self.doc.add_paragraph("No scored findings.")
        end = self.doc.add_paragraph()
        end.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = end.add_run("END OF REPORT")
        run.font.size = Pt(8.5)
        run.font.color.rgb = MUTED

    def _picture(self, path: str, max_width_in: float, align=None) -> None:
        with Image.open(path) as image:
            pixels = image.size[0]
            dpi = (image.info.get("dpi") or (96, 96))[0] or 96
        width = min(max_width_in, pixels / float(dpi))
        self.doc.add_picture(path, width=Inches(max(width, 0.5)))
        if align is not None:
            self.doc.paragraphs[-1].alignment = align

    def build(self) -> Document:
        self.cover()
        self.document_control()
        self.table_of_contents()
        self.executive_summary()
        self.scope_and_method()
        self.risk_methodology()
        self.summary_of_findings()
        self.detailed_findings()
        self.roadmap()
        self.appendices()
        return self.doc


def render_docx(report: Report, output: str | Path) -> None:
    _Builder(report).build().save(str(output))
