#!/usr/bin/env python3
"""Build the ~15-page project review report from Markdown + diagrams.

Usage:
    .venv/bin/python scripts/project_review_report.py [in.md] [out.pdf]
"""

from __future__ import annotations

import html
import re
import sys
from pathlib import Path

from PIL import Image as PILImage
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import (BaseDocTemplate, Frame, Image, KeepTogether,
                                NextPageTemplate, PageBreak, PageTemplate,
                                Paragraph, Preformatted, Spacer, Table,
                                TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents

ROOT = Path(__file__).resolve().parent.parent
IN_DEFAULT = ROOT / "docs" / "review" / "review_report_content.md"
OUT_DEFAULT = Path("/home/j4zzer/Downloads/Final Year project /"
                   "Midfield_Capital_Project_Review_Report.pdf")

NAVY = colors.HexColor("#123a5f")
ACCENT = colors.HexColor("#9c1c1c")
INK = colors.HexColor("#0f172a")
MUTED = colors.HexColor("#5b6573")
SOFT = colors.HexColor("#f2f5f9")
LINE = colors.HexColor("#c7d0dc")

TITLE = "Context-Aware Agentic AI Framework for Automated VAPT"
SUBTITLE = "Using Multi-Agent Systems and RAG"
TEAM = [
    ("Chandrasekar K", "23BAD022"),
    ("Gurunathan R", "23BCS051"),
    ("Jaswin R", "23BCS062"),
    ("Mathavamoorthi R", "23BCS086"),
]
REPORT_LABEL = "Project Review Report"
DATE_LINE = "November 2026"

LM = RM = 19 * mm
TM = 20 * mm
BM = 16 * mm


class ReviewDoc(BaseDocTemplate):
    def afterFlowable(self, flowable):
        if isinstance(flowable, Paragraph) and flowable.style.name == "H1":
            text = flowable.getPlainText()
            slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:48]
            key = f"sec-{slug}"
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(text, key, level=0, closed=False)
            self.notify("TOCEntry", (0, text, self.page, key))


class NumberedCanvas(rl_canvas.Canvas):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._states = []

    def showPage(self):
        self._states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._states)
        for state in self._states:
            self.__dict__.update(state)
            self._decorate(total)
            super().showPage()
        super().save()

    def _decorate(self, total):
        page = self._pageNumber
        if page == 1:
            return
        self.saveState()
        self.setStrokeColor(LINE)
        self.setLineWidth(0.5)
        top = A4[1] - 12 * mm
        self.line(LM, top, A4[0] - RM, top)
        self.setFont("Helvetica", 7.2)
        self.setFillColor(MUTED)
        self.drawString(LM, top + 2.2 * mm, "MIDFIELD CAPITAL  ·  PROJECT REVIEW")
        self.drawRightString(A4[0] - RM, top + 2.2 * mm, DATE_LINE.upper())
        self.line(LM, 12.5 * mm, A4[0] - RM, 12.5 * mm)
        self.setFont("Helvetica", 7.2)
        self.drawString(LM, 8.4 * mm,
                        "Context-aware agentic VAPT  ·  review report")
        self.drawRightString(A4[0] - RM, 8.4 * mm,
                             f"Page {page} of {total}")
        self.restoreState()


def build_styles() -> dict:
    ss = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=ss["BodyText"], fontName="Helvetica",
                          fontSize=9.5, leading=13.6, spaceAfter=4.2,
                          textColor=INK, alignment=4)
    lead = ParagraphStyle("lead", parent=body, fontSize=10.3, leading=15.2,
                          textColor=colors.HexColor("#1f2937"))
    h1 = ParagraphStyle("H1", parent=ss["Heading1"], fontName="Helvetica-Bold",
                        fontSize=16.5, leading=20, spaceBefore=8,
                        spaceAfter=7, textColor=NAVY, keepWithNext=1)
    h2 = ParagraphStyle("H2", parent=ss["Heading2"], fontName="Helvetica-Bold",
                        fontSize=11.6, leading=14.5, spaceBefore=8,
                        spaceAfter=3.5, textColor=ACCENT, keepWithNext=1)
    h3 = ParagraphStyle("H3", parent=ss["Heading3"], fontName="Helvetica-Bold",
                        fontSize=9.8, leading=12.5, spaceBefore=5,
                        spaceAfter=2, textColor=INK, keepWithNext=1)
    bullet = ParagraphStyle("Bullet", parent=body, leftIndent=12,
                            bulletIndent=2, spaceAfter=2.2)
    caption = ParagraphStyle("Caption", parent=body, fontName="Helvetica-Oblique",
                             fontSize=8.2, leading=11, textColor=MUTED,
                             spaceBefore=1.5, spaceAfter=7, alignment=TA_CENTER)
    cell = ParagraphStyle("Cell", parent=body, fontSize=8.2, leading=10.8,
                          spaceAfter=0, alignment=0)
    cellh = ParagraphStyle("CellH", parent=cell, fontName="Helvetica-Bold",
                           textColor=colors.white)
    quote = ParagraphStyle("Quote", parent=body, fontSize=9.2, leading=13,
                           leftIndent=8, rightIndent=6, spaceBefore=3,
                           spaceAfter=6)
    code = ParagraphStyle("Code", parent=ss["Code"], fontName="Courier",
                          fontSize=7.8, leading=10.2, textColor=colors.white)
    toc0 = ParagraphStyle("TOC0", parent=body, fontName="Helvetica-Bold",
                          fontSize=10.2, leading=17, spaceBefore=2)
    toc1 = ParagraphStyle("TOC1", parent=body, fontSize=8.8, leading=12.5,
                          leftIndent=14, textColor=MUTED)
    leadout = ParagraphStyle("LeadOut", parent=lead, spaceBefore=2,
                             spaceAfter=8)
    toctitle = ParagraphStyle("TOCTitle", parent=h1)
    return dict(body=body, lead=lead, h1=h1, h2=h2, h3=h3, bullet=bullet,
                caption=caption, cell=cell, cellh=cellh, quote=quote,
                code=code, toc0=toc0, toc1=toc1, leadout=leadout,
                toctitle=toctitle)


def _inline(text: str) -> str:
    t = html.escape(text)
    t = re.sub(r"`([^`]+)`",
               r'<font face="Courier" size="8.1" color="#7c2d2d">\1</font>', t)
    while "**" in t:
        t = t.replace("**", "<b>", 1).replace("**", "</b>", 1)
    t = re.sub(r"(?<![\w*])\*([^*\n]+)\*(?![\w*])", r"<i>\1</i>", t)
    return t


def _column_widths(rows: list[list[str]], total: float) -> list[float]:
    ncols = max(len(r) for r in rows)
    mins: list[float] = []
    weights: list[float] = []
    for i in range(ncols):
        token_w = 0.0
        longest = 0
        for r in rows:
            cell = r[i] if i < len(r) else ""
            plain = html.unescape(re.sub(r"<[^>]+>", "", _inline(cell)))
            longest = max(longest, len(plain))
            for token in plain.split():
                font = "Helvetica"
                if len(token) > 10 and ("/" in token or "_" in token
                                        or token.count(".") >= 2):
                    font = "Courier"
                token_w = max(token_w, stringWidth(token, font, 8.2))
        floor = max(token_w + 8.0, total * 0.07)
        mins.append(min(floor, total * 0.27))
        weights.append(max(longest, 12))
    if sum(mins) > total:
        scale = total / sum(mins)
        mins = [m * scale for m in mins]
    extra = total - sum(mins)
    wsum = sum(weights)
    return [mins[i] + extra * weights[i] / wsum for i in range(ncols)]


def _make_table(rows: list[list[str]], st: dict, width: float) -> Table:
    head = rows[0]
    ncols = len(head)
    data = [[Paragraph(_inline(c), st["cellh"]) for c in head]]
    for r in rows[1:]:
        r = r + [""] * (ncols - len(r))
        data.append([Paragraph(_inline(c), st["cell"]) for c in r[:ncols]])
    table = Table(data, colWidths=_column_widths(rows, width),
                  repeatRows=1, hAlign="LEFT")
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, SOFT]),
        ("GRID", (0, 0), (-1, -1), 0.35, LINE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 2.6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2.8),
    ]))
    return table


def _make_quote(text: str, st: dict, width: float) -> Table:
    cell = Paragraph(_inline(text), st["quote"])
    table = Table([[cell]], colWidths=[width], hAlign="LEFT")
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), SOFT),
        ("LINEBEFORE", (0, 0), (0, -1), 2.2, ACCENT),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    return table


def _make_codeblock(text: str, st: dict, width: float) -> Table:
    pre = Preformatted(text, st["code"])
    table = Table([[pre]], colWidths=[width], hAlign="LEFT")
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0d1117")),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    return table


def _make_figure(path: Path, caption: str, st: dict, width: float,
                 max_height: float = 150 * mm) -> KeepTogether:
    if not path.is_file():
        raise SystemExit(f"figure not found: {path}")
    with PILImage.open(path) as im:
        iw, ih = im.size
    draw_w = width
    draw_h = draw_w * ih / iw
    if draw_h > max_height:
        draw_h = max_height
        draw_w = draw_h * iw / ih
    image = Image(str(path), width=draw_w, height=draw_h)
    image.hAlign = "CENTER"
    return KeepTogether([
        Spacer(1, 3),
        image,
        Paragraph(_inline(caption), st["caption"]),
    ])


def _draw_cover_band(canv, doc):
    canv.saveState()
    canv.setFillColor(NAVY)
    canv.rect(0, A4[1] - 42 * mm, A4[0], 42 * mm, stroke=0, fill=1)
    canv.setFillColor(ACCENT)
    canv.rect(0, A4[1] - 44 * mm, A4[0], 2 * mm, stroke=0, fill=1)
    canv.setFillColor(colors.white)
    canv.setFont("Helvetica", 8.5)
    canv.drawString(LM, A4[1] - 14 * mm, "MIDFIELD CAPITAL  ·  PROJECT REVIEW")
    canv.setFont("Helvetica-Bold", 9.5)
    canv.drawRightString(A4[0] - RM, A4[1] - 14 * mm, DATE_LINE.upper())
    canv.setFont("Helvetica", 8.5)
    canv.setFillColor(colors.HexColor("#c9d6e5"))
    canv.drawString(LM, A4[1] - 21 * mm,
                    "Fully local multi-agent VAPT · organizational-RAG context · human-in-the-loop")
    canv.restoreState()


def _cover(st: dict, width: float) -> list:
    flow: list = [Spacer(1, 18 * mm)]
    flow.append(Paragraph(
        f'<font size="9.5" color="#9c1c1c"><b>{REPORT_LABEL.upper()}</b></font>',
        ParagraphStyle("cl", parent=st["body"], spaceAfter=4)))
    flow.append(Paragraph(
        f'<font size="23" color="#0f172a"><b>{TITLE}</b></font>',
        ParagraphStyle("ct", parent=st["h1"], leading=28, spaceBefore=0,
                       spaceAfter=4)))
    flow.append(Paragraph(
        f'<font size="13" color="#123a5f">{SUBTITLE}</font>',
        ParagraphStyle("cs", parent=st["body"], spaceBefore=2, spaceAfter=10)))
    rule = Table([[""]], colWidths=[width], rowHeights=[1.2])
    rule.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), ACCENT),
                              ("LEFTPADDING", (0, 0), (-1, -1), 0),
                              ("RIGHTPADDING", (0, 0), (-1, -1), 0)]))
    flow.append(rule)
    flow.append(Spacer(1, 8 * mm))
    flow.append(Paragraph(
        "A review of the work completed on the Midfield Capital fintech test "
        "estate: the five-agent pipeline, the organizational knowledge base, "
        "the Docker lab, the evaluation evidence, and the defects that remain.",
        st["leadout"]))
    flow.append(Spacer(1, 22 * mm))
    flow.append(Paragraph(
        f'<font size="9" color="#5b6573"><b>PREPARED BY</b></font>',
        ParagraphStyle("cp", parent=st["body"], spaceAfter=5)))
    team_rows = [
        [Paragraph(f"<b>{html.escape(n)}</b>", st["cell"]),
         Paragraph(html.escape(r), st["cell"])]
        for n, r in TEAM
    ]
    team = Table(team_rows, colWidths=[width * 0.42, width * 0.30],
                 hAlign="LEFT")
    team.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 1.6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 1.6),
        ("LINEBELOW", (0, 0), (-1, -2), 0.3, colors.HexColor("#e2e8f0")),
    ]))
    flow.append(team)
    flow.append(Spacer(1, 20 * mm))
    flow.append(Paragraph(
        f'<font size="9" color="#5b6573">Version 1.0  ·  {DATE_LINE}  ·  '
        "Evidence cut-off: 18 November 2026</font>",
        ParagraphStyle("cf", parent=st["body"])))
    flow.append(NextPageTemplate("body"))
    flow.append(PageBreak())
    return flow


def _toc_page(toc: TableOfContents, st: dict, width: float) -> list:
    flow: list = [Paragraph("Contents", st["toctitle"]), Spacer(1, 1 * mm), toc]
    flow.append(Spacer(1, 9 * mm))
    control = [
        ["Document", "Project review report (companion to the technical report)"],
        ["Version / status", "1.0 · final for review"],
        ["Prepared by", "Chandrasekar K, Gurunathan R, Jaswin R, Mathavamoorthi R"],
        ["Date / cut-off", "18 November 2026"],
        ["Evidence base", "Repository tests, lab smoke suite, live evaluation runs, "
                          "pipeline session artifacts"],
    ]
    cell = st["cell"]
    rows = [[Paragraph(f"<b>{html.escape(a)}</b>", cell),
             Paragraph(_inline(b), cell)] for a, b in control]
    table = Table(rows, colWidths=[width * 0.22, width * 0.78], hAlign="LEFT")
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), SOFT),
        ("GRID", (0, 0), (-1, -1), 0.35, LINE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    flow.append(table)
    flow.append(Spacer(1, 6 * mm))
    flow.append(Paragraph(
        "This review is deliberately short. Section 2 lists what is finished, "
        "section 3 and section 4 explain the two diagrams, section 7 gives the "
        "evaluation evidence, and section 8 states what is still weak. The "
        "46-page technical report remains the detailed reference for "
        "implementation, code paths and per-finding walkthroughs.",
        st["body"]))
    flow.append(PageBreak())
    return flow


def parse(md: str, st: dict, width: float, toc: TableOfContents) -> list:
    flow: list = []
    lines = md.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i].rstrip()
        if raw.startswith("%%COVER%%"):
            flow += _cover(st, width)
            i += 1
            continue
        if raw.startswith("%%TOC%%"):
            flow += _toc_page(toc, st, width)
            i += 1
            continue
        if raw.strip() == "!PAGEBREAK":
            flow.append(PageBreak())
            i += 1
            continue
        if raw.startswith("```"):
            block: list[str] = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                block.append(lines[i])
                i += 1
            i += 1
            flow.append(_make_codeblock("\n".join(block) or " ", st, width))
            flow.append(Spacer(1, 5))
            continue
        if raw.startswith("!FIGURE:"):
            payload = raw[len("!FIGURE:"):]
            rel, _, caption = payload.partition("|")
            fig = _make_figure(ROOT / rel.strip(), caption.strip(), st,
                               width)
            flow.append(fig)
            i += 1
            continue
        if raw.startswith("| ") and i + 1 < len(lines) and \
                set(lines[i + 1].replace("|", "").replace(" ", "")) <= {"-", ":"}:
            rows: list[list[str]] = []
            while i < len(lines) and lines[i].startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                if not set("".join(cells)) <= {"-", ":", ""}:
                    rows.append(cells)
                i += 1
            table = _make_table(rows, st, width)
            flow.append(KeepTogether([table, Spacer(1, 6)]))
            continue
        if raw.startswith("# "):
            flow.append(Paragraph(_inline(raw[2:]), st["h1"]))
            i += 1
            continue
        if raw.startswith("## "):
            flow.append(Paragraph(_inline(raw[3:]), st["h2"]))
            i += 1
            continue
        if raw.startswith("### "):
            flow.append(Paragraph(_inline(raw[4:]), st["h3"]))
            i += 1
            continue
        if raw.startswith("> "):
            flow.append(_make_quote(raw[2:], st, width))
            flow.append(Spacer(1, 3))
            i += 1
            continue
        m = re.match(r"^(\s*)[-*] (.*)$", raw)
        if m:
            flow.append(Paragraph(
                _inline(m.group(2)),
                ParagraphStyle("b", parent=st["bullet"],
                               leftIndent=12 + len(m.group(1)) * 2),
                bulletText="•"))
            i += 1
            continue
        m = re.match(r"^(\d+)\. (.*)$", raw)
        if m:
            flow.append(Paragraph(
                _inline(m.group(2)), st["bullet"],
                bulletText=f"{m.group(1)}."))
            i += 1
            continue
        if not raw.strip():
            flow.append(Spacer(1, 2))
            i += 1
            continue
        style = st["leadout"] if raw.startswith("!LEAD ") else st["body"]
        text = raw[len("!LEAD "):] if raw.startswith("!LEAD ") else raw
        flow.append(Paragraph(_inline(text), style))
        i += 1
    return flow


def main() -> int:
    md_path = Path(sys.argv[1]) if len(sys.argv) > 1 else IN_DEFAULT
    out_path = Path(sys.argv[2]) if len(sys.argv) > 2 else OUT_DEFAULT
    out_path.parent.mkdir(parents=True, exist_ok=True)
    st = build_styles()
    width = A4[0] - LM - RM

    toc = TableOfContents()
    toc.levelStyles = [st["toc0"], st["toc1"]]
    toc.dotsMinLevel = 0

    md = md_path.read_text(encoding="utf-8")
    story = parse(md, st, width, toc)

    doc = ReviewDoc(
        str(out_path), pagesize=A4, leftMargin=LM, rightMargin=RM,
        topMargin=TM, bottomMargin=BM,
        title=REPORT_LABEL, author="Chandrasekar K; Gurunathan R; Jaswin R; "
        "Mathavamoorthi R",
        subject=TITLE, creator="project_review_report.py",
    )
    cover_frame = Frame(LM, BM, width, A4[1] - 50 * mm - BM, id="cover")
    body_frame = Frame(LM, BM, width, A4[1] - TM - BM, id="body")
    doc.addPageTemplates([
        PageTemplate(id="cover", frames=[cover_frame], onPage=_draw_cover_band),
        PageTemplate(id="body", frames=[body_frame]),
    ])

    doc.multiBuild(story, canvasmaker=NumberedCanvas)
    print(f"PDF written: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
