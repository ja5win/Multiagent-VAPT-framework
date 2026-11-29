"""Final-Year project report builder: Markdown -> polished PDF.

Converts `scripts/final_report_content.md` into a ~40-page beginner-friendly
PDF with cover page, table of contents, page numbers, tables and code blocks.
Uses the same reportlab stack as the pipeline's report agent (vapt_app/report.py).

Usage:
    .venv/bin/python scripts/final_year_report.py [in.md] [out.pdf]
"""

from __future__ import annotations

import html
import re
import sys
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (BaseDocTemplate, Frame, KeepTogether,
                                PageBreak, PageTemplate, Paragraph,
                                Preformatted, Spacer, Table, TableStyle)

IN_DEFAULT = Path(__file__).resolve().parent / "final_report_content.md"
OUT_DEFAULT = Path("/home/j4zzer/Downloads/Final Year project /"
                   "Context_Aware_VAPT_Final_Project_Report.pdf")

INK = colors.HexColor("#0f172a")
ACCENT = colors.HexColor("#9c1c1c")
SOFT = colors.HexColor("#f2f4f8")
CODE_BG = colors.HexColor("#0d1117")

TITLE = "Context-Aware VAPT Pipeline"
SUBTITLE = ("A 5-Agent, Human-in-the-Loop Penetration-Testing System with an "
            "Organizational RAG Knowledge Base")
AUTHOR = "Final-Year Project · Midfield Capital fintech test estate"


def build_styles() -> dict:
    ss = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=ss["BodyText"], fontSize=10.2,
                          leading=15.4, spaceAfter=5, textColor=INK)
    lead = ParagraphStyle("lead", parent=body, fontSize=11.2, leading=17,
                          textColor=colors.HexColor("#1f2937"))
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], fontSize=21, leading=26,
                        spaceBefore=10, spaceAfter=10,
                        textColor=ACCENT, keepWithNext=1)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=14.5,
                        leading=19, spaceBefore=12, spaceAfter=7,
                        textColor=colors.HexColor("#123a5f"), keepWithNext=1)
    h3 = ParagraphStyle("h3", parent=ss["Heading3"], fontSize=11.8,
                        leading=15, spaceBefore=9, spaceAfter=4,
                        textColor=INK, keepWithNext=1)
    quote = ParagraphStyle("quote", parent=body, leftIndent=14,
                           textColor=colors.HexColor("#374151"),
                           borderPadding=4)
    code = ParagraphStyle("code", parent=ss["Code"], fontName="Courier",
                          fontSize=8.1, leading=10.6, textColor=colors.white)
    cell = ParagraphStyle("cell", parent=body, fontSize=8.9, leading=12,
                          spaceAfter=0)
    cellh = ParagraphStyle("cellh", parent=cell, textColor=colors.white,
                           fontName="Helvetica-Bold")
    caption = ParagraphStyle("caption", parent=body, fontSize=8.8,
                             textColor=colors.HexColor("#6b7280"))
    toc1 = ParagraphStyle("toc1", parent=body, fontSize=11.5, leading=20)
    toc2 = ParagraphStyle("toc2", parent=body, fontSize=9.8, leading=16,
                          leftIndent=16, textColor=colors.HexColor("#374151"))
    return dict(body=body, lead=lead, h1=h1, h2=h2, h3=h3, quote=quote,
                code=code, cell=cell, cellh=cellh, caption=caption,
                toc1=toc1, toc2=toc2)


def _inline(text: str) -> str:
    t = html.escape(text)
    t = re.sub(r"`([^`]+)`",
               r'<font face="Courier" size="9.2" color="#7c2d2d">\1</font>', t)
    while "**" in t:
        t = t.replace("**", "<b>", 1).replace("**", "</b>", 1)
    return t


def _make_table(rows: list[list[str]], st: dict) -> Table:
    head = rows[0]
    data = [[Paragraph(_inline(c), st["cellh"]) for c in head]]
    for r in rows[1:]:
        r = r + [""] * (len(head) - len(r))
        data.append([Paragraph(_inline(c), st["cell"]) for c in r[:len(head)]])
    widths = None
    if len(head) <= 3:
        widths = [None] * len(head)
    t = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#123a5f")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, SOFT]),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c7d0dc")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    return t


def _make_codeblock(text: str, st: dict) -> Table:
    pre = Preformatted(text, st["code"])
    t = Table([[pre]], hAlign="LEFT")
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), CODE_BG),
        ("LEFTPADDING", (0, 0), (-1, -1), 9),
        ("RIGHTPADDING", (0, 0), (-1, -1), 9),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("ROUNDEDCORNERS", [4, 4, 4, 4]),
    ]))
    return t


def _cover(st: dict) -> list:
    flow = [Spacer(1, 78 * mm)]
    flow.append(Paragraph(
        f'<font size="26" color="#9c1c1c"><b>{TITLE}</b></font>',
        ParagraphStyle("ct", parent=st["h1"], alignment=TA_CENTER)))
    flow.append(Spacer(1, 6 * mm))
    flow.append(Paragraph(
        f'<font size="12.5" color="#374151">{SUBTITLE}</font>',
        ParagraphStyle("cs", parent=st["body"], alignment=TA_CENTER)))
    flow.append(Spacer(1, 14 * mm))
    cover_lines = [
        "Simple-English edition · written for a school-student reader",
        "Test estate: the Midfield Capital fintech lab (Docker)",
        "Contents: company topology · vulnerable apps · the 5 agents · the",
        "org-RAG knowledge base · evaluation metrics · project status",
        "",
        f"{AUTHOR}",
    ]
    for ln in cover_lines:
        flow.append(Paragraph(
            f'<font size="10.4" color="#4b5563">{html.escape(ln)}</font>',
            ParagraphStyle("cc", parent=st["body"], alignment=TA_CENTER)))
    flow.append(PageBreak())
    return flow


def _toc(entries: list[tuple[int, str]], st: dict) -> list:
    flow = [Paragraph("Contents", st["h1"]), Spacer(1, 3 * mm)]
    for lvl, text in entries:
        flow.append(Paragraph(_inline(text), st["toc1"] if lvl == 1 else st["toc2"]))
    flow.append(PageBreak())
    return flow


def parse(md: str, st: dict) -> tuple[list, list[tuple[int, str]]]:
    flow: list = []
    toc: list[tuple[int, str]] = []
    lines = md.splitlines()
    i = 0
    pending_h1: str | None = None
    while i < len(lines):
        raw = lines[i].rstrip()
        if raw.startswith("%%COVER%%"):
            flow += _cover(st)
            i += 1
            continue
        if raw.startswith("%%TOC%%"):
            flow += _toc(toc, st)
            i += 1
            continue
        if raw.strip() == "---":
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
            flow.append(_make_codeblock("\n".join(block) or " ", st))
            flow.append(Spacer(1, 6))
            continue
        if raw.startswith("| ") and i + 1 < len(lines) and \
                set(lines[i + 1].replace("|", "").replace(" ", "")) <= {"-", ":"}:
            rows: list[list[str]] = []
            while i < len(lines) and lines[i].startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                if not set("".join(cells)) <= {"-", ":", ""}:
                    rows.append(cells)
                i += 1
            flow.append(_make_table(rows, st))
            flow.append(Spacer(1, 7))
            continue
        if raw.startswith("# "):
            text = raw[2:]
            toc.append((1, text))
            if pending_h1 is not None:
                flow.append(PageBreak())
            pending_h1 = text
            flow.append(Paragraph(_inline(text), st["h1"]))
            i += 1
            continue
        if raw.startswith("## "):
            toc.append((2, raw[3:]))
            pending_h1 = None
            flow.append(Paragraph(_inline(raw[3:]), st["h2"]))
            i += 1
            continue
        if raw.startswith("### "):
            pending_h1 = None
            flow.append(Paragraph(_inline(raw[4:]), st["h3"]))
            i += 1
            continue
        if raw.startswith("> "):
            flow.append(Paragraph(_inline(raw[2:]), st["quote"]))
            i += 1
            continue
        m = re.match(r"^(\s*)[-*] (.*)$", raw)
        if m:
            depth = len(m.group(1)) // 2
            bullet = "•" if depth == 0 else "–"
            flow.append(Paragraph(
                f'&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;{bullet} ' +
                _inline(m.group(2)),
                ParagraphStyle(f"b{depth}", parent=st["body"],
                               leftIndent=10 + depth * 14, spaceAfter=3)))
            i += 1
            continue
        m = re.match(r"^(\d+)\. (.*)$", raw)
        if m:
            flow.append(Paragraph(
                f'&nbsp;&nbsp;<b>{m.group(1)}.</b> ' + _inline(m.group(2)),
                ParagraphStyle("nb", parent=st["body"],
                               leftIndent=14, spaceAfter=3)))
            i += 1
            continue
        if raw.startswith("!CAPTION:"):
            flow.append(Paragraph(_inline(raw[9:].strip()), st["caption"]))
            i += 1
            continue
        if not raw:
            flow.append(Spacer(1, 4))
            i += 1
            continue
        stl = st["lead"] if raw.startswith("!LEAD ") else st["body"]
        text = raw[6:] if raw.startswith("!LEAD ") else raw
        flow.append(Paragraph(_inline(text), stl))
        i += 1
    return flow, toc


class NumberedCanvas:
    """Footer with page numbers."""

    def __init__(self, doc, path):
        from reportlab.pdfgen import canvas as _c
        self._canvas_cls = _c.Canvas
        self.doc = doc
        self.path = path

    def __call__(self, *a, **k):
        c = self._canvas_cls(*a, **k)
        wrapped = self

        class _C(type(c)):
            def showPage(inner):
                inner.saveState()
                inner.setFont("Helvetica", 8)
                inner.setFillColor(colors.HexColor("#6b7280"))
                inner.drawRightString(A4[0] - 18 * mm, 10 * mm,
                                      f"Page {inner.getPageNumber()}")
                inner.drawString(18 * mm, 10 * mm, TITLE)
                inner.restoreState()
                type(c).showPage(inner)
        return _C(c)


def main() -> None:
    md_path = Path(sys.argv[1]) if len(sys.argv) > 1 else IN_DEFAULT
    out_path = Path(sys.argv[2]) if len(sys.argv) > 2 else OUT_DEFAULT
    st = build_styles()
    md = md_path.read_text(encoding="utf-8")
    flow, toc = parse(md, st)

    doc = BaseDocTemplate(str(out_path), pagesize=A4,
                          leftMargin=19 * mm, rightMargin=19 * mm,
                          topMargin=17 * mm, bottomMargin=16 * mm,
                          title=TITLE, author=AUTHOR)
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height,
                  id="main")
    from reportlab.platypus import PageTemplate

    def footer(canv, doc_):
        canv.saveState()
        canv.setFont("Helvetica", 8)
        canv.setFillColor(colors.HexColor("#6b7280"))
        canv.drawRightString(A4[0] - 19 * mm, 10 * mm,
                             f"Page {canv.getPageNumber()}")
        canv.drawString(19 * mm, 10 * mm, TITLE)
        canv.restoreState()

    doc.addPageTemplates([PageTemplate(id="main", frames=[frame],
                                       onPage=footer)])
    doc.build(flow)
    print(f"PDF written: {out_path}")


if __name__ == "__main__":
    main()
