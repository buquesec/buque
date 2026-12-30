# -*- coding: utf-8 -*-
"""Convert docs/user-guide.md (with screenshots) into a Word document."""
from __future__ import annotations

import re
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parents[1]
MD = ROOT / "docs" / "user-guide.md"
DOCS = ROOT / "docs"
OUT = ROOT / "docs" / "补阙-产品使用说明书.docx"

HEADING_FONT = "黑体"
BODY_FONT = "仿宋"
# 三号 16 磅，四号 14 磅
HEADING_PT = 16
BODY_PT = 14
DARK = RGBColor(0x00, 0x00, 0x00)
MUTED = RGBColor(0x33, 0x33, 0x33)


def set_east_asia(run, name=BODY_FONT):
    rPr = run._element.get_or_add_rPr()
    rFonts = rPr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = OxmlElement("w:rFonts")
        rPr.insert(0, rFonts)
    rFonts.set(qn("w:ascii"), name)
    rFonts.set(qn("w:hAnsi"), name)
    rFonts.set(qn("w:eastAsia"), name)
    rFonts.set(qn("w:cs"), name)


def style_run(run, size=BODY_PT, bold=False, color=DARK, italic=False, name=BODY_FONT):
    run.font.name = name
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.italic = italic
    run.font.color.rgb = color
    set_east_asia(run, name)


def shade_cell(cell, hex_color: str):
    tc = cell._tc
    tcPr = tc.get_or_add_tcPr()
    shd = tcPr.find(qn("w:shd"))
    if shd is None:
        shd = OxmlElement("w:shd")
        tcPr.append(shd)
    shd.set(qn("w:fill"), hex_color)
    shd.set(qn("w:val"), "clear")


def set_cell_borders(cell):
    tc = cell._tc
    tcPr = tc.get_or_add_tcPr()
    tcBorders = OxmlElement("w:tcBorders")
    for edge in ("top", "left", "bottom", "right"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), "4")
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), "D1D5DB")
        tcBorders.append(el)
    old = tcPr.find(qn("w:tcBorders"))
    if old is not None:
        tcPr.remove(old)
    tcPr.append(tcBorders)


def add_page_number(paragraph):
    run = paragraph.add_run()
    fld_char_begin = OxmlElement("w:fldChar")
    fld_char_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "
    fld_char_end = OxmlElement("w:fldChar")
    fld_char_end.set(qn("w:fldCharType"), "end")
    run._r.append(fld_char_begin)
    run._r.append(instr)
    run._r.append(fld_char_end)
    style_run(run, size=9, color=MUTED)


def configure_styles(doc: Document):
    section = doc.sections[0]
    section.page_width = Cm(21.0)
    section.page_height = Cm(29.7)
    section.left_margin = Cm(2.0)
    section.right_margin = Cm(2.0)
    section.top_margin = Cm(2.0)
    section.bottom_margin = Cm(2.0)

    footer = section.footer
    footer.is_linked_to_previous = False
    fp = footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = fp.add_run("补阙漏洞管理系统 · 产品使用说明书    ")
    style_run(r, size=12, color=MUTED)
    add_page_number(fp)

    normal = doc.styles["Normal"]
    normal.font.name = BODY_FONT
    normal.font.size = Pt(BODY_PT)
    normal.font.color.rgb = DARK
    normal.font.bold = False
    rPr = normal._element.get_or_add_rPr()
    rFonts = rPr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = OxmlElement("w:rFonts")
        rPr.append(rFonts)
    rFonts.set(qn("w:ascii"), BODY_FONT)
    rFonts.set(qn("w:hAnsi"), BODY_FONT)
    rFonts.set(qn("w:eastAsia"), BODY_FONT)
    pf = normal.paragraph_format
    pf.line_spacing_rule = WD_LINE_SPACING.ONE_POINT_FIVE
    pf.space_after = Pt(6)

    for style_name in ("Heading 1", "Heading 2", "Heading 3"):
        st = doc.styles[style_name]
        st.font.name = HEADING_FONT
        st.font.size = Pt(HEADING_PT)
        st.font.bold = True
        st.font.color.rgb = DARK
        st.font.italic = False
        hrPr = st._element.get_or_add_rPr()
        hFonts = hrPr.find(qn("w:rFonts"))
        if hFonts is None:
            hFonts = OxmlElement("w:rFonts")
            hrPr.append(hFonts)
        hFonts.set(qn("w:ascii"), HEADING_FONT)
        hFonts.set(qn("w:hAnsi"), HEADING_FONT)
        hFonts.set(qn("w:eastAsia"), HEADING_FONT)
        st.paragraph_format.space_before = Pt(12)
        st.paragraph_format.space_after = Pt(6)


INLINE = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\([^)]+\))")
IMG = re.compile(r"^!\[([^\]]*)\]\(([^)]+)\)\s*$")


def add_inline(paragraph, text: str, size=BODY_PT, color=DARK):
    parts = INLINE.split(text)
    for part in parts:
        if not part:
            continue
        if part.startswith("**") and part.endswith("**") and len(part) > 4:
            run = paragraph.add_run(part[2:-2])
            style_run(run, size=size, bold=True, color=color)
        elif part.startswith("`") and part.endswith("`") and len(part) > 2:
            run = paragraph.add_run(part[1:-1])
            style_run(run, size=size, color=DARK, name=BODY_FONT)
        elif part.startswith("[") and "](" in part:
            label = part[1 : part.index("]")]
            run = paragraph.add_run(label)
            style_run(run, size=size, color=DARK)
        else:
            run = paragraph.add_run(part)
            style_run(run, size=size, color=color)


def add_paragraph(doc, text: str, *, size=BODY_PT, space_after=6, first_line=None):
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.line_spacing = 1.35
    if first_line is not None:
        p.paragraph_format.first_line_indent = Cm(first_line)
    add_inline(p, text, size=size)
    return p


def add_list_item(doc, text: str, numbered: bool, idx: int):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(0.75)
    p.paragraph_format.space_after = Pt(4)
    p.paragraph_format.line_spacing = 1.3
    prefix = f"{idx}. " if numbered else "• "
    run = p.add_run(prefix)
    style_run(run, size=BODY_PT, bold=False, color=DARK)
    add_inline(p, text, size=BODY_PT)
    return p


def parse_row(line: str) -> list[str]:
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|"):
        line = line[:-1]
    return [c.strip() for c in line.split("|")]


def is_sep_row(cells: list[str]) -> bool:
    return all(re.fullmatch(r":?-{3,}:?", c.replace(" ", "")) for c in cells if c)


def add_table(doc, rows: list[list[str]]):
    if not rows:
        return
    cols = max(len(r) for r in rows)
    table = doc.add_table(rows=len(rows), cols=cols)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = True
    for i, row in enumerate(rows):
        for j in range(cols):
            cell = table.cell(i, j)
            cell.text = ""
            p = cell.paragraphs[0]
            p.paragraph_format.space_after = Pt(2)
            p.paragraph_format.space_before = Pt(2)
            val = row[j] if j < len(row) else ""
            add_inline(p, val, size=BODY_PT, color=DARK)
            if i == 0:
                for run in p.runs:
                    run.font.bold = True
                    run.font.name = HEADING_FONT
                    set_east_asia(run, HEADING_FONT)
                    run.font.color.rgb = DARK
            set_cell_borders(cell)
    doc.add_paragraph().paragraph_format.space_after = Pt(4)


def add_image(doc, rel: str, caption: str):
    path = DOCS / rel
    if not path.exists():
        add_paragraph(doc, f"（截图缺失：{rel}）")
        return
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(2)
    run = p.add_run()
    run.add_picture(str(path), width=Cm(16.6))
    cap = doc.add_paragraph()
    cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    cap.paragraph_format.space_after = Pt(12)
    r = cap.add_run(f"图  {caption}" if caption else "图")
    style_run(r, size=12, italic=False, color=MUTED)


def add_code_block(doc, lines: list[str]):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(0.4)
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(10)
    p.paragraph_format.line_spacing = 1.15
    run = p.add_run("\n".join(lines))
    style_run(run, size=9, color=DARK, name="Consolas")


def add_cover_line(doc: Document):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(6)
    pPr = p._p.get_or_add_pPr()
    pBdr = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), "12")
    bottom.set(qn("w:space"), "1")
    bottom.set(qn("w:color"), "000000")
    pBdr.append(bottom)
    pPr.append(pBdr)
    return p


def add_cover(doc: Document):
    for _ in range(6):
        doc.add_paragraph()
    add_cover_line(doc)
    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    title.paragraph_format.space_before = Pt(28)
    title.paragraph_format.space_after = Pt(8)
    r = title.add_run("补阙漏洞管理系统")
    style_run(r, size=26, bold=True, color=DARK, name=HEADING_FONT)
    sub = doc.add_paragraph()
    sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    sub.paragraph_format.space_before = Pt(8)
    sub.paragraph_format.space_after = Pt(28)
    r = sub.add_run("产品使用说明书")
    style_run(r, size=22, bold=True, color=DARK, name=HEADING_FONT)
    add_cover_line(doc)
    version = doc.add_paragraph()
    version.alignment = WD_ALIGN_PARAGRAPH.CENTER
    version.paragraph_format.space_before = Pt(36)
    r = version.add_run("版本  0.1.4")
    style_run(r, size=BODY_PT, color=DARK)
    date = doc.add_paragraph()
    date.alignment = WD_ALIGN_PARAGRAPH.CENTER
    date.paragraph_format.space_before = Pt(8)
    r = date.add_run("2026年11月")
    style_run(r, size=BODY_PT, color=DARK)
    doc.add_page_break()


def skip_markdown_toc(lines: list[str]) -> list[str]:
    out = []
    skipping = False
    for line in lines:
        if line.strip().startswith("目录："):
            skipping = True
            continue
        if skipping:
            if line.strip() == "---":
                skipping = False
            continue
        out.append(line)
    return out


def convert():
    raw = MD.read_text(encoding="utf-8").splitlines()
    # drop H1 (used on cover) and markdown TOC
    if raw and raw[0].startswith("# "):
        raw = raw[1:]
    lines = skip_markdown_toc(raw)

    doc = Document()
    configure_styles(doc)
    add_cover(doc)

    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        stripped = line.strip()

        if not stripped:
            i += 1
            continue
        if stripped == "---":
            i += 1
            continue
        if stripped.startswith("> "):
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Cm(0.5)
            p.paragraph_format.space_after = Pt(6)
            add_inline(p, stripped[2:], size=BODY_PT, color=DARK)
            i += 1
            continue
        if stripped.startswith("```"):
            block = []
            i += 1
            while i < n and not lines[i].strip().startswith("```"):
                block.append(lines[i])
                i += 1
            i += 1
            add_code_block(doc, block)
            continue

        m = IMG.match(stripped)
        if m:
            add_image(doc, m.group(2), m.group(1))
            i += 1
            continue

        if stripped.startswith("#### "):
            p = doc.add_heading(stripped[5:], level=3)
            for run in p.runs:
                style_run(run, size=HEADING_PT, bold=True, color=DARK, name=HEADING_FONT)
            i += 1
            continue
        if stripped.startswith("### "):
            p = doc.add_heading(stripped[4:], level=2)
            for run in p.runs:
                style_run(run, size=HEADING_PT, bold=True, color=DARK, name=HEADING_FONT)
            i += 1
            continue
        if stripped.startswith("## "):
            p = doc.add_heading(stripped[3:], level=1)
            for run in p.runs:
                style_run(run, size=HEADING_PT, bold=True, color=DARK, name=HEADING_FONT)
            i += 1
            continue

        if stripped.startswith("|") and i + 1 < n and lines[i + 1].strip().startswith("|"):
            rows = []
            while i < n and lines[i].strip().startswith("|"):
                cells = parse_row(lines[i])
                if not is_sep_row(cells):
                    rows.append(cells)
                i += 1
            add_table(doc, rows)
            continue

        if re.match(r"^\d+\.\s+", stripped):
            idx = 1
            while i < n and re.match(r"^\d+\.\s+", lines[i].strip()):
                text = re.sub(r"^\d+\.\s+", "", lines[i].strip())
                add_list_item(doc, text, True, idx)
                idx += 1
                i += 1
            continue
        if stripped.startswith("- "):
            while i < n and lines[i].strip().startswith("- "):
                add_list_item(doc, lines[i].strip()[2:], False, 0)
                i += 1
            continue

        add_paragraph(doc, stripped)
        i += 1

    OUT.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(OUT))
    print("wrote", OUT, "size", OUT.stat().st_size)


if __name__ == "__main__":
    convert()
