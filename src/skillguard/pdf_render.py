"""Render one analysis report to PDF with fpdf2 and the bundled Noto Sans TC.

Runs only inside the isolated PDF environment (skillguard deps pdf), as its
own process: SkillGuard itself never imports fpdf2. Input is the JSON report
document report_export writes; output is one PDF file.

    python3 pdf_render.py <document.json> <fonts folder> <output.pdf>

Text is laid out on the same character grid as the TUI (a wide CJK character
takes two cells, everything else one), so the padded tables line up exactly
as on screen.
"""

import json
from pathlib import Path
import sys
import unicodedata

from fpdf import FPDF

# Glyphs Noto Sans TC lacks, swapped for ones it has.
SWAP = {"▸": "›", "▾": "⌄", "🔒": "＊", "✗": "×", "‣": "›"}
INK = (25, 47, 66)
DIM = (93, 115, 133)
DANGER = (163, 32, 58)
OK = (28, 124, 111)
NAVY = (17, 45, 64)
SIZE = 8.6         # body text, points
CELL = SIZE * 0.3528 / 2  # one narrow grid cell in mm (half an em)
LINE = SIZE * 0.3528 * 1.55


def wide(ch):
    return unicodedata.east_asian_width(ch) in "WF"


class Report(FPDF):
    def __init__(self, fonts, slug):
        super().__init__(format="A4")
        self.slug = slug
        self.add_font("tc", "", str(Path(fonts) / "NotoSansTC-Regular.otf"))
        self.add_font("tc", "B", str(Path(fonts) / "NotoSansTC-Bold.otf"))
        self.set_margins(14, 14, 14)
        self.set_auto_page_break(True, 16)
        self.glyphs = None

    def footer(self):
        self.set_y(-11)
        self.set_font("tc", "", 7.5)
        self.set_text_color(*DIM)
        self.cell(0, 5, f"SkillGuard 分析報告 — {self.slug}　第 {self.page_no()} 頁", align="C")

    def clean(self, text):
        text = "".join(SWAP.get(ch, ch) for ch in str(text))
        return "".join(ch if unicodedata.category(ch) not in ("Cc", "Cf", "Cs") else " " for ch in text)

    def grid_line(self, text, colour=INK, bold=False, indent=0, fill=None):
        """Draw text on the TUI grid, wrapping at the right margin."""
        text = self.clean(text)
        self.set_font("tc", "B" if bold else "", SIZE)
        self.set_text_color(*colour)
        width = self.w - self.l_margin - self.r_margin
        per_line = int(width / CELL)
        lines, current, used = [], [], indent
        for ch in text.rstrip():
            cells = 2 if wide(ch) else 1
            if used + cells > per_line:
                lines.append(current)
                current, used = [], indent + 4  # continuation lines sit a little further in
            current.append((used, ch, cells))
            used += cells
        lines.append(current)
        for row in lines:
            if self.get_y() + LINE > self.page_break_trigger:
                self.add_page()
            y = self.get_y()
            if fill:
                self.set_fill_color(*fill)
                self.rect(self.l_margin, y, width, LINE, style="F")
            for start, ch, cells in row:
                if ch == " ":
                    continue
                room, natural = cells * CELL, self.get_string_width(ch)
                scale = min(1.0, room / natural) if natural else 1.0
                symbol = (not ch.isascii() and unicodedata.category(ch).startswith("S")
                          and not 0x2500 <= ord(ch) <= 0x257F)  # box drawing keeps its full height
                if symbol:  # a symbol (⚠ ■) wider than its cell shrinks whole, keeping its shape
                    self.set_font_size(SIZE * scale)
                else:  # a letter wider than its cell (m, w, W…) is narrowed instead of overlapping
                    self.set_stretching(100.0 * scale)
                self.set_xy(self.l_margin + start * CELL, y)
                self.cell(room, LINE, ch, align="C")
                self.set_font_size(SIZE)
                self.set_stretching(100.0)
            self.set_xy(self.l_margin, y + LINE)


def render(document, fonts, output):
    pdf = Report(fonts, document["slug"])
    pdf.add_page()
    # Title band
    pdf.set_fill_color(*NAVY)
    pdf.rect(0, 0, pdf.w, 30, style="F")
    pdf.set_xy(14, 7)
    pdf.set_font("tc", "B", 8)
    pdf.set_text_color(138, 224, 215)
    pdf.cell(0, 5, "SKILLGUARD 分析報告")
    pdf.set_xy(14, 12)
    pdf.set_font("tc", "B", 17)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(0, 9, pdf.clean(document["slug"]))
    pdf.set_xy(14, 21.5)
    pdf.set_font("tc", "", 8)
    pdf.set_text_color(185, 211, 223)
    pdf.cell(0, 5, pdf.clean(f"產生時間 {document['generated']}　摘要在前；〔A1〕這類編號的說明與證據在第 6 段附錄"))
    pdf.set_y(36)
    # Verdict box
    colour = DANGER if document["bad"] else OK
    top = pdf.get_y()
    pdf.set_x(19)
    pdf.set_font("tc", "B", 12)
    pdf.set_text_color(*colour)
    pdf.multi_cell(pdf.w - 33, 7, pdf.clean(document["conclusion"]))
    pdf.set_x(19)
    pdf.set_font("tc", "", 9.5)
    pdf.set_text_color(*INK)
    pdf.multi_cell(pdf.w - 33, 5.5, pdf.clean(document["next_step"]))
    pdf.set_fill_color(*colour)
    pdf.rect(14, top, 1.6, pdf.get_y() - top, style="F")
    pdf.ln(4)
    for row in document["rows"]:
        text, style = row["text"], row["style"]
        if not text.strip():
            pdf.ln(LINE / 2)
            continue
        if style == "section":
            if pdf.get_y() + 16 > pdf.page_break_trigger:
                pdf.add_page()
            pdf.ln(3)
            pdf.set_font("tc", "B", 12)
            pdf.set_text_color(*NAVY)
            pdf.multi_cell(0, 7, pdf.clean(text.strip()))
            pdf.set_draw_color(199, 214, 223)
            pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
            pdf.ln(1.5)
            continue
        tags = "  " + " ".join(f"[{tag}]" for tag in row.get("tags") or ()) if row.get("tags") else ""
        pdf.grid_line(text + tags, colour={"danger": DANGER, "dim": DIM}.get(style, INK),
                      bold=style in ("header", "danger"), fill=(232, 239, 243) if style == "header" else None)
        for detail in row.get("detail") or ():
            pdf.grid_line(detail, colour=DIM, indent=4)
        if row.get("detail"):
            pdf.ln(LINE / 2)
    pdf.ln(4)
    pdf.set_font("tc", "", 7.5)
    pdf.set_text_color(*DIM)
    pdf.multi_cell(0, 4.5, pdf.clean(document["footer"]))
    pdf.output(output)


def main(argv):
    document = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    render(document, argv[2], argv[3])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
