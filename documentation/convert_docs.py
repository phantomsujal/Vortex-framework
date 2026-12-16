#!/usr/bin/env python3
"""
Vortex Documentation & Synopsis Converter
Converts Markdown (.md) documents into high-quality publication PDFs and Word (.docx) files.
Equipped with academic styling, table rendering, image embedding, and alert callouts.
"""

import os
import sys
import re
import argparse
from pathlib import Path

# Core libraries
import markdown
import weasyprint
import docx
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
from docx.oxml import parse_xml, OxmlElement
from docx.oxml.ns import nsdecls, qn

# --- Custom Academic & Professional CSS for WeasyPrint PDF Generation ---
ACADEMIC_PDF_CSS = """
@page {
    size: A4;
    margin: 22mm 20mm 22mm 20mm;
    @top-right {
        content: "The Vortex Framework — Technical Documentation";
        font-family: 'Liberation Serif', 'Times New Roman', Georgia, serif;
        font-size: 8.5pt;
        color: #64748b;
        font-style: italic;
        border-bottom: 0.5pt solid #cbd5e1;
        padding-bottom: 4px;
        margin-bottom: 8px;
    }
    @bottom-center {
        content: "Page " counter(page) " of " counter(pages);
        font-family: 'Liberation Serif', 'Times New Roman', Georgia, serif;
        font-size: 8.5pt;
        color: #64748b;
        border-top: 0.5pt solid #cbd5e1;
        padding-top: 4px;
    }
}

@page:first {
    margin-top: 25mm;
    @top-right {
        content: none;
    }
    @bottom-center {
        content: none;
    }
}

body {
    font-family: 'Liberation Serif', 'Times New Roman', Georgia, serif;
    font-size: 11pt;
    line-height: 1.45;
    color: #1e293b;
    text-align: justify;
    hyphens: auto;
}

h1, h2, h3, h4, h5, h6 {
    font-family: 'Liberation Sans', 'Helvetica Neue', Arial, sans-serif;
    color: #0f172a;
    page-break-after: avoid;
    break-after: avoid;
    font-weight: 700;
}

h1 {
    font-size: 18pt;
    text-align: center;
    margin-top: 24pt;
    margin-bottom: 14pt;
    color: #0f172a;
    border-bottom: 2pt solid #0f172a;
    padding-bottom: 6pt;
}

h2 {
    font-size: 13.5pt;
    margin-top: 20pt;
    margin-bottom: 8pt;
    color: #1e3a8a;
    border-bottom: 1pt solid #cbd5e1;
    padding-bottom: 4pt;
    page-break-after: avoid;
}

h3 {
    font-size: 11.5pt;
    margin-top: 14pt;
    margin-bottom: 6pt;
    color: #334155;
    page-break-after: avoid;
}

h4 {
    font-size: 10.5pt;
    margin-top: 10pt;
    margin-bottom: 4pt;
    color: #475569;
    font-weight: 600;
}

p {
    margin-top: 0;
    margin-bottom: 8pt;
}

hr {
    border: 0;
    border-top: 1pt solid #cbd5e1;
    margin: 16pt 0;
}

/* Academic Tables */
table {
    width: 100%;
    border-collapse: collapse;
    margin: 14pt 0;
    font-size: 9pt;
    page-break-inside: avoid;
}

th {
    background-color: #1e293b;
    color: #ffffff;
    font-family: 'Liberation Sans', Arial, sans-serif;
    font-weight: 600;
    padding: 6pt 8pt;
    border: 1pt solid #1e293b;
    text-align: left;
}

td {
    padding: 5pt 8pt;
    border: 1pt solid #cbd5e1;
    vertical-align: top;
}

tr:nth-child(even) td {
    background-color: #f8fafc;
}

/* Callout Alerts */
.alert-box {
    margin: 12pt 0;
    padding: 10pt 14pt;
    border-radius: 4pt;
    font-size: 10pt;
    page-break-inside: avoid;
}

.alert-note {
    background-color: #eff6ff;
    border-left: 4pt solid #3b82f6;
    color: #1e40af;
}

.alert-caution, .alert-warning {
    background-color: #fef2f2;
    border-left: 4pt solid #dc2626;
    color: #991b1b;
}

.alert-tip {
    background-color: #ecfdf5;
    border-left: 4pt solid #10b981;
    color: #065f46;
}

.alert-title {
    font-weight: bold;
    font-family: 'Liberation Sans', Arial, sans-serif;
    margin-bottom: 4pt;
    font-size: 10.5pt;
    text-transform: uppercase;
    letter-spacing: 0.5px;
}

blockquote {
    border-left: 3pt solid #94a3b8;
    background-color: #f8fafc;
    margin: 10pt 0;
    padding: 8pt 14pt;
    color: #475569;
    font-style: italic;
    page-break-inside: avoid;
}

/* Images & Figures */
img {
    max-width: 100%;
    height: auto;
    display: block;
    margin: 10pt auto 4pt auto;
    border-radius: 3pt;
    border: 1pt solid #e2e8f0;
    page-break-inside: avoid;
}

.figure-caption {
    font-size: 8.5pt;
    font-style: italic;
    color: #64748b;
    text-align: center;
    margin-bottom: 12pt;
}

/* Monospace Code Blocks */
pre {
    background-color: #0f172a;
    color: #e2e8f0;
    padding: 8pt 10pt;
    border-radius: 4pt;
    font-family: 'Liberation Mono', 'Courier New', monospace;
    font-size: 8pt;
    line-height: 1.35;
    white-space: pre-wrap;
    word-break: break-all;
    margin: 10pt 0;
    page-break-inside: avoid;
}

code {
    font-family: 'Liberation Mono', 'Courier New', monospace;
    font-size: 8.5pt;
    background-color: #f1f5f9;
    color: #b91c1c;
    padding: 1pt 3pt;
    border-radius: 2pt;
}

pre code {
    background-color: transparent;
    color: inherit;
    padding: 0;
}

/* Flowchart Monospace Box */
pre.language-mermaid {
    background-color: #1e1e2e;
    color: #a6accd;
    border: 1pt solid #313244;
}

ul, ol {
    margin-top: 4pt;
    margin-bottom: 8pt;
    padding-left: 20pt;
}

li {
    margin-bottom: 3pt;
}
"""

def preprocess_markdown(text: str) -> str:
    """Preprocesses special markdown annotations like GitHub alerts."""
    # Convert GitHub alerts: > [!NOTE] -> styled alert div
    def replace_alert(match):
        alert_type = match.group(1).upper()
        content = match.group(2).strip()
        css_class = "alert-note"
        if alert_type in ["CAUTION", "DANGER"]:
            css_class = "alert-caution"
        elif alert_type in ["WARNING"]:
            css_class = "alert-warning"
        elif alert_type in ["TIP"]:
            css_class = "alert-tip"
        
        # Clean leading > from inner lines
        lines = [re.sub(r'^\s*>\s*', '', l) for l in content.split('\n')]
        inner_md = '\n'.join(lines)
        return f'<div class="alert-box {css_class}"><div class="alert-title">⚠ {alert_type}</div>{inner_md}</div>'

    alert_pattern = re.compile(r'>\s*\[!(NOTE|CAUTION|WARNING|TIP|IMPORTANT)\]\s*\n((?:>.*\n?)+)', re.IGNORECASE)
    text = alert_pattern.sub(replace_alert, text)
    return text


def convert_to_pdf(md_path: Path, output_pdf_path: Path):
    """Converts markdown file to a styled academic PDF using WeasyPrint."""
    base_dir = md_path.parent
    with open(md_path, 'r', encoding='utf-8') as f:
        raw_text = f.read()

    processed_text = preprocess_markdown(raw_text)

    # Convert to HTML
    html_body = markdown.markdown(
        processed_text,
        extensions=['tables', 'fenced_code', 'codehilite', 'md_in_html', 'attr_list', 'sane_lists']
    )

    full_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{md_path.stem}</title>
<style>
{ACADEMIC_PDF_CSS}
</style>
</head>
<body>
{html_body}
</body>
</html>
"""

    html_doc = weasyprint.HTML(string=full_html, base_url=str(base_dir))
    html_doc.write_pdf(str(output_pdf_path))


def convert_to_docx(md_path: Path, output_docx_path: Path):
    """Converts markdown file to a structured Word document with tables, pictures, and styling."""
    base_dir = md_path.parent
    with open(md_path, 'r', encoding='utf-8') as f:
        lines = f.readlines()

    doc = docx.Document()

    # Page setup - A4 with 1 inch (2.54 cm) margins
    for section in doc.sections:
        section.page_width = Inches(8.27)
        section.page_height = Inches(11.69)
        section.top_margin = Inches(0.85)
        section.bottom_margin = Inches(0.85)
        section.left_margin = Inches(0.85)
        section.right_margin = Inches(0.85)

    # Configure Normal Style font
    normal_style = doc.styles['Normal']
    normal_font = normal_style.font
    normal_font.name = 'Times New Roman'
    normal_font.size = Pt(11)
    normal_font.color.rgb = RGBColor(30, 41, 59)

    i = 0
    in_code_block = False
    code_block_lines = []

    def set_cell_border_and_shading(cell, bg_color_hex=None):
        """Sets XML cell shading and borders for Word tables."""
        tcPr = cell._tc.get_or_add_tcPr()
        if bg_color_hex:
            shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{bg_color_hex}"/>')
            tcPr.append(shd)
        borders = parse_xml(
            f'<w:tcBorders {nsdecls("w")}>'
            f'<w:top w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
            f'<w:left w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
            f'<w:bottom w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
            f'<w:right w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
            f'</w:tcBorders>'
        )
        tcPr.append(borders)

    def add_formatted_runs(paragraph, text):
        """Parses inline bold, italic, and code formatting into paragraph runs."""
        # Simple inline parser for **bold**, *italic*, and `code`
        token_pattern = re.compile(r'(\*\*.*?\*\*|\*.*?\*|`.*?`)')
        parts = token_pattern.split(text)
        for part in parts:
            if not part:
                continue
            if part.startswith('**') and part.endswith('**') and len(part) >= 4:
                run = paragraph.add_run(part[2:-2])
                run.bold = True
            elif part.startswith('*') and part.endswith('*') and len(part) >= 2:
                run = paragraph.add_run(part[1:-1])
                run.italic = True
            elif part.startswith('`') and part.endswith('`') and len(part) >= 2:
                run = paragraph.add_run(part[1:-1])
                run.font.name = 'Consolas'
                run.font.size = Pt(9.5)
                run.font.color.rgb = RGBColor(185, 28, 28)
            else:
                # Strip remaining HTML tags if any (like <b>, </b>, <br>)
                clean = re.sub(r'<br\s*/?>', '\n', part)
                clean = re.sub(r'<[^>]+>', '', clean)
                clean = clean.replace('&emsp;', '    ')
                paragraph.add_run(clean)

    while i < len(lines):
        line = lines[i].rstrip('\r\n')
        stripped = line.strip()

        # Handle Code Blocks
        if stripped.startswith('```'):
            if in_code_block:
                # End of code block
                in_code_block = False
                p = doc.add_paragraph()
                p.paragraph_format.left_indent = Inches(0.25)
                p.paragraph_format.right_indent = Inches(0.25)
                p.paragraph_format.space_before = Pt(4)
                p.paragraph_format.space_after = Pt(8)
                run = p.add_run('\n'.join(code_block_lines))
                run.font.name = 'Consolas'
                run.font.size = Pt(8.5)
                run.font.color.rgb = RGBColor(30, 41, 59)
                code_block_lines = []
            else:
                in_code_block = True
                code_block_lines = []
            i += 1
            continue

        if in_code_block:
            code_block_lines.append(line)
            i += 1
            continue

        # Blank line
        if not stripped:
            i += 1
            continue

        # Markdown Table Detection
        if stripped.startswith('|') and stripped.endswith('|'):
            table_lines = []
            while i < len(lines) and lines[i].strip().startswith('|') and lines[i].strip().endswith('|'):
                table_lines.append(lines[i].strip())
                i += 1
            
            # Parse table rows
            parsed_rows = []
            for t_line in table_lines:
                # Skip separator lines like |---|---|
                inner = t_line.strip('|')
                cols = [c.strip() for c in inner.split('|')]
                if all(re.match(r'^:?-+:?$', c) for c in cols if c):
                    continue
                parsed_rows.append(cols)

            if parsed_rows:
                num_cols = max(len(r) for r in parsed_rows)
                # Pad rows to same column count
                for r in parsed_rows:
                    while len(r) < num_cols:
                        r.append('')

                word_table = doc.add_table(rows=len(parsed_rows), cols=num_cols)
                word_table.alignment = WD_TABLE_ALIGNMENT.CENTER
                word_table.autofit = True

                for row_idx, row_data in enumerate(parsed_rows):
                    table_row = word_table.rows[row_idx]
                    is_header = (row_idx == 0)
                    bg_hex = "1E293B" if is_header else ("F8FAFC" if row_idx % 2 == 1 else "FFFFFF")

                    for col_idx, cell_value in enumerate(row_data):
                        cell = table_row.cells[col_idx]
                        set_cell_border_and_shading(cell, bg_hex)
                        cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
                        p = cell.paragraphs[0]
                        p.paragraph_format.space_before = Pt(3)
                        p.paragraph_format.space_after = Pt(3)
                        p.paragraph_format.line_spacing = 1.05
                        
                        # Style text
                        clean_val = cell_value
                        if is_header:
                            run = p.add_run(clean_val)
                            run.bold = True
                            run.font.name = 'Liberation Sans'
                            run.font.size = Pt(9.5)
                            run.font.color.rgb = RGBColor(255, 255, 255)
                        else:
                            add_formatted_runs(p, clean_val)
                            for r in p.runs:
                                r.font.size = Pt(9.0)

                doc.add_paragraph().paragraph_format.space_after = Pt(6)
            continue

        # Image Detection: ![alt](path)
        img_match = re.match(r'^!\[(.*?)\]\((.*?)\)', stripped)
        if img_match:
            alt_text = img_match.group(1)
            img_rel_path = img_match.group(2)
            
            # Resolve image path
            img_file = base_dir / img_rel_path
            if not img_file.exists():
                img_file = Path(img_rel_path)

            if img_file.exists():
                try:
                    img_p = doc.add_paragraph()
                    img_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    img_p.paragraph_format.space_before = Pt(8)
                    img_p.paragraph_format.space_after = Pt(2)
                    doc.add_picture(str(img_file), width=Inches(6.2))
                    
                    if alt_text:
                        caption_p = doc.add_paragraph()
                        caption_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                        caption_p.paragraph_format.space_after = Pt(10)
                        c_run = caption_p.add_run(alt_text)
                        c_run.italic = True
                        c_run.font.size = Pt(9)
                        c_run.font.color.rgb = RGBColor(100, 116, 139)
                except Exception as e:
                    p = doc.add_paragraph(f"[Image: {alt_text} - Error loading: {e}]")
            else:
                p = doc.add_paragraph(f"[Image Missing: {img_rel_path}]")
            i += 1
            continue

        # Headings
        if stripped.startswith('# '):
            title_text = re.sub(r'<[^>]+>', '', stripped[2:]).replace('&emsp;', ' ').strip()
            h = doc.add_heading(level=1)
            h.alignment = WD_ALIGN_PARAGRAPH.CENTER
            run = h.add_run(title_text)
            run.font.name = 'Liberation Sans'
            run.font.size = Pt(18)
            run.font.color.rgb = RGBColor(15, 23, 42)
            h.paragraph_format.space_before = Pt(16)
            h.paragraph_format.space_after = Pt(10)
            i += 1
            continue

        if stripped.startswith('## '):
            heading_text = stripped[3:].strip()
            h = doc.add_heading(level=2)
            run = h.add_run(heading_text)
            run.font.name = 'Liberation Sans'
            run.font.size = Pt(14)
            run.font.color.rgb = RGBColor(30, 58, 138)
            h.paragraph_format.space_before = Pt(14)
            h.paragraph_format.space_after = Pt(6)
            i += 1
            continue

        if stripped.startswith('### '):
            heading_text = stripped[4:].strip()
            h = doc.add_heading(level=3)
            run = h.add_run(heading_text)
            run.font.name = 'Liberation Sans'
            run.font.size = Pt(12)
            run.font.color.rgb = RGBColor(51, 65, 85)
            h.paragraph_format.space_before = Pt(10)
            h.paragraph_format.space_after = Pt(4)
            i += 1
            continue

        if stripped.startswith('#### '):
            heading_text = stripped[5:].strip()
            h = doc.add_heading(level=4)
            run = h.add_run(heading_text)
            run.font.name = 'Liberation Sans'
            run.font.size = Pt(11)
            run.font.color.rgb = RGBColor(71, 85, 105)
            h.paragraph_format.space_before = Pt(8)
            h.paragraph_format.space_after = Pt(2)
            i += 1
            continue

        # Horizontal Rule
        if stripped in ['---', '***', '___']:
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(6)
            p.paragraph_format.space_after = Pt(6)
            # Add subtle horizontal line via bottom border XML
            pBdr = parse_xml(f'<w:pBdr {nsdecls("w")}><w:bottom w:val="single" w:sz="6" w:space="1" w:color="CBD5E1"/></w:pBdr>')
            p._p.get_or_add_pPr().append(pBdr)
            i += 1
            continue

        # Blockquotes / GitHub Alerts
        if stripped.startswith('>'):
            quote_text = re.sub(r'^>\s*(\[!.*\])?\s*', '', stripped).strip()
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Inches(0.4)
            p.paragraph_format.right_indent = Inches(0.3)
            p.paragraph_format.space_before = Pt(4)
            p.paragraph_format.space_after = Pt(4)
            # Add left border XML
            pBdr = parse_xml(f'<w:pBdr {nsdecls("w")}><w:left w:val="single" w:sz="18" w:space="6" w:color="3B82F6"/></w:pBdr>')
            p._p.get_or_add_pPr().append(pBdr)
            add_formatted_runs(p, quote_text)
            for r in p.runs:
                r.italic = True
                r.font.size = Pt(10)
                r.font.color.rgb = RGBColor(71, 85, 105)
            i += 1
            continue

        # Bullet List Items
        if stripped.startswith('* ') or stripped.startswith('- '):
            list_text = stripped[2:].strip()
            p = doc.add_paragraph(style='List Bullet')
            p.paragraph_format.space_before = Pt(1)
            p.paragraph_format.space_after = Pt(2)
            p.paragraph_format.line_spacing = 1.15
            add_formatted_runs(p, list_text)
            i += 1
            continue

        # Numbered List Items
        num_match = re.match(r'^(\d+)\.\s+(.*)$', stripped)
        if num_match:
            list_text = num_match.group(2).strip()
            p = doc.add_paragraph(style='List Number')
            p.paragraph_format.space_before = Pt(1)
            p.paragraph_format.space_after = Pt(2)
            p.paragraph_format.line_spacing = 1.15
            add_formatted_runs(p, list_text)
            i += 1
            continue

        # Regular Paragraph
        p = doc.add_paragraph()
        p.paragraph_format.space_before = Pt(2)
        p.paragraph_format.space_after = Pt(5)
        p.paragraph_format.line_spacing = 1.2
        
        # Center alignment if HTML <p align="center"> was in line
        if 'align="center"' in line:
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER

        add_formatted_runs(p, line)
        i += 1

    doc.save(str(output_docx_path))


def convert_document(input_path: Path, format_type="all"):
    """Converts a given markdown file to PDF, DOCX, or both."""
    if not input_path.exists():
        print(f"[-] Error: File {input_path} does not exist.")
        return False

    pdf_out = input_path.with_suffix('.pdf')
    docx_out = input_path.with_suffix('.docx')

    print(f"[*] Processing: {input_path.name}")

    if format_type in ["pdf", "all"]:
        try:
            print(f"  -> Rendering Publication PDF via WeasyPrint...")
            convert_to_pdf(input_path, pdf_out)
            size_mb = os.path.getsize(pdf_out) / (1024 * 1024)
            print(f"  [+] PDF generated: {pdf_out.name} ({size_mb:.2f} MB)")
        except Exception as e:
            print(f"  [-] PDF conversion failed: {e}")

    if format_type in ["docx", "all"]:
        try:
            print(f"  -> Building Microsoft Word (.docx) document...")
            convert_to_docx(input_path, docx_out)
            size_kb = os.path.getsize(docx_out) / 1024
            print(f"  [+] DOCX generated: {docx_out.name} ({size_kb:.1f} KB)")
        except Exception as e:
            print(f"  [-] DOCX conversion failed: {e}")

    return True


def main():
    parser = argparse.ArgumentParser(description="Convert Markdown to publication-grade PDF and DOCX.")
    parser.add_argument("path", nargs="?", default=None, help="Path to markdown file or directory")
    parser.add_argument("--format", choices=["pdf", "docx", "all"], default="all", help="Target output format (default: all)")
    args = parser.parse_args()

    default_dir = Path(__file__).resolve().parent / "synopsis_and_artifacts"

    if args.path:
        target = Path(args.path).resolve()
        if target.is_dir():
            md_files = list(target.glob("*.md"))
        elif target.is_file() and target.suffix == ".md":
            md_files = [target]
        else:
            print(f"[-] Invalid file or directory: {args.path}")
            sys.exit(1)
    else:
        target = default_dir
        md_files = list(default_dir.glob("*.md"))

    if not md_files:
        print(f"[-] No markdown files found in {target}")
        sys.exit(0)

    print("=================================================================")
    print("   VORTEX DOCUMENTATION CONVERTER (.md -> .pdf & .docx)         ")
    print("=================================================================")
    for md_file in md_files:
        convert_document(md_file, format_type=args.format)
    print("=================================================================")
    print("[+] All conversions completed successfully!")

if __name__ == "__main__":
    main()
