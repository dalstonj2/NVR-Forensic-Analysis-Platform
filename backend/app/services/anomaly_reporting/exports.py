"""PDF and DOCX exporters for LLM-assisted forensic anomaly reports."""

from __future__ import annotations

from datetime import datetime, timezone
from io import BytesIO
from textwrap import wrap
from typing import Iterable, List
from zipfile import ZIP_DEFLATED, ZipFile
import html


def _normalize_lines(report_text: str) -> List[str]:
    """Convert markdown-like report text into printable lines."""
    lines: List[str] = []
    for raw_line in report_text.replace("\r\n", "\n").split("\n"):
        line = raw_line.strip()
        if line.startswith("#"):
            line = line.lstrip("#").strip().upper()
        elif line.startswith("- "):
            line = "• " + line[2:].strip()
        lines.append(line)
    return lines


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _paginate_pdf_lines(lines: List[str], max_lines_per_page: int = 50) -> List[List[str]]:
    """Wrap and split printable report lines into PDF pages."""
    pages: List[List[str]] = [[]]
    for line in lines:
        printable_lines = [""] if not line else wrap(line, width=92) or [""]
        for printable in printable_lines:
            if len(pages[-1]) >= max_lines_per_page:
                pages.append([])
            pages[-1].append(printable)
    return pages


def _pdf_stream_for_page(lines: List[str], page_number: int, total_pages: int) -> bytes:
    stream_parts = ["BT", "/F1 10 Tf", "50 780 Td", "14 TL"]
    for line in lines:
        if line:
            stream_parts.append(f"({_pdf_escape(line)}) Tj")
        stream_parts.append("T*")
    stream_parts.extend(["", "/F1 8 Tf", "0 -10 Td", f"(Page {page_number} of {total_pages}) Tj", "ET"])
    return "\n".join(stream_parts).encode("latin-1", errors="replace")


def export_anomaly_report_pdf(report_text: str, title: str = "DVR/NVR Forensic Anomaly Report") -> bytes:
    """Create a multi-page, dependency-free PDF report from forensic report text."""
    lines = [title, f"Generated UTC: {datetime.now(timezone.utc).isoformat()}", ""]
    lines.extend(_normalize_lines(report_text))
    pages = _paginate_pdf_lines(lines)

    total_pages = len(pages)
    font_object_id = 3 + (total_pages * 2)
    page_object_ids = [3 + (index * 2) for index in range(total_pages)]
    content_object_ids = [page_id + 1 for page_id in page_object_ids]
    kids = " ".join(f"{page_id} 0 R" for page_id in page_object_ids).encode("ascii")

    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [" + kids + b"] /Count " + str(total_pages).encode("ascii") + b" >>",
    ]

    for index, page_lines in enumerate(pages):
        page_id = page_object_ids[index]
        content_id = content_object_ids[index]
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 {font_object_id} 0 R >> >> "
            f"/Contents {content_id} 0 R >>".encode("ascii")
        )
        content = _pdf_stream_for_page(page_lines, index + 1, total_pages)
        objects.append(
            b"<< /Length " + str(len(content)).encode("ascii") + b" >>\nstream\n" + content + b"\nendstream"
        )

    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")

    pdf = BytesIO()
    pdf.write(b"%PDF-1.4\n")
    offsets = [0]
    for index, obj in enumerate(objects, start=1):
        offsets.append(pdf.tell())
        pdf.write(f"{index} 0 obj\n".encode("ascii"))
        pdf.write(obj)
        pdf.write(b"\nendobj\n")
    xref_offset = pdf.tell()
    pdf.write(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    pdf.write(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        pdf.write(f"{offset:010d} 00000 n \n".encode("ascii"))
    pdf.write(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_offset}\n%%EOF\n".encode("ascii")
    )
    return pdf.getvalue()


def _docx_paragraph(text: str) -> str:
    escaped = html.escape(text)
    return f"<w:p><w:r><w:t xml:space=\"preserve\">{escaped}</w:t></w:r></w:p>"


def _docx_document_xml(lines: Iterable[str]) -> str:
    body = "".join(_docx_paragraph(line) for line in lines)
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{body}<w:sectPr><w:pgSz w:w=\"12240\" w:h=\"15840\"/>"
        '<w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440"/></w:sectPr>'
        "</w:body></w:document>"
    )


def export_anomaly_report_docx(report_text: str, title: str = "DVR/NVR Forensic Anomaly Report") -> bytes:
    """Create a minimal DOCX report from forensic report text."""
    lines = [title, f"Generated UTC: {datetime.now(timezone.utc).isoformat()}", ""]
    lines.extend(_normalize_lines(report_text))

    output = BytesIO()
    with ZipFile(output, "w", ZIP_DEFLATED) as docx:
        docx.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            "</Types>",
        )
        docx.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="word/document.xml"/>'
            "</Relationships>",
        )
        docx.writestr("word/document.xml", _docx_document_xml(lines))

    return output.getvalue()
