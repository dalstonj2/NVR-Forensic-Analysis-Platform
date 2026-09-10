"""
Forensic Integrity — Court-Ready PDF & HTML Forensic Evidence Report Generator
Compliant with Section 63 Bharatiya Sakshya Adhiniyam (BSA) 2023 / Section 65B IEA.
Generates publication-quality court reports with cryptographic QR code verification.
"""
import os
import hmac
import hashlib
from datetime import datetime, timezone, timedelta
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional
from pathlib import Path

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether
from reportlab.graphics.barcode.qr import QrCodeWidget
from reportlab.graphics.shapes import Drawing

from app.core.logging import audit_logger


@dataclass
class ForensicReportData:
    case_number: str
    title: str
    examiner_name: str
    examiner_agency: str = "State Forensic Science Laboratory (FSL)"
    seizure_memo_number: str = "SEIZ-2026-001"
    evidence_number: str = "EVID-001"
    evidence_filename: str = "evidence_drive.raw"
    file_size_bytes: int = 0
    sha256_hash: str = ""
    md5_hash: str = ""
    merkle_root: str = ""
    detected_vendor: str = "Hikvision / Dahua"
    total_channels: int = 4
    recovered_clips_count: int = 0
    custody_events: List[Dict[str, Any]] = field(default_factory=list)
    tamper_status: str = "VERIFIED_AUTHENTIC"
    created_at: Optional[datetime] = None


class ForensicReportGenerator:
    """
    Generates publication-ready PDF & HTML Forensic Reports for judicial proceedings.
    """

    def __init__(self, secret_key: str = "FORENSIC_COURT_SEAL_SECRET_2026"):
        self.secret_key = secret_key.encode("utf-8")

    def generate_hmac_seal(self, report_data: ForensicReportData) -> str:
        """Computes cryptographic HMAC-SHA256 seal of the core evidence parameters."""
        payload = f"{report_data.case_number}:{report_data.evidence_number}:{report_data.sha256_hash}:{report_data.examiner_name}"
        return hmac.new(self.secret_key, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def generate_pdf_report(self, data: ForensicReportData, output_path: str) -> str:
        """
        Generates court-admissible PDF report complete with Section 63 BSA certificate & QR code.
        """
        out = Path(output_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)

        doc = SimpleDocTemplate(
            str(out),
            pagesize=letter,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36,
        )

        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            "CourtTitle",
            parent=styles["Heading1"],
            fontSize=16,
            leading=20,
            textColor=colors.HexColor("#1A365D"),
            alignment=1,
        )
        subtitle_style = ParagraphStyle(
            "CourtSubtitle",
            parent=styles["Normal"],
            fontSize=10,
            leading=14,
            textColor=colors.HexColor("#4A5568"),
            alignment=1,
        )
        section_heading = ParagraphStyle(
            "SectionHeading",
            parent=styles["Heading2"],
            fontSize=12,
            leading=16,
            textColor=colors.HexColor("#2B6CB0"),
            spaceBefore=10,
            spaceAfter=6,
        )
        body_style = ParagraphStyle(
            "BodyTextCustom",
            parent=styles["Normal"],
            fontSize=9,
            leading=12,
            textColor=colors.HexColor("#2D3748"),
        )
        affidavit_style = ParagraphStyle(
            "AffidavitStyle",
            parent=styles["Normal"],
            fontSize=8,
            leading=11,
            textColor=colors.HexColor("#1A202C"),
            fontName="Helvetica-Oblique",
        )

        elements = []

        # 1. Header Banner
        elements.append(Paragraph("DIGITAL FORENSIC EVIDENCE CERTIFICATE & REPORT", title_style))
        elements.append(Paragraph("Under Section 63 of Bharatiya Sakshya Adhiniyam, 2023 (formerly Sec 65B Indian Evidence Act)", subtitle_style))
        elements.append(Spacer(1, 14))

        # 2. Case & Examiner Metadata Table
        seal = self.generate_hmac_seal(data)
        ist_tz = timezone(timedelta(hours=5, minutes=30))
        raw_time = data.created_at or datetime.now(timezone.utc)
        report_time = raw_time.astimezone(ist_tz) if raw_time.tzinfo else raw_time.replace(tzinfo=timezone.utc).astimezone(ist_tz)

        case_table_data = [
            [Paragraph("<b>Case Number:</b>", body_style), Paragraph(data.case_number, body_style),
             Paragraph("<b>Seizure Memo No:</b>", body_style), Paragraph(data.seizure_memo_number, body_style)],
            [Paragraph("<b>Case Title:</b>", body_style), Paragraph(data.title, body_style),
             Paragraph("<b>Date of Report:</b>", body_style), Paragraph(report_time.strftime("%d-%m-%Y %H:%M:%S IST"), body_style)],
            [Paragraph("<b>Forensic Examiner:</b>", body_style), Paragraph(data.examiner_name, body_style),
             Paragraph("<b>Forensic Agency:</b>", body_style), Paragraph(data.examiner_agency, body_style)],
        ]
        case_table = Table(case_table_data, colWidths=[110, 160, 110, 160])
        case_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F7FAFC")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E0")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        elements.append(case_table)
        elements.append(Spacer(1, 12))

        # 3. Cryptographic Verification & Evidence Hashing Table
        elements.append(Paragraph("1. Cryptographic Evidence Integrity Receipts", section_heading))
        hash_table_data = [
            [Paragraph("<b>Evidence ID / Name:</b>", body_style), Paragraph(f"{data.evidence_number} ({data.evidence_filename})", body_style)],
            [Paragraph("<b>File Size:</b>", body_style), Paragraph(f"{data.file_size_bytes:,} Bytes ({data.file_size_bytes / (1024*1024):.2f} MB)", body_style)],
            [Paragraph("<b>SHA-256 Hash:</b>", body_style), Paragraph(f"<code>{data.sha256_hash}</code>", body_style)],
            [Paragraph("<b>MD5 Hash:</b>", body_style), Paragraph(f"<code>{data.md5_hash}</code>", body_style)],
            [Paragraph("<b>4KB Block Merkle Root:</b>", body_style), Paragraph(f"<code>{data.merkle_root or 'N/A'}</code>", body_style)],
            [Paragraph("<b>Tamper Integrity Status:</b>", body_style), Paragraph(f"<b>{data.tamper_status}</b>", body_style)],
        ]
        hash_table = Table(hash_table_data, colWidths=[150, 390])
        hash_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#EDF2F7")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E0")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        elements.append(hash_table)
        elements.append(Spacer(1, 12))

        # 4. Forensic Summary & Recovered Artifacts
        elements.append(Paragraph("2. Forensic Analysis & Carved Artifact Summary", section_heading))
        summary_data = [
            [Paragraph("<b>Detected DVR Vendor:</b>", body_style), Paragraph(data.detected_vendor, body_style),
             Paragraph("<b>Active Camera Channels:</b>", body_style), Paragraph(str(data.total_channels), body_style)],
            [Paragraph("<b>Total Recovered Video Clips:</b>", body_style), Paragraph(str(data.recovered_clips_count), body_style),
             Paragraph("<b>HMAC Verification Seal:</b>", body_style), Paragraph(f"<code>{seal[:24]}...</code>", body_style)],
        ]
        summary_table = Table(summary_data, colWidths=[130, 140, 130, 140])
        summary_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F7FAFC")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E0")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        elements.append(summary_table)
        elements.append(Spacer(1, 12))

        # 5. Section 63 BSA / 65B IEA Mandatory Legal Affidavit
        elements.append(Paragraph("3. Certificate under Section 63 of Bharatiya Sakshya Adhiniyam, 2023", section_heading))
        affidavit_text = (
            "I hereby certify and declare that the electronic output detailed in this report was produced by an automated "
            "forensic computer system operated in the lawful course of forensic examination. The source media was maintained in "
            "a hardware write-protected state throughout acquisition and analysis. No alterations, omissions, or tampering occurred "
            "during the digital carving pipeline. The mathematical SHA-256 and Merkle hash receipts above accurately reflect the "
            "contents of the raw seized physical evidence at the time of examination."
        )
        elements.append(Paragraph(affidavit_text, affidavit_style))
        elements.append(Spacer(1, 10))

        # 6. QR Code & Cryptographic Verification Seal
        qr_content = (
            f"CASE:{data.case_number}|EVID:{data.evidence_number}|SHA256:{data.sha256_hash}|"
            f"EXAMINER:{data.examiner_name}|SEAL:{seal[:16]}"
        )
        qr_widget = QrCodeWidget(qr_content)
        qr_widget.barWidth = 70
        qr_widget.barHeight = 70
        qr_widget.qrVersion = 2
        d = Drawing(75, 75)
        d.add(qr_widget)

        footer_table_data = [
            [d, Paragraph(f"<b>Cryptographic QR Seal Receipt:</b><br/>"
                          f"Scan with verification CLI or court terminal to validate hash authenticity.<br/>"
                          f"<b>HMAC Signature:</b> <code>{seal}</code><br/>"
                          f"<b>Digital Signature of Examiner:</b> ___________________________", body_style)]
        ]
        footer_table = Table(footer_table_data, colWidths=[85, 455])
        footer_table.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E0")),
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#EDF2F7")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        elements.append(footer_table)

        doc.build(elements)
        audit_logger.info(f"Generated court-ready PDF report: {out}")
        return str(out)

    def generate_html_report(self, data: ForensicReportData, output_path: str) -> str:
        """Generates companion HTML report with interactive styling."""
        out = Path(output_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)

        seal = self.generate_hmac_seal(data)
        ist_tz = timezone(timedelta(hours=5, minutes=30))
        raw_time = data.created_at or datetime.now(timezone.utc)
        report_time = raw_time.astimezone(ist_tz) if raw_time.tzinfo else raw_time.replace(tzinfo=timezone.utc).astimezone(ist_tz)

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Forensic Evidence Certificate - {data.case_number}</title>
<style>
  body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 40px; color: #2D3748; background: #F7FAFC; }}
  .container {{ max-width: 900px; margin: auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }}
  h1 {{ color: #1A365D; text-align: center; margin-bottom: 5px; font-size: 24px; }}
  .subtitle {{ text-align: center; color: #4A5568; margin-bottom: 25px; font-size: 14px; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 20px; }}
  th, td {{ border: 1px solid #CBD5E0; padding: 10px; font-size: 13px; }}
  th {{ background-color: #EDF2F7; text-align: left; }}
  .seal {{ background: #EBF8FF; border: 1px solid #BEE3F8; padding: 15px; border-radius: 6px; font-family: monospace; word-break: break-all; }}
  .affidavit {{ font-style: italic; background: #FEFCBF; border-left: 4px solid #D69E2E; padding: 12px; margin-bottom: 20px; font-size: 13px; }}
</style>
</head>
<body>
<div class="container">
  <h1>DIGITAL FORENSIC EVIDENCE CERTIFICATE & REPORT</h1>
  <div class="subtitle">Under Section 63 of Bharatiya Sakshya Adhiniyam, 2023 (BSA) / Sec 65B IEA</div>

  <table>
    <tr><th>Case Number</th><td>{data.case_number}</td><th>Seizure Memo No</th><td>{data.seizure_memo_number}</td></tr>
    <tr><th>Case Title</th><td>{data.title}</td><th>Date of Report</th><td>{report_time.strftime("%d-%m-%Y %H:%M:%S IST")}</td></tr>
    <tr><th>Forensic Examiner</th><td>{data.examiner_name}</td><th>Agency</th><td>{data.examiner_agency}</td></tr>
  </table>

  <h3>1. Cryptographic Evidence Integrity Receipts</h3>
  <table>
    <tr><th>Evidence ID</th><td>{data.evidence_number} ({data.evidence_filename})</td></tr>
    <tr><th>SHA-256 Hash</th><td><code>{data.sha256_hash}</code></td></tr>
    <tr><th>MD5 Hash</th><td><code>{data.md5_hash}</code></td></tr>
    <tr><th>4KB Merkle Root</th><td><code>{data.merkle_root or 'N/A'}</code></td></tr>
    <tr><th>Tamper Status</th><td><b>{data.tamper_status}</b></td></tr>
  </table>

  <h3>2. Statutory Certificate & Affidavit</h3>
  <div class="affidavit">
    I hereby certify that the electronic output detailed in this report was produced by an automated forensic system in the lawful course of investigation. The source media was maintained under write-blocking controls. No unauthorized alterations occurred.
  </div>

  <div class="seal">
    <strong>HMAC-SHA256 Document Seal:</strong> {seal}
  </div>
</div>
</body>
</html>"""
        out.write_text(html_content, encoding="utf-8")
        return str(out)
