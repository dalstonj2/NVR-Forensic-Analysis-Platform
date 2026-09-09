from zipfile import ZipFile
from io import BytesIO

from app.services.anomaly_reporting import (
    detect_anomalies,
    export_anomaly_report_docx,
    export_anomaly_report_pdf,
    format_anomaly_report,
    synthetic_forensic_cases,
)


def test_anomaly_report_pdf_export_creates_valid_pdf_bytes():
    case_data = synthetic_forensic_cases()[0]
    report = format_anomaly_report(case_data, detect_anomalies(case_data))

    pdf_bytes = export_anomaly_report_pdf(report)

    assert pdf_bytes.startswith(b"%PDF-")
    assert b"DVR/NVR Forensic Anomaly Report" in pdf_bytes
    assert b"HTML" not in pdf_bytes


def test_anomaly_report_pdf_export_keeps_long_reports_across_pages():
    report = "\n".join([f"- Long forensic finding line {i}: {'A' * 140}" for i in range(130)])

    pdf_bytes = export_anomaly_report_pdf(report)

    assert pdf_bytes.startswith(b"%PDF-")
    assert b"Page 1 of" in pdf_bytes
    assert b"Page 2 of" in pdf_bytes
    assert b"Long forensic finding line 129" in pdf_bytes


def test_anomaly_report_docx_export_creates_valid_docx_package():
    case_data = synthetic_forensic_cases()[0]
    report = format_anomaly_report(case_data, detect_anomalies(case_data))

    docx_bytes = export_anomaly_report_docx(report)

    with ZipFile(BytesIO(docx_bytes)) as docx:
        names = set(docx.namelist())
        document_xml = docx.read("word/document.xml").decode("utf-8")

    assert "[Content_Types].xml" in names
    assert "_rels/.rels" in names
    assert "word/document.xml" in names
    assert "DVR/NVR Forensic Anomaly Report" in document_xml
    assert "HTML" not in document_xml
