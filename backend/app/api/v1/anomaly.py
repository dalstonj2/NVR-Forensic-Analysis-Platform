"""
FastAPI Router for LLM-Assisted Forensic Anomaly Reporting & Ollama Integration.
"""
from typing import List, Dict, Any, Optional
import httpx
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_current_user, require_permission
from app.core.rbac import Permission
from app.models.user import User
from app.models.evidence import EvidenceItem
from app.models.case import Case
from app.models.audit_log import AuditLog
from app.models.channel import CameraChannel
from app.models.recording import RecordingChunk
from app.core.logging import audit_logger
from app.services.anomaly_reporting import (
    synthetic_forensic_cases,
    detect_anomalies,
    format_anomaly_report,
    build_ollama_report_prompt,
    export_anomaly_report_docx,
    export_anomaly_report_pdf,
    severity_counts,
)

router = APIRouter()

OLLAMA_BASE_URL = "http://127.0.0.1:11434"


class AnomalyReportRequest(BaseModel):
    sample_index: Optional[int] = 0
    case_data: Optional[Dict[str, Any]] = None
    model: str = "llama3.2"
    use_ollama: bool = True
    ollama_url: Optional[str] = OLLAMA_BASE_URL


class AnomalyReportResponse(BaseModel):
    ollama_available: bool
    ollama_model: str
    ollama_error: Optional[str] = None
    case_data: Dict[str, Any]
    anomalies: List[Dict[str, Any]]
    severity_summary: Dict[str, int]
    deterministic_report: str
    llm_report: Optional[str] = None
    prompt: str


class AnomalyExportRequest(AnomalyReportRequest):
    include_llm_text: bool = True
    report_text: Optional[str] = None


@router.get("/samples")
def get_synthetic_samples(
    current_user: User = Depends(require_permission(Permission.CASE_READ)),
):
    """Returns realistic synthetic forensic cases designed for anomaly detection demonstration."""
    cases = synthetic_forensic_cases()
    summaries = []
    for i, c in enumerate(cases):
        anomalies = detect_anomalies(c)
        counts = severity_counts(anomalies)
        summaries.append({
            "sample_index": i,
            "case_id": c.get("case_id"),
            "evidence_id": c.get("evidence_id"),
            "vendor": c.get("vendor") or c.get("parser", {}).get("vendor", "Unknown"),
            "filesystem": c.get("filesystem") or c.get("parser", {}).get("filesystem", "Unknown"),
            "description": c.get("description", f"Synthetic surveillance sample {i+1}"),
            "anomaly_count": len(anomalies),
            "severity_summary": counts,
            "raw_data": c,
        })
    return summaries


@router.get("/ollama-status")
def check_ollama_status(
    url: str = OLLAMA_BASE_URL,
    current_user: User = Depends(require_permission(Permission.CASE_READ)),
):
    """Probes local Ollama instance and returns available models."""
    try:
        with httpx.Client(timeout=3.0) as client:
            resp = client.get(f"{url.rstrip('/')}/api/tags")
            if resp.status_code == 200:
                data = resp.json()
                models = [m.get("name") for m in data.get("models", [])]
                return {
                    "available": True,
                    "url": url,
                    "models": models,
                    "default_model": models[0] if models else "llama3.2",
                }
    except Exception as e:
        return {
            "available": False,
            "url": url,
            "models": [],
            "error": str(e),
            "message": "Local Ollama server is not running or unreachable on port 11434. Fallback deterministic reports will be used.",
        }
    return {
        "available": False,
        "url": url,
        "models": [],
        "message": "Ollama responded with non-200 status.",
    }


@router.post("/demo-report", response_model=AnomalyReportResponse)
def generate_anomaly_report(
    payload: AnomalyReportRequest,
    current_user: User = Depends(require_permission(Permission.CASE_READ)),
):
    """
    Executes rule-based forensic anomaly detection and generates a court-grounded report,
    optionally summarized via local Ollama LLM with automatic deterministic fallback.
    """
    cases = synthetic_forensic_cases()
    if payload.case_data:
        case_data = payload.case_data
    elif payload.sample_index is not None and 0 <= payload.sample_index < len(cases):
        case_data = cases[payload.sample_index]
    else:
        case_data = cases[0] if cases else {}

    anomalies = detect_anomalies(case_data)
    counts = severity_counts(anomalies)
    deterministic_report = format_anomaly_report(case_data, anomalies)
    prompt = build_ollama_report_prompt(case_data, anomalies)

    llm_report = None
    ollama_available = False
    ollama_error = None

    if payload.use_ollama:
        target_url = (payload.ollama_url or OLLAMA_BASE_URL).rstrip("/")
        try:
            with httpx.Client(timeout=120.0) as client:
                ollama_payload = {
                    "model": payload.model,
                    "prompt": prompt,
                    "stream": False,
                    "options": {
                        "temperature": 0,
                        "num_predict": 700,
                        "num_ctx": 2048,
                    },
                }
                resp = client.post(f"{target_url}/api/generate", json=ollama_payload)
                if resp.status_code == 200:
                    result = resp.json()
                    llm_report = result.get("response")
                    ollama_available = True
                else:
                    ollama_error = f"Ollama HTTP {resp.status_code}: {resp.text}"
        except httpx.ConnectError:
            ollama_error = "Ollama is not running locally (Connection refused on port 11434). Showing deterministic forensic report."
        except httpx.TimeoutException:
            ollama_error = "Ollama request timed out after 120s. Showing deterministic forensic report."
        except Exception as e:
            ollama_error = f"Ollama communication error: {str(e)}"

    return AnomalyReportResponse(
        ollama_available=ollama_available,
        ollama_model=payload.model,
        ollama_error=ollama_error,
        case_data=case_data,
        anomalies=anomalies,
        severity_summary=counts,
        deterministic_report=deterministic_report,
        llm_report=llm_report,
        prompt=prompt,
    )


def _report_text_for_export(payload: AnomalyExportRequest) -> str:
    if payload.report_text:
        return payload.report_text
    report = generate_anomaly_report(payload)
    if payload.include_llm_text and report.llm_report:
        return report.llm_report
    return report.deterministic_report


def _build_case_data_from_evidence(
    evidence: EvidenceItem,
    case: Optional[Case],
    current_user: User,
    channels: List[CameraChannel],
    chunks: List[RecordingChunk],
    audit_logs: List[AuditLog],
) -> Dict[str, Any]:
    current_sha256 = evidence.sha256_hash
    file_exists = False
    if evidence.file_path:
        evidence_path = Path(evidence.file_path)
        file_exists = evidence_path.exists()
        if file_exists:
            try:
                from app.services.integrity.hashing import calculate_sha256

                current_sha256 = calculate_sha256(str(evidence_path))
            except Exception as e:
                audit_logger.warning(f"Could not recalculate current SHA-256 for anomaly review: {e}")

    parser_confidence = evidence.confidence_score if evidence.confidence_score is not None else 50

    return {
        "case_id": case.case_number if case else "CASE-ACTIVE",
        "evidence_id": evidence.evidence_number,
        "examiner": current_user.username,
        "source": evidence.file_path,
        "integrity": {
            "expected_sha256": evidence.sha256_hash,
            "current_sha256": current_sha256,
            "md5": evidence.md5_hash,
            "integrity_verified": evidence.integrity_verified,
        },
        "file": {
            "exists": file_exists,
            "size_bytes": evidence.file_size_bytes,
        },
        "parser": {
            "vendor": evidence.detected_vendor or "UNKNOWN",
            "filesystem": evidence.filesystem_type or "UNKNOWN",
            "confidence_score": parser_confidence,
        },
        "timeline": {
            "gaps": [],
            "overlaps": [],
            "channels_count": len(channels),
        },
        "recovery": {
            "deleted_segments": sum(1 for c in chunks if c.is_deleted),
            "recovered_chunks": len(chunks),
        },
        "custody_chain": [
            {
                "sequence": log.id,
                "action": log.action,
                "actor": log.actor,
                "timestamp": log.timestamp.isoformat() if log.timestamp else None,
            }
            for log in audit_logs
        ],
    }


@router.get("/demo-report/export/pdf")
@router.post("/demo-report/export/pdf")
def export_demo_report_pdf(
    payload: Optional[AnomalyExportRequest] = None,
    current_user: User = Depends(require_permission(Permission.CASE_READ)),
):
    """Exports an anomaly review report as PDF bytes."""
    payload = payload or AnomalyExportRequest()
    report_text = _report_text_for_export(payload)
    pdf_bytes = export_anomaly_report_pdf(report_text)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="forensic_anomaly_report.pdf"'},
    )


@router.get("/demo-report/export/docx")
@router.post("/demo-report/export/docx")
def export_demo_report_docx(
    payload: Optional[AnomalyExportRequest] = None,
    current_user: User = Depends(require_permission(Permission.CASE_READ)),
):
    """Exports an anomaly review report as DOCX bytes."""
    payload = payload or AnomalyExportRequest()
    report_text = _report_text_for_export(payload)
    docx_bytes = export_anomaly_report_docx(report_text)
    return Response(
        content=docx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers={"Content-Disposition": 'attachment; filename="forensic_anomaly_report.docx"'},
    )


def _load_evidence_context(db: Session, evidence_id: int):
    evidence = db.query(EvidenceItem).filter(EvidenceItem.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=404, detail=f"Evidence item {evidence_id} not found.")

    case = db.query(Case).filter(Case.id == evidence.case_id).first() if evidence.case_id else None
    channels = db.query(CameraChannel).filter(CameraChannel.evidence_id == evidence.id).all()
    chunks = db.query(RecordingChunk).filter(RecordingChunk.evidence_id == evidence.id).all()
    audit_logs = db.query(AuditLog).filter(AuditLog.evidence_id == evidence.id).order_by(AuditLog.id.asc()).all()
    return evidence, case, channels, chunks, audit_logs


@router.get("/evaluate-evidence/{evidence_id}/export/pdf")
@router.post("/evaluate-evidence/{evidence_id}/export/pdf")
def export_evidence_report_pdf(
    evidence_id: int,
    model: str = Query("llama3.2"),
    use_ollama: bool = Query(True),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """Exports a real ingested evidence anomaly review as PDF bytes."""
    evidence, case, channels, chunks, audit_logs = _load_evidence_context(db, evidence_id)
    case_data = _build_case_data_from_evidence(evidence, case, current_user, channels, chunks, audit_logs)
    report = generate_anomaly_report(AnomalyReportRequest(case_data=case_data, model=model, use_ollama=use_ollama))
    pdf_bytes = export_anomaly_report_pdf(report.llm_report or report.deterministic_report)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="evidence_{evidence_id}_anomaly_report.pdf"'},
    )


@router.get("/evaluate-evidence/{evidence_id}/export/docx")
@router.post("/evaluate-evidence/{evidence_id}/export/docx")
def export_evidence_report_docx(
    evidence_id: int,
    model: str = Query("llama3.2"),
    use_ollama: bool = Query(True),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """Exports a real ingested evidence anomaly review as DOCX bytes."""
    evidence, case, channels, chunks, audit_logs = _load_evidence_context(db, evidence_id)
    case_data = _build_case_data_from_evidence(evidence, case, current_user, channels, chunks, audit_logs)
    report = generate_anomaly_report(AnomalyReportRequest(case_data=case_data, model=model, use_ollama=use_ollama))
    docx_bytes = export_anomaly_report_docx(report.llm_report or report.deterministic_report)
    return Response(
        content=docx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers={"Content-Disposition": f'attachment; filename="evidence_{evidence_id}_anomaly_report.docx"'},
    )


@router.post("/evaluate-evidence/{evidence_id}", response_model=AnomalyReportResponse)
def evaluate_real_evidence_item(
    evidence_id: int,
    model: str = Query("llama3.2"),
    use_ollama: bool = Query(True),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.EVIDENCE_READ)),
):
    """
    Extracts structured telemetry from an ingested Evidence item in the database,
    evaluates it through rule-based anomaly detection, and generates an AI forensic summary.
    """
    evidence, case, channels, chunks, audit_logs = _load_evidence_context(db, evidence_id)
    case_data = _build_case_data_from_evidence(evidence, case, current_user, channels, chunks, audit_logs)

    return generate_anomaly_report(
        AnomalyReportRequest(
            case_data=case_data,
            model=model,
            use_ollama=use_ollama,
        )
    )
