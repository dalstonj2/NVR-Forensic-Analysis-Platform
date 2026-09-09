"""Deterministic forensic anomaly report formatting."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional

from app.services.anomaly_reporting.anomaly_detector import detect_anomalies, severity_counts


REPORT_SECTIONS = [
    "Case Information",
    "Evidence Integrity Summary",
    "Detected Anomalies",
    "Timeline Findings",
    "Chain of Custody Review",
    "Recovery and Parser Summary",
    "Final Examiner Notes",
]


def report_format_template() -> Dict[str, List[str]]:
    """Return the standard forensic anomaly report structure."""
    return {
        "Case Information": ["case_id", "evidence_id", "examiner", "source", "report_generated_at"],
        "Evidence Integrity Summary": ["expected_sha256", "current_sha256", "md5", "integrity_verified"],
        "Detected Anomalies": ["severity", "title", "evidence", "recommendation"],
        "Timeline Findings": ["gaps", "overlaps"],
        "Chain of Custody Review": ["sequence", "action", "actor", "timestamp"],
        "Recovery and Parser Summary": ["vendor", "filesystem", "parser_confidence", "deleted_segments"],
        "Final Examiner Notes": ["verified_facts", "items_requiring_manual_review", "limitations"],
    }


def _value(data: Dict[str, Any], *keys: str, default: str = "Not provided") -> Any:
    """Read the first present value from a nested forensic data dictionary."""
    for key in keys:
        current: Any = data
        found = True
        for part in key.split("."):
            if not isinstance(current, dict) or part not in current:
                found = False
                break
            current = current[part]
        if found and current not in (None, ""):
            return current
    return default


def _line(label: str, value: Any) -> str:
    """Format one Markdown report field."""
    return f"- {label}: {value}"


def format_anomaly_report(
    case_data: Dict[str, Any],
    anomalies: Optional[List[Dict[str, Any]]] = None,
) -> str:
    """Create a standard Markdown anomaly report from case data and anomalies."""
    detected = anomalies if anomalies is not None else detect_anomalies(case_data)
    counts = severity_counts(detected)
    generated_at = datetime.now(timezone.utc).isoformat()

    lines = [
        "# DVR/NVR Forensic Anomaly Report",
        "",
        "## Case Information",
        _line("Case ID", _value(case_data, "case_id")),
        _line("Evidence ID", _value(case_data, "evidence_id")),
        _line("Examiner", _value(case_data, "examiner", "manifest.examiner")),
        _line("Source", _value(case_data, "source", "manifest.source")),
        _line("Report Generated At", generated_at),
        "",
        "## Evidence Integrity Summary",
        _line("Expected SHA-256", _value(case_data, "integrity.expected_sha256", "sha256_expected")),
        _line("Current SHA-256", _value(case_data, "integrity.current_sha256", "sha256_current")),
        _line("MD5", _value(case_data, "integrity.md5", "md5")),
        _line("Integrity Verified", _value(case_data, "integrity.integrity_verified", "integrity_verified")),
        "",
        "## Detected Anomalies",
        _line("Critical", counts.get("CRITICAL", 0)),
        _line("High", counts.get("HIGH", 0)),
        _line("Medium", counts.get("MEDIUM", 0)),
        _line("Low", counts.get("LOW", 0)),
    ]

    if detected:
        for index, anomaly in enumerate(detected, start=1):
            lines.extend(
                [
                    "",
                    f"### {index}. {anomaly['title']}",
                    _line("Code", anomaly["code"]),
                    _line("Severity", anomaly["severity"]),
                    _line("Evidence", anomaly["evidence"]),
                    _line("Recommended Action", anomaly["recommendation"]),
                ]
            )
    else:
        lines.append("- No anomalies detected from the supplied structured data.")

    timeline = case_data.get("timeline", {})
    lines.extend(
        [
            "",
            "## Timeline Findings",
            _line("Gaps", timeline.get("gaps", [])),
            _line("Overlaps", timeline.get("overlaps", [])),
            "",
            "## Chain of Custody Review",
        ]
    )

    custody_chain = case_data.get("custody_chain", [])
    if custody_chain:
        for event in custody_chain:
            sequence = event.get("sequence", event.get("sequence_number", "N/A"))
            lines.append(
                f"- Sequence {sequence}: {event.get('action', 'UNKNOWN')} by "
                f"{event.get('actor', 'Unknown')} at {event.get('timestamp', 'Not provided')}"
            )
    else:
        lines.append("- No custody events supplied.")

    recovery = case_data.get("recovery", {})
    parser = case_data.get("parser", {})
    lines.extend(
        [
            "",
            "## Recovery and Parser Summary",
            _line("Vendor", _value(case_data, "parser.vendor", "vendor")),
            _line("Filesystem", _value(case_data, "parser.filesystem", "filesystem")),
            _line("Parser Confidence", _value(case_data, "parser.confidence_score", "confidence_score")),
            _line("Deleted Segments", recovery.get("deleted_segments", 0)),
            "",
            "## Final Examiner Notes",
            "- This report is generated from structured forensic platform outputs.",
            "- The LLM may explain these findings later, but anomaly decisions must remain rule-based and verifiable.",
            "- Manual examiner review is required before legal or investigative conclusions are finalized.",
        ]
    )

    return "\n".join(lines)


def _compact_case_for_llm(case_data: Dict[str, Any]) -> Dict[str, Any]:
    """Keep only the fields needed for a fast, grounded LLM explanation."""
    timeline = case_data.get("timeline", {})
    recovery = case_data.get("recovery", {})
    parser = case_data.get("parser", {})
    integrity = case_data.get("integrity", {})
    recordings = case_data.get("recordings", [])
    custody_chain = case_data.get("custody_chain", [])

    return {
        "case_id": case_data.get("case_id"),
        "evidence_id": case_data.get("evidence_id"),
        "examiner": case_data.get("examiner"),
        "source": case_data.get("source"),
        "integrity": {
            "expected_sha256": integrity.get("expected_sha256") or case_data.get("sha256_expected"),
            "current_sha256": integrity.get("current_sha256") or case_data.get("sha256_current"),
            "md5": integrity.get("md5") or case_data.get("md5"),
            "integrity_verified": integrity.get("integrity_verified", case_data.get("integrity_verified")),
        },
        "parser": {
            "vendor": parser.get("vendor") or case_data.get("vendor"),
            "filesystem": parser.get("filesystem") or case_data.get("filesystem"),
            "confidence_score": parser.get("confidence_score", case_data.get("confidence_score")),
            "matched_signature": parser.get("matched_signature"),
        },
        "timeline": {
            "gaps": timeline.get("gaps", [])[:5],
            "overlaps": timeline.get("overlaps", [])[:5],
            "channels_count": timeline.get("channels_count"),
        },
        "recovery": {
            "deleted_segments": recovery.get("deleted_segments", 0),
            "recovered_chunks": recovery.get("recovered_chunks"),
            "failed_segments": recovery.get("failed_segments", [])[:5],
        },
        "custody_chain": custody_chain[:8],
        "recording_sample": recordings[:5],
    }


def build_ollama_report_prompt(case_data: Dict[str, Any], anomalies: List[Dict[str, Any]]) -> str:
    """Build a grounded prompt for Ollama to explain detected anomalies."""
    compact_case = _compact_case_for_llm(case_data)
    compact_anomalies = anomalies[:12]
    return (
        "You are assisting a DVR/NVR forensic examiner.\n"
        "Use only the structured data below. Do not invent evidence.\n"
        "Separate verified facts from interpretation.\n"
        "Write a concise forensic anomaly review in the provided report sections.\n"
        "Keep the answer under 700 words.\n\n"
        f"Report format sections: {', '.join(REPORT_SECTIONS)}\n\n"
        f"Structured case data:\n{json.dumps(compact_case, default=str, ensure_ascii=True)}\n\n"
        f"Detected rule-based anomalies:\n{json.dumps(compact_anomalies, default=str, ensure_ascii=True)}\n"
    )

