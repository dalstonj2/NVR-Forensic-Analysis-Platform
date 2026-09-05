"""Rule-based anomaly detection for structured forensic platform outputs."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional


KNOWN_CUSTODY_ACTIONS = {
    "ACQUIRED",
    "HASHED",
    "PRESERVED",
    "PROCESSING_START",
    "VERIFIED",
    "TRANSFERRED",
    "EXPORTED",
    "INGEST_EVIDENCE",
    "STATUS_CHANGE",
    "PARSE_STARTED",
    "PARSE_COMPLETED",
}


def _blank(value: Optional[str]) -> bool:
    """Return True when a text value is missing or only whitespace."""
    return value is None or str(value).strip() == ""


def _add(
    anomalies: List[Dict[str, Any]],
    code: str,
    title: str,
    severity: str,
    evidence: str,
    recommendation: str,
) -> None:
    """Append a normalized anomaly entry."""
    anomalies.append(
        {
            "code": code,
            "title": title,
            "severity": severity,
            "evidence": evidence,
            "recommendation": recommendation,
        }
    )


def _sequence_value(event: Dict[str, Any]) -> Optional[int]:
    """Read the custody sequence field used by either API or service output."""
    value = event.get("sequence")
    if value is None:
        value = event.get("sequence_number")
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def detect_anomalies(case_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Detect forensic anomalies from already-produced platform data."""
    anomalies: List[Dict[str, Any]] = []

    integrity = case_data.get("integrity", {})
    expected_sha256 = integrity.get("expected_sha256") or case_data.get("sha256_expected")
    current_sha256 = integrity.get("current_sha256") or case_data.get("sha256_current")
    integrity_verified = integrity.get("integrity_verified", case_data.get("integrity_verified"))

    if _blank(expected_sha256):
        _add(
            anomalies,
            "MISSING_BASELINE_HASH",
            "Missing baseline SHA-256",
            "HIGH",
            "No expected SHA-256 hash was supplied for comparison.",
            "Recalculate the acquisition hash from the original evidence source before relying on analysis results.",
        )

    if expected_sha256 and current_sha256 and str(expected_sha256).lower() != str(current_sha256).lower():
        _add(
            anomalies,
            "HASH_MISMATCH",
            "Evidence hash mismatch",
            "CRITICAL",
            "The current SHA-256 does not match the acquisition SHA-256.",
            "Stop processing this copy and re-image or re-verify the original source.",
        )
    elif integrity_verified is False:
        _add(
            anomalies,
            "INTEGRITY_NOT_VERIFIED",
            "Evidence integrity is not verified",
            "HIGH",
            "The evidence record reports integrity_verified=false.",
            "Run SHA-256 verification and document the result in the custody log.",
        )

    manifest = case_data.get("manifest", {})
    if manifest.get("exists") is False:
        _add(
            anomalies,
            "MISSING_MANIFEST",
            "Evidence manifest is missing",
            "HIGH",
            "No manifest file is available for this evidence item.",
            "Generate and store a manifest containing hash, size, source, examiner, and acquisition time.",
        )
    if manifest.get("verified") is False:
        _add(
            anomalies,
            "MANIFEST_VERIFICATION_FAILED",
            "Manifest verification failed",
            "CRITICAL",
            "The manifest hash does not match the current evidence file.",
            "Treat the evidence copy as suspect until the mismatch is resolved and documented.",
        )

    file_info = case_data.get("file", {})
    if file_info.get("exists") is False:
        _add(
            anomalies,
            "EVIDENCE_FILE_MISSING",
            "Evidence file is missing",
            "CRITICAL",
            "The evidence path stored in the case record does not exist.",
            "Locate the preserved evidence copy or restore it from controlled storage before continuing.",
        )

    parser = case_data.get("parser", {})
    vendor = parser.get("vendor") or case_data.get("vendor")
    confidence = parser.get("confidence_score", case_data.get("confidence_score"))
    if vendor in (None, "", "Unknown"):
        _add(
            anomalies,
            "UNKNOWN_VENDOR",
            "Vendor format is unknown",
            "MEDIUM",
            "The parser could not identify the DVR/NVR vendor format.",
            "Run all available parser probes and document why the format remains unknown.",
        )
    if confidence is not None and int(confidence) < 50:
        _add(
            anomalies,
            "LOW_PARSER_CONFIDENCE",
            "Low parser confidence",
            "MEDIUM",
            f"Parser confidence is {confidence}%, below the 50% review threshold.",
            "Require manual examiner review before relying on extracted timeline results.",
        )

    custody_chain = case_data.get("custody_chain", [])
    if not custody_chain:
        _add(
            anomalies,
            "EMPTY_CUSTODY_CHAIN",
            "No custody events found",
            "HIGH",
            "The evidence item has no chain-of-custody records.",
            "Record acquisition, hashing, preservation, and verification events before reporting.",
        )
    else:
        sequences = [_sequence_value(event) for event in custody_chain]
        known_sequences = [seq for seq in sequences if seq is not None]
        if len(known_sequences) != len(custody_chain):
            _add(
                anomalies,
                "CUSTODY_SEQUENCE_MISSING",
                "Custody sequence is missing",
                "HIGH",
                "One or more custody records do not contain a sequence number.",
                "Fix the audit query/output so every custody event has an ordered sequence.",
            )
        elif known_sequences != sorted(known_sequences) or len(set(known_sequences)) != len(known_sequences):
            _add(
                anomalies,
                "CUSTODY_SEQUENCE_ANOMALY",
                "Custody sequence is not chronological",
                "HIGH",
                f"Observed custody sequence: {known_sequences}",
                "Review the audit log for missing, duplicated, or out-of-order custody records.",
            )
        elif known_sequences:
            expected = list(range(min(known_sequences), max(known_sequences) + 1))
            if known_sequences != expected:
                _add(
                    anomalies,
                    "CUSTODY_SEQUENCE_ANOMALY",
                    "Custody sequence has a gap",
                    "HIGH",
                    f"Observed custody sequence: {known_sequences}; expected continuous sequence: {expected}",
                    "Review the audit log for missing custody records before reporting.",
                )

        for event in custody_chain:
            action = str(event.get("action", "")).upper()
            if action and action not in KNOWN_CUSTODY_ACTIONS:
                _add(
                    anomalies,
                    "UNKNOWN_CUSTODY_ACTION",
                    "Unrecognized custody action",
                    "LOW",
                    f"Custody event uses custom action '{event.get('action')}'.",
                    "Confirm the action is intentional and explain it in the examiner notes.",
                )

    timeline = case_data.get("timeline", {})
    for gap in timeline.get("gaps", []):
        _add(
            anomalies,
            "TIMELINE_GAP",
            "Recording timeline gap",
            "MEDIUM",
            f"Timeline gap detected: {gap}",
            "Compare the gap with device settings, power events, deleted footage, and camera availability.",
        )
    for overlap in timeline.get("overlaps", []):
        _add(
            anomalies,
            "TIMELINE_OVERLAP",
            "Overlapping recording timestamps",
            "MEDIUM",
            f"Overlapping recording window detected: {overlap}",
            "Normalize timestamps and verify camera clock synchronization.",
        )

    recovery = case_data.get("recovery", {})
    deleted_count = int(recovery.get("deleted_segments", 0) or 0)
    failed_segments = recovery.get("failed_segments", [])
    if deleted_count > 0:
        _add(
            anomalies,
            "DELETED_SEGMENTS_FOUND",
            "Deleted footage recovered",
            "MEDIUM",
            f"{deleted_count} deleted/recovered recording segment(s) were found.",
            "Mark recovered clips clearly and include recovery method details in the final report.",
        )
    for segment in failed_segments:
        _add(
            anomalies,
            "RECOVERY_FAILURE",
            "Recovery failed for a segment",
            "MEDIUM",
            f"Recovery failure: {segment}",
            "Include the failure reason and avoid claiming the missing footage is unrecoverable without manual validation.",
        )

    return anomalies


def severity_counts(anomalies: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    """Count anomalies by severity for report summaries."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for anomaly in anomalies:
        severity = str(anomaly.get("severity", "LOW")).upper()
        counts[severity] = counts.get(severity, 0) + 1
    return counts
