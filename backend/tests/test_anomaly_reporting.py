from app.services.anomaly_reporting import (
    build_ollama_report_prompt,
    detect_anomalies,
    format_anomaly_report,
    report_format_template,
    synthetic_forensic_cases,
    synthetic_instruction_examples,
)


def test_detect_anomalies_flags_hash_manifest_and_timeline_issues():
    case_data = {
        "case_id": "CASE-001",
        "evidence_id": "EVD-001",
        "integrity": {
            "expected_sha256": "a" * 64,
            "current_sha256": "b" * 64,
            "integrity_verified": False,
        },
        "manifest": {"exists": True, "verified": False},
        "file": {"exists": True},
        "parser": {"vendor": "Unknown", "confidence_score": 35},
        "custody_chain": [
            {"sequence": 1, "action": "ACQUIRED", "actor": "Examiner"},
            {"sequence": 3, "action": "CUSTOM_TRANSFER", "actor": "Lab"},
        ],
        "timeline": {"gaps": ["10:00 to 10:15"], "overlaps": ["11:00 to 11:02"]},
        "recovery": {"deleted_segments": 2, "failed_segments": ["Incomplete frame"]},
    }

    codes = {anomaly["code"] for anomaly in detect_anomalies(case_data)}

    assert "HASH_MISMATCH" in codes
    assert "MANIFEST_VERIFICATION_FAILED" in codes
    assert "UNKNOWN_VENDOR" in codes
    assert "LOW_PARSER_CONFIDENCE" in codes
    assert "CUSTODY_SEQUENCE_ANOMALY" in codes
    assert "UNKNOWN_CUSTODY_ACTION" in codes
    assert "TIMELINE_GAP" in codes
    assert "TIMELINE_OVERLAP" in codes
    assert "DELETED_SEGMENTS_FOUND" in codes
    assert "RECOVERY_FAILURE" in codes


def test_detect_anomalies_returns_empty_for_clean_case():
    clean_case = {
        "case_id": "CASE-002",
        "evidence_id": "EVD-002",
        "integrity": {
            "expected_sha256": "a" * 64,
            "current_sha256": "a" * 64,
            "integrity_verified": True,
        },
        "manifest": {"exists": True, "verified": True},
        "file": {"exists": True},
        "parser": {"vendor": "Hikvision", "confidence_score": 90},
        "custody_chain": [
            {"sequence": 1, "action": "ACQUIRED", "actor": "Examiner"},
            {"sequence": 2, "action": "HASHED", "actor": "Examiner"},
            {"sequence": 3, "action": "PRESERVED", "actor": "Examiner"},
        ],
        "timeline": {"gaps": [], "overlaps": []},
        "recovery": {"deleted_segments": 0, "failed_segments": []},
    }

    assert detect_anomalies(clean_case) == []


def test_report_formatter_contains_required_sections_and_anomaly_details():
    sample_case = synthetic_forensic_cases()[0]
    report = format_anomaly_report(sample_case)

    assert "# DVR/NVR Forensic Anomaly Report" in report
    assert "## Case Information" in report
    assert "## Evidence Integrity Summary" in report
    assert "## Detected Anomalies" in report
    assert "## Timeline Findings" in report
    assert "## Chain of Custody Review" in report
    assert "## Recovery and Parser Summary" in report
    assert "## Final Examiner Notes" in report
    assert "Evidence hash mismatch" in report
    assert "Manual examiner review is required" in report


def test_report_format_template_and_ollama_prompt_are_grounded():
    template = report_format_template()
    examples = synthetic_instruction_examples()
    case_data = synthetic_forensic_cases()[0]
    anomalies = detect_anomalies(case_data)
    prompt = build_ollama_report_prompt(case_data, anomalies)

    assert "Detected Anomalies" in template
    assert len(examples) >= 2
    assert "Do not invent evidence" in prompt
    assert "Detected rule-based anomalies" in prompt
    assert "CASE-TRAIN-2026-014" in prompt


def test_synthetic_cases_use_parser_aligned_fields():
    cases = synthetic_forensic_cases()
    vendors = {case["parser"]["vendor"] for case in cases}

    assert "Hikvision (HIKFS/IFS)" in vendors
    assert "Dahua/CP Plus (DHFS/DHAV)" in vendors
    assert "Generic H.264/H.265 Raw Stream Carver" in vendors

    for case in cases:
        assert case["data_notice"].startswith("Synthetic training record")
        assert case["file"]["sector_size"] == 512
        assert "matched_signature" in case["parser"]
        assert case["recordings"]
        for recording in case["recordings"]:
            assert "byte_offset" in recording
            assert "sector_start" in recording
            assert "carve_method" in recording
            assert "codec" in recording
