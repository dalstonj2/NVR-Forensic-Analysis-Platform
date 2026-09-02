"""
Unit and Integration Tests for Statutory Indian Legal Metadata & CASE/UCO Export.
Validates FIR, Panchnama, Investigating Officer fields, Merkle audit chains, and JSON-LD ontology output.
"""
import pytest
from app.models.case import Case
from app.models.evidence import EvidenceItem
from app.models.audit_log import AuditLog
from app.services.export_service import CaseUCOExportService


def test_case_creation_with_statutory_legal_fields(client, db_session):
    """Verifies creation of a case with complete Indian criminal justice metadata."""
    payload = {
        "case_number": "CR-2026-STATUTORY-001",
        "title": "State vs Unknown (CCTV Evidence Inquest)",
        "examiner_name": "Detective V. Sharma (#8819)",
        "description": "Seized Hikvision & Dahua 16-channel surveillance feeds.",
        "fir_number": "FIR-204/2026",
        "police_station": "Cyber Crime Police Station, Central District",
        "district_state": "New Delhi, NCT",
        "court_name": "Chief Metropolitan Magistrate Court, Tis Hazari",
        "seizure_panchnama_no": "MEMO-PANCHNAMA-8842",
        "investigating_officer_name": "Insp. R. K. Verma",
        "investigating_officer_badge": "DEL-POL-4412",
    }

    response = client.post("/api/v1/cases/", json=payload)
    assert response.status_code == 201, response.text
    data = response.json()

    assert data["case_number"] == payload["case_number"]
    assert data["fir_number"] == payload["fir_number"]
    assert data["police_station"] == payload["police_station"]
    assert data["district_state"] == payload["district_state"]
    assert data["court_name"] == payload["court_name"]
    assert data["seizure_panchnama_no"] == payload["seizure_panchnama_no"]
    assert data["investigating_officer_name"] == payload["investigating_officer_name"]
    assert data["investigating_officer_badge"] == payload["investigating_officer_badge"]

    # Verify persisted in database
    db_case = db_session.query(Case).filter_by(case_number=payload["case_number"]).first()
    assert db_case is not None
    assert db_case.fir_number == "FIR-204/2026"
    assert db_case.seizure_panchnama_no == "MEMO-PANCHNAMA-8842"


def test_case_update_statutory_fields(client, db_session):
    """Verifies that non-custodial statutory fields can be updated while preserving immutable examiner."""
    case = Case(
        case_number="CR-2026-UPDATE-TEST",
        title="Initial Investigation",
        examiner_name="Original Examiner",
        fir_number="FIR-100/2026",
    )
    db_session.add(case)
    db_session.commit()
    db_session.refresh(case)

    update_payload = {
        "title": "Amended Inquest Matter",
        "court_name": "Sessions Court No. 4",
        "seizure_panchnama_no": "PANCHNAMA-SUPPLEMENTARY-01",
    }

    response = client.patch(f"/api/v1/cases/{case.id}", json=update_payload)
    assert response.status_code == 200
    data = response.json()
    assert data["title"] == "Amended Inquest Matter"
    assert data["court_name"] == "Sessions Court No. 4"
    assert data["seizure_panchnama_no"] == "PANCHNAMA-SUPPLEMENTARY-01"
    assert data["examiner_name"] == "Original Examiner"  # Immutable


def test_case_uco_ontology_export_structure(client, db_session, tmp_path):
    """Verifies that case export produces valid NIST CASE/UCO JSON-LD ontology."""
    # 1. Create a test case
    case = Case(
        case_number="CR-2026-UCO-EXPORT",
        title="Jewelry Vault Surveillance Examination",
        examiner_name="Senior Examiner A. Roy",
        fir_number="FIR-305/2026",
        police_station="Special Cell, Lodhi Colony",
        court_name="Patiala House Courts",
        seizure_panchnama_no="PANCHNAMA-VAULT-09",
        investigating_officer_name="ACP M. Singh",
        investigating_officer_badge="ACP-901",
    )
    db_session.add(case)
    db_session.commit()
    db_session.refresh(case)

    # 2. Add an evidence item with SHA-256 hash
    test_img = tmp_path / "target_evidence.dd"
    test_img.write_bytes(b"\x44\x48\x46\x53" + b"\x00" * 4092)
    ev = EvidenceItem(
        case_id=case.id,
        evidence_number="EVD-2026-UCO-01",
        file_path=str(test_img),
        file_size_bytes=4096,
        sha256_hash="5fbd8bfd014418cbb1d47d327508bd9c8df23b072c4081f65b7b1be8b1778866",
        md5_hash="6b15e8071579030f9f62f6282c2bee04",
        detected_vendor="Dahua (DHFS)",
        filesystem_type="DHFS v4.1",
        confidence_score=0.98,
        status="HASHED",
        is_read_only=True,
        integrity_verified=True,
    )
    db_session.add(ev)

    # 3. Add an audit log event using CaseService
    from app.services.case_service import CaseService
    CaseService.log_audit(
        db=db_session,
        case_id=case.id,
        action="CREATE_CASE",
        actor="Senior Examiner A. Roy",
        description="Case initialized under Section 63 BSA 2023.",
    )
    db_session.commit()

    # 4. Request CASE/UCO Export via API
    response = client.get(f"/api/v1/cases/{case.id}/export/case-uco")
    assert response.status_code == 200, response.text
    uco_data = response.json()

    # Verify JSON-LD Schema
    assert "@context" in uco_data
    assert "@graph" in uco_data
    assert uco_data["exportMetadata"]["formatStandard"] == "CASE-UCO v1.3.0"

    nodes = uco_data["@graph"]
    types = [n["@type"] for n in nodes]
    assert "uco-identity:Person" in types
    assert "uco-investigation:Investigation" in types
    assert "uco-observable:ObservableObject" in types
    assert "case-investigation:InvestigativeAction" in types

    # Verify Investigation Node statutory metadata
    inv_node = next(n for n in nodes if n["@type"] == "uco-investigation:Investigation")
    assert inv_node["uco-core:name"] == case.title
    assert inv_node["statutoryMetadata"]["firNumber"] == "FIR-305/2026"
    assert inv_node["statutoryMetadata"]["courtJurisdiction"] == "Patiala House Courts"

    # Verify Observable Evidence Node
    obs_node = next(n for n in nodes if n["@type"] == "uco-observable:ObservableObject")
    assert obs_node["uco-core:name"] == "EVD-2026-UCO-01"
    hashes = obs_node["uco-core:hasFacet"][0]["uco-observable:hash"]
    sha_hash = next(h for h in hashes if h["uco-types:hashMethod"] == "SHA-256")
    assert sha_hash["uco-types:hashValue"] == "5fbd8bfd014418cbb1d47d327508bd9c8df23b072c4081f65b7b1be8b1778866"


def test_verify_audit_log_chain_endpoint(client, db_session):
    """Verifies that the audit log verification API returns cryptographic proof of chain integrity."""
    from app.services.case_service import CaseService
    case = Case(
        case_number="CR-2026-CHAIN-VERIFY",
        title="Audit Verification Case",
        examiner_name="Examiner Tester",
    )
    db_session.add(case)
    db_session.commit()
    db_session.refresh(case)

    # Initial log on case creation
    CaseService.log_audit(
        db=db_session,
        case_id=case.id,
        action="CREATE_CASE",
        actor="Examiner Tester",
        description="Initial log entry.",
    )
    db_session.commit()

    response = client.get(f"/api/v1/cases/{case.id}/audit-logs/verify-chain")
    assert response.status_code == 200
    data = response.json()
    assert "chain_valid" in data
    assert "verified_entries" in data
    assert data["verified_entries"] >= 1
    assert data["chain_valid"] is True
