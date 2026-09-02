import hashlib
import stat
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app import main
from app.core.config import settings
from app.core.database import get_db
from app.core.rbac import UserRole
from app.core.security import create_access_token
from app.models.audit_log import AuditLog
from app.models.case import Case
from app.models.evidence import EvidenceItem
from app.services.case_service import CaseService
from app.services.evidence_service import EvidenceService


@pytest.fixture
def lifecycle_evidence(db_session, tmp_path, monkeypatch):
    """Create evidence under a test-approved root with isolated processing storage."""
    processing_dir = tmp_path / "data"
    monkeypatch.setattr(settings, "ALLOWED_EVIDENCE_DIRS", [tmp_path.resolve()])
    monkeypatch.setattr(settings, "DATA_DIR", processing_dir)

    source_path = tmp_path / "original-evidence.raw"
    source_bytes = b"PHASE1_EVIDENCE_LIFECYCLE_PAYLOAD"
    source_path.write_bytes(source_bytes)

    case = Case(
        case_number=f"CASE-LIFECYCLE-{uuid4().hex[:12]}",
        title="Phase 1 evidence lifecycle test",
        examiner_name="Test Examiner",
    )
    db_session.add(case)
    db_session.flush()

    evidence = EvidenceItem(
        case_id=case.id,
        evidence_number=f"EVD-LIFECYCLE-{uuid4().hex[:12]}",
        file_path=str(source_path),
        file_size_bytes=len(source_bytes),
        sha256_hash=hashlib.sha256(source_bytes).hexdigest(),
        status="HASHED",
    )
    db_session.add(evidence)
    db_session.flush()

    yield evidence, case, source_path, source_bytes

    try:
        source_path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


@pytest.fixture
def admin_client(db_session):
    """Authenticated client for the administrator-only deregistration operation."""
    token = create_access_token(data={"sub": "test_admin", "role": UserRole.ADMIN.value, "uid": 2})

    def override_get_db():
        yield db_session

    main.app.dependency_overrides[get_db] = override_get_db
    with TestClient(main.app, headers={"Authorization": f"Bearer {token}"}) as client:
        yield client
    main.app.dependency_overrides.clear()


def test_deregistration_preserves_forensic_record_and_file(admin_client, db_session, lifecycle_evidence):
    evidence, case, source_path, source_bytes = lifecycle_evidence
    original_hash = hashlib.sha256(source_bytes).hexdigest()

    response = admin_client.request(
        "DELETE",
        f"/api/v1/evidence/{evidence.id}",
        json={"reason": "  Removed from active analysis after examiner review.  "},
    )

    assert response.status_code == 200, response.text
    data = response.json()
    assert data["status"] == "DEREGISTERED"
    assert data["deregistered_at"] is not None
    assert data["deregistration_reason"] == "Removed from active analysis after examiner review."

    stored = db_session.query(EvidenceItem).filter_by(id=evidence.id).one()
    assert stored.id == evidence.id
    assert stored.file_path == str(source_path)
    assert stored.sha256_hash == original_hash
    assert source_path.exists()
    assert source_path.read_bytes() == source_bytes

    event = (
        db_session.query(AuditLog)
        .filter_by(evidence_id=evidence.id, action="DEREGISTER")
        .one()
    )
    assert event.metadata_json["evidence_id"] == evidence.id
    assert event.metadata_json["previous_status"] == "HASHED"
    assert event.metadata_json["deregistration_reason"] == stored.deregistration_reason
    assert event.metadata_json["original_evidence_path"] == str(source_path)
    assert CaseService.verify_case_audit_chain(db_session, case.id)["chain_valid"] is True


@pytest.mark.parametrize("payload", [{}, {"reason": None}, {"reason": ""}, {"reason": " \t\n "}])
def test_deregistration_requires_non_blank_reason(admin_client, lifecycle_evidence, payload):
    evidence, _, _, _ = lifecycle_evidence

    response = admin_client.request(
        "DELETE",
        f"/api/v1/evidence/{evidence.id}",
        json=payload,
    )

    assert response.status_code == 422


def test_deregistration_requires_dedicated_permission(reviewer_client, lifecycle_evidence):
    evidence, _, _, _ = lifecycle_evidence

    response = reviewer_client.request(
        "DELETE",
        f"/api/v1/evidence/{evidence.id}",
        json={"reason": "Authorized lifecycle review"},
    )

    assert response.status_code == 403


def test_repeated_deregistration_does_not_mutate_or_duplicate_audit(admin_client, db_session, lifecycle_evidence):
    evidence, _, source_path, _ = lifecycle_evidence
    reason = "Initial deregistration decision"

    first = admin_client.request("DELETE", f"/api/v1/evidence/{evidence.id}", json={"reason": reason})
    assert first.status_code == 200
    stored = db_session.query(EvidenceItem).filter_by(id=evidence.id).one()
    first_timestamp = stored.deregistered_at

    second = admin_client.request(
        "DELETE",
        f"/api/v1/evidence/{evidence.id}",
        json={"reason": "Attempted replacement reason"},
    )

    assert second.status_code == 400
    db_session.refresh(stored)
    assert stored.deregistration_reason == reason
    assert stored.deregistered_at == first_timestamp
    assert stored.file_path == str(source_path)
    assert db_session.query(AuditLog).filter_by(evidence_id=evidence.id, action="DEREGISTER").count() == 1


def test_preservation_creates_verified_copy_and_audits_transition(client, db_session, lifecycle_evidence):
    evidence, case, source_path, source_bytes = lifecycle_evidence
    original_hash = hashlib.sha256(source_bytes).hexdigest()

    response = client.post(f"/api/v1/evidence/{evidence.id}/preserve")

    assert response.status_code == 200, response.text
    data = response.json()
    copy_path = Path(data["processing_copy_path"])
    assert copy_path == Path(evidence.processing_copy_path)
    assert copy_path.exists()
    assert copy_path.read_bytes() == source_bytes
    assert hashlib.sha256(copy_path.read_bytes()).hexdigest() == original_hash
    assert data["status"] == "PRESERVED"
    assert data["preserved_at"] is not None
    assert data["is_read_only"] is True
    assert data["file_path"] == str(source_path)
    assert source_path.exists()
    assert source_path.read_bytes() == source_bytes

    actions = [
        row.action
        for row in db_session.query(AuditLog)
        .filter_by(evidence_id=evidence.id)
        .order_by(AuditLog.sequence_number)
        .all()
    ]
    assert "STATUS_CHANGE" in actions
    assert "PROCESSING_COPY_CREATED" in actions
    assert CaseService.verify_case_audit_chain(db_session, case.id)["chain_valid"] is True


def test_preservation_requires_dedicated_permission(reviewer_client, lifecycle_evidence):
    evidence, _, _, _ = lifecycle_evidence

    response = reviewer_client.post(f"/api/v1/evidence/{evidence.id}/preserve")

    assert response.status_code == 403


def test_repeated_preservation_is_idempotent(client, db_session, lifecycle_evidence):
    evidence, _, _, _ = lifecycle_evidence

    first = client.post(f"/api/v1/evidence/{evidence.id}/preserve")
    assert first.status_code == 200
    first_path = first.json()["processing_copy_path"]

    second = client.post(f"/api/v1/evidence/{evidence.id}/preserve")

    assert second.status_code == 200
    assert second.json()["processing_copy_path"] == first_path
    assert len(list(Path(first_path).parent.glob(f"{evidence.id}_*"))) == 1
    assert db_session.query(AuditLog).filter_by(
        evidence_id=evidence.id, action="PROCESSING_COPY_CREATED"
    ).count() == 1


def test_preservation_never_overwrites_existing_destination(client, db_session, lifecycle_evidence):
    evidence, _, _, source_bytes = lifecycle_evidence
    destination_dir = settings.DATA_DIR / "processing_copies"
    destination_dir.mkdir(parents=True, exist_ok=True)
    destination_path = destination_dir / f"{evidence.id}_original-evidence.raw"
    destination_path.write_bytes(b"EXISTING_DESTINATION")

    response = client.post(f"/api/v1/evidence/{evidence.id}/preserve")

    assert response.status_code == 409
    assert destination_path.read_bytes() == b"EXISTING_DESTINATION"
    stored = db_session.query(EvidenceItem).filter_by(id=evidence.id).one()
    assert stored.status == "HASHED"
    assert stored.processing_copy_path is None
    assert stored.preserved_at is None
    assert source_bytes == Path(stored.file_path).read_bytes()


def test_preservation_failure_leaves_database_and_source_untouched(
    client, db_session, lifecycle_evidence, monkeypatch
):
    evidence, _, source_path, source_bytes = lifecycle_evidence

    def fail_copy(*args, **kwargs):
        raise OSError("simulated copy failure")

    monkeypatch.setattr("app.services.evidence_service.shutil.copyfileobj", fail_copy)
    response = client.post(f"/api/v1/evidence/{evidence.id}/preserve")

    assert response.status_code == 500
    db_session.expire_all()
    stored = db_session.query(EvidenceItem).filter_by(id=evidence.id).one()
    assert stored.status == "HASHED"
    assert stored.processing_copy_path is None
    assert stored.preserved_at is None
    assert source_path.exists()
    assert source_path.read_bytes() == source_bytes
    partial_dir = settings.DATA_DIR / "processing_copies"
    if partial_dir.exists():
        assert not list(partial_dir.glob(f"{evidence.id}_*"))


def test_openapi_documents_phase1_evidence_operations():
    schema = main.app.openapi()
    preserve_path = schema["paths"]["/api/v1/evidence/{evidence_id}/preserve"]
    deregister_path = schema["paths"]["/api/v1/evidence/{evidence_id}"]["delete"]

    assert "post" in preserve_path
    assert "delete" in schema["paths"]["/api/v1/evidence/{evidence_id}"]
    request_body = deregister_path["requestBody"]["content"]["application/json"]["schema"]
    assert request_body["$ref"] == "#/components/schemas/EvidenceDeregistrationRequest"