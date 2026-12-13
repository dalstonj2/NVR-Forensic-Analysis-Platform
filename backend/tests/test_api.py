from pathlib import Path
from fastapi.testclient import TestClient

SAMPLE_DIR = Path(__file__).resolve().parent.parent.parent / "sample_evidence"


def test_full_forensic_api_workflow(client: TestClient):
    # 1. Create a Case
    case_payload = {
        "case_number": "CASE-2026- Sur001",
        "title": "Robbery Surveillance Investigation",
        "examiner_name": "Detective John Doe",
        "description": "Analysis of recovered CCTV hard drive image.",
    }
    case_res = client.post("/api/v1/cases/", json=case_payload)
    assert case_res.status_code == 201, case_res.text
    case_data = case_res.json()
    case_id = case_data["id"]
    assert case_data["case_number"] == case_payload["case_number"]

    # 2. Ingest Evidence (Dahua image)
    dahua_img = str(SAMPLE_DIR / "sample_dahua_dhfs.raw")
    evidence_payload = {
        "case_id": case_id,
        "evidence_number": "EVID-001-DAHUA",
        "file_path": dahua_img,
        "notes": "Recovered 2.5 inch SATA DVR drive dump",
        "calculate_hashes": True,
        "auto_detect_format": True,
    }
    ev_res = client.post("/api/v1/evidence/ingest", json=evidence_payload)
    assert ev_res.status_code == 201, ev_res.text
    ev_data = ev_res.json()
    evidence_id = ev_data["id"]
    assert ev_data["sha256_hash"] is not None
    assert ev_data["detected_vendor"] == "Dahua/CP Plus (DHFS/DHAV)"
    assert ev_data["integrity_verified"] is True

    # 3. Re-verify Hash
    verify_res = client.post(f"/api/v1/evidence/{evidence_id}/verify-hash")
    assert verify_res.status_code == 200
    verify_data = verify_res.json()
    assert verify_data["integrity_verified"] is True
    assert verify_data["sha256_hash"] == ev_data["sha256_hash"]

    # 4. Probe Evidence
    probe_res = client.post(f"/api/v1/evidence/{evidence_id}/probe")
    assert probe_res.status_code == 200
    probe_data = probe_res.json()
    assert len(probe_data["detection_results"]) >= 1

    # 5. Parse and Carve Evidence
    parse_res = client.post(f"/api/v1/evidence/{evidence_id}/parse?carve_deleted=true")
    assert parse_res.status_code == 200
    parse_data = parse_res.json()
    assert parse_data["channels_found"] >= 2
    assert parse_data["active_recordings"] > 0
    assert parse_data["carved_deleted_recordings"] > 0

    # 6. Get Channels
    ch_res = client.get(f"/api/v1/evidence/{evidence_id}/channels")
    assert ch_res.status_code == 200
    channels = ch_res.json()
    assert len(channels) >= 2

    # 7. Get Recordings
    rec_res = client.get(f"/api/v1/evidence/{evidence_id}/recordings")
    assert rec_res.status_code == 200
    recordings = rec_res.json()
    assert len(recordings) > 0

    # 8. Query Timeline
    timeline_res = client.get(f"/api/v1/timeline/case/{case_id}")
    assert timeline_res.status_code == 200
    timeline = timeline_res.json()
    assert len(timeline) > 0

    # 9. Check Audit Logs (Chain of Custody)
    audit_res = client.get(f"/api/v1/cases/{case_id}/audit-logs")
    assert audit_res.status_code == 200
    audit_logs = audit_res.json()
    assert len(audit_logs) >= 3  # CREATE_CASE, INGEST_EVIDENCE, PARSE_EVIDENCE
    actions = [log["action"] for log in audit_logs]
    assert "CREATE_CASE" in actions
    assert "INGEST_EVIDENCE" in actions
    assert "PARSE_COMPLETED" in actions or "PARSE_EVIDENCE" in actions


def test_parsers_endpoint(client: TestClient):
    res = client.get("/api/v1/parsers/")
    assert res.status_code == 200
    parsers = res.json()
    assert len(parsers) >= 3


def test_cors_policy(client: TestClient):
    # Allowed origin preflight
    headers = {
        "Origin": "http://localhost:3000",
        "Access-Control-Request-Method": "GET",
    }
    res = client.options("/api/v1/parsers/", headers=headers)
    assert res.headers.get("access-control-allow-origin") == "http://localhost:3000"

    # Disallowed origin preflight
    bad_headers = {
        "Origin": "https://malicious-site.attacker.com",
        "Access-Control-Request-Method": "GET",
    }
    bad_res = client.options("/api/v1/parsers/", headers=bad_headers)
    assert "access-control-allow-origin" not in bad_res.headers


def test_api_documentation_disabled_by_default(client: TestClient):
    # When ENABLE_DOCS is False (default), docs and openapi schema should return 404
    docs_res = client.get("/docs")
    assert docs_res.status_code == 404

    redoc_res = client.get("/redoc")
    assert redoc_res.status_code == 404

    openapi_res = client.get("/openapi.json")
    assert openapi_res.status_code == 404


def test_error_handling_sanitizes_paths(client: TestClient):
    # Ingest with a non-existent path inside allowed directory
    fake_path = str(SAMPLE_DIR / "does_not_exist_in_whitelist.raw")
    payload = {
        "case_id": 1,
        "evidence_number": "EVID-FAIL-01",
        "file_path": fake_path,
        "calculate_hashes": False,
        "auto_detect_format": False,
    }
    res = client.post("/api/v1/evidence/ingest", json=payload)
    assert res.status_code == 404
    error_detail = res.json().get("detail", "")
    # Ensure internal file path is never leaked in the API response
    assert "sample_evidence" not in error_detail
    assert "does_not_exist_in_whitelist.raw" not in error_detail
    assert error_detail == "The specified evidence file could not be found or is inaccessible."


def test_path_traversal_protection(client: TestClient):
    # Attempting to access sensitive system files or files outside whitelist
    malicious_paths = [
        "/etc/passwd",
        "../../etc/passwd",
        "../../../var/log/system.log",
        "/tmp/malicious_payload.bin",
    ]
    for bad_path in malicious_paths:
        payload = {
            "case_id": 1,
            "evidence_number": "EVID-TRAVERSAL-01",
            "file_path": bad_path,
            "calculate_hashes": False,
            "auto_detect_format": False,
        }
        res = client.post("/api/v1/evidence/ingest", json=payload)
        assert res.status_code == 403
        assert res.json().get("detail") == "Access to the specified evidence path is forbidden."


def test_missing_baseline_hash_verification(client: TestClient):
    # 1. Create Case
    case_res = client.post("/api/v1/cases/", json={
        "case_number": "CASE-TEST-NOHASH",
        "title": "No Hash Baseline Test",
        "examiner_name": "Detective Smith",
    })
    assert case_res.status_code == 201
    case_id = case_res.json()["id"]

    # 2. Ingest evidence without computing baseline hashes
    dahua_img = str(SAMPLE_DIR / "sample_dahua_dhfs.raw")
    payload = {
        "case_id": case_id,
        "evidence_number": "EVID-NOHASH-01",
        "file_path": dahua_img,
        "calculate_hashes": False,  # No initial hash recorded
        "auto_detect_format": False,
    }
    ingest_res = client.post("/api/v1/evidence/ingest", json=payload)
    assert ingest_res.status_code == 201
    evidence_id = ingest_res.json()["id"]
    assert ingest_res.json()["sha256_hash"] is None
    assert ingest_res.json()["integrity_verified"] is False

    # 3. Attempt to verify hash against non-existent baseline
    verify_res = client.post(f"/api/v1/evidence/{evidence_id}/verify-hash")
    assert verify_res.status_code == 200
    verify_data = verify_res.json()
    # Must NOT return verified (integrity_verified must be False)
    assert verify_data["integrity_verified"] is False


def test_case_examiner_immutability_and_custody_transfer(client: TestClient):
    # 1. Create a Case with an initial examiner
    case_res = client.post("/api/v1/cases/", json={
        "case_number": "CASE-CUSTODY-001",
        "title": "Initial Custody Test",
        "examiner_name": "Original Examiner Alice",
        "description": "Initial case creation",
    })
    assert case_res.status_code == 201
    case_id = case_res.json()["id"]
    assert case_res.json()["examiner_name"] == "Original Examiner Alice"

    # 2. Attempt to overwrite examiner_name via PATCH (must not overwrite examiner_name)
    patch_res = client.patch(f"/api/v1/cases/{case_id}", json={
        "title": "Updated Case Title",
        "examiner_name": "Rogue Examiner Bob",
    })
    assert patch_res.status_code == 200
    assert patch_res.json()["title"] == "Updated Case Title"
    assert patch_res.json()["examiner_name"] == "Original Examiner Alice"

    # 3. Perform a formal Chain-of-Custody transfer
    transfer_res = client.post(f"/api/v1/cases/{case_id}/transfer-custody", json={
        "new_examiner_name": "Lead Investigator Bob",
        "reason": "Alice rotated off active field assignment",
        "transferred_by": "Supervisor Davis",
    })
    assert transfer_res.status_code == 200

    # 4. Check audit logs to ensure TRANSFER_CUSTODY event is logged
    logs_res = client.get(f"/api/v1/cases/{case_id}/audit-logs")
    assert logs_res.status_code == 200
    logs = logs_res.json()
    actions = [log["action"] for log in logs]
    assert "TRANSFER_CUSTODY" in actions
    transfer_log = next(log for log in logs if log["action"] == "TRANSFER_CUSTODY")
    assert transfer_log["actor"] == "Supervisor Davis"
    assert "Lead Investigator Bob" in transfer_log["description"]


def test_unauthenticated_requests_rejected(unauthed_client: TestClient):
    # All forensic routes must reject unauthenticated requests with 401 Unauthorized
    res_cases = unauthed_client.get("/api/v1/cases/")
    assert res_cases.status_code == 401

    res_evidence = unauthed_client.get("/api/v1/evidence/case/1")
    assert res_evidence.status_code == 401

    res_parsers = unauthed_client.get("/api/v1/parsers/")
    assert res_parsers.status_code == 401

    res_timeline = unauthed_client.get("/api/v1/timeline/case/1")
    assert res_timeline.status_code == 401


def test_authentication_flow(unauthed_client: TestClient):
    # 1. Login with bad credentials
    bad_login = unauthed_client.post("/api/v1/auth/login", json={
        "username": "test_examiner",
        "password": "WrongPassword!",
    })
    assert bad_login.status_code == 401

    # 2. Login with valid credentials
    good_login = unauthed_client.post("/api/v1/auth/login", json={
        "username": "test_examiner",
        "password": "TestPassword2026!",
    })
    assert good_login.status_code == 200
    token_data = good_login.json()
    assert "access_token" in token_data
    token = token_data["access_token"]
    assert token_data["user"]["username"] == "test_examiner"
    assert token_data["user"]["role"] == "EXAMINER"

    # 3. Access protected route using the acquired token
    headers = {"Authorization": f"Bearer {token}"}
    me_res = unauthed_client.get("/api/v1/auth/me", headers=headers)
    assert me_res.status_code == 200
    assert me_res.json()["username"] == "test_examiner"


def test_rbac_admin_provisioning(client: TestClient, unauthed_client: TestClient):
    # Login as Admin
    admin_login = unauthed_client.post("/api/v1/auth/login", json={
        "username": "test_admin",
        "password": "AdminPassword2026!",
    })
    assert admin_login.status_code == 200
    admin_token = admin_login.json()["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # Examiner attempting admin-only user creation (should fail 403 Forbidden)
    examiner_create = client.post("/api/v1/auth/users", json={
        "username": "junior_examiner",
        "password": "PassWord123!",
        "full_name": "Junior Tech",
        "role": "EXAMINER",
    })
    assert examiner_create.status_code == 403

    # Admin successfully provisioning a new user
    admin_create = unauthed_client.post("/api/v1/auth/users", json={
        "username": "junior_examiner",
        "password": "PassWord123!",
        "full_name": "Junior Tech",
        "role": "EXAMINER",
    }, headers=admin_headers)
    assert admin_create.status_code == 201
    assert admin_create.json()["username"] == "junior_examiner"


def test_cryptographic_secrets_and_tamper_detection():
    from app.core.security import (
        create_access_token,
        decode_access_token,
        generate_evidence_seal,
        generate_audit_seal,
        hash_password,
        verify_password,
    )
    # 1. Valid token decode
    token = create_access_token({"sub": "examiner_1", "role": "EXAMINER", "uid": 101})
    payload = decode_access_token(token)
    assert payload is not None
    assert payload["sub"] == "examiner_1"

    # 2. Tampered token payload should fail verification
    parts = token.split(".")
    tampered_token = f"{parts[0]}.eyJhZG1pbiI6dHJ1ZX0.{parts[2]}"
    assert decode_access_token(tampered_token) is None

    # 3. Evidence HMAC seal generation and validation
    seal1 = generate_evidence_seal(1, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    seal2 = generate_evidence_seal(1, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert seal1 == seal2
    assert len(seal1) == 64  # SHA256 hex string

    # 4. Audit HMAC seal generation
    audit_seal = generate_audit_seal(101, "INGEST_EVIDENCE", "2026-08-29T00:00:00Z", "Detective Smith")
    assert len(audit_seal) == 64

    # 5. Password hashing with unique salt
    h1 = hash_password("SecretPass123!")
    h2 = hash_password("SecretPass123!")
    assert h1 != h2  # Different salts
    assert verify_password("SecretPass123!", h1) is True
    assert verify_password("SecretPass123!", h2) is True
    assert verify_password("WrongPass", h1) is False


def test_database_encryption_at_rest(client: TestClient, db_session):
    from sqlalchemy import text
    from app.models.case import Case

    secret_note = "CONFIDENTIAL: Suspect observed carrying DVR hard drive into secondary vault."
    case_res = client.post("/api/v1/cases/", json={
        "case_number": "CASE-ENCRYPT-REST-01",
        "title": "Encrypted Case Test",
        "examiner_name": "Detective Miller",
        "description": secret_note,
    })
    assert case_res.status_code == 201
    case_id = case_res.json()["id"]

    # 1. Verify that ORM query transparently decrypts the description
    case = db_session.query(Case).filter(Case.id == case_id).first()
    assert case.description == secret_note

    # 2. Verify that raw SQL query on the underlying table column contains encrypted ciphertext (Fernet token 'gAAAAA...')
    raw_result = db_session.execute(
        text("SELECT description FROM cases WHERE id = :cid"),
        {"cid": case_id}
    ).fetchone()
    raw_ciphertext = raw_result[0]
    
    # Ciphertext must NOT contain the plaintext
    assert secret_note not in raw_ciphertext
    # Ciphertext must begin with standard Fernet header
    assert raw_ciphertext.startswith("gAAAAA")


def test_role_permission_matrix(
    client: TestClient,
    reviewer_client: TestClient,
    parser_client: TestClient,
    auditor_client: TestClient,
    unauthed_client: TestClient,
):
    """Validates the five-role permission matrix is correctly enforced end-to-end."""
    from app.core.rbac import ROLE_PERMISSIONS, UserRole, Permission

    # 1. Verify permission set completeness per role
    assert Permission.USER_MANAGE in ROLE_PERMISSIONS[UserRole.ADMIN]
    assert Permission.USER_MANAGE not in ROLE_PERMISSIONS[UserRole.EXAMINER]
    assert Permission.USER_MANAGE not in ROLE_PERMISSIONS[UserRole.REVIEWER]
    assert Permission.USER_MANAGE not in ROLE_PERMISSIONS[UserRole.PARSER_WORKER]
    assert Permission.USER_MANAGE not in ROLE_PERMISSIONS[UserRole.AUDITOR]

    assert Permission.CASE_CREATE in ROLE_PERMISSIONS[UserRole.EXAMINER]
    assert Permission.CASE_CREATE not in ROLE_PERMISSIONS[UserRole.REVIEWER]
    assert Permission.CASE_CREATE not in ROLE_PERMISSIONS[UserRole.PARSER_WORKER]
    assert Permission.CASE_CREATE not in ROLE_PERMISSIONS[UserRole.AUDITOR]

    assert Permission.EVIDENCE_PARSE in ROLE_PERMISSIONS[UserRole.PARSER_WORKER]
    assert Permission.EVIDENCE_PARSE not in ROLE_PERMISSIONS[UserRole.REVIEWER]
    assert Permission.EVIDENCE_PARSE not in ROLE_PERMISSIONS[UserRole.AUDITOR]

    assert Permission.AUDIT_READ in ROLE_PERMISSIONS[UserRole.AUDITOR]
    assert Permission.AUDIT_READ not in ROLE_PERMISSIONS[UserRole.REVIEWER]
    assert Permission.AUDIT_READ not in ROLE_PERMISSIONS[UserRole.PARSER_WORKER]

    # 2. Reviewer can read cases but NOT create them
    case_payload = {
        "case_number": "CASE-REVIEWER-TEST-01",
        "title": "Reviewer Restriction Test",
        "examiner_name": "Detective Miller",
        "description": "Test",
    }
    reviewer_create = reviewer_client.post("/api/v1/cases/", json=case_payload)
    assert reviewer_create.status_code == 403

    reviewer_read = reviewer_client.get("/api/v1/cases/")
    assert reviewer_read.status_code == 200

    # 3. Parser worker can NOT create cases or read audit logs
    parser_case = parser_client.post("/api/v1/cases/", json=case_payload)
    assert parser_case.status_code == 403

    parser_audit = parser_client.get("/api/v1/cases/1/audit-logs")
    assert parser_audit.status_code == 403

    # 4. Auditor can read audit logs but NOT create cases
    auditor_case = auditor_client.post("/api/v1/cases/", json=case_payload)
    assert auditor_case.status_code == 403

    auditor_audit = auditor_client.get("/api/v1/cases/1/audit-logs")
    assert auditor_audit.status_code in (200, 404)  # 404 = not found is acceptable; 403 is not

    # 5. Unauthenticated request must return 401
    unauthed = unauthed_client.get("/api/v1/cases/")
    assert unauthed.status_code == 401

    # 6. /me/permissions returns role-specific permission list
    perms_res = client.get("/api/v1/auth/me/permissions")
    assert perms_res.status_code == 200
    examiner_perms = perms_res.json()
    assert "case:create" in examiner_perms
    assert "evidence:ingest" in examiner_perms
    assert "user:manage" not in examiner_perms


def test_wal_and_storage_security(db_session):
    """Flaw 12: Verifies SQLite storage directory protection and security PRAGMAs."""
    from sqlalchemy import text

    # Verify secure_delete is active (returns 1 for ON)
    res_sd = db_session.execute(text("PRAGMA secure_delete;")).scalar()
    assert res_sd in (1, "1")

    # Verify temp_store is MEMORY (returns 2 for MEMORY)
    res_ts = db_session.execute(text("PRAGMA temp_store;")).scalar()
    assert res_ts in (2, "2")


def test_audit_log_immutability_and_chain_verification(client: TestClient, db_session):
    """Flaws 13 & 14: Verifies append-only triggers, unique constraints, and Merkle chain verification."""
    from sqlalchemy import text
    from sqlalchemy.exc import IntegrityError, InternalError, OperationalError
    import pytest

    # 1. Create a Case
    case_res = client.post("/api/v1/cases/", json={
        "case_number": "CASE-CHAIN-001",
        "title": "Merkle Audit Chain Test",
        "examiner_name": "Detective Chain",
        "description": "Tamper-evidence test",
    })
    assert case_res.status_code == 201
    case_id = case_res.json()["id"]

    # 2. Transfer custody to add more entries to chain
    client.post(f"/api/v1/cases/{case_id}/transfer-custody", json={
        "new_examiner_name": "Detective Second",
        "reason": "Shift rotation",
    })

    # 3. Verify audit chain is cryptographically intact
    verify_res = client.get(f"/api/v1/cases/{case_id}/audit-logs/verify-chain")
    assert verify_res.status_code == 200
    verify_data = verify_res.json()
    assert verify_data["chain_valid"] is True
    assert verify_data["verified_entries"] >= 2
    assert verify_data["head_hash"] is not None

    # 4. Engine-level trigger: direct DELETE on audit_logs must fail
    with pytest.raises((OperationalError, InternalError, IntegrityError, Exception)):
        db_session.execute(text(f"DELETE FROM audit_logs WHERE case_id = {case_id};"))

    # 5. Engine-level trigger: direct UPDATE on audit_logs must fail
    with pytest.raises((OperationalError, InternalError, IntegrityError, Exception)):
        db_session.execute(text(f"UPDATE audit_logs SET actor = 'Hacker' WHERE id > 0;"))




def test_stored_json_metadata_tamper_detection():
    """Flaw 15: Verifies canonical JSON serialization and HMAC tamper detection."""
    from app.core.security import (
        canonicalize_json,
        compute_metadata_hmac,
        verify_metadata_hmac,
    )

    original_meta = {"vendor": "Dahua", "channels": 4, "carved": 12}
    canonical = canonicalize_json(original_meta)
    # RFC 8785 canonical format check
    assert canonical == '{"carved":12,"channels":4,"vendor":"Dahua"}'

    seal = compute_metadata_hmac(original_meta)
    assert verify_metadata_hmac(original_meta, seal) is True

    # Tampered metadata
    tampered_meta = {"vendor": "Dahua", "channels": 99, "carved": 12}
    assert verify_metadata_hmac(tampered_meta, seal) is False


def test_alembic_migration_framework_present():
    """Flaw 16: Verifies that Alembic migration system is fully configured and ready."""
    alembic_ini = Path(__file__).resolve().parent.parent / "alembic.ini"
    alembic_env = Path(__file__).resolve().parent.parent / "alembic" / "env.py"
    versions_dir = Path(__file__).resolve().parent.parent / "alembic" / "versions"
    
    assert alembic_ini.exists()
    assert alembic_env.exists()
    assert versions_dir.exists()
    
    version_files = list(versions_dir.glob("*.py"))
    assert len(version_files) >= 1


def test_part2_chain_of_custody_traceability(client: TestClient):
    """Part 2: Verifies end-to-end provenance lineage graph from raw image to carved chunks."""
    # 1. Create Case
    case_res = client.post("/api/v1/cases/", json={
        "case_number": "CASE-TRACE-001",
        "title": "Provenance Lineage Investigation",
        "examiner_name": "Lead Forensic Examiner",
        "description": "Full end-to-end chain of custody test.",
    })
    assert case_res.status_code == 201
    case_id = case_res.json()["id"]

    # 2. Ingest Evidence
    dahua_img = str(SAMPLE_DIR / "sample_dahua_dhfs.raw")
    evidence_res = client.post("/api/v1/evidence/ingest", json={
        "case_id": case_id,
        "evidence_number": "EVID-TRACE-001",
        "file_path": dahua_img,
        "calculate_hashes": True,
        "auto_detect_format": True,
    })
    assert evidence_res.status_code == 201
    evidence_id = evidence_res.json()["id"]
    evidence_sha256 = evidence_res.json()["sha256_hash"]
    assert evidence_sha256 is not None

    # 3. Parse and Carve
    parse_res = client.post(f"/api/v1/evidence/{evidence_id}/parse?carve_deleted=true")
    assert parse_res.status_code == 200

    # 4. Fetch Full Chain-of-Custody Traceability Graph
    trace_res = client.get(f"/api/v1/evidence/{evidence_id}/traceability")
    assert trace_res.status_code == 200
    trace = trace_res.json()

    # Assert complete lineage
    assert trace["evidence_id"] == evidence_id
    assert trace["sha256_hash"] == evidence_sha256
    assert "Dahua" in trace["detected_vendor"]
    assert trace["lineage_complete"] is True
    assert trace["recordings_count"] > 0


    # Assert individual chunk provenance
    for rec in trace["recordings"]:
        assert rec["source_evidence_sha256"] == evidence_sha256
        assert rec["parser_name"] is not None
        assert rec["byte_offset"] >= 0
        assert rec["size_bytes"] > 0

    # Assert audit trail presence in lineage
    assert len(trace["audit_chain"]) >= 2
    for audit in trace["audit_chain"]:
        assert audit["record_hash"] is not None
        assert audit["signature"] is not None


def test_gaps_1_through_7_forensic_provenance_and_audit(client: TestClient, db_session):
    """
    Validates complete resolution of Gaps 1 through 7:
    - Gap 1: Recordings linked to evidence SHA-256 at parse time
    - Gap 2: Cryptographic previous_log_hash and row_hmac chaining
    - Gap 3: Audit event generated on evidence status transitions
    - Gap 4: Timeline events contain complete forensic provenance
    - Gap 5: Examiner actions bind authenticated user ID & session
    - Gap 6: Monotonic step_index establishing deterministic order
    - Gap 7: Bulk channel clearance audited prior to re-parse
    """
    # 1. Create Case
    case_res = client.post("/api/v1/cases/", json={
        "case_number": "CASE-GAPS-001",
        "title": "Forensic Gaps 1-7 Verification",
        "examiner_name": "Detective Miller",
        "description": "Verification of full provenance and audit chaining.",
    })
    assert case_res.status_code == 201
    case_id = case_res.json()["id"]

    # 2. Ingest Evidence
    dahua_img = str(SAMPLE_DIR / "sample_dahua_dhfs.raw")
    ev_res = client.post("/api/v1/evidence/ingest", json={
        "case_id": case_id,
        "evidence_number": "EVID-GAPS-001",
        "file_path": dahua_img,
        "calculate_hashes": True,
        "auto_detect_format": True,
    })
    assert ev_res.status_code == 201
    evidence_id = ev_res.json()["id"]
    evidence_sha256 = ev_res.json()["sha256_hash"]

    # 3. First Parse (Checks Gap 1, Gap 3, Gap 6)
    parse_res = client.post(f"/api/v1/evidence/{evidence_id}/parse?carve_deleted=true")
    assert parse_res.status_code == 200

    # Gap 1 Verification: RecordingChunk has source_evidence_sha256_at_parse_time and source_parser_name
    recs_res = client.get(f"/api/v1/evidence/{evidence_id}/recordings")
    assert recs_res.status_code == 200
    recordings = recs_res.json()
    assert len(recordings) > 0
    for r in recordings:
        assert r["source_evidence_sha256_at_parse_time"] == evidence_sha256
        assert r["source_parser_name"] is not None

    # Gap 4 Verification: Timeline events contain provenance
    timeline_res = client.get(f"/api/v1/timeline/case/{case_id}")
    assert timeline_res.status_code == 200
    timeline = timeline_res.json()
    assert len(timeline) > 0
    for event in timeline:
        assert event["evidence_id"] == evidence_id
        assert event["evidence_sha256_at_parse"] == evidence_sha256
        assert event["parser_used"] is not None
        assert event["byte_offset"] >= 0

    # Gap 7: Re-parse to trigger bulk channel clearance and verify CHANNELS_CLEARED audit event
    reparse_res = client.post(f"/api/v1/evidence/{evidence_id}/parse?carve_deleted=false")
    assert reparse_res.status_code == 200

    # Retrieve all audit logs for the case
    audit_res = client.get(f"/api/v1/cases/{case_id}/audit-logs")
    assert audit_res.status_code == 200
    logs = audit_res.json()

    # Gap 6 Verification: Monotonic sequence numbers and step indices
    for i, log in enumerate(logs):
        assert log["sequence_number"] == i + 1
        assert log["step_index"] >= 1
        # Gap 2 Verification: previous_log_hash and row_hmac / signature presence
        assert log["row_hmac"] is not None or log["signature"] is not None
        if i > 0:
            assert (log["previous_log_hash"] or log["prev_entry_hash"]) == logs[i - 1]["record_hash"]

    # Gap 3 & 7 Verification: Check for STATUS_CHANGE and CHANNELS_CLEARED actions
    actions = [l["action"] for l in logs]
    assert "STATUS_CHANGE" in actions
    assert "CHANNELS_CLEARED" in actions
    assert "PARSE_STARTED" in actions
    assert "PARSE_COMPLETED" in actions

    # Gap 5 Verification: Check that actor details are recorded
    for log in logs:
        assert log["actor"] is not None

    # Merkle chain verification
    verify_res = client.get(f"/api/v1/cases/{case_id}/audit-logs/verify-chain")
    assert verify_res.status_code == 200
    assert verify_res.json()["chain_valid"] is True


