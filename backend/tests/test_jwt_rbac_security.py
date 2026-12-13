"""
Security Test Suite: JWT Authentication and RBAC Hardening
Covers:
1. Valid JWT authentication
2. Missing token (HTTP 401)
3. Malformed token (HTTP 401)
4. Invalid signature (HTTP 401)
5. Expired token (HTTP 401)
6. Invalid algorithm (none, HS512, RS256) (HTTP 401)
7. Missing required claims (sub, uid, role, iat, exp) (HTTP 401) and fail-closed issuance
8. Inactive / deactivated user (HTTP 401)
9. Correct RBAC permission (HTTP 200/201)
10. Denied RBAC permission (HTTP 403)
11. JWT role escalation attempt (HTTP 403)
12. Secrets not exposed in responses or logs
"""
import json
import base64
import hmac
import hashlib
from datetime import datetime, timezone, timedelta
import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.security import create_access_token, decode_access_token, _b64_url_encode
from app.core.rbac import UserRole, Permission
from app.models.user import User


def _build_custom_jwt(header_dict: dict, payload_dict: dict, secret: str = settings.JWT_SECRET) -> str:
    """Helper to craft custom JWT tokens for security boundary testing."""
    h_b64 = _b64_url_encode(json.dumps(header_dict, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64_url_encode(json.dumps(payload_dict, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    sig_b64 = _b64_url_encode(sig)
    return f"{h_b64}.{p_b64}.{sig_b64}"


def test_valid_jwt_authentication(client: TestClient):
    """Valid JWT Bearer token grants access to protected routes."""
    res = client.get("/api/v1/cases/")
    assert res.status_code == 200


def test_missing_token_returns_401(unauthed_client: TestClient):
    """Unauthenticated requests without Authorization header receive HTTP 401."""
    res = unauthed_client.get("/api/v1/cases/")
    assert res.status_code == 401
    assert "WWW-Authenticate" in res.headers


def test_malformed_token_returns_401(unauthed_client: TestClient):
    """Malformed tokens (wrong segments, invalid base64, non-JSON) receive HTTP 401."""
    malformed_tokens = [
        "not_a_jwt",
        "header.payload",  # Missing signature segment
        "header.payload.signature.extra",  # Too many segments
        "....",
        "header!bad.payload!bad.signature!bad",
        _b64_url_encode(b"not-json") + "." + _b64_url_encode(b"not-json") + ".dummysig",
    ]
    for bad_token in malformed_tokens:
        res = unauthed_client.get(
            "/api/v1/cases/",
            headers={"Authorization": f"Bearer {bad_token}"},
        )
        assert res.status_code == 401
        assert "WWW-Authenticate" in res.headers


def test_invalid_signature_returns_401(unauthed_client: TestClient):
    """Tokens signed with a different key or tampered payload receive HTTP 401."""
    # 1. Token signed with wrong secret key
    now = datetime.now(timezone.utc)
    forged_token = _build_custom_jwt(
        {"alg": "HS256", "typ": "JWT"},
        {
            "sub": "test_examiner",
            "uid": 1,
            "role": "EXAMINER",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(hours=1)).timestamp()),
        },
        secret="attacker-unauthorized-secret-key-9999",
    )
    res = unauthed_client.get(
        "/api/v1/cases/",
        headers={"Authorization": f"Bearer {forged_token}"},
    )
    assert res.status_code == 401

    # 2. Valid token with tampered payload
    valid_token = create_access_token({"sub": "test_examiner", "role": "EXAMINER", "uid": 1})
    parts = valid_token.split(".")
    tampered_token = f"{parts[0]}.eyJhZG1pbiI6dHJ1ZX0.{parts[2]}"
    res2 = unauthed_client.get(
        "/api/v1/cases/",
        headers={"Authorization": f"Bearer {tampered_token}"},
    )
    assert res2.status_code == 401


def test_expired_token_returns_401(unauthed_client: TestClient):
    """Expired JWT tokens receive HTTP 401."""
    past = datetime.now(timezone.utc) - timedelta(hours=2)
    expired_token = _build_custom_jwt(
        {"alg": "HS256", "typ": "JWT"},
        {
            "sub": "test_examiner",
            "uid": 1,
            "role": "EXAMINER",
            "iat": int((past - timedelta(minutes=30)).timestamp()),
            "exp": int(past.timestamp()),
        },
    )
    res = unauthed_client.get(
        "/api/v1/cases/",
        headers={"Authorization": f"Bearer {expired_token}"},
    )
    assert res.status_code == 401


def test_invalid_algorithm_rejected(unauthed_client: TestClient):
    """Tokens using an algorithm other than the configured settings.ALGORITHM receive HTTP 401."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": "test_examiner",
        "uid": 1,
        "role": "EXAMINER",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=1)).timestamp()),
    }

    # 1. alg: "none" attack
    h_none = _b64_url_encode(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
    p_none = _b64_url_encode(json.dumps(payload).encode("utf-8"))
    token_none = f"{h_none}.{p_none}."
    res = unauthed_client.get("/api/v1/cases/", headers={"Authorization": f"Bearer {token_none}"})
    assert res.status_code == 401

    # 2. alg: "HS512" (unexpected algorithm)
    token_hs512 = _build_custom_jwt({"alg": "HS512", "typ": "JWT"}, payload)
    res2 = unauthed_client.get("/api/v1/cases/", headers={"Authorization": f"Bearer {token_hs512}"})
    assert res2.status_code == 401

    # 3. alg: "RS256" (asymmetric algorithm confusion attack)
    token_rs256 = _build_custom_jwt({"alg": "RS256", "typ": "JWT"}, payload)
    res3 = unauthed_client.get("/api/v1/cases/", headers={"Authorization": f"Bearer {token_rs256}"})
    assert res3.status_code == 401


def test_missing_required_claims_rejected(unauthed_client: TestClient):
    """Tokens missing required claims (sub, uid, role, iat, exp) receive HTTP 401."""
    now = datetime.now(timezone.utc)
    base_claims = {
        "sub": "test_examiner",
        "uid": 1,
        "role": "EXAMINER",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=1)).timestamp()),
    }

    for missing_claim in ("sub", "uid", "role", "iat", "exp"):
        claims = base_claims.copy()
        del claims[missing_claim]
        token = _build_custom_jwt({"alg": "HS256", "typ": "JWT"}, claims)
        res = unauthed_client.get("/api/v1/cases/", headers={"Authorization": f"Bearer {token}"})
        assert res.status_code == 401, f"Token missing '{missing_claim}' was not rejected with 401"

    # Also verify that create_access_token fails closed if sub, uid, or role is missing
    with pytest.raises(ValueError):
        create_access_token({"sub": "test_user"})  # missing uid and role
    with pytest.raises(ValueError):
        create_access_token({"sub": "test_user", "uid": 1})  # missing role
    with pytest.raises(ValueError):
        create_access_token({"role": "EXAMINER", "uid": 1})  # missing sub


def test_inactive_user_rejected(unauthed_client: TestClient, db_session):
    """Inactive/deactivated user receives HTTP 401 even with a signed JWT."""
    # Find test_reviewer and deactivate in DB
    user = db_session.query(User).filter(User.username == "test_reviewer").first()
    assert user is not None
    user.is_active = False
    db_session.commit()

    token = create_access_token({"sub": "test_reviewer", "role": "REVIEWER", "uid": user.id})
    res = unauthed_client.get(
        "/api/v1/cases/",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 401
    assert "deactivated" in res.json().get("detail", "").lower()

    # Restore active state for subsequent tests
    user.is_active = True
    db_session.commit()


def test_correct_rbac_permission_allowed(
    client: TestClient,
    reviewer_client: TestClient,
    parser_client: TestClient,
    auditor_client: TestClient,
    db_session,
):
    """Users with appropriate role permissions succeed."""
    # ADMIN can provision users
    admin_token = create_access_token(data={"sub": "test_admin", "role": "ADMIN", "uid": 2})
    admin_res = client.post(
        "/api/v1/auth/users",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "username": "new_examiner_sec_test",
            "password": "SecurePassword2026!",
            "full_name": "New Examiner",
            "role": "EXAMINER",
        },
    )
    assert admin_res.status_code == 201

    # EXAMINER can create cases
    examiner_res = client.post(
        "/api/v1/cases/",
        json={
            "case_number": "CASE-SEC-PERM-01",
            "title": "Permission Allowed Test",
            "examiner_name": "Detective Examiner",
        },
    )
    assert examiner_res.status_code == 201

    # REVIEWER can read cases
    reviewer_res = reviewer_client.get("/api/v1/cases/")
    assert reviewer_res.status_code == 200

    # PARSER_WORKER can list parsers
    parser_res = parser_client.get("/api/v1/parsers/")
    assert parser_res.status_code == 200

    # AUDITOR can read audit logs
    auditor_res = auditor_client.get("/api/v1/cases/audit-logs/all")
    assert auditor_res.status_code == 200


def test_denied_rbac_permission_forbidden(
    client: TestClient,
    reviewer_client: TestClient,
    parser_client: TestClient,
    auditor_client: TestClient,
):
    """Users lacking required permissions receive HTTP 403 Forbidden."""
    # 1. EXAMINER cannot provision users (requires USER_MANAGE)
    res_ex_admin = client.post(
        "/api/v1/auth/users",
        json={
            "username": "unauthorized_user_provision",
            "password": "Password123!",
            "full_name": "Unauthorized",
            "role": "EXAMINER",
        },
    )
    assert res_ex_admin.status_code == 403

    # 2. REVIEWER cannot create cases (requires CASE_CREATE)
    res_rev_create = reviewer_client.post(
        "/api/v1/cases/",
        json={
            "case_number": "CASE-DENIED-01",
            "title": "Reviewer Create Case",
            "examiner_name": "Reviewer",
        },
    )
    assert res_rev_create.status_code == 403

    # 3. PARSER_WORKER cannot create cases
    res_parse_case = parser_client.post(
        "/api/v1/cases/",
        json={
            "case_number": "CASE-DENIED-02",
            "title": "Parser Create Case",
            "examiner_name": "Parser",
        },
    )
    assert res_parse_case.status_code == 403

    # 4. PARSER_WORKER cannot read audit logs (requires AUDIT_READ)
    res_parse_audit = parser_client.get("/api/v1/cases/audit-logs/all")
    assert res_parse_audit.status_code == 403

    # 5. AUDITOR cannot create cases (requires CASE_CREATE)
    res_audit_create = auditor_client.post(
        "/api/v1/cases/",
        json={
            "case_number": "CASE-DENIED-03",
            "title": "Auditor Create Case",
            "examiner_name": "Auditor",
        },
    )
    assert res_audit_create.status_code == 403


def test_jwt_role_escalation_attempt(unauthed_client: TestClient, db_session):
    """
    Critical Privilege Escalation Test:
    Forging 'role: ADMIN' in the JWT for an 'EXAMINER' user MUST NOT grant ADMIN permissions.
    Authorization must strictly enforce the User.role loaded from the database.
    """
    # test_examiner has role='EXAMINER' in DB
    examiner = db_session.query(User).filter(User.username == "test_examiner").first()
    assert examiner is not None
    assert examiner.role == UserRole.EXAMINER.value

    # Attacker crafts a validly signed JWT with forged role="ADMIN"
    now = datetime.now(timezone.utc)
    escalation_token = _build_custom_jwt(
        {"alg": "HS256", "typ": "JWT"},
        {
            "sub": "test_examiner",
            "uid": examiner.id,
            "role": "ADMIN",  # <--- FORGED ROLE CLAIM
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(hours=1)).timestamp()),
        },
    )

    # Attempt an admin-only operation (creating a new user, requires Permission.USER_MANAGE)
    res = unauthed_client.post(
        "/api/v1/auth/users",
        headers={"Authorization": f"Bearer {escalation_token}"},
        json={
            "username": "escalated_user",
            "password": "EscalatedPassword2026!",
            "full_name": "Escalation Test",
            "role": "EXAMINER",
        },
    )

    # Must be rejected with HTTP 403 Forbidden because database role is EXAMINER
    assert res.status_code == 403
    assert "lacks permission" in res.json().get("detail", "").lower() or "denied" in res.json().get("detail", "").lower()


def test_secrets_not_exposed_in_errors_or_logs(unauthed_client: TestClient, caplog):
    """Ensures JWT_SECRET and internal cryptographic secrets are never exposed in error responses or logs."""
    bad_tokens = [
        "invalid.token.signature",
        _build_custom_jwt({"alg": "none", "typ": "JWT"}, {"sub": "x"}),
    ]
    for bad_t in bad_tokens:
        res = unauthed_client.get(
            "/api/v1/cases/",
            headers={"Authorization": f"Bearer {bad_t}"},
        )
        body_text = res.text
        # Assert secret key is not in HTTP response
        assert settings.JWT_SECRET not in body_text
        assert settings.SECRET_KEY not in body_text
        assert settings.DB_ENCRYPTION_KEY not in body_text

    # Assert secret key is not leaked in log output
    log_text = caplog.text
    assert settings.JWT_SECRET not in log_text
    assert settings.SECRET_KEY not in log_text
    assert settings.DB_ENCRYPTION_KEY not in log_text
