import os
import base64
import hashlib
import hmac
import json
import secrets
from datetime import datetime, timezone, timedelta
from typing import Optional, Dict, Any

from app.core.config import settings


def _b64_url_encode(data: bytes) -> str:
    """Encodes bytes to base64url string without trailing padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("utf-8")


def _b64_url_decode(data_str: str) -> bytes:
    """Decodes base64url string to bytes handling missing padding."""
    padding = 4 - (len(data_str) % 4)
    if padding != 4:
        data_str += "=" * padding
    return base64.urlsafe_b64decode(data_str.encode("utf-8"))


def hash_password(password: str) -> str:
    """
    Hashes a password using PBKDF2-HMAC-SHA256 with a unique random salt.
    Format: 'pbkdf2_sha256$iterations$salt$hash'
    """
    iterations = 100_000
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations)
    hash_hex = dk.hex()
    return f"pbkdf2_sha256${iterations}${salt}${hash_hex}"


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verifies a plain password against the stored PBKDF2-SHA256 hash using constant-time comparison."""
    try:
        parts = hashed_password.split("$")
        if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
            return False
        iterations = int(parts[1])
        salt = parts[2]
        expected_hash = parts[3]
        dk = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt.encode("utf-8"), iterations)
        return hmac.compare_digest(dk.hex(), expected_hash)
    except Exception:
        return False


def create_access_token(data: Dict[str, Any], expires_delta: Optional[timedelta] = None) -> str:
    """Creates a signed HMAC-SHA256 (HS256) JSON Web Token (RFC 7519)."""
    to_encode = data.copy()

    # Fail closed: required security claims must be explicitly provided by the caller
    missing_claims = [
        claim for claim in ("sub", "uid", "role")
        if claim not in to_encode or to_encode[claim] is None or to_encode[claim] == ""
    ]
    if missing_claims:
        raise ValueError(
            f"Cannot issue token: missing required security claim(s): {', '.join(missing_claims)}. "
            "Claims must be explicitly supplied from the authenticated user record."
        )

    now = datetime.now(timezone.utc)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    
    to_encode.update({"exp": int(expire.timestamp()), "iat": int(now.timestamp())})
    
    header = {"alg": settings.ALGORITHM, "typ": "JWT"}
    header_b64 = _b64_url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64_url_encode(json.dumps(to_encode, separators=(",", ":")).encode("utf-8"))
    
    signing_input = f"{header_b64}.{payload_b64}".encode("utf-8")
    signature = hmac.new(settings.JWT_SECRET.encode("utf-8"), signing_input, hashlib.sha256).digest()
    signature_b64 = _b64_url_encode(signature)
    
    return f"{header_b64}.{payload_b64}.{signature_b64}"


def decode_access_token(token: str) -> Optional[Dict[str, Any]]:
    """Decodes, validates claims, and cryptographically verifies an HS256 JWT token."""
    if not isinstance(token, str):
        return None
    try:
        parts = token.split(".")
        if len(parts) != 3 or any(not p for p in parts):
            return None
        header_b64, payload_b64, signature_b64 = parts

        # 1. Decode and strictly validate header
        header_bytes = _b64_url_decode(header_b64)
        header = json.loads(header_bytes.decode("utf-8"))
        if not isinstance(header, dict):
            return None
        if header.get("typ") != "JWT":
            return None
        # Explicit algorithm validation: only the configured signing algorithm is permitted
        if header.get("alg") != settings.ALGORITHM:
            return None

        # 2. Cryptographic signature verification
        signing_input = f"{header_b64}.{payload_b64}".encode("utf-8")
        expected_sig = hmac.new(settings.JWT_SECRET.encode("utf-8"), signing_input, hashlib.sha256).digest()
        actual_sig = _b64_url_decode(signature_b64)
        if not hmac.compare_digest(expected_sig, actual_sig):
            return None

        # 3. Decode and strictly validate payload and required claims
        payload_bytes = _b64_url_decode(payload_b64)
        payload = json.loads(payload_bytes.decode("utf-8"))
        if not isinstance(payload, dict):
            return None

        # Required claims validation: sub, uid, role, iat, exp
        required_claims = {"sub", "uid", "role", "iat", "exp"}
        if not required_claims.issubset(payload.keys()):
            return None

        sub = payload["sub"]
        role = payload["role"]
        uid = payload["uid"]
        iat = payload["iat"]
        exp = payload["exp"]

        # Validate types and values
        if not isinstance(sub, str) or not sub.strip():
            return None
        if not isinstance(role, str) or not role.strip():
            return None
        if uid is None or uid == "":
            return None
        if not isinstance(iat, (int, float)) or not isinstance(exp, (int, float)):
            return None

        now_ts = datetime.now(timezone.utc).timestamp()
        # Reject future-issued tokens (allow 60s clock skew)
        if iat > now_ts + 60:
            return None
        # Reject expired tokens
        if now_ts >= exp:
            return None

        return payload
    except Exception:
        return None


class SecuritySecretError(RuntimeError):
    """Raised when a cryptographic secret key is missing, empty, or invalid."""
    pass


def get_audit_hmac_secret() -> str:
    """Retrieves the AUDIT_HMAC_SECRET from environment or settings. Fails closed."""
    key = os.environ.get("AUDIT_HMAC_SECRET") or settings.AUDIT_HMAC_SECRET
    if not key or not str(key).strip():
        raise SecuritySecretError("Audit HMAC key is missing or empty. Cryptographic operation aborted.")
    return str(key).strip()


def get_evidence_hmac_secret() -> str:
    """Retrieves the EVIDENCE_HMAC_SECRET from environment or settings. Fails closed."""
    key = os.environ.get("EVIDENCE_HMAC_SECRET") or settings.EVIDENCE_HMAC_SECRET
    if not key or not str(key).strip():
        raise SecuritySecretError("Evidence HMAC key is missing or empty. Cryptographic operation aborted.")
    return str(key).strip()


def canonicalize_json(data: Optional[Dict[str, Any]]) -> str:
    """Serializes a dictionary into deterministic RFC 8785 canonical JSON."""
    if data is None:
        return ""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_metadata_hmac(metadata: Optional[Dict[str, Any]]) -> str:
    """Computes an HMAC-SHA256 seal over canonicalized metadata to detect tampering."""
    canonical = canonicalize_json(metadata)
    secret = get_evidence_hmac_secret().encode("utf-8")
    return hmac.new(
        secret,
        canonical.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


def verify_metadata_hmac(metadata: Optional[Dict[str, Any]], expected_hmac: Optional[str]) -> bool:
    """Verifies that the metadata has not been altered in storage."""
    if not expected_hmac:
        return metadata is None or len(metadata) == 0
    actual_hmac = compute_metadata_hmac(metadata)
    return hmac.compare_digest(actual_hmac, expected_hmac)


def generate_evidence_seal(evidence_id: int, sha256_hash: str) -> str:
    """Generates a cryptographic HMAC-SHA256 seal for an evidence item."""
    data = f"{evidence_id}:{sha256_hash}".encode("utf-8")
    secret = get_evidence_hmac_secret().encode("utf-8")
    return hmac.new(secret, data, hashlib.sha256).hexdigest()


def compute_audit_record_hash(
    prev_entry_hash: Optional[str],
    case_id: int,
    evidence_id: Optional[int],
    action: str,
    actor: str,
    timestamp_iso: str,
    description: str,
    metadata_json: Optional[Dict[str, Any]],
    sequence_number: int,
    step_index: int = 0,
    actor_user_id: Optional[int] = None,
    actor_session_hash: Optional[str] = None,
) -> str:
    """
    Computes a cryptographic Merkle-chain hash binding the prior record hash
    with the current record's canonical contents and verified identity.
    """
    canonical_meta = canonicalize_json(metadata_json)
    payload = (
        f"{prev_entry_hash or 'GENESIS'}|"
        f"{case_id}|"
        f"{evidence_id or ''}|"
        f"{action}|"
        f"{actor}|"
        f"{actor_user_id or ''}|"
        f"{actor_session_hash or ''}|"
        f"{timestamp_iso}|"
        f"{description}|"
        f"{canonical_meta}|"
        f"{sequence_number}|"
        f"{step_index}"
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def sign_audit_record(record_hash: str) -> str:
    """Signs an audit record hash using the AUDIT_HMAC_SECRET."""
    secret = get_audit_hmac_secret().encode("utf-8")
    return hmac.new(
        secret,
        record_hash.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


def generate_audit_seal(case_id: int, action: str, timestamp_iso: str, actor: str) -> str:
    """Legacy compatibility helper for generating an audit seal."""
    data = f"{case_id}:{action}:{timestamp_iso}:{actor}".encode("utf-8")
    secret = get_audit_hmac_secret().encode("utf-8")
    return hmac.new(secret, data, hashlib.sha256).hexdigest()
