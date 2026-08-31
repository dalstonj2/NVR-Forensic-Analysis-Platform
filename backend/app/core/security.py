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
    """Decodes and cryptographically verifies an HS256 JWT token."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header_b64, payload_b64, signature_b64 = parts
        
        # Verify Signature
        signing_input = f"{header_b64}.{payload_b64}".encode("utf-8")
        expected_sig = hmac.new(settings.JWT_SECRET.encode("utf-8"), signing_input, hashlib.sha256).digest()
        actual_sig = _b64_url_decode(signature_b64)
        if not hmac.compare_digest(expected_sig, actual_sig):
            return None
        
        # Decode and check expiration
        payload_bytes = _b64_url_decode(payload_b64)
        payload = json.loads(payload_bytes.decode("utf-8"))
        
        exp = payload.get("exp")
        if exp and datetime.now(timezone.utc).timestamp() > exp:
            return None  # Token expired
        
        return payload
    except Exception:
        return None


def canonicalize_json(data: Optional[Dict[str, Any]]) -> str:
    """Serializes a dictionary into deterministic RFC 8785 canonical JSON."""
    if data is None:
        return ""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_metadata_hmac(metadata: Optional[Dict[str, Any]]) -> str:
    """Computes an HMAC-SHA256 seal over canonicalized metadata to detect tampering."""
    canonical = canonicalize_json(metadata)
    return hmac.new(
        settings.EVIDENCE_HMAC_SECRET.encode("utf-8"),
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
    return hmac.new(settings.EVIDENCE_HMAC_SECRET.encode("utf-8"), data, hashlib.sha256).hexdigest()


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
    return hmac.new(
        settings.AUDIT_HMAC_SECRET.encode("utf-8"),
        record_hash.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


def generate_audit_seal(case_id: int, action: str, timestamp_iso: str, actor: str) -> str:
    """Legacy compatibility helper for generating an audit seal."""
    data = f"{case_id}:{action}:{timestamp_iso}:{actor}".encode("utf-8")
    return hmac.new(settings.AUDIT_HMAC_SECRET.encode("utf-8"), data, hashlib.sha256).hexdigest()

