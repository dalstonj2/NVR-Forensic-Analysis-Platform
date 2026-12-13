import os
import base64
import hashlib
from typing import Optional, Any
from sqlalchemy.types import TypeDecorator, Text, String
from cryptography.fernet import Fernet, InvalidToken

from app.core.config import settings
from app.core.logging import audit_logger


class EncryptionError(RuntimeError):
    """Base exception for forensic database column encryption operations."""
    pass


class EncryptionKeyError(EncryptionError):
    """Raised when the database encryption key is missing, empty, or invalid."""
    pass


class DatabaseEncryptionError(EncryptionError):
    """Raised when encrypting a database field fails (fails closed to prevent plaintext storage)."""
    pass


class DatabaseDecryptionError(EncryptionError):
    """Raised when decrypting or authenticating a database field fails (detects tampering/corruption)."""
    pass


def get_db_encryption_key() -> str:
    """
    Retrieves the database encryption key from environment variable DB_ENCRYPTION_KEY or application settings.
    Fails closed if the key is missing, empty, or whitespace-only.
    CRITICAL SECURITY REQUIREMENT: Never logs, prints, or exposes the key value.
    """
    key = os.environ.get("DB_ENCRYPTION_KEY")
    if key is None or not str(key).strip():
        key = getattr(settings, "DB_ENCRYPTION_KEY", None)

    if not key or not str(key).strip():
        audit_logger.critical("Database encryption key is not configured in environment or settings.")
        raise EncryptionKeyError(
            "Database encryption key is not configured. Set DB_ENCRYPTION_KEY in environment or .env."
        )
    return str(key).strip()


def get_encryption_cipher() -> Fernet:
    """
    Derives a 32-byte url-safe base64 Fernet encryption key from the configured DB_ENCRYPTION_KEY.
    Uses SHA-256 derivation to ensure 256-bit AES cryptographic strength.
    Preserves authenticated symmetric encryption (AES-128-CBC with HMAC-SHA256 via Fernet).
    """
    key_str = get_db_encryption_key()
    key_material = key_str.encode("utf-8")
    derived_key = hashlib.sha256(key_material).digest()
    url_safe_key = base64.urlsafe_b64encode(derived_key)
    return Fernet(url_safe_key)


class EncryptedType(TypeDecorator):
    """
    Base SQLAlchemy column type that transparently encrypts strings at rest
    (AES-128-CBC with HMAC-SHA256 authenticated encryption via Fernet).

    Security invariants:
    - Never stores or returns plaintext on encryption failure (fails closed).
    - Detects ciphertext tampering and raises DatabaseDecryptionError (fails closed).
    - Never logs sensitive values, plaintext, or encryption keys.
    """
    cache_ok = True

    def process_bind_param(self, value: Optional[Any], dialect: Any) -> Optional[str]:
        """Encrypts plaintext before storing in database. Never falls back to plaintext on failure."""
        if value is None:
            return None
        if not isinstance(value, str):
            value = str(value)
        try:
            cipher = get_encryption_cipher()
            encrypted_bytes = cipher.encrypt(value.encode("utf-8"))
            return encrypted_bytes.decode("utf-8")
        except EncryptionKeyError as exc:
            audit_logger.critical("Database column encryption failed: encryption key missing or invalid.")
            raise DatabaseEncryptionError(
                "Database column encryption failed: missing or invalid encryption key."
            ) from exc
        except Exception as exc:
            audit_logger.error("Database column encryption failed: aborting operation to prevent plaintext storage.")
            raise DatabaseEncryptionError(
                "Database column encryption failed; aborting to prevent plaintext storage."
            ) from exc

    def process_result_value(self, value: Optional[str], dialect: Any) -> Optional[str]:
        """Decrypts ciphertext upon retrieval from database. Fails closed on tampering or corruption."""
        if value is None:
            return None
        try:
            cipher = get_encryption_cipher()
            decrypted_bytes = cipher.decrypt(value.encode("utf-8"))
            return decrypted_bytes.decode("utf-8")
        except InvalidToken as exc:
            audit_logger.error("Database column decryption failed: ciphertext integrity verification failed (tampering detected).")
            raise DatabaseDecryptionError(
                "Database column decryption failed: ciphertext integrity verification failed (tampering detected)."
            ) from exc
        except EncryptionKeyError as exc:
            audit_logger.critical("Database column decryption failed: encryption key missing or invalid.")
            raise DatabaseDecryptionError(
                "Database column decryption failed: missing or invalid encryption key."
            ) from exc
        except Exception as exc:
            audit_logger.error("Database column decryption failed: cryptographic operation error.")
            raise DatabaseDecryptionError(
                "Database column decryption failed due to cryptographic error."
            ) from exc


class EncryptedText(EncryptedType):
    """
    SQLAlchemy column type that transparently encrypts strings at rest (Text).
    Data stored in the SQLite / PostgreSQL database file is unreadable ciphertext.
    """
    impl = Text


class EncryptedString(EncryptedType):
    """
    SQLAlchemy column type that transparently encrypts strings for varchar fields at rest (String).
    """
    impl = String
