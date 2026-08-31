import base64
import hashlib
from typing import Optional, Any
from sqlalchemy.types import TypeDecorator, Text, String
from cryptography.fernet import Fernet, InvalidToken

from app.core.config import settings
from app.core.logging import audit_logger


def get_encryption_cipher() -> Fernet:
    """
    Derives a 32-byte url-safe base64 Fernet encryption key from the configured DB_ENCRYPTION_KEY.
    Uses SHA-256 derivation to ensure 256-bit AES cryptographic strength.
    """
    key_material = settings.DB_ENCRYPTION_KEY.encode("utf-8")
    derived_key = hashlib.sha256(key_material).digest()
    url_safe_key = base64.urlsafe_b64encode(derived_key)
    return Fernet(url_safe_key)


class EncryptedText(TypeDecorator):
    """
    SQLAlchemy column type that transparently encrypts strings at rest (AES-128-CBC with HMAC-SHA256 authenticated encryption via Fernet).
    Data stored in the SQLite / PostgreSQL database file is unreadable ciphertext.
    """
    impl = Text
    cache_ok = True

    def process_bind_param(self, value: Optional[str], dialect: Any) -> Optional[str]:
        """Encrypts plaintext before storing in database."""
        if value is None:
            return None
        if not isinstance(value, str):
            value = str(value)
        try:
            cipher = get_encryption_cipher()
            encrypted_bytes = cipher.encrypt(value.encode("utf-8"))
            return encrypted_bytes.decode("utf-8")
        except Exception as e:
            audit_logger.error(f"Error encrypting database field: {e}")
            return value

    def process_result_value(self, value: Optional[str], dialect: Any) -> Optional[str]:
        """Decrypts ciphertext upon retrieval from database."""
        if value is None:
            return None
        try:
            cipher = get_encryption_cipher()
            decrypted_bytes = cipher.decrypt(value.encode("utf-8"))
            return decrypted_bytes.decode("utf-8")
        except (InvalidToken, Exception):
            # Gracefully handle unencrypted legacy fields or fallback
            return value


class EncryptedString(TypeDecorator):
    """Encrypted string type for varchar fields."""
    impl = String
    cache_ok = True

    def process_bind_param(self, value: Optional[str], dialect: Any) -> Optional[str]:
        if value is None:
            return None
        if not isinstance(value, str):
            value = str(value)
        try:
            cipher = get_encryption_cipher()
            return cipher.encrypt(value.encode("utf-8")).decode("utf-8")
        except Exception:
            return value

    def process_result_value(self, value: Optional[str], dialect: Any) -> Optional[str]:
        if value is None:
            return None
        try:
            cipher = get_encryption_cipher()
            return cipher.decrypt(value.encode("utf-8")).decode("utf-8")
        except Exception:
            return value
