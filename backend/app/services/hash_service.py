import hashlib
from pathlib import Path
from typing import Tuple
from app.core.config import settings
from app.core.logging import audit_logger


class HashService:
    """Forensic cryptographic hash calculation and verification service."""

    @staticmethod
    def calculate_hashes(file_path: Path, chunk_size: int = settings.HASH_CHUNK_SIZE) -> Tuple[str, str]:
        """
        Computes MD5 and SHA-256 hashes in a single streaming pass.
        Memory-safe for large multi-gigabyte forensic images.
        """
        if not file_path.exists():
            raise FileNotFoundError(f"Evidence file not found: {file_path}")

        md5 = hashlib.md5()
        sha256 = hashlib.sha256()

        total_bytes = 0
        with open(file_path, "rb") as f:
            while chunk := f.read(chunk_size):
                md5.update(chunk)
                sha256.update(chunk)
                total_bytes += len(chunk)

        md5_hex = md5.hexdigest()
        sha256_hex = sha256.hexdigest()

        audit_logger.info(
            f"Calculated hashes for {file_path.name} ({total_bytes} bytes): "
            f"MD5={md5_hex}, SHA-256={sha256_hex}"
        )
        return md5_hex, sha256_hex

    @staticmethod
    def verify_integrity(file_path: Path, expected_sha256: str) -> bool:
        """Verifies if the current SHA-256 hash of a file matches the expected hash."""
        _, current_sha256 = HashService.calculate_hashes(file_path)
        is_valid = current_sha256.lower() == expected_sha256.lower()
        if not is_valid:
            audit_logger.critical(
                f"INTEGRITY VIOLATION for {file_path.name}: "
                f"Expected {expected_sha256} but got {current_sha256}"
            )
        else:
            audit_logger.info(f"Integrity verified for {file_path.name} (SHA-256 matches)")
        return is_valid
