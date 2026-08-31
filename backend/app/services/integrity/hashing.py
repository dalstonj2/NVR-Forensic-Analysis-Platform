"""
Forensic Integrity Hashing Module
==================================
Primary:   SHA-256 (court-admissible cryptographic standard — NIST FIPS 180-4)
Secondary: MD5    (supplementary/legacy cross-reference only; NOT court-primary)

Design Goals
------------
* **Memory Safety**: All functions use 1 MB streaming chunks so multi-GB/TB
  surveillance disk images are never loaded into RAM simultaneously.
* **FIPS Compatibility**: MD5 is instantiated with ``usedforsecurity=False``
  so the module works on FIPS 140-2/140-3 hardened OS kernels (RHEL, Ubuntu
  FIPS, etc.) where security-sensitive MD5 is forbidden.
* **Timing-Attack Resistance**: ``verify_hash`` uses ``hmac.compare_digest``
  for constant-time string comparison, preventing hash oracle side-channels.
* **Zero FastAPI Dependency**: Pure stdlib — importable in CLI tools, unit
  tests, and offline forensic utilities without any web-framework overhead.

Public API
----------
    calculate_sha256(file_path)       -> str
    calculate_md5(file_path)          -> str
    calculate_both(file_path)         -> Tuple[str, str]
    calculate_derived_hash(file_path) -> str
    verify_hash(file_path, expected)  -> bool
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
from pathlib import Path
from typing import Optional, Tuple, Union

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# 1 MB streaming chunk — proven safe for multi-GB/TB disk images without OOM.
# Increasing this does not meaningfully improve throughput on spinning HDDs
# and risks OOM on memory-constrained analysis workstations.
CHUNK_SIZE = 1024 * 1024  # 1 MB


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _validate_file(file_path: Union[str, Path]) -> Path:
    """
    Resolves and validates that *file_path* is a readable, regular file.

    Args:
        file_path: Candidate path supplied by the caller.

    Returns:
        Resolved :class:`pathlib.Path` object ready for ``open()``.

    Raises:
        FileNotFoundError: Path does not exist or is not a regular file.
        IsADirectoryError: Path points to a directory, not a file.
        PermissionError:   Process lacks read permission on the file.
    """
    path = Path(file_path)
    if path.is_dir():
        raise IsADirectoryError(f"Expected a file, got a directory: {file_path}")
    if not path.exists():
        raise FileNotFoundError(f"Evidence file not found: {file_path}")
    if not path.is_file():
        raise FileNotFoundError(f"Path is not a regular file: {file_path}")
    if not os.access(path, os.R_OK):
        raise PermissionError(f"Read permission denied for evidence file: {file_path}")
    return path


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def calculate_sha256(file_path: Union[str, Path]) -> str:
    """
    Computes a court-admissible SHA-256 hash via 1 MB streaming chunks.

    Never loads the full file into memory — safe for multi-GB disk images.
    SHA-256 is the **primary** forensic hash mandated by NIST and accepted by
    courts as cryptographic proof of evidence integrity.

    Args:
        file_path: Path to the target evidence file (``str`` or
                   :class:`pathlib.Path`).

    Returns:
        Lowercase hex-encoded SHA-256 digest string (64 characters).

    Raises:
        FileNotFoundError: The specified file does not exist.
        IsADirectoryError: The path points to a directory.
        PermissionError:   The process cannot read the file.
        OSError:           Low-level I/O failure during streaming.

    Example::

        sha = calculate_sha256("/evidence/case001/disk.dd")
        # "a3f1c2..." (64 hex chars)
    """
    path = _validate_file(file_path)
    sha256 = hashlib.sha256()
    logger.debug("SHA-256 streaming start: %s", path)

    with open(path, "rb") as fh:
        while chunk := fh.read(CHUNK_SIZE):
            sha256.update(chunk)

    digest = sha256.hexdigest()
    logger.debug("SHA-256 complete: %s -> %s", path.name, digest)
    return digest


def calculate_md5(file_path: Union[str, Path]) -> str:
    """
    Computes an MD5 hash via 1 MB streaming chunks.

    **Supplementary / legacy reference only** — MD5 is cryptographically
    broken (collision attacks exist) and must **not** be submitted as the
    primary court-integrity hash. Use :func:`calculate_sha256` for that.

    ``usedforsecurity=False`` is passed to :func:`hashlib.md5` so this
    function runs on FIPS 140-2/140-3 hardened kernels where MD5 is otherwise
    blocked for security contexts.

    Args:
        file_path: Path to the target evidence file (``str`` or
                   :class:`pathlib.Path`).

    Returns:
        Lowercase hex-encoded MD5 digest string (32 characters).

    Raises:
        FileNotFoundError: The specified file does not exist.
        IsADirectoryError: The path points to a directory.
        PermissionError:   The process cannot read the file.
        OSError:           Low-level I/O failure during streaming.
    """
    path = _validate_file(file_path)
    # usedforsecurity=False -> FIPS-compliant: MD5 is hash-for-identification
    # only, not for cryptographic security purposes.
    md5 = hashlib.md5(usedforsecurity=False)
    logger.debug("MD5 streaming start: %s", path)

    with open(path, "rb") as fh:
        while chunk := fh.read(CHUNK_SIZE):
            md5.update(chunk)

    digest = md5.hexdigest()
    logger.debug("MD5 complete: %s -> %s", path.name, digest)
    return digest


def calculate_both(file_path: Union[str, Path]) -> Tuple[str, str]:
    """
    Single-pass streaming computation of **both** MD5 and SHA-256.

    Feeds each 1 MB chunk into both hash objects simultaneously, so the disk
    image is only read **once** — cutting I/O time in half compared to calling
    :func:`calculate_sha256` and :func:`calculate_md5` sequentially.  For a
    1 TB disk image this saves ~20-40 minutes of spinning-disk read time.

    Args:
        file_path: Path to the target evidence file (``str`` or
                   :class:`pathlib.Path`).

    Returns:
        ``(md5_hex, sha256_hex)`` — a 2-tuple of lowercase hex digest strings.

    Raises:
        FileNotFoundError: The specified file does not exist.
        IsADirectoryError: The path points to a directory.
        PermissionError:   The process cannot read the file.
        OSError:           Low-level I/O failure during streaming.

    Example::

        md5, sha256 = calculate_both("/evidence/case001/disk.dd")
    """
    path = _validate_file(file_path)
    md5 = hashlib.md5(usedforsecurity=False)
    sha256 = hashlib.sha256()
    logger.debug("Dual-hash (MD5+SHA-256) streaming start: %s", path)

    with open(path, "rb") as fh:
        while chunk := fh.read(CHUNK_SIZE):
            md5.update(chunk)
            sha256.update(chunk)

    md5_digest = md5.hexdigest()
    sha256_digest = sha256.hexdigest()
    logger.debug(
        "Dual-hash complete: %s -> md5=%s sha256=%s",
        path.name, md5_digest, sha256_digest,
    )
    return md5_digest, sha256_digest


def calculate_derived_hash(file_path: Union[str, Path]) -> str:
    """
    Computes SHA-256 for a **derived / extracted** forensic artifact.

    Used to establish provenance: after a file is carved or extracted from a
    raw disk image (e.g. ``camera01.mp4`` extracted from ``disk.dd``), its
    SHA-256 is recorded so that any downstream examiner can independently
    verify the extracted artifact traces back to the ingested original
    evidence without needing to re-examine the whole image.

    This is a semantic alias for :func:`calculate_sha256` — both produce
    identical output.  The separate function name makes audit logs and code
    reviews unambiguous about *why* the hash was computed.

    Args:
        file_path: Path to the derived / carved artifact file (``str`` or
                   :class:`pathlib.Path`).

    Returns:
        Lowercase hex-encoded SHA-256 digest string (64 characters).

    Raises:
        FileNotFoundError: The artifact file does not exist.
        IsADirectoryError: The path points to a directory.
        PermissionError:   The process cannot read the file.
        OSError:           Low-level I/O failure during streaming.
    """
    logger.debug("Derived-artifact hash requested: %s", file_path)
    return calculate_sha256(file_path)


def verify_hash(
    file_path: Union[str, Path],
    expected_sha256: Optional[str],
) -> bool:
    """
    Verifies whether a file's current SHA-256 matches a stored baseline.

    **Flaw-5 Protection**: A ``None``, empty, or whitespace-only
    ``expected_sha256`` immediately returns ``False`` rather than silently
    passing verification.  This prevents the common forensic coding error of
    treating a *missing* hash as a *matching* hash.

    **Timing-Attack Resistance**: The digest comparison uses
    :func:`hmac.compare_digest` (constant-time) to prevent hash oracle
    side-channel attacks where an attacker could infer partial hash values by
    measuring response latency.

    Args:
        file_path: Path to the target evidence file (``str`` or
                   :class:`pathlib.Path`).
        expected_sha256: The baseline SHA-256 hex string recorded at
                         acquisition time.  ``None`` or ``""`` returns
                         ``False``.

    Returns:
        ``True``  if the live SHA-256 of *file_path* matches *expected_sha256*
        (case-insensitive, leading/trailing whitespace stripped).
        ``False`` in every other case — including file-not-found, permission
        error, or a tampered file.

    Example::

        ok = verify_hash("/evidence/case001/disk.dd", manifest["sha256"])
        if not ok:
            raise TamperDetectedError("Evidence file hash mismatch!")
    """
    # --- Flaw-5 guard: reject missing / empty baseline immediately ----------
    if not expected_sha256 or not expected_sha256.strip():
        logger.warning(
            "verify_hash called with None/empty expected_sha256 for %s — "
            "returning False (Flaw-5 protection).",
            file_path,
        )
        return False

    try:
        current_sha256 = calculate_sha256(file_path)
        # Constant-time comparison prevents timing side-channel oracle attacks
        match = hmac.compare_digest(
            current_sha256.lower(),
            expected_sha256.strip().lower(),
        )
        if not match:
            logger.warning(
                "Hash MISMATCH for %s — expected=%s actual=%s",
                file_path,
                expected_sha256.strip().lower(),
                current_sha256.lower(),
            )
        else:
            logger.debug("Hash verified OK: %s", file_path)
        return match

    except (FileNotFoundError, IsADirectoryError, PermissionError, OSError) as exc:
        logger.error("verify_hash failed for %s: %s", file_path, exc)
        return False
