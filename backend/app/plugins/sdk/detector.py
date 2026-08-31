"""
DVR/NVR Forensic SDK — Signature Detection Helpers
Provides utilities for reading disk sectors, scanning magic bytes, and scoring signatures.
"""
from typing import BinaryIO, List, Optional


def read_sector(stream: BinaryIO, sector_index: int, sector_size: int = 512) -> bytes:
    """
    Reads a specific physical sector from the binary stream.

    Args:
        stream: Seekable binary input stream.
        sector_index: 0-based sector index to read.
        sector_size: Size of a single sector in bytes (default 512).

    Returns:
        Bytes payload of the requested sector (may be shorter if EOF is reached).
    """
    offset = sector_index * sector_size
    stream.seek(offset)
    return stream.read(sector_size)


def scan_for_magic(
    stream: BinaryIO,
    magic: bytes,
    max_scan_bytes: int = 65536,
) -> Optional[int]:
    """
    Scans the stream from the beginning up to max_scan_bytes for a magic byte sequence.

    Args:
        stream: Seekable binary input stream.
        magic: The byte sequence to locate.
        max_scan_bytes: Maximum byte window to scan from stream start (default 64 KB).

    Returns:
        The 0-based byte offset where the magic sequence begins, or None if not found.
    """
    if not magic:
        return None

    current_pos = stream.tell()
    try:
        stream.seek(0)
        buffer = stream.read(max_scan_bytes)
        idx = buffer.find(magic)
        return idx if idx != -1 else None
    finally:
        stream.seek(current_pos)


def score_signatures(
    stream: BinaryIO,
    signatures: List[bytes],
    max_scan: int = 65536,
) -> int:
    """
    Scores a binary stream against a list of magic byte signatures.

    Args:
        stream: Seekable binary input stream.
        signatures: List of magic byte signatures to search for.
        max_scan: Maximum byte window from start to inspect (default 64 KB).

    Returns:
        An integer confidence score from 0 to 100 based on the percentage of signatures matched.
    """
    if not signatures:
        return 0

    current_pos = stream.tell()
    try:
        stream.seek(0)
        buffer = stream.read(max_scan)
        matched_count = sum(1 for sig in signatures if sig and sig in buffer)
        return int((matched_count / len(signatures)) * 100)
    finally:
        stream.seek(current_pos)
