"""
Forensic Integrity — Anti-Forensic Zero-Wipe & Shannon Entropy Scanner
Calculates byte-level entropy across disk sectors to detect deliberate wiping (zero-fill, DBAN)
vs active video bitstreams and circular overwrite patterns.
"""
import math
from dataclasses import dataclass, field
from typing import List, Dict, Any, BinaryIO, Optional
from pathlib import Path


@dataclass
class SectorEntropyBlock:
    sector_offset: int
    byte_offset: int
    size_bytes: int
    entropy: float
    classification: str  # "ZERO_WIPED", "PATTERN_WIPED", "VIDEO_STREAM", "FS_METADATA", "ENCRYPTED_RANDOM"


@dataclass
class DiskEntropyMap:
    total_sectors_scanned: int
    zero_wiped_sectors_count: int
    video_sectors_count: int
    metadata_sectors_count: int
    wiped_percentage: float
    blocks: List[SectorEntropyBlock] = field(default_factory=list)


def calculate_shannon_entropy(data: bytes) -> float:
    """
    Computes Shannon entropy (0.0 to 8.0 bits/byte) of the input data.
    """
    if not data:
        return 0.0

    length = len(data)
    counts: Dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1

    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)

    return entropy


def classify_entropy(entropy: float, data: bytes) -> str:
    """Classifies a data block based on entropy and byte distribution."""
    if entropy < 0.05:
        if all(b == 0 for b in data[:min(len(data), 256)]):
            return "ZERO_WIPED"
        return "PATTERN_WIPED"
    elif entropy < 1.0:
        return "PATTERN_WIPED"
    elif 1.0 <= entropy < 5.5:
        return "FS_METADATA"
    elif 5.5 <= entropy < 7.98:
        return "VIDEO_STREAM"
    else:
        return "ENCRYPTED_RANDOM"


def scan_stream_entropy(
    stream: BinaryIO,
    file_size: int,
    block_size: int = 65536,
    max_blocks: Optional[int] = 500,
) -> DiskEntropyMap:
    """
    Scans a binary disk stream and generates an entropy classification map.
    """
    stream.seek(0)
    blocks: List[SectorEntropyBlock] = []
    
    zero_wiped = 0
    video_count = 0
    meta_count = 0

    current_offset = 0
    block_idx = 0

    while current_offset < file_size:
        if max_blocks and block_idx >= max_blocks:
            break

        chunk = stream.read(block_size)
        if not chunk:
            break

        entropy = calculate_shannon_entropy(chunk)
        classification = classify_entropy(entropy, chunk)

        if classification == "ZERO_WIPED":
            zero_wiped += 1
        elif classification == "VIDEO_STREAM":
            video_count += 1
        else:
            meta_count += 1

        blocks.append(
            SectorEntropyBlock(
                sector_offset=current_offset // 512,
                byte_offset=current_offset,
                size_bytes=len(chunk),
                entropy=round(entropy, 4),
                classification=classification,
            )
        )

        current_offset += len(chunk)
        block_idx += 1

    total_scanned = len(blocks)
    wiped_pct = (zero_wiped / total_scanned * 100.0) if total_scanned > 0 else 0.0

    return DiskEntropyMap(
        total_sectors_scanned=total_scanned,
        zero_wiped_sectors_count=zero_wiped,
        video_sectors_count=video_count,
        metadata_sectors_count=meta_count,
        wiped_percentage=round(wiped_pct, 2),
        blocks=blocks,
    )
