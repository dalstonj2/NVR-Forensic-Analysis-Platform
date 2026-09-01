"""
DVR/NVR Forensic SDK — Fragmented Sector Reassembly Algorithm
Correlates Presentation Time Stamps (PTS), GOP sequence numbers, and unallocated cluster
offsets to reconstruct continuous video streams from damaged or out-of-order sectors.
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import List, Dict, Optional, Tuple, Generator
from pathlib import Path

from app.parsers.base import ExtractedChunk
from app.core.logging import audit_logger


@dataclass
class FragmentDescriptor:
    channel_number: int
    sector_offset: int
    byte_offset: int
    size_bytes: int
    pts_ms: int
    timestamp: datetime
    is_keyframe: bool = False
    sequence_number: int = 0
    raw_payload: Optional[bytes] = None


@dataclass
class ReassembledStream:
    channel_number: int
    start_time: datetime
    end_time: datetime
    total_size_bytes: int
    fragment_count: int
    fragments: List[FragmentDescriptor] = field(default_factory=list)
    confidence_score: float = 100.0


def correlate_and_sort_fragments(
    fragments: List[FragmentDescriptor],
    max_pts_jump_ms: int = 5000,
    max_time_gap_seconds: int = 30,
) -> List[List[FragmentDescriptor]]:
    """
    Groups and chronologically sorts fragmented sector records into continuous stream chains.
    Detects boundary jumps (e.g. overwrites / ring-buffer wrapping) and splits them into distinct streams.

    Args:
        fragments: List of unallocated video sector descriptors.
        max_pts_jump_ms: Maximum allowable PTS jump before splitting into a new stream (default 5000ms).
        max_time_gap_seconds: Maximum wall-clock gap in seconds (default 30s).

    Returns:
        List of continuous fragment chains.
    """
    if not fragments:
        return []

    # 1. Group by channel
    channel_groups: Dict[int, List[FragmentDescriptor]] = {}
    for f in fragments:
        channel_groups.setdefault(f.channel_number, []).append(f)

    all_chains: List[List[FragmentDescriptor]] = []

    for ch, items in channel_groups.items():
        # Sort primarily by timestamp, then by PTS, then by physical sector offset
        sorted_items = sorted(
            items,
            key=lambda x: (x.timestamp, x.pts_ms, x.sector_offset)
        )

        current_chain: List[FragmentDescriptor] = []

        for item in sorted_items:
            if not current_chain:
                current_chain.append(item)
                continue

            prev = current_chain[-1]
            time_delta = (item.timestamp - prev.timestamp).total_seconds()
            pts_delta = item.pts_ms - prev.pts_ms

            # Check if this fragment belongs to the continuous stream
            # If PTS moves backward by more than 1 second, or jumps by > 5s, or wall-clock jumps > 30s:
            is_gap = (
                time_delta > max_time_gap_seconds
                or time_delta < -5.0
                or (prev.pts_ms > 0 and item.pts_ms > 0 and (pts_delta < -1000 or pts_delta > max_pts_jump_ms))
            )

            if is_gap:
                # End current chain and start a new chain
                if current_chain:
                    all_chains.append(current_chain)
                current_chain = [item]
            else:
                current_chain.append(item)

        if current_chain:
            all_chains.append(current_chain)

    return all_chains


def reassemble_fragments_to_chunks(
    fragments: List[FragmentDescriptor],
    vendor_name: str = "Generic",
) -> List[ExtractedChunk]:
    """
    Converts raw fragmented sector descriptors into court-ready ExtractedChunk records.
    """
    chains = correlate_and_sort_fragments(fragments)
    recovered_chunks: List[ExtractedChunk] = []

    for chain in chains:
        if not chain:
            continue

        ch = chain[0].channel_number
        start_ts = chain[0].timestamp
        end_ts = chain[-1].timestamp
        total_size = sum(f.size_bytes for f in chain)
        duration = max(1.0, (end_ts - start_ts).total_seconds())

        first_sector = min(f.sector_offset for f in chain)
        last_sector = max(f.sector_offset for f in chain)
        sector_count = (last_sector - first_sector) + 1

        chunk = ExtractedChunk(
            channel_number=ch,
            start_time=start_ts,
            end_time=end_ts if end_ts > start_ts else (start_ts + timedelta(seconds=duration)),
            duration_seconds=duration,
            byte_offset=chain[0].byte_offset,
            size_bytes=total_size,
            sector_start=first_sector,
            sector_count=sector_count,
            is_deleted=True,
            carve_method="PTS_FRAGMENT_REASSEMBLY",
            codec="H.264",
            metadata={
                "vendor": vendor_name,
                "fragment_count": len(chain),
                "reassembled": True,
                "out_of_order_stitched": True,
            },
        )
        recovered_chunks.append(chunk)

    return recovered_chunks
