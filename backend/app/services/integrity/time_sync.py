"""
Forensic Integrity — DVR RTC Clock Drift & True Time Synchronizer
Reconstructs true real-world timestamps when DVR internal real-time clocks are dead,
desynchronized, or deliberately manipulated.
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import List, Dict, Optional, Tuple

from app.parsers.base import ExtractedChunk


@dataclass
class TimeAnchor:
    dvr_timestamp: datetime
    true_real_world_timestamp: datetime
    description: str = "Anchor Event"


@dataclass
class DriftCalibrationResult:
    drift_offset_seconds: float
    is_ahead_or_behind: str  # "AHEAD" or "BEHIND"
    anchor_used: TimeAnchor
    calibrated_chunks_count: int


class TrueTimeDriftCorrector:
    """
    Calibrates and corrects DVR RTC clock drift across all extracted video chunks.
    """

    def __init__(self, anchor: Optional[TimeAnchor] = None):
        self.anchor = anchor

    def calculate_drift(self, anchor: TimeAnchor) -> float:
        """
        Calculates time offset in seconds: True Real World Time - DVR Stamped Time.
        """
        # Ensure UTC tzinfo
        dvr_ts = anchor.dvr_timestamp if anchor.dvr_timestamp.tzinfo else anchor.dvr_timestamp.replace(tzinfo=timezone.utc)
        true_ts = anchor.true_real_world_timestamp if anchor.true_real_world_timestamp.tzinfo else anchor.true_real_world_timestamp.replace(tzinfo=timezone.utc)
        return (true_ts - dvr_ts).total_seconds()

    def calibrate_chunks(
        self,
        chunks: List[ExtractedChunk],
        anchor: Optional[TimeAnchor] = None,
    ) -> Tuple[List[ExtractedChunk], DriftCalibrationResult]:
        """
        Applies RTC drift correction delta across all chunks, adding dual-timestamp metadata.
        """
        active_anchor = anchor or self.anchor
        if not active_anchor:
            raise ValueError("A valid TimeAnchor must be provided for drift calibration.")

        drift_sec = self.calculate_drift(active_anchor)
        is_ahead = "AHEAD" if drift_sec < 0 else "BEHIND"

        calibrated: List[ExtractedChunk] = []
        for c in chunks:
            true_start = c.start_time + timedelta(seconds=drift_sec)
            true_end = c.end_time + timedelta(seconds=drift_sec)

            meta = dict(c.metadata)
            meta["dvr_stamped_start_time"] = c.start_time.isoformat()
            meta["dvr_stamped_end_time"] = c.end_time.isoformat()
            meta["calibrated_true_start_time"] = true_start.isoformat()
            meta["calibrated_true_end_time"] = true_end.isoformat()
            meta["drift_offset_seconds"] = drift_sec
            meta["time_calibrated"] = True

            calibrated_chunk = ExtractedChunk(
                channel_number=c.channel_number,
                start_time=true_start,
                end_time=true_end,
                duration_seconds=c.duration_seconds,
                byte_offset=c.byte_offset,
                size_bytes=c.size_bytes,
                sector_start=c.sector_start,
                sector_count=c.sector_count,
                is_deleted=c.is_deleted,
                carve_method=c.carve_method,
                raw_payload=c.raw_payload,
                codec=c.codec,
                metadata=meta,
            )
            calibrated.append(calibrated_chunk)

        result = DriftCalibrationResult(
            drift_offset_seconds=drift_sec,
            is_ahead_or_behind=is_ahead,
            anchor_used=active_anchor,
            calibrated_chunks_count=len(calibrated),
        )

        return calibrated, result
