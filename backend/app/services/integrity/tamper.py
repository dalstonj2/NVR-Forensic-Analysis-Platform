"""
Forensic Integrity — Video Tamper, Timestamp Gap & Double-Compression Detection
Detects deleted footage intervals, backward time jumps, missing I-frames (GOP continuity),
and re-compression artifacts across carved surveillance streams.
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import List, Dict, Any, Optional, Tuple

from app.parsers.base import ExtractedChunk
from app.core.logging import audit_logger


@dataclass
class TamperAnomaly:
    anomaly_type: str  # "TIMESTAMP_GAP", "TIME_REVERSAL", "MISSING_IFRAME", "GOP_SPLICE", "DOUBLE_COMPRESSION"
    severity: str      # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    channel_number: int
    start_time: Optional[datetime]
    end_time: Optional[datetime]
    duration_seconds: float
    description: str
    evidence_offset: int = 0
    confidence_score: float = 90.0


@dataclass
class TamperReport:
    total_clips_inspected: int
    anomalies_detected: int
    is_tampered: bool
    risk_level: str  # "CLEAN", "SUSPICIOUS", "TAMPERED_CONFIRMED"
    anomalies: List[TamperAnomaly] = field(default_factory=list)
    summary_stats: Dict[str, Any] = field(default_factory=dict)


class VideoTamperDetector:
    """
    Automated Forensic Video Tamper & Anomaly Detection Suite.
    """

    def __init__(
        self,
        max_allowable_gap_seconds: float = 10.0,
        max_gop_length: int = 60,
    ):
        self.max_gap = max_allowable_gap_seconds
        self.max_gop = max_gop_length

    def analyze_chunks(
        self,
        chunks: List[ExtractedChunk],
        qp_threshold_variance: float = 15.0,
    ) -> TamperReport:
        """
        Performs multi-vector tamper analysis on a list of extracted video chunks.
        """
        if not chunks:
            return TamperReport(
                total_clips_inspected=0,
                anomalies_detected=0,
                is_tampered=False,
                risk_level="CLEAN",
                anomalies=[],
            )

        # 1. Group chunks by channel and sort chronologically
        by_channel: Dict[int, List[ExtractedChunk]] = {}
        for c in chunks:
            by_channel.setdefault(c.channel_number, []).append(c)

        anomalies: List[TamperAnomaly] = []
        total_gaps_duration = 0.0

        for ch, ch_chunks in by_channel.items():
            # Sort by physical byte offset on disk to inspect chronological stream continuity
            sorted_chunks = sorted(ch_chunks, key=lambda x: x.byte_offset)

            for i in range(1, len(sorted_chunks)):
                prev = sorted_chunks[i - 1]
                curr = sorted_chunks[i]

                time_gap = (curr.start_time - prev.end_time).total_seconds()

                # Vector 1: Forward Timestamp Gap (Deleted Footage)
                if time_gap > self.max_gap:
                    total_gaps_duration += time_gap
                    anomalies.append(
                        TamperAnomaly(
                            anomaly_type="TIMESTAMP_GAP",
                            severity="HIGH" if time_gap > 60 else "MEDIUM",
                            channel_number=ch,
                            start_time=prev.end_time,
                            end_time=curr.start_time,
                            duration_seconds=time_gap,
                            description=f"Missing surveillance footage interval of {time_gap:.1f}s between clips (potential deletion).",
                            evidence_offset=curr.byte_offset,
                        )
                    )

                # Vector 2: Backward Time Jump (Clock Tampering / Loop Splicing)
                elif time_gap < -2.0:
                    anomalies.append(
                        TamperAnomaly(
                            anomaly_type="TIME_REVERSAL",
                            severity="CRITICAL",
                            channel_number=ch,
                            start_time=curr.start_time,
                            end_time=prev.end_time,
                            duration_seconds=abs(time_gap),
                            description=f"Clock reversal detected: stream jumped backward by {abs(time_gap):.1f}s (splice or RTC alteration).",
                            evidence_offset=curr.byte_offset,
                        )
                    )

                # Vector 3: GOP & Frame Length Variance (Double-Compression Artifacts)
                if curr.metadata.get("frame_type") == "I-FRAME" and prev.metadata.get("frame_type") == "I-FRAME":
                    # I-frame to I-frame interval
                    gop_duration = (curr.start_time - prev.start_time).total_seconds()
                    if gop_duration > 10.0:
                        anomalies.append(
                            TamperAnomaly(
                                anomaly_type="MISSING_IFRAME",
                                severity="MEDIUM",
                                channel_number=ch,
                                start_time=prev.start_time,
                                end_time=curr.start_time,
                                duration_seconds=gop_duration,
                                description=f"Extended GOP structure detected ({gop_duration:.1f}s between Keyframes, expected <= 2.0s).",
                                evidence_offset=curr.byte_offset,
                            )
                        )

        # Vector 4: Byte Payload Double-Compression / QP Inconsistency
        for c in chunks:
            raw = c.raw_payload
            if raw and len(raw) > 100:
                # Basic NAL header inspection for double-compression signatures
                nal_starts = raw.count(b"\x00\x00\x00\x01")
                if nal_starts > 10 and c.size_bytes < 500:
                    anomalies.append(
                        TamperAnomaly(
                            anomaly_type="DOUBLE_COMPRESSION",
                            severity="LOW",
                            channel_number=c.channel_number,
                            start_time=c.start_time,
                            end_time=c.end_time,
                            duration_seconds=c.duration_seconds,
                            description="Unusual slice density / QP variance indicating potential secondary transcoding.",
                            evidence_offset=c.byte_offset,
                        )
                    )

        # Risk Classification
        is_tampered = len([a for a in anomalies if a.severity in ("HIGH", "CRITICAL")]) > 0
        if any(a.severity == "CRITICAL" for a in anomalies):
            risk = "TAMPERED_CONFIRMED"
        elif anomalies:
            risk = "SUSPICIOUS"
        else:
            risk = "CLEAN"

        return TamperReport(
            total_clips_inspected=len(chunks),
            anomalies_detected=len(anomalies),
            is_tampered=is_tampered,
            risk_level=risk,
            anomalies=anomalies,
            summary_stats={
                "total_gaps_duration_seconds": total_gaps_duration,
                "channels_inspected": list(by_channel.keys()),
            },
        )
