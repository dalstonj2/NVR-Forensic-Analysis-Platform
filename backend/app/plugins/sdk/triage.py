"""
DVR/NVR Forensic SDK — On-Scene Quick Triage Engine
Prioritizes scanning recent time windows (last 24-48 hours) or targeted time spans
to deliver actionable evidence to field investigators within minutes.
"""
from datetime import datetime, timezone, timedelta
from typing import BinaryIO, List, Optional, Generator
from pathlib import Path

from app.parsers.base import ExtractedChunk, BaseDVRParser
from app.parsers.registry import registry
from app.core.logging import audit_logger


class QuickTriageCarver:
    """
    On-Scene Quick Triage Engine for Law Enforcement First Responders.
    Filters and prioritizes carved streams within a critical time window.
    """

    def __init__(
        self,
        time_window_hours: float = 24.0,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
    ):
        self.time_window_hours = time_window_hours
        self.start_time = start_time
        self.end_time = end_time

    def triage_stream(
        self,
        stream: BinaryIO,
        file_size: int,
        vendor_parser: Optional[BaseDVRParser] = None,
    ) -> Generator[ExtractedChunk, None, None]:
        """
        Scans binary stream and yields recordings matching the priority time window.
        """
        now = datetime.now(timezone.utc)
        cutoff_start = self.start_time or (now - timedelta(hours=self.time_window_hours))
        cutoff_end = self.end_time or now

        # Use matched vendor parser or generic probe
        parser = vendor_parser
        if parser is None:
            parser, _ = registry.identify_best_match(stream, file_size)

        if parser is None:
            # Fallback to first available parser
            for p in registry._parsers.values():
                parser = p
                break

        if parser is None:
            return

        # 1. First probe active index recordings
        stream.seek(0)
        try:
            for chunk in parser.extract_recordings(stream, file_size):
                if cutoff_start <= chunk.start_time <= cutoff_end or cutoff_start <= chunk.end_time <= cutoff_end:
                    chunk.metadata["triage_priority"] = "HIGH_RECENT"
                    yield chunk
        except Exception as e:
            audit_logger.warning(f"Error during triage active recordings extraction: {e}")

        # 2. Probe deleted / unallocated frames in reverse (latest sectors first)
        stream.seek(0)
        try:
            for chunk in parser.carve_deleted(stream, file_size):
                if cutoff_start <= chunk.start_time <= cutoff_end or cutoff_start <= chunk.end_time <= cutoff_end:
                    chunk.metadata["triage_priority"] = "HIGH_DELETED"
                    yield chunk
        except Exception as e:
            audit_logger.warning(f"Error during triage deleted carve: {e}")
