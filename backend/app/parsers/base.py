from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import BinaryIO, List, Optional, Dict, Any, Generator
from app.schemas.parser import DetectionResult, ParserInfo


@dataclass
class ChannelInfo:
    channel_number: int
    name: str = "Camera"
    codec: str = "H.264"
    resolution: Optional[str] = None
    fps: Optional[int] = None


@dataclass
class ExtractedChunk:
    channel_number: int
    start_time: datetime
    end_time: datetime
    duration_seconds: float
    byte_offset: int
    size_bytes: int
    sector_start: Optional[int] = None
    sector_count: Optional[int] = None
    is_deleted: bool = False
    carve_method: str = "INDEX_PARSED"
    raw_payload: Optional[bytes] = None
    codec: str = "H.264"
    metadata: Dict[str, Any] = field(default_factory=dict)


class BaseDVRParser(ABC):
    """Abstract Base Class for all Vendor DVR/NVR Parsers."""

    @property
    @abstractmethod
    def info(self) -> ParserInfo:
        """Returns metadata about the parser plugin."""
        pass

    @property
    @abstractmethod
    def signatures(self) -> List[bytes]:
        """Byte signatures used to identify this filesystem / container."""
        pass

    @abstractmethod
    def probe(self, stream: BinaryIO, file_size: int) -> DetectionResult:
        """
        Inspects the binary stream (superblocks, sector 0, frame headers)
        and returns a DetectionResult with confidence score (0-100).
        """
        pass

    @abstractmethod
    def parse_channels(self, stream: BinaryIO, file_size: int) -> List[ChannelInfo]:
        """Extracts available camera channel metadata."""
        pass

    @abstractmethod
    def extract_recordings(
        self, stream: BinaryIO, file_size: int, output_dir: Optional[Path] = None
    ) -> Generator[ExtractedChunk, None, None]:
        """Yields extracted video chunks / recordings from active index tables."""
        pass

    @abstractmethod
    def carve_deleted(
        self, stream: BinaryIO, file_size: int, output_dir: Optional[Path] = None
    ) -> Generator[ExtractedChunk, None, None]:
        """Scans unallocated / free space to recover deleted video frames."""
        pass
