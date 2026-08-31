from datetime import datetime, timezone, timedelta
from typing import BinaryIO, List, Optional, Generator
from pathlib import Path

from app.parsers.base import BaseDVRParser, ChannelInfo, ExtractedChunk
from app.parsers.registry import register_parser
from app.schemas.parser import DetectionResult, ParserInfo


@register_parser
class GenericNALCarver(BaseDVRParser):
    """Forensic Carver for raw H.264/H.265 NAL units from unallocated disk space."""

    H264_PREFIX_4 = b"\x00\x00\x00\x01"
    H264_PREFIX_3 = b"\x00\x00\x01"

    @property
    def info(self) -> ParserInfo:
        return ParserInfo(
            name="Generic H.264/H.265 Raw Stream Carver",
            version="1.0.0",
            supported_vendors=["Generic", "Any DVR/NVR"],
            supported_filesystems=["Raw Sectors", "Unallocated Space"],
            description="Deep byte carver scanning for H.264/H.265 NAL units (SPS, PPS, IDR frames).",
            can_carve_deleted=True,
        )

    @property
    def signatures(self) -> List[bytes]:
        return [self.H264_PREFIX_4]

    def probe(self, stream: BinaryIO, file_size: int) -> DetectionResult:
        stream.seek(0)
        sample = stream.read(min(65536, file_size))
        
        sps_found = False
        pos = 0
        while True:
            idx = sample.find(self.H264_PREFIX_4, pos)
            if idx == -1 or idx + 5 > len(sample):
                break
            nal_type = sample[idx + 4] & 0x1F
            if nal_type == 7:  # SPS
                sps_found = True
                break
            pos = idx + 4

        if sps_found:
            return DetectionResult(
                detected=True,
                vendor_name="Generic H.264/H.265 Raw Stream Carver",
                filesystem_type="Raw Video Stream",
                confidence_score=75,
                matched_signature="0x00000001 (NAL SPS)",
                total_channels_detected=1,
                details={"has_sps_header": True}
            )

        return DetectionResult(
            detected=False,
            vendor_name="Generic H.264/H.265 Raw Stream Carver",
            filesystem_type="Unknown",
            confidence_score=0,
        )

    def parse_channels(self, stream: BinaryIO, file_size: int) -> List[ChannelInfo]:
        return [ChannelInfo(channel_number=1, name="Carved Stream 01", codec="H.264", resolution="Unknown", fps=25)]

    def extract_recordings(
        self, stream: BinaryIO, file_size: int, output_dir: Optional[Path] = None
    ) -> Generator[ExtractedChunk, None, None]:
        # For generic carver, active and deleted both use carving scan
        yield from self.carve_deleted(stream, file_size, output_dir)

    def carve_deleted(
        self, stream: BinaryIO, file_size: int, output_dir: Optional[Path] = None
    ) -> Generator[ExtractedChunk, None, None]:
        """
        Carves contiguous video sequences starting from SPS/IDR frames.
        """
        stream.seek(0)
        buffer_size = 512 * 1024  # 512KB scan window
        offset = 0
        
        current_seq_start: Optional[int] = None
        current_seq_size = 0
        now = datetime.now(timezone.utc)
        chunk_idx = 0

        while offset < file_size:
            stream.seek(offset)
            buf = stream.read(buffer_size)
            if not buf:
                break
            
            pos = 0
            while True:
                idx = buf.find(self.H264_PREFIX_4, pos)
                if idx == -1 or idx + 5 > len(buf):
                    break
                
                abs_pos = offset + idx
                nal_type = buf[idx + 4] & 0x1F

                # If SPS (7) or IDR (5) is found, this is the start of a keyframe group
                if nal_type in (7, 5):
                    if current_seq_start is not None and abs_pos - current_seq_start > 4096:
                        # Yield previous sequence
                        duration = max(1.0, current_seq_size / (256 * 1024))  # Rough estimate
                        yield ExtractedChunk(
                            channel_number=1,
                            start_time=now + timedelta(seconds=chunk_idx * 5),
                            end_time=now + timedelta(seconds=(chunk_idx + 1) * 5),
                            duration_seconds=duration,
                            byte_offset=current_seq_start,
                            size_bytes=current_seq_size,
                            sector_start=current_seq_start // 512,
                            sector_count=(current_seq_size + 511) // 512,
                            is_deleted=True,
                            carve_method="RAW_NAL_CARVER",
                            codec="H.264"
                        )
                        chunk_idx += 1
                    
                    current_seq_start = abs_pos
                    current_seq_size = 512
                elif current_seq_start is not None:
                    current_seq_size = (abs_pos - current_seq_start) + 512

                pos = idx + 4

            offset += max(1, buffer_size - 64)

        if current_seq_start is not None and current_seq_size > 0:
            yield ExtractedChunk(
                channel_number=1,
                start_time=now + timedelta(seconds=chunk_idx * 5),
                end_time=now + timedelta(seconds=(chunk_idx + 1) * 5),
                duration_seconds=5.0,
                byte_offset=current_seq_start,
                size_bytes=min(current_seq_size, file_size - current_seq_start),
                sector_start=current_seq_start // 512,
                sector_count=(current_seq_size + 511) // 512,
                is_deleted=True,
                carve_method="RAW_NAL_CARVER",
                codec="H.264"
            )
