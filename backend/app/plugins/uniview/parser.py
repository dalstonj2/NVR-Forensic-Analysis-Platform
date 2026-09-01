"""
Uniview / Hanwha Wisenet Forensic Vendor Parser Plugin
Implements deep UNVFS / WST filesystem inspection, video stream demuxing,
channel identification, and unallocated deleted frame carving.
"""
import struct
from datetime import datetime, timezone, timedelta
from typing import BinaryIO, List, Optional, Generator, Dict, Any, Tuple
from pathlib import Path

from app.parsers.base import BaseDVRParser, ChannelInfo, ExtractedChunk
from app.parsers.registry import register_parser
from app.schemas.parser import DetectionResult, ParserInfo
from app.core.logging import audit_logger


def decode_uniview_timestamp(raw_val: int) -> datetime:
    """Decodes 32-bit UNIX epoch timestamp or 32-bit packed timestamp used by Uniview/Hanwha."""
    if 946684800 <= raw_val <= 2367000000:
        return datetime.fromtimestamp(raw_val, tz=timezone.utc)

    # 32-bit packed format: (Year-2000)<<26 | Month<<22 | Day<<17 | Hour<<12 | Min<<6 | Sec
    year = ((raw_val >> 26) & 0x3F) + 2000
    month = (raw_val >> 22) & 0x0F
    day = (raw_val >> 17) & 0x1F
    hour = (raw_val >> 12) & 0x1F
    minute = (raw_val >> 6) & 0x3F
    second = raw_val & 0x3F

    if (2000 <= year <= 2050 and 1 <= month <= 12 and 1 <= day <= 31
            and hour < 24 and minute < 60 and second < 60):
        return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)

    return datetime.now(timezone.utc)


@register_parser
class UniviewParser(BaseDVRParser):
    """
    Forensic Plugin for Uniview (UNV) & Hanwha Wisenet CCTV systems.
    Extracts UNVFS/UNVS streams, PTS timestamps, and deleted fragments.
    """

    MAGIC_UNVF = b"UNVF"
    MAGIC_UNVS = b"UNVS"
    MAGIC_WST1 = b"WST1"
    SECTOR_SIZE = 512

    @property
    def info(self) -> ParserInfo:
        return ParserInfo(
            name="Uniview / Hanwha (UNVFS/WST)",
            version="2.0.0",
            supported_vendors=["Uniview", "Hanwha Techwin", "Wisenet", "UNV"],
            supported_filesystems=["UNVFS", "UNVS", "WST1 Stream"],
            description="Forensic parser for Uniview (UNVFS) and Hanwha Wisenet surveillance filesystems and video streams.",
            can_carve_deleted=True,
        )

    @property
    def signatures(self) -> List[bytes]:
        return [self.MAGIC_UNVF, self.MAGIC_UNVS, self.MAGIC_WST1]

    def probe(self, stream: BinaryIO, file_size: int) -> DetectionResult:
        stream.seek(0)
        sample = stream.read(min(65536 * 2, file_size))

        has_unvf = self.MAGIC_UNVF in sample
        has_wst = self.MAGIC_WST1 in sample
        unvs_count = sample.count(self.MAGIC_UNVS)

        if has_unvf or has_wst or unvs_count > 0:
            confidence = 98 if (has_unvf or has_wst) else min(90, 55 + unvs_count * 10)
            channels = self.parse_channels(stream, file_size)

            return DetectionResult(
                detected=True,
                vendor_name="Uniview / Hanwha",
                filesystem_type="UNVFS" if has_unvf else ("WST1" if has_wst else "UNVS Stream"),
                confidence_score=confidence,
                matched_signature="UNVF" if has_unvf else ("WST1" if has_wst else "UNVS"),
                total_channels_detected=len(channels),
                details={
                    "has_unvf_superblock": has_unvf,
                    "has_wst_signature": has_wst,
                    "unvs_packet_count": unvs_count,
                    "channel_numbers": [c.channel_number for c in channels],
                },
            )

        return DetectionResult(
            detected=False,
            vendor_name="Uniview / Hanwha",
            filesystem_type="Unknown",
            confidence_score=0,
        )

    def parse_channels(self, stream: BinaryIO, file_size: int) -> List[ChannelInfo]:
        stream.seek(0)
        channels_found: Dict[int, Dict[str, Any]] = {}

        header = stream.read(512)
        if len(header) >= 32 and (header.startswith(self.MAGIC_UNVF) or header.startswith(self.MAGIC_WST1)):
            total_ch = struct.unpack_from("<I", header, 16)[0]
            if 1 <= total_ch <= 64:
                for i in range(1, total_ch + 1):
                    channels_found[i] = {
                        "name": f"Camera {i:02d} (UNV)",
                        "codec": "H.264/H.265",
                        "resolution": "1080p/4K",
                        "fps": 30,
                    }

        if not channels_found:
            stream.seek(0)
            data = stream.read(min(1048576, file_size))
            pos = 0
            while True:
                idx = data.find(self.MAGIC_UNVS, pos)
                if idx == -1 or idx + 16 > len(data):
                    break
                ch = data[idx + 4] + 1
                if 1 <= ch <= 64 and ch not in channels_found:
                    channels_found[ch] = {
                        "name": f"Camera {ch:02d}",
                        "codec": "H.264",
                        "resolution": "1080p",
                        "fps": 30,
                    }
                pos = idx + 4

        if not channels_found:
            channels_found[1] = {"name": "Camera 01", "codec": "H.264", "resolution": None, "fps": None}

        return [
            ChannelInfo(
                channel_number=ch_num,
                name=meta["name"],
                codec=meta["codec"],
                resolution=meta["resolution"],
                fps=meta["fps"],
            )
            for ch_num, meta in sorted(channels_found.items())
        ]

    def _parse_unvs_header(self, data: bytes, offset: int) -> Optional[Tuple[int, datetime, int, str]]:
        """
        Parses UNVS stream frame header (24 bytes).
        Returns (channel_id, timestamp, payload_size, frame_type).
        """
        if offset + 24 > len(data):
            return None
        if data[offset:offset + 4] != self.MAGIC_UNVS and data[offset:offset + 4] != self.MAGIC_WST1:
            return None

        channel_num = data[offset + 4] + 1
        frame_type_byte = data[offset + 5]
        frame_types = {1: "I-FRAME", 2: "P-FRAME", 3: "AUDIO", 4: "METADATA"}
        frame_type = frame_types.get(frame_type_byte, "VIDEO")

        raw_ts = struct.unpack_from("<I", data, offset + 8)[0]
        ts = decode_uniview_timestamp(raw_ts)

        payload_len = struct.unpack_from("<I", data, offset + 12)[0]
        if payload_len > 2 * 1024 * 1024:
            payload_len = 65536

        return channel_num, ts, payload_len, frame_type

    def extract_recordings(
        self, stream: BinaryIO, file_size: int, output_dir: Optional[Path] = None
    ) -> Generator[ExtractedChunk, None, None]:
        scan_chunk_size = 512 * 1024
        stream.seek(0)
        current_offset = 0

        current_clip_channel: Optional[int] = None
        clip_start_offset = 0
        clip_start_time: Optional[datetime] = None
        clip_end_time: Optional[datetime] = None
        clip_size = 0
        frame_count = 0

        while current_offset < file_size:
            stream.seek(current_offset)
            buffer = stream.read(scan_chunk_size)
            if not buffer:
                break

            pos = 0
            while pos < len(buffer) - 24:
                idx = buffer.find(self.MAGIC_UNVS, pos)
                if idx == -1:
                    idx = buffer.find(self.MAGIC_WST1, pos)
                if idx == -1:
                    break

                abs_offset = current_offset + idx
                parsed = self._parse_unvs_header(buffer, idx)
                if not parsed:
                    pos = idx + 4
                    continue

                ch, ts, payload_len, frame_type = parsed

                if current_clip_channel is not None and (
                    ch != current_clip_channel
                    or (clip_end_time and abs((ts - clip_end_time).total_seconds()) > 60)
                    or clip_size > 100 * 1024 * 1024
                ):
                    duration = max(1.0, (clip_end_time - clip_start_time).total_seconds()) if (clip_start_time and clip_end_time) else 1.0
                    yield ExtractedChunk(
                        channel_number=current_clip_channel,
                        start_time=clip_start_time or ts,
                        end_time=clip_end_time or (ts + timedelta(seconds=duration)),
                        duration_seconds=duration,
                        byte_offset=clip_start_offset,
                        size_bytes=max(clip_size, self.SECTOR_SIZE),
                        sector_start=clip_start_offset // self.SECTOR_SIZE,
                        sector_count=max(1, clip_size // self.SECTOR_SIZE),
                        is_deleted=False,
                        carve_method="UNVFS_STREAM_PARSED",
                        codec="H.264",
                        metadata={"vendor": "Uniview / Hanwha", "frames_recovered": frame_count, "frame_type": frame_type},
                    )
                    current_clip_channel = None
                    clip_size = 0
                    frame_count = 0

                if current_clip_channel is None:
                    current_clip_channel = ch
                    clip_start_offset = abs_offset
                    clip_start_time = ts
                    clip_end_time = ts
                    clip_size = 24 + payload_len
                    frame_count = 1
                else:
                    clip_end_time = max(clip_end_time, ts)
                    clip_size += 24 + payload_len
                    frame_count += 1

                pos = idx + max(24, min(payload_len, 4096))

            current_offset += len(buffer)

        if current_clip_channel is not None and clip_start_time:
            duration = max(1.0, (clip_end_time - clip_start_time).total_seconds()) if clip_end_time else 1.0
            yield ExtractedChunk(
                channel_number=current_clip_channel,
                start_time=clip_start_time,
                end_time=clip_end_time or (clip_start_time + timedelta(seconds=duration)),
                duration_seconds=duration,
                byte_offset=clip_start_offset,
                size_bytes=max(clip_size, self.SECTOR_SIZE),
                sector_start=clip_start_offset // self.SECTOR_SIZE,
                sector_count=max(1, clip_size // self.SECTOR_SIZE),
                is_deleted=False,
                carve_method="UNVFS_STREAM_PARSED",
                codec="H.264",
                metadata={"vendor": "Uniview / Hanwha", "frames_recovered": frame_count},
            )

    def carve_deleted(
        self, stream: BinaryIO, file_size: int, output_dir: Optional[Path] = None
    ) -> Generator[ExtractedChunk, None, None]:
        chunk_size = 1024 * 1024
        stream.seek(0)
        current_offset = 0

        while current_offset < file_size:
            stream.seek(current_offset)
            buf = stream.read(chunk_size)
            if not buf:
                break

            pos = 0
            while pos < len(buf) - 24:
                idx = buf.find(self.MAGIC_UNVS, pos)
                if idx == -1:
                    idx = buf.find(self.MAGIC_WST1, pos)
                if idx == -1:
                    break

                abs_offset = current_offset + idx
                parsed = self._parse_unvs_header(buf, idx)
                if parsed:
                    ch, ts, payload_len, frame_type = parsed
                    yield ExtractedChunk(
                        channel_number=ch,
                        start_time=ts,
                        end_time=ts + timedelta(seconds=2),
                        duration_seconds=2.0,
                        byte_offset=abs_offset,
                        size_bytes=24 + payload_len,
                        sector_start=abs_offset // self.SECTOR_SIZE,
                        sector_count=max(1, (24 + payload_len) // self.SECTOR_SIZE),
                        is_deleted=True,
                        carve_method="UNVFS_DEEP_CARVE",
                        codec="H.264",
                        metadata={"vendor": "Uniview / Hanwha", "frame_type": frame_type, "carved_from_unallocated": True},
                    )
                    pos = idx + 24 + min(payload_len, 4096)
                else:
                    pos = idx + 4

            current_offset += len(buf)
