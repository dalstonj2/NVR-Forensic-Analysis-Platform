"""
DVR/NVR Forensic SDK — Interleaved Audio Stream Demuxer & Synchronizer
Extracts interleaved audio frames (G.711u, G.711a, AAC, PCM) from DHAV and HKVS streams
and synchronizes audio PTS with video frames for playback packaging.
"""
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Dict, Optional, Tuple, BinaryIO


@dataclass
class AudioPacket:
    channel_number: int
    codec: str  # "G.711u", "G.711a", "AAC", "PCM"
    sample_rate: int
    pts_ms: int
    timestamp: datetime
    payload: bytes
    size_bytes: int


class InterleavedAudioDemuxer:
    """
    Demuxes and synchronizes interleaved audio packets found in proprietary CCTV streams.
    """

    AUDIO_TYPES = {
        0xF0: "G.711u",  # Dahua standard audio
        0xF1: "G.711a",  # Dahua A-law
        0xF2: "AAC",     # Dahua AAC
        0x03: "G.711u",  # Hikvision standard audio
    }

    def __init__(self):
        self.extracted_packets: List[AudioPacket] = []

    def parse_dhav_audio(self, data: bytes, offset: int) -> Optional[AudioPacket]:
        """
        Parses DHAV audio packet (24 bytes header + audio payload).
        """
        if offset + 24 > len(data):
            return None
        if data[offset:offset + 4] != b"DHAV":
            return None

        ch = data[offset + 4] + 1
        frame_type = data[offset + 5]

        # Audio types: 0xF0, 0xF1, 0xF2
        if frame_type not in (0xF0, 0xF1, 0xF2):
            return None

        codec = self.AUDIO_TYPES.get(frame_type, "G.711u")
        raw_ts = struct.unpack_from("<I", data, offset + 8)[0]
        payload_len = struct.unpack_from("<I", data, offset + 12)[0]
        pts_ms = struct.unpack_from("<I", data, offset + 16)[0]

        if payload_len > 65536:
            payload_len = 1024

        payload = data[offset + 24: offset + 24 + payload_len]

        return AudioPacket(
            channel_number=ch,
            codec=codec,
            sample_rate=8000,
            pts_ms=pts_ms,
            timestamp=datetime.fromtimestamp(raw_ts, tz=timezone.utc) if 946684800 <= raw_ts <= 2367000000 else datetime.now(timezone.utc),
            payload=payload,
            size_bytes=len(payload),
        )

    def parse_hkvs_audio(self, data: bytes, offset: int) -> Optional[AudioPacket]:
        """
        Parses HKVS audio packet.
        """
        if offset + 24 > len(data):
            return None
        if data[offset:offset + 4] != b"HKVS":
            return None

        ch = data[offset + 4] + 1
        frame_type = data[offset + 5]

        if frame_type != 0x03:  # HKVS Audio
            return None

        raw_ts = struct.unpack_from("<I", data, offset + 8)[0]
        payload_len = struct.unpack_from("<I", data, offset + 12)[0]
        if payload_len > 65536:
            payload_len = 1024

        payload = data[offset + 24: offset + 24 + payload_len]

        return AudioPacket(
            channel_number=ch,
            codec="G.711u",
            sample_rate=8000,
            pts_ms=0,
            timestamp=datetime.fromtimestamp(raw_ts, tz=timezone.utc) if 946684800 <= raw_ts <= 2367000000 else datetime.now(timezone.utc),
            payload=payload,
            size_bytes=len(payload),
        )
