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
        sample = stream.read(min(262144, file_size))  # Scan first 256KB
        if not sample:
            return DetectionResult(
                detected=True,
                vendor_name="Generic Raw Bitstream",
                filesystem_type="Raw Disk Image",
                confidence_score=50,
                matched_signature="RAW_STREAM",
                total_channels_detected=1,
            )

        # 1. MP4 / MOV Container detection
        if b"ftyp" in sample[:64] or b"moov" in sample[:256]:
            brand = "MP4"
            if b"qt  " in sample[:64]:
                brand = "QuickTime MOV"
            elif b"mp4" in sample[:64]:
                brand = "ISO MP4"
            return DetectionResult(
                detected=True,
                vendor_name=f"Standard {brand} Video",
                filesystem_type=f"{brand} Container",
                confidence_score=92,
                matched_signature="ftyp",
                total_channels_detected=1,
                details={"container": brand, "format": "ISO_BMFF"}
            )

        # 2. AVI / RIFF Container detection
        if sample.startswith(b"RIFF") and b"AVI " in sample[8:16]:
            return DetectionResult(
                detected=True,
                vendor_name="Audio Video Interleave (AVI)",
                filesystem_type="AVI Container",
                confidence_score=95,
                matched_signature="RIFF_AVI",
                total_channels_detected=1,
                details={"container": "AVI"}
            )

        # 3. Matroska / MKV / WebM
        if sample.startswith(b"\x1A\x45\xDF\xA3"):
            return DetectionResult(
                detected=True,
                vendor_name="Matroska Video (MKV)",
                filesystem_type="EBML / MKV Container",
                confidence_score=95,
                matched_signature="0x1A45DFA3 (EBML)",
                total_channels_detected=1,
                details={"container": "MKV"}
            )

        # 4. MPEG-TS (188-byte packets)
        if sample.startswith(b"\x47") and (len(sample) < 189 or sample[188:189] == b"\x47"):
            return DetectionResult(
                detected=True,
                vendor_name="MPEG Transport Stream (TS)",
                filesystem_type="MPEG-2 TS",
                confidence_score=90,
                matched_signature="0x47 (TS Sync)",
                total_channels_detected=1,
                details={"packet_size": 188}
            )

        # 5. MPEG-PS / VOB (0x000001BA / 0x000001B3)
        if sample.startswith(b"\x00\x00\x01\xBA") or sample.startswith(b"\x00\x00\x01\xB3"):
            return DetectionResult(
                detected=True,
                vendor_name="MPEG Program Stream (PS/VOB)",
                filesystem_type="MPEG-PS",
                confidence_score=90,
                matched_signature="0x000001BA (MPEG-PS)",
                total_channels_detected=1,
            )

        # 6. Flash Video (FLV)
        if sample.startswith(b"FLV\x01"):
            return DetectionResult(
                detected=True,
                vendor_name="Flash Video (FLV)",
                filesystem_type="FLV Stream",
                confidence_score=95,
                matched_signature="FLV01",
                total_channels_detected=1,
            )

        # 7. ASF / WMV
        if sample.startswith(b"\x30\x26\xB2\x75\x8E\x66\xCF\x11"):
            return DetectionResult(
                detected=True,
                vendor_name="Advanced Systems Format (ASF/WMV)",
                filesystem_type="ASF",
                confidence_score=95,
                matched_signature="ASF_GUID",
                total_channels_detected=1,
            )

        # 8. Expert Witness Format (E01 / EWF)
        if sample.startswith(b"EVF\t\r\n\xff\x00") or sample.startswith(b"LVF\t\r\n\xff\x00"):
            return DetectionResult(
                detected=True,
                vendor_name="Expert Witness Compression (E01)",
                filesystem_type="EWF Forensic Image",
                confidence_score=98,
                matched_signature="EVF09",
                total_channels_detected=1,
            )

        # 9. Scan for H.264 / H.265 NAL Units (SPS, PPS, IDR)
        pos = 0
        h264_sps = False
        h265_vps = False
        while pos < len(sample) - 6:
            # 4-byte prefix
            if sample[pos:pos + 4] == self.H264_PREFIX_4:
                nal_byte = sample[pos + 4]
                nal_type = nal_byte & 0x1F
                hevc_type = (nal_byte >> 1) & 0x3F
                if nal_type in (7, 8, 5):  # H.264 SPS/PPS/IDR
                    h264_sps = True
                    break
                if hevc_type in (32, 33, 34, 19, 20):  # H.265 VPS/SPS/PPS/IDR
                    h265_vps = True
                    break
                pos += 4
            # 3-byte prefix
            elif sample[pos:pos + 3] == self.H264_PREFIX_3:
                nal_byte = sample[pos + 3]
                nal_type = nal_byte & 0x1F
                if nal_type in (7, 8, 5):
                    h264_sps = True
                    break
                pos += 3
            else:
                pos += 1

        if h264_sps:
            return DetectionResult(
                detected=True,
                vendor_name="Generic H.264/AVC Raw Bitstream",
                filesystem_type="Raw Video Stream (H.264)",
                confidence_score=85,
                matched_signature="0x00000001 (NAL SPS/IDR)",
                total_channels_detected=1,
                details={"codec": "H.264", "has_sps_header": True}
            )

        if h265_vps:
            return DetectionResult(
                detected=True,
                vendor_name="Generic H.265/HEVC Raw Bitstream",
                filesystem_type="Raw Video Stream (H.265/HEVC)",
                confidence_score=85,
                matched_signature="0x00000001 (HEVC VPS/SPS)",
                total_channels_detected=1,
                details={"codec": "H.265", "has_vps_header": True}
            )

        # 10. MBR Partition Table
        if len(sample) >= 512 and sample[510:512] == b"\x55\xAA":
            return DetectionResult(
                detected=True,
                vendor_name="Master Boot Record (MBR) Surveillance Disk",
                filesystem_type="Partitioned Disk Image",
                confidence_score=80,
                matched_signature="0x55AA (MBR)",
                total_channels_detected=1,
                details={"partition_scheme": "MBR"}
            )

        # 11. GPT Partition Table
        if len(sample) >= 1024 and b"EFI PART" in sample[512:1024]:
            return DetectionResult(
                detected=True,
                vendor_name="GUID Partition Table (GPT) Surveillance Disk",
                filesystem_type="GPT Disk Image",
                confidence_score=85,
                matched_signature="EFI PART (GPT)",
                total_channels_detected=1,
                details={"partition_scheme": "GPT"}
            )

        # 12. Fallback Raw Physical Sectors
        return DetectionResult(
            detected=True,
            vendor_name="Generic Embedded DVR / Physical Image",
            filesystem_type="Raw Sector Bitstream",
            confidence_score=65,
            matched_signature="RAW_SECTORS",
            total_channels_detected=1,
            details={"carver_available": True}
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
