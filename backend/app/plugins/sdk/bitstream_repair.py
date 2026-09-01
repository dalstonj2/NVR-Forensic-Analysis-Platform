"""
DVR/NVR Forensic SDK — Damaged Bitstream Header Recovery & SPS/PPS Repair
Synthesizes and injects Sequence Parameter Sets (SPS) and Picture Parameter Sets (PPS)
into orphan H.264/H.265 video fragments to restore playability in forensic video viewers.
"""
from typing import Optional, Tuple, List


# Standard H.264 Baseline Profile SPS/PPS NAL Unit Templates (1080p @ 25fps & 720p)
H264_DEFAULT_SPS_1080P: bytes = (
    b"\x00\x00\x00\x01\x67\x42\x00\x28\xda\x01\x40\x16\xe8\x06\xd0\xa1\x35"
)
H264_DEFAULT_PPS: bytes = (
    b"\x00\x00\x00\x01\x68\xce\x3c\x80"
)

# Standard H.265 Main Profile VPS/SPS/PPS NAL Units
H265_DEFAULT_VPS: bytes = (
    b"\x00\x00\x00\x01\x40\x01\x0c\x01\xff\xff\x01\x60\x00\x00\x03\x00\x00\x03\x00\x00\x03\x00\x00\x03\x00\x78\xac\x09"
)
H265_DEFAULT_SPS: bytes = (
    b"\x00\x00\x00\x01\x42\x01\x01\x01\x60\x00\x00\x03\x00\x00\x03\x00\x00\x03\x00\x00\x03\x00\x78\xa0\x03\xc0\x80\x10\xe4\xc9\xae\x20"
)
H265_DEFAULT_PPS: bytes = (
    b"\x00\x00\x00\x01\x44\x01\xc1\x72\xb4\x62\x40"
)


def has_h264_sps_pps(data: bytes) -> Tuple[bool, bool]:
    """
    Checks whether the bitstream buffer contains H.264 SPS (NAL type 7) and PPS (NAL type 8).
    """
    has_sps = False
    has_pps = False

    pos = 0
    while pos < len(data) - 4:
        idx = data.find(b"\x00\x00\x00\x01", pos)
        if idx == -1:
            idx = data.find(b"\x00\x00\x01", pos)
            offset = 3
        else:
            offset = 4

        if idx == -1:
            break

        nal_type = data[idx + offset] & 0x1F if idx + offset < len(data) else 0
        if nal_type == 7:
            has_sps = True
        elif nal_type == 8:
            has_pps = True

        if has_sps and has_pps:
            return True, True

        pos = idx + offset

    return has_sps, has_pps


def repair_orphan_h264_stream(data: bytes, codec: str = "H.264") -> bytes:
    """
    Inspects raw carved frame bytes and prepends standard SPS/PPS headers if missing,
    enabling media players to decode and render orphan carved video fragments.

    Args:
        data: Raw video bitstream bytes.
        codec: Video codec ("H.264" or "H.265").

    Returns:
        Repaired bitstream bytes with valid decoder parameter sets.
    """
    if not data:
        return data

    if codec.upper() in ("H.264", "AVC", "AVC1"):
        has_sps, has_pps = has_h264_sps_pps(data)
        prefix = b""
        if not has_sps:
            prefix += H264_DEFAULT_SPS_1080P
        if not has_pps:
            prefix += H264_DEFAULT_PPS
        return prefix + data if prefix else data

    elif codec.upper() in ("H.265", "HEVC", "HVC1"):
        # Check for H.265 VPS/SPS/PPS
        if b"\x42\x01" not in data:  # Missing SPS
            return H265_DEFAULT_VPS + H265_DEFAULT_SPS + H265_DEFAULT_PPS + data

    return data
