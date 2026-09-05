#!/usr/bin/env python3
"""
Synthetic Forensic Evidence Generator for DVR/NVR Forensic Tool.

Generates reproducible raw forensic disk images (.raw / .dd) with genuine
vendor signatures, superblock allocation tables, multi-channel streams,
and unallocated/deleted frames across:
1. Dahua Technology (DHFS v4.1 / DHAV)
2. Hikvision Digital (HIKFS / HKVS)
3. CP Plus OEM (CPPL / CP-DHFS)
4. Uniview / Hanwha (UNVFS / UNVS)
5. Generic Unallocated NAL Bitstreams (H.264 / H.265 HEVC)
"""

import struct
import os
import shutil
from pathlib import Path
from datetime import datetime, timezone, timedelta

OUTPUT_DIR = Path(__file__).resolve().parent


def encode_dahua_timestamp(dt: datetime) -> int:
    """Encodes datetime into Dahua 32-bit packed timestamp."""
    year_offset = max(0, dt.year - 2000) & 0x3F
    month = dt.month & 0x0F
    day = dt.day & 0x1F
    hour = dt.hour & 0x1F
    minute = dt.minute & 0x3F
    second = dt.second & 0x3F
    return (year_offset << 26) | (month << 22) | (day << 17) | (hour << 12) | (minute << 6) | second


def generate_dahua_sample(target_path: Path):
    """Generates a synthetic Dahua DHFS disk image with 4 channels, active DHAV streams, and 0xFE deleted sectors."""
    with open(target_path, "wb") as f:
        # Sector 0: DHFS Superblock (512 bytes)
        superblock = bytearray(512)
        superblock[0:4] = b"DHFS"
        struct.pack_into("<I", superblock, 4, 0x00040001)  # Version 4.1
        struct.pack_into("<I", superblock, 8, 512)         # Sector size
        struct.pack_into("<I", superblock, 12, 4096)       # Cluster size
        struct.pack_into("<I", superblock, 16, 4)          # 4 Channels
        f.write(superblock)

        base_time = datetime(2026, 9, 5, 10, 0, 0, tzinfo=timezone.utc)

        # Write 32 Active DHAV frames across 4 channels (CH 0-3)
        for i in range(32):
            ch = i % 4
            frame_dt = base_time + timedelta(seconds=i * 2)
            ts_packed = encode_dahua_timestamp(frame_dt)
            is_keyframe = (i % 4 == 0)

            frame = bytearray(512)
            frame[0:4] = b"DHAV"
            frame[4] = 0xFD if is_keyframe else 0xFC  # 0xFD = I-frame, 0xFC = P-frame
            frame[5] = ch
            struct.pack_into("<H", frame, 6, i)
            struct.pack_into("<I", frame, 8, 496)
            struct.pack_into("<I", frame, 12, ts_packed)

            # Standard H.264 Annex-B Payload
            frame[16:20] = b"\x00\x00\x00\x01"
            frame[20] = 0x67 if is_keyframe else 0x41
            frame[21:512] = (b"\xAA\x55" * 245)[:491]
            f.write(frame)

        # Write 8 Deleted DHAV frames (0xFE marker)
        for i in range(8):
            frame_dt = base_time - timedelta(hours=3, seconds=i * 10)
            ts_packed = encode_dahua_timestamp(frame_dt)

            del_frame = bytearray(512)
            del_frame[0:4] = b"DHAV"
            del_frame[4] = 0xFE                       # Carve Marker: Deleted Frame
            del_frame[5] = i % 2                      # Channels 0 and 1
            struct.pack_into("<H", del_frame, 6, 800 + i)
            struct.pack_into("<I", del_frame, 8, 496)
            struct.pack_into("<I", del_frame, 12, ts_packed)
            del_frame[16:20] = b"\x00\x00\x00\x01"
            del_frame[20] = 0x65                      # Deleted IDR I-frame
            del_frame[21:512] = (b"\xCC\x33" * 245)[:491]
            f.write(del_frame)

    print(f"✓ Generated Dahua DHFS Image: {target_path.name} ({target_path.stat().st_size:,} bytes)")


def generate_hikvision_sample(target_path: Path):
    """Generates a synthetic Hikvision HIKFS disk image with active HKVS packets and 0xFF deleted packets."""
    with open(target_path, "wb") as f:
        # Sector 0: HIKFS Superblock (512 bytes)
        superblock = bytearray(512)
        superblock[0:4] = b"HIKF"
        struct.pack_into("<I", superblock, 4, 0x00020000)  # Version 2.0
        struct.pack_into("<I", superblock, 8, 512)         # Sector size
        struct.pack_into("<I", superblock, 12, 4096)       # Block size
        struct.pack_into("<I", superblock, 16, 4)          # 4 Channels
        f.write(superblock)

        base_time = datetime(2026, 9, 5, 12, 0, 0, tzinfo=timezone.utc)

        # Write 24 Active HKVS packets across 4 channels
        for i in range(24):
            ch = i % 4
            frame_dt = base_time + timedelta(seconds=i * 2)
            epoch = int(frame_dt.timestamp())
            is_keyframe = (i % 3 == 0)

            packet = bytearray(512)
            packet[0:4] = b"HKVS"
            packet[4] = ch
            packet[5] = 0x00  # Active flag
            struct.pack_into("<H", packet, 6, i)
            struct.pack_into("<I", packet, 8, 496)
            struct.pack_into("<I", packet, 12, epoch)
            packet[16:20] = b"\x00\x00\x00\x01"
            packet[20] = 0x67 if is_keyframe else 0x41
            packet[21:512] = (b"\x11\xEE" * 245)[:491]
            f.write(packet)

        # Write 8 Deleted HKVS packets (0xFF deleted flag)
        for i in range(8):
            frame_dt = base_time - timedelta(days=1, seconds=i * 15)
            epoch = int(frame_dt.timestamp())

            del_packet = bytearray(512)
            del_packet[0:4] = b"HKVS"
            del_packet[4] = i % 2
            del_packet[5] = 0xFF  # Deleted flag
            struct.pack_into("<H", del_packet, 6, 900 + i)
            struct.pack_into("<I", del_packet, 8, 496)
            struct.pack_into("<I", del_packet, 12, epoch)
            del_packet[16:20] = b"\x00\x00\x00\x01"
            del_packet[20] = 0x65  # Deleted IDR slice
            del_packet[21:512] = (b"\x88\x77" * 245)[:491]
            f.write(del_packet)

    print(f"✓ Generated Hikvision HIKFS Image: {target_path.name} ({target_path.stat().st_size:,} bytes)")


def generate_cpplus_sample(target_path: Path):
    """Generates a synthetic CP Plus OEM disk image with CPPL/DHFS superblock and 8 channels."""
    with open(target_path, "wb") as f:
        # Sector 0: CP Plus Superblock (512 bytes)
        superblock = bytearray(512)
        superblock[0:4] = b"CPPL"
        struct.pack_into("<I", superblock, 4, 0x00020000)
        struct.pack_into("<I", superblock, 8, 512)
        struct.pack_into("<I", superblock, 12, 4096)
        struct.pack_into("<I", superblock, 16, 8)          # 8 Channels
        f.write(superblock)

        base_time = datetime(2026, 9, 5, 14, 0, 0, tzinfo=timezone.utc)

        # Write 20 Active DHAV frames across 8 channels
        for i in range(20):
            ch = i % 8
            frame_dt = base_time + timedelta(seconds=i * 3)
            ts_packed = encode_dahua_timestamp(frame_dt)
            is_keyframe = (i % 4 == 0)

            frame = bytearray(512)
            frame[0:4] = b"DHAV"
            frame[4] = 0xFD if is_keyframe else 0xFC
            frame[5] = ch
            struct.pack_into("<H", frame, 6, i)
            struct.pack_into("<I", frame, 8, 496)
            struct.pack_into("<I", frame, 12, ts_packed)
            frame[16:20] = b"\x00\x00\x00\x01"
            frame[20] = 0x67 if is_keyframe else 0x41
            f.write(frame)

        # Write 6 Deleted DHAV frames
        for i in range(6):
            frame_dt = base_time - timedelta(hours=5, seconds=i * 20)
            ts_packed = encode_dahua_timestamp(frame_dt)

            del_frame = bytearray(512)
            del_frame[0:4] = b"DHAV"
            del_frame[4] = 0xFE
            del_frame[5] = i % 4
            struct.pack_into("<H", del_frame, 6, 700 + i)
            struct.pack_into("<I", del_frame, 8, 496)
            struct.pack_into("<I", del_frame, 12, ts_packed)
            del_frame[16:20] = b"\x00\x00\x00\x01"
            del_frame[20] = 0x65
            f.write(del_frame)

    print(f"✓ Generated CP Plus CP-DHFS Image: {target_path.name} ({target_path.stat().st_size:,} bytes)")


def generate_uniview_sample(target_path: Path):
    """Generates a synthetic Uniview / Hanwha disk image with UNVF superblock and UNVS stream packets."""
    with open(target_path, "wb") as f:
        # Sector 0: UNVF Superblock (512 bytes)
        superblock = bytearray(512)
        superblock[0:4] = b"UNVF"
        struct.pack_into("<I", superblock, 4, 0x00020000)
        struct.pack_into("<I", superblock, 8, 512)
        struct.pack_into("<I", superblock, 12, 4096)
        struct.pack_into("<I", superblock, 16, 4)          # 4 Channels
        f.write(superblock)

        base_time = datetime(2026, 9, 5, 16, 0, 0, tzinfo=timezone.utc)

        # Write 20 Active UNVS stream packets
        for i in range(20):
            ch = i % 4
            frame_dt = base_time + timedelta(seconds=i * 2)
            epoch = int(frame_dt.timestamp())
            is_keyframe = (i % 4 == 0)

            packet = bytearray(512)
            packet[0:4] = b"UNVS"
            packet[4] = 0x01 if is_keyframe else 0x02
            packet[5] = ch
            struct.pack_into("<H", packet, 6, i)
            struct.pack_into("<I", packet, 8, 496)
            struct.pack_into("<I", packet, 12, epoch)
            packet[16:20] = b"\x00\x00\x00\x01"
            packet[20] = 0x67 if is_keyframe else 0x41
            f.write(packet)

        # Write 6 Deleted UNVS packets (0xFE marker)
        for i in range(6):
            frame_dt = base_time - timedelta(days=2, seconds=i * 30)
            epoch = int(frame_dt.timestamp())

            del_packet = bytearray(512)
            del_packet[0:4] = b"UNVS"
            del_packet[4] = 0xFE
            del_packet[5] = i % 2
            struct.pack_into("<H", del_packet, 6, 600 + i)
            struct.pack_into("<I", del_packet, 8, 496)
            struct.pack_into("<I", del_packet, 12, epoch)
            del_packet[16:20] = b"\x00\x00\x00\x01"
            del_packet[20] = 0x65
            f.write(del_packet)

    print(f"✓ Generated Uniview UNVFS Image: {target_path.name} ({target_path.stat().st_size:,} bytes)")


def generate_raw_carve_sample(target_path: Path):
    """Generates a raw unpartitioned disk image with embedded deleted H.264 & H.265 NAL streams."""
    with open(target_path, "wb") as f:
        # 16KB unallocated sector padding
        f.write(b"\x00" * 16384)

        # Stream 1: H.264 Incident Footage (SPS + PPS + IDR + P-Frames)
        stream1 = bytearray()
        stream1.extend(b"\x00\x00\x00\x01\x67\x42\x00\x1f\x95\xa0\x50\x05\xba\x10")  # SPS
        stream1.extend(b"\x00\x00\x00\x01\x68\xce\x3c\x80")                          # PPS
        stream1.extend(b"\x00\x00\x00\x01\x65" + b"\xAB" * 6144)                    # IDR Keyframe 1 (>4KB)
        stream1.extend(b"\x00\x00\x00\x01\x41" + b"\xCD" * 2048)                    # Motion P-Frame 1
        f.write(stream1)

        # 16KB unallocated slack space
        f.write(b"\x00" * 16384)

        # Stream 2: H.264 Secondary Camera Clip
        stream2 = bytearray()
        stream2.extend(b"\x00\x00\x00\x01\x67\x64\x00\x28\xac\xd9\x40\x78\x02\x27")  # SPS
        stream2.extend(b"\x00\x00\x00\x01\x68\xee\x3c\x80")                          # PPS
        stream2.extend(b"\x00\x00\x00\x01\x65" + b"\xEF" * 6144)                    # IDR Keyframe 2
        stream2.extend(b"\x00\x00\x00\x01\x41" + b"\x55" * 2048)                    # Motion P-Frame 2
        f.write(stream2)

        # 16KB unallocated slack space
        f.write(b"\x00" * 16384)

        # Stream 3: H.265 / HEVC High-Resolution Surveillance Stream (VPS + SPS + PPS + IDR)
        stream3 = bytearray()
        stream3.extend(b"\x00\x00\x00\x01\x40\x01\x0c\x01\xff\xff\x01\x60")          # HEVC VPS
        stream3.extend(b"\x00\x00\x00\x01\x42\x01\x01\x01\x60\x00\x00\x03")          # HEVC SPS
        stream3.extend(b"\x00\x00\x00\x01\x44\x01\xc0\xf1\x80")                      # HEVC PPS
        stream3.extend(b"\x00\x00\x00\x01\x26\x01" + b"\x99" * 4096)                 # HEVC IDR Keyframe
        f.write(stream3)

        # 4KB trailing zeroes
        f.write(b"\x00" * 4096)

    print(f"✓ Generated Raw Bitstream Carve Dump: {target_path.name} ({target_path.stat().st_size:,} bytes)")


def clean_and_generate_all():
    """Removes old sample files and generates the fresh test suite."""
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    # Clean existing .raw files
    for old_file in OUTPUT_DIR.glob("*.raw"):
        try:
            old_file.unlink()
            print(f"Removed old sample: {old_file.name}")
        except Exception as e:
            print(f"Notice cleaning {old_file.name}: {e}")

    generate_dahua_sample(OUTPUT_DIR / "sample_dahua_dhfs.raw")
    generate_hikvision_sample(OUTPUT_DIR / "sample_hikvision_hikfs.raw")
    generate_cpplus_sample(OUTPUT_DIR / "sample_cpplus_cpdhfs.raw")
    generate_uniview_sample(OUTPUT_DIR / "sample_uniview_unvfs.raw")
    generate_raw_carve_sample(OUTPUT_DIR / "sample_raw_carve.raw")
    print("\n✅ All 5 forensic test images generated successfully in sample_evidence/")


if __name__ == "__main__":
    clean_and_generate_all()
