#!/usr/bin/env python3
"""
Synthetic Forensic Sample Generator for DVR/NVR Forensic Tool.

Generates reproducible raw disk images and binary surveillance dumps with
genuine vendor headers, superblocks, video packets, and deleted frames.
"""

import struct
import os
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
    """Generates a synthetic Dahua DHFS disk image with active and deleted DHAV frames."""
    with open(target_path, "wb") as f:
        # Sector 0: DHFS Superblock
        superblock = bytearray(512)
        superblock[0:4] = b"DHFS"
        struct.pack_into("<I", superblock, 4, 0x00040001)  # Version 4.1
        struct.pack_into("<I", superblock, 8, 512)         # Sector size
        struct.pack_into("<I", superblock, 12, 4096)       # Cluster size
        struct.pack_into("<I", superblock, 16, 8)          # 8 Channels
        f.write(superblock)

        base_time = datetime(2026, 8, 20, 10, 0, 0, tzinfo=timezone.utc)

        # Write 20 Active DHAV frames (alternating Channel 1 and Channel 2)
        for i in range(20):
            ch = 0 if i % 2 == 0 else 1  # 0-indexed in DHAV header
            frame_dt = base_time + timedelta(seconds=i)
            ts_packed = encode_dahua_timestamp(frame_dt)
            
            frame = bytearray(512)
            frame[0:4] = b"DHAV"
            frame[4] = 0xFD if i % 5 == 0 else 0xFC  # 0xFD = I-frame, 0xFC = P-frame
            frame[5] = ch
            struct.pack_into("<H", frame, 6, i)       # Seq number
            struct.pack_into("<I", frame, 8, 496)     # Frame payload length
            struct.pack_into("<I", frame, 12, ts_packed)
            
            # Dummy H.264 payload
            frame[16:20] = b"\x00\x00\x00\x01"
            frame[20] = 0x67 if i % 5 == 0 else 0x61
            f.write(frame)

        # Write 5 Deleted / Unallocated DHAV frames
        for i in range(5):
            frame_dt = base_time - timedelta(hours=2, seconds=i)
            ts_packed = encode_dahua_timestamp(frame_dt)
            
            del_frame = bytearray(512)
            del_frame[0:4] = b"DHAV"
            del_frame[4] = 0xFE                       # Marked as deleted
            del_frame[5] = 0                          # Ch 1
            struct.pack_into("<H", del_frame, 6, 999 + i)
            struct.pack_into("<I", del_frame, 8, 496)
            struct.pack_into("<I", del_frame, 12, ts_packed)
            del_frame[16:20] = b"\x00\x00\x00\x01"
            del_frame[20] = 0x65                      # Deleted IDR I-frame
            f.write(del_frame)

    print(f"Generated Dahua synthetic evidence: {target_path} ({target_path.stat().st_size} bytes)")


def generate_hikvision_sample(target_path: Path):
    """Generates a synthetic Hikvision HIKFS disk image with active and deleted HKVS packets."""
    with open(target_path, "wb") as f:
        # Sector 0: HIKFS Superblock
        superblock = bytearray(512)
        superblock[0:4] = b"HIKF"
        struct.pack_into("<I", superblock, 4, 0x00010000)  # Version
        struct.pack_into("<I", superblock, 8, 512)         # Sector size
        struct.pack_into("<I", superblock, 12, 4096)       # Block size
        struct.pack_into("<I", superblock, 16, 4)          # 4 Channels
        f.write(superblock)

        base_time = datetime(2026, 8, 20, 14, 30, 0, tzinfo=timezone.utc)

        # Write 15 Active HKVS packets
        for i in range(15):
            ch = 0 if i % 2 == 0 else 1
            frame_dt = base_time + timedelta(seconds=i * 2)
            epoch = int(frame_dt.timestamp())

            packet = bytearray(512)
            packet[0:4] = b"HKVS"
            packet[4] = ch
            packet[5] = 0x00  # Active flag
            struct.pack_into("<H", packet, 6, 0)
            struct.pack_into("<I", packet, 8, 496)
            struct.pack_into("<I", packet, 12, epoch)
            packet[16:20] = b"\x00\x00\x00\x01"
            packet[20] = 0x67 if i % 4 == 0 else 0x41
            f.write(packet)

        # Write 5 Deleted HKVS packets
        for i in range(5):
            frame_dt = base_time - timedelta(days=1, seconds=i * 5)
            epoch = int(frame_dt.timestamp())

            del_packet = bytearray(512)
            del_packet[0:4] = b"HKVS"
            del_packet[4] = 0
            del_packet[5] = 0xFF  # Deleted flag
            struct.pack_into("<H", del_packet, 6, 0)
            struct.pack_into("<I", del_packet, 8, 496)
            struct.pack_into("<I", del_packet, 12, epoch)
            del_packet[16:20] = b"\x00\x00\x00\x01"
            del_packet[20] = 0x65  # IDR keyframe
            f.write(del_packet)

    print(f"Generated Hikvision synthetic evidence: {target_path} ({target_path.stat().st_size} bytes)")


def generate_raw_carve_sample(target_path: Path):
    """Generates a raw unpartitioned disk image with embedded deleted H.264 NAL streams."""
    with open(target_path, "wb") as f:
        # 16KB of zeroes / unallocated space
        f.write(b"\x00" * 16384)

        # Embed H.264 Stream 1 (SPS + PPS + IDR)
        stream1 = bytearray()
        stream1.extend(b"\x00\x00\x00\x01\x67\x42\x00\x1f")  # SPS
        stream1.extend(b"\x00\x00\x00\x01\x68\xce\x3c\x80")  # PPS
        stream1.extend(b"\x00\x00\x00\x01\x65" + b"\xAB" * 2048)  # IDR Frame 1
        stream1.extend(b"\x00\x00\x00\x01\x41" + b"\xCD" * 1024)  # P Frame
        f.write(stream1)

        # 8KB of unallocated space
        f.write(b"\x00" * 8192)

        # Embed H.264 Stream 2 (Second video fragment)
        stream2 = bytearray()
        stream2.extend(b"\x00\x00\x00\x01\x67\x64\x00\x28")  # SPS
        stream2.extend(b"\x00\x00\x00\x01\x68\xee\x3c\x80")  # PPS
        stream2.extend(b"\x00\x00\x00\x01\x65" + b"\xEF" * 4096)  # IDR Frame 2
        f.write(stream2)

        f.write(b"\x00" * 4096)

    print(f"Generated Raw Carve synthetic evidence: {target_path} ({target_path.stat().st_size} bytes)")


def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    generate_dahua_sample(OUTPUT_DIR / "sample_dahua_dhfs.raw")
    generate_hikvision_sample(OUTPUT_DIR / "sample_hikvision_hikfs.raw")
    generate_raw_carve_sample(OUTPUT_DIR / "sample_raw_carve.raw")
    print("All synthetic forensic samples generated successfully.")


if __name__ == "__main__":
    main()
