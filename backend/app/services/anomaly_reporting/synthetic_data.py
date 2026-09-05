"""Realistic synthetic forensic examples for RAG or future fine-tuning prototypes."""

from __future__ import annotations

from typing import Any, Dict, List


def synthetic_forensic_cases() -> List[Dict[str, Any]]:
    """Return parser-aligned synthetic cases for local LLM/RAG development."""
    return [
        {
            "case_id": "CASE-TRAIN-2026-014",
            "evidence_id": "EVD-HIK-001",
            "examiner": "Training Examiner A",
            "source": "Synthetic Hikvision 4-channel DVR disk image",
            "data_notice": "Synthetic training record generated from project parser fields; not real case evidence.",
            "file": {
                "exists": True,
                "filename": "sample_hikvision_hikfs.raw",
                "file_path": "sample_evidence/sample_hikvision_hikfs.raw",
                "size_bytes": 536870912,
                "read_only": True,
                "sector_size": 512,
            },
            "integrity": {
                "expected_sha256": "f2c7a9c4e7018d6b7d11c612c39416f925c8b8cf7bd041452abe2016e8f93a70",
                "current_sha256": "9a1594f6c5e842c1b5e2d8376d541d3e41b20f67b2345fd0c19ad0f2b143a221",
                "md5": "8d99ef1db2a53bf4c29fca1d6f3fb931",
                "integrity_verified": False,
                "verification_time": "2026-08-30T10:42:18Z",
            },
            "manifest": {
                "exists": True,
                "verified": False,
                "manifest_path": "data/exports/EVD-HIK-001.manifest.json",
                "status": "PRESERVED",
                "acquired_at": "2026-08-30T09:12:44Z",
            },
            "parser": {
                "vendor": "Hikvision (HIKFS/IFS)",
                "filesystem": "HIKFS",
                "confidence_score": 95,
                "matched_signature": "HIKF",
                "total_channels_detected": 4,
                "details": {
                    "has_hikf_superblock": True,
                    "has_ifs_superblock": False,
                    "hkvs_packet_count": 34,
                    "channel_numbers": [1, 2, 3, 4],
                },
            },
            "custody_chain": [
                {
                    "sequence": 1,
                    "action": "ACQUIRED",
                    "actor": "Training Examiner A",
                    "timestamp": "2026-08-30T09:12:44Z",
                    "record_hash": "7d9c6d45b3a3a66d6b872ce95cc7d78e5684f2d0c821d33bfe74d4ecabaef640",
                },
                {
                    "sequence": 2,
                    "action": "HASHED",
                    "actor": "Training Examiner A",
                    "timestamp": "2026-08-30T09:18:03Z",
                    "previous_log_hash": "7d9c6d45b3a3a66d6b872ce95cc7d78e5684f2d0c821d33bfe74d4ecabaef640",
                    "record_hash": "2e94a1cb7b506a6ed52ee8c219c0d62ee67ce67bfd5c3a90d44e1b64a8d3bb50",
                },
                {
                    "sequence": 3,
                    "action": "PRESERVED",
                    "actor": "Evidence Custodian",
                    "timestamp": "2026-08-30T09:22:31Z",
                    "previous_log_hash": "2e94a1cb7b506a6ed52ee8c219c0d62ee67ce67bfd5c3a90d44e1b64a8d3bb50",
                    "record_hash": "b74f1af0b2f8ddf42b3e59a0ec79f9ccde7836266a66fd6b7c2cf65aafbd31f8",
                },
            ],
            "recordings": [
                {
                    "channel": 1,
                    "start_time": "2026-08-29T21:00:00Z",
                    "end_time": "2026-08-29T21:14:58Z",
                    "byte_offset": 1048576,
                    "sector_start": 2048,
                    "size_bytes": 157286400,
                    "codec": "H.264",
                    "carve_method": "HIKFS_INDEX_PARSER",
                    "is_deleted": False,
                },
                {
                    "channel": 1,
                    "start_time": "2026-08-29T21:28:14Z",
                    "end_time": "2026-08-29T21:41:02Z",
                    "byte_offset": 191889408,
                    "sector_start": 374784,
                    "size_bytes": 134217728,
                    "codec": "H.264",
                    "carve_method": "HIKFS_INDEX_PARSER",
                    "is_deleted": False,
                },
                {
                    "channel": 3,
                    "start_time": "2026-08-29T21:17:05Z",
                    "end_time": "2026-08-29T21:17:06Z",
                    "byte_offset": 352321536,
                    "sector_start": 688128,
                    "size_bytes": 4096,
                    "codec": "H.264",
                    "carve_method": "HIKFS_DELETED_CARVER",
                    "is_deleted": True,
                    "deletion_marker": "flags=0xFF",
                },
            ],
            "timeline": {
                "gaps": ["Channel 1 gap from 2026-08-29T21:14:58Z to 2026-08-29T21:28:14Z"],
                "overlaps": [],
            },
            "recovery": {
                "deleted_segments": 1,
                "failed_segments": [],
                "methods": ["HIKFS_DELETED_CARVER"],
            },
        },
        {
            "case_id": "CASE-TRAIN-2026-027",
            "evidence_id": "EVD-DHFS-002",
            "examiner": "Training Examiner B",
            "source": "Synthetic Dahua/CP Plus DVR export image",
            "data_notice": "Synthetic training record generated from project parser fields; not real case evidence.",
            "file": {
                "exists": True,
                "filename": "sample_dahua_dhfs.raw",
                "file_path": "sample_evidence/sample_dahua_dhfs.raw",
                "size_bytes": 1073741824,
                "read_only": True,
                "sector_size": 512,
            },
            "integrity": {
                "expected_sha256": "214f7f8257dc38f4d9c15f5fc74b9880e1242a3f54b71a74697fe640f923c5a9",
                "current_sha256": "214f7f8257dc38f4d9c15f5fc74b9880e1242a3f54b71a74697fe640f923c5a9",
                "md5": "f10d0bd84251a13f946c3ddfce1a0dd9",
                "integrity_verified": True,
                "verification_time": "2026-08-30T11:06:57Z",
            },
            "manifest": {
                "exists": True,
                "verified": True,
                "manifest_path": "data/exports/EVD-DHFS-002.manifest.json",
                "status": "PRESERVED",
                "acquired_at": "2026-08-30T10:51:12Z",
            },
            "parser": {
                "vendor": "Dahua/CP Plus (DHFS/DHAV)",
                "filesystem": "DHFS",
                "confidence_score": 95,
                "matched_signature": "DHFS",
                "total_channels_detected": 2,
                "details": {
                    "has_dhfs_superblock": True,
                    "dhav_frame_sample_count": 19,
                    "channel_numbers": [1, 2],
                    "timestamp_format": "Dahua packed 32-bit",
                },
            },
            "custody_chain": [
                {"sequence": 1, "action": "ACQUIRED", "actor": "Training Examiner B", "timestamp": "2026-08-30T10:51:12Z"},
                {"sequence": 2, "action": "HASHED", "actor": "Training Examiner B", "timestamp": "2026-08-30T10:58:31Z"},
                {"sequence": 4, "action": "CUSTOM_LAB_TRANSFER", "actor": "Lab Technician", "timestamp": "2026-08-30T11:15:19Z"},
            ],
            "recordings": [
                {
                    "channel": 2,
                    "start_time": "2026-08-29T18:30:02Z",
                    "end_time": "2026-08-29T18:45:02Z",
                    "byte_offset": 2097152,
                    "sector_start": 4096,
                    "size_bytes": 188743680,
                    "codec": "H.264",
                    "carve_method": "DHAV_STREAM_PARSER",
                    "is_deleted": False,
                },
                {
                    "channel": 2,
                    "start_time": "2026-08-29T18:44:59Z",
                    "end_time": "2026-08-29T18:52:10Z",
                    "byte_offset": 191889408,
                    "sector_start": 374784,
                    "size_bytes": 94371840,
                    "codec": "H.264",
                    "carve_method": "DHAV_STREAM_PARSER",
                    "is_deleted": False,
                },
                {
                    "channel": 1,
                    "start_time": "2026-08-29T19:05:14Z",
                    "end_time": "2026-08-29T19:05:15Z",
                    "byte_offset": 684720128,
                    "sector_start": 1337344,
                    "size_bytes": 8192,
                    "codec": "H.264",
                    "carve_method": "DHAV_SECTOR_CARVER",
                    "is_deleted": True,
                    "deletion_marker": "frame_type=0xFE",
                },
            ],
            "timeline": {
                "gaps": [],
                "overlaps": ["Channel 2 overlap from 2026-08-29T18:44:59Z to 2026-08-29T18:45:02Z"],
            },
            "recovery": {
                "deleted_segments": 1,
                "failed_segments": ["DHAV header found at sector 1337600 but declared frame length exceeded readable sector window"],
                "methods": ["DHAV_SECTOR_CARVER"],
            },
        },
        {
            "case_id": "CASE-TRAIN-2026-033",
            "evidence_id": "EVD-RAW-003",
            "examiner": "Training Examiner C",
            "source": "Synthetic unallocated raw H.264 sector dump",
            "data_notice": "Synthetic training record generated from project parser fields; not real case evidence.",
            "file": {
                "exists": True,
                "filename": "sample_raw_carve.raw",
                "file_path": "sample_evidence/sample_raw_carve.raw",
                "size_bytes": 268435456,
                "read_only": True,
                "sector_size": 512,
            },
            "integrity": {
                "expected_sha256": "",
                "current_sha256": "7e35e11f9e0c8f4c2db0c8d05c7d4ef38a9bb37ac45ec9022ef4d4f3bfb6ad91",
                "md5": "4a2f2a2fd8cf72db4f6ea20fbd1c3a76",
                "integrity_verified": False,
                "verification_time": "2026-08-30T12:40:05Z",
            },
            "manifest": {
                "exists": False,
                "verified": False,
                "manifest_path": None,
                "status": "INGESTED",
            },
            "parser": {
                "vendor": "Generic H.264/H.265 Raw Stream Carver",
                "filesystem": "Raw Video Stream",
                "confidence_score": 75,
                "matched_signature": "0x00000001 (NAL SPS)",
                "total_channels_detected": 1,
                "details": {"has_sps_header": True, "nal_types_seen": [7, 8, 5, 1]},
            },
            "custody_chain": [],
            "recordings": [
                {
                    "channel": 1,
                    "start_time": "2026-08-30T12:40:05Z",
                    "end_time": "2026-08-30T12:40:10Z",
                    "byte_offset": 65536,
                    "sector_start": 128,
                    "size_bytes": 262144,
                    "codec": "H.264",
                    "carve_method": "RAW_NAL_CARVER",
                    "is_deleted": True,
                    "matched_signature": "0x00000001",
                }
            ],
            "timeline": {"gaps": [], "overlaps": []},
            "recovery": {
                "deleted_segments": 1,
                "failed_segments": ["NAL SPS detected but no complete PPS/IDR group before buffer boundary"],
                "methods": ["RAW_NAL_CARVER"],
            },
        },
    ]


def synthetic_instruction_examples() -> List[Dict[str, str]]:
    """Return instruction-style examples for later reviewed fine-tuning data."""
    return [
        {
            "instruction": "Explain a SHA-256 mismatch in simple forensic language.",
            "input": (
                "Evidence EVD-HIK-001 has expected SHA-256 "
                "f2c7a9c4e7018d6b7d11c612c39416f925c8b8cf7bd041452abe2016e8f93a70, "
                "but current SHA-256 is 9a1594f6c5e842c1b5e2d8376d541d3e41b20f67b2345fd0c19ad0f2b143a221."
            ),
            "output": (
                "The evidence file no longer matches the fingerprint recorded during acquisition. "
                "This may mean the file was modified, corrupted, or the wrong copy was verified. "
                "The examiner should stop relying on this copy until the original source is rechecked."
            ),
        },
        {
            "instruction": "Summarize a custody sequence anomaly.",
            "input": "Evidence EVD-DHFS-002 has custody sequence numbers 1, 2, and 4.",
            "output": (
                "The custody history has a missing sequence number. This does not prove tampering by itself, "
                "but it means the audit trail is incomplete and must be reviewed before reporting."
            ),
        },
        {
            "instruction": "Explain why a parser confidence score needs manual review.",
            "input": "A raw H.264 sector dump was detected with confidence 75 using signature 0x00000001 (NAL SPS).",
            "output": (
                "The parser found a valid H.264 start-code pattern, so recovery can continue. "
                "However, this does not identify the DVR vendor or original filesystem. "
                "The report should state that the footage was recovered by generic carving and requires manual validation."
            ),
        },
    ]
