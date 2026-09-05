"""
Pydantic Schemas for Physical Disk Detection, Software Write-Blocking,
and Bit-Stream Forensic Acquisition.
"""
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field


class DiskPartitionInfo(BaseModel):
    name: str = Field(..., description="Partition identifier or mount name")
    size_bytes: int = Field(0, description="Partition size in bytes")
    mount_point: Optional[str] = Field(None, description="Current mount point path if mounted")
    filesystem: Optional[str] = Field(None, description="Filesystem format (e.g. apfs, ext4, ntfs, dhfs)")
    is_read_only: bool = Field(False, description="Whether partition is currently mounted read-only")


class DiskDeviceResponse(BaseModel):
    device_path: str = Field(..., description="Device node path (e.g. /dev/rdisk2 or /dev/sdb)")
    raw_device_path: str = Field(..., description="Raw unbuffered device path for streaming")
    name: str = Field(..., description="Friendly device identifier")
    model: str = Field("Generic Storage", description="Drive model or manufacturer name")
    vendor: str = Field("Unknown Vendor", description="Hardware vendor")
    serial_number: Optional[str] = Field(None, description="Drive hardware serial number")
    bus_type: str = Field("USB", description="Interface bus type: USB, SATA, NVMe, SD, etc.")
    size_bytes: int = Field(..., description="Total storage capacity in bytes")
    size_human: str = Field(..., description="Human-readable storage size")
    is_read_only: bool = Field(False, description="Whether block device is software/hardware write-blocked")
    is_system_disk: bool = Field(False, description="True if disk contains OS / root mount / boot volumes")
    is_removable: bool = Field(True, description="Whether disk is external/removable media")
    partitions: List[DiskPartitionInfo] = Field(default_factory=list, description="Partitions on disk")


class WriteBlockRequest(BaseModel):
    device_path: str = Field(..., description="Target device node path (e.g. /dev/sdb or /dev/disk2)")
    force_unmount: bool = Field(True, description="Force unmount of active partitions to avoid OS indexing writes")


class WriteBlockResponse(BaseModel):
    device_path: str
    success: bool
    is_read_only: bool
    method_applied: str = Field(..., description="Method used (e.g. 'macOS diskutil unmountDisk', 'Linux blockdev --setro')")
    message: str
    warnings: List[str] = Field(default_factory=list)


class AcquisitionStartRequest(BaseModel):
    device_path: str = Field(..., description="Source device node path (e.g. /dev/rdisk2 or /dev/sdb)")
    case_id: int = Field(..., description="Case ID to associate the acquired evidence with")
    evidence_number: str = Field(..., description="Forensic Evidence Number (e.g. EVD-2026-001)")
    output_directory: Optional[str] = Field(None, description="Destination directory for raw bitstream image")
    output_filename: Optional[str] = Field(None, description="Optional custom filename (defaults to <evidence_number>.raw)")
    apply_software_write_block: bool = Field(True, description="Enforce software write-blocking before imaging")
    chunk_size_bytes: int = Field(4 * 1024 * 1024, description="Sector buffer chunk size in bytes (default 4MB)")
    notes: Optional[str] = Field(None, description="Examiner acquisition notes")


class AcquisitionStatusResponse(BaseModel):
    task_id: str
    status: str = Field(..., description="Status: IDLE, PREPARING, WRITE_BLOCKING, IMAGING, VERIFYING, COMPLETED, FAILED, CANCELLED")
    source_device: str
    output_path: Optional[str] = None
    bytes_processed: int = 0
    total_bytes: int = 0
    progress_percent: float = 0.0
    current_speed_mb_s: float = 0.0
    eta_seconds: Optional[int] = None
    elapsed_seconds: float = 0.0
    sha256_hash: Optional[str] = None
    md5_hash: Optional[str] = None
    bad_sectors_count: int = 0
    error_message: Optional[str] = None
    write_block_status: str = "UNVERIFIED"
    completed_at: Optional[str] = None


class AcquisitionCancelResponse(BaseModel):
    task_id: str
    status: str
    message: str


class AcquisitionAutoIngestRequest(BaseModel):
    task_id: str = Field(..., description="ID of the completed acquisition task")
    case_id: int = Field(..., description="Case ID to ingest into")
    evidence_number: str = Field(..., description="Forensic Evidence Number")
    notes: Optional[str] = Field(None, description="Additional intake notes")
