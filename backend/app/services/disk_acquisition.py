"""
Physical Disk Discovery & High-Speed Bit-Stream Acquisition Engine
Discovers attached physical storage devices, applies write-blocking safeguards,
streams raw sectors with live concurrent dual hashing (SHA-256 and MD5),
recovers from bad sectors with zero-filling, and tracks real-time acquisition telemetry.
"""
import os
import sys
import time
import math
import hashlib
import logging
import platform
import threading
import subprocess
from pathlib import Path
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
import uuid

from app.core.config import settings
from app.schemas.acquisition import (
    DiskDeviceResponse,
    DiskPartitionInfo,
    AcquisitionStartRequest,
    AcquisitionStatusResponse,
)
from app.services.write_blocker import WriteBlockerService

logger = logging.getLogger("forensics.disk_acquisition")


def format_bytes(size_bytes: int) -> str:
    """Formats bytes into human-readable representation."""
    if size_bytes <= 0:
        return "0 B"
    units = ["B", "KB", "MB", "GB", "TB", "PB"]
    i = min(int(math.log(size_bytes, 1024)), len(units) - 1)
    p = math.pow(1024, i)
    s = round(size_bytes / p, 2)
    return f"{s} {units[i]}"


class DiskDiscoveryService:
    """Discovers and enumerates connected physical storage devices and partitions."""

    @classmethod
    def list_disks(cls) -> List[DiskDeviceResponse]:
        """Discovers attached physical disks cross-platform (macOS / Linux)."""
        system = platform.system().lower()
        if system == "darwin":
            return cls._list_macos_disks()
        elif system == "linux":
            return cls._list_linux_disks()
        elif system == "windows":
            return cls._list_windows_disks()
        else:
            return cls._list_fallback_disks()

    @classmethod
    def _list_macos_disks(cls) -> List[DiskDeviceResponse]:
        import plistlib

        devices: List[DiskDeviceResponse] = []
        try:
            res = subprocess.run(
                ["diskutil", "list", "-plist"],
                capture_output=True,
                text=False,
                check=False,
            )
            if res.returncode != 0:
                return cls._list_fallback_disks()

            plist_data = plistlib.loads(res.stdout)
            all_disks = plist_data.get("WholeDisks", [])

            for disk_id in all_disks:
                disk_node = f"/dev/{disk_id}"
                raw_node = f"/dev/r{disk_id}"

                # Query detailed disk info
                info_res = subprocess.run(
                    ["diskutil", "info", "-plist", disk_node],
                    capture_output=True,
                    text=False,
                    check=False,
                )
                if info_res.returncode != 0:
                    continue

                info = plistlib.loads(info_res.stdout)
                size_bytes = int(info.get("TotalSize", 0) or info.get("Size", 0))
                model = info.get("MediaName", "Physical Disk")
                vendor = info.get("DeviceVendor", "Generic")
                if vendor == "Generic" and "Apple" in model:
                    vendor = "Apple"
                serial = info.get("DiskSerialNumber") or info.get("MediaSerialNumber")
                bus_type = info.get("BusProtocol", "USB")
                is_internal = info.get("Internal", False)
                # If bus is USB / SD / external SATA or removable media flag is true
                is_external_bus = bus_type.upper() in ["USB", "SECURE DIGITAL", "SD", "FIREWIRE", "THUNDERBOLT"]
                is_removable = bool(info.get("RemovableMedia", False) or is_external_bus or (not is_internal))

                # Check if system disk
                is_system = bool(is_internal or info.get("SystemImage", False) or (bus_type.upper() == "PCI-EXPRESS" and not is_external_bus))
                # If disk contains root / mount point
                mount_point = info.get("MountPoint")
                if mount_point == "/":
                    is_system = True

                # Check write-block state
                is_ro = not info.get("Writable", True)
                swb_status = WriteBlockerService.get_write_block_status(raw_node)
                if swb_status.get("is_read_only", False):
                    is_ro = True

                # Partitions
                partitions: List[DiskPartitionInfo] = []
                part_list = plist_data.get("AllDisksAndPartitions", [])
                for entry in part_list:
                    if entry.get("DeviceIdentifier") == disk_id:
                        for p in entry.get("Partitions", []):
                            p_mount = p.get("MountPoint")
                            if p_mount == "/":
                                is_system = True
                            partitions.append(
                                DiskPartitionInfo(
                                    name=p.get("DeviceIdentifier", ""),
                                    size_bytes=int(p.get("Size", 0)),
                                    mount_point=p_mount,
                                    filesystem=p.get("Content", "Unknown"),
                                    is_read_only=is_ro,
                                )
                            )

                devices.append(
                    DiskDeviceResponse(
                        device_path=disk_node,
                        raw_device_path=raw_node,
                        name=disk_id,
                        model=model,
                        vendor=vendor,
                        serial_number=serial,
                        bus_type=bus_type,
                        size_bytes=size_bytes,
                        size_human=format_bytes(size_bytes),
                        is_read_only=is_ro,
                        is_system_disk=is_system,
                        is_removable=is_removable,
                        partitions=partitions,
                    )
                )
        except Exception as e:
            logger.error(f"Error enumerating macOS disks: {e}")
            return cls._list_fallback_disks()

        return devices if devices else cls._list_fallback_disks()

    @classmethod
    def _list_linux_disks(cls) -> List[DiskDeviceResponse]:
        import json

        devices: List[DiskDeviceResponse] = []
        try:
            res = subprocess.run(
                ["lsblk", "-J", "-b", "-o", "NAME,PATH,SIZE,RO,TYPE,MOUNTPOINT,VENDOR,MODEL,SERIAL,TRAN,RM,HOTPLUG"],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                return cls._list_fallback_disks()

            data = json.loads(res.stdout)
            blockdevices = data.get("blockdevices", [])

            for bd in blockdevices:
                if bd.get("type") != "disk":
                    continue

                dev_path = bd.get("path") or f"/dev/{bd.get('name')}"
                size_bytes = int(bd.get("size") or 0)
                is_ro = bool(bd.get("ro") or False)
                swb_status = WriteBlockerService.get_write_block_status(dev_path)
                if swb_status.get("is_read_only", False):
                    is_ro = True

                model = (bd.get("model") or "Generic Storage").strip()
                vendor = (bd.get("vendor") or "Unknown").strip()
                serial = bd.get("serial")
                bus_type = (bd.get("tran") or "SATA").upper()
                is_removable = bool(bd.get("rm") or bd.get("hotplug") or False)

                is_system = False
                partitions: List[DiskPartitionInfo] = []
                for child in bd.get("children", []):
                    mount = child.get("mountpoint")
                    if mount == "/" or mount == "/boot":
                        is_system = True
                    partitions.append(
                        DiskPartitionInfo(
                            name=child.get("name", ""),
                            size_bytes=int(child.get("size") or 0),
                            mount_point=mount,
                            filesystem=child.get("fstype", "Unknown"),
                            is_read_only=bool(child.get("ro") or is_ro),
                        )
                    )

                if bd.get("mountpoint") == "/":
                    is_system = True

                devices.append(
                    DiskDeviceResponse(
                        device_path=dev_path,
                        raw_device_path=dev_path,
                        name=bd.get("name", ""),
                        model=model,
                        vendor=vendor,
                        serial_number=serial,
                        bus_type=bus_type,
                        size_bytes=size_bytes,
                        size_human=format_bytes(size_bytes),
                        is_read_only=is_ro,
                        is_system_disk=is_system,
                        is_removable=is_removable,
                        partitions=partitions,
                    )
                )
        except Exception as e:
            logger.error(f"Error enumerating Linux disks: {e}")
            return cls._list_fallback_disks()

    @classmethod
    def _list_windows_disks(cls) -> List[DiskDeviceResponse]:
        """Enumerate physical Windows disks through CIM/Windows Management Instrumentation."""
        import json

        devices: List[DiskDeviceResponse] = []
        powershell = "powershell.exe" if os.name == "nt" else "powershell"
        script = (
            "$ErrorActionPreference='SilentlyContinue';"
            "$disks=@(Get-CimInstance Win32_DiskDrive | ForEach-Object {[PSCustomObject]@{"
            "Index=[int]$_.Index;Name=$_.Name;Model=$_.Model;Manufacturer=$_.Manufacturer;"
            "SerialNumber=$_.SerialNumber;Size=[long]$_.Size;InterfaceType=$_.InterfaceType;"
            "MediaType=$_.MediaType;Partitions=[int]$_.Partitions}});"
            "$diskJson=$disks|ConvertTo-Json -Compress -Depth 3;"
            "if ($null -eq $diskJson) { '[]' } elseif ($disks.Count -eq 1) { '['+$diskJson+']' } else { $diskJson }"
        )

        try:
            res = subprocess.run(
                [powershell, "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0 or not res.stdout.strip():
                return cls._list_fallback_disks()

            rows = json.loads(res.stdout)
            if isinstance(rows, dict):
                rows = [rows]

            for row in rows:
                index = int(row.get("Index", 0) or 0)
                size_bytes = int(row.get("Size", 0) or 0)
                model = str(row.get("Model") or "Physical Disk").strip()
                vendor = str(row.get("Manufacturer") or "Unknown").strip()
                serial = row.get("SerialNumber")
                bus_type = str(row.get("InterfaceType") or "Unknown").upper()
                media_type = str(row.get("MediaType") or "").lower()
                is_removable = "removable" in media_type or bus_type in {"USB", "1394", "SD"}

                devices.append(
                    DiskDeviceResponse(
                        device_path=f"\\\\.\\PHYSICALDRIVE{index}",
                        raw_device_path=f"\\\\.\\PHYSICALDRIVE{index}",
                        name=str(row.get("Name") or f"PHYSICALDRIVE{index}"),
                        model=model,
                        vendor=vendor,
                        serial_number=str(serial).strip() if serial else None,
                        bus_type=bus_type,
                        size_bytes=size_bytes,
                        size_human=format_bytes(size_bytes),
                        is_read_only=False,
                        is_system_disk=index == 0,
                        is_removable=is_removable,
                        partitions=[],
                    )
                )
        except Exception as e:
            logger.error(f"Error enumerating Windows disks: {e}")
            return cls._list_fallback_disks()

        return devices if devices else cls._list_fallback_disks()

    @classmethod
    def _list_fallback_disks(cls) -> List[DiskDeviceResponse]:
        """Returns an empty list when no physical disks can be enumerated."""
        return []


class AcquisitionTask:
    """Manages the state and telemetry of an active or completed acquisition job."""

    def __init__(self, task_id: str, request: AcquisitionStartRequest):
        self.task_id = task_id
        self.request = request
        self.source_device = request.device_path
        self.output_path: Optional[str] = None
        self.status = "PREPARING"  # PREPARING, WRITE_BLOCKING, IMAGING, VERIFYING, COMPLETED, FAILED, CANCELLED
        self.bytes_processed = 0
        self.total_bytes = 0
        self.progress_percent = 0.0
        self.current_speed_mb_s = 0.0
        self.eta_seconds: Optional[int] = None
        self.elapsed_seconds = 0.0
        self.sha256_hash: Optional[str] = None
        self.md5_hash: Optional[str] = None
        self.bad_sectors_count = 0
        self.bad_sector_offsets: List[int] = []
        self.error_message: Optional[str] = None
        self.write_block_status = "UNVERIFIED"
        self.completed_at: Optional[str] = None
        self.cancel_event = threading.Event()
        self.start_time: Optional[float] = None
        self.lock = threading.Lock()

    def to_response(self) -> AcquisitionStatusResponse:
        with self.lock:
            return AcquisitionStatusResponse(
                task_id=self.task_id,
                status=self.status,
                source_device=self.source_device,
                output_path=self.output_path,
                bytes_processed=self.bytes_processed,
                total_bytes=self.total_bytes,
                progress_percent=round(self.progress_percent, 2),
                current_speed_mb_s=round(self.current_speed_mb_s, 2),
                eta_seconds=self.eta_seconds,
                elapsed_seconds=round(self.elapsed_seconds, 1),
                sha256_hash=self.sha256_hash,
                md5_hash=self.md5_hash,
                bad_sectors_count=self.bad_sectors_count,
                error_message=self.error_message,
                write_block_status=self.write_block_status,
                completed_at=self.completed_at,
            )


class DiskAcquisitionManager:
    """Coordinates background acquisition threads and task telemetry tracking."""

    _tasks: Dict[str, AcquisitionTask] = {}
    _lock = threading.Lock()

    @classmethod
    def start_acquisition(cls, request: AcquisitionStartRequest) -> AcquisitionStatusResponse:
        task_id = str(uuid.uuid4())
        task = AcquisitionTask(task_id, request)

        with cls._lock:
            cls._tasks[task_id] = task

        thread = threading.Thread(
            target=cls._run_acquisition_worker,
            args=(task,),
            daemon=True,
            name=f"AcquisitionWorker-{task_id[:8]}",
        )
        thread.start()

        return task.to_response()

    @classmethod
    def get_task(cls, task_id: str) -> Optional[AcquisitionTask]:
        with cls._lock:
            return cls._tasks.get(task_id)

    @classmethod
    def cancel_task(cls, task_id: str) -> bool:
        with cls._lock:
            task = cls._tasks.get(task_id)
        if task and task.status in ["PREPARING", "WRITE_BLOCKING", "IMAGING", "VERIFYING"]:
            task.cancel_event.set()
            with task.lock:
                task.status = "CANCELLED"
                task.error_message = "Acquisition cancelled by forensic examiner."
            return True
        return False

    @classmethod
    def _run_acquisition_worker(cls, task: AcquisitionTask) -> None:
        """Core high-speed bit-stream imaging loop with dual hashing and bad-sector fault tolerance."""
        req = task.request
        task.start_time = time.time()

        try:
            # 1. Resolve source device path
            source_path = req.device_path
            # Use raw unbuffered node if on macOS and raw node exists
            if platform.system().lower() == "darwin" and "/dev/disk" in source_path:
                raw_candidate = source_path.replace("/dev/disk", "/dev/rdisk")
                if os.path.exists(raw_candidate):
                    source_path = raw_candidate

            # 2. Apply Software Write-Block if requested
            if req.apply_software_write_block:
                with task.lock:
                    task.status = "WRITE_BLOCKING"
                swb_res = WriteBlockerService.enable_software_write_block(req.device_path)
                with task.lock:
                    task.write_block_status = (
                        "SOFTWARE_WRITE_BLOCK_ACTIVE" if swb_res["success"] else "WRITE_BLOCK_WARNING"
                    )
            else:
                swb_status = WriteBlockerService.get_write_block_status(req.device_path)
                with task.lock:
                    task.write_block_status = (
                        "HARDWARE_OR_KERNEL_RO" if swb_status.get("is_read_only") else "UNPROTECTED_DEVICE"
                    )

            # 3. Determine output path
            out_dir = Path(req.output_directory) if req.output_directory else settings.BASE_DIR / "sample_evidence"
            out_dir.mkdir(parents=True, exist_ok=True)

            out_filename = req.output_filename or f"{req.evidence_number.replace('/', '_')}_image.raw"
            out_file = out_dir / out_filename
            with task.lock:
                task.output_path = str(out_file.resolve())

            # 4. Measure device total size
            total_size = cls._get_device_size(source_path)
            with task.lock:
                task.total_bytes = total_size
                task.status = "IMAGING"

            # 5. Execute Bit-Stream Acquisition Loop
            sha256_engine = hashlib.sha256()
            md5_engine = hashlib.md5()
            chunk_size = req.chunk_size_bytes or (4 * 1024 * 1024)  # 4MB default
            sector_size = 512  # Standard sector for fallback error alignment

            bytes_written = 0
            last_speed_check = time.time()
            bytes_since_check = 0

            # Determine open flags: O_RDONLY, and add O_NOATIME on Linux
            open_flags = os.O_RDONLY
            if hasattr(os, "O_NOATIME") and platform.system().lower() == "linux":
                try:
                    open_flags |= os.O_NOATIME
                except Exception:
                    pass

            src_fd = os.open(source_path, open_flags)
            try:
                with open(out_file, "wb") as dest_f:
                    while True:
                        if task.cancel_event.is_set():
                            logger.info(f"Acquisition task {task.task_id} received cancel signal.")
                            with task.lock:
                                task.status = "CANCELLED"
                            return

                        # Attempt chunk read
                        try:
                            chunk = os.read(src_fd, chunk_size)
                        except OSError as read_err:
                            logger.warning(f"Read error at offset {bytes_written}: {read_err}. Recovering sector-by-sector.")
                            # Fallback: sector-by-sector fault recovery (conv=noerror,sync)
                            chunk = cls._recover_bad_sectors(
                                src_fd, bytes_written, chunk_size, sector_size, task
                            )

                        if not chunk:
                            break  # End of device stream

                        # Stream into concurrent hash engines with zero extra read passes
                        sha256_engine.update(chunk)
                        md5_engine.update(chunk)

                        # Write to raw bitstream image file
                        dest_f.write(chunk)
                        bytes_written += len(chunk)
                        bytes_since_check += len(chunk)

                        # Telemetry updates (every 0.5s)
                        now = time.time()
                        time_delta = now - last_speed_check
                        if time_delta >= 0.5:
                            speed_mb = (bytes_since_check / (1024 * 1024)) / time_delta if time_delta > 0 else 0.0
                            elapsed = now - task.start_time
                            pct = (bytes_written / total_size * 100.0) if total_size > 0 else 0.0
                            remaining_bytes = max(0, total_size - bytes_written)
                            eta = int(remaining_bytes / (speed_mb * 1024 * 1024)) if speed_mb > 0 else None

                            with task.lock:
                                task.bytes_processed = bytes_written
                                task.progress_percent = min(100.0, pct)
                                task.current_speed_mb_s = speed_mb
                                task.elapsed_seconds = elapsed
                                task.eta_seconds = eta

                            last_speed_check = now
                            bytes_since_check = 0

            finally:
                os.close(src_fd)

            # Finalize hashes and status
            final_sha256 = sha256_engine.hexdigest()
            final_md5 = md5_engine.hexdigest()
            total_elapsed = time.time() - task.start_time

            with task.lock:
                task.bytes_processed = bytes_written
                task.total_bytes = max(task.total_bytes, bytes_written)
                task.progress_percent = 100.0
                task.elapsed_seconds = total_elapsed
                task.current_speed_mb_s = (bytes_written / (1024 * 1024)) / max(0.1, total_elapsed)
                task.eta_seconds = 0
                task.sha256_hash = final_sha256
                task.md5_hash = final_md5
                task.status = "COMPLETED"
                task.completed_at = datetime.now(timezone.utc).isoformat()

            # Write forensic acquisition log manifest alongside the image
            cls._write_acquisition_manifest(task, out_file, final_sha256, final_md5)

            logger.info(f"Acquisition {task.task_id} completed successfully. SHA-256: {final_sha256}")

        except PermissionError as pe:
            logger.warning(f"Permission denied accessing {source_path}: {pe}")
            with task.lock:
                task.status = "FAILED"
                task.error_message = (
                    f"Direct raw sector access denied for '{source_path}'. "
                    "Elevated administrative privileges (sudo or macOS Full Disk Access) are required "
                    "to read raw hardware block devices."
                )
        except Exception as e:
            logger.exception(f"Fatal error during acquisition task {task.task_id}: {e}")
            with task.lock:
                task.status = "FAILED"
                task.error_message = str(e)

    @classmethod
    def _recover_bad_sectors(
        cls, src_fd: int, start_offset: int, chunk_size: int, sector_size: int, task: AcquisitionTask
    ) -> bytes:
        """
        Sector-by-sector recovery loop for unreadable or damaged media blocks.
        Zero-fills bad sectors to maintain bit-stream sector alignment and logs bad sector offsets.
        """
        recovered_data = bytearray()
        sectors_to_read = chunk_size // sector_size

        for i in range(sectors_to_read):
            offset = start_offset + (i * sector_size)
            try:
                os.lseek(src_fd, offset, os.SEEK_SET)
                sector = os.read(src_fd, sector_size)
                if len(sector) < sector_size:
                    sector = sector.ljust(sector_size, b"\x00")
                recovered_data.extend(sector)
            except OSError:
                # Bad sector encountered: zero-fill and record offset
                recovered_data.extend(b"\x00" * sector_size)
                with task.lock:
                    task.bad_sectors_count += 1
                    task.bad_sector_offsets.append(offset)
                logger.warning(f"Bad sector detected and zero-filled at LBA offset {offset}")

        return bytes(recovered_data)

    @classmethod
    def _get_device_size(cls, device_path: str) -> int:
        """Determines total capacity of device node or file."""
        if not os.path.exists(device_path):
            return 0

        # If regular file (e.g. disk image being cloned)
        if os.path.isfile(device_path):
            return os.path.getsize(device_path)

        # On macOS diskutil info
        if platform.system().lower() == "darwin":
            import plistlib
            disk_node = device_path.replace("/dev/rdisk", "/dev/disk")
            try:
                res = subprocess.run(["diskutil", "info", "-plist", disk_node], capture_output=True, text=False, check=False)
                if res.returncode == 0:
                    data = plistlib.loads(res.stdout)
                    return int(data.get("TotalSize", 0) or data.get("Size", 0))
            except Exception:
                pass

        # On Linux blockdev --getsize64
        if platform.system().lower() == "linux":
            try:
                res = subprocess.run(["blockdev", "--getsize64", device_path], capture_output=True, text=True, check=False)
                if res.returncode == 0:
                    return int(res.stdout.strip())
            except Exception:
                pass

        # Fallback lseek end
        try:
            fd = os.open(device_path, os.O_RDONLY)
            size = os.lseek(fd, 0, os.SEEK_END)
            os.lseek(fd, 0, os.SEEK_SET)
            os.close(fd)
            return size
        except Exception:
            return 0

    @classmethod
    def _write_acquisition_manifest(cls, task: AcquisitionTask, out_file: Path, sha256_hash: str, md5_hash: str) -> None:
        """Writes forensic acquisition audit receipt and bad sector log alongside image."""
        manifest_file = out_file.with_suffix(".acquisition_manifest.txt")
        try:
            with open(manifest_file, "w", encoding="utf-8") as f:
                f.write("=" * 70 + "\n")
                f.write("DVR/NVR FORENSIC BIT-STREAM ACQUISITION MANIFEST\n")
                f.write("=" * 70 + "\n")
                f.write(f"Task ID:               {task.task_id}\n")
                f.write(f"Evidence Number:       {task.request.evidence_number}\n")
                f.write(f"Case ID:               {task.request.case_id}\n")
                f.write(f"Source Device:         {task.source_device}\n")
                f.write(f"Acquired Image File:   {out_file.name}\n")
                f.write(f"Output File Path:      {out_file.resolve()}\n")
                f.write(f"Total Bytes Acquired:  {task.bytes_processed} ({format_bytes(task.bytes_processed)})\n")
                f.write(f"Acquisition Duration:  {task.elapsed_seconds:.2f} seconds\n")
                f.write(f"Average Speed:         {task.current_speed_mb_s:.2f} MB/s\n")
                f.write(f"Write-Block Status:    {task.write_block_status}\n")
                f.write(f"Bad Sectors (Zero-fill): {task.bad_sectors_count}\n")
                f.write(f"Cryptographic MD5:     {md5_hash}\n")
                f.write(f"Cryptographic SHA-256: {sha256_hash}\n")
                f.write(f"Timestamp (UTC):       {task.completed_at}\n")
                f.write("=" * 70 + "\n")
                if task.bad_sector_offsets:
                    f.write("\nBAD SECTOR LBA OFFSETS:\n")
                    for offset in task.bad_sector_offsets:
                        f.write(f"- Byte Offset: {offset} (Sector LBA: {offset // 512})\n")
                if task.request.notes:
                    f.write(f"\nExaminer Notes:\n{task.request.notes}\n")
        except Exception as e:
            logger.error(f"Failed to write acquisition manifest: {e}")
