"""
Forensic Integrity — Physical Write-Blocker Guard & Mount Protection
Verifies device read-only mount status and enforces strict O_RDONLY file access
to prevent forensic contamination on seized evidence drives.
"""
import os
import sys
import platform
import subprocess
from dataclasses import dataclass
from typing import Dict, Any, Optional, Tuple, BinaryIO
from pathlib import Path

from app.core.logging import audit_logger


@dataclass
class MountStatus:
    is_read_only: bool
    filesystem_type: str
    mount_point: str
    device_path: str
    details: Dict[str, Any]


class WriteBlockerGuard:
    """
    Guards physical and logical evidence drives against accidental writes.
    Enforces OS-level read-only verification and O_RDONLY file descriptor binding.
    """

    @staticmethod
    def is_read_only_mount(target_path: str) -> MountStatus:
        """
        Checks if the volume containing target_path is mounted read-only (ro / MS_RDONLY).
        """
        p = Path(target_path).resolve()
        os_type = platform.system().lower()

        device = "unknown"
        mount_pt = "/"
        fs_type = "unknown"
        is_ro = False

        try:
            if "linux" in os_type and os.path.exists("/proc/mounts"):
                with open("/proc/mounts", "r") as f:
                    for line in f:
                        parts = line.strip().split()
                        if len(parts) >= 4:
                            dev, mnt, fst, options = parts[0], parts[1], parts[2], parts[3].split(",")
                            if str(p).startswith(mnt) and len(mnt) >= len(mount_pt):
                                device = dev
                                mount_pt = mnt
                                fs_type = fst
                                is_ro = "ro" in options

            elif "darwin" in os_type or "macos" in os_type:
                # macOS mount check
                res = subprocess.run(["mount"], capture_output=True, text=True)
                for line in res.stdout.splitlines():
                    # Format: /dev/disk1s1 on / (apfs, local, read-only, journaled)
                    if " on " in line and "(" in line:
                        left, right = line.split(" on ", 1)
                        mnt_sub, opt_sub = right.split(" (", 1)
                        opt_clean = opt_sub.rstrip(")")
                        if str(p).startswith(mnt_sub) and len(mnt_sub) >= len(mount_pt):
                            device = left.strip()
                            mount_pt = mnt_sub.strip()
                            fs_type = opt_clean.split(",")[0].strip()
                            is_ro = "read-only" in opt_clean
        except Exception as e:
            audit_logger.warning(f"Failed to query OS mount flags for {target_path}: {e}")

        # If disk image file on regular disk, verify file permissions
        file_is_readonly = not os.access(p, os.W_OK) if p.exists() else False

        return MountStatus(
            is_read_only=is_ro or file_is_readonly,
            filesystem_type=fs_type,
            mount_point=mount_pt,
            device_path=device,
            details={
                "os": os_type,
                "file_write_permission": os.access(p, os.W_OK) if p.exists() else False,
                "file_read_permission": os.access(p, os.R_OK) if p.exists() else False,
            },
        )

    @staticmethod
    def safe_open_readonly(file_path: str) -> BinaryIO:
        """
        Safely opens a file strictly with O_RDONLY flags at the OS kernel level.
        """
        p = Path(file_path).resolve()
        if not p.exists():
            raise FileNotFoundError(f"Evidence file does not exist: {file_path}")

        # Open with explicit read-only mode
        flags = os.O_RDONLY
        if hasattr(os, "O_NOATIME"):  # Prevent updating atime metadata on Linux
            try:
                flags |= os.O_NOATIME
            except Exception:
                pass

        fd = os.open(str(p), flags)
        return open(fd, "rb", closefd=True)
