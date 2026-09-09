"""
Clean Slate Reset Script for Forensic Workstation.
Wipes all database records (cases, evidence items, audit logs, channels, chunks, anomalies),
removes temporary/processing files, and re-initializes fresh default user accounts.
"""
import os
import shutil
from pathlib import Path

from app.core.config import settings
from app.core.database import init_db, engine, Base


def reset_to_clean_slate():
    print("🧹 Resetting DVR/NVR Forensic Workstation to a CLEAN SLATE...")

    # 1. Close engine connections
    engine.dispose()

    # 2. Remove SQLite database file
    db_file_str = settings.DATABASE_URL.replace("sqlite:///", "").replace("sqlite+pysqlcipher:///", "")
    if db_file_str and not db_file_str.startswith(":memory:"):
        db_path = Path(db_file_str).resolve()
        if db_path.exists():
            db_path.unlink()
            print(f"✓ Removed existing database: {db_path.name}")

    # 3. Clean processing copies, uploads, and export caches
    for target_dir in [settings.DATA_DIR / "processing_copies", settings.DATA_DIR / "uploads", settings.EXPORT_DIR, settings.TEMP_DIR]:
        if target_dir.exists():
            for item in target_dir.iterdir():
                if item.is_file():
                    item.unlink()
                elif item.is_dir():
                    shutil.rmtree(item, ignore_errors=True)
            print(f"✓ Cleaned directory: {target_dir.name}/")

    # 4. Clean any acquisition manifests from sample_evidence if any
    for manifest_file in settings.EVIDENCE_DIR.glob("*.acquisition_manifest.txt"):
        manifest_file.unlink()
        print(f"✓ Removed manifest: {manifest_file.name}")

    for raw_test in settings.EVIDENCE_DIR.glob("surveillance_*.raw"):
        raw_test.unlink()
        print(f"✓ Removed temporary acquisition test image: {raw_test.name}")

    # 5. Reinitialize clean database and seed default user credentials
    init_db()
    print("✓ Initialized fresh database schema and default examiner accounts.")
    print("\n✨ Clean Slate Ready:")
    print("  - Cases: 0")
    print("  - Evidence Items: 0")
    print("  - Audit Logs: 0")
    print("  - Discovered Drives: Clean / Real Hardware Only")
    print("  - Default Login: examiner / ForensicExaminer2026!\n")


if __name__ == "__main__":
    reset_to_clean_slate()
