#!/usr/bin/env python3
"""
Seed realistic demonstration and comprehensive forensic case data for the Forensic Platform.
Includes all 5 vendor and generic surveillance forensic evidence formats:
- Dahua DHFS v4.1
- Hikvision HIKFS v2.0
- CP Plus CP-DHFS
- Uniview UNVFS
- Generic H.264/H.265 Raw Carve Dump
"""

import os
import sys
from pathlib import Path

# Add backend directory to sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from app.core.database import SessionLocal, init_db, engine, Base
from app.models.case import Case
from app.models.evidence import EvidenceItem
from app.models.channel import CameraChannel
from app.models.recording import RecordingChunk
from app.models.audit_log import AuditLog
from app.models.user import User
from app.core.security import hash_password
from app.core.rbac import UserRole
from app.schemas.case import CaseCreate
from app.schemas.evidence import EvidenceIngestRequest
from app.services.case_service import CaseService
from app.services.evidence_service import EvidenceService

def reset_db_if_requested():
    if "--reset" in sys.argv or "-r" in sys.argv:
        print("Resetting database and tables...")
        db_file = BASE_DIR.parent / "data" / "forensics.db"
        if db_file.exists():
            try:
                db_file.unlink()
                print("Removed previous database file.")
            except Exception as e:
                print(f"Notice: {e}")
        init_db()

def seed():
    reset_db_if_requested()
    init_db()
    db = SessionLocal()
    try:
        # 1. Seed user accounts
        examiner = db.query(User).filter(User.username == "examiner").first()
        if not examiner:
            examiner = User(
                username="examiner",
                hashed_password=hash_password("ForensicExaminer2026!"),
                full_name="Chief Forensic Examiner",
                role=UserRole.EXAMINER.value,
                is_active=True,
            )
            db.add(examiner)
            db.commit()
            print("✓ Seeded default examiner account (examiner / ForensicExaminer2026!)")

        # 2. Check if primary case exists
        case = db.query(Case).filter(Case.case_number == "CASE-2026-001").first()
        if not case:
            case = CaseService.create_case(
                db=db,
                case_in=CaseCreate(
                    case_number="CASE-2026-001",
                    title="Forensic Surveillance Examination (Metro CCTV Seizure)",
                    examiner_name="Chief Forensic Examiner",
                    description="Primary forensic investigation workspace for multi-vendor CCTV/DVR digital evidence.",
                    fir_number="FIR-2026-8834",
                    police_station="Cyber Crime Investigation Branch",
                    district_state="State Forensic Science Laboratory",
                    court_name="Metropolitan Sessions Court",
                    seizure_panchnama_no="PAN-2026-1049",
                    investigating_officer_name="Inspector R. Sharma",
                    investigating_officer_badge="CC-8942",
                )
            )
            print(f"✓ Created primary forensic case #{case.id} ({case.case_number})")
        else:
            print(f"Primary case {case.case_number} already active.")

        # 3. Ingest and parse all 5 sample evidence files
        samples = [
            ("EVD-DHFS-001", "sample_evidence/sample_dahua_dhfs.raw", "16-Channel Dahua NVR Disk Dump from Primary Server Rack."),
            ("EVD-HIK-002", "sample_evidence/sample_hikvision_hikfs.raw", "Hikvision HIKFS / IFS Seized Surveillance Storage Unit."),
            ("EVD-CPPLUS-003", "sample_evidence/sample_cpplus_cpdhfs.raw", "CP Plus Indigo 8-Channel Commercial DVR Disk Dump."),
            ("EVD-UNV-004", "sample_evidence/sample_uniview_unvfs.raw", "Uniview UNVFS Enterprise Surveillance Drive."),
            ("EVD-CARVE-005", "sample_evidence/sample_raw_carve.raw", "Raw unallocated disk area with orphaned surveillance bitstreams.")
        ]

        for ev_num, rel_path, notes in samples:
            full_path = BASE_DIR.parent / rel_path
            if full_path.exists():
                ev = db.query(EvidenceItem).filter(EvidenceItem.evidence_number == ev_num).first()
                if not ev:
                    ev = EvidenceService.ingest_evidence(
                        db=db,
                        request=EvidenceIngestRequest(
                            case_id=case.id,
                            evidence_number=ev_num,
                            file_path=str(full_path),
                            calculate_hashes=True,
                            auto_detect_format=True,
                            notes=notes
                        )
                    )
                    print(f"✓ Ingested evidence: {ev.evidence_number} ({full_path.name})")
                    try:
                        parse_res = EvidenceService.parse_and_extract(db=db, evidence_id=ev.id, carve_deleted=True)
                        print(f"  → Parsed & Carved {ev.evidence_number}: {parse_res.get('channels_count', 0)} channels, {parse_res.get('chunks_count', 0)} chunks")
                    except Exception as pe:
                        print(f"  → Parse notice: {pe}")

        print("\n✅ Complete forensic dataset seeded and ready for examination!")
    finally:
        db.close()

if __name__ == "__main__":
    seed()
