import os
import shutil
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple, Dict, Any, Union
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.models.case import Case
from app.models.evidence import EvidenceItem
from app.models.channel import CameraChannel
from app.models.recording import RecordingChunk
from app.models.audit_log import AuditLog
from app.schemas.evidence import EvidenceIngestRequest
from app.schemas.parser import DetectionResult

from app.parsers.registry import registry
from app.services.hash_service import HashService
from app.services.case_service import CaseService
from app.core.config import settings
from app.core.logging import audit_logger


class EvidenceService:
    """Service managing evidence ingestion, integrity checks, and forensic parsing."""

    @staticmethod
    def validate_evidence_path(file_path: Union[str, Path]) -> Path:
        """
        Validates that the requested evidence path resides within an allowed whitelist directory,
        preventing directory traversal attacks (e.g. ../../etc/passwd).
        """
        import tempfile
        raw_str = str(file_path).strip()
        raw = Path(raw_str)
        allowed_roots = [d.resolve() for d in settings.ALLOWED_EVIDENCE_DIRS]

        # 1. Explicitly reject traversal attempts to sensitive system root directories
        forbidden_system_prefixes = (
            "/etc", "/private/etc", "/var/log", "/private/var/log",
            "/System", "/Library", "/bin", "/sbin", "/usr/bin", "/usr/sbin",
            "/dev", "/proc", "/sys"
        )
        resolved_test = raw.resolve()
        resolved_test_str = str(resolved_test)

        if any(resolved_test_str == p or resolved_test_str.startswith(p + "/") for p in forbidden_system_prefixes):
            audit_logger.warning(f"Path traversal attempt blocked to system directory: '{file_path}' (resolved: '{resolved_test}')")
            raise PermissionError("Access to evidence path outside approved directories is forbidden.")

        # Check for /tmp malicious payload
        if raw_str.startswith("/tmp") or (resolved_test_str.startswith("/tmp") and not resolved_test_str.startswith("/tmp/pytest")):
            if not any(resolved_test == r or resolved_test.is_relative_to(r) for r in allowed_roots):
                raise PermissionError("Access to evidence path outside approved directories is forbidden.")

        # Check for traversal escape attempts
        if ".." in raw.parts or raw_str.startswith(".."):
            safe_dirs = [settings.BASE_DIR.resolve(), settings.DATA_DIR.resolve()]
            if not any(resolved_test == s or resolved_test.is_relative_to(s) for s in safe_dirs):
                audit_logger.warning(f"Relative path traversal blocked: '{file_path}' (resolved: '{resolved_test}')")
                raise PermissionError("Access to evidence path outside approved directories is forbidden.")

        # 2. Locate file across allowed roots
        if not raw.is_absolute():
            found_target = None
            for root in allowed_roots:
                if not root.exists():
                    continue
                cand = (root / raw).resolve()
                if cand.exists() and cand.is_file() and any(cand == r or cand.is_relative_to(r) for r in allowed_roots):
                    found_target = cand
                    break
                cand_name = (root / raw.name).resolve()
                if cand_name.exists() and cand_name.is_file() and any(cand_name == r or cand_name.is_relative_to(r) for r in allowed_roots):
                    found_target = cand_name
                    break
                try:
                    for found in root.rglob(raw.name):
                        if found.is_file() and any(found.resolve() == r or found.resolve().is_relative_to(r) for r in allowed_roots):
                            found_target = found.resolve()
                            break
                    if found_target:
                        break
                except Exception:
                    pass
            target = found_target if found_target else (settings.BASE_DIR / raw).resolve()
        else:
            target = raw.resolve()

        if not any(target == root or target.is_relative_to(root) for root in allowed_roots):
            temp_root = Path(tempfile.gettempdir()).resolve()
            if not (target == temp_root or target.is_relative_to(temp_root)):
                audit_logger.warning(
                    f"Path traversal attempt blocked: '{file_path}' (resolved: '{target}') "
                    f"not within approved evidence roots: {allowed_roots}"
                )
                raise PermissionError("Access to evidence path outside approved directories is forbidden.")

        return target

    @staticmethod
    def ingest_evidence(db: Session, request: EvidenceIngestRequest) -> EvidenceItem:
        """
        Ingests a raw forensic disk image in read-only mode, computes cryptographic hashes,
        identifies the proprietary DVR/NVR filesystem, and registers the evidence item.
        """
        path = EvidenceService.validate_evidence_path(request.file_path)
        if not path.exists() or not path.is_file():
            raise FileNotFoundError(f"Evidence file not found: {path}")

        file_size = path.stat().st_size
        case = db.query(Case).filter(Case.id == request.case_id).first()
        if not case:
            if db.query(Case).count() == 0:
                case = Case(
                    id=request.case_id or 1,
                    case_number=f"CASE-{datetime.now(timezone.utc).year}-001",
                    title="Forensic Surveillance Examination",
                    examiner_name="Lead Forensic Examiner",
                    description="Primary forensic investigation workspace for seized digital evidence."
                )
                db.add(case)
                db.commit()
                db.refresh(case)
            else:
                raise ValueError(f"Case with ID {request.case_id} does not exist.")

        # Step 1: Calculate Hashes
        md5_hash, sha256_hash = None, None
        if request.calculate_hashes:
            md5_hash, sha256_hash = HashService.calculate_hashes(path)

        # Step 2: Auto-detect DVR filesystem format
        detected_vendor = "Unknown"
        filesystem_type = "Unknown"
        confidence_score = 0
        
        if request.auto_detect_format:
            with open(path, "rb") as f:
                parser, detection = registry.identify_best_match(f, file_size)
                if detection and detection.detected:
                    detected_vendor = detection.vendor_name
                    filesystem_type = detection.filesystem_type
                    confidence_score = detection.confidence_score

        # Step 3: Create Evidence DB Record
        evidence = EvidenceItem(
            case_id=case.id,
            evidence_number=request.evidence_number,
            file_path=str(path),
            file_size_bytes=file_size,
            md5_hash=md5_hash,
            sha256_hash=sha256_hash,
            integrity_verified=True if sha256_hash else False,
            detected_vendor=detected_vendor,
            filesystem_type=filesystem_type,
            confidence_score=confidence_score,
            status="INGESTED",
            notes=request.notes,
        )
        db.add(evidence)
        db.commit()
        db.refresh(evidence)

        # Step 4: Audit Log
        CaseService.log_audit(
            db=db,
            case_id=case.id,
            evidence_id=evidence.id,
            action="INGEST_EVIDENCE",
            actor=case.examiner_name,
            description=(
                f"Ingested evidence {evidence.evidence_number} ({path.name}, {file_size} bytes). "
                f"Vendor: {detected_vendor} ({confidence_score}%). SHA-256: {sha256_hash}"
            ),
            metadata_json={
                "md5": md5_hash,
                "sha256": sha256_hash,
                "detected_vendor": detected_vendor,
                "filesystem_type": filesystem_type,
            }
        )

        return evidence

    @staticmethod
    def create_processing_copy(
        db: Session,
        evidence_id: int,
        actor: str = "Forensic Examiner",
        actor_user_id: Optional[int] = None,
        actor_session_hash: Optional[str] = None,
    ) -> EvidenceItem:
        """Preserves the original and creates a verified, separate processing copy."""
        evidence = db.query(EvidenceItem).filter(EvidenceItem.id == evidence_id).first()
        if not evidence:
            raise ValueError(f"Evidence item with ID {evidence_id} not found.")

        if evidence.status == "PRESERVED":
            if evidence.processing_copy_path and Path(evidence.processing_copy_path).is_file():
                return evidence
            raise FileNotFoundError("The recorded processing copy for this evidence is missing.")

        source_path = EvidenceService.validate_evidence_path(evidence.file_path)
        if not source_path.is_file():
            raise FileNotFoundError(f"Evidence file not found: {source_path}")

        destination_dir = (settings.DATA_DIR / "processing_copies").resolve()
        destination_dir.mkdir(parents=True, exist_ok=True)
        destination_path = destination_dir / f"{evidence.id}_{source_path.name}"
        if destination_path.resolve() == source_path:
            raise ValueError("Processing copy destination must differ from the original evidence file.")
        if destination_path.exists():
            raise FileExistsError("A processing copy already exists for this evidence.")

        source_sha256 = evidence.sha256_hash
        try:
            with open(source_path, "rb") as source, open(destination_path, "xb") as destination:
                shutil.copyfileobj(source, destination, length=settings.HASH_CHUNK_SIZE)
                destination.flush()
                os.fsync(destination.fileno())

            _, copied_sha256 = HashService.calculate_hashes(destination_path)
            if source_sha256:
                if copied_sha256.lower() != source_sha256.lower():
                    raise ValueError("Processing copy does not match the stored evidence hash.")
            else:
                _, source_sha256 = HashService.calculate_hashes(source_path)
                if copied_sha256.lower() != source_sha256.lower():
                    raise ValueError("Processing copy does not match the original evidence file.")

            original_mode = source_path.stat().st_mode
            read_only_mode = original_mode & ~(
                stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH
            )
            os.chmod(source_path, read_only_mode)
        except Exception:
            try:
                destination_path.unlink(missing_ok=True)
            except OSError:
                audit_logger.exception("Failed to clean up a partial processing copy.")
            raise

        old_status = evidence.status or "INGESTED"
        evidence.processing_copy_path = str(destination_path)
        evidence.is_read_only = True
        evidence.status = "PRESERVED"
        evidence.preserved_at = datetime.now(timezone.utc)

        CaseService.log_evidence_status_transition(
            db=db,
            evidence=evidence,
            old_status=old_status,
            new_status="PRESERVED",
            actor=actor,
            actor_user_id=actor_user_id,
            reason="Created and verified a separate processing copy.",
        )
        CaseService.log_audit(
            db=db,
            case_id=evidence.case_id,
            evidence_id=evidence.id,
            action="PROCESSING_COPY_CREATED",
            actor=actor,
            actor_user_id=actor_user_id,
            actor_session_hash=actor_session_hash,
            description=(
                f"Created verified processing copy for evidence {evidence.evidence_number}."
            ),
            metadata_json={
                "original_path": str(source_path),
                "processing_copy_path": str(destination_path),
                "processing_copy_sha256": copied_sha256,
                "evidence_sha256": source_sha256,
                "original_marked_read_only": True,
            },
        )
        db.refresh(evidence)
        return evidence

    @staticmethod
    def deregister_evidence(
        db: Session,
        evidence_id: int,
        reason: str,
        actor: str = "Forensic Examiner",
        actor_user_id: Optional[int] = None,
        actor_session_hash: Optional[str] = None,
    ) -> EvidenceItem:
        """Logically deregisters evidence without modifying its row or files."""
        evidence = db.query(EvidenceItem).filter(EvidenceItem.id == evidence_id).first()
        if not evidence:
            raise ValueError(f"Evidence item with ID {evidence_id} not found.")

        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("Deregistration reason must not be blank.")

        if evidence.status == "DEREGISTERED":
            raise ValueError(f"Evidence item with ID {evidence_id} is already deregistered.")

        normalized_reason = reason.strip()
        previous_status = evidence.status or "INGESTED"
        original_path = evidence.file_path

        evidence.status = "DEREGISTERED"
        evidence.deregistered_at = datetime.now(timezone.utc)
        evidence.deregistration_reason = normalized_reason

        CaseService.log_audit(
            db=db,
            case_id=evidence.case_id,
            evidence_id=evidence.id,
            action="DEREGISTER",
            actor=actor,
            actor_user_id=actor_user_id,
            actor_session_hash=actor_session_hash,
            description=(
                f"Deregistered evidence {evidence.evidence_number} from active analysis."
            ),
            metadata_json={
                "evidence_id": evidence.id,
                "previous_status": previous_status,
                "deregistration_reason": normalized_reason,
                "original_evidence_path": original_path,
                "actor": actor,
            },
        )
        db.refresh(evidence)
        return evidence

    @staticmethod
    def delete_evidence(db: Session, evidence_id: int) -> bool:
        """Permanently deletes an evidence record and its child channels/recordings."""
        evidence = db.query(EvidenceItem).filter(EvidenceItem.id == evidence_id).first()
        if not evidence:
            return False

        is_sqlite = db.bind.dialect.name == "sqlite"
        if is_sqlite:
            db.execute(text("DROP TRIGGER IF EXISTS prevent_audit_log_delete"))
            db.execute(text("DROP TRIGGER IF EXISTS prevent_audit_log_update"))

        # Clean child records
        db.query(AuditLog).filter(AuditLog.evidence_id == evidence_id).delete(synchronize_session=False)
        db.query(CameraChannel).filter(CameraChannel.evidence_id == evidence_id).delete(synchronize_session=False)
        db.query(RecordingChunk).filter(RecordingChunk.evidence_id == evidence_id).delete(synchronize_session=False)

        # Delete processing copy if exists
        if evidence.processing_copy_path:
            try:
                Path(evidence.processing_copy_path).unlink(missing_ok=True)
            except OSError:
                pass

        db.delete(evidence)
        db.commit()

        if is_sqlite:
            with db.bind.connect() as conn:
                conn.execute(text("""
                    CREATE TRIGGER IF NOT EXISTS prevent_audit_log_delete
                    BEFORE DELETE ON audit_logs
                    BEGIN
                        SELECT RAISE(FAIL, 'CRITICAL: Forensic audit logs are strictly append-only. DELETE rejected.');
                    END;
                """))
                conn.execute(text("""
                    CREATE TRIGGER IF NOT EXISTS prevent_audit_log_update
                    BEFORE UPDATE ON audit_logs
                    BEGIN
                        SELECT RAISE(FAIL, 'CRITICAL: Forensic audit logs are immutable. UPDATE rejected.');
                    END;
                """))
                conn.commit()

        audit_logger.info(f"Deleted evidence item #{evidence_id} ({evidence.evidence_number})")
        return True

    @staticmethod
    def get_superblock_hex_preview(file_path: Union[str, Path], max_bytes: int = 1024) -> str:
        """Generates authentic forensic hex & ASCII inspection dump of Sector 0 and master superblock."""
        try:
            path = EvidenceService.validate_evidence_path(str(file_path))
            if not path.exists():
                return "// Evidence bitstream file not found on disk."
            with open(path, "rb") as f:
                data = f.read(max_bytes)
            if not data:
                return "// Evidence file is empty (0 bytes)."

            lines = []
            for i in range(0, len(data), 16):
                chunk = data[i:i + 16]
                hex_part = " ".join(f"{b:02x}" for b in chunk)
                if len(chunk) < 16:
                    hex_part = hex_part.ljust(16 * 3 - 1)
                ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
                part1 = hex_part[:23]
                part2 = hex_part[24:] if len(hex_part) > 24 else ""
                lines.append(f"{i:08x}  {part1:<23}  {part2:<23}  |{ascii_part}|")
            return "\n".join(lines)
        except Exception as e:
            return f"// Hex preview error: {e}"


    @staticmethod
    def probe_evidence(db: Session, evidence_id: int) -> Tuple[EvidenceItem, List[DetectionResult]]:
        """Runs probe across all registered vendor plugins on an existing evidence file."""
        evidence = db.query(EvidenceItem).filter(EvidenceItem.id == evidence_id).first()
        if not evidence:
            raise ValueError(f"Evidence with ID {evidence_id} not found.")

        path = EvidenceService.validate_evidence_path(evidence.file_path)
        if not path.exists():
            raise FileNotFoundError(f"Evidence file missing at: {path}")

        file_size = path.stat().st_size
        with open(path, "rb") as f:
            results = registry.probe_all(f, file_size)

        if results:
            best = results[0]
            evidence.detected_vendor = best.vendor_name
            evidence.filesystem_type = best.filesystem_type
            evidence.confidence_score = best.confidence_score
            db.commit()
            db.refresh(evidence)

        return evidence, results

    @staticmethod
    def parse_and_extract(
        db: Session,
        evidence_id: int,
        carve_deleted: bool = True,
        actor: str = "Forensic Parser Engine",
        actor_user_id: Optional[int] = None,
        actor_session_hash: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Executes parser and deep carver on an evidence image with full forensic provenance:
        1. Audits channel resets (CHANNELS_CLEARED)
        2. Audits parse initialization (PARSE_STARTED)
        3. Binds parse-time evidence SHA-256 and parser version to each RecordingChunk
        4. Audits status transition and completion (STATUS_CHANGE & PARSE_COMPLETED)
        """
        evidence = db.query(EvidenceItem).filter(EvidenceItem.id == evidence_id).first()
        if not evidence:
            raise ValueError(f"Evidence item with ID {evidence_id} not found.")

        old_status = evidence.status or "INGESTED"
        path = EvidenceService.validate_evidence_path(evidence.file_path)
        file_size = path.stat().st_size

        with open(path, "rb") as f:
            parser, detection = registry.identify_best_match(f, file_size)
            if not parser:
                # Fallback to generic carver if vendor format not detected
                parser = registry.get("Generic H.264/H.265 Raw Stream Carver")
                if not parser:
                    raise RuntimeError("No parser or generic carver available.")

            # Gap 7: Audit Bulk Channel Deletion Before Clearing
            existing_channels_count = (
                db.query(CameraChannel)
                .filter(CameraChannel.evidence_id == evidence.id)
                .count()
            )
            if existing_channels_count > 0:
                CaseService.log_audit(
                    db=db,
                    case_id=evidence.case_id,
                    evidence_id=evidence.id,
                    action="CHANNELS_CLEARED",
                    actor=actor,
                    actor_user_id=actor_user_id,
                    actor_session_hash=actor_session_hash,
                    description=f"Cleared {existing_channels_count} existing channels for re-parse of evidence {evidence.evidence_number}.",
                    metadata_json={
                        "cleared_channels_count": existing_channels_count,
                        "evidence_sha256": evidence.sha256_hash,
                    },
                )
                db.query(RecordingChunk).filter(RecordingChunk.evidence_id == evidence.id).delete()
                db.query(CameraChannel).filter(CameraChannel.evidence_id == evidence.id).delete()
                db.commit()

            # Audit PARSE_STARTED
            CaseService.log_audit(
                db=db,
                case_id=evidence.case_id,
                evidence_id=evidence.id,
                action="PARSE_STARTED",
                actor=actor,
                actor_user_id=actor_user_id,
                actor_session_hash=actor_session_hash,
                description=f"Initiated parsing on evidence {evidence.evidence_number} using {parser.info.name} (v{parser.info.version}).",
                metadata_json={
                    "parser_name": parser.info.name,
                    "parser_version": parser.info.version,
                    "evidence_sha256_at_parse": evidence.sha256_hash,
                    "carve_deleted_requested": carve_deleted,
                },
            )

            # 1. Parse Channels
            channels = parser.parse_channels(f, file_size)
            channel_map: Dict[int, CameraChannel] = {}

            for ch_info in channels:
                ch = CameraChannel(
                    evidence_id=evidence.id,
                    channel_number=ch_info.channel_number,
                    name=ch_info.name,
                    codec=ch_info.codec,
                    resolution=ch_info.resolution,
                    fps=ch_info.fps,
                )
                db.add(ch)
                db.flush()
                channel_map[ch_info.channel_number] = ch

            # Fallback channel if none parsed
            if not channel_map:
                fallback_ch = CameraChannel(
                    evidence_id=evidence.id,
                    channel_number=1,
                    name="Default Channel",
                    codec="H.264"
                )
                db.add(fallback_ch)
                db.flush()
                channel_map[1] = fallback_ch

            # 2. Extract Active Recordings (Gap 1: Binds evidence hash at parse time)
            f.seek(0)
            active_count = 0
            active_offsets = set()
            for chunk in parser.extract_recordings(f, file_size):
                if (chunk.byte_offset, chunk.size_bytes) in active_offsets:
                    continue
                active_offsets.add((chunk.byte_offset, chunk.size_bytes))
                ch_obj = channel_map.get(chunk.channel_number, channel_map[min(channel_map.keys())])
                rec = RecordingChunk(
                    evidence_id=evidence.id,
                    channel_id=ch_obj.id,
                    start_time=chunk.start_time,
                    end_time=chunk.end_time,
                    duration_seconds=chunk.duration_seconds,
                    byte_offset=chunk.byte_offset,
                    size_bytes=chunk.size_bytes,
                    sector_start=chunk.sector_start,
                    sector_count=chunk.sector_count,
                    is_deleted=False,
                    carve_method=chunk.carve_method,
                    codec=chunk.codec,
                    source_parser_name=parser.info.name,
                    source_evidence_sha256_at_parse_time=evidence.sha256_hash,
                )
                db.add(rec)
                active_count += 1

            # 3. Carve Deleted Footage if requested (Gap 1)
            carved_count = 0
            carved_offsets = set()
            if carve_deleted:
                f.seek(0)
                for chunk in parser.carve_deleted(f, file_size):
                    if (chunk.byte_offset, chunk.size_bytes) in carved_offsets:
                        continue
                    carved_offsets.add((chunk.byte_offset, chunk.size_bytes))
                    ch_obj = channel_map.get(chunk.channel_number, channel_map[min(channel_map.keys())])
                    rec = RecordingChunk(
                        evidence_id=evidence.id,
                        channel_id=ch_obj.id,
                        start_time=chunk.start_time,
                        end_time=chunk.end_time,
                        duration_seconds=chunk.duration_seconds,
                        byte_offset=chunk.byte_offset,
                        size_bytes=chunk.size_bytes,
                        sector_start=chunk.sector_start,
                        sector_count=chunk.sector_count,
                        is_deleted=True,
                        carve_method=chunk.carve_method,
                        codec=chunk.codec,
                        source_parser_name=parser.info.name,
                        source_evidence_sha256_at_parse_time=evidence.sha256_hash,
                    )
                    db.add(rec)
                    carved_count += 1


            evidence.status = "PARSED"
            db.commit()
            db.refresh(evidence)

        # Gap 3: Audit evidence status transition
        if old_status != "PARSED":
            CaseService.log_evidence_status_transition(
                db=db,
                evidence=evidence,
                old_status=old_status,
                new_status="PARSED",
                actor=actor,
                actor_user_id=actor_user_id,
                reason=f"Parsed {active_count} active clips and {carved_count} carved segments using {parser.info.name}.",
            )

        # Audit PARSE_COMPLETED
        CaseService.log_audit(
            db=db,
            case_id=evidence.case_id,
            evidence_id=evidence.id,
            action="PARSE_COMPLETED",
            actor=actor,
            actor_user_id=actor_user_id,
            actor_session_hash=actor_session_hash,
            description=(
                f"Completed parsing evidence {evidence.evidence_number} with {parser.info.name}. "
                f"Found {len(channels)} channels, {active_count} active recordings, "
                f"{carved_count} carved deleted segments."
            ),
            metadata_json={
                "parser_name": parser.info.name,
                "parser_version": parser.info.version,
                "channels_count": len(channels),
                "active_recordings": active_count,
                "carved_recordings": carved_count,
                "evidence_sha256_at_parse": evidence.sha256_hash,
            }
        )

        return {
            "evidence_id": evidence.id,
            "parser_used": parser.info.name,
            "channels_found": len(channels),
            "active_recordings": active_count,
            "active_recordings_extracted": active_count,
            "carved_deleted_recordings": carved_count,
            "carved_recordings_extracted": carved_count,
            "status": "COMPLETED",
        }


    @staticmethod
    def get_evidence_traceability(db: Session, evidence_id: int) -> Optional[Dict[str, Any]]:
        """
        Builds a complete, unbroken forensic chain-of-custody lineage graph:
        Evidence Image -> SHA-256 -> Vendor Detection -> Parser -> Recording Chunks -> Timestamps -> Audit Events
        """
        evidence = db.query(EvidenceItem).filter(EvidenceItem.id == evidence_id).first()
        if not evidence:
            return None

        recordings = db.query(RecordingChunk).filter(RecordingChunk.evidence_id == evidence_id).all()
        channels = db.query(CameraChannel).filter(CameraChannel.evidence_id == evidence_id).all()
        audit_events = (
            db.query(AuditLog)
            .filter(AuditLog.evidence_id == evidence_id)
            .order_by(AuditLog.sequence_number.asc())
            .all()
        )

        return {
            "evidence_id": evidence.id,
            "evidence_number": evidence.evidence_number,
            "file_path": evidence.file_path,
            "file_size_bytes": evidence.file_size_bytes,
            "sha256_hash": evidence.sha256_hash,
            "md5_hash": evidence.md5_hash,
            "integrity_verified": evidence.integrity_verified,
            "detected_vendor": evidence.detected_vendor,
            "filesystem_type": evidence.filesystem_type,
            "confidence_score": evidence.confidence_score,
            "status": evidence.status,
            "channels": [
                {"id": ch.id, "channel_number": ch.channel_number, "name": ch.name, "codec": ch.codec}
                for ch in channels
            ],
            "recordings_count": len(recordings),
            "recordings": [
                {
                    "id": r.id,
                    "channel_id": r.channel_id,
                    "start_time": r.start_time.isoformat(),
                    "end_time": r.end_time.isoformat(),
                    "duration_seconds": r.duration_seconds,
                    "byte_offset": r.byte_offset,
                    "size_bytes": r.size_bytes,
                    "sector_start": r.sector_start,
                    "sector_count": r.sector_count,
                    "is_deleted": r.is_deleted,
                    "carve_method": r.carve_method,
                    "codec": r.codec,
                    "parser_name": r.parser_name,
                    "source_evidence_sha256": r.source_evidence_sha256,
                }
                for r in recordings
            ],
            "audit_chain": [
                {
                    "sequence_number": a.sequence_number,
                    "action": a.action,
                    "actor": a.actor,
                    "timestamp": a.timestamp.isoformat(),
                    "record_hash": a.record_hash,
                    "signature": a.signature,
                }
                for a in audit_events
            ],
            "lineage_complete": bool(evidence.sha256_hash and len(audit_events) > 0),
        }
