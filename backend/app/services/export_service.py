"""
CASE / UCO (Unified Cyber Ontology) Standard Forensic Exporter
Converts Case metadata, Evidence objects, Cryptographic Hashes, and Audit Chains
into the international CASE/UCO JSON-LD interoperability format (NIST standard).
Compatible with EnCase, FTK, Autopsy, and Magnet AXIOM.
"""
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from datetime import datetime, timezone
import uuid

from app.models.case import Case
from app.models.evidence import EvidenceItem
from app.models.audit_log import AuditLog


class CaseUCOExportService:
    """Service to export investigations into JSON-LD CASE/UCO ontology format."""

    @staticmethod
    def export_case(db: Session, case_id: int) -> Dict[str, Any]:
        case = db.query(Case).filter(Case.id == case_id).first()
        if not case:
            raise ValueError(f"Case ID {case_id} not found.")

        evidence_items = db.query(EvidenceItem).filter(EvidenceItem.case_id == case_id).all()
        audit_logs = db.query(AuditLog).filter(AuditLog.case_id == case_id).order_by(AuditLog.sequence_number.asc()).all()

        graph_nodes: List[Dict[str, Any]] = []

        # 1. Identity Node (Lead Examiner)
        examiner_uuid = f"identity-{uuid.uuid4()}"
        graph_nodes.append({
            "@id": f"urn:uuid:{examiner_uuid}",
            "@type": "uco-identity:Person",
            "uco-core:name": case.examiner_name,
            "uco-identity:agentStatus": "Active Forensic Examiner"
        })

        # 2. Investigation Case Node
        case_uuid = f"case-{case.case_number}"
        investigation_node: Dict[str, Any] = {
            "@id": f"urn:uuid:{case_uuid}",
            "@type": "uco-investigation:Investigation",
            "uco-core:name": case.title,
            "uco-core:description": case.description or "Digital CCTV/DVR Forensic Analysis",
            "case-investigation:investigationForm": "Digital Video Forensics",
            "case-investigation:focus": "Surveillance Bitstream Recovery & Integrity Proof",
            "uco-core:startTime": case.created_at.isoformat(),
            "case-investigation:leadExaminer": {"@id": f"urn:uuid:{examiner_uuid}"},
            "statutoryMetadata": {
                "firNumber": case.fir_number or "N/A",
                "policeStation": case.police_station or "N/A",
                "districtState": case.district_state or "N/A",
                "courtJurisdiction": case.court_name or "N/A",
                "seizurePanchnama": case.seizure_panchnama_no or "N/A",
                "investigatingOfficer": case.investigating_officer_name or "N/A",
                "investigatingOfficerBadge": case.investigating_officer_badge or "N/A",
            }
        }
        graph_nodes.append(investigation_node)

        # 3. Evidence Item Nodes (Observables & Hashes)
        evidence_refs = []
        for ev in evidence_items:
            ev_uuid = f"evidence-{ev.id}-{ev.evidence_number}"
            evidence_refs.append({"@id": f"urn:uuid:{ev_uuid}"})

            # Hash Objects
            hashes = []
            if ev.sha256_hash:
                hashes.append({
                    "@type": "uco-types:Hash",
                    "uco-types:hashMethod": "SHA-256",
                    "uco-types:hashValue": ev.sha256_hash
                })
            if ev.md5_hash:
                hashes.append({
                    "@type": "uco-types:Hash",
                    "uco-types:hashMethod": "MD5",
                    "uco-types:hashValue": ev.md5_hash
                })

            # Disk / File Observable
            graph_nodes.append({
                "@id": f"urn:uuid:{ev_uuid}",
                "@type": "uco-observable:ObservableObject",
                "uco-core:name": ev.evidence_number,
                "uco-core:hasFacet": [
                    {
                        "@type": "uco-observable:FileFacet",
                        "uco-observable:filePath": ev.file_path,
                        "uco-observable:sizeInBytes": ev.file_size_bytes or 0,
                        "uco-observable:hash": hashes,
                    },
                    {
                        "@type": "uco-observable:RasterPictureFacet",
                        "detectedVendor": ev.detected_vendor or "Generic DVR",
                        "filesystemType": ev.filesystem_type or "Raw Bitstream",
                        "confidenceScore": ev.confidence_score or 1.0,
                    }
                ],
                "custodyState": {
                    "status": ev.status,
                    "isReadOnly": ev.is_read_only,
                    "integrityVerified": ev.integrity_verified,
                    "ingestedAt": ev.ingested_at.isoformat() if ev.ingested_at else None,
                    "preservedAt": ev.preserved_at.isoformat() if ev.preserved_at else None,
                    "processingCopyPath": ev.processing_copy_path,
                }
            })

        investigation_node["case-investigation:relevantObjects"] = evidence_refs

        # 4. Chain of Custody Audit Events (Actions)
        action_refs = []
        for log in audit_logs:
            action_uuid = f"action-{log.id}-seq-{log.sequence_number}"
            action_refs.append({"@id": f"urn:uuid:{action_uuid}"})

            graph_nodes.append({
                "@id": f"urn:uuid:{action_uuid}",
                "@type": "case-investigation:InvestigativeAction",
                "uco-core:name": log.action,
                "uco-core:description": log.description,
                "uco-core:startTime": log.timestamp.isoformat(),
                "case-investigation:performer": log.actor,
                "custodyChain": {
                    "sequenceNumber": log.sequence_number,
                    "recordHash": log.record_hash,
                    "previousLogHash": log.previous_log_hash,
                    "rowHmac": log.row_hmac,
                    "metadata": log.metadata_json or {}
                }
            })

        investigation_node["case-investigation:investigativeActions"] = action_refs

        # Standard CASE / UCO Root Object
        return {
            "@context": {
                "@vocab": "https://ontology.unifiedcyberontology.org/uco/",
                "uco-core": "https://ontology.unifiedcyberontology.org/uco/core/",
                "uco-identity": "https://ontology.unifiedcyberontology.org/uco/identity/",
                "uco-investigation": "https://ontology.unifiedcyberontology.org/uco/investigation/",
                "case-investigation": "https://ontology.caseontology.org/core/investigation/",
                "uco-observable": "https://ontology.unifiedcyberontology.org/uco/observable/",
                "uco-types": "https://ontology.unifiedcyberontology.org/uco/types/",
                "xsd": "http://www.w3.org/2001/XMLSchema#"
            },
            "@graph": graph_nodes,
            "exportMetadata": {
                "formatStandard": "CASE-UCO v1.3.0",
                "exportedAt": datetime.now(timezone.utc).isoformat(),
                "generator": "Multi-Vendor DVR/NVR Forensic Platform (BSA 2023 Compliant)",
                "totalNodes": len(graph_nodes)
            }
        }
