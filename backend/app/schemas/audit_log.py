from datetime import datetime
from typing import Optional, Dict, Any
from pydantic import BaseModel, ConfigDict


class AuditLogResponse(BaseModel):
    id: int
    case_id: int
    evidence_id: Optional[int] = None
    sequence_number: int
    step_index: int
    action: str
    actor: str
    actor_user_id: Optional[int] = None
    actor_session_hash: Optional[str] = None
    timestamp: datetime
    description: str
    metadata_json: Optional[Dict[str, Any]] = None
    metadata_hmac: Optional[str] = None
    previous_log_hash: Optional[str] = None
    prev_entry_hash: Optional[str] = None
    record_hash: str
    row_hmac: Optional[str] = None
    signature: str

    model_config = ConfigDict(from_attributes=True)



class AuditChainVerificationResponse(BaseModel):
    case_id: int
    chain_valid: bool
    verified_entries: int
    head_hash: Optional[str] = None
    tampered_entry_id: Optional[int] = None
    error: Optional[str] = None
    message: str

