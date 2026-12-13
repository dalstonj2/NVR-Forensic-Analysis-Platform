from datetime import datetime, timezone
from typing import Optional, List
from pydantic import BaseModel, ConfigDict, field_serializer


class CaseBase(BaseModel):
    case_number: str
    title: str
    examiner_name: str
    description: Optional[str] = None
    
    # Statutory Indian Criminal Justice Fields (BSA 2023 / BNSS 2023)
    fir_number: Optional[str] = None
    police_station: Optional[str] = None
    district_state: Optional[str] = None
    court_name: Optional[str] = None
    seizure_panchnama_no: Optional[str] = None
    investigating_officer_name: Optional[str] = None
    investigating_officer_badge: Optional[str] = None


class CaseCreate(CaseBase):
    pass


class CaseUpdate(BaseModel):
    """Update non-custodial metadata only. Examiner is immutable."""
    title: Optional[str] = None
    description: Optional[str] = None
    fir_number: Optional[str] = None
    police_station: Optional[str] = None
    district_state: Optional[str] = None
    court_name: Optional[str] = None
    seizure_panchnama_no: Optional[str] = None
    investigating_officer_name: Optional[str] = None
    investigating_officer_badge: Optional[str] = None


class CustodyTransferRequest(BaseModel):
    """Formal chain-of-custody transfer request to reassign case responsibility."""
    new_examiner_name: str
    reason: str
    transferred_by: Optional[str] = None


class CaseResponse(CaseBase):
    id: int
    created_at: datetime
    updated_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)

    @field_serializer("created_at", "updated_at")
    def serialize_case_datetimes(self, dt: Optional[datetime], _info):
        if dt is None:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()
