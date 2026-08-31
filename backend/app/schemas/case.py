from datetime import datetime
from typing import Optional, List
from pydantic import BaseModel, ConfigDict


class CaseBase(BaseModel):
    case_number: str
    title: str
    examiner_name: str
    description: Optional[str] = None


class CaseCreate(CaseBase):
    pass


class CaseUpdate(BaseModel):
    """Update non-custodial metadata only (title, description). Examiner is immutable."""
    title: Optional[str] = None
    description: Optional[str] = None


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
