from typing import Optional, List, Dict, Any
from pydantic import BaseModel


class DetectionResult(BaseModel):
    """Result of running a vendor parser probe against raw media."""
    detected: bool
    vendor_name: str
    filesystem_type: str
    confidence_score: int  # 0 to 100
    matched_signature: Optional[str] = None
    sector_size: int = 512
    total_channels_detected: int = 0
    details: Dict[str, Any] = {}


class ParserInfo(BaseModel):
    """Metadata describing a registered vendor parser plugin."""
    name: str
    version: str
    supported_vendors: List[str]
    supported_filesystems: List[str]
    description: str
    can_carve_deleted: bool = True
