from fastapi import APIRouter, Depends
from app.api.deps import get_current_user
from app.api.v1 import auth, cases, evidence, parsers, timeline, integrity, carver, anomaly, acquisition

api_router = APIRouter()

# Public Authentication Endpoints
api_router.include_router(auth.router, prefix="/auth", tags=["Authentication"])

# Protected Forensic Operations (Requires valid JWT Bearer Token)
api_router.include_router(cases.router, prefix="/cases", tags=["Cases"], dependencies=[Depends(get_current_user)])
api_router.include_router(evidence.router, prefix="/evidence", tags=["Evidence"], dependencies=[Depends(get_current_user)])
api_router.include_router(acquisition.router, prefix="/acquisition", tags=["Physical Disk Acquisition"], dependencies=[Depends(get_current_user)])
api_router.include_router(parsers.router, prefix="/parsers", tags=["Parsers"], dependencies=[Depends(get_current_user)])
api_router.include_router(timeline.router, prefix="/timeline", tags=["Timeline"], dependencies=[Depends(get_current_user)])
api_router.include_router(integrity.router, prefix="/integrity", tags=["Forensic Integrity"], dependencies=[Depends(get_current_user)])
api_router.include_router(carver.router, prefix="/carver", tags=["Parallel Carver"], dependencies=[Depends(get_current_user)])
api_router.include_router(anomaly.router, prefix="/anomaly", tags=["LLM Anomaly Review"], dependencies=[Depends(get_current_user)])

