"""
FastAPI Endpoints for Parallel Multi-Core Carving and On-Scene Quick Triage.
"""
from typing import List, Dict, Any, Optional
from pathlib import Path
from fastapi import APIRouter, HTTPException, Query, BackgroundTasks
from pydantic import BaseModel

from app.plugins.sdk.parallel_carver import ParallelCarver, CarveStats
from app.plugins.sdk.triage import QuickTriageCarver
from app.parsers.registry import registry

router = APIRouter()


class ParallelCarveRequest(BaseModel):
    file_path: str
    chunk_size_mb: int = 32
    overlap_kb: int = 64
    max_workers: Optional[int] = 4


class QuickTriageRequest(BaseModel):
    file_path: str
    time_window_hours: float = 24.0


@router.post("/parallel-carve")
def start_parallel_carve(payload: ParallelCarveRequest):
    """
    Executes high-throughput multi-core parallel carving on a raw disk image file.
    """
    p = Path(payload.file_path).resolve()
    if not p.exists() or not p.is_file():
        raise HTTPException(status_code=404, detail=f"Evidence file not found: {payload.file_path}")

    carver = ParallelCarver(
        chunk_size_mb=payload.chunk_size_mb,
        overlap_kb=payload.overlap_kb,
        max_workers=payload.max_workers,
    )

    last_stats = CarveStats()
    def on_progress(s: CarveStats):
        nonlocal last_stats
        last_stats = s

    chunks = list(carver.carve_file(str(p), progress_callback=on_progress))

    return {
        "status": "COMPLETED",
        "total_clips_recovered": len(chunks),
        "throughput_mb_s": round(last_stats.throughput_mb_s, 2),
        "elapsed_seconds": round(last_stats.elapsed_seconds, 3),
        "channels_detected": last_stats.channels_detected,
        "recovered_chunks": [
            {
                "channel": c.channel_number,
                "start_time": c.start_time.isoformat(),
                "end_time": c.end_time.isoformat(),
                "duration_seconds": c.duration_seconds,
                "byte_offset": c.byte_offset,
                "size_bytes": c.size_bytes,
                "carve_method": c.carve_method,
                "metadata": c.metadata,
            }
            for c in chunks[:50]  # Return sample of first 50 chunks
        ],
    }


@router.post("/quick-triage")
def execute_quick_triage(payload: QuickTriageRequest):
    """
    Rapid on-scene triage prioritizing evidence within the specified time window (last 24-48h).
    """
    p = Path(payload.file_path).resolve()
    if not p.exists() or not p.is_file():
        raise HTTPException(status_code=404, detail=f"Evidence file not found: {payload.file_path}")

    file_size = p.stat().st_size
    triage = QuickTriageCarver(time_window_hours=payload.time_window_hours)

    with open(p, "rb") as f:
        chunks = list(triage.triage_stream(f, file_size))

    return {
        "status": "COMPLETED",
        "time_window_hours": payload.time_window_hours,
        "priority_clips_found": len(chunks),
        "clips": [
            {
                "channel": c.channel_number,
                "start_time": c.start_time.isoformat(),
                "end_time": c.end_time.isoformat(),
                "duration_seconds": c.duration_seconds,
                "priority": c.metadata.get("triage_priority", "HIGH"),
                "byte_offset": c.byte_offset,
                "size_bytes": c.size_bytes,
            }
            for c in chunks
        ],
    }
