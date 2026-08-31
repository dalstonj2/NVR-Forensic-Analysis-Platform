# Multi-Vendor DVR/NVR Forensic Analysis Tool

A standardized, evidence-preserving forensic analysis platform for surveillance DVR/NVR systems (Hikvision, Dahua, CP Plus, and generic surveillance streams).

---

## Key Features

1. **Evidence Integrity & Read-Only Handling**:
   - Streaming **MD5** & **SHA-256** hash generation (memory-safe for multi-gigabyte disk dumps).
   - Re-verification checks ensuring zero byte alteration throughout the investigation.
   - Immutable **Chain-of-Custody Audit Logs** recording every investigator action.

2. **Modular Vendor Parser Plugins**:
   - Dynamic plugin registry (`@register_parser`) for easy extensibility.
   - **Dahua / CP Plus (`DHFS` / `DHAV`)**: Identifies superblocks, frame headers (`0x44484156`), packed 32-bit timestamps, channels, and deleted sectors (`0xFE`).
   - **Hikvision (`HIKFS` / `IFS`)**: Identifies `HIKF` superblocks, partition layouts, `HKVS` video packets, and deleted frames (`0xFF`).
   - **Generic H.264/H.265 NAL Unit Carver**: Recovers orphaned video streams (`0x00000001` SPS, PPS, IDR frames) from unallocated space.

3. **Multi-Camera Synchronized Timeline**:
   - Aggregates video chunks across multiple channels into a chronological timeline with support for active and recovered deleted segments.

4. **REST API**:
   - Built on FastAPI with OpenAPI/Swagger interactive documentation.

---

## Directory Structure

```
dvr-nvr-forensics/
├── backend/
│   ├── app/
│   │   ├── api/              # FastAPI v1 REST routes (Cases, Evidence, Parsers, Timeline)
│   │   ├── core/             # Settings, Database connection, Forensic Audit Logging
│   │   ├── models/           # SQLAlchemy Entities (Case, EvidenceItem, Channel, RecordingChunk, AuditLog)
│   │   ├── parsers/          # BaseDVRParser, Registry, Dahua/CP Plus, Hikvision, Generic Carver
│   │   ├── schemas/          # Pydantic validation schemas
│   │   ├── services/         # HashService, CaseService, EvidenceService
│   │   └── main.py           # FastAPI Application Entrypoint
│   ├── tests/                # Automated pytest unit & integration test suite
│   ├── requirements.txt      # Python dependencies
│   └── pytest.ini            # Pytest configuration
├── sample_evidence/
│   └── generate_samples.py   # Synthetic raw disk image generator
└── README.md
```

---

## Quickstart Guide

### 1. Setup Environment
```bash
cd backend
source .venv/bin/activate
pip install -r requirements.txt
pip install pytest httpx pytest-asyncio
```

### 2. Generate Synthetic Forensic Disk Images
```bash
python sample_evidence/generate_samples.py
```
This generates 3 synthetic disk images with genuine vendor headers:
- `sample_evidence/sample_dahua_dhfs.raw`
- `sample_evidence/sample_hikvision_hikfs.raw`
- `sample_evidence/sample_raw_carve.raw`

### 3. Run Automated Tests
```bash
PYTHONPATH=backend pytest backend/tests -v
```

### 4. Start the API Server
```bash
PYTHONPATH=backend uvicorn app.main:app --app-dir backend --reload --port 8000
```
Interactive OpenAPI Swagger docs will be accessible at:
[http://localhost:8000/docs](http://localhost:8000/docs)

---

## Extending with New Vendor Parsers

To add a new vendor format (e.g. Honeywell or Uniview), create a new file in `backend/app/parsers/` inheriting from `BaseDVRParser`:

```python
from app.parsers.base import BaseDVRParser, ChannelInfo, ExtractedChunk
from app.parsers.registry import register_parser
from app.schemas.parser import DetectionResult, ParserInfo

@register_parser
class MyVendorParser(BaseDVRParser):
    @property
    def info(self) -> ParserInfo:
        return ParserInfo(
            name="MyVendor DVR",
            version="1.0.0",
            supported_vendors=["MyVendor"],
            supported_filesystems=["MYFS"],
            description="Parser for MyVendor surveillance systems.",
        )

    # Implement probe, parse_channels, extract_recordings, and carve_deleted...
```
The registry will automatically detect, probe, and route evidence to your parser.
