from pathlib import Path
from app.parsers.registry import registry
from app.parsers.dahua_dhfs import DahuaDHFSParser
from app.parsers.hikvision_hikfs import HikvisionHIKFSParser

SAMPLE_DIR = Path(__file__).resolve().parent.parent.parent / "sample_evidence"


def test_registry_registration():
    parsers = registry.list_parsers()
    parser_names = [p.name for p in parsers]
    assert "Dahua/CP Plus (DHFS/DHAV)" in parser_names
    assert "Hikvision (HIKFS/IFS)" in parser_names
    assert "Generic H.264/H.265 Raw Stream Carver" in parser_names


def test_dahua_parser_identification_and_extraction():
    sample_file = SAMPLE_DIR / "sample_dahua_dhfs.raw"
    assert sample_file.exists()

    file_size = sample_file.stat().st_size
    with open(sample_file, "rb") as f:
        parser, detection = registry.identify_best_match(f, file_size)

        assert parser is not None
        assert isinstance(parser, DahuaDHFSParser)
        assert detection.detected is True
        assert detection.vendor_name == "Dahua/CP Plus (DHFS/DHAV)"
        assert detection.confidence_score >= 90

        # Test Channel Extraction
        f.seek(0)
        channels = parser.parse_channels(f, file_size)
        assert len(channels) >= 2

        # Test Active Video Chunks
        f.seek(0)
        active_chunks = list(parser.extract_recordings(f, file_size))
        assert len(active_chunks) > 0
        for chunk in active_chunks:
            assert chunk.is_deleted is False
            assert chunk.byte_offset >= 0


def test_hikvision_parser_identification_and_extraction():
    sample_file = SAMPLE_DIR / "sample_hikvision_hikfs.raw"
    assert sample_file.exists()

    file_size = sample_file.stat().st_size
    with open(sample_file, "rb") as f:
        parser, detection = registry.identify_best_match(f, file_size)

        assert parser is not None
        assert isinstance(parser, HikvisionHIKFSParser)
        assert detection.detected is True
        assert detection.vendor_name == "Hikvision (HIKFS/IFS)"
        assert detection.confidence_score >= 90

        # Test Channel Extraction (Superblock configures 4 channels)
        f.seek(0)
        channels = parser.parse_channels(f, file_size)
        assert len(channels) == 4

        # Test Active Video Chunks
        f.seek(0)
        active_chunks = list(parser.extract_recordings(f, file_size))
        assert len(active_chunks) > 0


def test_probe_upload_endpoint(client, auth_headers):
    sample_file = SAMPLE_DIR / "sample_hikvision_hikfs.raw"
    assert sample_file.exists()
    with open(sample_file, "rb") as f:
        response = client.post(
            "/api/v1/parsers/probe-upload",
            files={"file": ("sample_hikvision_hikfs.raw", f, "application/octet-stream")},
            headers=auth_headers
        )
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) > 0
    assert data[0]["vendor_name"] == "Hikvision (HIKFS/IFS)"

