from pathlib import Path
from app.parsers.registry import registry
from app.parsers.dahua_dhfs import DahuaDHFSParser
from app.parsers.hikvision_hikfs import HikvisionHIKFSParser
from app.parsers.generic_carver import GenericNALCarver

SAMPLE_DIR = Path(__file__).resolve().parent.parent.parent / "sample_evidence"


def test_dahua_deleted_frame_carving():
    sample_file = SAMPLE_DIR / "sample_dahua_dhfs.raw"
    parser = registry.get("Dahua/CP Plus (DHFS/DHAV)")
    assert parser is not None

    file_size = sample_file.stat().st_size
    with open(sample_file, "rb") as f:
        carved = list(parser.carve_deleted(f, file_size))
        assert len(carved) > 0
        for chunk in carved:
            assert chunk.is_deleted is True
            assert chunk.carve_method == "DHAV_SECTOR_CARVER"


def test_hikvision_deleted_packet_carving():
    sample_file = SAMPLE_DIR / "sample_hikvision_hikfs.raw"
    parser = registry.get("Hikvision (HIKFS/IFS)")
    assert parser is not None

    file_size = sample_file.stat().st_size
    with open(sample_file, "rb") as f:
        carved = list(parser.carve_deleted(f, file_size))
        assert len(carved) > 0
        for chunk in carved:
            assert chunk.is_deleted is True
            assert chunk.carve_method == "HIKFS_DELETED_CARVER"


def test_generic_nal_carver():
    sample_file = SAMPLE_DIR / "sample_raw_carve.raw"
    carver = registry.get("Generic H.264/H.265 Raw Stream Carver")
    assert carver is not None

    file_size = sample_file.stat().st_size
    with open(sample_file, "rb") as f:
        detection = carver.probe(f, file_size)
        assert detection.detected is True

        f.seek(0)
        carved_chunks = list(carver.carve_deleted(f, file_size))
        assert len(carved_chunks) >= 2
        for chunk in carved_chunks:
            assert chunk.is_deleted is True
            assert chunk.carve_method == "RAW_NAL_CARVER"
