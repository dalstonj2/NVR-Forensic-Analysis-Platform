import pytest
import hashlib
from pathlib import Path
from app.services.hash_service import HashService

SAMPLE_DIR = Path(__file__).resolve().parent.parent.parent / "sample_evidence"


def test_hash_service_calculation(tmp_path):
    # Create test file with known content
    test_file = tmp_path / "test_evidence.raw"
    test_bytes = b"Multi-Vendor DVR/NVR Forensic Evidence Data" * 1000
    test_file.write_bytes(test_bytes)

    expected_md5 = hashlib.md5(test_bytes).hexdigest()
    expected_sha256 = hashlib.sha256(test_bytes).hexdigest()

    calc_md5, calc_sha256 = HashService.calculate_hashes(test_file, chunk_size=512)

    assert calc_md5 == expected_md5
    assert calc_sha256 == expected_sha256
    assert HashService.verify_integrity(test_file, expected_sha256) is True
    assert HashService.verify_integrity(test_file, "0000000000000000000000000000000000000000000000000000000000000000") is False


def test_hash_service_missing_file():
    with pytest.raises(FileNotFoundError):
        HashService.calculate_hashes(Path("/nonexistent/file.raw"))
