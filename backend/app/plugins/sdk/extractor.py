"""
DVR/NVR Forensic SDK — Video Stream Extraction Helpers
Provides safe, streaming byte extraction to disk for carving and recovery pipelines.
"""
from pathlib import Path
from typing import BinaryIO, Union

PathLike = Union[str, Path]


def extract_bytes_to_file(
    stream: BinaryIO,
    byte_offset: int,
    size_bytes: int,
    output_path: PathLike,
    chunk_size: int = 1024 * 1024,
) -> Path:
    """
    Extracts a specific byte range from a binary stream and writes it to an output file.

    Args:
        stream: Seekable binary input stream.
        byte_offset: Starting byte offset in the stream.
        size_bytes: Total number of bytes to extract.
        output_path: Destination file path on disk.
        chunk_size: Streaming chunk size in bytes (default 1 MB).

    Returns:
        Resolved Path object pointing to the written output file.
    """
    out = Path(output_path).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)

    stream.seek(byte_offset)
    bytes_remaining = size_bytes

    with open(out, "wb") as f_out:
        while bytes_remaining > 0:
            to_read = min(chunk_size, bytes_remaining)
            chunk = stream.read(to_read)
            if not chunk:
                break
            f_out.write(chunk)
            bytes_remaining -= len(chunk)

    return out
