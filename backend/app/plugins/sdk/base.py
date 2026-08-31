"""
DVR/NVR Forensic SDK — Base Parser Interface & Type Re-exports
Provides core abstractions for Phase 2 vendor filesystem parsers.
"""
from app.parsers.base import (
    BaseDVRParser,
    ChannelInfo,
    ExtractedChunk,
)
from app.parsers.registry import register_parser, registry, ParserRegistry
from app.schemas.parser import DetectionResult, ParserInfo

__all__ = [
    "BaseDVRParser",
    "ChannelInfo",
    "ExtractedChunk",
    "DetectionResult",
    "ParserInfo",
    "register_parser",
    "registry",
    "ParserRegistry",
]
