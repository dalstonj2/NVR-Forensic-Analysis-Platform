"""Modular DVR/NVR Vendor Parser Framework."""

from app.parsers.base import BaseDVRParser, ChannelInfo, ExtractedChunk
from app.parsers.registry import registry, register_parser, ParserRegistry
from app.parsers.dahua_dhfs import DahuaDHFSParser
from app.parsers.hikvision_hikfs import HikvisionHIKFSParser
from app.parsers.generic_carver import GenericNALCarver

# Load vendor parser plugins into registry
def _load_plugins():
    import app.plugins.cpplus.parser
    import app.plugins.uniview.parser
    import app.plugins.dahua.parser
    import app.plugins.hikvision.parser

_load_plugins()

__all__ = [
    "BaseDVRParser",
    "ChannelInfo",
    "ExtractedChunk",
    "registry",
    "register_parser",
    "ParserRegistry",
    "DahuaDHFSParser",
    "HikvisionHIKFSParser",
    "GenericNALCarver",
]

