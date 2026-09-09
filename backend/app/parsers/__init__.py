"""Modular DVR/NVR Vendor Parser Framework."""

from app.parsers.base import BaseDVRParser, ChannelInfo, ExtractedChunk
from app.parsers.registry import registry, register_parser, ParserRegistry
from app.parsers.dahua_dhfs import DahuaDHFSParser
from app.parsers.hikvision_hikfs import HikvisionHIKFSParser
from app.parsers.generic_carver import GenericNALCarver

# Vendor Parser Plugins
from app.plugins.cpplus.parser import CPPlusDHFSPlugin
from app.plugins.uniview.parser import UniviewParser
from app.plugins.dahua.parser import DahuaDHFSPlugin
from app.plugins.hikvision.parser import HikvisionHIKFSPlugin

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
    "CPPlusDHFSPlugin",
    "UniviewParser",
    "DahuaDHFSPlugin",
    "HikvisionHIKFSPlugin",
]
