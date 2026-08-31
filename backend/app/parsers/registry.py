from typing import Dict, List, Optional, Type, BinaryIO, Tuple
from pathlib import Path
from app.parsers.base import BaseDVRParser
from app.schemas.parser import DetectionResult, ParserInfo
from app.core.logging import audit_logger


class ParserRegistry:
    """Singleton Registry managing vendor DVR/NVR parser plugins."""

    _instance: Optional["ParserRegistry"] = None
    _parsers: Dict[str, BaseDVRParser] = {}

    def __new__(cls) -> "ParserRegistry":
        if cls._instance is None:
            cls._instance = super(ParserRegistry, cls).__new__(cls)
            cls._instance._parsers = {}
        return cls._instance

    def register(self, parser_class: Type[BaseDVRParser]) -> None:
        """Registers a parser plugin class instance."""
        parser = parser_class()
        info = parser.info
        self._parsers[info.name] = parser
        audit_logger.info(f"Registered DVR parser plugin: {info.name} (v{info.version})")

    def get(self, name: str) -> Optional[BaseDVRParser]:
        """Retrieves a parser by plugin name."""
        return self._parsers.get(name)

    def list_parsers(self) -> List[ParserInfo]:
        """Returns metadata list of all registered parsers."""
        return [p.info for p in self._parsers.values()]

    def probe_all(self, stream: BinaryIO, file_size: int) -> List[DetectionResult]:
        """Runs probe across all registered parsers and returns detection results."""
        results: List[DetectionResult] = []
        for name, parser in self._parsers.items():
            stream.seek(0)
            try:
                result = parser.probe(stream, file_size)
                if result.detected:
                    results.append(result)
            except Exception as e:
                audit_logger.warning(f"Error probing with parser {name}: {e}")
        
        # Sort by confidence descending
        results.sort(key=lambda x: x.confidence_score, reverse=True)
        return results

    def identify_best_match(
        self, stream: BinaryIO, file_size: int
    ) -> Tuple[Optional[BaseDVRParser], Optional[DetectionResult]]:
        """Identifies the highest confidence parser for a given binary stream."""
        results = self.probe_all(stream, file_size)
        if not results:
            return None, None
        
        best_result = results[0]
        # Find matching parser
        for parser in self._parsers.values():
            if parser.info.name == best_result.vendor_name or best_result.vendor_name in parser.info.supported_vendors:
                return parser, best_result
        return None, best_result


# Singleton instance
registry = ParserRegistry()


def register_parser(cls: Type[BaseDVRParser]) -> Type[BaseDVRParser]:
    """Decorator to automatically register a DVR parser plugin."""
    registry.register(cls)
    return cls
