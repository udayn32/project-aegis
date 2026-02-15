"""
Project Aegis - Base Parser
Abstract base class for all log format parsers.
"""

from abc import ABC, abstractmethod
from typing import Generator
from app.models.schemas import OCSFEvent


class BaseParser(ABC):
    """Abstract base for log parsers. All parsers yield OCSF-normalized events."""

    def __init__(self, source_file: str):
        self.source_file = source_file
        self.parse_errors: list[str] = []
        self.events_parsed: int = 0

    @abstractmethod
    def parse(self) -> Generator[OCSFEvent, None, None]:
        """Parse the log file and yield OCSFEvent objects."""
        pass

    @abstractmethod
    def detect_format(self) -> bool:
        """Return True if this parser can handle the given file."""
        pass

    def get_stats(self) -> dict:
        return {
            "source_file": self.source_file,
            "events_parsed": self.events_parsed,
            "parse_errors": len(self.parse_errors),
        }
