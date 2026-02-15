"""
Project Aegis - JSON Log Parser
Parses structured JSON log files (one JSON object per line).
"""

import json
import uuid
from pathlib import Path
from typing import Generator
from datetime import datetime, timezone

from app.parsers.base_parser import BaseParser
from app.models.schemas import OCSFEvent


# Common timestamp field names
TIME_FIELDS = [
    "timestamp", "@timestamp", "time", "datetime", "date",
    "eventTime", "event_time", "created", "logged_at", "ts",
]

# Common field mappings to OCSF
FIELD_MAPS = {
    "src_ip": ["src_ip", "source_ip", "srcip", "client_ip", "remote_addr", "ip", "sourceAddress"],
    "dst_ip": ["dst_ip", "dest_ip", "dstip", "server_ip", "destinationAddress"],
    "src_port": ["src_port", "source_port", "srcport", "client_port"],
    "dst_port": ["dst_port", "dest_port", "dstport", "server_port"],
    "user_name": ["user", "username", "user_name", "userName", "account", "actor"],
    "process_name": ["process", "process_name", "processName", "program", "exe"],
    "process_cmd": ["command", "commandLine", "command_line", "cmd", "cmdline"],
    "file_path": ["file", "filepath", "file_path", "path", "objectName"],
    "severity": ["severity", "level", "log_level", "priority", "sev"],
    "event_class": ["event_type", "eventType", "category", "action", "type"],
    "hostname": ["hostname", "host", "computer", "machine", "node"],
    "message": ["message", "msg", "description", "detail", "text"],
}

SEVERITY_TEXT_MAP = {
    "emergency": 4, "emerg": 4, "panic": 4,
    "alert": 4, "critical": 4, "crit": 4,
    "error": 3, "err": 3,
    "warning": 2, "warn": 2,
    "notice": 1, "info": 0, "informational": 0,
    "debug": 0, "trace": 0,
}


class JSONParser(BaseParser):
    """Parser for JSON-structured log files (JSONL / newline-delimited JSON)."""

    def detect_format(self) -> bool:
        path = Path(self.source_file)
        if not path.exists():
            return False

        if path.suffix.lower() in {".json", ".jsonl", ".ndjson"}:
            return True

        # Try reading the first line as JSON
        try:
            with open(path, "r", errors="replace") as f:
                first_line = f.readline().strip()
                json.loads(first_line)
                return True
        except (json.JSONDecodeError, Exception):
            return False

    def parse(self) -> Generator[OCSFEvent, None, None]:
        path = Path(self.source_file)

        try:
            with open(path, "r", errors="replace") as f:
                # Check if entire file is a JSON array
                first_char = f.read(1)
                f.seek(0)

                if first_char == "[":
                    # JSON array of objects
                    try:
                        data = json.load(f)
                        for item in data:
                            try:
                                event = self._normalize_json(item)
                                if event:
                                    self.events_parsed += 1
                                    yield event
                            except Exception as e:
                                self.parse_errors.append(str(e))
                    except json.JSONDecodeError as e:
                        self.parse_errors.append(f"JSON array parse error: {e}")
                else:
                    # JSONL: one JSON object per line
                    for line_num, line in enumerate(f, 1):
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            obj = json.loads(line)
                            event = self._normalize_json(obj)
                            if event:
                                self.events_parsed += 1
                                yield event
                        except json.JSONDecodeError:
                            self.parse_errors.append(f"Line {line_num}: Invalid JSON")
                        except Exception as e:
                            self.parse_errors.append(f"Line {line_num}: {str(e)}")
        except Exception as e:
            self.parse_errors.append(f"File open error: {str(e)}")

    def _normalize_json(self, obj: dict) -> OCSFEvent | None:
        """Normalize a JSON object into an OCSF event."""
        if not isinstance(obj, dict):
            return None

        # Extract timestamp
        event_time = self._extract_timestamp(obj)

        # Extract fields using flexible mapping
        raw_log = json.dumps(obj, default=str)

        severity_raw = self._find_field(obj, FIELD_MAPS["severity"])
        severity = self._parse_severity(severity_raw)

        event_class_raw = self._find_field(obj, FIELD_MAPS["event_class"])
        event_class = str(event_class_raw).lower() if event_class_raw else "generic"

        return OCSFEvent(
            event_id=str(uuid.uuid4()),
            event_time=event_time,
            event_class=event_class,
            event_category=self._infer_category(event_class),
            severity=severity,
            source_type="json",
            raw_log=raw_log,

            src_ip=self._find_field(obj, FIELD_MAPS["src_ip"]),
            src_port=self._safe_int(self._find_field(obj, FIELD_MAPS["src_port"])),
            src_hostname=self._find_field(obj, FIELD_MAPS["hostname"]),

            dst_ip=self._find_field(obj, FIELD_MAPS["dst_ip"]),
            dst_port=self._safe_int(self._find_field(obj, FIELD_MAPS["dst_port"])),

            user_name=self._find_field(obj, FIELD_MAPS["user_name"]),
            process_name=self._find_field(obj, FIELD_MAPS["process_name"]),
            process_cmd=self._find_field(obj, FIELD_MAPS["process_cmd"]),
            file_path=self._find_field(obj, FIELD_MAPS["file_path"]),

            log_source_file=self.source_file,
        )

    def _extract_timestamp(self, obj: dict) -> datetime:
        """Extract and parse timestamp from JSON object."""
        for field in TIME_FIELDS:
            val = obj.get(field)
            if val:
                try:
                    if isinstance(val, (int, float)):
                        # Unix timestamp
                        if val > 1e12:  # Milliseconds
                            return datetime.fromtimestamp(val / 1000, tz=timezone.utc)
                        return datetime.fromtimestamp(val, tz=timezone.utc)
                    if isinstance(val, str):
                        return datetime.fromisoformat(val.replace("Z", "+00:00"))
                except Exception:
                    continue
        return datetime.now(timezone.utc)

    @staticmethod
    def _find_field(obj: dict, field_names: list[str]):
        """Search for a field using multiple possible key names."""
        for name in field_names:
            # Direct match
            if name in obj:
                return obj[name]
            # Case-insensitive match
            for key in obj:
                if key.lower() == name.lower():
                    return obj[key]
            # Nested search (one level)
            for key, val in obj.items():
                if isinstance(val, dict) and name in val:
                    return val[name]
        return None

    @staticmethod
    def _parse_severity(value) -> int:
        if value is None:
            return 0
        if isinstance(value, int):
            return min(value, 4)
        if isinstance(value, str):
            return SEVERITY_TEXT_MAP.get(value.lower(), 1)
        return 0

    @staticmethod
    def _safe_int(value) -> int | None:
        if value is None:
            return None
        try:
            return int(value)
        except (ValueError, TypeError):
            return None

    @staticmethod
    def _infer_category(event_class: str) -> str:
        if any(kw in event_class for kw in ["auth", "login", "logon", "user"]):
            return "identity"
        if any(kw in event_class for kw in ["network", "firewall", "connection"]):
            return "network"
        if any(kw in event_class for kw in ["file", "disk", "storage"]):
            return "system"
        if any(kw in event_class for kw in ["process", "exec", "command"]):
            return "system"
        return "other"
