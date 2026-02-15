"""
Project Aegis - Syslog Parser
Parses Linux/Unix syslog and RFC 5424 format logs.
"""

import re
import uuid
from pathlib import Path
from typing import Generator
from datetime import datetime, timezone

from app.parsers.base_parser import BaseParser
from app.models.schemas import OCSFEvent


# RFC 3164 syslog pattern
RFC3164_PATTERN = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<program>\S+?)(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.*)$"
)

# RFC 5424 syslog pattern
RFC5424_PATTERN = re.compile(
    r"^<(?P<priority>\d{1,3})>"
    r"(?P<version>\d)\s+"
    r"(?P<timestamp>\S+)\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<appname>\S+)\s+"
    r"(?P<procid>\S+)\s+"
    r"(?P<msgid>\S+)\s+"
    r"(?P<structured_data>(?:\[.*?\])+|-)\s*"
    r"(?P<message>.*)$"
)

# Auth log patterns
AUTH_FAILED_PATTERN = re.compile(
    r"Failed\s+(?P<method>\S+)\s+for\s+(?:invalid\s+user\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+"
    r"port\s+(?P<port>\d+)"
)

AUTH_SUCCESS_PATTERN = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+"
    r"port\s+(?P<port>\d+)"
)

SUDO_PATTERN = re.compile(
    r"(?P<user>\S+)\s+:\s+TTY=(?P<tty>\S+)\s*;\s*PWD=(?P<pwd>\S+)\s*;\s*"
    r"USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<command>.*)"
)

# Severity mapping (RFC 5424)
SEVERITY_MAP = {
    0: 4,  # Emergency → Critical
    1: 4,  # Alert → Critical
    2: 4,  # Critical → Critical
    3: 3,  # Error → High
    4: 2,  # Warning → Medium
    5: 1,  # Notice → Low
    6: 0,  # Info → Info
    7: 0,  # Debug → Info
}


class SyslogParser(BaseParser):
    """Parser for syslog format log files."""

    def __init__(self, source_file: str, year: int | None = None):
        super().__init__(source_file)
        self.year = year or datetime.now().year

    def detect_format(self) -> bool:
        path = Path(self.source_file)
        if not path.exists():
            return False

        syslog_extensions = {".log", ".syslog", ".txt"}
        syslog_names = {"syslog", "messages", "auth.log", "secure", "kern.log"}

        if path.suffix.lower() in syslog_extensions or path.name in syslog_names:
            # Verify by reading first line
            try:
                with open(path, "r", errors="replace") as f:
                    first_line = f.readline().strip()
                    return bool(
                        RFC3164_PATTERN.match(first_line)
                        or RFC5424_PATTERN.match(first_line)
                    )
            except Exception:
                return False
        return False

    def parse(self) -> Generator[OCSFEvent, None, None]:
        try:
            with open(self.source_file, "r", errors="replace") as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        event = self._parse_line(line)
                        if event:
                            self.events_parsed += 1
                            yield event
                    except Exception as e:
                        self.parse_errors.append(f"Line {line_num}: {str(e)}")
        except Exception as e:
            self.parse_errors.append(f"File open error: {str(e)}")

    def _parse_line(self, line: str) -> OCSFEvent | None:
        """Parse a single syslog line into an OCSF event."""
        # Try RFC 5424 first, then 3164
        match = RFC5424_PATTERN.match(line)
        if match:
            return self._parse_rfc5424(match, line)

        match = RFC3164_PATTERN.match(line)
        if match:
            return self._parse_rfc3164(match, line)

        return None

    def _parse_rfc3164(self, match: re.Match, raw: str) -> OCSFEvent:
        """Parse RFC 3164 format syslog."""
        ts_str = match.group("timestamp")
        hostname = match.group("hostname")
        program = match.group("program")
        pid = match.group("pid")
        message = match.group("message")

        # Parse timestamp (RFC 3164 lacks year)
        try:
            event_time = datetime.strptime(
                f"{self.year} {ts_str}", "%Y %b %d %H:%M:%S"
            ).replace(tzinfo=timezone.utc)
        except ValueError:
            event_time = datetime.now(timezone.utc)

        # Classify event
        event_class, event_data = self._classify_message(program, message)

        return OCSFEvent(
            event_id=str(uuid.uuid4()),
            event_time=event_time,
            event_class=event_class,
            event_category=self._get_category(event_class),
            severity=event_data.get("severity", 1),
            source_type="syslog",
            raw_log=raw,
            src_ip=event_data.get("src_ip"),
            src_port=event_data.get("src_port"),
            src_hostname=hostname,
            user_name=event_data.get("user_name"),
            process_name=program,
            process_pid=int(pid) if pid else None,
            process_cmd=event_data.get("command"),
            auth_protocol=event_data.get("auth_method"),
            auth_result=event_data.get("auth_result"),
            log_source_file=self.source_file,
        )

    def _parse_rfc5424(self, match: re.Match, raw: str) -> OCSFEvent:
        """Parse RFC 5424 format syslog."""
        priority = int(match.group("priority"))
        facility = priority // 8
        severity_code = priority % 8

        ts_str = match.group("timestamp")
        hostname = match.group("hostname")
        appname = match.group("appname")
        procid = match.group("procid")
        message = match.group("message")

        try:
            event_time = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        except ValueError:
            event_time = datetime.now(timezone.utc)

        event_class, event_data = self._classify_message(appname, message)
        severity = SEVERITY_MAP.get(severity_code, 1)

        return OCSFEvent(
            event_id=str(uuid.uuid4()),
            event_time=event_time,
            event_class=event_class,
            event_category=self._get_category(event_class),
            severity=max(severity, event_data.get("severity", 0)),
            source_type="syslog",
            raw_log=raw,
            src_ip=event_data.get("src_ip"),
            src_port=event_data.get("src_port"),
            src_hostname=hostname,
            user_name=event_data.get("user_name"),
            process_name=appname,
            process_pid=int(procid) if procid != "-" else None,
            process_cmd=event_data.get("command"),
            auth_protocol=event_data.get("auth_method"),
            auth_result=event_data.get("auth_result"),
            log_source_file=self.source_file,
        )

    def _classify_message(self, program: str, message: str) -> tuple[str, dict]:
        """Classify syslog message and extract structured fields."""
        data: dict = {}

        # SSH auth failure
        auth_fail = AUTH_FAILED_PATTERN.search(message)
        if auth_fail:
            data["src_ip"] = auth_fail.group("ip")
            data["src_port"] = int(auth_fail.group("port"))
            data["user_name"] = auth_fail.group("user")
            data["auth_method"] = auth_fail.group("method")
            data["auth_result"] = "failure"
            data["severity"] = 3
            return "authentication", data

        # SSH auth success
        auth_ok = AUTH_SUCCESS_PATTERN.search(message)
        if auth_ok:
            data["src_ip"] = auth_ok.group("ip")
            data["src_port"] = int(auth_ok.group("port"))
            data["user_name"] = auth_ok.group("user")
            data["auth_method"] = auth_ok.group("method")
            data["auth_result"] = "success"
            data["severity"] = 1
            return "authentication", data

        # Sudo commands
        sudo_match = SUDO_PATTERN.search(message)
        if sudo_match:
            data["user_name"] = sudo_match.group("user")
            data["command"] = sudo_match.group("command")
            data["severity"] = 2
            return "process_activity", data

        # Generic classification by program
        auth_programs = {"sshd", "login", "su", "sudo", "pam", "gdm", "lightdm"}
        if program.lower() in auth_programs:
            return "authentication", data

        if program.lower() in {"kernel", "systemd"}:
            return "system_activity", data

        if program.lower() in {"iptables", "ufw", "firewalld"}:
            return "network_activity", data

        return "generic", data

    @staticmethod
    def _get_category(event_class: str) -> str:
        category_map = {
            "authentication": "identity",
            "process_activity": "system",
            "system_activity": "system",
            "network_activity": "network",
            "file_activity": "system",
            "generic": "other",
        }
        return category_map.get(event_class, "other")
