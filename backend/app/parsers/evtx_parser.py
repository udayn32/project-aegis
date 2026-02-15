"""
Project Aegis - Windows Event Log (EVTX) Parser
Parses Windows .evtx files and normalizes to OCSF schema.
"""

import uuid
from pathlib import Path
from typing import Generator
from datetime import datetime, timezone

from app.parsers.base_parser import BaseParser
from app.models.schemas import OCSFEvent

try:
    import Evtx.Evtx as evtx
    import Evtx.Views as evtx_views
    HAS_EVTX = True
except ImportError:
    HAS_EVTX = False

import xml.etree.ElementTree as ET


# Windows Event ID → OCSF Class Mapping
EVENT_CLASS_MAP = {
    # Authentication events
    "4624": "authentication",
    "4625": "authentication",
    "4634": "authentication",
    "4647": "authentication",
    "4648": "authentication",
    "4672": "authentication",

    # Process activity
    "4688": "process_activity",
    "4689": "process_activity",

    # File activity
    "4663": "file_activity",
    "4660": "file_activity",
    "4656": "file_activity",

    # Account management
    "4720": "account_change",
    "4722": "account_change",
    "4723": "account_change",
    "4724": "account_change",
    "4725": "account_change",
    "4726": "account_change",
    "4738": "account_change",
    "4740": "account_change",

    # Service activity
    "7045": "service_activity",
    "7034": "service_activity",
    "7036": "service_activity",

    # Firewall
    "2004": "network_activity",
    "5156": "network_activity",
    "5157": "network_activity",

    # Scheduled tasks
    "4698": "scheduled_job_activity",
    "4699": "scheduled_job_activity",
    "4700": "scheduled_job_activity",
    "4701": "scheduled_job_activity",
    "4702": "scheduled_job_activity",

    # Policy changes
    "4719": "policy_change",
    "4739": "policy_change",

    # PowerShell
    "4103": "process_activity",
    "4104": "process_activity",
}

EVENT_CATEGORY_MAP = {
    "authentication": "identity",
    "process_activity": "system",
    "file_activity": "system",
    "account_change": "identity",
    "service_activity": "system",
    "network_activity": "network",
    "scheduled_job_activity": "system",
    "policy_change": "configuration",
}

LOGON_TYPE_MAP = {
    2: "Interactive",
    3: "Network",
    4: "Batch",
    5: "Service",
    7: "Unlock",
    8: "NetworkCleartext",
    9: "NewCredentials",
    10: "RemoteInteractive",
    11: "CachedInteractive",
}


class EVTXParser(BaseParser):
    """Parser for Windows Event Log (.evtx) files."""

    def detect_format(self) -> bool:
        path = Path(self.source_file)
        if not path.exists():
            return False
        if path.suffix.lower() == ".evtx":
            return True
        # Check magic bytes: ElfFile
        try:
            with open(path, "rb") as f:
                magic = f.read(7)
                return magic == b"ElfFile"
        except Exception:
            return False

    def parse(self) -> Generator[OCSFEvent, None, None]:
        if not HAS_EVTX:
            self.parse_errors.append("python-evtx library not installed")
            return

        try:
            with evtx.Evtx(self.source_file) as log:
                for record in log.records():
                    try:
                        event = self._parse_record(record)
                        if event:
                            self.events_parsed += 1
                            yield event
                    except Exception as e:
                        self.parse_errors.append(f"Record parse error: {str(e)}")
        except Exception as e:
            self.parse_errors.append(f"File open error: {str(e)}")

    def _parse_record(self, record) -> OCSFEvent | None:
        """Parse a single EVTX record into an OCSF event."""
        try:
            xml_str = record.xml()
            root = ET.fromstring(xml_str)
        except Exception:
            return None

        ns = {
            "evt": "http://schemas.microsoft.com/win/2004/08/events/event"
        }

        # Extract System fields
        system = root.find("evt:System", ns)
        if system is None:
            return None

        event_id_elem = system.find("evt:EventID", ns)
        event_id_str = event_id_elem.text if event_id_elem is not None else "0"

        time_elem = system.find("evt:TimeCreated", ns)
        time_str = time_elem.get("SystemTime", "") if time_elem is not None else ""

        computer_elem = system.find("evt:Computer", ns)
        computer = computer_elem.text if computer_elem is not None else ""

        # Parse timestamp
        try:
            event_time = datetime.fromisoformat(time_str.replace("Z", "+00:00"))
        except Exception:
            event_time = datetime.now(timezone.utc)

        # Extract EventData fields into a dict
        event_data = {}
        data_section = root.find("evt:EventData", ns)
        if data_section is not None:
            for data_elem in data_section.findall("evt:Data", ns):
                name = data_elem.get("Name", "")
                value = data_elem.text or ""
                if name:
                    event_data[name] = value

        # Map to OCSF
        event_class = EVENT_CLASS_MAP.get(event_id_str, "generic")
        event_category = EVENT_CATEGORY_MAP.get(event_class, "other")

        # Build severity from event type
        severity = self._calculate_severity(event_id_str, event_data)

        ocsf_event = OCSFEvent(
            event_id=str(uuid.uuid4()),
            event_time=event_time,
            event_class=event_class,
            event_category=event_category,
            severity=severity,
            source_type="windows_evtx",
            raw_log=xml_str,

            src_ip=event_data.get("IpAddress"),
            src_port=self._safe_int(event_data.get("IpPort")),
            src_hostname=event_data.get("WorkstationName"),
            dst_hostname=computer,

            user_name=event_data.get("TargetUserName") or event_data.get("SubjectUserName"),
            user_domain=event_data.get("TargetDomainName") or event_data.get("SubjectDomainName"),
            user_sid=event_data.get("TargetUserSid") or event_data.get("SubjectUserSid"),

            process_name=event_data.get("NewProcessName") or event_data.get("ProcessName"),
            process_pid=self._safe_int(event_data.get("NewProcessId") or event_data.get("ProcessId")),
            process_cmd=event_data.get("CommandLine"),
            parent_process=event_data.get("ParentProcessName"),

            logon_type=self._safe_int(event_data.get("LogonType")),
            auth_protocol=event_data.get("AuthenticationPackageName"),
            auth_result="success" if event_id_str == "4624" else (
                "failure" if event_id_str == "4625" else None
            ),

            file_name=event_data.get("ObjectName"),
            file_path=event_data.get("ObjectName"),
            file_action=event_data.get("AccessMask"),

            log_source_file=self.source_file,
        )

        return ocsf_event

    def _calculate_severity(self, event_id: str, data: dict) -> int:
        """Calculate severity based on event type and context."""
        critical_events = {"7045", "4698", "4720", "4726"}
        high_events = {"4625", "4672", "4688", "4663"}
        medium_events = {"4624", "4634", "4738"}

        if event_id in critical_events:
            return 4
        if event_id in high_events:
            return 3
        if event_id in medium_events:
            return 2

        # Check for suspicious command lines
        cmd = data.get("CommandLine", "").lower()
        suspicious_keywords = [
            "powershell", "cmd.exe", "wscript", "cscript",
            "certutil", "bitsadmin", "mshta", "regsvr32",
            "rundll32", "base64", "invoke-", "downloadstring",
        ]
        if any(kw in cmd for kw in suspicious_keywords):
            return 3

        return 1

    @staticmethod
    def _safe_int(value) -> int | None:
        if value is None:
            return None
        try:
            if isinstance(value, str) and value.startswith("0x"):
                return int(value, 16)
            return int(value)
        except (ValueError, TypeError):
            return None
