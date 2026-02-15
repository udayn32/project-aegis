"""
Project Aegis - OCSF Normalizer
Maps disparate log sources to the Open Cybersecurity Schema Framework.
"""

from datetime import datetime, timezone
from typing import Optional
from app.models.schemas import OCSFEvent


class OCSFMapper:
    """
    Normalizes raw parsed events into OCSF-compliant schema.
    Handles enrichment (GeoIP, user resolution) and field standardization.
    """

    # OCSF Activity IDs
    ACTIVITY_MAP = {
        "authentication": {
            "success": 1,   # Logon
            "failure": 2,   # Logon Failed
            "logout": 3,    # Logoff
        },
        "process_activity": {
            "create": 1,    # Process Created
            "terminate": 2, # Process Terminated
        },
        "file_activity": {
            "create": 1,
            "read": 2,
            "update": 3,
            "delete": 4,
        },
    }

    # MITRE ATT&CK mapping for common Windows events
    MITRE_MAP = {
        "4624": ("Initial Access", "T1078 - Valid Accounts"),
        "4625": ("Credential Access", "T1110 - Brute Force"),
        "4672": ("Privilege Escalation", "T1078 - Valid Accounts"),
        "4688": ("Execution", "T1059 - Command and Scripting Interpreter"),
        "4698": ("Persistence", "T1053 - Scheduled Task/Job"),
        "4720": ("Persistence", "T1136 - Create Account"),
        "4726": ("Defense Evasion", "T1531 - Account Access Removal"),
        "7045": ("Persistence", "T1543 - Create or Modify System Process"),
        "4663": ("Collection", "T1005 - Data from Local System"),
        "4103": ("Execution", "T1059.001 - PowerShell"),
        "4104": ("Execution", "T1059.001 - PowerShell"),
    }

    def __init__(self, geoip_db_path: Optional[str] = None):
        self.geoip_reader = None
        if geoip_db_path:
            try:
                import geoip2.database
                self.geoip_reader = geoip2.database.Reader(geoip_db_path)
            except Exception:
                pass

    def enrich_event(self, event: OCSFEvent) -> OCSFEvent:
        """Apply enrichment to an OCSF event."""
        # GeoIP enrichment
        if event.src_ip and self.geoip_reader:
            geo = self._resolve_geoip(event.src_ip)
            if geo:
                event.src_geo_country = geo.get("country")
                event.src_geo_city = geo.get("city")

        # Normalize timestamp to UTC
        if event.event_time and event.event_time.tzinfo is None:
            event.event_time = event.event_time.replace(tzinfo=timezone.utc)

        # Normalize user fields
        if event.user_name:
            event.user_name = event.user_name.strip().lower()
            # Exclude machine accounts
            if event.user_name.endswith("$"):
                event.severity = max(0, event.severity - 1)

        # Normalize IP fields
        if event.src_ip == "-" or event.src_ip == "":
            event.src_ip = None
        if event.dst_ip == "-" or event.dst_ip == "":
            event.dst_ip = None

        return event

    def _resolve_geoip(self, ip: str) -> dict | None:
        """Resolve IP address to geographic location."""
        if not self.geoip_reader or not ip:
            return None
        # Skip private IPs
        if self._is_private_ip(ip):
            return {"country": "Private", "city": "LAN"}
        try:
            response = self.geoip_reader.city(ip)
            return {
                "country": response.country.name or "Unknown",
                "city": response.city.name or "Unknown",
            }
        except Exception:
            return None

    @staticmethod
    def _is_private_ip(ip: str) -> bool:
        """Check if IP is in private range."""
        parts = ip.split(".")
        if len(parts) != 4:
            return False
        try:
            first = int(parts[0])
            second = int(parts[1])
            if first == 10:
                return True
            if first == 172 and 16 <= second <= 31:
                return True
            if first == 192 and second == 168:
                return True
            if first == 127:
                return True
        except ValueError:
            pass
        return False

    def close(self):
        if self.geoip_reader:
            self.geoip_reader.close()
