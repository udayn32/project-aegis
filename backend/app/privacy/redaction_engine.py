"""
Project Aegis - Dynamic Redaction Engine
PII masking and pseudonymization for secure report sharing.
"""

import re
import hashlib
from typing import Optional


class RedactionEngine:
    """
    Handles PII masking and reversible pseudonymization.
    Ensures reports can be shared without compromising personnel security.
    """

    def __init__(self):
        # Predefined PII patterns
        self.patterns: list[dict] = [
            {
                "name": "email",
                "pattern": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"),
                "replacement": "[EMAIL_REDACTED]",
            },
            {
                "name": "ip_address",
                "pattern": re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"),
                "replacement": None,  # Will be pseudonymized
            },
            {
                "name": "phone",
                "pattern": re.compile(r"\b(?:\+\d{1,3}[-.]?)?\(?\d{3}\)?[-.]?\d{3}[-.]?\d{4}\b"),
                "replacement": "[PHONE_REDACTED]",
            },
            {
                "name": "aadhaar",
                "pattern": re.compile(r"\b\d{4}\s?\d{4}\s?\d{4}\b"),
                "replacement": "[ID_REDACTED]",
            },
            {
                "name": "sid",
                "pattern": re.compile(r"S-\d-\d+(-\d+){1,14}-\d+"),
                "replacement": "[SID_REDACTED]",
            },
            # --- HIPAA / PHI patterns ---
            {
                "name": "ssn",
                "pattern": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
                "replacement": "[SSN_REDACTED]",
            },
            {
                "name": "mrn",
                "pattern": re.compile(r"\bMRN[\s#:-]*\d{4,12}\b", re.IGNORECASE),
                "replacement": "[MRN_REDACTED]",
            },
            {
                "name": "insurance_id",
                "pattern": re.compile(r"\b[A-Z]{3}\d{9,12}\b"),
                "replacement": "[INSURANCE_ID_REDACTED]",
            },
            {
                "name": "icd10",
                "pattern": re.compile(r"\b[A-TV-Z]\d{2}(?:\.\d{1,4})?\b"),
                "replacement": "[ICD10_REDACTED]",
            },
            {
                "name": "dob",
                "pattern": re.compile(r"\b(?:DOB|Date of Birth|dob)[\s:]*\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\b", re.IGNORECASE),
                "replacement": "[DOB_REDACTED]",
            },
        ]

        # Pseudonymization mapping (reversible with key)
        self._pseudo_map: dict[str, str] = {}
        self._pseudo_counter: dict[str, int] = {
            "user": 0,
            "ip": 0,
            "host": 0,
        }

    def redact_text(self, text: str, patterns: Optional[list[str]] = None) -> str:
        """Apply regex-based PII masking to text."""
        result = text
        for p in self.patterns:
            if patterns and p["name"] not in patterns:
                continue
            if p["replacement"]:
                result = p["pattern"].sub(p["replacement"], result)
            else:
                # Pseudonymize (e.g., IPs)
                for match in p["pattern"].finditer(result):
                    original = match.group()
                    pseudo = self._pseudonymize(original, "ip")
                    result = result.replace(original, pseudo)
        return result

    def redact_event(self, event: dict, fields: Optional[list[str]] = None) -> dict:
        """Redact sensitive fields in an event dictionary."""
        redacted = event.copy()

        # Default sensitive fields
        sensitive_fields = fields or [
            "user_name", "user_domain", "user_sid",
            "src_ip", "dst_ip", "src_hostname", "dst_hostname",
            "raw_log",
        ]

        for field in sensitive_fields:
            if field in redacted and redacted[field]:
                value = str(redacted[field])

                if field in ("user_name", "user_domain"):
                    redacted[field] = self._pseudonymize(value, "user")
                elif field in ("src_ip", "dst_ip"):
                    redacted[field] = self._pseudonymize(value, "ip")
                elif field in ("src_hostname", "dst_hostname"):
                    redacted[field] = self._pseudonymize(value, "host")
                elif field == "user_sid":
                    redacted[field] = "[SID_REDACTED]"
                elif field == "raw_log":
                    redacted[field] = self.redact_text(value)

        return redacted

    def _pseudonymize(self, value: str, category: str) -> str:
        """Create a reversible pseudonym for a value."""
        if value in self._pseudo_map:
            return self._pseudo_map[value]

        self._pseudo_counter[category] = self._pseudo_counter.get(category, 0) + 1
        prefix_map = {"user": "User", "ip": "IP", "host": "Host"}
        prefix = prefix_map.get(category, "Entity")
        pseudo = f"{prefix}_{chr(64 + self._pseudo_counter[category])}"

        self._pseudo_map[value] = pseudo
        return pseudo

    def get_mapping_key(self) -> dict:
        """
        Export the pseudonymization mapping key.
        This should be stored separately from the report.
        """
        return {v: k for k, v in self._pseudo_map.items()}

    def export_mapping(self, output_path: str):
        """Export mapping to a file (to be stored securely)."""
        import json
        mapping = {
            "type": "pseudonymization_key",
            "total_mappings": len(self._pseudo_map),
            "mappings": self.get_mapping_key(),
        }
        with open(output_path, "w") as f:
            json.dump(mapping, f, indent=2)

    def reset_mappings(self):
        """Clear all pseudonymization mappings."""
        self._pseudo_map.clear()
        self._pseudo_counter = {"user": 0, "ip": 0, "host": 0}


# Global redaction instance
redactor = RedactionEngine()
