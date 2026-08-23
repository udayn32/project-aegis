"""
Project Aegis - Sigma Rule Engine
Compiles YAML Sigma rules into DuckDB-compatible SQL for deterministic detection.
"""

import uuid
import yaml
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional

from app.models.database import db
from app.config import config


class SigmaEngine:
    """
    Native Sigma rule compiler.
    Transpiles YAML Sigma rules into SQL WHERE clauses for DuckDB.
    """

    # Sigma field → OCSF/DB column mapping
    FIELD_MAP = {
        "EventID": "event_id",
        "event_id": "event_id",
        "CommandLine": "process_cmd",
        "ParentCommandLine": "process_cmd",
        "Image": "process_name",
        "ParentImage": "parent_process",
        "TargetFilename": "file_path",
        "TargetUserName": "user_name",
        "User": "user_name",
        "SourceIp": "src_ip",
        "DestinationIp": "dst_ip",
        "DestinationPort": "dst_port",
        "ServiceName": "process_name",
        "LogonType": "logon_type",
    }

    def __init__(self, rules_dir: Optional[str] = None):
        self.rules_dir = Path(rules_dir or config.sigma_rules_dir)
        self.compiled_rules: list[dict] = []
        self.compile_errors: list[str] = []

    def load_rules(self) -> int:
        """Load and compile all Sigma rules from the rules directory."""
        self.compiled_rules = []
        self.compile_errors = []

        if not self.rules_dir.exists():
            return 0

        rule_files = list(self.rules_dir.glob("**/*.yml")) + \
                     list(self.rules_dir.glob("**/*.yaml"))

        for rule_file in rule_files:
            try:
                with open(rule_file, "r") as f:
                    docs = list(yaml.safe_load_all(f))
                    for doc in docs:
                        if doc and "detection" in doc:
                            compiled = self._compile_rule(doc, str(rule_file))
                            if compiled:
                                self.compiled_rules.append(compiled)
            except Exception as e:
                self.compile_errors.append(f"{rule_file.name}: {str(e)}")

        return len(self.compiled_rules)

    def _compile_rule(self, rule: dict, source_file: str) -> dict | None:
        """Compile a single Sigma rule into a SQL query."""
        try:
            detection = rule.get("detection", {})
            condition = detection.get("condition", "selection")

            # Build SQL WHERE clause from detection blocks
            where_clauses = {}
            for key, value in detection.items():
                if key == "condition":
                    continue
                if isinstance(value, dict):
                    sql_parts = self._selection_to_sql(value)
                    if sql_parts:
                        where_clauses[key] = f"({' AND '.join(sql_parts)})"
                elif isinstance(value, list):
                    # List of dicts (OR logic)
                    or_parts = []
                    for item in value:
                        if isinstance(item, dict):
                            sql_parts = self._selection_to_sql(item)
                            if sql_parts:
                                or_parts.append(f"({' AND '.join(sql_parts)})")
                    if or_parts:
                        where_clauses[key] = f"({' OR '.join(or_parts)})"

            # Resolve condition logic
            final_where = self._resolve_condition(condition, where_clauses)
            if not final_where:
                return None

            # Build full SELECT query
            sql = f"SELECT * FROM events WHERE {final_where}"

            tags = rule.get("tags", [])
            mitre_tactic = ""
            mitre_technique = ""
            for tag in tags:
                if tag.startswith("attack."):
                    part = tag[7:]
                    if part.startswith("t"):
                        mitre_technique = part.upper()
                    else:
                        mitre_tactic = part.replace("_", " ").title()

            return {
                "rule_id": str(uuid.uuid4()),
                "title": rule.get("title", "Unnamed Rule"),
                "description": rule.get("description", ""),
                "severity": rule.get("level", "medium"),
                "logsource": str(rule.get("logsource", {})),
                "detection_sql": sql,
                "tags": tags,
                "mitre_tactic": mitre_tactic,
                "mitre_technique": mitre_technique,
                "source_file": source_file,
            }
        except Exception as e:
            self.compile_errors.append(f"Compile error: {str(e)}")
            return None

    def _selection_to_sql(self, selection: dict) -> list[str]:
        """Convert a Sigma selection block to SQL WHERE parts."""
        parts = []
        for field, value in selection.items():
            # Handle Sigma modifiers
            base_field, *modifiers = field.split("|")
            db_column = self.FIELD_MAP.get(base_field, base_field.lower())

            if "contains" in modifiers:
                if isinstance(value, list):
                    likes = [f"{db_column} ILIKE '%{self._escape(v)}%'" for v in value]
                    parts.append(f"({' OR '.join(likes)})")
                else:
                    parts.append(f"{db_column} ILIKE '%{self._escape(value)}%'")

            elif "startswith" in modifiers:
                if isinstance(value, list):
                    likes = [f"{db_column} ILIKE '{self._escape(v)}%'" for v in value]
                    parts.append(f"({' OR '.join(likes)})")
                else:
                    parts.append(f"{db_column} ILIKE '{self._escape(value)}%'")

            elif "endswith" in modifiers:
                if isinstance(value, list):
                    likes = [f"{db_column} ILIKE '%{self._escape(v)}'" for v in value]
                    parts.append(f"({' OR '.join(likes)})")
                else:
                    parts.append(f"{db_column} ILIKE '%{self._escape(value)}'")

            elif "re" in modifiers:
                parts.append(f"regexp_matches({db_column}, '{self._escape(value)}')")

            elif "all" in modifiers:
                if isinstance(value, list):
                    all_parts = [f"{db_column} ILIKE '%{self._escape(v)}%'" for v in value]
                    parts.append(f"({' AND '.join(all_parts)})")

            else:
                # Exact match
                if isinstance(value, list):
                    vals = ", ".join(
                        f"'{self._escape(v)}'" if isinstance(v, str) else str(v)
                        for v in value
                    )
                    parts.append(f"{db_column} IN ({vals})")
                elif isinstance(value, (int, float)):
                    parts.append(f"{db_column} = {value}")
                else:
                    parts.append(f"{db_column} = '{self._escape(value)}'")

        return parts

    def _resolve_condition(self, condition: str, clauses: dict) -> str | None:
        """Resolve Sigma condition string (e.g., 'selection and not filter')."""
        if not clauses:
            return None

        result = condition
        # Sort by length descending to avoid partial replacements
        for key in sorted(clauses.keys(), key=len, reverse=True):
            result = result.replace(key, clauses[key])

        # Replace Sigma logic operators with SQL
        result = result.replace(" and ", " AND ")
        result = result.replace(" or ", " OR ")
        result = result.replace(" not ", " NOT ")
        result = result.replace("not ", "NOT ")

        # Validate - check if any unresolved identifiers remain
        # (simple heuristic: if there are still bare words that aren't SQL keywords)
        return result

    def run_detection(self) -> list[dict]:
        """Execute all compiled rules against the events database."""
        alerts = []

        for rule in self.compiled_rules:
            try:
                matches = db.fetch_all(rule["detection_sql"])
                if matches:
                    event_ids = [str(row["event_id"]) for row in matches if row.get("event_id")]
                    source_files = sorted({
                        row["log_source_file"] for row in matches if row.get("log_source_file")
                    })
                    alert = {
                        "alert_id": str(uuid.uuid4()),
                        "alert_time": datetime.now(timezone.utc).isoformat(),
                        "rule_name": rule["title"],
                        "rule_source": "sigma",
                        "severity": rule["severity"],
                        "description": f"{rule['description']} ({len(matches)} matches)",
                        "event_count": len(matches),
                        "event_ids": event_ids,
                        "source_files": source_files,
                        "mitre_tactic": rule["mitre_tactic"],
                        "mitre_technique": rule["mitre_technique"],
                        "risk_score": self._severity_to_score(rule["severity"]),
                    }
                    alerts.append(alert)

                    # Store alert in DB
                    db.execute("""
                        INSERT INTO alerts (alert_id, alert_time, rule_name, rule_source,
                                          severity, description, event_ids, source_files,
                                          mitre_tactic, mitre_technique, risk_score)
                        VALUES (?, CURRENT_TIMESTAMP, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, [
                        alert["alert_id"], alert["rule_name"], alert["rule_source"],
                        alert["severity"], alert["description"], alert["event_ids"], alert["source_files"],
                        alert["mitre_tactic"], alert["mitre_technique"], alert["risk_score"]
                    ])
            except Exception as e:
                self.compile_errors.append(f"Rule '{rule['title']}' execution error: {e}")

        return alerts

    @staticmethod
    def _escape(value) -> str:
        """Escape SQL special characters."""
        if value is None:
            return ""
        return str(value).replace("'", "''").replace("\\", "\\\\")

    @staticmethod
    def _severity_to_score(severity: str) -> float:
        return {
            "informational": 10.0,
            "low": 25.0,
            "medium": 50.0,
            "high": 75.0,
            "critical": 95.0,
        }.get(severity, 50.0)

    def get_stats(self) -> dict:
        return {
            "rules_loaded": len(self.compiled_rules),
            "compile_errors": len(self.compile_errors),
            "errors": self.compile_errors,
        }
