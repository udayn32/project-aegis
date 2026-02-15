"""
Project Aegis - Chain of Custody Manager
Maintains an immutable audit trail for forensic admissibility.
"""

import uuid
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from app.models.database import db
from app.integrity.merkle_tree import session_merkle_tree


class ChainOfCustody:
    """
    Manages forensic chain of custody for the analysis session.
    Provides tamper-evident audit trails and evidence bag management.
    """

    def __init__(self):
        self._session_id = str(uuid.uuid4())
        self._session_start = datetime.now(timezone.utc)
        self._actions: list[dict] = []
        self._initialize_db()

    def _initialize_db(self):
        """Create chain of custody tables if they don't exist."""
        conn = db.connect()
        conn.execute("""
            CREATE TABLE IF NOT EXISTS chain_of_custody (
                entry_id        VARCHAR,
                session_id      VARCHAR,
                timestamp       TIMESTAMP,
                action_type     VARCHAR,
                description     VARCHAR,
                actor           VARCHAR DEFAULT 'analyst',
                evidence_hash   VARCHAR,
                prev_entry_hash VARCHAR
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS evidence_bags (
                bag_id          VARCHAR,
                session_id      VARCHAR,
                created_at      TIMESTAMP,
                source_file     VARCHAR,
                original_hash   VARCHAR,
                event_count     INTEGER,
                merkle_root     VARCHAR,
                notes           VARCHAR DEFAULT ''
            )
        """)

    def log_action(self, action_type: str, description: str,
                   evidence_hash: str = "") -> str:
        """Log a chain of custody action."""
        entry_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc)

        # Get previous entry hash for chaining
        prev_hash = self._actions[-1]["entry_hash"] if self._actions else "GENESIS"

        # Create entry hash (includes previous hash for chaining)
        entry_data = f"{entry_id}|{timestamp}|{action_type}|{description}|{prev_hash}"
        entry_hash = hashlib.sha256(entry_data.encode()).hexdigest()

        entry = {
            "entry_id": entry_id,
            "session_id": self._session_id,
            "timestamp": timestamp.isoformat(),
            "action_type": action_type,
            "description": description,
            "evidence_hash": evidence_hash,
            "prev_entry_hash": prev_hash,
            "entry_hash": entry_hash,
        }
        self._actions.append(entry)

        # Store in DB
        try:
            conn = db.connect()
            conn.execute("""
                INSERT INTO chain_of_custody
                    (entry_id, session_id, timestamp, action_type,
                     description, evidence_hash, prev_entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, [
                entry_id, self._session_id, timestamp,
                action_type, description, evidence_hash, prev_hash
            ])
        except Exception:
            pass

        return entry_id

    def create_evidence_bag(self, source_file: str, event_count: int,
                            merkle_root: str, notes: str = "") -> str:
        """Create an evidence bag for an ingested log file."""
        bag_id = str(uuid.uuid4())

        # Hash the original file
        original_hash = self._hash_file(source_file)

        try:
            conn = db.connect()
            conn.execute("""
                INSERT INTO evidence_bags
                    (bag_id, session_id, created_at, source_file,
                     original_hash, event_count, merkle_root, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, [
                bag_id, self._session_id, datetime.now(timezone.utc),
                source_file, original_hash, event_count, merkle_root, notes
            ])
        except Exception:
            pass

        self.log_action(
            "evidence_bag_created",
            f"Evidence bag created for {source_file} "
            f"(events={event_count}, merkle_root={merkle_root[:16]}...)",
            evidence_hash=original_hash,
        )

        return bag_id

    def verify_integrity(self) -> dict:
        """Verify the entire chain of custody for the current session."""
        is_valid = True
        errors = []

        for i, entry in enumerate(self._actions):
            # Verify chain linkage
            if i == 0:
                if entry.get("prev_entry_hash") != "GENESIS":
                    is_valid = False
                    errors.append(f"Entry {i}: Invalid genesis block")
            else:
                expected_prev = self._actions[i - 1]["entry_hash"]
                if entry.get("prev_entry_hash") != expected_prev:
                    is_valid = False
                    errors.append(f"Entry {i}: Chain break detected")

            # Verify entry hash
            entry_data = (
                f"{entry['entry_id']}|{entry['timestamp']}|"
                f"{entry['action_type']}|{entry['description']}|"
                f"{entry.get('prev_entry_hash', '')}"
            )
            expected_hash = hashlib.sha256(entry_data.encode()).hexdigest()
            if entry.get("entry_hash") != expected_hash:
                is_valid = False
                errors.append(f"Entry {i}: Hash mismatch")

        return {
            "session_id": self._session_id,
            "session_start": self._session_start.isoformat(),
            "total_actions": len(self._actions),
            "chain_valid": is_valid,
            "errors": errors,
            "merkle_root": session_merkle_tree.root if session_merkle_tree.leaves else None,
        }

    def export_report(self, output_path: str) -> str:
        """Export chain of custody report as JSON."""
        report = {
            "session_id": self._session_id,
            "session_start": self._session_start.isoformat(),
            "session_end": datetime.now(timezone.utc).isoformat(),
            "total_actions": len(self._actions),
            "integrity_verification": self.verify_integrity(),
            "actions": self._actions,
        }

        with open(output_path, "w") as f:
            json.dump(report, f, indent=2, default=str)

        return output_path

    def get_timeline(self) -> list[dict]:
        """Get all chain of custody actions as a timeline."""
        return self._actions.copy()

    @staticmethod
    def _hash_file(file_path: str) -> str:
        """Calculate SHA-256 hash of a file."""
        try:
            sha256 = hashlib.sha256()
            with open(file_path, "rb") as f:
                while chunk := f.read(8192):
                    sha256.update(chunk)
            return sha256.hexdigest()
        except (FileNotFoundError, PermissionError):
            return "file_not_accessible"

    @property
    def session_id(self):
        return self._session_id


# Global chain of custody instance
custody = ChainOfCustody()
