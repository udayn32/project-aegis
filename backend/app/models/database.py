"""
Project Aegis - DuckDB Database Module
Embedded columnar OLAP database for high-performance log analysis.
"""

import duckdb
from pathlib import Path
from app.config import config
import pyotp
from passlib.context import CryptContext

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

class AegisDB:
    """Manages the embedded DuckDB database for log storage and querying."""

    _instance = None
    _conn = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def connect(self) -> duckdb.DuckDBPyConnection:
        if self._conn is None:
            Path(config.db_path).parent.mkdir(parents=True, exist_ok=True)
            self._conn = duckdb.connect(config.db_path)
            self._conn.execute(f"SET memory_limit='{config.max_memory}'")
            self._conn.execute("SET threads TO 4")
            self._initialize_schema()
        return self._conn

    def _initialize_schema(self):
        """Create the OCSF-aligned tables for log storage."""
        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                event_id         VARCHAR,
                event_time       TIMESTAMP,
                event_class      VARCHAR,
                event_category   VARCHAR,
                severity         INTEGER DEFAULT 0,
                source_type      VARCHAR,
                raw_log          VARCHAR,

                -- Source endpoint
                src_ip           VARCHAR,
                src_port         INTEGER,
                src_hostname     VARCHAR,
                src_geo_country  VARCHAR,
                src_geo_city     VARCHAR,

                -- Destination endpoint
                dst_ip           VARCHAR,
                dst_port         INTEGER,
                dst_hostname     VARCHAR,

                -- User context
                user_name        VARCHAR,
                user_domain      VARCHAR,
                user_sid         VARCHAR,

                -- Process context
                process_name     VARCHAR,
                process_pid      INTEGER,
                process_cmd      VARCHAR,
                parent_process   VARCHAR,
                parent_pid       INTEGER,

                -- Authentication
                logon_type       INTEGER,
                auth_protocol    VARCHAR,
                auth_result      VARCHAR,

                -- File activity
                file_name        VARCHAR,
                file_path        VARCHAR,
                file_hash        VARCHAR,
                file_action      VARCHAR,

                -- Network
                protocol         VARCHAR,
                bytes_in         BIGINT,
                bytes_out        BIGINT,

                -- Detection
                alert_name       VARCHAR,
                alert_severity   VARCHAR,
                risk_score       DOUBLE DEFAULT 0.0,

                -- Metadata
                ingestion_time   TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                log_source_file  VARCHAR,
                merkle_hash      VARCHAR
            )
        """)

        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id        VARCHAR,
                alert_time      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                rule_name       VARCHAR,
                rule_source     VARCHAR,
                severity        VARCHAR,
                description     VARCHAR,
                event_ids       VARCHAR[],
                source_files    VARCHAR[],
                mitre_tactic    VARCHAR,
                mitre_technique VARCHAR,
                risk_score      DOUBLE,
                status          VARCHAR DEFAULT 'open',
                analyst_notes   VARCHAR DEFAULT ''
            )
        """)

        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                user_id         VARCHAR,
                username        VARCHAR UNIQUE,
                password_hash   VARCHAR,
                mfa_secret      VARCHAR,
                created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        self._ensure_default_admin()

    def _ensure_default_admin(self):
        """Creates a default admin user if no users exist."""
        count = self._conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count == 0:
            import uuid
            admin_id = str(uuid.uuid4())
            admin_hash = pwd_context.hash("admin")
            # Generate a new TOTP secret string for the admin
            admin_secret = pyotp.random_base32()
            
            self._conn.execute(
                "INSERT INTO users (user_id, username, password_hash, mfa_secret) VALUES (?, ?, ?, ?)",
                (admin_id, "admin", admin_hash, admin_secret)
            )
            print(f"[*] DEPLOYMENT NOTICE: Created default user 'admin' with password 'admin'.")
            print(f"[*] DEPLOYMENT NOTICE: Setup MFA on first login.")

        # Backfill newer alert linkage columns for existing databases.
        existing_alert_columns = {
            row[1]
            for row in self._conn.execute("PRAGMA table_info('alerts')").fetchall()
        }
        if "source_files" not in existing_alert_columns:
            self._conn.execute("ALTER TABLE alerts ADD COLUMN source_files VARCHAR[]")

        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS ingestion_log (
                ingest_id       VARCHAR,
                file_name       VARCHAR,
                file_size_bytes BIGINT,
                event_count     INTEGER,
                start_time      TIMESTAMP,
                end_time        TIMESTAMP,
                duration_sec    DOUBLE,
                events_per_sec  DOUBLE,
                merkle_root     VARCHAR,
                status          VARCHAR
            )
        """)

        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS sigma_rules (
                rule_id         VARCHAR,
                title           VARCHAR,
                description     VARCHAR,
                severity        VARCHAR,
                logsource       VARCHAR,
                detection_sql   VARCHAR,
                tags            VARCHAR[],
                mitre_attack    VARCHAR[],
                enabled         BOOLEAN DEFAULT TRUE,
                created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

    def execute(self, query: str, params=None):
        conn = self.connect()
        if params:
            return conn.execute(query, params)
        return conn.execute(query)

    def fetch_all(self, query: str, params=None) -> list[dict]:
        result = self.execute(query, params)
        columns = [desc[0] for desc in result.description]
        rows = result.fetchall()
        return [dict(zip(columns, row)) for row in rows]

    def fetch_one(self, query: str, params=None) -> dict | None:
        result = self.execute(query, params)
        columns = [desc[0] for desc in result.description]
        row = result.fetchone()
        return dict(zip(columns, row)) if row else None

    def close(self):
        if self._conn:
            self._conn.close()
            self._conn = None


# Global database instance
db = AegisDB()
