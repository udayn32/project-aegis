"""
Project Aegis - Pydantic Schemas (OCSF-aligned)
Data models for the portable log analysis system.
"""

from pydantic import BaseModel, Field
from datetime import datetime
from typing import Optional


# ─── OCSF Event Schemas ───────────────────────────────────────────

class OCSFEvent(BaseModel):
    """Open Cybersecurity Schema Framework base event."""
    event_id: str
    event_time: datetime
    event_class: str                    # e.g., "authentication", "process_activity"
    event_category: str = ""            # e.g., "identity", "system"
    severity: int = 0                   # 0=info, 1=low, 2=medium, 3=high, 4=critical
    source_type: str = ""               # "windows_evtx", "syslog", "json"
    raw_log: str = ""

    # Source endpoint
    src_ip: Optional[str] = None
    src_port: Optional[int] = None
    src_hostname: Optional[str] = None
    src_geo_country: Optional[str] = None
    src_geo_city: Optional[str] = None

    # Destination endpoint
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    dst_hostname: Optional[str] = None

    # User context
    user_name: Optional[str] = None
    user_domain: Optional[str] = None
    user_sid: Optional[str] = None

    # Process context
    process_name: Optional[str] = None
    process_pid: Optional[int] = None
    process_cmd: Optional[str] = None
    parent_process: Optional[str] = None
    parent_pid: Optional[int] = None

    # Authentication
    logon_type: Optional[int] = None
    auth_protocol: Optional[str] = None
    auth_result: Optional[str] = None

    # File activity
    file_name: Optional[str] = None
    file_path: Optional[str] = None
    file_hash: Optional[str] = None
    file_action: Optional[str] = None

    # Network
    protocol: Optional[str] = None
    bytes_in: Optional[int] = None
    bytes_out: Optional[int] = None

    # Detection metadata
    alert_name: Optional[str] = None
    alert_severity: Optional[str] = None
    risk_score: float = 0.0

    # Metadata
    log_source_file: Optional[str] = None
    merkle_hash: Optional[str] = None


# ─── API Request/Response Models ──────────────────────────────────

class IngestRequest(BaseModel):
    """Request to ingest a log file."""
    file_path: Optional[str] = None
    log_format: str = "auto"            # auto, evtx, syslog, json


class IngestResponse(BaseModel):
    """Response after log ingestion."""
    ingest_id: str
    file_name: str
    event_count: int
    duration_sec: float
    events_per_sec: float
    merkle_root: str
    status: str


class SearchRequest(BaseModel):
    """Log search query."""
    query: str = ""                     # Free-text or SQL WHERE clause
    event_class: Optional[str] = None
    severity_min: int = 0
    time_start: Optional[datetime] = None
    time_end: Optional[datetime] = None
    user_name: Optional[str] = None
    src_ip: Optional[str] = None
    limit: int = 100
    offset: int = 0


class SearchResponse(BaseModel):
    """Search results."""
    total_count: int
    events: list[dict]
    query_time_ms: float


class AlertModel(BaseModel):
    """Detection alert."""
    alert_id: str
    alert_time: datetime
    rule_name: str
    rule_source: str                    # "sigma", "anomaly", "sequence"
    severity: str                       # "low", "medium", "high", "critical"
    description: str
    event_ids: list[str] = []
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    risk_score: float = 0.0
    status: str = "open"
    analyst_notes: str = ""


class DashboardStats(BaseModel):
    """Dashboard overview statistics."""
    total_events: int
    total_alerts: int
    critical_alerts: int
    high_alerts: int
    medium_alerts: int
    low_alerts: int
    top_event_classes: list[dict]
    top_source_ips: list[dict]
    top_users: list[dict]
    events_timeline: list[dict]
    alerts_by_mitre: list[dict]
    risk_score_distribution: list[dict]
    ingestion_history: list[dict]


class IntegrityReport(BaseModel):
    """Merkle tree integrity verification report."""
    merkle_root: str
    total_events: int
    verified: bool
    timestamp: datetime
    verification_details: str


class UpdatePackage(BaseModel):
    """Secure Update Protocol package metadata."""
    version: str
    issuer: str
    valid_until: datetime
    payload_hash: str
    signature: str
    rule_count: int
