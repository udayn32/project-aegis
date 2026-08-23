"""
Project Aegis - Search API
Full-text and SQL-based log searching with filters.
"""

import time
from fastapi import APIRouter, Query, HTTPException
from typing import Optional
from datetime import datetime

from app.models.database import db
from app.models.schemas import SearchRequest, SearchResponse
from app.privacy.redaction_engine import redactor

router = APIRouter(prefix="/api/search", tags=["Search"])


@router.post("/", response_model=SearchResponse)
async def search_events(request: SearchRequest):
    """Search events using filters and free-text query."""
    start = time.time()

    where_clauses = ["1=1"]
    params = []

    if request.query:
        where_clauses.append("""
            (raw_log ILIKE ? OR process_cmd ILIKE ? OR user_name ILIKE ?
             OR src_ip ILIKE ? OR file_path ILIKE ?)
        """)
        q = f"%{request.query}%"
        params.extend([q, q, q, q, q])

    if request.event_class:
        where_clauses.append("event_class = ?")
        params.append(request.event_class)

    if request.severity_min > 0:
        where_clauses.append("severity >= ?")
        params.append(request.severity_min)

    if request.time_start:
        where_clauses.append("event_time >= ?")
        params.append(request.time_start)

    if request.time_end:
        where_clauses.append("event_time <= ?")
        params.append(request.time_end)

    if request.user_name:
        where_clauses.append("user_name ILIKE ?")
        params.append(f"%{request.user_name}%")

    if request.src_ip:
        where_clauses.append("src_ip = ?")
        params.append(request.src_ip)

    where = " AND ".join(where_clauses)

    # Count total matching
    count_result = db.fetch_one(
        f"SELECT COUNT(*) as cnt FROM events WHERE {where}", params
    )
    total = count_result["cnt"] if count_result else 0

    # Fetch paginated results
    query = f"""
        SELECT * FROM events
        WHERE {where}
        ORDER BY event_time DESC
        LIMIT ? OFFSET ?
    """
    params.extend([request.limit, request.offset])
    events = db.fetch_all(query, params)

    duration_ms = (time.time() - start) * 1000

    return SearchResponse(
        total_count=total,
        events=events,
        query_time_ms=round(duration_ms, 2),
    )


@router.get("/quick")
async def quick_search(
    q: str = Query(..., min_length=1, description="Search query"),
    limit: int = Query(50, ge=1, le=500),
):
    """Quick free-text search across all event fields."""
    start = time.time()

    events = db.fetch_all("""
        SELECT event_id, event_time, event_class, severity,
               user_name, src_ip, process_name, process_cmd, file_name
        FROM events
        WHERE raw_log ILIKE ? OR process_cmd ILIKE ?
              OR user_name ILIKE ? OR src_ip ILIKE ?
              OR event_class ILIKE ? OR process_name ILIKE ?
              OR parent_process ILIKE ? OR file_name ILIKE ?
        ORDER BY event_time DESC
        LIMIT ?
    """, [
        f"%{q}%", f"%{q}%", f"%{q}%", f"%{q}%",
        f"%{q}%", f"%{q}%", f"%{q}%", f"%{q}%", limit
    ])

    return {
        "query": q,
        "results": events,
        "count": len(events),
        "query_time_ms": round((time.time() - start) * 1000, 2),
    }


@router.get("/sql")
async def raw_sql_query(
    query: str = Query(..., description="SQL query (SELECT only)"),
    redact: bool = Query(False, description="Apply PII redaction"),
):
    """Execute a raw SQL query against the events database (read-only)."""
    # Safety: only allow SELECT
    if not query.strip().upper().startswith("SELECT"):
        return {"error": "Only SELECT queries are allowed"}

    start = time.time()
    try:
        events = db.fetch_all(query)
        if redact:
            events = [redactor.redact_event(e) for e in events]

        return {
            "results": events,
            "count": len(events),
            "query_time_ms": round((time.time() - start) * 1000, 2),
        }
    except Exception as e:
        return {"error": str(e)}


# ─── PER-EVENT THREAT ANALYSIS ──────────────────────────────────

@router.get("/analyze")
async def analyze_events(
    limit: int = Query(500, ge=1, le=5000),
    offset: int = Query(0, ge=0),
    log_source_file: Optional[str] = None,
):
    """Analyze every log event and classify it as clean / suspicious / malicious."""
    start = time.time()

    where = "1=1"
    params: list = []
    if log_source_file:
        where = "log_source_file ILIKE ?"
        params.append(f"%{log_source_file}%")

    count_row = db.fetch_one(
        f"SELECT COUNT(*) as cnt FROM events WHERE {where}",
        params or None,
    )
    total = count_row["cnt"] if count_row else 0

    events = db.fetch_all(f"""
        SELECT * FROM events
        WHERE {where}
        ORDER BY event_time ASC
        LIMIT ? OFFSET ?
    """, (params or []) + [limit, offset])

    analyzed: list[dict] = []
    summary = {"clean": 0, "suspicious": 0, "malicious": 0, "total": len(events)}

    for ev in events:
        threat_score, threat_level, indicators, mitre_tags = _score_event(ev)
        ev["threat_score"] = threat_score
        ev["threat_level"] = threat_level
        ev["threat_indicators"] = indicators
        ev["mitre_tags"] = mitre_tags
        analyzed.append(ev)
        summary[threat_level] += 1

    return {
        "total_count": total,
        "events": analyzed,
        "summary": summary,
        "query_time_ms": round((time.time() - start) * 1000, 2),
    }


def _score_event(ev: dict) -> tuple[int, str, list[str], list[str]]:
    """Score a single event. Returns (score 0-100, level, indicators, mitre_tags)."""
    score = 0
    indicators: list[str] = []
    mitre: list[str] = []

    cmd = (ev.get("process_cmd") or "").lower()
    raw = (ev.get("raw_log") or "").lower()
    user = ev.get("user_name") or ""
    event_class = (ev.get("event_class") or "").lower()
    auth_result = (ev.get("auth_result") or "").lower()
    process = (ev.get("process_name") or "").lower()
    file_path = (ev.get("file_path") or "").lower()
    severity = ev.get("severity") or 0

    # --- Authentication analysis ---
    if event_class == "authentication" and auth_result == "failure":
        score += 25
        indicators.append("Failed authentication attempt")
        mitre.append("T1110 Brute Force")

    if event_class == "authentication" and auth_result == "success":
        event_time = ev.get("event_time")
        if event_time:
            try:
                from datetime import datetime as _dt
                if isinstance(event_time, str):
                    ts = _dt.fromisoformat(event_time.replace("Z", "+00:00"))
                else:
                    ts = event_time
                hour = ts.hour
                if 0 <= hour <= 5:
                    score += 20
                    indicators.append(f"Off-hours login at {hour}:00")
                    mitre.append("T1078 Valid Accounts")
            except Exception:
                pass

    # --- PowerShell abuse ---
    ps_keywords = [
        "invoke-expression", "iex", "downloadstring", "net.webclient",
        "frombase64string", "encodedcommand", "-enc ", "-e ", "bypass",
        "hidden", "noprofile", "-nop ", "-w hidden",
    ]
    if "powershell" in cmd or "pwsh" in cmd or "powershell" in process:
        ps_hits = [ind for ind in ps_keywords if ind in cmd]
        if ps_hits:
            score += min(40, len(ps_hits) * 15)
            indicators.append(f"Suspicious PowerShell: {', '.join(ps_hits[:3])}")
            mitre.append("T1059.001 PowerShell")

    # --- Certutil download ---
    if "certutil" in cmd and "-urlcache" in cmd:
        score += 45
        indicators.append("Certutil used for file download (LOLBin)")
        mitre.append("T1105 Ingress Tool Transfer")

    # --- WMI lateral movement ---
    if any(kw in cmd for kw in ["wmic", "process call create", "win32_process"]):
        score += 35
        indicators.append("WMI-based lateral movement")
        mitre.append("T1047 WMI")

    # --- Service installation ---
    if event_class in ("service_activity",):
        score += 30
        indicators.append("New service installation detected")
        mitre.append("T1543 Create/Modify System Process")

    # --- Scheduled task ---
    if event_class in ("scheduled_job_activity",):
        if not user.endswith("$"):
            score += 30
            indicators.append("Scheduled task created (persistence)")
            mitre.append("T1053 Scheduled Task/Job")

    # --- Privilege escalation via sudo ---
    if "sudo" in process or "sudo" in raw:
        dangerous_cmds = [
            "useradd", "usermod", "chmod u+s", "passwd",
            "/etc/shadow", "visudo",
        ]
        if any(dc in cmd or dc in raw for dc in dangerous_cmds):
            score += 35
            indicators.append("Privilege escalation via sudo")
            mitre.append("T1548 Abuse Elevation Control")

    # --- Reverse shell / C2 patterns ---
    c2_patterns = [
        "socket.socket", "os.dup2", "subprocess.call",
        "bash -i", "/dev/tcp", "nc -lvp", "ncat", "netcat",
        "reverse_tcp", "meterpreter",
    ]
    if any(p in cmd or p in raw for p in c2_patterns):
        score += 50
        indicators.append("Reverse shell / C2 beacon pattern")
        mitre.append("T1059 Command and Scripting")

    # --- Data exfiltration ---
    exfil_patterns = ["curl", "wget", "scp", "exfil", "tar czf", "base64"]
    exfil_hits = [p for p in exfil_patterns if p in cmd or p in raw]
    if len(exfil_hits) >= 2:
        score += 30
        indicators.append(f"Possible data exfiltration ({', '.join(exfil_hits[:3])})")
        mitre.append("T1041 Exfiltration Over C2")

    # --- Log/evidence tampering ---
    tamper_patterns = [
        "wevtutil cl", "rm -rf /var/log", "history -c",
        "truncate -s 0", "shred", "auditd", "disable rsyslog",
        "set-mppreference -disablerealtimemonitoring",
    ]
    if any(tp in cmd or tp in raw for tp in tamper_patterns):
        score += 40
        indicators.append("Anti-forensic / log tampering activity")
        mitre.append("T1070 Indicator Removal")

    # --- Encoded/obfuscated commands (high entropy heuristic) ---
    if len(cmd) > 50:
        from collections import Counter
        import math
        counter = Counter(cmd)
        length = len(cmd)
        entropy = -sum(
            (c / length) * math.log2(c / length)
            for c in counter.values() if c > 0
        )
        if entropy > 5.0:
            score += 25
            indicators.append(f"High entropy command (H={entropy:.1f}) — possible encoding")
            mitre.append("T1027 Obfuscated Files")

    # --- Suspicious file paths ---
    sus_paths = ["\\temp\\", "/tmp/", "appdata\\local\\temp", "svchost.exe"]
    if any(sp in file_path or sp in cmd for sp in sus_paths):
        if not any(benign in cmd for benign in [
            "windows\\system32\\svchost", "program files"
        ]):
            score += 15
            indicators.append("Suspicious file location")

    # --- Large data transfer ---
    bytes_out = ev.get("bytes_out") or 0
    if bytes_out > 1_000_000:
        score += 20
        mb = bytes_out / 1_048_576
        indicators.append(f"Large outbound transfer ({mb:.1f} MB)")
        mitre.append("T1048 Exfiltration Over Alternative Protocol")

    # --- Nmap / port scan ---
    if "nmap" in cmd or "masscan" in cmd:
        score += 25
        indicators.append("Network reconnaissance / port scan")
        mitre.append("T1046 Network Service Discovery")

    # --- Shadow copy deletion (ransomware) ---
    if "vssadmin" in cmd and "delete" in cmd:
        score += 50
        indicators.append("Volume shadow copy deletion (ransomware indicator)")
        mitre.append("T1490 Inhibit System Recovery")

    if "bcdedit" in cmd and "recoveryenabled" in cmd:
        score += 45
        indicators.append("Boot recovery disabled (ransomware indicator)")
        mitre.append("T1490 Inhibit System Recovery")

    # --- Registry persistence ---
    if "reg add" in cmd and "currentversion\\run" in cmd:
        score += 35
        indicators.append("Registry Run key persistence")
        mitre.append("T1547.001 Registry Run Keys")

    # --- HIPAA / PHI-specific detections ---
    phi_keywords = [
        "patient", "medical", "health_record", "ehr", "emr", "hipaa",
        "diagnosis", "prescription", "phi", "dob", "ssn", "insurance",
        "claim", "hl7", "dicom", "fhir", "icd-10", "cpt",
        "protected_health", "healthcare", "clinical",
    ]
    phi_hits = [k for k in phi_keywords if k in cmd or k in raw or k in file_path]
    if phi_hits:
        score += 20
        indicators.append(f"HIPAA: PHI-related access ({', '.join(phi_hits[:3])})")
        mitre.append("HIPAA Access Control")

    # Bulk medical record access / export
    hipaa_export = ["export_patient", "bulk_download", "select * from patient",
                    "dump_records", "backup_ehr", "copy_health"]
    if any(he in cmd or he in raw for he in hipaa_export):
        score += 40
        indicators.append("HIPAA: Bulk PHI data export detected")
        mitre.append("HIPAA §164.308 Data Breach")

    # HIPAA audit log tampering
    hipaa_audit_tamper = ["hipaa_log", "audit_trail", "access_log",
                          "compliance_log", "phi_audit"]
    if any(tp in cmd or tp in raw for tp in tamper_patterns):
        if any(ha in cmd or ha in raw or ha in file_path for ha in hipaa_audit_tamper):
            score += 45
            indicators.append("HIPAA: Audit trail tampering")
            mitre.append("HIPAA §164.312(b) Audit Controls")

    # Unauthorized after-hours PHI access
    if phi_hits and event_class == "authentication" and auth_result == "success":
        event_time = ev.get("event_time")
        if event_time:
            try:
                from datetime import datetime as _dt2
                if isinstance(event_time, str):
                    ts2 = _dt2.fromisoformat(event_time.replace("Z", "+00:00"))
                else:
                    ts2 = event_time
                if 22 <= ts2.hour or ts2.hour <= 4:
                    score += 30
                    indicators.append(f"HIPAA: Off-hours PHI access at {ts2.hour}:00")
                    mitre.append("HIPAA §164.312(a) Access Control")
            except Exception:
                pass

    # --- ISO 27001 compliance detections ---
    # A.9 - Access Control violations
    iso_access_patterns = [
        "access denied", "permission denied", "unauthorized",
        "forbidden", "access violation", "insufficient privilege",
    ]
    iso_access_hits = [p for p in iso_access_patterns if p in raw or p in cmd]
    if iso_access_hits:
        score += 15
        indicators.append(f"ISO 27001 A.9: Access control violation ({', '.join(iso_access_hits[:2])})")
        mitre.append("ISO 27001 A.9 Access Control")

    # A.12.4 - Logging and monitoring (failed auth in bulk)
    if event_class == "authentication" and auth_result == "failure":
        mitre.append("ISO 27001 A.12.4 Logging & Monitoring")

    # A.12.2 - Malware protection indicators
    malware_indicators = [
        "malware", "virus", "trojan", "ransomware", "keylogger",
        "rootkit", "backdoor", "exploit", "payload", "shellcode",
    ]
    malware_hits = [m for m in malware_indicators if m in cmd or m in raw]
    if malware_hits:
        score += 30
        indicators.append(f"ISO 27001 A.12.2: Malware indicator ({', '.join(malware_hits[:2])})")
        mitre.append("ISO 27001 A.12.2 Malware Protection")

    # A.8 - Asset management (unauthorized device/media)
    asset_patterns = ["usb", "removable", "mounted", "external drive", "mass storage"]
    asset_hits = [a for a in asset_patterns if a in raw or a in cmd]
    if asset_hits:
        score += 10
        indicators.append(f"ISO 27001 A.8: External media activity ({', '.join(asset_hits[:2])})")
        mitre.append("ISO 27001 A.8 Asset Management")

    # --- GDPR compliance detections ---
    # Art. 32 - Security of Processing / Personal Data
    gdpr_pii_patterns = [
        "personal_data", "gdpr", "name", "email", "address",
        "passport", "national_id", "birth_date", "phone_number",
        "credit_card", "bank_account", "social_security",
    ]
    gdpr_hits = [g for g in gdpr_pii_patterns if g in cmd or g in raw or g in file_path]
    if len(gdpr_hits) >= 2:
        score += 20
        indicators.append(f"GDPR Art.32: Personal data access ({', '.join(gdpr_hits[:3])})")
        mitre.append("GDPR Art.32 Security of Processing")

    # Art. 17 - Right to erasure / data deletion
    gdpr_erasure = ["delete_user", "erase_data", "right_to_forget",
                    "gdpr_delete", "purge_personal", "anonymize"]
    if any(ge in cmd or ge in raw for ge in gdpr_erasure):
        score += 15
        indicators.append("GDPR Art.17: Data erasure / right to be forgotten operation")
        mitre.append("GDPR Art.17 Right to Erasure")

    # Art. 33 - Breach notification (large data transfers of PII)
    if gdpr_hits and bytes_out > 500_000:
        score += 35
        indicators.append("GDPR Art.33: Potential data breach — PII bulk transfer detected")
        mitre.append("GDPR Art.33 Breach Notification")

    # Art. 44 - Cross-border data transfer
    cross_border_patterns = ["transfer", "export", "cross-border", "third_country",
                             "international", "offshore"]
    if gdpr_hits and any(cb in cmd or cb in raw for cb in cross_border_patterns):
        score += 25
        indicators.append("GDPR Art.44: Potential cross-border personal data transfer")
        mitre.append("GDPR Art.44 International Transfer")

    # --- Factor in original severity ---
    if severity >= 3:
        score += 10
    if severity >= 4:
        score += 10

    # Clamp
    score = min(score, 100)

    # Classify
    if score >= 50:
        level = "malicious"
    elif score >= 20:
        level = "suspicious"
    else:
        level = "clean"

    if not indicators:
        indicators.append("No threat indicators detected")

    return score, level, indicators, list(dict.fromkeys(mitre))


# ─── METADATA ENDPOINTS ─────────────────────────────────────────

@router.get("/event-classes")
async def get_event_classes():
    """Get all unique event classes with counts."""
    rows = db.fetch_all("""
        SELECT event_class, COUNT(*) as count
        FROM events
        GROUP BY event_class
        ORDER BY count DESC
    """)
    return {"classes": rows}


@router.get("/source-files")
async def get_source_files():
    """Get all unique log source files."""
    rows = db.fetch_all("""
        SELECT log_source_file, COUNT(*) as event_count
        FROM events
        WHERE log_source_file IS NOT NULL
        GROUP BY log_source_file
        ORDER BY event_count DESC
    """)
    return {"files": rows}


@router.get("/timeline")
async def get_event_timeline(
    interval: str = Query("hour", description="hour, day, or minute"),
    event_class: Optional[str] = None,
):
    """Get event counts over time for timeline visualization."""
    if interval not in {"minute", "hour", "day"}:
        raise HTTPException(
            status_code=400,
            detail="interval must be one of: minute, hour, day",
        )

    where = ""
    params = []
    if event_class:
        where = "WHERE event_class = ?"
        params = [event_class]

    rows = db.fetch_all(f"""
        SELECT
            date_trunc('{interval}', event_time) AS time_bucket,
            event_class,
            COUNT(*) AS count
        FROM events
        {where}
        GROUP BY time_bucket, event_class
        ORDER BY time_bucket
    """, params if params else None)

    return {"timeline": rows}
