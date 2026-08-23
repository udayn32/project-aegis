"""
Project Aegis - Ingestion API
Handles file upload, parsing, normalization, and storage of log data.
"""

import uuid
import time
from pathlib import Path
from datetime import datetime, timezone

from fastapi import APIRouter, UploadFile, File, Form, HTTPException, Query

from app.config import config, UPLOAD_DIR
from app.models.database import db
from app.models.schemas import IngestResponse
from app.parsers import get_parser
from app.normalizer.ocsf_mapper import OCSFMapper
from app.integrity.merkle_tree import session_merkle_tree
from app.integrity.chain_of_custody import custody

router = APIRouter(prefix="/api/ingest", tags=["Ingestion"])

ocsf_mapper = OCSFMapper()


@router.post("/upload", response_model=IngestResponse)
async def upload_and_ingest(
    file: UploadFile = File(...),
    log_format: str = Form("auto"),
):
    """
    Upload a log file, parse it, normalize to OCSF, and store in DuckDB.
    Supports: .evtx, .log, .syslog, .json, .jsonl
    """
    ingest_id = str(uuid.uuid4())
    start_time = time.time()

    # Save uploaded file
    file_path = UPLOAD_DIR / f"{ingest_id}_{file.filename}"
    try:
        contents = await file.read()
        with open(file_path, "wb") as f:
            f.write(contents)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"File save failed: {e}")

    # Log chain of custody
    custody.log_action(
        "file_ingested",
        f"File uploaded: {file.filename} ({len(contents)} bytes)",
    )

    # Parse and normalize
    parser = get_parser(str(file_path), log_format)
    conn = db.connect()

    event_count = 0
    batch = []

    try:
        for event in parser.parse():
            # Enrich with OCSF mapper
            event = ocsf_mapper.enrich_event(event)

            # Add to Merkle tree for integrity
            merkle_hash = session_merkle_tree.add_leaf(event.raw_log or str(event.event_id))
            event.merkle_hash = merkle_hash

            # Accumulate batch
            batch.append(event)
            event_count += 1

            # Batch insert every N events
            if len(batch) >= config.batch_size:
                _insert_batch(conn, batch)
                batch = []

        # Insert remaining
        if batch:
            _insert_batch(conn, batch)

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Parse error: {e}")

    # Build Merkle tree
    merkle_root = session_merkle_tree.build_tree() if event_count > 0 else ""

    duration = time.time() - start_time
    eps = event_count / duration if duration > 0 else 0

    # Create evidence bag
    custody.create_evidence_bag(
        source_file=str(file_path),
        event_count=event_count,
        merkle_root=merkle_root,
    )

    # Log ingestion metadata
    conn.execute("""
        INSERT INTO ingestion_log
            (ingest_id, file_name, file_size_bytes, event_count,
             start_time, end_time, duration_sec, events_per_sec,
             merkle_root, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, [
        ingest_id, file.filename, len(contents), event_count,
        datetime.fromtimestamp(start_time, tz=timezone.utc),
        datetime.now(timezone.utc),
        round(duration, 3), round(eps, 1),
        merkle_root, "completed"
    ])

    return IngestResponse(
        ingest_id=ingest_id,
        file_name=file.filename,
        event_count=event_count,
        duration_sec=round(duration, 3),
        events_per_sec=round(eps, 1),
        merkle_root=merkle_root,
        status="completed",
    )


@router.get("/history")
async def get_ingestion_history(limit: int = Query(25, ge=1, le=200)):
    """Get history of all ingested log files."""
    rows = db.fetch_all("""
        SELECT * FROM ingestion_log ORDER BY start_time DESC LIMIT ?
    """, [limit])
    return {"ingestions": rows}


@router.get("/stats")
async def get_ingestion_stats():
    """Get parser and ingestion statistics."""
    row = db.fetch_one("""
        SELECT
            COUNT(*) as total_ingestions,
            SUM(event_count) as total_events,
            SUM(file_size_bytes) as total_bytes,
            AVG(events_per_sec) as avg_eps
        FROM ingestion_log
    """)
    return row or {}


@router.get("/summary")
async def get_ingestion_summary():
    """Get a compact summary for the ingestion dashboard."""
    totals = db.fetch_one("""
        SELECT
            COUNT(*) as total_ingestions,
            COALESCE(SUM(event_count), 0) as total_events,
            COALESCE(SUM(file_size_bytes), 0) as total_bytes,
            COALESCE(AVG(events_per_sec), 0) as avg_eps
        FROM ingestion_log
    """) or {}

    latest = db.fetch_one("""
        SELECT file_name, start_time, end_time, status, merkle_root
        FROM ingestion_log
        ORDER BY start_time DESC
        LIMIT 1
    """) or {}

    return {
        "total_ingestions": totals.get("total_ingestions", 0),
        "total_events": totals.get("total_events", 0),
        "total_bytes": totals.get("total_bytes", 0),
        "avg_eps": round(totals.get("avg_eps", 0) or 0, 1),
        "latest_file_name": latest.get("file_name"),
        "latest_start_time": latest.get("start_time"),
        "latest_end_time": latest.get("end_time"),
        "latest_status": latest.get("status"),
        "latest_merkle_root": latest.get("merkle_root"),
    }


def _insert_batch(conn, events: list):
    """Batch insert OCSF events into DuckDB."""
    for event in events:
        try:
            conn.execute("""
                INSERT INTO events (
                    event_id, event_time, event_class, event_category, severity,
                    source_type, raw_log, src_ip, src_port, src_hostname,
                    src_geo_country, src_geo_city, dst_ip, dst_port, dst_hostname,
                    user_name, user_domain, user_sid,
                    process_name, process_pid, process_cmd, parent_process, parent_pid,
                    logon_type, auth_protocol, auth_result,
                    file_name, file_path, file_hash, file_action,
                    protocol, bytes_in, bytes_out,
                    alert_name, alert_severity, risk_score,
                    log_source_file, merkle_hash
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?
                )
            """, [
                event.event_id, event.event_time, event.event_class,
                event.event_category, event.severity, event.source_type,
                event.raw_log, event.src_ip, event.src_port, event.src_hostname,
                event.src_geo_country, event.src_geo_city,
                event.dst_ip, event.dst_port, event.dst_hostname,
                event.user_name, event.user_domain, event.user_sid,
                event.process_name, event.process_pid, event.process_cmd,
                event.parent_process, event.parent_pid,
                event.logon_type, event.auth_protocol, event.auth_result,
                event.file_name, event.file_path, event.file_hash, event.file_action,
                event.protocol, event.bytes_in, event.bytes_out,
                event.alert_name, event.alert_severity, event.risk_score,
                event.log_source_file, event.merkle_hash,
            ])
        except Exception:
            pass
