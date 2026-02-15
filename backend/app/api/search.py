"""
Project Aegis - Search API
Full-text and SQL-based log searching with filters.
"""

import time
from fastapi import APIRouter, Query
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
               user_name, src_ip, process_name, process_cmd
        FROM events
        WHERE raw_log ILIKE ? OR process_cmd ILIKE ?
              OR user_name ILIKE ? OR src_ip ILIKE ?
        ORDER BY event_time DESC
        LIMIT ?
    """, [f"%{q}%", f"%{q}%", f"%{q}%", f"%{q}%", limit])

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


@router.get("/timeline")
async def get_event_timeline(
    interval: str = Query("hour", description="hour, day, or minute"),
    event_class: Optional[str] = None,
):
    """Get event counts over time for timeline visualization."""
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
