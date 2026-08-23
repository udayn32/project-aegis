"""
Project Aegis - Dashboard API
Aggregated statistics and visualizations.
"""

from fastapi import APIRouter, Query
from app.models.database import db

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/stats")
async def get_dashboard_stats(file_name: str | None = Query(None, description="Filter stats by ingested log file")):
    """Get comprehensive dashboard statistics."""
    where_clauses = []
    params = []
    alert_params = []

    if file_name:
        where_clauses.append("log_source_file = ?")
        params.append(file_name)
        alert_params.append(file_name)

    events_where = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
    alerts_where = "WHERE list_contains(source_files, ?)" if file_name else ""

    # Total events
    total_events = db.fetch_one(f"SELECT COUNT(*) as cnt FROM events {events_where}", params)
    total_alerts = db.fetch_one(f"SELECT COUNT(*) as cnt FROM alerts {alerts_where}", alert_params)

    # Alerts by severity
    alert_counts = db.fetch_all(f"""
        SELECT severity, COUNT(*) as count FROM alerts
        {alerts_where}
        GROUP BY severity
    """, alert_params)
    severity_map = {r["severity"]: r["count"] for r in alert_counts}

    # Top event classes
    top_classes = db.fetch_all(f"""
        SELECT event_class, COUNT(*) as count
        FROM events
        {events_where}
        GROUP BY event_class
        ORDER BY count DESC LIMIT 10
    """, params)

    # Top source IPs
    top_ips = db.fetch_all(f"""
        SELECT src_ip, COUNT(*) as count
        FROM events
        {events_where if events_where else 'WHERE 1=1'}
        AND src_ip IS NOT NULL
        GROUP BY src_ip
        ORDER BY count DESC LIMIT 10
    """, params)

    # Top users
    top_users = db.fetch_all(f"""
        SELECT user_name, COUNT(*) as count
        FROM events
        {events_where if events_where else 'WHERE 1=1'}
        AND user_name IS NOT NULL
        GROUP BY user_name
        ORDER BY count DESC LIMIT 10
    """, params)

    # Events timeline (hourly)
    timeline = db.fetch_all(f"""
        SELECT
            date_trunc('hour', event_time) AS hour,
            COUNT(*) AS count
        FROM events
        {events_where if events_where else 'WHERE 1=1'}
        AND event_time IS NOT NULL
        GROUP BY hour
        ORDER BY hour
    """, params)

    # MITRE ATT&CK coverage
    mitre = db.fetch_all(f"""
        SELECT mitre_tactic, COUNT(*) as count
        FROM alerts
        {f'{alerts_where} AND' if alerts_where else 'WHERE'} mitre_tactic IS NOT NULL AND mitre_tactic != ''
        GROUP BY mitre_tactic
        ORDER BY count DESC
    """, alert_params)

    # Risk score distribution
    risk_dist = db.fetch_all(f"""
        SELECT
            CASE
                WHEN risk_score < 25 THEN 'Low (0-25)'
                WHEN risk_score < 50 THEN 'Medium (25-50)'
                WHEN risk_score < 75 THEN 'High (50-75)'
                ELSE 'Critical (75-100)'
            END AS risk_bucket,
            COUNT(*) AS count
        FROM alerts
        {alerts_where}
        GROUP BY risk_bucket
        ORDER BY risk_bucket
    """, alert_params)

    # Ingestion history
    ingestions = db.fetch_all("""
        SELECT file_name, event_count, events_per_sec, duration_sec, start_time
        FROM ingestion_log
        ORDER BY start_time DESC
        LIMIT 10
    """)

    available_files = db.fetch_all("""
        SELECT DISTINCT file_name
        FROM ingestion_log
        WHERE file_name IS NOT NULL AND file_name != ''
        ORDER BY file_name
    """)

    return {
        "total_events": total_events["cnt"] if total_events else 0,
        "total_alerts": total_alerts["cnt"] if total_alerts else 0,
        "critical_alerts": severity_map.get("critical", 0),
        "high_alerts": severity_map.get("high", 0),
        "medium_alerts": severity_map.get("medium", 0),
        "low_alerts": severity_map.get("low", 0),
        "top_event_classes": top_classes,
        "top_source_ips": top_ips,
        "top_users": top_users,
        "events_timeline": timeline,
        "alerts_by_mitre": mitre,
        "risk_score_distribution": risk_dist,
        "ingestion_history": ingestions,
        "selected_log_file": file_name,
        "available_log_files": [row["file_name"] for row in available_files],
    }


@router.get("/health")
async def health_check():
    """System health and performance metrics."""
    try:
        event_count = db.fetch_one("SELECT COUNT(*) as cnt FROM events")
        db_size = db.fetch_one("SELECT database_size FROM pragma_database_size()")
        return {
            "status": "healthy",
            "database": "connected",
            "total_events": event_count["cnt"] if event_count else 0,
            "database_size": db_size.get("database_size", "unknown") if db_size else "unknown",
        }
    except Exception as e:
        return {"status": "unhealthy", "error": str(e)}
