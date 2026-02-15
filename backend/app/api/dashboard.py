"""
Project Aegis - Dashboard API
Aggregated statistics and visualizations.
"""

from fastapi import APIRouter
from app.models.database import db

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/stats")
async def get_dashboard_stats():
    """Get comprehensive dashboard statistics."""
    conn = db.connect()

    # Total events
    total_events = db.fetch_one("SELECT COUNT(*) as cnt FROM events")
    total_alerts = db.fetch_one("SELECT COUNT(*) as cnt FROM alerts")

    # Alerts by severity
    alert_counts = db.fetch_all("""
        SELECT severity, COUNT(*) as count FROM alerts
        GROUP BY severity
    """)
    severity_map = {r["severity"]: r["count"] for r in alert_counts}

    # Top event classes
    top_classes = db.fetch_all("""
        SELECT event_class, COUNT(*) as count
        FROM events GROUP BY event_class
        ORDER BY count DESC LIMIT 10
    """)

    # Top source IPs
    top_ips = db.fetch_all("""
        SELECT src_ip, COUNT(*) as count
        FROM events
        WHERE src_ip IS NOT NULL
        GROUP BY src_ip
        ORDER BY count DESC LIMIT 10
    """)

    # Top users
    top_users = db.fetch_all("""
        SELECT user_name, COUNT(*) as count
        FROM events
        WHERE user_name IS NOT NULL
        GROUP BY user_name
        ORDER BY count DESC LIMIT 10
    """)

    # Events timeline (hourly)
    timeline = db.fetch_all("""
        SELECT
            date_trunc('hour', event_time) AS hour,
            COUNT(*) AS count
        FROM events
        WHERE event_time IS NOT NULL
        GROUP BY hour
        ORDER BY hour
    """)

    # MITRE ATT&CK coverage
    mitre = db.fetch_all("""
        SELECT mitre_tactic, COUNT(*) as count
        FROM alerts
        WHERE mitre_tactic IS NOT NULL AND mitre_tactic != ''
        GROUP BY mitre_tactic
        ORDER BY count DESC
    """)

    # Risk score distribution
    risk_dist = db.fetch_all("""
        SELECT
            CASE
                WHEN risk_score < 25 THEN 'Low (0-25)'
                WHEN risk_score < 50 THEN 'Medium (25-50)'
                WHEN risk_score < 75 THEN 'High (50-75)'
                ELSE 'Critical (75-100)'
            END AS risk_bucket,
            COUNT(*) AS count
        FROM alerts
        GROUP BY risk_bucket
        ORDER BY risk_bucket
    """)

    # Ingestion history
    ingestions = db.fetch_all("""
        SELECT file_name, event_count, events_per_sec, duration_sec, start_time
        FROM ingestion_log
        ORDER BY start_time DESC
        LIMIT 10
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
