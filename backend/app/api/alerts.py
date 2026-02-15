"""
Project Aegis - Alerts API
Detection execution and alert management.
"""

from fastapi import APIRouter, Query
from typing import Optional

from app.models.database import db
from app.detection.sigma_engine import SigmaEngine
from app.detection.anomaly_detector import AnomalyDetector
from app.detection.sequence_analyzer import SequenceAnalyzer
from app.integrity.chain_of_custody import custody

router = APIRouter(prefix="/api/alerts", tags=["Alerts"])


@router.post("/run-detection")
async def run_full_detection():
    """
    Execute the complete detection pipeline:
    1. Sigma rules (deterministic)
    2. Statistical anomalies (Z-Score, Entropy, Benford)
    3. Behavioral sequences (N-Gram)
    """
    custody.log_action("detection_run", "Full detection pipeline initiated")

    results = {
        "sigma": {"alerts": [], "stats": {}},
        "anomaly": {"alerts": [], "stats": {}},
        "sequence": {"alerts": [], "stats": {}},
    }

    # 1. Sigma rule detection
    sigma = SigmaEngine()
    rules_loaded = sigma.load_rules()
    if rules_loaded > 0:
        sigma_alerts = sigma.run_detection()
        results["sigma"]["alerts"] = sigma_alerts
        results["sigma"]["stats"] = sigma.get_stats()

    # 2. Statistical anomaly detection
    anomaly = AnomalyDetector()
    anomaly_alerts = anomaly.run_all_detections()
    results["anomaly"]["alerts"] = anomaly_alerts
    results["anomaly"]["stats"] = anomaly.get_stats()

    # 3. Behavioral sequence analysis
    sequence = SequenceAnalyzer()
    sequence_alerts = sequence.analyze()
    results["sequence"]["alerts"] = sequence_alerts
    results["sequence"]["stats"] = sequence.get_stats()

    total_alerts = (
        len(results["sigma"]["alerts"])
        + len(results["anomaly"]["alerts"])
        + len(results["sequence"]["alerts"])
    )

    custody.log_action(
        "detection_complete",
        f"Detection complete: {total_alerts} total alerts generated"
    )

    return {
        "total_alerts": total_alerts,
        "results": results,
    }


@router.get("/")
async def get_alerts(
    severity: Optional[str] = None,
    status: str = Query("all"),
    source: Optional[str] = None,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
):
    """Get all alerts with optional filtering."""
    where_clauses = ["1=1"]
    params = []

    if severity:
        where_clauses.append("severity = ?")
        params.append(severity)

    if status != "all":
        where_clauses.append("status = ?")
        params.append(status)

    if source:
        where_clauses.append("rule_source = ?")
        params.append(source)

    where = " AND ".join(where_clauses)

    total = db.fetch_one(
        f"SELECT COUNT(*) as cnt FROM alerts WHERE {where}", params
    )
    total_count = total["cnt"] if total else 0

    alerts = db.fetch_all(f"""
        SELECT * FROM alerts
        WHERE {where}
        ORDER BY
            CASE severity
                WHEN 'critical' THEN 0
                WHEN 'high' THEN 1
                WHEN 'medium' THEN 2
                WHEN 'low' THEN 3
                ELSE 4
            END,
            alert_time DESC
        LIMIT ? OFFSET ?
    """, params + [limit, offset])

    return {
        "total": total_count,
        "alerts": alerts,
    }


@router.get("/summary")
async def get_alert_summary():
    """Get alert counts by severity and source."""
    by_severity = db.fetch_all("""
        SELECT severity, COUNT(*) as count
        FROM alerts
        GROUP BY severity
        ORDER BY
            CASE severity
                WHEN 'critical' THEN 0
                WHEN 'high' THEN 1
                WHEN 'medium' THEN 2
                WHEN 'low' THEN 3
                ELSE 4
            END
    """)

    by_source = db.fetch_all("""
        SELECT rule_source, COUNT(*) as count
        FROM alerts
        GROUP BY rule_source
    """)

    by_mitre = db.fetch_all("""
        SELECT mitre_tactic, mitre_technique, COUNT(*) as count
        FROM alerts
        WHERE mitre_tactic IS NOT NULL AND mitre_tactic != ''
        GROUP BY mitre_tactic, mitre_technique
        ORDER BY count DESC
    """)

    return {
        "by_severity": by_severity,
        "by_source": by_source,
        "by_mitre": by_mitre,
    }


@router.put("/{alert_id}/status")
async def update_alert_status(alert_id: str, status: str, notes: str = ""):
    """Update alert status (open, investigating, false_positive, resolved)."""
    valid_statuses = {"open", "investigating", "false_positive", "resolved"}
    if status not in valid_statuses:
        return {"error": f"Invalid status. Must be one of: {valid_statuses}"}

    db.execute("""
        UPDATE alerts SET status = ?, analyst_notes = ?
        WHERE alert_id = ?
    """, [status, notes, alert_id])

    custody.log_action(
        "alert_status_change",
        f"Alert {alert_id} status changed to '{status}'. Notes: {notes}"
    )

    return {"alert_id": alert_id, "status": status}
