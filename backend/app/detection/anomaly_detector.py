"""
Project Aegis - Statistical Anomaly Detector
Implements Z-Score, Shannon Entropy, and Benford's Law analysis.
Zero-training-data methods for detecting unknown threats in air-gapped networks.
"""

import math
import uuid
from collections import Counter
from datetime import datetime, timezone

import numpy as np
from scipy import stats as scipy_stats

from app.models.database import db
from app.config import config


class AnomalyDetector:
    """
    Lightweight statistical anomaly detection engine.
    Operates without ML training data — ideal for portable/offline use.
    """

    def __init__(self):
        self.zscore_threshold = config.zscore_threshold      # default 3.0
        self.entropy_threshold = config.entropy_threshold     # default 5.2
        self.alerts: list[dict] = []

    @staticmethod
    def _files_for_query(query: str, params=None) -> list[str]:
        rows = db.fetch_all(query, params)
        return sorted({
            row["log_source_file"] for row in rows if row.get("log_source_file")
        })

    def run_all_detections(self) -> list[dict]:
        """Run all anomaly detection methods and return alerts."""
        self.alerts = []
        self.detect_volume_anomalies()
        self.detect_entropy_anomalies()
        self.detect_benford_anomalies()
        self.detect_time_anomalies()
        self._store_alerts()
        return self.alerts

    # ─── Z-SCORE VOLUME ANOMALY ──────────────────────────────────

    def detect_volume_anomalies(self, window_minutes: int = 60):
        """
        Detect abnormal event volume spikes using Z-Score.

        Z_t = (X_t - μ) / σ

        Where X_t = event count in window t
        Triggers alert if Z > threshold (default 3.0)
        """
        conn = db.connect()

        try:
            result = conn.execute(f"""
                SELECT
                    time_bucket(INTERVAL '{window_minutes} minutes', event_time) AS window_start,
                    event_class,
                    COUNT(*) AS event_count
                FROM events
                WHERE event_time IS NOT NULL
                GROUP BY window_start, event_class
                ORDER BY window_start
            """).fetchall()
        except Exception:
            # Fallback for DuckDB versions without time_bucket
            result = conn.execute(f"""
                SELECT
                    date_trunc('hour', event_time) AS window_start,
                    event_class,
                    COUNT(*) AS event_count
                FROM events
                WHERE event_time IS NOT NULL
                GROUP BY window_start, event_class
                ORDER BY window_start
            """).fetchall()

        if not result:
            return

        # Group by event_class
        class_windows: dict[str, list[tuple]] = {}
        for window_start, event_class, count in result:
            if event_class not in class_windows:
                class_windows[event_class] = []
            class_windows[event_class].append((window_start, count))

        for event_class, windows in class_windows.items():
            counts = [w[1] for w in windows]
            if len(counts) < 3:
                continue

            mean = np.mean(counts)
            std = np.std(counts)
            if std == 0:
                continue

            for window_start, count in windows:
                z_score = (count - mean) / std
                if abs(z_score) > self.zscore_threshold:
                    self.alerts.append({
                        "alert_id": str(uuid.uuid4()),
                        "alert_time": datetime.now(timezone.utc).isoformat(),
                        "rule_name": f"Volume Anomaly: {event_class}",
                        "rule_source": "anomaly_zscore",
                        "severity": "high" if z_score > 4 else "medium",
                        "description": (
                            f"Abnormal event volume detected for '{event_class}' "
                            f"at {window_start}. Count={count}, Mean={mean:.1f}, "
                            f"StdDev={std:.1f}, Z-Score={z_score:.2f}"
                        ),
                        "event_ids": [],
                        "source_files": self._files_for_query("""
                            SELECT DISTINCT log_source_file
                            FROM events
                            WHERE event_class = ?
                              AND event_time IS NOT NULL
                              AND date_trunc('hour', event_time) = ?
                              AND log_source_file IS NOT NULL
                        """, [event_class, window_start]),
                        "mitre_tactic": "Collection" if event_class == "file_activity"
                                        else "Initial Access",
                        "mitre_technique": "",
                        "risk_score": min(95.0, 50.0 + (abs(z_score) * 10)),
                    })

    # ─── SHANNON ENTROPY ANALYSIS ────────────────────────────────

    def detect_entropy_anomalies(self):
        """
        Detect obfuscated/encoded command lines using Shannon Entropy.

        H(X) = -Σ P(x_i) * log₂(P(x_i))

        High entropy (> 5.2) indicates Base64, XOR, or encrypted payloads.
        """
        conn = db.connect()

        result = conn.execute("""
            SELECT event_id, process_cmd, user_name, event_time, log_source_file
            FROM events
            WHERE process_cmd IS NOT NULL
              AND LENGTH(process_cmd) > 20
        """).fetchall()

        for event_id, cmd, user_name, event_time, log_source_file in result:
            entropy = self._shannon_entropy(cmd)

            if entropy > self.entropy_threshold:
                # Check for known high-entropy but benign patterns
                if self._is_known_benign_high_entropy(cmd):
                    continue

                self.alerts.append({
                    "alert_id": str(uuid.uuid4()),
                    "alert_time": datetime.now(timezone.utc).isoformat(),
                    "rule_name": "High Entropy Command Line",
                    "rule_source": "anomaly_entropy",
                    "severity": "high",
                    "description": (
                        f"Potentially obfuscated command detected. "
                        f"Entropy={entropy:.2f} (threshold={self.entropy_threshold}). "
                        f"User='{user_name}', Command='{cmd[:100]}...'"
                    ),
                    "event_ids": [str(event_id)] if event_id else [],
                    "source_files": [log_source_file] if log_source_file else [],
                    "mitre_tactic": "Defense Evasion",
                    "mitre_technique": "T1027 - Obfuscated Files or Information",
                    "risk_score": min(95.0, 60.0 + (entropy - self.entropy_threshold) * 20),
                })

    @staticmethod
    def _shannon_entropy(data: str) -> float:
        """Calculate Shannon entropy of a string."""
        if not data:
            return 0.0
        counter = Counter(data)
        length = len(data)
        entropy = 0.0
        for count in counter.values():
            p = count / length
            if p > 0:
                entropy -= p * math.log2(p)
        return entropy

    @staticmethod
    def _is_known_benign_high_entropy(cmd: str) -> bool:
        """Filter out known high-entropy but benign command patterns."""
        # GUIDs, hashes, and common base64 tool outputs
        benign_indicators = [
            "windows\\system32\\svchost.exe",
            "microsoft\\windows\\",
            "program files",
        ]
        cmd_lower = cmd.lower()
        return any(indicator in cmd_lower for indicator in benign_indicators)

    # ─── BENFORD'S LAW ANALYSIS ──────────────────────────────────

    def detect_benford_anomalies(self):
        """
        Apply Benford's Law to detect manipulated/synthetic log data.

        Expected distribution: P(d) = log₁₀(1 + 1/d)
        Uses Chi-Square goodness-of-fit test.
        """
        conn = db.connect()

        # Analyze byte transfer counts
        result = conn.execute("""
            SELECT bytes_in FROM events
            WHERE bytes_in IS NOT NULL AND bytes_in > 0
        """).fetchall()

        if len(result) < 100:
            return  # Not enough data for statistical significance

        values = [row[0] for row in result]
        leading_digits = [int(str(abs(v))[0]) for v in values if v > 0]

        if len(leading_digits) < 50:
            return

        # Expected Benford distribution
        expected_probs = {d: math.log10(1 + 1 / d) for d in range(1, 10)}

        # Observed distribution
        digit_counts = Counter(leading_digits)
        total = len(leading_digits)

        observed = [digit_counts.get(d, 0) for d in range(1, 10)]
        expected = [expected_probs[d] * total for d in range(1, 10)]

        # Chi-Square test
        chi2, p_value = scipy_stats.chisquare(observed, expected)

        if p_value < 0.01:  # Significant deviation from Benford's Law
            self.alerts.append({
                "alert_id": str(uuid.uuid4()),
                "alert_time": datetime.now(timezone.utc).isoformat(),
                "rule_name": "Benford's Law Violation",
                "rule_source": "anomaly_benford",
                "severity": "medium",
                "description": (
                    f"Network byte counts deviate significantly from Benford's Law. "
                    f"Chi²={chi2:.2f}, p-value={p_value:.6f}. "
                    f"This may indicate synthetic/manipulated log data or "
                    f"automated bot traffic."
                ),
                "event_ids": [],
                "source_files": self._files_for_query("""
                    SELECT DISTINCT log_source_file
                    FROM events
                    WHERE bytes_in IS NOT NULL AND bytes_in > 0
                      AND log_source_file IS NOT NULL
                """),
                "mitre_tactic": "Defense Evasion",
                "mitre_technique": "T1070 - Indicator Removal",
                "risk_score": min(90.0, 40.0 + chi2),
            })

    # ─── TIME-BASED ANOMALIES ────────────────────────────────────

    def detect_time_anomalies(self):
        """
        Detect unusual activity timing (e.g., off-hours access).
        Flags events occurring during abnormal hours for the user's pattern.
        """
        conn = db.connect()

        result = conn.execute("""
            SELECT
                user_name,
                EXTRACT(HOUR FROM event_time) AS hour,
                COUNT(*) AS event_count
            FROM events
            WHERE user_name IS NOT NULL
              AND event_class = 'authentication'
              AND auth_result = 'success'
            GROUP BY user_name, hour
            ORDER BY user_name, hour
        """).fetchall()

        if not result:
            return

        # Build user profiles
        user_hours: dict[str, dict[int, int]] = {}
        for user, hour, count in result:
            if user not in user_hours:
                user_hours[user] = {}
            user_hours[user][int(hour)] = count

        for user, hours in user_hours.items():
            total = sum(hours.values())
            if total < 10:
                continue

            # Flag hours with very low historical activity
            for hour, count in hours.items():
                proportion = count / total
                # Off-hours access (midnight to 5 AM)
                if 0 <= hour <= 5 and proportion > 0.1:
                    self.alerts.append({
                        "alert_id": str(uuid.uuid4()),
                        "alert_time": datetime.now(timezone.utc).isoformat(),
                        "rule_name": "Off-Hours Authentication",
                        "rule_source": "anomaly_time",
                        "severity": "medium",
                        "description": (
                            f"User '{user}' has significant login activity during "
                            f"off-hours (hour={hour}:00, {count} events, "
                            f"{proportion*100:.1f}% of total)."
                        ),
                        "event_ids": [],
                        "source_files": self._files_for_query("""
                            SELECT DISTINCT log_source_file
                            FROM events
                            WHERE user_name = ?
                              AND event_class = 'authentication'
                              AND auth_result = 'success'
                              AND EXTRACT(HOUR FROM event_time) = ?
                              AND log_source_file IS NOT NULL
                        """, [user, hour]),
                        "mitre_tactic": "Initial Access",
                        "mitre_technique": "T1078 - Valid Accounts",
                        "risk_score": 45.0 + (proportion * 50),
                    })

    # ─── HELPER: STORE ALERTS ────────────────────────────────────

    def _store_alerts(self):
        """Persist anomaly alerts to the database."""
        conn = db.connect()
        for alert in self.alerts:
            try:
                conn.execute("""
                    INSERT INTO alerts (alert_id, alert_time, rule_name, rule_source,
                                      severity, description, event_ids, source_files,
                                      mitre_tactic, mitre_technique, risk_score)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, [
                    alert["alert_id"],
                    alert["alert_time"],
                    alert["rule_name"],
                    alert["rule_source"],
                    alert["severity"],
                    alert["description"],
                    alert.get("event_ids", []),
                    alert.get("source_files", []),
                    alert.get("mitre_tactic", ""),
                    alert.get("mitre_technique", ""),
                    alert["risk_score"],
                ])
            except Exception:
                pass

    def get_stats(self) -> dict:
        return {
            "alerts_generated": len(self.alerts),
            "zscore_threshold": self.zscore_threshold,
            "entropy_threshold": self.entropy_threshold,
        }
