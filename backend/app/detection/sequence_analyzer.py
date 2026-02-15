"""
Project Aegis - Behavioral Sequence Analyzer
N-Gram based sequence mining for detecting attack kill chains.
"""

import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta

from app.models.database import db


class SequenceAnalyzer:
    """
    Behavioral sequence mining using N-Grams.
    Detects rare/never-before-seen event sequences that indicate attack chains.
    """

    # Known malicious sequences (Event ID patterns)
    KNOWN_MALICIOUS_SEQUENCES = {
        # Logon → Scheduled Task Creation (persistence after access)
        ("4624", "4698"): {
            "name": "Logon → Scheduled Task",
            "mitre": "T1053 - Scheduled Task/Job",
            "severity": "high",
        },
        # Logon → Service Installation (persistence via service)
        ("4624", "7045"): {
            "name": "Logon → Service Install",
            "mitre": "T1543 - Create or Modify System Process",
            "severity": "critical",
        },
        # Logon → Privilege Escalation → Process Creation
        ("4624", "4672", "4688"): {
            "name": "Logon → Privilege Escalation → Process Create",
            "mitre": "T1078 - Valid Accounts",
            "severity": "high",
        },
        # Failed Login Brute Force → Success
        ("4625", "4625", "4625", "4624"): {
            "name": "Brute Force → Successful Logon",
            "mitre": "T1110 - Brute Force",
            "severity": "critical",
        },
        # Account Creation → Logon with new account
        ("4720", "4624"): {
            "name": "Account Created → Logon",
            "mitre": "T1136 - Create Account",
            "severity": "high",
        },
        # Process → File Access → Firewall Change
        ("4688", "4663", "2004"): {
            "name": "Process → File Access → Firewall Modification",
            "mitre": "T1562 - Impair Defenses",
            "severity": "critical",
        },
    }

    def __init__(self, n_gram_size: int = 3, time_window_minutes: int = 30):
        self.n_gram_size = n_gram_size
        self.time_window = timedelta(minutes=time_window_minutes)
        self.alerts: list[dict] = []
        self.sequence_stats: dict = {}

    def analyze(self) -> list[dict]:
        """Run behavioral sequence analysis and return alerts."""
        self.alerts = []

        # Get ordered events per user
        user_sequences = self._build_user_sequences()

        for user, sequences in user_sequences.items():
            # Check against known malicious patterns
            self._check_known_patterns(user, sequences)

            # Statistical rare-sequence detection
            self._detect_rare_sequences(user, sequences)

        self._store_alerts()
        return self.alerts

    def _build_user_sequences(self) -> dict[str, list[dict]]:
        """Build event sequences grouped by user within time windows."""
        conn = db.connect()

        result = conn.execute("""
            SELECT event_id, event_time, event_class, user_name,
                   process_name, process_cmd, src_ip
            FROM events
            WHERE user_name IS NOT NULL
              AND event_time IS NOT NULL
            ORDER BY user_name, event_time
        """).fetchall()

        columns = ["event_id", "event_time", "event_class", "user_name",
                    "process_name", "process_cmd", "src_ip"]

        user_events: dict[str, list[dict]] = defaultdict(list)
        for row in result:
            event = dict(zip(columns, row))
            user_events[event["user_name"]].append(event)

        return dict(user_events)

    def _check_known_patterns(self, user: str, events: list[dict]):
        """Check event sequences against known malicious patterns."""
        if len(events) < 2:
            return

        event_classes = [e["event_class"] for e in events]

        for pattern, info in self.KNOWN_MALICIOUS_SEQUENCES.items():
            pattern_len = len(pattern)
            for i in range(len(event_classes) - pattern_len + 1):
                window = event_classes[i:i + pattern_len]

                # Check time window
                time_start = events[i]["event_time"]
                time_end = events[i + pattern_len - 1]["event_time"]

                if time_start and time_end:
                    if isinstance(time_start, str):
                        time_start = datetime.fromisoformat(time_start)
                    if isinstance(time_end, str):
                        time_end = datetime.fromisoformat(time_end)

                    if (time_end - time_start) > self.time_window:
                        continue

                # Check pattern match (using event_class instead of raw event IDs)
                if tuple(window) == pattern:
                    self.alerts.append({
                        "alert_id": str(uuid.uuid4()),
                        "alert_time": datetime.now(timezone.utc).isoformat(),
                        "rule_name": f"Kill Chain: {info['name']}",
                        "rule_source": "sequence",
                        "severity": info["severity"],
                        "description": (
                            f"Detected attack sequence for user '{user}': "
                            f"{' → '.join(pattern)}. "
                            f"MITRE: {info['mitre']}"
                        ),
                        "mitre_tactic": "Multi-Stage Attack",
                        "mitre_technique": info["mitre"],
                        "risk_score": 85.0 if info["severity"] == "critical" else 70.0,
                    })

    def _detect_rare_sequences(self, user: str, events: list[dict]):
        """Detect statistically rare event sequences using N-Gram analysis."""
        if len(events) < self.n_gram_size:
            return

        event_classes = [e["event_class"] for e in events]

        # Build N-gram frequency dictionary
        ngrams = []
        for i in range(len(event_classes) - self.n_gram_size + 1):
            ngram = tuple(event_classes[i:i + self.n_gram_size])
            ngrams.append(ngram)

        if not ngrams:
            return

        ngram_counts = Counter(ngrams)
        total_ngrams = len(ngrams)

        # Find sequences that appear only once (rare)
        for ngram, count in ngram_counts.items():
            frequency = count / total_ngrams
            if count == 1 and total_ngrams > 20:  # Only flag rare in sufficient data
                # Check if this rare sequence contains high-severity events
                high_sev_classes = {
                    "authentication", "process_activity",
                    "account_change", "service_activity"
                }
                if any(ec in high_sev_classes for ec in ngram):
                    self.alerts.append({
                        "alert_id": str(uuid.uuid4()),
                        "alert_time": datetime.now(timezone.utc).isoformat(),
                        "rule_name": "Rare Event Sequence",
                        "rule_source": "sequence_ngram",
                        "severity": "medium",
                        "description": (
                            f"Rare {self.n_gram_size}-gram sequence detected for "
                            f"user '{user}': {' → '.join(ngram)}. "
                            f"Frequency: {frequency:.4f} ({count}/{total_ngrams})"
                        ),
                        "mitre_tactic": "Lateral Movement",
                        "mitre_technique": "",
                        "risk_score": 55.0,
                    })

        # Store stats
        self.sequence_stats[user] = {
            "total_events": len(events),
            "unique_ngrams": len(ngram_counts),
            "total_ngrams": total_ngrams,
        }

    def _store_alerts(self):
        """Persist sequence alerts to the database."""
        conn = db.connect()
        for alert in self.alerts:
            try:
                conn.execute("""
                    INSERT INTO alerts (alert_id, alert_time, rule_name, rule_source,
                                      severity, description, mitre_tactic, mitre_technique, risk_score)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, [
                    alert["alert_id"], alert["alert_time"],
                    alert["rule_name"], alert["rule_source"],
                    alert["severity"], alert["description"],
                    alert.get("mitre_tactic", ""),
                    alert.get("mitre_technique", ""),
                    alert["risk_score"],
                ])
            except Exception:
                pass

    def get_stats(self) -> dict:
        return {
            "alerts_generated": len(self.alerts),
            "n_gram_size": self.n_gram_size,
            "users_analyzed": len(self.sequence_stats),
            "user_stats": self.sequence_stats,
        }
