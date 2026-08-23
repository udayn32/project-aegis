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

    KNOWN_MALICIOUS_SEQUENCES = {
        ("4624", "4698"): {
            "name": "Logon -> Scheduled Task",
            "mitre": "T1053 - Scheduled Task/Job",
            "severity": "high",
        },
        ("4624", "7045"): {
            "name": "Logon -> Service Install",
            "mitre": "T1543 - Create or Modify System Process",
            "severity": "critical",
        },
        ("4624", "4672", "4688"): {
            "name": "Logon -> Privilege Escalation -> Process Create",
            "mitre": "T1078 - Valid Accounts",
            "severity": "high",
        },
        ("4625", "4625", "4625", "4624"): {
            "name": "Brute Force -> Successful Logon",
            "mitre": "T1110 - Brute Force",
            "severity": "critical",
        },
        ("4720", "4624"): {
            "name": "Account Created -> Logon",
            "mitre": "T1136 - Create Account",
            "severity": "high",
        },
        ("4688", "4663", "2004"): {
            "name": "Process -> File Access -> Firewall Modification",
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
        self.alerts = []
        user_sequences = self._build_user_sequences()

        for user, sequences in user_sequences.items():
            self._check_known_patterns(user, sequences)
            self._detect_rare_sequences(user, sequences)

        self._store_alerts()
        return self.alerts

    def _build_user_sequences(self) -> dict[str, list[dict]]:
        conn = db.connect()
        result = conn.execute("""
            SELECT event_id, event_time, event_class, user_name,
                   process_name, process_cmd, src_ip, log_source_file
            FROM events
            WHERE user_name IS NOT NULL
              AND event_time IS NOT NULL
            ORDER BY user_name, event_time
        """).fetchall()

        columns = [
            "event_id", "event_time", "event_class", "user_name",
            "process_name", "process_cmd", "src_ip", "log_source_file"
        ]

        user_events: dict[str, list[dict]] = defaultdict(list)
        for row in result:
            event = dict(zip(columns, row))
            user_events[event["user_name"]].append(event)

        return dict(user_events)

    def _check_known_patterns(self, user: str, events: list[dict]):
        if len(events) < 2:
            return

        event_classes = [e["event_class"] for e in events]

        for pattern, info in self.KNOWN_MALICIOUS_SEQUENCES.items():
            pattern_len = len(pattern)
            for i in range(len(event_classes) - pattern_len + 1):
                window = event_classes[i:i + pattern_len]

                time_start = events[i]["event_time"]
                time_end = events[i + pattern_len - 1]["event_time"]

                if time_start and time_end:
                    if isinstance(time_start, str):
                        time_start = datetime.fromisoformat(time_start)
                    if isinstance(time_end, str):
                        time_end = datetime.fromisoformat(time_end)
                    if (time_end - time_start) > self.time_window:
                        continue

                if tuple(window) == pattern:
                    matched_events = events[i:i + pattern_len]
                    self.alerts.append({
                        "alert_id": str(uuid.uuid4()),
                        "alert_time": datetime.now(timezone.utc).isoformat(),
                        "rule_name": f"Kill Chain: {info['name']}",
                        "rule_source": "sequence",
                        "severity": info["severity"],
                        "description": (
                            f"Detected attack sequence for user '{user}': "
                            f"{' -> '.join(pattern)}. "
                            f"MITRE: {info['mitre']}"
                        ),
                        "event_ids": [str(event["event_id"]) for event in matched_events if event.get("event_id")],
                        "source_files": sorted({
                            event["log_source_file"] for event in matched_events if event.get("log_source_file")
                        }),
                        "mitre_tactic": "Multi-Stage Attack",
                        "mitre_technique": info["mitre"],
                        "risk_score": 85.0 if info["severity"] == "critical" else 70.0,
                    })

    def _detect_rare_sequences(self, user: str, events: list[dict]):
        if len(events) < self.n_gram_size:
            return

        event_classes = [e["event_class"] for e in events]
        ngrams = []
        for i in range(len(event_classes) - self.n_gram_size + 1):
            ngram = tuple(event_classes[i:i + self.n_gram_size])
            ngrams.append(ngram)

        if not ngrams:
            return

        ngram_counts = Counter(ngrams)
        total_ngrams = len(ngrams)

        for ngram, count in ngram_counts.items():
            frequency = count / total_ngrams
            if count == 1 and total_ngrams > 20:
                high_sev_classes = {
                    "authentication", "process_activity",
                    "account_change", "service_activity"
                }
                if any(ec in high_sev_classes for ec in ngram):
                    matched_events = events[:]
                    for i in range(len(event_classes) - self.n_gram_size + 1):
                        if tuple(event_classes[i:i + self.n_gram_size]) == ngram:
                            matched_events = events[i:i + self.n_gram_size]
                            break

                    self.alerts.append({
                        "alert_id": str(uuid.uuid4()),
                        "alert_time": datetime.now(timezone.utc).isoformat(),
                        "rule_name": "Rare Event Sequence",
                        "rule_source": "sequence_ngram",
                        "severity": "medium",
                        "description": (
                            f"Rare {self.n_gram_size}-gram sequence detected for "
                            f"user '{user}': {' -> '.join(ngram)}. "
                            f"Frequency: {frequency:.4f} ({count}/{total_ngrams})"
                        ),
                        "event_ids": [str(event["event_id"]) for event in matched_events if event.get("event_id")],
                        "source_files": sorted({
                            event["log_source_file"] for event in matched_events if event.get("log_source_file")
                        }),
                        "mitre_tactic": "Lateral Movement",
                        "mitre_technique": "",
                        "risk_score": 55.0,
                    })

        self.sequence_stats[user] = {
            "total_events": len(events),
            "unique_ngrams": len(ngram_counts),
            "total_ngrams": total_ngrams,
        }

    def _store_alerts(self):
        conn = db.connect()
        for alert in self.alerts:
            try:
                conn.execute("""
                    INSERT INTO alerts (alert_id, alert_time, rule_name, rule_source,
                                      severity, description, event_ids, source_files,
                                      mitre_tactic, mitre_technique, risk_score)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, [
                    alert["alert_id"], alert["alert_time"],
                    alert["rule_name"], alert["rule_source"],
                    alert["severity"], alert["description"],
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
            "n_gram_size": self.n_gram_size,
            "users_analyzed": len(self.sequence_stats),
            "user_stats": self.sequence_stats,
        }
