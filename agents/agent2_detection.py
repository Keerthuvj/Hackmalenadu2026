"""
Agent 2 — Threat Detection Agent
Receives normalized events and classifies them using ML + rule-based detection.
Outputs threat alert objects with confidence scores and severity.
"""

import threading
import time
import uuid
import json
import numpy as np
from datetime import datetime, timedelta
from collections import defaultdict, deque

# ─────────────────────────────────────────────
# CONSTANTS
# ─────────────────────────────────────────────

SEVERITY_MAP = {
    "benign": None,
    "brute_force": "High",
    "lateral_movement": "High",
    "exfiltration": "Critical",
    "c2_beacon": "Critical",
    "c2_endpoint": "Critical",
    "lateral": "High",
    "unknown": "Low"
}

MITRE_MAP = {
    "brute_force": {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"},
    "lateral_movement": {"id": "T1021", "name": "Remote Services", "tactic": "Lateral Movement"},
    "exfiltration": {"id": "T1041", "name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration"},
    "c2_beacon": {"id": "T1071", "name": "Application Layer Protocol", "tactic": "Command and Control"},
    "c2_endpoint": {"id": "T1059", "name": "Command and Scripting Interpreter", "tactic": "Execution"},
    "false_positive_exfil": {"id": "T1041", "name": "Data Transfer (FP)", "tactic": "Exfiltration"},
}

# False positive indicators
FP_CONTEXTS = {"admin_backup_job", "scheduled_backup", "approved_transfer"}
KNOWN_SAFE_HOSTS = {"192.168.1.10"}  # admin workstation
KNOWN_SAFE_DSTS = {"192.168.1.250"}  # backup server

# Alert output queue → consumed by Agent 3
alert_queue = deque(maxlen=10000)

detection_stats = {
    "total_processed": 0,
    "alerts_raised": 0,
    "false_positives_caught": 0,
    "by_type": defaultdict(int)
}

# ─────────────────────────────────────────────
# RULE ENGINE — heuristic detection
# ─────────────────────────────────────────────

class RuleEngine:
    """
    Stateful rule engine. Maintains sliding windows per IP
    to detect patterns like repeated failures, periodic beacons, etc.
    """

    def __init__(self, window_seconds=60):
        self.window = window_seconds
        # Stores: {src_ip: deque of (timestamp, event)}
        self._failed_auth = defaultdict(deque)
        self._outbound_bytes = defaultdict(deque)
        self._internal_connections = defaultdict(set)
        self._beacon_times = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, d: deque, cutoff: datetime):
        """Remove events older than cutoff from deque."""
        while d and d[0][0] < cutoff:
            d.popleft()

    def analyze(self, event: dict) -> list[dict]:
        """
        Analyze a single normalized event and return list of rule detections.
        Each detection: {rule, confidence, features}
        """
        detections = []
        now = datetime.utcnow()
        cutoff = now - timedelta(seconds=self.window)
        src_ip = event.get("src_ip") or event.get("host", "unknown")
        dst_ip = event.get("dst_ip", "")
        dst_port = event.get("dst_port", 0)
        bytes_sent = event.get("bytes_sent", 0)
        status = event.get("status", "")
        event_type = event.get("event_type", "")

        with self._lock:
            # ── RULE 1: Brute Force ─────────────────────────
            if status == "failed" and event_type == "auth_attempt":
                self._failed_auth[src_ip].append((now, event))
                self._prune(self._failed_auth[src_ip], cutoff)
                fail_count = len(self._failed_auth[src_ip])

                if fail_count >= 10:
                    confidence = min(0.99, 0.5 + (fail_count - 10) * 0.03)
                    detections.append({
                        "rule": "brute_force",
                        "confidence": round(confidence, 3),
                        "features": {
                            "failed_attempts": fail_count,
                            "window_seconds": self.window,
                            "target_port": dst_port,
                            "target_ip": dst_ip
                        }
                    })

            # ── RULE 2: C2 Beaconing ────────────────────────
            if dst_port in [443, 80, 8443] and bytes_sent < 2000:
                self._beacon_times[src_ip].append((now, event))
                self._prune(self._beacon_times[src_ip], deque.__class__)
                # Use 5-minute window for beacon detection
                beacon_cutoff = now - timedelta(seconds=300)
                beacons = [(t, e) for t, e in self._beacon_times[src_ip] if t >= beacon_cutoff]
                if len(beacons) >= 4:
                    # Check regularity of intervals
                    times = sorted([t.timestamp() for t, _ in beacons])
                    intervals = [times[i+1] - times[i] for i in range(len(times)-1)]
                    if intervals:
                        avg_interval = np.mean(intervals)
                        std_interval = np.std(intervals)
                        regularity = 1 - min(1, std_interval / max(avg_interval, 1))
                        if regularity > 0.5 and avg_interval < 120:
                            confidence = min(0.95, 0.5 + regularity * 0.4)
                            detections.append({
                                "rule": "c2_beacon",
                                "confidence": round(confidence, 3),
                                "features": {
                                    "beacon_count": len(beacons),
                                    "avg_interval_sec": round(avg_interval, 1),
                                    "regularity_score": round(regularity, 3),
                                    "dst_ip": dst_ip
                                }
                            })

            # ── RULE 3: Data Exfiltration ───────────────────
            if bytes_sent > 50_000_000:  # > 50MB
                is_fp = (
                    event.get("context") in FP_CONTEXTS or
                    src_ip in KNOWN_SAFE_HOSTS and dst_ip in KNOWN_SAFE_DSTS
                )
                size_mb = bytes_sent / 1_000_000
                confidence = min(0.99, 0.6 + (size_mb / 500) * 0.35)
                label = "false_positive_exfil" if is_fp else "exfiltration"
                detections.append({
                    "rule": label,
                    "confidence": round(confidence, 3) if not is_fp else 0.1,
                    "is_false_positive": is_fp,
                    "features": {
                        "bytes_sent_mb": round(size_mb, 2),
                        "dst_ip": dst_ip,
                        "dst_port": dst_port,
                        "context": event.get("context", "unknown")
                    }
                })

            # ── RULE 4: Lateral Movement ─────────────────────
            if dst_port in [445, 3389, 22, 5985] and event.get("source_layer") == "network":
                # Track unique internal targets per source
                if dst_ip.startswith("192.168."):
                    self._internal_connections[src_ip].add(dst_ip)
                    unique_targets = len(self._internal_connections[src_ip])
                    if unique_targets >= 3:
                        confidence = min(0.95, 0.4 + unique_targets * 0.08)
                        detections.append({
                            "rule": "lateral_movement",
                            "confidence": round(confidence, 3),
                            "features": {
                                "unique_targets": unique_targets,
                                "target_port": dst_port,
                                "source_ip": src_ip
                            }
                        })

            # ── RULE 5: Suspicious Process (Endpoint) ────────
            process = event.get("process", "")
            parent = event.get("parent_process", "")
            suspicious_parents = {"winword.exe", "excel.exe", "outlook.exe", "iexplore.exe"}
            suspicious_procs = {"powershell.exe", "cmd.exe", "wscript.exe", "mshta.exe", "nc"}
            if process in suspicious_procs and parent in suspicious_parents:
                detections.append({
                    "rule": "c2_endpoint",
                    "confidence": 0.88,
                    "features": {
                        "process": process,
                        "parent_process": parent,
                        "host": src_ip
                    }
                })

        return detections


# ─────────────────────────────────────────────
# FEATURE EXTRACTOR (for ML model)
# ─────────────────────────────────────────────

def extract_features(event: dict) -> np.ndarray:
    """
    Extract numeric feature vector from a normalized event.
    Must match the training feature order in ml_models.py.
    """
    bytes_sent = event.get("bytes_sent", 0) or 0
    bytes_recv = event.get("bytes_recv", 0) or 0
    duration_ms = event.get("duration_ms", 0) or 0
    dst_port = event.get("dst_port", 0) or 0
    src_port = event.get("src_port", 0) or 0
    dst_ip = event.get("dst_ip", "") or ""

    # Heuristic features
    is_external = 1 if not dst_ip.startswith("192.168.") else 0
    failed_count = 1 if event.get("status") == "failed" else 0
    beacon_regularity = float(event.get("beacon_interval", 0) > 0)

    return np.array([[
        bytes_sent, bytes_recv, duration_ms,
        dst_port, src_port,
        failed_count,
        1,               # unique_dst_count placeholder
        beacon_regularity,
        is_external
    ]], dtype=float)


# ─────────────────────────────────────────────
# DETECTION AGENT
# ─────────────────────────────────────────────

class DetectionAgent:
    """
    Combines rule engine + ML model to classify threats.
    Outputs structured alert objects.
    """

    def __init__(self, source_queue: deque):
        self.source_queue = source_queue
        self.rule_engine = RuleEngine(window_seconds=60)
        self.rf_model = None
        self.iso_model = None
        self.label_encoder = None
        self.running = False
        self._thread = None

    def load_models(self):
        from utils.ml_models import load_models
        self.rf_model, self.iso_model, self.label_encoder = load_models()
        print("[DetectionAgent] ML models loaded")

    def start(self):
        self.running = True
        self._thread = threading.Thread(target=self._detect_loop, daemon=True)
        self._thread.start()
        print("[DetectionAgent] Started — processing normalized events")

    def stop(self):
        self.running = False

    def _detect_loop(self):
        while self.running:
            processed = 0
            for _ in range(100):
                if not self.source_queue:
                    break
                try:
                    event = self.source_queue.popleft()
                    alerts = self._analyze(event)
                    for alert in alerts:
                        alert_queue.append(alert)
                        detection_stats["alerts_raised"] += 1
                        detection_stats["by_type"][alert["threat_type"]] += 1
                        if alert.get("is_false_positive"):
                            detection_stats["false_positives_caught"] += 1
                    detection_stats["total_processed"] += 1
                    processed += 1
                except IndexError:
                    break
                except Exception as e:
                    pass

            if processed == 0:
                time.sleep(0.02)

    def _analyze(self, event: dict) -> list[dict]:
        """Run rule + ML analysis and build alert objects."""
        results = []

        # ─ Rule-based detections ─
        rule_detections = self.rule_engine.analyze(event)

        # ─ ML classification ─
        ml_label = "unknown"
        ml_confidence = 0.0
        anomaly_score = 0.0

        if self.rf_model:
            try:
                features = extract_features(event)
                proba = self.rf_model.predict_proba(features)[0]
                pred_idx = np.argmax(proba)
                ml_label = self.label_encoder.inverse_transform([pred_idx])[0]
                ml_confidence = float(proba[pred_idx])

                # Anomaly score from Isolation Forest
                iso_score = self.iso_model.decision_function(features)[0]
                # Normalize: more negative = more anomalous → remap to 0–1
                anomaly_score = float(1 - (iso_score + 0.5))
                anomaly_score = max(0.0, min(1.0, anomaly_score))
            except Exception:
                pass

        # Combine rule + ML detections
        # Rule detections are primary; ML enriches or catches what rules miss
        if rule_detections:
            for rd in rule_detections:
                combined_confidence = round(
                    0.6 * rd["confidence"] + 0.4 * (ml_confidence if ml_label == rd["rule"] else ml_confidence * 0.3),
                    3
                )
                alert = self._build_alert(event, rd["rule"], combined_confidence, rd.get("features", {}),
                                          rd.get("is_false_positive", False), anomaly_score)
                results.append(alert)

        elif ml_label not in ("benign", "unknown") and ml_confidence > 0.6:
            # ML detected something rules missed
            alert = self._build_alert(event, ml_label, ml_confidence, {}, False, anomaly_score)
            results.append(alert)

        return results

    def _build_alert(self, event: dict, threat_type: str, confidence: float,
                     features: dict, is_fp: bool, anomaly_score: float) -> dict:
        """Construct a structured alert object."""
        severity = SEVERITY_MAP.get(threat_type, "Medium")
        if is_fp:
            severity = "Info"

        mitre = MITRE_MAP.get(threat_type, {"id": "T0000", "name": "Unknown", "tactic": "Unknown"})

        return {
            "alert_id": str(uuid.uuid4()),
            "timestamp": datetime.utcnow().isoformat(),
            "threat_type": threat_type,
            "severity": severity,
            "confidence": confidence,
            "anomaly_score": anomaly_score,
            "is_false_positive": is_fp,
            "source_ip": event.get("src_ip") or event.get("host", "unknown"),
            "destination_ip": event.get("dst_ip", "unknown"),
            "source_layer": event.get("source_layer", "unknown"),
            "event_type": event.get("event_type", "unknown"),
            "features": features,
            "mitre_id": mitre["id"],
            "mitre_name": mitre["name"],
            "mitre_tactic": mitre["tactic"],
            "original_event_id": event.get("event_id"),
            "apt_chain": event.get("apt_chain", False),
            "explanation": None,     # filled by Agent 4
            "playbook": None,        # filled by Agent 5
            "correlated": False,     # updated by Agent 3
            "correlation_id": None
        }

    def get_stats(self):
        return {**detection_stats, "alert_queue_size": len(alert_queue)}


detection_agent = None


def create_detection_agent(source_queue: deque) -> DetectionAgent:
    global detection_agent
    detection_agent = DetectionAgent(source_queue)
    return detection_agent
