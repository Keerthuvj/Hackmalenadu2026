"""
Agent 3 — Cross-Layer Correlation Agent
Connects alerts from multiple layers to escalate confidence and detect
multi-stage attack chains. Outputs enriched incident objects.
"""

import threading
import time
import uuid
import json
from datetime import datetime, timedelta
from collections import defaultdict, deque

# ─────────────────────────────────────────────
# CORRELATION RULES
# ─────────────────────────────────────────────

# How long to keep alerts in the correlation window
CORRELATION_WINDOW_SECONDS = 120

# When multiple threat types appear from same IP, escalate
ESCALATION_COMBOS = {
    frozenset(["brute_force", "lateral_movement"]): {
        "incident_name": "Credential Compromise + Lateral Movement",
        "confidence_boost": 0.15,
        "severity": "Critical"
    },
    frozenset(["brute_force", "c2_beacon"]): {
        "incident_name": "Initial Access + C2 Establishment",
        "confidence_boost": 0.20,
        "severity": "Critical"
    },
    frozenset(["c2_beacon", "c2_endpoint"]): {
        "incident_name": "C2 Beaconing + Endpoint Compromise",
        "confidence_boost": 0.25,
        "severity": "Critical"
    },
    frozenset(["lateral_movement", "exfiltration"]): {
        "incident_name": "Lateral Movement + Data Exfiltration",
        "confidence_boost": 0.20,
        "severity": "Critical"
    },
    frozenset(["brute_force", "lateral_movement", "exfiltration"]): {
        "incident_name": "Full APT Chain Detected",
        "confidence_boost": 0.30,
        "severity": "Critical"
    },
    frozenset(["brute_force", "c2_beacon", "lateral_movement", "exfiltration"]): {
        "incident_name": "Advanced Persistent Threat — Full Kill Chain",
        "confidence_boost": 0.35,
        "severity": "Critical"
    }
}

# Correlated incident output queue → Agent 4 & 5
incident_queue = deque(maxlen=5000)
# All confirmed alerts (including non-correlated) → dashboard
confirmed_alert_queue = deque(maxlen=5000)

correlation_stats = {
    "total_alerts_processed": 0,
    "incidents_created": 0,
    "correlations_found": 0
}


# ─────────────────────────────────────────────
# CORRELATION AGENT
# ─────────────────────────────────────────────

class CorrelationAgent:
    """
    Maintains a sliding-window buffer per source IP.
    Detects when multiple threat types appear within the window,
    then creates a correlated incident.
    """

    def __init__(self, source_queue: deque):
        self.source_queue = source_queue
        self.running = False
        self._thread = None
        self._cleanup_thread = None

        # {src_ip: [(timestamp, alert_obj), ...]}
        self._ip_alert_buffer = defaultdict(list)
        self._lock = threading.Lock()

        # Track which IP+combo combinations have already been escalated
        self._escalated = set()

    def start(self):
        self.running = True
        self._thread = threading.Thread(target=self._correlate_loop, daemon=True)
        self._cleanup_thread = threading.Thread(target=self._cleanup_loop, daemon=True)
        self._thread.start()
        self._cleanup_thread.start()
        print("[CorrelationAgent] Started — watching for multi-stage attacks")

    def stop(self):
        self.running = False

    def _correlate_loop(self):
        """Pull alerts from detection queue and check for correlations."""
        while self.running:
            processed = 0
            for _ in range(50):
                if not self.source_queue:
                    break
                try:
                    alert = self.source_queue.popleft()
                    self._process_alert(alert)
                    correlation_stats["total_alerts_processed"] += 1
                    processed += 1
                except IndexError:
                    break
                except Exception as e:
                    pass

            if processed == 0:
                time.sleep(0.05)

    def _process_alert(self, alert: dict):
        """Add alert to buffer, check for escalation combos, emit to output queues."""
        src_ip = alert.get("source_ip", "unknown")
        now = datetime.utcnow()
        threat_type = alert.get("threat_type", "unknown")

        # Skip benign / info
        if alert.get("severity") in (None, "Info") and not alert.get("is_false_positive"):
            confirmed_alert_queue.append(alert)
            return

        with self._lock:
            # Add to per-IP buffer
            self._ip_alert_buffer[src_ip].append((now, alert))

            # Collect threat types for this IP in window
            cutoff = now - timedelta(seconds=CORRELATION_WINDOW_SECONDS)
            recent = [(t, a) for t, a in self._ip_alert_buffer[src_ip] if t >= cutoff]
            threat_types = set(a.get("threat_type") for _, a in recent)
            threat_types.discard("unknown")
            threat_types.discard("false_positive_exfil")

        # Check all escalation combos
        incident_created = False
        for combo, meta in ESCALATION_COMBOS.items():
            if combo.issubset(threat_types):
                combo_key = f"{src_ip}:{','.join(sorted(combo))}"
                if combo_key not in self._escalated:
                    self._escalated.add(combo_key)
                    incident = self._create_incident(src_ip, recent, combo, meta)
                    incident_queue.append(incident)
                    confirmed_alert_queue.append({**alert, "correlated": True,
                                                   "correlation_id": incident["incident_id"]})
                    correlation_stats["incidents_created"] += 1
                    correlation_stats["correlations_found"] += 1
                    incident_created = True
                    print(f"[CorrelationAgent] INCIDENT: {meta['incident_name']} from {src_ip}")
                    break

        if not incident_created:
            # Emit un-correlated alert to dashboard as-is
            confirmed_alert_queue.append(alert)

    def _create_incident(self, src_ip: str, recent_alerts: list, combo: frozenset, meta: dict) -> dict:
        """Build a correlated incident object."""
        incident_id = str(uuid.uuid4())
        all_alerts = [a for _, a in recent_alerts]

        # Boost confidence across all contributing alerts
        avg_confidence = sum(a.get("confidence", 0) for a in all_alerts) / max(len(all_alerts), 1)
        boosted_confidence = min(0.99, avg_confidence + meta["confidence_boost"])

        # Collect all affected assets
        affected_ips = list(set(a.get("source_ip") for a in all_alerts) |
                            set(a.get("destination_ip") for a in all_alerts if a.get("destination_ip") not in (None, "unknown")))

        attack_timeline = []
        for ts, alert in sorted(recent_alerts, key=lambda x: x[0]):
            attack_timeline.append({
                "timestamp": ts.isoformat(),
                "threat_type": alert.get("threat_type"),
                "severity": alert.get("severity"),
                "mitre_id": alert.get("mitre_id"),
                "source_layer": alert.get("source_layer")
            })

        return {
            "incident_id": incident_id,
            "created_at": datetime.utcnow().isoformat(),
            "incident_name": meta["incident_name"],
            "severity": meta["severity"],
            "confidence": round(boosted_confidence, 3),
            "source_ip": src_ip,
            "affected_assets": affected_ips,
            "threat_types": list(combo),
            "alert_count": len(all_alerts),
            "attack_timeline": attack_timeline,
            "correlation_window_seconds": CORRELATION_WINDOW_SECONDS,
            "explanation": None,   # filled by Agent 4
            "playbook": None,      # filled by Agent 5
            "status": "open",
            "apt_chain": any(a.get("apt_chain") for a in all_alerts)
        }

    def _cleanup_loop(self):
        """Periodically prune old alerts from buffers to save memory."""
        while self.running:
            time.sleep(30)
            cutoff = datetime.utcnow() - timedelta(seconds=CORRELATION_WINDOW_SECONDS * 2)
            with self._lock:
                for ip in list(self._ip_alert_buffer.keys()):
                    self._ip_alert_buffer[ip] = [
                        (t, a) for t, a in self._ip_alert_buffer[ip] if t >= cutoff
                    ]
                    if not self._ip_alert_buffer[ip]:
                        del self._ip_alert_buffer[ip]

    def get_stats(self):
        return {
            **correlation_stats,
            "active_ips_tracked": len(self._ip_alert_buffer),
            "incident_queue_size": len(incident_queue),
            "confirmed_alerts_size": len(confirmed_alert_queue)
        }


correlation_agent = None


def create_correlation_agent(source_queue: deque) -> CorrelationAgent:
    global correlation_agent
    correlation_agent = CorrelationAgent(source_queue)
    return correlation_agent
