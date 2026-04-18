"""
Agent 1 — Log Ingestion & Normalization Agent
Consumes raw events from the simulation queue, normalizes them into a
unified schema, and forwards them to the detection pipeline.
"""

import threading
import time
import json
import uuid
from datetime import datetime
from collections import deque

# ─────────────────────────────────────────────
# UNIFIED EVENT SCHEMA
# ─────────────────────────────────────────────

UNIFIED_SCHEMA = {
    "event_id": None,
    "ingested_at": None,
    "timestamp": None,
    "source_layer": None,        # network | endpoint | application
    "event_type": None,          # network_flow | auth_attempt | process_event | file_event
    "src_ip": None,
    "dst_ip": None,
    "src_port": None,
    "dst_port": None,
    "protocol": None,
    "bytes_sent": 0,
    "bytes_recv": 0,
    "duration_ms": 0,
    "host": None,
    "user": None,
    "process": None,
    "parent_process": None,
    "file_path": None,
    "action": None,
    "status": None,
    "label": "unknown",
    "raw_data": None,
    "normalization_version": "1.0"
}

# Normalized event output queue → consumed by Agent 2
normalized_queue = deque(maxlen=50000)

# Ingestion statistics
ingestion_stats = {
    "total_ingested": 0,
    "normalized_count": 0,
    "parse_errors": 0,
    "throughput_eps": 0
}

# ─────────────────────────────────────────────
# NORMALIZERS (one per source format)
# ─────────────────────────────────────────────

def normalize_network_event(raw: dict) -> dict:
    """Normalize network flow / auth attempt events."""
    event = {**UNIFIED_SCHEMA}
    event.update({
        "event_id": raw.get("event_id", str(uuid.uuid4())),
        "ingested_at": datetime.utcnow().isoformat(),
        "timestamp": raw.get("timestamp", datetime.utcnow().isoformat()),
        "source_layer": "network",
        "event_type": raw.get("event_type", "network_flow"),
        "src_ip": raw.get("src_ip"),
        "dst_ip": raw.get("dst_ip"),
        "src_port": raw.get("src_port"),
        "dst_port": raw.get("dst_port"),
        "protocol": raw.get("protocol", "TCP"),
        "bytes_sent": raw.get("bytes_sent", 0),
        "bytes_recv": raw.get("bytes_recv", 0),
        "duration_ms": raw.get("duration_ms", 0),
        "status": raw.get("status", "unknown"),
        "label": raw.get("label", "unknown"),
        "raw_data": json.dumps(raw),
        # Attack metadata pass-through
        "attack_session_id": raw.get("attack_session_id"),
        "beacon_interval": raw.get("beacon_interval"),
        "context": raw.get("context"),
        "apt_chain": raw.get("apt_chain", False)
    })
    return event


def normalize_endpoint_event(raw: dict) -> dict:
    """Normalize endpoint process/file events."""
    event = {**UNIFIED_SCHEMA}
    event.update({
        "event_id": raw.get("event_id", str(uuid.uuid4())),
        "ingested_at": datetime.utcnow().isoformat(),
        "timestamp": raw.get("timestamp", datetime.utcnow().isoformat()),
        "source_layer": "endpoint",
        "event_type": raw.get("event_type", "process_event"),
        "host": raw.get("host"),
        "src_ip": raw.get("host"),  # map host as src_ip for correlation
        "user": raw.get("user"),
        "process": raw.get("process"),
        "parent_process": raw.get("parent_process"),
        "file_path": raw.get("file_path"),
        "action": raw.get("action"),
        "bytes_sent": raw.get("bytes", 0),
        "status": "allowed",
        "label": raw.get("label", "unknown"),
        "raw_data": json.dumps(raw),
        "attack_session_id": raw.get("attack_session_id"),
        "apt_chain": raw.get("apt_chain", False)
    })
    return event


def normalize_syslog_event(raw: dict) -> dict:
    """Fallback normalizer for syslog-style events."""
    event = {**UNIFIED_SCHEMA}
    event.update({
        "event_id": str(uuid.uuid4()),
        "ingested_at": datetime.utcnow().isoformat(),
        "timestamp": raw.get("timestamp", datetime.utcnow().isoformat()),
        "source_layer": "application",
        "event_type": "syslog",
        "status": raw.get("status", "unknown"),
        "label": raw.get("label", "unknown"),
        "raw_data": json.dumps(raw)
    })
    return event


# ─────────────────────────────────────────────
# DISPATCHER — route raw events to correct normalizer
# ─────────────────────────────────────────────

def dispatch_normalize(raw: dict) -> dict | None:
    """Route raw event to correct normalizer based on source_layer."""
    try:
        layer = raw.get("source_layer", "")
        if layer == "network":
            return normalize_network_event(raw)
        elif layer == "endpoint":
            return normalize_endpoint_event(raw)
        else:
            return normalize_syslog_event(raw)
    except Exception as e:
        ingestion_stats["parse_errors"] += 1
        return None


# ─────────────────────────────────────────────
# INGESTION AGENT CLASS
# ─────────────────────────────────────────────

class IngestionAgent:
    """
    Continuously pulls from simulation queue, normalizes events,
    and pushes to the detection pipeline queue.
    """

    def __init__(self, source_queue: deque, batch_size: int = 50):
        self.source_queue = source_queue
        self.batch_size = batch_size
        self.running = False
        self._thread = None
        self._stats_thread = None
        self._events_last_second = 0

    def start(self):
        self.running = True
        self._thread = threading.Thread(target=self._ingest_loop, daemon=True)
        self._stats_thread = threading.Thread(target=self._throughput_monitor, daemon=True)
        self._thread.start()
        self._stats_thread.start()
        print("[IngestionAgent] Started — consuming from simulation queue")

    def stop(self):
        self.running = False
        print("[IngestionAgent] Stopped")

    def _ingest_loop(self):
        """Main ingestion loop — pulls batches and normalizes."""
        while self.running:
            processed = 0
            for _ in range(self.batch_size):
                if not self.source_queue:
                    break
                try:
                    raw_event = self.source_queue.popleft()
                    normalized = dispatch_normalize(raw_event)
                    if normalized:
                        normalized_queue.append(normalized)
                        ingestion_stats["normalized_count"] += 1
                        self._events_last_second += 1
                    ingestion_stats["total_ingested"] += 1
                    processed += 1
                except IndexError:
                    break
                except Exception as e:
                    ingestion_stats["parse_errors"] += 1

            if processed == 0:
                time.sleep(0.01)  # brief sleep when queue empty

    def _throughput_monitor(self):
        """Update EPS (events per second) stat every second."""
        while self.running:
            time.sleep(1)
            ingestion_stats["throughput_eps"] = self._events_last_second
            self._events_last_second = 0

    def get_stats(self):
        return {
            **ingestion_stats,
            "normalized_queue_size": len(normalized_queue)
        }

    def ingest_raw_json(self, raw_json: str) -> dict | None:
        """Manually ingest a single raw JSON string (for API use)."""
        try:
            raw = json.loads(raw_json)
            return dispatch_normalize(raw)
        except Exception as e:
            return None


# Export singleton (initialized in app.py)
ingestion_agent = None


def create_ingestion_agent(source_queue: deque) -> IngestionAgent:
    global ingestion_agent
    ingestion_agent = IngestionAgent(source_queue)
    return ingestion_agent


if __name__ == "__main__":
    from agents.agent6_simulation import simulation_engine, event_queue
    simulation_engine.start()
    agent = create_ingestion_agent(event_queue)
    agent.start()
    time.sleep(5)
    print(f"Stats: {agent.get_stats()}")
    if normalized_queue:
        print(f"Sample normalized: {json.dumps(dict(list(normalized_queue)[0]), indent=2)}")
