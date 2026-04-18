"""
Agent 7 — SOC Dashboard & Orchestrator
Flask application that wires all agents together and serves the live dashboard.
"""

import os
import sys
import json
import time
import threading
from datetime import datetime
from collections import deque
from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO, emit
from dotenv import load_dotenv

# Load environment
load_dotenv()

# ─────────────────────────────────────────────
# BOOTSTRAP AGENTS
# ─────────────────────────────────────────────

# Agent 6 — Simulation
from agents.agent6_simulation import simulation_engine, event_queue

# Agent 1 — Ingestion
from agents.agent1_ingestion import create_ingestion_agent, normalized_queue

# Train / load ML models first
print("[App] Loading ML models...")
from utils.ml_models import load_models
_rf, _iso, _le = load_models()

# Agent 2 — Detection
from agents.agent2_detection import create_detection_agent, alert_queue, detection_stats

# Agent 3 — Correlation
from agents.agent3_correlation import create_correlation_agent, incident_queue, confirmed_alert_queue, correlation_stats

# Agent 4 — Explainability
from agents.agent4_explainability import create_explainability_agent

# Agent 5 — Playbook
from agents.agent5_playbook import create_playbook_agent

# DB
from utils.database import init_db, save_alert, save_incident, get_recent_alerts, get_recent_incidents, get_stats

# ─────────────────────────────────────────────
# FLASK + SOCKETIO
# ─────────────────────────────────────────────

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "siem-secret-key-2024")
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

# ─────────────────────────────────────────────
# AGENT INITIALIZATION
# ─────────────────────────────────────────────

init_db()

ingestion_agent = create_ingestion_agent(event_queue)
detection_agent = create_detection_agent(normalized_queue)
detection_agent.rf_model = _rf
detection_agent.iso_model = _iso
detection_agent.label_encoder = _le

correlation_agent = create_correlation_agent(alert_queue)
explainability_agent = create_explainability_agent(confirmed_alert_queue, incident_queue)

# Explainability agent outputs → Playbook agent
playbook_agent = create_playbook_agent(
    explainability_agent.explained_alerts,
    explainability_agent.explained_incidents
)

# ─────────────────────────────────────────────
# START ALL AGENTS
# ─────────────────────────────────────────────

def start_all_agents():
    simulation_engine.start()
    time.sleep(1)
    ingestion_agent.start()
    time.sleep(0.5)
    detection_agent.start()
    time.sleep(0.5)
    correlation_agent.start()
    time.sleep(0.5)
    explainability_agent.start()
    time.sleep(0.5)
    playbook_agent.start()
    print("\n[App] ✅ All 7 agents started successfully\n")


# ─────────────────────────────────────────────
# REAL-TIME BROADCAST THREAD
# ─────────────────────────────────────────────

_last_broadcast_alerts = set()
_last_broadcast_incidents = set()

def _broadcast_loop():
    """Push new alerts and incidents to connected WebSocket clients."""
    global _last_broadcast_alerts, _last_broadcast_incidents
    while True:
        time.sleep(2)
        try:
            # Broadcast new alerts
            recent_alerts = playbook_agent.get_recent_alerts(50)
            for alert in recent_alerts[:10]:
                aid = alert.get("alert_id")
                if aid and aid not in _last_broadcast_alerts:
                    _last_broadcast_alerts.add(aid)
                    save_alert(alert)
                    socketio.emit("new_alert", alert)

            # Broadcast new incidents
            recent_incidents = playbook_agent.get_recent_incidents(10)
            for incident in recent_incidents:
                iid = incident.get("incident_id")
                if iid and iid not in _last_broadcast_incidents:
                    _last_broadcast_incidents.add(iid)
                    save_incident(incident)
                    socketio.emit("new_incident", incident)

            # Broadcast system stats
            stats = {
                "simulation": simulation_engine.get_stats(),
                "ingestion": ingestion_agent.get_stats(),
                "detection": detection_agent.get_stats(),
                "correlation": correlation_agent.get_stats(),
                "db": get_stats(),
                "timestamp": datetime.utcnow().isoformat()
            }
            socketio.emit("stats_update", stats)

        except Exception as e:
            pass


# ─────────────────────────────────────────────
# ROUTES
# ─────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("dashboard.html")


@app.route("/api/alerts")
def api_alerts():
    n = int(request.args.get("n", 50))
    source = request.args.get("source", "live")
    if source == "db":
        return jsonify(get_recent_alerts(n))
    alerts = playbook_agent.get_recent_alerts(n)
    if not alerts:
        alerts = get_recent_alerts(n)
    return jsonify(alerts)


@app.route("/api/incidents")
def api_incidents():
    n = int(request.args.get("n", 20))
    incidents = playbook_agent.get_recent_incidents(n)
    if not incidents:
        incidents = get_recent_incidents(n)
    return jsonify(incidents)


@app.route("/api/incident/<incident_id>")
def api_incident_detail(incident_id):
    incidents = playbook_agent.get_recent_incidents(100)
    for inc in incidents:
        if inc.get("incident_id") == incident_id:
            return jsonify(inc)
    # Fallback to DB
    db_incidents = get_recent_incidents(100)
    for inc in db_incidents:
        if inc.get("incident_id") == incident_id:
            return jsonify(inc)
    return jsonify({"error": "Not found"}), 404


@app.route("/api/stats")
def api_stats():
    return jsonify({
        "simulation": simulation_engine.get_stats(),
        "ingestion": ingestion_agent.get_stats(),
        "detection": detection_agent.get_stats(),
        "correlation": correlation_agent.get_stats(),
        "db": get_stats(),
        "timestamp": datetime.utcnow().isoformat()
    })


@app.route("/api/simulate", methods=["POST"])
def api_simulate():
    """Manually trigger an attack scenario."""
    data = request.get_json() or {}
    scenario = data.get("scenario", "brute_force")

    scenario_map = {
        "brute_force": simulation_engine._inject_brute_force,
        "c2": simulation_engine._inject_c2,
        "lateral": simulation_engine._inject_lateral,
        "exfiltration": simulation_engine._inject_exfil,
        "apt_chain": simulation_engine._inject_apt_chain
    }

    fn = scenario_map.get(scenario)
    if fn:
        threading.Thread(target=fn, daemon=True).start()
        return jsonify({"status": "injected", "scenario": scenario})
    return jsonify({"error": "Unknown scenario"}), 400


@app.route("/api/health")
def health():
    return jsonify({"status": "ok", "timestamp": datetime.utcnow().isoformat()})


# ─────────────────────────────────────────────
# SOCKET EVENTS
# ─────────────────────────────────────────────

@socketio.on("connect")
def handle_connect():
    print(f"[SocketIO] Client connected")
    # Send recent data immediately on connect
    alerts = playbook_agent.get_recent_alerts(20)
    incidents = playbook_agent.get_recent_incidents(5)
    emit("initial_data", {"alerts": alerts, "incidents": incidents})


@socketio.on("request_incident")
def handle_incident_request(data):
    incident_id = data.get("incident_id")
    if incident_id:
        incidents = playbook_agent.get_recent_incidents(100)
        for inc in incidents:
            if inc.get("incident_id") == incident_id:
                emit("incident_detail", inc)
                return


# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────

if __name__ == "__main__":
    port = int(os.getenv("FLASK_PORT", 5000))

    # Start all agents in background
    agent_thread = threading.Thread(target=start_all_agents, daemon=True)
    agent_thread.start()
    time.sleep(3)

    # Start broadcast thread
    broadcast_thread = threading.Thread(target=_broadcast_loop, daemon=True)
    broadcast_thread.start()

    print(f"\n{'='*60}")
    print(f"  AI Threat Detection & Simulation Engine")
    print(f"  Dashboard → http://localhost:{port}")
    print(f"{'='*60}\n")

    socketio.run(app, host="0.0.0.0", port=port, debug=False, allow_unsafe_werkzeug=True)
