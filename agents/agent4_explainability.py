"""
Agent 4 — Explainability Agent
Uses Claude API (LLM) to generate human-readable explanations for alerts and incidents.
Maps to MITRE ATT&CK. Flags false positive likelihood.
Falls back to rule-based templates if API unavailable.
"""

import threading
import time
import json
import os
from datetime import datetime
from collections import deque

# ─────────────────────────────────────────────
# FALLBACK TEMPLATES (no API key needed)
# ─────────────────────────────────────────────

EXPLANATION_TEMPLATES = {
    "brute_force": (
        "This alert was triggered because {failed_attempts} failed authentication attempts "
        "were detected from {source_ip} within a short time window, targeting port {target_port}. "
        "This pattern is consistent with automated credential stuffing or SSH brute-force attacks. "
        "MITRE ATT&CK: {mitre_id} ({mitre_name}). False positive likelihood: Low."
    ),
    "c2_beacon": (
        "Suspicious periodic outbound connections were observed from {source_ip} to {destination_ip}. "
        "The traffic pattern shows {beacon_count} connections at regular intervals (~{avg_interval_sec}s), "
        "which is characteristic of Command & Control beaconing malware. "
        "MITRE ATT&CK: {mitre_id} ({mitre_name}). False positive likelihood: Low."
    ),
    "c2_endpoint": (
        "A high-risk process execution was detected on host {source_ip}: {process} was spawned by "
        "{parent_process}, which is an unusual and suspicious parent-child relationship commonly "
        "seen in macro-based malware and phishing payloads. "
        "MITRE ATT&CK: {mitre_id} ({mitre_name}). False positive likelihood: Low."
    ),
    "lateral_movement": (
        "Host {source_ip} was observed connecting to {unique_targets} unique internal systems "
        "via administrative ports (SMB/RDP/SSH/WinRM). This lateral scanning and movement pattern "
        "indicates an attacker pivoting through the network after initial compromise. "
        "MITRE ATT&CK: {mitre_id} ({mitre_name}). False positive likelihood: Low-Medium."
    ),
    "exfiltration": (
        "An unusually large outbound data transfer of {bytes_sent_mb} MB was detected from {source_ip} "
        "to external IP {destination_ip} on port {dst_port}. This volume is far above baseline and "
        "matches data exfiltration behavior. "
        "MITRE ATT&CK: {mitre_id} ({mitre_name}). False positive likelihood: Medium (verify if legitimate backup)."
    ),
    "false_positive_exfil": (
        "A large data transfer was flagged but marked as a likely FALSE POSITIVE. "
        "The source ({source_ip}) is a known admin workstation and the destination is the designated "
        "backup server. Context: {context}. No action required — monitor for deviations. "
        "False positive likelihood: High."
    ),
    "default": (
        "An anomalous event was detected from {source_ip} targeting {destination_ip}. "
        "Confidence score: {confidence}. Please review the raw event details and correlate "
        "with other signals. False positive likelihood: Unknown."
    )
}

INCIDENT_TEMPLATE = (
    "INCIDENT SUMMARY: {incident_name}\n\n"
    "A correlated multi-stage attack was detected originating from {source_ip}. "
    "The following {alert_count} alert(s) were correlated within a {correlation_window_seconds}-second window: "
    "{threat_summary}. \n\n"
    "Attack timeline shows progression through: {timeline_summary}. "
    "Affected assets: {affected_assets}. "
    "Overall confidence: {confidence:.0%}. Severity: {severity}. "
    "Immediate investigation and containment recommended."
)


def fill_template(template: str, data: dict) -> str:
    """Safe string formatting with fallbacks for missing keys."""
    try:
        return template.format_map({k: (v if v is not None else "N/A") for k, v in data.items()})
    except KeyError:
        return template


def generate_alert_explanation_template(alert: dict) -> str:
    """Rule-based explanation generator (no API required)."""
    threat_type = alert.get("threat_type", "default")
    template = EXPLANATION_TEMPLATES.get(threat_type, EXPLANATION_TEMPLATES["default"])
    features = alert.get("features", {})
    context = {
        **alert,
        **features,
        "source_ip": alert.get("source_ip", "unknown"),
        "destination_ip": alert.get("destination_ip", "unknown"),
        "confidence": alert.get("confidence", 0),
        "mitre_id": alert.get("mitre_id", ""),
        "mitre_name": alert.get("mitre_name", ""),
        "context": alert.get("context", features.get("context", "unknown")),
        "dst_port": features.get("dst_port", alert.get("dst_port", "unknown")),
    }
    return fill_template(template, context)


def generate_incident_explanation_template(incident: dict) -> str:
    """Template-based explanation for correlated incidents."""
    threat_summary = ", ".join(f"'{t}'" for t in incident.get("threat_types", []))
    timeline = incident.get("attack_timeline", [])
    timeline_summary = " → ".join(e.get("threat_type", "?") for e in timeline[:6])
    assets = ", ".join(incident.get("affected_assets", [])[:5])
    context = {
        **incident,
        "threat_summary": threat_summary,
        "timeline_summary": timeline_summary or "unknown stages",
        "affected_assets": assets or "unknown",
        "confidence": incident.get("confidence", 0),
    }
    return fill_template(INCIDENT_TEMPLATE, context)


# ─────────────────────────────────────────────
# CLAUDE API EXPLAINER
# ─────────────────────────────────────────────

def generate_explanation_via_api(alert_or_incident: dict, is_incident: bool = False) -> str:
    """
    Call Claude API to generate a nuanced, human-readable explanation.
    Returns template fallback if API unavailable.
    """
    api_key = os.getenv("ANTHROPIC_API_KEY", "")
    if not api_key or api_key == "your_anthropic_api_key_here":
        # No API key — use templates
        if is_incident:
            return generate_incident_explanation_template(alert_or_incident)
        return generate_alert_explanation_template(alert_or_incident)

    try:
        import anthropic
        client = anthropic.Anthropic(api_key=api_key)

        if is_incident:
            prompt = f"""You are a senior SOC analyst writing an incident explanation for a security dashboard.
            
Given this correlated security incident data:
{json.dumps(alert_or_incident, indent=2, default=str)}

Write a concise, professional 3-4 sentence explanation that:
1. Describes what happened in plain English
2. Explains the attack chain/progression
3. Notes the severity and affected assets
4. States the recommended immediate action

Be specific, technical but readable. No bullet points — prose only."""
        else:
            prompt = f"""You are a senior SOC analyst. Explain this security alert to a tier-1 analyst.

Alert data:
{json.dumps(alert_or_incident, indent=2, default=str)}

Write a 2-3 sentence explanation covering:
1. What was detected and why it's suspicious
2. The MITRE ATT&CK technique involved
3. False positive likelihood

Be concise and precise. Prose only, no lists."""

        message = client.messages.create(
            model="claude-opus-4-20250514",
            max_tokens=300,
            messages=[{"role": "user", "content": prompt}]
        )
        return message.content[0].text.strip()

    except Exception as e:
        print(f"[ExplainAgent] API error: {e} — using template fallback")
        if is_incident:
            return generate_incident_explanation_template(alert_or_incident)
        return generate_alert_explanation_template(alert_or_incident)


# ─────────────────────────────────────────────
# EXPLAINABILITY AGENT
# ─────────────────────────────────────────────

class ExplainabilityAgent:
    """
    Consumes alerts and incidents, enriches them with LLM explanations,
    and pushes to the explained queue.
    """

    def __init__(self, alert_source: deque, incident_source: deque):
        self.alert_source = alert_source
        self.incident_source = incident_source
        self.running = False
        self._thread = None
        self.explained_alerts = deque(maxlen=5000)
        self.explained_incidents = deque(maxlen=1000)
        self._api_available = bool(
            os.getenv("ANTHROPIC_API_KEY") and
            os.getenv("ANTHROPIC_API_KEY") != "your_anthropic_api_key_here"
        )
        print(f"[ExplainAgent] Claude API: {'enabled' if self._api_available else 'disabled (template fallback)'}")

    def start(self):
        self.running = True
        self._thread = threading.Thread(target=self._explain_loop, daemon=True)
        self._thread.start()
        print("[ExplainAgent] Started")

    def stop(self):
        self.running = False

    def _explain_loop(self):
        while self.running:
            processed = 0

            # Process incidents first (higher priority)
            for _ in range(10):
                if not self.incident_source:
                    break
                try:
                    incident = self.incident_source.popleft()
                    incident["explanation"] = generate_explanation_via_api(incident, is_incident=True)
                    self.explained_incidents.append(incident)
                    processed += 1
                except IndexError:
                    break

            # Process alerts
            for _ in range(30):
                if not self.alert_source:
                    break
                try:
                    alert = self.alert_source.popleft()
                    # Skip false positives from full API calls (use template)
                    if alert.get("is_false_positive"):
                        alert["explanation"] = generate_alert_explanation_template(alert)
                    else:
                        alert["explanation"] = generate_explanation_via_api(alert, is_incident=False)
                    self.explained_alerts.append(alert)
                    processed += 1
                except IndexError:
                    break

            if processed == 0:
                time.sleep(0.1)

    def get_recent_alerts(self, n=50) -> list:
        alerts = list(self.explained_alerts)
        return sorted(alerts, key=lambda x: x.get("timestamp", ""), reverse=True)[:n]

    def get_recent_incidents(self, n=20) -> list:
        incidents = list(self.explained_incidents)
        return sorted(incidents, key=lambda x: x.get("created_at", ""), reverse=True)[:n]


explainability_agent = None


def create_explainability_agent(alert_source: deque, incident_source: deque) -> ExplainabilityAgent:
    global explainability_agent
    explainability_agent = ExplainabilityAgent(alert_source, incident_source)
    return explainability_agent
