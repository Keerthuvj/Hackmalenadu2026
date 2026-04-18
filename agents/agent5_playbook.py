"""
Agent 5 — Playbook Generation Agent
Generates structured SOC response playbooks for incidents using Claude API.
Falls back to templated playbooks if API unavailable.
"""

import os
import json
import threading
import time
from datetime import datetime
from collections import deque

# ─────────────────────────────────────────────
# PLAYBOOK TEMPLATES
# ─────────────────────────────────────────────

PLAYBOOK_TEMPLATES = {
    "brute_force": """
## 🚨 Playbook: Brute Force Attack Response

**Incident:** {source_ip} performed credential brute force  
**Severity:** {severity} | **Confidence:** {confidence:.0%}  
**Time:** {timestamp}

### Immediate Actions (0–15 min)
1. **Block source IP** at perimeter firewall: `iptables -I INPUT -s {source_ip} -j DROP`
2. **Lock targeted accounts** — contact Identity team to lock all accounts targeted in auth attempts
3. **Alert on-call SOC analyst** via PagerDuty (P2 severity)

### Investigation Steps (15–60 min)
4. Review authentication logs for successful login after the brute force
5. Check if attacker IP is on threat intelligence feeds (VirusTotal, AbuseIPDB)
6. Identify all accounts targeted and assess if any were previously compromised
7. Review VPN/firewall logs for any other connections from this IP or subnet

### Containment
8. If successful login found → escalate to P1, invoke Incident Response
9. Reset credentials for all targeted accounts
10. Enable MFA enforcement for affected accounts

### Evidence Collection
11. Preserve firewall logs for IP `{source_ip}` (last 24h)
12. Export authentication event logs
13. Create JIRA ticket with all findings

### Remediation
14. Implement account lockout policy (max 5 attempts)
15. Deploy fail2ban or equivalent on exposed SSH/RDP services
16. Review firewall rules — is SSH/RDP exposed to internet unnecessarily?

**MITRE ATT&CK:** {mitre_id} — {mitre_name}
""",

    "c2_beacon": """
## 🚨 Playbook: Command & Control Beaconing Response

**Incident:** Host {source_ip} beaconing to {destination_ip}  
**Severity:** {severity} | **Confidence:** {confidence:.0%}  
**Time:** {timestamp}

### Immediate Actions (0–15 min)
1. **ISOLATE HOST** `{source_ip}` from network immediately (quarantine VLAN)
2. **Block C2 IP** at all egress points: `{destination_ip}`
3. **Notify Incident Response team** — this is a confirmed compromise

### Investigation Steps (15–60 min)
4. Capture live memory dump of host `{source_ip}` before powering down
5. Collect running process list, network connections (`netstat -an`)
6. Identify the malicious process: check for unusual parent-child relationships
7. Review DNS logs for similar beaconing patterns from other hosts
8. Check if `{destination_ip}` appears in other network logs

### Threat Hunting
9. Pivot on C2 IP — identify all hosts that communicated with `{destination_ip}`
10. Search for matching beacon pattern across all endpoint logs
11. Check for persistence mechanisms (scheduled tasks, registry run keys, cron)

### Evidence Collection
12. Acquire forensic disk image of infected host
13. Preserve all network pcap if available
14. Document the malware indicators: hash, C2 IP, beacon interval

### Remediation
15. Reimage infected host from clean gold image
16. Rotate all credentials that may have been accessible from infected host
17. Add C2 domain/IP to blocklist across all security controls
18. Deploy EDR rule to detect similar beacon patterns

**MITRE ATT&CK:** {mitre_id} — {mitre_name}
""",

    "lateral_movement": """
## 🚨 Playbook: Lateral Movement Response

**Incident:** Host {source_ip} scanning and moving to internal systems  
**Severity:** {severity} | **Confidence:** {confidence:.0%}  
**Time:** {timestamp}

### Immediate Actions (0–15 min)
1. **Isolate source host** `{source_ip}` to prevent further lateral spread
2. **Enable enhanced logging** on all accessed systems
3. **Notify Incident Response** — potential breach in progress

### Investigation Steps (15–60 min)
4. Map all hosts `{source_ip}` successfully connected to (SMB/RDP/SSH)
5. Check each target host for signs of compromise (new accounts, modified services)
6. Review Active Directory logs for pass-the-hash or Kerberos ticket abuse
7. Identify original entry point — how did `{source_ip}` get compromised?

### Containment
8. Isolate all hosts `{source_ip}` successfully accessed
9. Disable compromised user accounts found in connection logs
10. Reset all service account passwords that may have been exposed

### Evidence Collection
11. Collect Windows Event Logs (4624, 4625, 4648) from all affected hosts
12. Pull Active Directory authentication logs
13. Preserve network traffic logs

### Remediation
14. Implement network segmentation to restrict lateral movement paths
15. Deploy privileged access workstations (PAWs) for admin accounts
16. Enable Windows Defender Credential Guard
17. Review and restrict SMB/RDP access between workstations

**MITRE ATT&CK:** {mitre_id} — {mitre_name}
""",

    "exfiltration": """
## 🚨 Playbook: Data Exfiltration Response

**Incident:** Host {source_ip} exfiltrating data to {destination_ip}  
**Severity:** {severity} | **Confidence:** {confidence:.0%}  
**Time:** {timestamp}

### Immediate Actions (0–15 min)
1. **Block outbound traffic** from `{source_ip}` to `{destination_ip}` at firewall NOW
2. **Isolate the source host** — disconnect from network
3. **Escalate to P1** — notify CISO, Legal, and Incident Response immediately
4. **Preserve all logs** — do NOT restart or modify any systems

### Investigation Steps (15–60 min)
5. Determine WHAT data was exfiltrated:
   - Review file access logs on `{source_ip}` (last 24–72h)
   - Check for staging directories (large compressed/encrypted files)
   - Review DLP alerts if available
6. Determine HOW the host was compromised (initial access vector)
7. Identify if other hosts are also exfiltrating to same destination

### Legal & Compliance
8. Notify Legal team — assess regulatory notification requirements (GDPR, HIPAA, PCI-DSS)
9. Document chain of custody for all evidence
10. Do NOT erase anything — legal hold may apply

### Evidence Collection
11. Full disk forensic image of source host
12. Network pcap if available (especially for protocol analysis)
13. DLP reports, proxy logs, email logs

### Remediation
14. Add destination IP/domain to permanent blocklist
15. Review and tighten DLP rules for large outbound transfers
16. Implement network-based data loss prevention at egress
17. Conduct post-incident review after containment

**MITRE ATT&CK:** {mitre_id} — {mitre_name}
""",

    "full_apt": """
## 🚨 CRITICAL PLAYBOOK: Advanced Persistent Threat — Full Kill Chain

**Incident:** {incident_name}  
**Source:** {source_ip} | **Severity:** CRITICAL  
**Confidence:** {confidence:.0%} | **Time:** {timestamp}

> ⚠️ **ACTIVATE FULL INCIDENT RESPONSE PROTOCOL**

### IMMEDIATE (0–5 min)
1. **EXECUTIVE NOTIFICATION** — Notify CISO and CTO immediately
2. **Activate IR Team** — all hands on deck
3. **War room established** — initiate incident command structure

### Containment (0–30 min)
4. Isolate ALL identified compromised hosts: {affected_assets}
5. Block ALL identified malicious IPs at perimeter
6. Disable compromised user accounts
7. Enable emergency network segmentation

### Parallel Investigation Tracks
**Track A — Initial Access**
- Identify how `{source_ip}` was first compromised
- Review VPN, email, web proxy logs for initial vector

**Track B — Persistence & Escalation**  
- Hunt for backdoors, new accounts, scheduled tasks
- Review privileged account activity

**Track C — Data Impact**
- Determine what data was accessed/stolen
- Review file server and DLP logs

**Track D — Threat Intelligence**
- Submit indicators to threat intel platform
- Check attribution databases

### Evidence (run immediately in parallel)
8. Memory dumps from all isolated hosts
9. Full disk images (forensic)
10. Network pcap (if available — last 72h)
11. Cloud provider audit logs

### Recovery
12. Clean systems from known-good golden images only
13. Rotate ALL credentials organization-wide (consider full password reset)
14. Validate backup integrity before restoration
15. Re-enable systems only after forensic clearance

### Post-Incident
16. Root cause analysis within 72 hours
17. Regulatory breach notification assessment
18. Board-level briefing preparation
19. Threat hunting for related activity (dwell time assessment)

**MITRE ATT&CK Tactics:** Initial Access → Execution → Persistence → Lateral Movement → Exfiltration
""",

    "default": """
## 🔍 Playbook: Security Alert Investigation

**Alert:** {threat_type} from {source_ip}  
**Severity:** {severity} | **Confidence:** {confidence:.0%}

### Investigation Steps
1. Review alert details and raw event data
2. Check source IP reputation (VirusTotal, AbuseIPDB)
3. Correlate with other recent alerts from same source
4. Determine if asset {source_ip} is managed or unmanaged
5. Review recent activity from this IP/host in SIEM

### If Confirmed Malicious
6. Block source IP at firewall
7. Isolate affected host if endpoint
8. Reset credentials for any involved accounts
9. Document and escalate per your IR process

**MITRE ATT&CK:** {mitre_id} — {mitre_name}
"""
}


def generate_playbook_from_template(alert_or_incident: dict, is_incident: bool = False) -> str:
    """Generate structured playbook from templates."""
    if is_incident:
        threat_types = alert_or_incident.get("threat_types", [])
        if len(threat_types) >= 3 or alert_or_incident.get("apt_chain"):
            template_key = "full_apt"
        else:
            template_key = threat_types[0] if threat_types else "default"
    else:
        template_key = alert_or_incident.get("threat_type", "default")
        if alert_or_incident.get("is_false_positive"):
            return "**FALSE POSITIVE** — No action required. Verify with asset owner and whitelist if confirmed legitimate."

    template = PLAYBOOK_TEMPLATES.get(template_key, PLAYBOOK_TEMPLATES["default"])

    context = {
        "source_ip": alert_or_incident.get("source_ip", "N/A"),
        "destination_ip": alert_or_incident.get("destination_ip", "N/A"),
        "severity": alert_or_incident.get("severity", "Unknown"),
        "confidence": alert_or_incident.get("confidence", 0),
        "timestamp": alert_or_incident.get("timestamp", alert_or_incident.get("created_at", "N/A")),
        "threat_type": alert_or_incident.get("threat_type", "N/A"),
        "mitre_id": alert_or_incident.get("mitre_id", "N/A"),
        "mitre_name": alert_or_incident.get("mitre_name", "N/A"),
        "incident_name": alert_or_incident.get("incident_name", "Security Incident"),
        "affected_assets": ", ".join(alert_or_incident.get("affected_assets", ["N/A"])[:5]),
        **alert_or_incident.get("features", {})
    }

    try:
        return template.format_map({k: (v if v is not None else "N/A") for k, v in context.items()})
    except Exception:
        return template


def generate_playbook_via_api(alert_or_incident: dict, is_incident: bool = False) -> str:
    """Call Claude API to generate dynamic playbook."""
    api_key = os.getenv("ANTHROPIC_API_KEY", "")
    if not api_key or api_key == "your_anthropic_api_key_here":
        return generate_playbook_from_template(alert_or_incident, is_incident)

    try:
        import anthropic
        client = anthropic.Anthropic(api_key=api_key)

        entity_type = "INCIDENT" if is_incident else "ALERT"
        prompt = f"""You are a senior SOC analyst generating a response playbook.

{entity_type} DATA:
{json.dumps(alert_or_incident, indent=2, default=str)}

Generate a structured markdown playbook with:
1. Immediate actions (0-15 min) — numbered steps
2. Investigation steps — what to check and how
3. Containment actions — specific commands/steps
4. Evidence collection checklist
5. Remediation recommendations

Be specific with IPs, ports, and tool commands where possible.
Format as markdown with ## headers and numbered lists.
Keep it actionable and concise (max 400 words)."""

        message = client.messages.create(
            model="claude-opus-4-20250514",
            max_tokens=600,
            messages=[{"role": "user", "content": prompt}]
        )
        return message.content[0].text.strip()

    except Exception as e:
        print(f"[PlaybookAgent] API error: {e} — using template")
        return generate_playbook_from_template(alert_or_incident, is_incident)


# ─────────────────────────────────────────────
# PLAYBOOK AGENT
# ─────────────────────────────────────────────

class PlaybookAgent:
    """
    Watches for explained incidents/alerts and appends response playbooks.
    """

    def __init__(self, alert_source: deque, incident_source: deque):
        self.alert_source = alert_source
        self.incident_source = incident_source
        self.running = False
        self._thread = None
        self.playbook_alerts = deque(maxlen=2000)
        self.playbook_incidents = deque(maxlen=500)

    def start(self):
        self.running = True
        self._thread = threading.Thread(target=self._playbook_loop, daemon=True)
        self._thread.start()
        print("[PlaybookAgent] Started")

    def stop(self):
        self.running = False

    def _playbook_loop(self):
        while self.running:
            processed = 0

            for _ in range(5):
                if not self.incident_source:
                    break
                try:
                    incident = self.incident_source.popleft()
                    incident["playbook"] = generate_playbook_via_api(incident, is_incident=True)
                    self.playbook_incidents.append(incident)
                    processed += 1
                except IndexError:
                    break

            for _ in range(20):
                if not self.alert_source:
                    break
                try:
                    alert = self.alert_source.popleft()
                    if alert.get("severity") in ("High", "Critical"):
                        alert["playbook"] = generate_playbook_via_api(alert, is_incident=False)
                    self.playbook_alerts.append(alert)
                    processed += 1
                except IndexError:
                    break

            if processed == 0:
                time.sleep(0.15)

    def get_recent_incidents(self, n=10) -> list:
        return sorted(list(self.playbook_incidents),
                      key=lambda x: x.get("created_at", ""), reverse=True)[:n]

    def get_recent_alerts(self, n=50) -> list:
        return sorted(list(self.playbook_alerts),
                      key=lambda x: x.get("timestamp", ""), reverse=True)[:n]


playbook_agent = None


def create_playbook_agent(alert_source: deque, incident_source: deque) -> PlaybookAgent:
    global playbook_agent
    playbook_agent = PlaybookAgent(alert_source, incident_source)
    return playbook_agent
