# 🛡 AI Threat Detection & Simulation Engine

> A production-grade, AI-powered mini SIEM platform built for rapid threat detection, correlation, and response.

---

## 🏗 Architecture — 7 Agent System

| Agent | File | Responsibility |
|-------|------|---------------|
| **Agent 1** | `agents/agent1_ingestion.py` | Log ingestion & normalization |
| **Agent 2** | `agents/agent2_detection.py` | ML + rule-based threat detection |
| **Agent 3** | `agents/agent3_correlation.py` | Cross-layer incident correlation |
| **Agent 4** | `agents/agent4_explainability.py` | LLM-powered alert explanations |
| **Agent 5** | `agents/agent5_playbook.py` | SOC response playbook generation |
| **Agent 6** | `agents/agent6_simulation.py` | Synthetic data & attack simulation |
| **Agent 7** | `app.py` + `templates/dashboard.html` | SOC dashboard (Flask + WebSocket) |

---

## 🚀 Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Configure (optional — add Anthropic API key for AI explanations)
cp .env.example .env
# Edit .env: ANTHROPIC_API_KEY=your_key_here

# 3. Run
python run.py

# Dashboard → http://localhost:5000
```

---

## ⚡ Features

### Detection Capabilities
- **Brute Force** — SSH/RDP credential stuffing detection (>10 fails/min)
- **C2 Beaconing** — Periodic outbound traffic pattern recognition
- **Lateral Movement** — Internal host scanning detection (SMB/RDP/WinRM)
- **Data Exfiltration** — Large outbound transfer anomalies (>50MB)
- **False Positive Handling** — Admin bulk transfers correctly flagged

### AI/ML Components
- **Isolation Forest** — Anomaly scoring for unknown threats
- **Random Forest** — 5-class threat classifier (trained on synthetic CICIDS-style data)
- **Claude LLM** — Natural language alert explanations + playbooks

### Simulation Scenarios
| Scenario | Description |
|----------|-------------|
| Brute Force | 12–25 failed SSH auth attempts in 60s |
| C2 Beaconing | Periodic 30s interval beacons to known C2 IPs |
| Lateral Movement | SMB/RDP scanning across internal /24 subnet |
| Data Exfiltration | 80–500MB outbound to external IP |
| **APT Chain** | Full kill chain: BF → Lateral → C2 → Exfil |
| False Positive | Admin backup job (auto-detected and suppressed) |

### Dashboard
- Real-time alert feed (WebSocket)
- Threat distribution donut chart
- Alert severity timeline
- Pipeline throughput monitor
- MITRE ATT&CK coverage bar chart
- Incident detail with AI explanation + playbook
- Manual attack injection buttons

---

## 📁 Project Structure

```
ai-threat-engine/
├── app.py                    # Flask app + orchestrator
├── run.py                    # Quick start script
├── requirements.txt
├── .env.example              # Configuration template
├── agents/
│   ├── agent1_ingestion.py
│   ├── agent2_detection.py
│   ├── agent3_correlation.py
│   ├── agent4_explainability.py
│   ├── agent5_playbook.py
│   └── agent6_simulation.py
├── utils/
│   ├── ml_models.py          # ML training + persistence
│   └── database.py           # SQLite persistence
├── models/                   # Saved ML models (auto-generated)
├── db/                       # SQLite database
├── templates/
│   └── dashboard.html        # SOC Dashboard UI
└── logs/
```

---

## 🔧 Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `ANTHROPIC_API_KEY` | — | Claude API key (optional, enables AI explanations) |
| `FLASK_PORT` | 5000 | Dashboard port |
| `EVENTS_PER_SECOND` | 500 | Simulation throughput |
| `BRUTE_FORCE_THRESHOLD` | 10 | Failed logins to trigger alert |
| `EXFIL_THRESHOLD_MB` | 50 | Outbound MB to trigger exfil alert |
| `CORRELATION_WINDOW_SECONDS` | 120 | Multi-signal correlation window |

---

## 🧪 Testing Individual Agents

```bash
# Test simulation engine
python -m agents.agent6_simulation

# Train ML models
python -m utils.ml_models

# Full pipeline test
python app.py
```

---

## 🎯 MITRE ATT&CK Coverage

| Technique ID | Name | Tactic |
|---|---|---|
| T1110 | Brute Force | Credential Access |
| T1021 | Remote Services | Lateral Movement |
| T1041 | Exfiltration Over C2 Channel | Exfiltration |
| T1071 | Application Layer Protocol | Command and Control |
| T1059 | Command and Scripting Interpreter | Execution |

---

## 📊 Performance

- **Throughput**: 500+ events/second (simulated)
- **Detection latency**: <2 seconds from injection to alert
- **Correlation window**: 120 seconds
- **ML model accuracy**: ~95% on synthetic test data

---

## 🛠 Tech Stack

| Component | Technology |
|---|---|
| Backend | Python 3.10+ / Flask / Flask-SocketIO |
| ML | scikit-learn (Random Forest + Isolation Forest) |
| AI/LLM | Anthropic Claude API |
| Database | SQLite |
| Frontend | Vanilla JS + Chart.js + Socket.IO |
| Concurrency | Python threading + deque |

---

*Built for hackathon demonstration. Not intended for production security use without additional hardening.*
"# Hackmalenadu2026" 
"# Hackmalenadu2026" 
"# Hackmalenadu2026" 
"# Hackmalenadu2026" 
"# Hackmalenadu2026" 
