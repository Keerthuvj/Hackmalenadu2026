"""
Agent 6 — Synthetic Data & Simulation Agent
Generates realistic log data (benign + malicious) and runs attack simulations.
Feeds data into the ingestion pipeline.
"""

import random
import time
import json
import uuid
import csv
import os
from datetime import datetime, timedelta
from collections import deque
import threading

# ─────────────────────────────────────────────
# CONSTANTS & CONFIG
# ─────────────────────────────────────────────
INTERNAL_SUBNETS = [f"192.168.1.{i}" for i in range(2, 50)]
EXTERNAL_IPS = [f"45.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}" for _ in range(20)]
C2_IPS = ["185.220.101.47", "94.102.49.190", "198.54.117.212"]
COMMON_PORTS = [22, 80, 443, 3306, 5432, 8080, 445, 3389]
PROTOCOLS = ["TCP", "UDP", "ICMP"]
PROCESSES = ["svchost.exe", "cmd.exe", "powershell.exe", "chrome.exe", "python.exe", "bash", "curl", "wget", "nc"]
USERS = ["alice", "bob", "charlie", "admin", "svc_backup", "svc_db"]
FILES = ["/etc/passwd", "/home/user/.ssh/id_rsa", "C:\\Users\\Admin\\Documents\\report.docx",
         "/var/log/auth.log", "C:\\Windows\\System32\\config\\SAM"]

# Event queue shared with Agent 1
event_queue = deque(maxlen=100000)
simulation_stats = {"total_generated": 0, "attack_events": 0, "benign_events": 0}

# ─────────────────────────────────────────────
# BENIGN TRAFFIC GENERATORS
# ─────────────────────────────────────────────

def gen_benign_network_event():
    """Normal web browsing, DNS, internal service calls."""
    src = random.choice(INTERNAL_SUBNETS)
    dst = random.choice(INTERNAL_SUBNETS + EXTERNAL_IPS[:10])
    return {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.utcnow().isoformat(),
        "source_layer": "network",
        "event_type": "network_flow",
        "src_ip": src,
        "dst_ip": dst,
        "src_port": random.randint(49152, 65535),
        "dst_port": random.choice([80, 443, 53, 8080]),
        "protocol": "TCP",
        "bytes_sent": random.randint(100, 5000),
        "bytes_recv": random.randint(200, 20000),
        "duration_ms": random.randint(10, 2000),
        "status": "allowed",
        "label": "benign"
    }

def gen_benign_endpoint_event():
    """Normal user activity — file access, process launch."""
    return {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.utcnow().isoformat(),
        "source_layer": "endpoint",
        "event_type": "process_event",
        "host": random.choice(INTERNAL_SUBNETS[:10]),
        "user": random.choice(USERS[:4]),
        "process": random.choice(["chrome.exe", "outlook.exe", "vscode", "python.exe", "bash"]),
        "parent_process": "explorer.exe",
        "file_path": random.choice(["/home/user/docs/report.pdf", "C:\\Users\\user\\Downloads\\file.zip"]),
        "action": random.choice(["read", "write", "execute"]),
        "bytes": random.randint(1000, 50000),
        "label": "benign"
    }

def gen_admin_bulk_transfer():
    """FALSE POSITIVE: Admin legitimately uploading large files to backup server."""
    return {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.utcnow().isoformat(),
        "source_layer": "network",
        "event_type": "network_flow",
        "src_ip": "192.168.1.10",  # known admin workstation
        "dst_ip": "192.168.1.250",  # known backup server
        "src_port": random.randint(49152, 65535),
        "dst_port": 22,
        "protocol": "TCP",
        "bytes_sent": random.randint(50_000_000, 200_000_000),  # 50–200 MB
        "bytes_recv": random.randint(1000, 5000),
        "duration_ms": random.randint(30000, 120000),
        "status": "allowed",
        "label": "false_positive_exfil",
        "context": "admin_backup_job"
    }

# ─────────────────────────────────────────────
# ATTACK TRAFFIC GENERATORS
# ─────────────────────────────────────────────

def gen_brute_force_events(attacker_ip=None, target_ip=None, count=15):
    """Simulate SSH brute force — many failed logins in short time."""
    attacker_ip = attacker_ip or random.choice(EXTERNAL_IPS)
    target_ip = target_ip or random.choice(INTERNAL_SUBNETS)
    events = []
    base_time = datetime.utcnow()
    for i in range(count):
        events.append({
            "event_id": str(uuid.uuid4()),
            "timestamp": (base_time + timedelta(seconds=i * 2)).isoformat(),
            "source_layer": "network",
            "event_type": "auth_attempt",
            "src_ip": attacker_ip,
            "dst_ip": target_ip,
            "src_port": random.randint(49152, 65535),
            "dst_port": 22,
            "protocol": "TCP",
            "bytes_sent": random.randint(200, 500),
            "bytes_recv": random.randint(50, 200),
            "duration_ms": random.randint(50, 300),
            "status": "failed" if i < count - 1 else "success",
            "auth_user": random.choice(["root", "admin", "ubuntu", "user"]),
            "label": "brute_force",
            "attack_session_id": str(uuid.uuid4())[:8]
        })
    return events

def gen_c2_beacon_events(infected_host=None, c2_ip=None, count=10):
    """Simulate C2 beaconing — periodic outbound calls to command server."""
    infected_host = infected_host or random.choice(INTERNAL_SUBNETS)
    c2_ip = c2_ip or random.choice(C2_IPS)
    events = []
    base_time = datetime.utcnow()
    for i in range(count):
        jitter = random.randint(-5, 5)  # slight timing jitter (realistic C2)
        events.append({
            "event_id": str(uuid.uuid4()),
            "timestamp": (base_time + timedelta(seconds=i * 30 + jitter)).isoformat(),
            "source_layer": "network",
            "event_type": "network_flow",
            "src_ip": infected_host,
            "dst_ip": c2_ip,
            "src_port": random.randint(49152, 65535),
            "dst_port": random.choice([443, 80, 8443]),
            "protocol": "TCP",
            "bytes_sent": random.randint(200, 800),   # small beacon payload
            "bytes_recv": random.randint(50, 400),
            "duration_ms": random.randint(100, 500),
            "status": "allowed",
            "beacon_interval": 30,
            "label": "c2_beacon",
            "attack_session_id": str(uuid.uuid4())[:8]
        })
    return events

def gen_c2_endpoint_event(infected_host=None):
    """Endpoint artifact of C2 infection — suspicious process spawned."""
    infected_host = infected_host or random.choice(INTERNAL_SUBNETS)
    return {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.utcnow().isoformat(),
        "source_layer": "endpoint",
        "event_type": "process_event",
        "host": infected_host,
        "user": random.choice(USERS),
        "process": random.choice(["powershell.exe", "cmd.exe", "wscript.exe", "mshta.exe"]),
        "parent_process": random.choice(["winword.exe", "excel.exe", "outlook.exe"]),
        "command_line": "powershell.exe -enc aQBtAHAAbwByAHQA...",  # encoded payload
        "file_path": "C:\\Users\\user\\AppData\\Local\\Temp\\update.ps1",
        "action": "execute",
        "bytes": random.randint(10000, 100000),
        "label": "c2_endpoint",
        "attack_session_id": str(uuid.uuid4())[:8]
    }

def gen_lateral_movement_events(source_host=None, count=5):
    """Simulate lateral movement — scanning and connecting to internal hosts."""
    source_host = source_host or random.choice(INTERNAL_SUBNETS)
    targets = random.sample([ip for ip in INTERNAL_SUBNETS if ip != source_host], min(count, len(INTERNAL_SUBNETS)-1))
    events = []
    for target in targets:
        events.append({
            "event_id": str(uuid.uuid4()),
            "timestamp": datetime.utcnow().isoformat(),
            "source_layer": "network",
            "event_type": "network_flow",
            "src_ip": source_host,
            "dst_ip": target,
            "src_port": random.randint(49152, 65535),
            "dst_port": random.choice([445, 3389, 22, 5985]),  # SMB, RDP, SSH, WinRM
            "protocol": "TCP",
            "bytes_sent": random.randint(500, 3000),
            "bytes_recv": random.randint(100, 2000),
            "duration_ms": random.randint(50, 1000),
            "status": random.choice(["allowed", "allowed", "failed"]),
            "label": "lateral_movement",
            "attack_session_id": str(uuid.uuid4())[:8]
        })
    return events

def gen_exfiltration_events(source_host=None, dst_ip=None):
    """Simulate data exfiltration — large outbound transfer to external IP."""
    source_host = source_host or random.choice(INTERNAL_SUBNETS)
    dst_ip = dst_ip or random.choice(EXTERNAL_IPS[10:])
    return [{
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.utcnow().isoformat(),
        "source_layer": "network",
        "event_type": "network_flow",
        "src_ip": source_host,
        "dst_ip": dst_ip,
        "src_port": random.randint(49152, 65535),
        "dst_port": random.choice([443, 21, 53]),
        "protocol": "TCP",
        "bytes_sent": random.randint(80_000_000, 500_000_000),  # 80–500 MB
        "bytes_recv": random.randint(1000, 5000),
        "duration_ms": random.randint(60000, 300000),
        "status": "allowed",
        "label": "exfiltration",
        "attack_session_id": str(uuid.uuid4())[:8]
    }]

# ─────────────────────────────────────────────
# SIMULATION ENGINE
# ─────────────────────────────────────────────

class SimulationEngine:
    """
    Orchestrates continuous event generation.
    Injects attack scenarios and false positives on schedule.
    """

    def __init__(self, target_eps=100):
        self.target_eps = target_eps   # events per second (lowered for demo)
        self.running = False
        self.attack_scenarios = []
        self._thread = None
        self._attack_thread = None

    def start(self):
        self.running = True
        self._thread = threading.Thread(target=self._generate_benign_loop, daemon=True)
        self._attack_thread = threading.Thread(target=self._inject_attacks_loop, daemon=True)
        self._thread.start()
        self._attack_thread.start()
        print(f"[SimAgent] Started — generating {self.target_eps} events/sec")

    def stop(self):
        self.running = False
        print("[SimAgent] Stopped")

    def _generate_benign_loop(self):
        """Continuously generate background benign traffic."""
        while self.running:
            batch_start = time.time()
            batch_size = max(1, self.target_eps // 10)

            for _ in range(batch_size):
                if random.random() < 0.7:
                    event = gen_benign_network_event()
                else:
                    event = gen_benign_endpoint_event()
                event_queue.append(event)
                simulation_stats["total_generated"] += 1
                simulation_stats["benign_events"] += 1

            # Inject occasional false positive
            if random.random() < 0.05:
                event_queue.append(gen_admin_bulk_transfer())
                simulation_stats["total_generated"] += 1

            elapsed = time.time() - batch_start
            sleep_time = max(0, 0.1 - elapsed)
            time.sleep(sleep_time)

    def _inject_attacks_loop(self):
        """Periodically inject attack scenarios."""
        time.sleep(5)  # warm-up delay

        attack_cycles = [
            ("brute_force", self._inject_brute_force),
            ("c2_beacon", self._inject_c2),
            ("lateral_movement", self._inject_lateral),
            ("exfiltration", self._inject_exfil),
            ("combined_apt", self._inject_apt_chain),
        ]
        cycle_idx = 0

        while self.running:
            attack_name, attack_fn = attack_cycles[cycle_idx % len(attack_cycles)]
            print(f"[SimAgent] Injecting attack scenario: {attack_name}")
            attack_fn()
            cycle_idx += 1
            time.sleep(random.randint(20, 40))

    def _inject_brute_force(self):
        attacker = random.choice(EXTERNAL_IPS)
        target = random.choice(INTERNAL_SUBNETS)
        events = gen_brute_force_events(attacker, target, count=random.randint(12, 25))
        for e in events:
            event_queue.append(e)
            simulation_stats["attack_events"] += 1
        print(f"[SimAgent] BruteForce: {attacker} → {target} ({len(events)} events)")

    def _inject_c2(self):
        infected = random.choice(INTERNAL_SUBNETS[:15])
        c2 = random.choice(C2_IPS)
        # Network beacons
        net_events = gen_c2_beacon_events(infected, c2, count=random.randint(5, 12))
        # Endpoint artifact
        ep_event = gen_c2_endpoint_event(infected)
        for e in net_events + [ep_event]:
            event_queue.append(e)
            simulation_stats["attack_events"] += 1
        print(f"[SimAgent] C2: {infected} → {c2} ({len(net_events)+1} events)")

    def _inject_lateral(self):
        source = random.choice(INTERNAL_SUBNETS[:10])
        events = gen_lateral_movement_events(source, count=random.randint(4, 8))
        for e in events:
            event_queue.append(e)
            simulation_stats["attack_events"] += 1
        print(f"[SimAgent] LateralMovement: from {source} ({len(events)} hops)")

    def _inject_exfil(self):
        host = random.choice(INTERNAL_SUBNETS)
        dst = random.choice(EXTERNAL_IPS[10:])
        events = gen_exfiltration_events(host, dst)
        for e in events:
            event_queue.append(e)
            simulation_stats["attack_events"] += 1
        print(f"[SimAgent] Exfiltration: {host} → {dst}")

    def _inject_apt_chain(self):
        """Multi-stage APT: BruteForce → Lateral → C2 → Exfil (same attacker IP)."""
        attacker_ip = random.choice(EXTERNAL_IPS)
        pivot_host = random.choice(INTERNAL_SUBNETS[:10])
        c2_ip = random.choice(C2_IPS)

        # Stage 1: BruteForce to get in
        bf_events = gen_brute_force_events(attacker_ip, pivot_host, count=18)
        # Stage 2: Lateral movement from pivot
        lat_events = gen_lateral_movement_events(pivot_host, count=4)
        # Stage 3: C2 beacon from pivot
        c2_events = gen_c2_beacon_events(pivot_host, c2_ip, count=6)
        c2_ep = gen_c2_endpoint_event(pivot_host)
        # Stage 4: Exfil
        exfil_events = gen_exfiltration_events(pivot_host, attacker_ip)

        all_events = bf_events + lat_events + c2_events + [c2_ep] + exfil_events
        for e in all_events:
            e["apt_chain"] = True
            event_queue.append(e)
            simulation_stats["attack_events"] += 1

        print(f"[SimAgent] APT Chain: {attacker_ip} → {pivot_host} → C2:{c2_ip} ({len(all_events)} events)")

    def get_stats(self):
        return {**simulation_stats, "queue_size": len(event_queue)}


# Export singleton
simulation_engine = SimulationEngine(target_eps=100)


if __name__ == "__main__":
    # Self-test
    print("Running simulation self-test...")
    engine = SimulationEngine(target_eps=50)
    engine.start()
    time.sleep(10)
    engine.stop()
    print(f"Stats: {engine.get_stats()}")
    print(f"Sample event: {json.dumps(list(event_queue)[0], indent=2)}")
