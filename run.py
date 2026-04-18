#!/usr/bin/env python3
"""
AI Threat Detection Engine — Quick Start Script
Run this to start the full system.
"""
import subprocess
import sys
import os


def check_dependencies():
    required = ["flask", "flask_socketio", "sklearn", "numpy", "pandas", "anthropic", "dotenv"]
    missing = []
    for pkg in required:
        try:
            __import__(pkg)
        except ImportError:
            missing.append(pkg)
    return missing


def main():
    print("""
╔══════════════════════════════════════════════════════════╗
║     AI THREAT DETECTION & SIMULATION ENGINE              ║
║     SOC Dashboard — Hackathon Edition                    ║
╚══════════════════════════════════════════════════════════╝
""")

    # Check .env
    if not os.path.exists(".env"):
        print("⚠  No .env file found. Copying from .env.example...")
        import shutil
        shutil.copy(".env.example", ".env")
        print("   Edit .env to add your ANTHROPIC_API_KEY (optional)\n")

    missing = check_dependencies()
    if missing:
        print(f"Installing missing packages: {missing}")
        subprocess.run([sys.executable, "-m", "pip", "install",
                       "flask", "flask-socketio", "scikit-learn",
                       "numpy", "pandas", "anthropic", "python-dotenv", "eventlet",
                       "--break-system-packages", "-q"])

    print("Starting all 7 agents + dashboard...")
    print("Dashboard URL → http://localhost:5000\n")

    # Run the app
    os.system(f"{sys.executable} app.py")


if __name__ == "__main__":
    main()
