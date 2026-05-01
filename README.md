# SentinelAI

**Autonomous Linux Incident Response System**

> Detects. Diagnoses. Explains. Acts.

SentinelAI is an AI-powered monitoring agent that watches your Linux system for anomalies, reasons about root causes using a local AI model, and explains every incident in plain English. Fully offline — no cloud, no API keys.

---

## What It Detects

| Incident | Description |
|----------|-------------|
| CPU Spike | High CPU usage with top process identification |
| Memory High | RAM pressure and memory leak patterns |
| Disk Full | Disk capacity warnings across all mount points |
| Service Failed | systemd service failures |
| SSH Brute Force | Failed login attempts from auth logs |

---

## Commands

```bash
sentinel watch          # Start continuous monitoring (default: every 30s)
sentinel watch -i 60    # Monitor every 60 seconds
sentinel status         # Run a single scan right now
sentinel incidents      # View all logged incidents
sentinel incidents -u   # View only unresolved incidents
sentinel explain <id>   # AI explanation for a specific incident
sentinel report         # AI-generated summary report
sentinel resolve <id>   # Mark an incident as resolved
```

---

## Quick Install

**1. Install Ollama and pull a model**
```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama pull llama3.2:3b
ollama serve
```

**2. Install SentinelAI**
```bash
git clone https://github.com/debiey/sentinelai.git
cd sentinelai
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

**3. Run it**
```bash
sentinel status          # immediate scan
sentinel watch           # start the agent
```

---

## How It Works

```
System Metrics (psutil)
        ↓
Anomaly Detectors (CPU / RAM / Disk / Services / SSH)
        ↓
AI Reasoning Engine (Ollama — fully offline)
        ↓
Plain English Explanation + Recommended Fix
        ↓
Incident Logger (SQLite at ~/.sentinel/incidents.db)
```

---

## Example Output

```
sentinel status

SentinelAI — System Scan

[WARNING] MEMORY_HIGH — RAM usage at 78.3% (5.9GB / 7.5GB)
  ram_percent: 78.3%
  top_process: chrome
  top_process_ram: 34.2%

[CRITICAL] SSH_BRUTE_FORCE — 47 failed SSH login attempts detected
  failed_attempts: 47
  unique_source_ips: 3
  sample_ips: 192.168.1.105, 10.0.0.22
```

```
sentinel explain 3

AI Analysis
Your system is experiencing significant memory pressure at 78.3% RAM usage,
primarily driven by the Chrome browser process consuming 34.2% of available
memory. This pattern is consistent with a memory leak or excessive tab usage.
Consider restarting Chrome or closing unused tabs. If the issue persists,
check for runaway background processes using: ps aux --sort=-%mem | head -10
```

---

## Requirements

- Python 3.10+
- Linux (Ubuntu, Debian, Fedora, Arch)
- Ollama running locally (llama3.2:3b recommended)
- sudo access for reading auth logs (SSH detection)

---

## Author

**Chioma Obiagboso** — Linux Systems Engineer · AI Tools Developer · RHCSA Certified

[Portfolio](https://debiey.github.io) · [GitHub](https://github.com/debiey) · [OmaAI](https://github.com/debiey/omaai) · [Mimir](https://github.com/debiey/mimir)

---

## License

MIT
