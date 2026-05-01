"""SentinelAI — Anomaly detectors"""

import psutil
import subprocess
import re
from pathlib import Path
from dataclasses import dataclass


@dataclass
class Incident:
    type_: str
    severity: str   # critical / warning / info
    summary: str
    details: dict


# ── Thresholds ──────────────────────────────────────────────
CPU_WARNING     = 75.0
CPU_CRITICAL    = 90.0
MEM_WARNING     = 75.0
MEM_CRITICAL    = 90.0
DISK_WARNING    = 75.0
DISK_CRITICAL   = 90.0
SSH_FAIL_LIMIT  = 5     # failed attempts in last 100 log lines


# ── CPU Spike ───────────────────────────────────────────────
def check_cpu() -> Incident | None:
    cpu = psutil.cpu_percent(interval=2)
    if cpu < CPU_WARNING:
        return None

    severity = "critical" if cpu >= CPU_CRITICAL else "warning"

    # Find top CPU process
    top = sorted(psutil.process_iter(['pid', 'name', 'cpu_percent']),
                 key=lambda p: p.info['cpu_percent'] or 0, reverse=True)
    top_proc = top[0].info if top else {}

    return Incident(
        type_="CPU_SPIKE",
        severity=severity,
        summary=f"CPU usage at {cpu:.1f}%",
        details={
            "cpu_percent": f"{cpu:.1f}%",
            "cores": psutil.cpu_count(),
            "top_process": top_proc.get("name", "unknown"),
            "top_process_pid": top_proc.get("pid", "unknown"),
            "top_process_cpu": f"{top_proc.get('cpu_percent', 0):.1f}%",
        }
    )


# ── Memory Leak / High RAM ───────────────────────────────────
def check_memory() -> Incident | None:
    mem = psutil.virtual_memory()
    if mem.percent < MEM_WARNING:
        return None

    severity = "critical" if mem.percent >= MEM_CRITICAL else "warning"

    top = sorted(psutil.process_iter(['pid', 'name', 'memory_percent']),
                 key=lambda p: p.info['memory_percent'] or 0, reverse=True)
    top_proc = top[0].info if top else {}

    return Incident(
        type_="MEMORY_HIGH",
        severity=severity,
        summary=f"RAM usage at {mem.percent:.1f}% ({mem.used / 1024**3:.1f}GB / {mem.total / 1024**3:.1f}GB)",
        details={
            "ram_percent": f"{mem.percent:.1f}%",
            "ram_used": f"{mem.used / 1024**3:.2f} GB",
            "ram_total": f"{mem.total / 1024**3:.2f} GB",
            "ram_available": f"{mem.available / 1024**3:.2f} GB",
            "top_process": top_proc.get("name", "unknown"),
            "top_process_pid": top_proc.get("pid", "unknown"),
            "top_process_ram": f"{top_proc.get('memory_percent', 0):.1f}%",
        }
    )


# ── Disk Full ────────────────────────────────────────────────
SKIP_FSTYPES = {"squashfs", "tmpfs", "devtmpfs", "overlay", "aufs"}
SKIP_MOUNT_PREFIXES = ("/snap/", "/proc/", "/sys/", "/dev/")

def check_disk() -> list[Incident]:
    incidents = []
    for part in psutil.disk_partitions():
        # Skip read-only and virtual filesystems
        if part.fstype in SKIP_FSTYPES:
            continue
        if any(part.mountpoint.startswith(p) for p in SKIP_MOUNT_PREFIXES):
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except PermissionError:
            continue
        if usage.percent < DISK_WARNING:
            continue

        severity = "critical" if usage.percent >= DISK_CRITICAL else "warning"
        incidents.append(Incident(
            type_="DISK_FULL",
            severity=severity,
            summary=f"Disk {part.mountpoint} at {usage.percent:.1f}% capacity",
            details={
                "mountpoint": part.mountpoint,
                "disk_percent": f"{usage.percent:.1f}%",
                "used": f"{usage.used / 1024**3:.1f} GB",
                "total": f"{usage.total / 1024**3:.1f} GB",
                "free": f"{usage.free / 1024**3:.1f} GB",
                "filesystem": part.fstype,
            }
        ))
    return incidents


# ── Failed Services ──────────────────────────────────────────
def check_services() -> list[Incident]:
    incidents = []
    try:
        result = subprocess.run(
            ["systemctl", "--failed", "--no-legend", "--plain"],
            capture_output=True, text=True, timeout=10
        )
        for line in result.stdout.strip().splitlines():
            parts = line.split()
            if not parts:
                continue
            service = parts[0]
            incidents.append(Incident(
                type_="SERVICE_FAILED",
                severity="critical",
                summary=f"Service '{service}' has failed",
                details={
                    "service": service,
                    "status": "failed",
                    "action": f"Run: sudo systemctl restart {service}",
                }
            ))
    except Exception:
        pass
    return incidents


# ── Suspicious SSH Logins ────────────────────────────────────
def check_ssh() -> Incident | None:
    log_paths = [
        Path("/var/log/auth.log"),
        Path("/var/log/secure"),
    ]

    for log_path in log_paths:
        if not log_path.exists():
            continue
        try:
            with open(log_path, "r", errors="ignore") as f:
                lines = f.readlines()[-200:]

            failed = [l for l in lines if "Failed password" in l or "Invalid user" in l]
            if len(failed) < SSH_FAIL_LIMIT:
                continue

            # Extract IPs
            ips = []
            for line in failed[-10:]:
                match = re.search(r'from (\d+\.\d+\.\d+\.\d+)', line)
                if match:
                    ips.append(match.group(1))

            unique_ips = list(set(ips))
            severity = "critical" if len(failed) >= 20 else "warning"

            return Incident(
                type_="SSH_BRUTE_FORCE",
                severity=severity,
                summary=f"{len(failed)} failed SSH login attempts detected",
                details={
                    "failed_attempts": len(failed),
                    "unique_source_ips": len(unique_ips),
                    "sample_ips": ", ".join(unique_ips[:5]) or "unknown",
                    "log_file": str(log_path),
                    "action": "Consider: fail2ban, ufw deny, or check /etc/ssh/sshd_config",
                }
            )
        except Exception:
            continue

    return None


# ── Run All Detectors ────────────────────────────────────────
def run_all() -> list[Incident]:
    incidents = []

    cpu = check_cpu()
    if cpu:
        incidents.append(cpu)

    mem = check_memory()
    if mem:
        incidents.append(mem)

    incidents.extend(check_disk())
    incidents.extend(check_services())

    ssh = check_ssh()
    if ssh:
        incidents.append(ssh)

    return incidents
