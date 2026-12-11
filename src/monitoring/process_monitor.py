
import os
import tempfile
from datetime import datetime

import psutil


# Directories commonly used for temporary files.
TEMP_DIRECTORIES = [
    os.path.normcase(os.path.abspath(tempfile.gettempdir())),
    os.path.normcase(os.path.abspath("C:\\Windows\\Temp"))
]


def is_inside_directory(file_path, directory):
    """Check whether a path is inside a directory."""

    try:
        return os.path.commonpath([
            os.path.normcase(os.path.abspath(file_path)),
            directory
        ]) == directory
    except (ValueError, OSError):
        return False


def analyze_process(process):
    """Collect process information and apply basic risk indicators."""

    try:
        info = process.info

        name = info.get("name") or "Unknown"
        executable = info.get("exe")
        status = info.get("status") or "Unknown"

        cpu_usage = process.cpu_percent(interval=None)

        memory_info = info.get("memory_info")
        memory_mb = (
            round(memory_info.rss / (1024 * 1024), 2)
            if memory_info else 0
        )

        risk_score = 0
        alerts = []

        # Indicator 1: executable running from a temporary directory.
        if executable:
            for directory in TEMP_DIRECTORIES:
                if is_inside_directory(executable, directory):
                    risk_score += 40
                    alerts.append(
                        "Executable running from a temporary directory"
                    )
                    break

        # Indicator 2: executable path unavailable.
        else:
            alerts.append(
                "Executable path unavailable; further inspection needed"
            )

        risk_score = min(risk_score, 100)

        if risk_score >= 60:
            risk_level = "HIGH"
        elif risk_score >= 30:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        return {
            "pid": info.get("pid"),
            "name": name,
            "executable": executable or "Unavailable",
            "status": status,
            "cpu_percent": round(cpu_usage, 2),
            "memory_mb": memory_mb,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "alerts": alerts
        }

    except (
        psutil.NoSuchProcess,
        psutil.AccessDenied,
        psutil.ZombieProcess
    ):
        return None

    except Exception:
        return None


def get_process_inventory(limit=150):
    """Return a snapshot of currently running system processes."""

    processes = []
    total_processes = 0

    for process in psutil.process_iter([
        "pid",
        "name",
        "exe",
        "status",
        "memory_info"
    ]):

        total_processes += 1

        process_data = analyze_process(process)

        if process_data is not None:
            processes.append(process_data)

    # Show higher-risk processes first.
    processes.sort(
        key=lambda item: (
            item["risk_score"],
            item["cpu_percent"]
        ),
        reverse=True
    )

    return {
        "status": "success",
        "timestamp": datetime.now().astimezone().isoformat(),
        "total_processes": total_processes,
        "displayed_processes": min(len(processes), limit),
        "processes": processes[:limit],
        "monitoring_mode": "READ_ONLY",
        "note": (
            "Risk indicators are heuristic warnings, "
            "not confirmed malware detections."
        )
    }
