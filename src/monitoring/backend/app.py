
from flask import Flask, jsonify, request
from flask_cors import CORS
from datetime import datetime
import threading
import time
import os

from src.monitoring.network_monitor import (
    get_network_connections,
    analyze_network_activity
)

from src.monitoring.file_monitor import FileMonitorService

from src.monitoring.process_monitor import (
    get_process_inventory
)

from src.malware.malware_detector import (
    detect_malware_indicators
)

from src.malware.hash_reputation import (
    initialize_database,
    get_hash_reputation,
    get_database_statistics
)

from src.detection.hybrid_detector import (
    analyze_hybrid_threat
)


app = Flask(__name__)
CORS(app)


# PROJECT DIRECTORY
PROJECT_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..")
)


# APPLICATION MONITORING DATA
monitor_data = {
    "network": {},
    "file_events": [],
    "last_updated": None,
    "file_monitor_running": False
}


lock = threading.Lock()


# -----------------------------------------
# FILE EVENT STORAGE
# -----------------------------------------

def record_file_event(event):
    """Save file monitoring events."""

    with lock:
        monitor_data["file_events"].insert(0, event)
        monitor_data["file_events"] = (
            monitor_data["file_events"][:100]
        )


# -----------------------------------------
# NETWORK MONITORING
# -----------------------------------------

def collect_network_data():

    while True:

        try:
            connections = get_network_connections()

            network_result = analyze_network_activity(
                connections
            )

            with lock:
                monitor_data["network"] = {
                    **network_result,
                    "connections": connections[:50]
                }

                monitor_data["last_updated"] = (
                    datetime.now().isoformat()
                )

        except Exception as error:
            print("Network monitoring error:", error)

        time.sleep(3)


# -----------------------------------------
# FILE MONITOR SERVICE
# -----------------------------------------

file_monitor = FileMonitorService(
    folder_path=PROJECT_ROOT,
    network_provider=get_network_connections,
    on_result=record_file_event
)


# -----------------------------------------
# HOME API
# -----------------------------------------

@app.route("/")
def home():

    return jsonify({
        "application": "AEGIS AI",
        "status": "running",
        "message": "Cyber Threat Detection API"
    })


# -----------------------------------------
# SYSTEM STATUS API
# -----------------------------------------

@app.route("/api/status")
def status():

    with lock:
        return jsonify({
            "status": "online",
            "last_updated": monitor_data["last_updated"],
            "file_monitor_running": (
                monitor_data["file_monitor_running"]
            )
        })


# -----------------------------------------
# NETWORK API
# -----------------------------------------

@app.route("/api/network")
def network():

    with lock:
        return jsonify(monitor_data["network"])


# -----------------------------------------
# DASHBOARD API
# -----------------------------------------

@app.route("/api/dashboard")
def dashboard():

    with lock:
        network_data = monitor_data["network"].copy()

    if not network_data:
        return jsonify({
            "status": "INITIALIZING",
            "risk_score": 0,
            "total_connections": 0,
            "unique_ips": 0,
            "unique_ports": 0,
            "alerts": []
        })

    return jsonify(network_data)


# -----------------------------------------
# FILE EVENTS API
# -----------------------------------------

@app.route("/api/file-events")
def file_events():

    with lock:
        return jsonify({
            "events": monitor_data["file_events"],
            "monitoring": (
                monitor_data["file_monitor_running"]
            ),
            "monitored_folder": PROJECT_ROOT
        })


# -----------------------------------------
# PROCESS MONITORING API
# -----------------------------------------

@app.route("/api/processes", methods=["GET"])
def processes():

    try:
        inventory = get_process_inventory(limit=150)

        return jsonify(inventory)

    except Exception as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500


# -----------------------------------------
# SINGLE PROCESS LOOKUP API
# -----------------------------------------

@app.route("/api/processes/<int:pid>", methods=["GET"])
def process_details(pid):

    import psutil

    try:
        process = psutil.Process(pid)

        with process.oneshot():

            details = {
                "pid": process.pid,
                "name": process.name(),
                "executable": process.exe(),
                "status": process.status(),
                "cpu_percent": process.cpu_percent(interval=None),
                "memory_mb": round(
                    process.memory_info().rss / (1024 * 1024),
                    2
                )
            }

        return jsonify({
            "status": "success",
            "process": details
        })

    except psutil.NoSuchProcess:
        return jsonify({
            "status": "error",
            "message": "Process no longer exists."
        }), 404

    except psutil.AccessDenied:
        return jsonify({
            "status": "error",
            "message": "Access denied for this process."
        }), 403

    except Exception as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500


# -----------------------------------------
# FILE SCANNER API
# -----------------------------------------

@app.route("/api/file-scan", methods=["POST"])
def file_scan():

    data = request.get_json(silent=True) or {}

    file_path = data.get("path", "")

    if not file_path or not os.path.isfile(file_path):
        return jsonify({
            "error": "Valid file path required"
        }), 400

    try:
        malware_result = detect_malware_indicators(
            file_path
        )

        if malware_result.get("status") == "ERROR":
            return jsonify({
                "error": "File analysis failed",
                "malware": malware_result
            }), 400

        with lock:
            network_result = (
                monitor_data["network"].copy()
            )

        if not network_result:
            network_result = {
                "risk_score": 0,
                "status": "NORMAL",
                "ml_result": {}
            }

        hybrid_result = analyze_hybrid_threat(
            network_result,
            malware_result
        )

        return jsonify({
            "file": os.path.basename(file_path),
            "malware": malware_result,
            "hybrid": hybrid_result
        })

    except Exception as error:
        return jsonify({
            "error": str(error)
        }), 500


# -----------------------------------------
# HASH REPUTATION STATISTICS API
# -----------------------------------------

@app.route("/api/hash-stats")
def hash_stats():

    try:
        initialize_database()

        statistics = get_database_statistics()

        return jsonify({
            "status": "success",
            "database": "AEGIS AI Hash Intelligence",
            "statistics": statistics
        })

    except Exception as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500


# -----------------------------------------
# HASH LOOKUP API
# -----------------------------------------

@app.route("/api/hash-lookup", methods=["GET"])
def hash_lookup():

    sha256 = request.args.get("sha256", "").strip()

    if not sha256:
        return jsonify({
            "status": "error",
            "message": "SHA-256 fingerprint is required."
        }), 400

    try:
        initialize_database()

        result = get_hash_reputation(sha256)

        return jsonify({
            "status": "success",
            "result": result
        })

    except ValueError as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 400

    except Exception as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500


# -----------------------------------------
# START APPLICATION
# -----------------------------------------

if __name__ == "__main__":

    initialize_database()

    print("Hash reputation database initialized.")

    monitor_thread = threading.Thread(
        target=collect_network_data,
        daemon=True
    )

    monitor_thread.start()

    try:
        file_monitor.start()

        with lock:
            monitor_data["file_monitor_running"] = True

    except Exception as error:
        print("File monitoring startup error:", error)

    print("================================")
    print("           AEGIS AI")
    print("================================")

    print("Network monitoring started.")
    print("File monitoring folder:", PROJECT_ROOT)
    print("Hash intelligence API started.")
    print("Process monitoring API started.")
    print("API: http://127.0.0.1:5000")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        use_reloader=False
    )
