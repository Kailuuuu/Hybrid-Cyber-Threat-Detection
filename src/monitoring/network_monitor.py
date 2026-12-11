
import psutil
import time

from src.network.ml_network_detector import predict_network_threat


def get_network_connections():
    connections = []

    try:
        for conn in psutil.net_connections(kind="inet"):

            if conn.status == psutil.CONN_NONE:
                continue

            local_ip = conn.laddr.ip if conn.laddr else "Unknown"
            local_port = conn.laddr.port if conn.laddr else 0

            remote_ip = conn.raddr.ip if conn.raddr else "Unknown"
            remote_port = conn.raddr.port if conn.raddr else 0

            connections.append({
                "protocol": "TCP" if conn.type == 1 else "UDP",
                "local_ip": local_ip,
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "status": conn.status
            })

    except psutil.AccessDenied:
        print("Permission denied. Try running VS Code as Administrator.")

    return connections


def analyze_network_activity(connections):

    remote_ips = set()
    remote_ports = set()

    for conn in connections:
        if conn["remote_ip"] != "Unknown":
            remote_ips.add(conn["remote_ip"])
            remote_ports.add(conn["remote_port"])

    total_connections = len(connections)
    unique_ips = len(remote_ips)
    unique_ports = len(remote_ports)

    # Conservative live-monitoring rules
    risk_score = 0
    alerts = []

    if total_connections > 250:
        risk_score += 15
        alerts.append("Unusually high number of network connections")

    if unique_ports > 30:
        risk_score += 25
        alerts.append("Unusually high number of remote ports")

    if unique_ips > 100:
        risk_score += 20
        alerts.append("Connections to an unusually high number of remote IPs")

    # Historical failed attempts and threat-intelligence matches
    # are not yet collected by this live monitor.
    failed_attempts = 0
    flagged_ip = 0

    # Machine Learning prediction
    ml_result = predict_network_threat(
        total_connections=total_connections,
        failed_connections=failed_attempts,
        unique_ports=unique_ports,
        flagged_ip=flagged_ip
    )

    risk_score = min(risk_score, 100)

    if risk_score >= 50 or ml_result["prediction"] == 1:
        status = "SUSPICIOUS"
    else:
        status = "NORMAL"

    return {
        "status": status,
        "risk_score": risk_score,
        "total_connections": total_connections,
        "unique_ips": unique_ips,
        "unique_ports": unique_ports,
        "ml_result": ml_result,
        "alerts": alerts
    }


def monitor_network(interval=5):

    print("\n===================================")
    print(" REAL-TIME NETWORK THREAT MONITOR")
    print("===================================")
    print("Monitoring started.")
    print("Press Ctrl+C to stop.\n")

    try:
        while True:

            connections = get_network_connections()
            result = analyze_network_activity(connections)

            print("\nNETWORK DETECTION RESULT")
            print("------------------------")
            print("Network Status:", result["status"])
            print("Rule-Based Risk Score:", result["risk_score"])
            print("Total Connections:", result["total_connections"])
            print("Unique Remote IPs:", result["unique_ips"])
            print("Unique Remote Ports:", result["unique_ports"])
            print("ML Result:", result["ml_result"])
            print("Alerts:", result["alerts"])
            print("------------------------")

            time.sleep(interval)

    except KeyboardInterrupt:
        print("\nNetwork monitoring stopped.")


if __name__ == "__main__":
    monitor_network()
