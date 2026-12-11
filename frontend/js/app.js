
const API_BASE = "http://127.0.0.1:5000/api";

// UTILITIES
function safeText(value) {
    return String(value ?? "").replace(/[&<>"']/g, character => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;",
        '"': "&quot;", "'": "&#039;"
    })[character]);
}

function setText(id, value) {
    const element = document.getElementById(id);
    if (element) element.textContent = value;
}

async function fetchAPI(endpoint, options = {}) {
    const response = await fetch(`${API_BASE}${endpoint}`, options);
    const data = await response.json();

    if (!response.ok) {
        throw new Error(data.error || data.message || "API request failed");
    }
    return data;
}

// DASHBOARD
async function fetchDashboard() {
    try {
        updateDashboard(await fetchAPI("/dashboard"));
    } catch (error) {
        console.error("Dashboard error:", error);
    }
}

function updateDashboard(data) {
    const network = data.network || data;

    setText("totalConnections", network.total_connections ?? network.connections?.length ?? 0);
    setText("uniqueIPs", network.unique_ips ?? network.unique_ip_count ?? 0);
    setText("uniquePorts", network.unique_ports ?? network.unique_port_count ?? 0);

    const risk = Number(network.risk_score ?? network.network_risk_score ?? 0);
    setText("riskScore", `${risk}%`);
    setText("riskLabel", risk >= 60 ? "High Risk" : risk >= 30 ? "Medium Risk" : "Low Risk");

    const ml = network.ml || network.ml_result || {};
    setText("mlStatus", ml.status || network.ml_status || "Analysis unavailable");

    const confidence = Number(ml.confidence ?? network.ml_confidence ?? 0);
    setText("mlConfidence", `${confidence}%`);

    const bar = document.getElementById("confidenceBar");
    if (bar) bar.style.width = `${Math.min(100, Math.max(0, confidence))}%`;

    setText("lastUpdated", `Updated: ${new Date().toLocaleTimeString()}`);
    updateAlerts(network.alerts || []);
    updateConnections(network.connections || []);
}

function updateAlerts(alerts) {
    setText("alertCount", alerts.length);
    const container = document.getElementById("alertsList");
    if (!container) return;

    if (!alerts.length) {
        container.innerHTML = '<div class="empty-state">No security alerts detected.</div>';
        return;
    }

    container.innerHTML = alerts.map(alert => {
        const message = typeof alert === "string"
            ? alert
            : alert.message || alert.description || JSON.stringify(alert);

        return `<div class="alert-item"><span class="alert-marker"></span><span>${safeText(message)}</span></div>`;
    }).join("");
}

function updateConnections(connections) {
    const table = document.getElementById("connectionsTable");
    if (!table) return;

    if (!connections.length) {
        table.innerHTML = '<tr><td colspan="6" class="empty-state">No network connections available.</td></tr>';
        setText("connectionFooter", "0 connections observed");
        return;
    }

    table.innerHTML = connections.map(c => `
        <tr>
            <td>${safeText(c.protocol || "TCP")}</td>
            <td>${safeText(c.local_ip || "Unknown")}</td>
            <td>${safeText(c.local_port ?? "-")}</td>
            <td>${safeText(c.remote_ip || "Unknown")}</td>
            <td>${safeText(c.remote_port ?? "-")}</td>
            <td>${safeText(c.status || "UNKNOWN")}</td>
        </tr>
    `).join("");

    setText("connectionFooter", `${connections.length} connections observed`);
}

// PROCESS MONITOR
async function refreshProcesses() {
    const table = document.getElementById("processTable");
    if (!table) return;

    setText("processStatus", "UPDATING");

    try {
        const data = await fetchAPI("/processes");
        const processes = data.processes || [];

        setText("processTotal", data.total_processes ?? processes.length);
        setText("processDisplayed", data.displayed_processes ?? processes.length);
        setText("processMode", data.monitoring_mode || "READ ONLY");
        setText("processStatus", "LIVE");

        if (!processes.length) {
            table.innerHTML = '<tr><td colspan="6" class="empty-state">No processes found.</td></tr>';
            return;
        }

        table.innerHTML = processes.map(p => {
            const risk = Number(p.risk_score ?? 0);
            const level = String(p.risk_level || p.level || "LOW").toUpperCase();

            return `
                <tr>
                    <td>${safeText(p.name || "Unknown")}</td>
                    <td>${safeText(p.pid ?? "-")}</td>
                    <td>${safeText(p.cpu_percent ?? 0)}%</td>
                    <td>${safeText(p.memory_mb ?? 0)}</td>
                    <td>${risk}%</td>
                    <td>${safeText(level)}</td>
                </tr>
            `;
        }).join("");

        setText("processFooter",
            `Showing ${processes.length} processes · Updated ${new Date().toLocaleTimeString()}`
        );

    } catch (error) {
        setText("processStatus", "OFFLINE");
        table.innerHTML = `<tr><td colspan="6" class="empty-state">Process API error: ${safeText(error.message)}</td></tr>`;
    }
}

// FILE ACTIVITY
async function fetchFileEvents() {
    try {
        updateFileActivity(await fetchAPI("/file-events"));
    } catch (error) {
        console.error("File activity error:", error);
    }
}

function updateFileActivity(data) {
    const events = data.events || [];
    setText("fileEventCount", events.length);

    const monitor = document.getElementById("fileMonitorStatus");
    if (monitor) {
        monitor.textContent = data.monitoring ? "● Monitoring Active" : "● Monitor Offline";
    }

    const container = document.getElementById("fileEventsList");
    if (!container) return;

    if (!events.length) {
        container.innerHTML = '<div class="empty-state">No file activity recorded in this session.</div>';
        return;
    }

    container.innerHTML = events.map(event => {
        const alerts = Array.isArray(event.alerts) ? event.alerts : [];

        return `
            <div class="file-event-item">
                <div class="file-event-top">
                    <div class="file-event-name"><strong>${safeText(event.file_name || "Unknown file")}</strong></div>
                    <span class="file-event-type">${safeText(event.event_type || "EVENT")}</span>
                </div>
                <div class="file-event-path">${safeText(event.file_path || "")}</div>
                <div class="file-event-details">${safeText(event.timestamp || event.time || "")}</div>
                ${alerts.length ? `<div class="file-event-alerts">${alerts.map(safeText).join(" · ")}</div>` : ""}
            </div>
        `;
    }).join("");

    updateLatestHybridRisk(events);
}

function updateLatestHybridRisk(events) {
    const latest = events.find(event =>
        event.hybrid_score !== undefined &&
        event.hybrid_score !== null &&
        event.event_type !== "DELETED"
    );

    if (!latest) return;

    const score = Number(latest.hybrid_score);
    if (!Number.isFinite(score)) return;

    setText("hybridRiskScore", `${score}%`);
    setText("hybridRiskLabel",
        score >= 85 ? "Critical Risk" :
        score >= 60 ? "High Risk" :
        score >= 30 ? "Medium Risk" : "Low Risk"
    );
}

// FILE SCANNER
async function scanFile() {
    const input = document.getElementById("filePath");
    const result = document.getElementById("scanResult");
    const button = document.getElementById("scanButton");

    if (!input || !result || !button) return;

    const filePath = input.value.trim();

    if (!filePath) {
        result.textContent = "Please enter a file path.";
        return;
    }

    button.disabled = true;
    button.textContent = "Scanning...";
    result.textContent = "Analyzing file. Please wait...";

    try {
        const data = await fetchAPI("/file-scan", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ path: filePath })
        });

        const malware = data.malware || {};
        const hybrid = data.hybrid || {};

        const reputation = typeof malware.reputation === "object"
            ? malware.reputation?.reputation || "UNKNOWN"
            : malware.reputation || "UNKNOWN";

        const alerts = [
            ...(Array.isArray(malware.alerts) ? malware.alerts : []),
            ...(Array.isArray(hybrid.alerts) ? hybrid.alerts : [])
        ];

        const hybridScore = hybrid.hybrid_score ?? hybrid.risk_score ?? "Unavailable";

        result.innerHTML = `
            <div class="scan-result-content">
                <h3>File Scan Results</h3>
                <p><strong>File:</strong> ${safeText(data.file || filePath)}</p>
                <p><strong>Malware Status:</strong> ${safeText(malware.status || "UNKNOWN")}</p>
                <p><strong>File Risk:</strong> ${safeText(malware.risk_score ?? 0)}%</p>
                <p><strong>SHA-256:</strong></p>
                <p class="hash-value">${safeText(malware.sha256 || "Unavailable")}</p>
                <p><strong>Hash Reputation:</strong> ${safeText(reputation)}</p>
                <p><strong>Hybrid Risk:</strong> ${safeText(hybridScore)}%</p>
                <p><strong>Overall Status:</strong> ${safeText(hybrid.status || "UNKNOWN")}</p>
                <p><strong>Alerts:</strong> ${alerts.length ? alerts.map(safeText).join(", ") : "None"}</p>
            </div>
        `;

        await fetchHashStats();

    } catch (error) {
        result.textContent = `Scan failed: ${error.message}`;
    } finally {
        button.disabled = false;
        button.textContent = "Scan File";
    }
}

// HASH INTELLIGENCE
async function fetchHashStats() {
    try {
        const data = await fetchAPI("/hash-stats");
        const stats = data.statistics || {};

        setText("hashTotal", stats.total_hashes ?? 0);
        setText("hashSafe", stats.safe_hashes ?? 0);
        setText("hashMalicious", stats.malicious_hashes ?? 0);
        setText("hashUnknown", stats.unknown_hashes ?? 0);
    } catch (error) {
        console.error("Hash statistics error:", error);
    }
}

async function lookupHash() {
    const input = document.getElementById("hashLookupInput");
    const result = document.getElementById("hashLookupResult");
    const button = document.getElementById("hashLookupButton");

    if (!input || !result || !button) return;

    const hash = input.value.trim().toLowerCase();

    if (!/^[a-f0-9]{64}$/.test(hash)) {
        result.textContent = "Enter a valid 64-character SHA-256 hash.";
        return;
    }

    button.disabled = true;
    button.textContent = "Looking up...";
    result.textContent = "Searching local hash database...";

    try {
        const data = await fetchAPI(`/hash-lookup?sha256=${encodeURIComponent(hash)}`);
        const record = data.result || {};

        if (!record.found) {
            result.innerHTML = `
                <div class="scan-result-content">
                    <h3>Hash Not Found</h3>
                    <p><strong>SHA-256:</strong></p>
                    <p class="hash-value">${safeText(hash)}</p>
                    <p>This hash does not exist in the local AEGIS database.</p>
                    <p><strong>Reputation:</strong> UNKNOWN</p>
                </div>`;
            return;
        }

        result.innerHTML = `
            <div class="scan-result-content">
                <h3>Hash Lookup Result</h3>
                <p><strong>Reputation:</strong> ${safeText(record.reputation || "UNKNOWN")}</p>
                <p><strong>SHA-256:</strong></p>
                <p class="hash-value">${safeText(record.sha256 || hash)}</p>
                <p><strong>File Name:</strong> ${safeText(record.file_name || "Unknown")}</p>
                <p><strong>File Size:</strong> ${safeText(record.file_size_bytes ?? "Unknown")} bytes</p>
                <p><strong>Source:</strong> ${safeText(record.source || "Unknown")}</p>
                <p><strong>Scan Count:</strong> ${safeText(record.scan_count ?? 0)}</p>
                <p><strong>First Seen:</strong> ${safeText(record.first_seen || "Unknown")}</p>
                <p><strong>Last Seen:</strong> ${safeText(record.last_seen || "Unknown")}</p>
                <p><strong>Notes:</strong> ${safeText(record.notes || "No notes")}</p>
            </div>`;
    } catch (error) {
        result.textContent = `Hash lookup failed: ${error.message}`;
    } finally {
        button.disabled = false;
        button.textContent = "Lookup Hash";
    }
}

// SIDEBAR NAVIGATION
function updateActiveNavigation() {
    const currentHash = window.location.hash || "#dashboard";

    document.querySelectorAll(".nav-link").forEach(link => {
        const active = link.getAttribute("href") === currentHash;
        link.classList.toggle("active", active);

        if (active) {
            link.setAttribute("aria-current", "page");
        } else {
            link.removeAttribute("aria-current");
        }
    });
}

function setupNavigation() {
    window.addEventListener("hashchange", updateActiveNavigation);
    updateActiveNavigation();
}

// REFRESH
async function refreshDashboard() {
    await Promise.all([
        fetchDashboard(),
        fetchFileEvents(),
        fetchHashStats(),
        refreshProcesses()
    ]);
}

document.addEventListener("DOMContentLoaded", () => {
    setupNavigation();
    refreshDashboard();

    setInterval(fetchDashboard, 3000);
    setInterval(fetchFileEvents, 3000);
    setInterval(fetchHashStats, 10000);
    setInterval(refreshProcesses, 5000);
});
