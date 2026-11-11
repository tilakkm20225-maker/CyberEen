const API = "";

const $ = (id) => document.getElementById(id);

let chart = null;
let allEvents = [];
let allIncidents = [];
let mitreMappings = {};
let socket = null;
let reconnectTimer = null;
let refreshTimer = null;

// ==========================================
// HELPER FUNCTIONS
// ==========================================

function escapeHtml(value) {
    return String(value ?? "").replace(/[&<>"']/g, c => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[c]);
}

function badge(value) {
    const safe = String(value || "low").toLowerCase();
    const allowed = ["critical", "high", "medium", "low"];
    const severity = allowed.includes(safe) ? safe : "low";

    return `<span class="badge ${severity}">${severity}</span>`;
}

function fmt(value) {
    if (!value) return "—";

    const date = new Date(value);

    return isNaN(date.getTime())
        ? "—"
        : date.toLocaleString();
}

function getRuleId(event) {
    return event.rule_id ||
        event.detection_rule ||
        event.rule ||
        null;
}

function getMitreMapping(ruleId) {
    if (!ruleId) return null;
    return mitreMappings[ruleId] || null;
}

// ==========================================
// CONNECTION STATUS
// ==========================================

function updateConnectionStatus(connected) {
    const text = connected
        ? "Connected – receiving live events"
        : "Disconnected – reconnecting";

    $("connectionText").textContent = connected
        ? "LIVE CONNECTION"
        : "DISCONNECTED";

    $("connectionDetails").textContent = text;

    const badgeElement = $("connectionBadge");

    badgeElement.style.color = connected ? "#42d6c5" : "#ff8798";
    badgeElement.style.borderColor = connected ? "#24564f" : "#6c2938";
    badgeElement.style.background = connected ? "#102a2c" : "#351923";

}

// ==========================================
// DASHBOARD REFRESH
// ==========================================

async function refresh() {
    try {
        const [
            dashResponse,
            eventsResponse,
            incidentsResponse,
            severityResponse
        ] = await Promise.all([
            fetch(`${API}/api/dashboard`),
            fetch(`${API}/api/events?limit=100`),
            fetch(`${API}/api/incidents`),
            fetch(`${API}/api/dashboard/severity`)
        ]);

        // Redirect if the login session has expired
        const responses = [
            dashResponse,
            eventsResponse,
            incidentsResponse,
            severityResponse
        ];

        if (responses.some(response => response.status === 401)) {
            window.location.href = "/login";
            return;
        }

        if (!dashResponse.ok) {
            throw new Error("Dashboard API failed");
        }

        if (!eventsResponse.ok) {
            throw new Error("Events API failed");
        }

        if (!incidentsResponse.ok) {
            throw new Error("Incidents API failed");
        }

        if (!severityResponse.ok) {
            throw new Error("Severity API failed");
        }

        const dash = await dashResponse.json();
        const events = await eventsResponse.json();
        const incidents = await incidentsResponse.json();
        const severityData = await severityResponse.json();

        allEvents = Array.isArray(events) ? events : [];
        allIncidents = Array.isArray(incidents) ? incidents : [];

        // UPDATE METRICS
        $("totalEvents").textContent = dash.total_events ?? 0;
        $("detectedThreats").textContent = dash.detected_threats ?? 0;
        $("criticalEvents").textContent = dash.critical_events ?? 0;
        $("openIncidents").textContent = dash.open_incidents ?? 0;

        // UPDATE TABLES
        renderEvents();
        renderIncidents();
        updateChart(severityData);

    } catch (error) {
        console.error("Dashboard refresh error:", error);
    }
}


// ==========================================
// SECURITY EVENT TABLE
// ==========================================


function renderEvents() {
    const search = $("eventSearch").value.toLowerCase().trim();
    const severity = $("severityFilter").value;
    const detection = $("detectionFilter").value;

    // Identify real Windows Event ID 4798 records.
    function getAccountEnumerationDetails(event) {
        const message = String(event.message || "");

        if (!/\bEvent ID:\s*4798\b/i.test(message)) {
            return null;
        }

        const processMatch = message.match(
            /Caller Process:\s*(.*?)\.\s*Caller PID:/i
        );

        const pidMatch = message.match(
            /Caller PID:\s*([^\s.]+)/i
        );

        const targetMatch = message.match(
            /Target:\s*(.*?)\.\s*Caller Process:/i
        );

        if (!processMatch || !pidMatch || !targetMatch) {
            return null;
        }

        const timestamp = new Date(event.occurred_at).getTime();

        if (!Number.isFinite(timestamp)) {
            return null;
        }

        return {
            process: processMatch[1].trim().toLowerCase(),
            pid: pidMatch[1].trim().toLowerCase(),
            target: targetMatch[1].trim(),
            timestamp
        };
    }

    // Separate ordinary events from account enumeration events.
    const ordinaryEvents = [];
    const enumerationEvents = [];

    allEvents.forEach(event => {
        const details = getAccountEnumerationDetails(event);

        if (details) {
            enumerationEvents.push({ event, details });
        } else {
            ordinaryEvents.push({
                type: "single",
                events: [event],
                latest: event
            });
        }
    });

    // Group events by process + PID within a fixed 60-second window.
    const processGroups = new Map();

    enumerationEvents.forEach(item => {
        const key = `${item.details.process}|${item.details.pid}`;

        if (!processGroups.has(key)) {
            processGroups.set(key, []);
        }

        processGroups.get(key).push(item);
    });

    const displayRows = [...ordinaryEvents];

    processGroups.forEach(items => {
        items.sort(
            (a, b) => a.details.timestamp - b.details.timestamp
        );

        let currentGroup = [];

        function saveGroup() {
            if (!currentGroup.length) return;

            const events = currentGroup.map(item => item.event);

            if (events.length === 1) {
                displayRows.push({
                    type: "single",
                    events,
                    latest: events[0]
                });
            } else {
                const latest = [...events].sort(
                    (a, b) =>
                        new Date(b.occurred_at) -
                        new Date(a.occurred_at)
                )[0];

                displayRows.push({
                    type: "account_group",
                    events,
                    latest,
                    process: currentGroup[0].details.process,
                    pid: currentGroup[0].details.pid,
                    targets: [
                        ...new Set(
                            currentGroup.map(item =>
                                item.details.target.toLowerCase()
                            )
                        )
                    ]
                });
            }

            currentGroup = [];
        }

        items.forEach(item => {
            if (!currentGroup.length) {
                currentGroup.push(item);
                return;
            }

            const firstTimestamp = currentGroup[0].details.timestamp;

            if (
                item.details.timestamp - firstTimestamp <= 60000
            ) {
                currentGroup.push(item);
            } else {
                saveGroup();
                currentGroup.push(item);
            }
        });

        saveGroup();
    });

    // Display newest activity first.
    displayRows.sort(
        (a, b) =>
            new Date(b.latest.occurred_at) -
            new Date(a.latest.occurred_at)
    );

    // Apply filters without removing raw events from the database.
    const filteredRows = displayRows.filter(row => {
        const events = row.events;

        const detected = events.some(event =>
            Boolean(event.detected)
        );

        const rowSeverity = events.some(event =>
            String(event.severity || "low").toLowerCase() === "critical"
        )
            ? "critical"
            : events.some(event =>
                String(event.severity || "low").toLowerCase() === "high"
            )
                ? "high"
                : events.some(event =>
                    String(event.severity || "low").toLowerCase() === "medium"
                )
                    ? "medium"
                    : "low";

        const searchText = events.map(event => [
            event.event_type,
            event.source_ip,
            event.username,
            event.message,
            event.detection_reason,
            event.reason,
            getRuleId(event)
        ].join(" ")).join(" ").toLowerCase();

        const matchesSearch = searchText.includes(search);

        const matchesSeverity =
            severity === "all" || rowSeverity === severity;

        const matchesDetection =
            detection === "all" ||
            (detection === "detected" && detected) ||
            (detection === "normal" && !detected);

        return matchesSearch && matchesSeverity && matchesDetection;
    });

    if (!filteredRows.length) {
        $("eventsBody").innerHTML = `
            <tr>
                <td colspan="7" class="empty">
                    No matching security events found.
                </td>
            </tr>
        `;
        return;
    }

    $("eventsBody").innerHTML = filteredRows.map(row => {
        const event = row.latest;
        const events = row.events;

        const sourceIp = String(event.source_ip || "").trim();

const isWindowsEvent =
    /\[Channel:\s*(Security|System|Microsoft-Windows-PowerShell\/Operational)\]/i
        .test(String(event.message || ""));

const sourceIpDisplay =
    !sourceIp || /^(unknown|null|none|—)$/i.test(sourceIp)
        ? (isWindowsEvent ? "Local Host" : "—")
        : sourceIp;
        
        const correlatedIncident = row.type === "account_group"
    ? allIncidents.find(incident => {
        const title = String(incident.title || "").toLowerCase();
        const description = String(incident.description || "").toLowerCase();

        const process = row.process.replaceAll("/", "\\").toLowerCase();
        const incidentText = `${title} ${description}`
            .replaceAll("/", "\\");

        return (
            title.includes("account group enumeration") &&
            incidentText.includes(process) &&
            incidentText.includes(row.pid.toLowerCase())
        );
    })
    : null;

        const detected = events.some(item =>
            Boolean(item.detected)
        );

        const ruleId = getRuleId(event);

        const eventType = String(
            event.event_type || ""
        ).toLowerCase();

const mapping =
    mitreMappings[`${ruleId}:${eventType}`] ||
    (row.type === "account_group" && correlatedIncident
        ? getMitreMapping("ACCOUNT_ENUMERATION_BURST")
        : null) ||
    getMitreMapping(ruleId);

        const mitreId =
            mapping?.technique_id || "—";

        const severityValue = events.some(item =>
            String(item.severity || "").toLowerCase() === "critical"
        )
            ? "critical"
            : events.some(item =>
                String(item.severity || "").toLowerCase() === "high"
            )
                ? "high"
                : events.some(item =>
                    String(item.severity || "").toLowerCase() === "medium"
                )
                    ? "medium"
                    : "low";

        let eventLabel = escapeHtml(event.event_type || "Unknown");

        let detectionText = detected
            ? escapeHtml(
                event.detection_reason ||
                event.reason ||
                "Threat detected"
            )
            : "No rule match";

        if (row.type === "account_group") {
            eventLabel = `
                <strong>Account Enumeration Burst</strong>
                <br>
                <small>${row.targets.length} unique accounts · ${events.length} raw events</small>
                <br>
                <small>${escapeHtml(row.process)} · PID ${escapeHtml(row.pid)}</small>
            `;

            detectionText = detected
                ? "Account enumeration detection triggered"
                : "Account enumeration activity recorded";
        }

        const evidence = row.type === "account_group"
            ? `
                <details class="event-evidence">
                    <summary>View ${events.length} raw events</summary>
                    <div class="evidence-list">
                        ${events.map(raw => `
                            <div class="evidence-item">
                                <b>${escapeHtml(
                                    raw.message?.match(/Target:\s*(.*?)\.\s*Caller Process:/i)?.[1]
                                    || raw.username
                                    || "Unknown target"
                                )}</b>
                                <small>${escapeHtml(fmt(raw.occurred_at))}</small>
                                <p>${escapeHtml(raw.message || "No event message")}</p>
                            </div>
                        `).join("")}
                    </div>
                </details>
            `
            : `
                <details class="event-evidence">
                    <summary>View event details</summary>
                    <div class="evidence-list">
                        <p>${escapeHtml(event.message || "No event message")}</p>
                    </div>
                </details>
            `;

        return `
            <tr>
                <td>${escapeHtml(fmt(event.occurred_at))}</td>
                <td>
${eventLabel}
${correlatedIncident ? `
    <br>
    <small>
        Related Incident #${Number(correlatedIncident.id)}
        · ${escapeHtml(correlatedIncident.severity)}
        · ${escapeHtml(correlatedIncident.status)}
    </small>
` : ""}
${evidence}
                </td>
                <td>${escapeHtml(sourceIpDisplay)}</td>
                <td>${escapeHtml(event.outcome || "—")}</td>
                <td>${badge(severityValue)}</td>
                <td>${detectionText}</td>
                <td>
                    ${
                        mitreId !== "—"
                            ? `<span class="technique">${escapeHtml(mitreId)}</span>`
                            : "—"
                    }
                </td>
            </tr>
        `;
    }).join("");
}


// ==========================================
// INCIDENT MANAGEMENT
// ==========================================

function renderIncidents() {
    if (!allIncidents.length) {
        $("incidentsBody").innerHTML = `
            <tr>
                <td colspan="6" class="empty">
                    No incidents recorded.
                </td>
            </tr>
        `;
        return;
    }

    $("incidentsBody").innerHTML = allIncidents.map(incident => {
        const status =
            String(incident.status || "open").toLowerCase();

        let action = "";

        if (status === "open") {
            action = `
                <button
                    class="action-button investigate-button"
                    onclick="updateIncident(${Number(incident.id)}, 'investigating')"
                >
                    Investigate
                </button>
            `;
        } else if (status === "investigating") {
            action = `
                <button
                    class="action-button resolve-button"
                    onclick="updateIncident(${Number(incident.id)}, 'resolved')"
                >
                    Resolve
                </button>
            `;
        } else {
            action = `
                <span class="status-resolved">Completed</span>
            `;
        }

        return `
            <tr>
                <td>#${Number(incident.id)}</td>
                <td>${escapeHtml(incident.title)}</td>
                <td>${escapeHtml(incident.source_ip)}</td>
                <td>${badge(incident.severity)}</td>
                <td>
                    <span class="status-${escapeHtml(status)}">
                        ${escapeHtml(status)}
                    </span>
                </td>
                <td>${action}</td>
            </tr>
        `;
    }).join("");
}

// ==========================================
// UPDATE INCIDENT STATUS
// ==========================================

async function updateIncident(id, status) {
    if (!["investigating", "resolved"].includes(status)) {
        return;
    }

    const confirmed = confirm(
        `Are you sure you want to mark incident #${id} as ${status}?`
    );

    if (!confirmed) return;

    try {
        const response = await fetch(
            `${API}/api/incidents/${id}`,
            {
                method: "PATCH",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    status: status
                })
            }
        );

        if (!response.ok) {
            throw new Error(await response.text());
        }

        await refresh();

    } catch (error) {
        alert(`Could not update incident: ${error.message}`);
    }
}

// ==========================================
// SEVERITY CHART
// ==========================================

function updateChart(severityData) {
    const counts = [
        severityData.critical ?? 0,
        severityData.high ?? 0,
        severityData.medium ?? 0,
        severityData.low ?? 0
    ];

    const data = {
        labels: ["Critical", "High", "Medium", "Low"],
        datasets: [{
            data: counts,
            backgroundColor: [
                "#f06c83",
                "#f2b35f",
                "#d9cf69",
                "#42cbb9"
            ],
            borderWidth: 0
        }]
    };

    if (!window.Chart) {
        console.warn("Chart.js is unavailable");
        return;
    }

    if (chart) {
        chart.data = data;
        chart.update();
    } else {
        chart = new Chart($("severityChart"), {
            type: "doughnut",
            data: data,
            options: {
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: "right",
                        labels: {
                            color: "#aab8d0",
                            usePointStyle: true,
                            padding: 18
                        }
                    }
                },
                cutout: "70%"
            }
        });
    }
}

// ==========================================
// MITRE ATT&CK INTEGRATION
// ==========================================

function normalizeMitreMappings(data) {
    const mappings = {};
    let items = [];

    if (Array.isArray(data)) {
        items = data;
    } else if (data && Array.isArray(data.mappings)) {
        items = data.mappings;
    } else if (data && Array.isArray(data.techniques)) {
        items = data.techniques;
    } else {
        console.error("Unexpected MITRE API response:", data);
        return mappings;
    }

    items.forEach(item => {
        const ruleId = item.rule_id || item.detection_rule;

        if (!ruleId) return;

        const eventType =
            String(item.event_type || "").toLowerCase();

        if (eventType) {
            mappings[`${ruleId}:${eventType}`] = item;
        }

        if (!mappings[ruleId]) {
            mappings[ruleId] = item;
        }
    });

    return mappings;
}

// ==========================================
// LOAD MITRE DATA
// ==========================================

async function loadMitre() {
    try {
        const response = await fetch(`${API}/api/mitre`);

        if (!response.ok) {
            throw new Error("MITRE API unavailable");
        }

        const data = await response.json();

        mitreMappings = normalizeMitreMappings(data);

        renderMitre();
        renderEvents();

        $("mitreStatus").textContent = "Connected";

    } catch (error) {
        console.error("MITRE loading error:", error);

        $("mitreStatus").textContent = "Unavailable";

        $("mitreBody").innerHTML = `
            <tr>
                <td colspan="4" class="empty">
                    MITRE mapping could not be loaded. Check /api/mitre.
                </td>
            </tr>
        `;
    }
}

// ==========================================
// NORMALIZE MITRE REFERENCE URL
// ==========================================

function normalizeReference(value) {
    const text = String(value || "");

    const match = text.match(/\((https?:\/\/[^)]+)\)/);

    return match ? match[1] : text;
}

// ==========================================
// RENDER MITRE TABLE
// ==========================================

function renderMitre() {
    const entries = Object.entries(mitreMappings).filter(([key, item]) =>
        item.technique_id &&
        (
            key.includes(":") ||
            !Object.keys(mitreMappings).some(k =>
                k.startsWith(`${key}:`)
            )
        )
    );

    if (!entries.length) {
        $("mitreBody").innerHTML = `
            <tr>
                <td colspan="4" class="empty">
                    No MITRE mappings are currently available.
                </td>
            </tr>
        `;
        return;
    }

    $("mitreBody").innerHTML = entries.map(([key, item]) => {
        const techniqueId = item.technique_id || "—";
        const techniqueName = item.technique_name || "Unknown";
        const tactic = item.tactic || "—";

        const reference = normalizeReference(item.reference);

        const ruleLabel = item.event_type
            ? `${item.rule_id} (${item.event_type})`
            : item.rule_id;

        return `
            <tr>
                <td>
                    <span class="technique">
                        ${escapeHtml(techniqueId)}
                    </span>
                </td>

                <td>
                    ${
                        reference
                            ? `<a class="mitre-link"
                                 href="${escapeHtml(reference)}"
                                 target="_blank"
                                 rel="noopener noreferrer">
                                 ${escapeHtml(techniqueName)}
                               </a>`
                            : escapeHtml(techniqueName)
                    }
                </td>

                <td>${escapeHtml(tactic)}</td>
                <td>${escapeHtml(ruleLabel)}</td>
            </tr>
        `;
    }).join("");
}

// ==========================================
// SAMPLE SECURITY EVENT
// ==========================================

async function sendSample() {
    $("sampleButton").disabled = true;

    $("sampleMessage").textContent =
        "Sending sample security event...";

    try {
        const response = await fetch(`${API}/api/events`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                event_type: "login",
                source_ip: "203.0.113.42",
                username: "demo-user",
                message: "Demonstration failed login event",
                outcome: "failed"
            })
        });

        if (!response.ok) {
            throw new Error(await response.text());
        }

        const result = await response.json();

        $("sampleMessage").textContent = result.detected
            ? `Detection triggered: ${result.reason}`
            : "Sample event received. Send four more failed-login samples to reach the current five-attempt threshold.";

        await refresh();

    } catch (error) {
        $("sampleMessage").textContent =
            `Could not send event: ${error.message}`;
    } finally {
        $("sampleButton").disabled = false;
    }
}

// ==========================================
// WEBSOCKET LIVE MONITORING
// ==========================================

function connectSocket() {
    if (
        socket &&
        (
            socket.readyState === WebSocket.OPEN ||
            socket.readyState === WebSocket.CONNECTING
        )
    ) {
        return;
    }

    const scheme =
        location.protocol === "https:" ? "wss" : "ws";

    socket = new WebSocket(
        `${scheme}://${location.host}/ws/alerts`
    );

    socket.onopen = () => {
        console.log("CyberEen WebSocket connected");
        updateConnectionStatus(true);
    };

    socket.onmessage = (event) => {
        console.log(
            "New security event received:",
            event.data
        );

        if (refreshTimer) {
            clearTimeout(refreshTimer);
        }

        refreshTimer = setTimeout(() => {
            refresh();
        }, 300);
    };

    socket.onclose = () => {
        updateConnectionStatus(false);

        console.log(
            "WebSocket disconnected. Reconnecting..."
        );

        clearTimeout(reconnectTimer);

        reconnectTimer = setTimeout(() => {
            connectSocket();
        }, 3000);
    };

    socket.onerror = (error) => {
        console.error("WebSocket error:", error);
        socket.close();
    };
}

// ==========================================
// EVENT LISTENERS
// ==========================================

$("sampleButton").addEventListener("click", sendSample);

$("refreshButton").addEventListener("click", refresh);

$("eventSearch").addEventListener("input", renderEvents);

$("severityFilter").addEventListener("change", renderEvents);

$("detectionFilter").addEventListener("change", renderEvents);

// ==========================================
// INITIALIZE CYBEREEN
// ==========================================

async function initializeCyberEen() {
    console.log("Starting CyberEen SOC Dashboard...");

    await Promise.all([
        refresh(),
        loadMitre()
    ]);

    connectSocket();

    // Fallback refresh in case the WebSocket disconnects.
    setInterval(refresh, 15000);
}

initializeCyberEen();

// ==========================================================
// DASHBOARD LOGOUT
// ==========================================================

const logoutButton = document.getElementById("logoutButton");

if (logoutButton) {
    logoutButton.addEventListener("click", async () => {
        try {
            const response = await fetch("/api/auth/logout", {
                method: "POST"
            });

            if (response.ok) {
                window.location.href = "/login";
            } else {
                alert("Logout failed. Please try again.");
            }
        } catch (error) {
            console.error("Logout error:", error);
            alert("Unable to contact the server.");
        }
    });
}