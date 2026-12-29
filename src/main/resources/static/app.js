(() => {
    const MAX_LOG_ROWS = 200;

    const el = {
        llmModelText: document.getElementById("llm-model-text"),
        sseDot: document.getElementById("sse-dot"),
        sseStatusText: document.getElementById("sse-status-text"),
        scenarioSelect: document.getElementById("scenario-select"),
        btnSimStart: document.getElementById("btn-sim-start"),
        btnSimStop: document.getElementById("btn-sim-stop"),
        simIndicator: document.getElementById("sim-indicator"),
        metricTotalLogs: document.getElementById("metric-total-logs"),
        metricDroppedLogs: document.getElementById("metric-dropped-logs"),
        metricAlerts: document.getElementById("metric-alerts"),
        metricIncidents: document.getElementById("metric-incidents"),
        metricBlocked: document.getElementById("metric-blocked"),
        metricAudits: document.getElementById("metric-audits"),
        logFeed: document.getElementById("log-feed"),
        logsEmpty: document.getElementById("logs-empty"),
        autoScrollToggle: document.getElementById("auto-scroll-toggle"),
        ingestForm: document.getElementById("ingest-form"),
        ingestIp: document.getElementById("ingest-ip"),
        ingestUser: document.getElementById("ingest-user"),
        ingestOutcome: document.getElementById("ingest-outcome"),
        incidentList: document.getElementById("incident-list"),
        incidentsEmpty: document.getElementById("incidents-empty"),
        incidentsCountLabel: document.getElementById("incidents-count-label"),
        blockForm: document.getElementById("block-form"),
        blockIpInput: document.getElementById("block-ip-input"),
        blockedList: document.getElementById("blocked-list"),
        allowlistList: document.getElementById("allowlist-list"),
        auditList: document.getElementById("audit-list"),
        chatHistory: document.getElementById("chat-history"),
        chatForm: document.getElementById("chat-form"),
        chatInput: document.getElementById("chat-input"),
        toastRegion: document.getElementById("toast-region")
    };

    const escapeHtml = (value) => String(value ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");

    const formatTime = (isoString) => {
        if (!isoString) return "--:--:--";
        const date = new Date(isoString);
        return Number.isNaN(date.getTime())
            ? "--:--:--"
            : date.toLocaleTimeString([], { hour12: false });
    };

    const showToast = (message, type = "info") => {
        const toast = document.createElement("div");
        toast.className = `toast ${type}`;
        toast.textContent = message;
        el.toastRegion.appendChild(toast);
        setTimeout(() => toast.remove(), 4000);
    };

    const statusBadgeClass = (status) => {
        switch ((status || "").toUpperCase()) {
            case "ALLOWED": return "badge-allowed";
            case "FAILED": return "badge-failed";
            case "DROPPED": return "badge-dropped";
            case "ALERTED": return "badge-alerted";
            default: return "badge-info";
        }
    };

    const severityBadgeClass = (severity) => {
        switch ((severity || "").toUpperCase()) {
            case "CRITICAL": return "badge-critical";
            case "HIGH": return "badge-high";
            default: return "badge-info";
        }
    };

    const updateStatus = (status) => {
        if (!status) return;
        el.llmModelText.textContent = `${status.provider} / ${status.modelName}`;
        el.metricTotalLogs.textContent = status.totalLogs ?? 0;
        el.metricDroppedLogs.textContent = status.droppedLogs ?? 0;
        el.metricAlerts.textContent = status.alertCount ?? 0;
        el.metricIncidents.textContent = status.incidentCount ?? 0;
        el.metricBlocked.textContent = status.blockedCount ?? 0;
        el.metricAudits.textContent = status.auditCount ?? 0;
        if (status.simulation) {
            updateSimulation(status.simulation);
        }
    };

    const updateSimulation = (sim) => {
        if (!sim) return;
        el.btnSimStart.disabled = Boolean(sim.running);
        el.btnSimStop.disabled = !sim.running;
        if (sim.running) {
            el.simIndicator.textContent = `${sim.scenario} (${sim.eventsEmitted})`;
            el.simIndicator.classList.add("running");
        } else {
            el.simIndicator.textContent = "idle";
            el.simIndicator.classList.remove("running");
        }
    };

    const appendLogRow = (entry) => {
        if (!entry) return;
        if (el.logsEmpty) {
            el.logsEmpty.remove();
            el.logsEmpty = null;
        }
        const row = document.createElement("div");
        row.className = "log-row";
        row.innerHTML = `
            <span class="log-time">${escapeHtml(formatTime(entry.timestamp))}</span>
            <span class="badge ${statusBadgeClass(entry.status)}">${escapeHtml(entry.status)}</span>
            <span class="log-ip">${escapeHtml(entry.ipAddress)}</span>
            <span class="log-action" title="${escapeHtml(entry.action)}">${escapeHtml(entry.action)}</span>
        `;
        el.logFeed.appendChild(row);
        while (el.logFeed.children.length > MAX_LOG_ROWS) {
            el.logFeed.firstElementChild.remove();
        }
        if (el.autoScrollToggle.checked) {
            el.logFeed.scrollTop = el.logFeed.scrollHeight;
        }
    };

    const createIncidentElement = (report) => {
        const card = document.createElement("article");
        card.className = "incident-item";
        const modeLabel = report.fallbackUsed ? "RULE-BASED FALLBACK" : "AI TRIAGE";
        const modeClass = report.fallbackUsed ? "badge-high" : "badge-info";

        card.innerHTML = `
            <div class="incident-top">
                <div class="incident-badges">
                    <span class="badge ${severityBadgeClass(report.severity)}">${escapeHtml(report.severity)}</span>
                    <span class="badge badge-info">${escapeHtml(report.attackType)}</span>
                    <span class="badge ${modeClass}">${modeLabel}</span>
                </div>
                <span class="log-time mono">${escapeHtml(formatTime(report.timestamp))}</span>
            </div>
            <p class="incident-summary">${escapeHtml(report.summary)}</p>
            <div class="incident-meta mono">
                <span>Source: ${escapeHtml(report.sourceIp)}</span>
                <span>Mitigation: ${escapeHtml(report.mitigationStatus)}</span>
            </div>
            <details class="incident-details">
                <summary>View forensic report</summary>
                <pre class="incident-raw">${escapeHtml(report.rawReport)}</pre>
            </details>
        `;
        return card;
    };

    const prependIncident = (report) => {
        if (!report) return;
        if (el.incidentsEmpty) {
            el.incidentsEmpty.remove();
            el.incidentsEmpty = null;
        }
        el.incidentList.prepend(createIncidentElement(report));
        el.incidentsCountLabel.textContent = `${el.incidentList.children.length} recorded`;
    };

    const renderIncidents = (list) => {
        el.incidentList.innerHTML = "";
        if (!list || list.length === 0) {
            const empty = document.createElement("div");
            empty.className = "empty-state";
            empty.id = "incidents-empty";
            empty.textContent = "No incidents triggered yet. Breaching detection thresholds will generate AI or rule-based fallback reports here.";
            el.incidentList.appendChild(empty);
            el.incidentsEmpty = empty;
            el.incidentsCountLabel.textContent = "0 recorded";
            return;
        }
        el.incidentsEmpty = null;
        list.forEach((report) => el.incidentList.appendChild(createIncidentElement(report)));
        el.incidentsCountLabel.textContent = `${list.length} recorded`;
    };

    const renderBlocks = (snapshot) => {
        const blocked = snapshot?.blockedIps || [];
        const allowlisted = snapshot?.allowlistedIps || [];

        el.blockedList.innerHTML = "";
        if (blocked.length === 0) {
            el.blockedList.innerHTML = `<li class="empty-inline">No IPs blocked.</li>`;
        } else {
            blocked.forEach((ip) => {
                const li = document.createElement("li");
                li.className = "ip-item";
                const span = document.createElement("span");
                span.textContent = ip;
                const btn = document.createElement("button");
                btn.type = "button";
                btn.className = "btn btn-secondary btn-sm";
                btn.textContent = "Unblock";
                btn.addEventListener("click", () => handleUnblock(ip));
                li.append(span, btn);
                el.blockedList.appendChild(li);
            });
        }

        el.allowlistList.innerHTML = "";
        if (allowlisted.length === 0) {
            el.allowlistList.innerHTML = `<li class="empty-inline">No allowlisted IPs configured.</li>`;
        } else {
            allowlisted.forEach((ip) => {
                const li = document.createElement("li");
                li.className = "ip-item";
                li.innerHTML = `<span>${escapeHtml(ip)}</span><span class="badge badge-allowed">Protected</span>`;
                el.allowlistList.appendChild(li);
            });
        }
    };

    const renderAuditLog = (entries) => {
        el.auditList.innerHTML = "";
        if (!entries || entries.length === 0) {
            el.auditList.innerHTML = `<div class="empty-state">No defense tool calls logged yet.</div>`;
            return;
        }
        entries.forEach((entry) => {
            const item = document.createElement("div");
            item.className = "audit-item";
            const outcomeClass = entry.outcome.startsWith("REJECTED") || entry.outcome.startsWith("DENIED")
                ? "badge-critical"
                : entry.outcome === "BLOCKED"
                    ? "badge-blocked"
                    : "badge-info";
            item.innerHTML = `
                <div class="audit-top">
                    <span class="mono"><strong>${escapeHtml(entry.toolName)}</strong>(${escapeHtml(entry.targetIp)})</span>
                    <span class="badge ${outcomeClass}">${escapeHtml(entry.outcome)}</span>
                </div>
                <div class="audit-details">${escapeHtml(formatTime(entry.timestamp))} — ${escapeHtml(entry.details)}</div>
            `;
            el.auditList.appendChild(item);
        });
    };

    const appendChatMessage = (role, text) => {
        const bubble = document.createElement("div");
        bubble.className = `chat-message ${role}`;
        bubble.innerHTML = `
            <span class="chat-role">${role === "user" ? "Analyst" : "SentinelAI"}</span>
            <p>${escapeHtml(text)}</p>
        `;
        el.chatHistory.appendChild(bubble);
        el.chatHistory.scrollTop = el.chatHistory.scrollHeight;
    };

    const fetchJson = async (url, options = {}) => {
        const res = await fetch(url, {
            headers: { "Content-Type": "application/json", ...(options.headers || {}) },
            ...options
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
            throw new Error(data.error || data.message || `Request failed (${res.status})`);
        }
        return data;
    };

    const handleUnblock = async (ip) => {
        try {
            const data = await fetchJson(`/api/blocks/${encodeURIComponent(ip)}`, { method: "DELETE" });
            showToast(data.message || `Unblocked ${ip}`, "success");
            renderBlocks(data);
        } catch (err) {
            showToast(err.message, "error");
        }
    };

    // Initial load
    const loadInitialState = async () => {
        try {
            const [status, logs, incidents, blocks, audit] = await Promise.all([
                fetchJson("/api/status"),
                fetchJson("/api/logs?limit=150"),
                fetchJson("/api/incidents"),
                fetchJson("/api/blocks"),
                fetchJson("/api/audit")
            ]);
            updateStatus(status);
            logs.forEach(appendLogRow);
            renderIncidents(incidents);
            renderBlocks(blocks);
            renderAuditLog(audit);
        } catch (err) {
            showToast(`Failed to load dashboard state: ${err.message}`, "error");
        }
    };

    // SSE real-time subscription
    const connectStream = () => {
        const source = new EventSource("/api/stream");

        source.onopen = () => {
            el.sseDot.className = "status-dot online";
            el.sseStatusText.textContent = "Live";
        };

        source.onerror = () => {
            el.sseDot.className = "status-dot offline";
            el.sseStatusText.textContent = "Reconnecting";
        };

        source.addEventListener("status", (e) => updateStatus(JSON.parse(e.data)));
        source.addEventListener("simulation", (e) => updateSimulation(JSON.parse(e.data)));
        source.addEventListener("log", (e) => appendLogRow(JSON.parse(e.data)));
        source.addEventListener("incident", (e) => {
            const report = JSON.parse(e.data);
            prependIncident(report);
            showToast(`Incident (${report.attackType}): ${report.sourceIp}`, "info");
        });
        source.addEventListener("blocks", (e) => renderBlocks(JSON.parse(e.data)));
        source.addEventListener("audit", (e) => renderAuditLog(JSON.parse(e.data)));
    };

    // Event bindings
    el.btnSimStart.addEventListener("click", async () => {
        try {
            const scenario = el.scenarioSelect.value;
            const sim = await fetchJson(`/api/simulate/start?scenario=${encodeURIComponent(scenario)}`, {
                method: "POST"
            });
            updateSimulation(sim);
            showToast(`Simulation started: ${scenario}`, "success");
        } catch (err) {
            showToast(err.message, "error");
        }
    });

    el.btnSimStop.addEventListener("click", async () => {
        try {
            const sim = await fetchJson("/api/simulate/stop", { method: "POST" });
            updateSimulation(sim);
            showToast("Simulation stopped", "info");
        } catch (err) {
            showToast(err.message, "error");
        }
    });

    el.ingestForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const ipAddress = el.ingestIp.value.trim();
        const username = el.ingestUser.value.trim() || "user";
        const success = el.ingestOutcome.value === "true";
        try {
            await fetchJson("/api/logs", {
                method: "POST",
                body: JSON.stringify({
                    ipAddress,
                    username,
                    success,
                    action: success ? `Successful login for ${username}` : `Failed password for ${username}`
                })
            });
        } catch (err) {
            showToast(err.message, "error");
        }
    });

    el.blockForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const ip = el.blockIpInput.value.trim();
        try {
            const data = await fetchJson(`/api/blocks/${encodeURIComponent(ip)}`, { method: "POST" });
            el.blockIpInput.value = "";
            renderBlocks(data);
            showToast(data.message || `Blocked ${ip}`, "success");
        } catch (err) {
            showToast(err.message, "error");
        }
    });

    el.chatForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const question = el.chatInput.value.trim();
        if (!question) return;
        appendChatMessage("user", question);
        el.chatInput.value = "";
        try {
            const data = await fetchJson("/api/chat", {
                method: "POST",
                body: JSON.stringify({ question })
            });
            appendChatMessage("assistant", data.answer);
        } catch (err) {
            appendChatMessage("assistant", `Error: ${err.message}`);
        }
    });

    // Tabs
    document.querySelectorAll(".tab").forEach((tab) => {
        tab.addEventListener("click", () => {
            document.querySelectorAll(".tab").forEach((t) => {
                t.classList.remove("active");
                t.setAttribute("aria-selected", "false");
            });
            document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
            tab.classList.add("active");
            tab.setAttribute("aria-selected", "true");
            document.getElementById(tab.getAttribute("aria-controls")).classList.add("active");
        });
    });

    loadInitialState().then(connectStream);
})();
