document.addEventListener("DOMContentLoaded", () => {
    const btnInsertUsb = document.getElementById("btn-insert-usb");
    const btnResetScan = document.getElementById("btn-reset-scan");
    
    const stateIdle = document.getElementById("state-idle");
    const stateScanning = document.getElementById("state-scanning");
    const stateResult = document.getElementById("state-result");
    
    const scanProgressBar = document.getElementById("scan-progress-bar");
    const scanPercentage = document.getElementById("scan-percentage");
    const scanningStatusText = document.getElementById("scanning-status-text");

    // Load initial history & stats & events
    loadDashboardData();

    if (btnInsertUsb) {
        btnInsertUsb.addEventListener("click", startScanWorkflow);
    }

    if (btnResetScan) {
        btnResetScan.addEventListener("click", resetScanner);
    }

    function startScanWorkflow() {
        stateIdle.style.display = "none";
        stateScanning.style.display = "flex";
        
        let progress = 0;
        const scanSteps = [
            "Inspecting device information...",
            "Checking partition structure...",
            "Inspecting file types & signatures...",
            "Analyzing executable headers...",
            "Checking autorun configuration...",
            "Calculating Trust / Safety Score..."
        ];

        let stepIndex = 0;
        const progressInterval = setInterval(() => {
            progress += 4;
            if (progress > 100) progress = 100;
            
            scanProgressBar.style.width = progress + "%";
            scanPercentage.textContent = progress + "%";

            if (progress % 20 === 0 && stepIndex < scanSteps.length) {
                scanningStatusText.textContent = scanSteps[stepIndex];
                stepIndex++;
            }

            if (progress === 100) {
                clearInterval(progressInterval);
                setTimeout(fetchAndDisplayResults, 400);
            }
        }, 50);
    }

    function fetchAndDisplayResults() {
        fetch("/api/scan", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            }
        })
        .then(response => response.json())
        .then(data => {
            stateScanning.style.display = "none";
            stateResult.style.display = "flex";

            // Populate Result UI
            const badge = document.getElementById("result-badge-container");
            const icon = document.getElementById("result-icon");
            const title = document.getElementById("result-title");

            badge.className = "result-badge-banner " + data.status.toLowerCase();
            
            if (data.status === "TRUSTED") {
                icon.textContent = "✓";
                title.textContent = "TRUSTED";
            } else if (data.status === "REVIEW") {
                icon.textContent = "⚠";
                title.textContent = "REVIEW REQUIRED";
            } else {
                icon.textContent = "⚠";
                title.textContent = "DEVICE BLOCKED";
            }

            document.getElementById("res-device-name").textContent = data.device_name;
            document.getElementById("res-device-cap").textContent = `${data.capacity} (${data.device_type})`;
            document.getElementById("res-trust-score").textContent = `${data.trust_score}%`;
            document.getElementById("res-reason-text").textContent = data.reason;

            document.getElementById("det-part").textContent = data.details.partition;
            document.getElementById("det-files").textContent = data.details.suspicious_files;
            document.getElementById("det-exec").textContent = data.details.executables;
            document.getElementById("det-autorun").textContent = data.details.autorun;
            document.getElementById("det-ind").textContent = data.details.indicators;

            // Refresh History, Stats & Events
            loadDashboardData();
        })
        .catch(err => {
            console.error("Scan error:", err);
            resetScanner();
        });
    }

    function resetScanner() {
        stateResult.style.display = "none";
        stateScanning.style.display = "none";
        stateIdle.style.display = "flex";
        scanProgressBar.style.width = "0%";
        scanPercentage.textContent = "0%";
    }

    function loadDashboardData() {
        // Fetch History
        fetch("/api/history")
            .then(res => res.json())
            .then(history => {
                const tbody = document.getElementById("history-table-body");
                if (!tbody) return;
                tbody.innerHTML = "";
                history.forEach(row => {
                    const tr = document.createElement("tr");
                    tr.innerHTML = `
                        <td>${row.scan_time}</td>
                        <td><strong>${row.device_name}</strong> (${row.capacity})</td>
                        <td><strong>${row.trust_score}%</strong></td>
                        <td><span style="font-weight:700; color: ${row.result_status === 'TRUSTED' ? '#059669' : (row.result_status === 'BLOCKED' ? '#DC2626' : '#D97706')}">${row.result_status}</span></td>
                        <td>${row.reason}</td>
                    `;
                    tbody.appendChild(tr);
                });
            });

        // Fetch Events
        fetch("/api/events")
            .then(res => res.json())
            .then(events => {
                const eventList = document.getElementById("event-list-body");
                if (!eventList) return;
                eventList.innerHTML = "";
                events.forEach(ev => {
                    const li = document.createElement("li");
                    let symbol = "✓";
                    if (ev.event_type === "alert") symbol = "⚠";
                    if (ev.event_type === "warning") symbol = "⚡";
                    if (ev.event_type === "info") symbol = "ℹ";
                    
                    li.innerHTML = `<span>${symbol}</span> <div><small style="color:#7B8498;">[${ev.event_time}]</small> ${ev.event_text}</div>`;
                    eventList.appendChild(li);
                });
            });

        // Fetch Stats
        fetch("/api/stats")
            .then(res => res.json())
            .then(stats => {
                const scannedEl = document.getElementById("stat-scanned");
                const blockedEl = document.getElementById("stat-blocked");
                const trustedEl = document.getElementById("stat-trusted");
                const gatewaysEl = document.getElementById("stat-gateways");

                if (scannedEl) scannedEl.textContent = stats.devices_scanned;
                if (blockedEl) blockedEl.textContent = stats.threats_blocked;
                if (trustedEl) trustedEl.textContent = stats.trusted_devices;
                if (gatewaysEl) gatewaysEl.textContent = `${stats.active_gateways} ACTIVE`;
            });
    }
});