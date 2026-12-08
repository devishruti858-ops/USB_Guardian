from flask import Flask, render_template_string
import time

app = Flask(__name__)

# HTML Template with Light Pastel Theme, Offline CSS, Dashboard, and About Section
HTML_PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>USB Guardian - Proactive Hardware Security</title>
    <style>
        :root {
            --bg-main: #f4f7f6;
            --panel-bg: #ffffff;
            --card-bg: #f8fafc;
            --text-main: #334155;
            --text-muted: #64748b;
            --border-color: #e2e8f0;
            --accent-blue: #3b82f6;
            --accent-green: #10b981;
            --accent-rose: #ef4444;
            --accent-amber: #f59e0b;
        }

        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
            font-family: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
        }

        body {
            background-color: var(--bg-main);
            color: var(--text-main);
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            justify-content: space-between;
            padding: 2rem 1.5rem;
        }

        header, main, footer {
            max-width: 1200px;
            width: 100%;
            margin: 0 auto;
        }

        header {
            margin-bottom: 2rem;
            border-bottom: 1px solid var(--border-color);
            padding-bottom: 1.5rem;
            display: flex;
            flex-direction: column;
            gap: 1rem;
        }

        @media(min-width: 768px) {
            header {
                flex-direction: row;
                justify-content: space-between;
                align-items: center;
            }
        }

        .header-title {
            display: flex;
            align-items: center;
            gap: 0.75rem;
        }

        .header-title h1 {
            font-size: 1.75rem;
            font-weight: 800;
            letter-spacing: 0.05em;
            color: #1e293b;
        }

        .badge {
            background-color: #eff6ff;
            color: #1d4ed8;
            font-size: 0.75rem;
            font-weight: 600;
            padding: 0.25rem 0.75rem;
            border-radius: 9999px;
            border: 1px solid #bfdbfe;
        }

        .subtitle {
            font-size: 0.875rem;
            color: var(--text-muted);
            margin-top: 0.25rem;
        }

        .nav-tabs {
            display: flex;
            gap: 0.5rem;
            margin-bottom: 1.5rem;
        }

        .tab-btn {
            padding: 0.5rem 1rem;
            font-size: 0.875rem;
            font-weight: 600;
            border-radius: 0.5rem;
            border: 1px solid var(--border-color);
            background: var(--panel-bg);
            color: var(--text-muted);
            cursor: pointer;
            transition: all 0.2s;
        }

        .tab-btn.active {
            background: #e2e8f0;
            color: #0f172a;
            border-color: #cbd5e1;
        }

        .controls {
            display: flex;
            gap: 0.5rem;
            flex-wrap: wrap;
        }

        .btn {
            padding: 0.5rem 0.875rem;
            font-size: 0.75rem;
            font-weight: 700;
            border-radius: 0.375rem;
            border: 1px solid transparent;
            cursor: pointer;
            transition: all 0.2s;
        }

        .btn-gray { background: #e2e8f0; color: #475569; border-color: #cbd5e1; }
        .btn-gray:hover { background: #cbd5e1; }
        
        .btn-safe { background: #d1fae5; color: #065f46; border-color: #a7f3d0; }
        .btn-safe:hover { background: #a7f3d0; }

        .btn-threat { background: #fee2e2; color: #991b1b; border-color: #fecaca; }
        .btn-threat:hover { background: #fecaca; }

        .grid-container {
            display: grid;
            grid-template-columns: 1fr;
            gap: 1.5rem;
            flex-grow: 1;
        }

        @media(min-width: 1024px) {
            .grid-container {
                grid-template-columns: 2fr 1fr;
            }
        }

        .panel {
            background-color: var(--panel-bg);
            border: 1px solid var(--border-color);
            border-radius: 1rem;
            padding: 1.5rem;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.05);
            display: flex;
            flex-direction: column;
            justify-content: space-between;
        }

        .panel-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1.5rem;
        }

        .panel-header h2 {
            font-size: 1.25rem;
            font-weight: 700;
            display: flex;
            align-items: center;
            gap: 0.5rem;
            color: #1e293b;
        }

        .status-badge {
            padding: 0.25rem 0.75rem;
            font-size: 0.75rem;
            font-weight: 700;
            text-transform: uppercase;
            border-radius: 9999px;
            background: #f1f5f9;
            color: var(--text-muted);
            border: 1px solid var(--border-color);
        }

        .visualizer-box {
            height: 16rem;
            border: 2px dashed var(--border-color);
            border-radius: 0.75rem;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            text-align: center;
            padding: 1.5rem;
            background-color: var(--card-bg);
            transition: all 0.3s ease;
        }

        .state-icon { font-size: 3rem; margin-bottom: 0.75rem; }
        .state-title { font-size: 1.125rem; font-weight: 700; color: #1e293b; }
        .state-desc { font-size: 0.875rem; color: var(--text-muted); margin-top: 0.5rem; max-width: 28rem; line-height: 1.4; }

        .trust-section {
            margin-top: 1.5rem;
            padding-top: 1rem;
            border-top: 1px solid var(--border-color);
            display: flex;
            flex-direction: column;
            gap: 0.75rem;
        }

        @media(min-width: 640px) {
            .trust-section {
                flex-direction: row;
                justify-content: space-between;
                align-items: center;
            }
        }

        .trust-score-label {
            font-size: 0.75rem;
            color: var(--text-muted);
            text-transform: uppercase;
            letter-spacing: 0.05em;
            display: block;
        }

        .trust-score-val {
            font-size: 1.5rem;
            font-weight: 900;
            color: var(--text-muted);
        }

        .progress-track {
            width: 100%;
            background-color: #e2e8f0;
            height: 0.75rem;
            border-radius: 9999px;
            overflow: hidden;
            border: 1px solid var(--border-color);
        }

        @media(min-width: 640px) {
            .progress-track { width: 50%; }
        }

        .progress-bar {
            height: 100%;
            width: 0%;
            background-color: #94a3b8;
            transition: width 0.5s ease;
        }

        .gateway-card {
            background-color: var(--card-bg);
            border: 1px solid var(--border-color);
            border-radius: 0.75rem;
            padding: 1rem;
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 0.75rem;
        }

        .gateway-info {
            display: flex;
            align-items: center;
            gap: 0.75rem;
        }

        .pulse-dot {
            width: 0.75rem;
            height: 0.75rem;
            border-radius: 50%;
            background-color: var(--accent-green);
            box-shadow: 0 0 0 rgba(16, 185, 129, 0.4);
            animation: pulse 2s infinite;
        }

        @keyframes pulse {
            0% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.4); }
            70% { box-shadow: 0 0 0 8px rgba(16, 185, 129, 0); }
            100% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0); }
        }

        .gateway-title { font-weight: 700; font-size: 0.875rem; color: #1e293b; }
        .gateway-port { font-size: 0.75rem; color: var(--text-muted); }
        
        .gateway-badge {
            font-size: 0.75rem;
            background-color: #d1fae5;
            color: #065f46;
            font-weight: 600;
            padding: 0.25rem 0.5rem;
            border-radius: 0.375rem;
            border: 1px solid #a7f3d0;
        }

        .info-box {
            margin-top: 1rem;
            background-color: #eff6ff;
            border: 1px solid #bfdbfe;
            border-radius: 0.75rem;
            padding: 1rem;
            font-size: 0.8125rem;
            color: #1e40af;
            line-height: 1.5;
        }

        .info-box strong { display: block; margin-bottom: 0.25rem; color: #1e3a8a; }

        /* About Section Styles */
        .about-section {
            display: none;
            flex-direction: column;
            gap: 1.5rem;
        }

        .about-card {
            background-color: var(--panel-bg);
            border: 1px solid var(--border-color);
            border-radius: 1rem;
            padding: 2rem;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.05);
        }

        .about-card h3 {
            font-size: 1.25rem;
            font-weight: 700;
            color: #1e293b;
            margin-bottom: 0.75rem;
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }

        .about-card p {
            font-size: 0.9375rem;
            color: var(--text-muted);
            line-height: 1.6;
            margin-bottom: 1rem;
        }

        .comparison-table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 1rem;
            font-size: 0.875rem;
        }

        .comparison-table th, .comparison-table td {
            border: 1px solid var(--border-color);
            padding: 0.75rem 1rem;
            text-align: left;
        }

        .comparison-table th {
            background-color: #f8fafc;
            color: #1e293b;
            font-weight: 700;
        }

        footer {
            text-align: center;
            font-size: 0.75rem;
            color: var(--text-muted);
            margin-top: 2rem;
            border-top: 1px solid var(--border-color);
            padding-top: 1rem;
        }
    </style>
</head>
<body>

    <!-- Header / Philosophy Banner -->
    <header>
        <div>
            <div class="header-title">
                <span style="font-size: 2rem;">🛡️</span>
                <h1>USB GUARDIAN</h1>
                <span class="badge">Hardware-Enforced Security</span>
            </div>
            <p class="subtitle">Prevention before the accident: Blocking threats *before* execution, not damage control after.</p>
        </div>
        
        <!-- Simulation Controls -->
        <div class="controls">
            <button onclick="setState('idle')" class="btn btn-gray">Reset Idle</button>
            <button onclick="simulateScan('safe')" class="btn btn-safe">Simulate Safe USB</button>
            <button onclick="simulateScan('threat')" class="btn btn-threat">Simulate Threat USB</button>
        </div>
    </header>

    <!-- Navigation Tabs -->
    <main>
        <div class="nav-tabs">
            <button id="tab-dash-btn" onclick="switchTab('dashboard')" class="tab-btn active">📊 Live Dashboard</button>
            <button id="tab-about-btn" onclick="switchTab('about')" class="tab-btn">📖 About & Anti-Virus Difference</button>
        </div>

        <!-- Dashboard View -->
        <div id="dashboard-view" class="grid-container">
            
            <!-- Left Column: Primary Scan Visualizer -->
            <section class="panel">
                <div>
                    <div class="panel-header">
                        <h2><span>⚡</span> Active Port Inspector</h2>
                        <span id="status-badge" class="status-badge">Waiting for Device</span>
                    </div>

                    <!-- Visualizer Display Area -->
                    <div id="visualizer-box" class="visualizer-box">
                        <div id="state-icon" class="state-icon">🔌</div>
                        <h3 id="state-title" class="state-title">No External Device Connected</h3>
                        <p id="state-desc" class="state-desc">Plug in a USB drive or flash storage to initiate proactive firmware & autorun signature verification.</p>
                    </div>
                </div>

                <!-- Trust Index Footer Panel -->
                <div class="trust-section">
                    <div>
                        <span class="trust-score-label">Trust & Safety Index</span>
                        <span id="trust-score" class="trust-score-val">---</span>
                    </div>
                    <div class="progress-track">
                        <div id="trust-bar" class="progress-bar"></div>
                    </div>
                </div>
            </section>

            <!-- Right Column: Connected Hardware Status Panel -->
            <aside class="panel">
                <div>
                    <h2 style="font-size: 1.25rem; font-weight: 700; margin-bottom: 1.5rem; display: flex; align-items: center; gap: 0.5rem; color: #1e293b;">
                        <span>🛡️</span> Security Gateways
                    </h2>
                    
                    <div>
                        <!-- Arduino Uno Card -->
                        <div class="gateway-card">
                            <div class="gateway-info">
                                <div class="pulse-dot"></div>
                                <div>
                                    <h4 class="gateway-title">Arduino Uno</h4>
                                    <p class="gateway-port">Port: /dev/ttyACM0</p>
                                </div>
                            </div>
                            <span class="gateway-badge">Active Gateway</span>
                        </div>

                        <!-- Seeeduino Board Card -->
                        <div class="gateway-card">
                            <div class="gateway-info">
                                <div class="pulse-dot"></div>
                                <div>
                                    <h4 class="gateway-title">Seeeduino Board</h4>
                                    <p class="gateway-port">Port: /dev/ttyUSB1</p>
                                </div>
                            </div>
                            <span class="gateway-badge">Active Gateway</span>
                        </div>
                    </div>
                </div>

                <!-- Philosophy Info Box -->
                <div class="info-box">
                    <strong>💡 Why Hardware-Level Prevention?</strong>
                    Traditional antiviruses scan software post-execution. USB Guardian intercepts low-level device enumeration parameters before OS drivers load.
                </div>
            </aside>
        </div>

        <!-- About & Anti-Virus Difference View -->
        <div id="about-view" class="about-section">
            <div class="about-card">
                <h3>🔍 Core Philosophy: Proactive vs. Reactive Security</h3>
                <p>
                    Most common security applications (such as traditional antivirus suites and endpoint detection software) operate on a <strong>reactive</strong> model. They wait for a USB drive to be fully mounted by the operating system, scan files on disk, or intercept files <em>after</em> they have attempted execution. By that time, malicious firmware or keystroke-injection payloads (like BadUSB / Rubber Ducky attacks) may have already compromised host memory or executed arbitrary shell commands.
                </p>
                <p>
                    <strong>USB Guardian</strong> changes this paradigm entirely by implementing a <strong>proactive hardware-software barrier</strong>. Acting through dedicated microcontroller gateways (Arduino Uno & Seeeduino), USB Guardian intercepts the initial hardware enumeration phase and analyzes descriptors, partition maps, and autorun signatures *before* the operating system's storage drivers ever load or mount the device.
                </p>

                <h3 style="margin-top: 1.5rem;">📊 Feature Comparison Matrix</h3>
                <table class="comparison-table">
                    <thead>
                        <tr>
                            <th>Security Feature</th>
                            <th>Traditional Antivirus</th>
                            <th>USB Guardian (Proactive)</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr>
                            <td><strong>Interception Timing</strong></td>
                            <td>Post-mount / Post-execution (Reactive)</td>
                            <td>Pre-enumeration / Hardware-level (Proactive)</td>
                        </tr>
                        <tr>
                            <td><strong>HID / Rubber Ducky Defense</strong></td>
                            <td>Often blind (treats device as standard keyboard)</td>
                            <td>Analyzes hardware descriptors & blocks unauthorized HID injection</td>
                        </tr>
                        <tr>
                            <td><strong>Autorun & Script Mitigation</strong></td>
                            <td>Scans files on disk after OS access</td>
                            <td>Blocks script triggers before OS drivers load</td>
                        </tr>
                        <tr>
                            <td><strong>Hardware Gateways</strong></td>
                            <td>Software-only agent running on OS kernel</td>
                            <td>Dedicated external microcontrollers (Arduino / Seeeduino)</td>
                        </tr>
                    </tbody>
                </table>
            </div>
        </div>
    </main>

    <!-- Footer -->
    <footer>
        USB Guardian Core Architecture &copy; 2026 &bull; Zero Trust Hardware Interception Layer (Offline Pastel Edition)
    </footer>

    <!-- Client Script for State Handlers and Tab Switching -->
    <script>
        function switchTab(tabName) {
            const dashView = document.getElementById('dashboard-view');
            const aboutView = document.getElementById('about-view');
            const dashBtn = document.getElementById('tab-dash-btn');
            const aboutBtn = document.getElementById('tab-about-btn');

            if (tabName === 'dashboard') {
                dashView.style.display = 'grid';
                aboutView.style.display = 'none';
                dashBtn.className = 'tab-btn active';
                aboutBtn.className = 'tab-btn';
            } else {
                dashView.style.display = 'none';
                aboutView.style.display = 'flex';
                dashBtn.className = 'tab-btn';
                aboutBtn.className = 'tab-btn active';
            }
        }

        function setState(state) {
            const badge = document.getElementById('status-badge');
            const box = document.getElementById('visualizer-box');
            const icon = document.getElementById('state-icon');
            const title = document.getElementById('state-title');
            const desc = document.getElementById('state-desc');
            const score = document.getElementById('trust-score');
            const bar = document.getElementById('trust-bar');

            if (state === 'idle') {
                badge.className = "status-badge";
                badge.innerText = "Waiting for Device";
                box.style.borderColor = "var(--border-color)";
                box.style.backgroundColor = "var(--card-bg)";
                icon.innerText = "🔌";
                title.innerText = "No External Device Connected";
                desc.innerText = "Plug in a USB drive or flash storage to initiate proactive firmware & autorun signature verification.";
                score.innerText = "---";
                score.style.color = "var(--text-muted)";
                bar.style.width = "0%";
                bar.style.backgroundColor = "#94a3b8";
            } else if (state === 'scanning') {
                badge.className = "status-badge";
                badge.style.backgroundColor = "#fef3c7";
                badge.style.color = "#b45309";
                badge.style.borderColor = "#fde68a";
                badge.innerText = "Scanning Active";
                box.style.borderColor = "#f59e0b";
                box.style.backgroundColor = "#fffbeb";
                icon.innerText = "🔍";
                title.innerText = "Inspecting Device Signatures...";
                desc.innerText = "Analyzing partition maps, autorun scripts, and microcontroller descriptors via hardware gateways.";
                score.innerText = "ANALYZING...";
                score.style.color = "#d97706";
                bar.style.width = "50%";
                bar.style.backgroundColor = "#f59e0b";
            } else if (state === 'safe') {
                badge.className = "status-badge";
                badge.style.backgroundColor = "#d1fae5";
                badge.style.color = "#065f46";
                badge.style.borderColor = "#a7f3d0";
                badge.innerText = "Safe / Trusted";
                box.style.borderColor = "#10b981";
                box.style.backgroundColor = "#ecfdf5";
                icon.innerText = "🛡️✨";
                title.innerText = "Device Verified & Trusted";
                desc.innerText = "Partition clean. No malicious firmware or hidden autorun scripts detected. Safe to mount.";
                score.innerText = "98.4% SAFE";
                score.style.color = "#059669";
                bar.style.width = "98.4%";
                bar.style.backgroundColor = "#10b981";
            } else if (state === 'threat') {
                badge.className = "status-badge";
                badge.style.backgroundColor = "#fee2e2";
                badge.style.color = "#991b1b";
                badge.style.borderColor = "#fecaca";
                badge.innerText = "Threat Blocked";
                box.style.borderColor = "#ef4444";
                box.style.backgroundColor = "#fef2f2";
                icon.innerText = "🚨";
                title.innerText = "Malicious Payload Blocked Proactively!";
                desc.innerText = "Rubber Ducky HID injection sequence detected on device enumeration. Blocked at the hardware barrier before execution.";
                score.innerText = "0.0% (BLOCKED)";
                score.style.color = "#dc2626";
                bar.style.width = "100%";
                bar.style.backgroundColor = "#ef4444";
            }
        }

        function simulateScan(type) {
            // Ensure user is on dashboard tab when simulating
            switchTab('dashboard');
            setState('scanning');
            setTimeout(() => {
                if (type === 'safe') {
                    setState('safe');
                } else {
                    setState('threat');
                }
            }, 1800);
        }
    </script>
</body>
</html>
"""

@app.route("/")
def home():
    return render_template_string(HTML_PAGE)

if __name__ == "__main__":
    print("Starting USB Guardian Web Application (Offline Pastel Edition)...")
    print("Access the interface locally at: http://127.0.0.1:5000")
    app.run(debug=True, port=5000)