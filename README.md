# USB Guardian

**Proactive USB Security & Device Trust Prototype**

> **Inspect first. Trust second. Allow last.**

USB Guardian is an offline-first security prototype designed to inspect removable storage devices (such as USB flash drives and external drives) before they are treated as trusted in a local workflow. It calculates a **USB Guardian Trust Index** (0–100%), categorizes devices into **TRUSTED**, **REVIEW REQUIRED**, or **BLOCKED**, and logs scan history and security events locally in SQLite.

---

## Core Philosophy: Prevention Before the Accident

Traditional endpoint security tools provide broad protection across files, processes, and the operating system. USB Guardian focuses on one specific decision before a removable device is trusted:

`DEVICE -> INSPECT -> ASSESS -> TRUST / REVIEW / BLOCK`

* **Not a replacement for antivirus:** USB Guardian is a dedicated removable-storage trust layer, not a substitute for full endpoint security or antivirus software.
* **Offline-first local processing:** Runs locally without requiring cloud APIs, external CDNs, or an internet connection.
* **Safe inspection:** Designed to inspect metadata and indicators without automatically executing files or scripts.

---

## Key Features

* **Single-Page Security Dashboard:** Displays live protection status (`PROTECTION ACTIVE`), mode (`OFFLINE MODE`), summary statistics, device scanner, hardware gateway status, scan history, and security events.
* **Four Inspection States:**
  * **Idle / Waiting:** Prompts to connect or simulate a USB storage device.
  * **Scanning:** Steps through device, partition, file, executable, autorun, and metadata checks.
  * **Trusted (80–100%):** No suspicious indicators detected by the current inspection checks.
  * **Review Required (50–79%):** Unusual file patterns or unknown binaries flagged for manual review.
  * **Blocked (0–49%):** Suspicious indicators or unsafe autorun patterns trigger a block decision.
* **Hardware Security Gateways:** Displays status cards for **Arduino Uno** (USB Security Monitor) and **Seeeduino** (Security Gateway), clearly labeled with **SIMULATION MODE** until live serial/PySerial integration is wired up.
* **Local SQLite Persistence:** Stores scan history and security events in a local SQLite database.
* **About Page:** Explains the prevention-first approach, offline architecture, and how USB Guardian differs from endpoint antivirus.

---

## Prototype & Simulation Notice

* Parts of the current prototype—such as device detection, scan outcomes, and Arduino Uno / Seeeduino gateway signals—can run in **SIMULATION MODE** for demonstration purposes.
* A high Trust Index reflects the checks currently implemented in this prototype and is **not** a guarantee of complete security or guaranteed malware detection.

---

## Project Roadmap / Future Enhancements

* [ ] Replace simulated device detection and serial status with live OS/PySerial hardware communication.
* [ ] Expand static file, hash, partition, and autorun inspection rules.
* [ ] Add exportable local audit logs and configurable trust thresholds.

---

License
This project is licensed under the MIT License — see the LICENSE file for details.
