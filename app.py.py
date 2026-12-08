from flask import Flask, render_template, jsonify
from database import init_db, get_scan_history, add_scan_record, get_security_events, get_dashboard_stats
from hardware import get_hardware_status
from scanner import run_usb_scan

app = Flask(__name__)

# Initialize SQLite database on startup
init_db()

@app.route("/")
def dashboard():
    return render_template("dashboard.html")

@app.route("/about")
def about():
    return render_template("about.html")

@app.route("/api/status")
def api_status():
    return jsonify({
        "status": "PROTECTION ACTIVE",
        "mode": "OFFLINE MODE",
        "philosophy": "Inspect first. Trust second. Allow last."
    })

@app.route("/api/scan", methods=["POST"])
def api_scan():
    scan_result = run_usb_scan()
    # Save to SQLite database history
    add_scan_record(
        scan_result["device_name"],
        scan_result["capacity"],
        scan_result["trust_score"],
        scan_result["status"],
        scan_result["reason"]
    )
    return jsonify(scan_result)

@app.route("/api/history")
def api_history():
    return jsonify(get_scan_history())

@app.route("/api/hardware")
def api_hardware():
    return jsonify(get_hardware_status())

@app.route("/api/events")
def api_events():
    return jsonify(get_security_events())

@app.route("/api/stats")
def api_stats():
    return jsonify(get_dashboard_stats())

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)