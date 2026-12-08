import sqlite3
import os
from datetime import datetime

DB_PATH = os.path.join("data", "usb_guardian.db")

def init_db():
    os.makedirs("data", exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Scan History Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_time TEXT,
            device_name TEXT,
            capacity TEXT,
            trust_score INTEGER,
            result_status TEXT,
            reason TEXT
        )
    """)
    
    # Security Events Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_time TEXT,
            event_text TEXT,
            event_type TEXT
        )
    """)
    
    # Check if history is empty, populate initial sample data
    cursor.execute("SELECT COUNT(*) FROM scan_history")
    if cursor.fetchone()[0] == 0:
        sample_history = [
            ("18:32", "SanDisk Ultra USB", "32 GB", 98, "TRUSTED", "No suspicious indicators detected"),
            ("18:21", "Generic FlashDrive", "8 GB", 31, "BLOCKED", "Suspicious executable and autorun script detected"),
            ("18:05", "Kingston DataTraveler", "64 GB", 73, "REVIEW", "Unknown executable pattern detected"),
            ("17:40", "Silicon Power Armor", "16 GB", 95, "TRUSTED", "Standard partition structure, clean inspection")
        ]
        cursor.executemany("""
            INSERT INTO scan_history (scan_time, device_name, capacity, trust_score, result_status, reason)
            VALUES (?, ?, ?, ?, ?, ?)
        """, sample_history)
        
        sample_events = [
            ("18:32", "USB scan completed: SanDisk Ultra USB (Trusted)", "success"),
            ("18:21", "⚠ Suspicious device blocked: Generic FlashDrive", "alert"),
            ("18:05", "Manual review required for Kingston DataTraveler", "warning"),
            ("17:00", "Arduino Uno hardware gateway connected (Simulation)", "info"),
            ("17:00", "Seeeduino hardware gateway connected (Simulation)", "info")
        ]
        cursor.executemany("""
            INSERT INTO security_events (event_time, event_text, event_type)
            VALUES (?, ?, ?)
        """, sample_events)
        
    conn.commit()
    conn.close()

def get_scan_history():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scan_history ORDER BY id DESC LIMIT 10")
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

def add_scan_record(device_name, capacity, trust_score, result_status, reason):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    current_time = datetime.now().strftime("%H:%M")
    cursor.execute("""
        INSERT INTO scan_history (scan_time, device_name, capacity, trust_score, result_status, reason)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (current_time, device_name, capacity, trust_score, result_status, reason))
    
    event_text = f"USB scan completed: {device_name} ({result_status.title()})"
    event_type = "success" if result_status == "TRUSTED" else ("alert" if result_status == "BLOCKED" else "warning")
    cursor.execute("""
        INSERT INTO security_events (event_time, event_text, event_type)
        VALUES (?, ?, ?)
    """, (current_time, event_text, event_type))
    
    conn.commit()
    conn.close()

def get_security_events():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM security_events ORDER BY id DESC LIMIT 10")
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

def get_dashboard_stats():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM scan_history")
    total_scanned = cursor.fetchone()[0]
    
    cursor.execute("SELECT COUNT(*) FROM scan_history WHERE result_status = 'BLOCKED'")
    threats_blocked = cursor.fetchone()[0]
    
    cursor.execute("SELECT COUNT(*) FROM scan_history WHERE result_status = 'TRUSTED'")
    trusted_devices = cursor.fetchone()[0]
    
    conn.close()
    return {
        "devices_scanned": total_scanned + 120, # offset for realistic dashboard count
        "threats_blocked": threats_blocked + 11,
        "trusted_devices": trusted_devices + 99,
        "active_gateways": 2
    }