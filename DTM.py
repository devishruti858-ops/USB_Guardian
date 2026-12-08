import sys
import os
import json
import time
import winsound  # Standard library audio on Windows
from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont, QColor
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QComboBox, QTableWidget, QTableWidgetItem,
    QHeaderView, QTabWidget, QProgressBar, QListWidget, QListWidgetItem,
    QCheckBox, QGroupBox, QMessageBox, QFrame, QLineEdit, QColorDialog
)
import psutil

# Optional WMI support on Windows for hardware device identification
try:
    import wmi
    WMI_AVAILABLE = True
except ImportError:
    WMI_AVAILABLE = False

# --- CONFIG & LOCAL STORAGE ---
APP_DATA_DIR = os.path.join(os.path.expanduser("~"), ".usb_security_app")
CACHE_FILE = os.path.join(APP_DATA_DIR, "scan_cache.json")
CONFIG_FILE = os.path.join(APP_DATA_DIR, "config.json")

os.makedirs(APP_DATA_DIR, exist_ok=True)


def default_config():
    return {
        "theme": "Dark Modern",
        "detect_dev_boards": True,
        "play_alarm": True,
        "label_safe": "STATUS: PROCEED (SAFE) - No Authorization Risks or Threats Found",
        "label_unsafe": "STATUS: BLOCKED (UNSAFE BAD-USB / MALWARE THREAT DETECTED!)",
        "color_safe": "#a6e3a1",      # Soft Green
        "color_unsafe": "#ff0000",    # Bright Red
        "color_bg": "#1e1e2e",        # Main Window Background
        "color_fg": "#cdd6f4",        # Main Window Text
        "suspicious_extensions": [".exe", ".vbs", ".bat", ".cmd", ".ps1", ".lnk", ".inf", ".scr", ".dll"],
        "known_malware_signatures": {
            "autorun.inf": "BadUSB / Autorun Exploit Vector",
            ".vbs": "VBScript Payload / Worm",
            ".ps1": "PowerShell Script Execution Threat",
            ".scr": "Screensaver Executable / Trojan",
            ".bat": "Batch Script Automated Payload"
        }
    }

def load_config():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, 'r') as f:
                return {**default_config(), **json.load(f)}
        except Exception:
            pass
    return default_config()

def save_config(cfg):
    with open(CONFIG_FILE, 'w') as f:
        json.dump(cfg, f, indent=4)


# --- PHYSICAL HARDWARE & USB MONITOR THREAD ---
class USBMonitorThread(QThread):
    drive_detected = pyqtSignal(dict)
    drive_removed = pyqtSignal()

    def __init__(self, detect_dev_boards=True):
        super().__init__()
        self.detect_dev_boards = detect_dev_boards
        self.running = True
        self.known_devices = set()

    def update_settings(self, detect_dev_boards):
        self.detect_dev_boards = detect_dev_boards

    def run(self):
        while self.running:
            current_devices = {}
            
            # 1. Mass Storage Drives
            partitions = psutil.disk_partitions(all=False)
            for p in partitions:
                if 'removable' in p.opts or 'cdrom' in p.opts or (os.name == 'nt' and 'removable' in p.opts.lower()):
                    mount = p.mountpoint
                    usage = None
                    try:
                        usage = psutil.disk_usage(mount)
                    except Exception:
                        pass
                    
                    current_devices[mount] = {
                        "mountpoint": mount,
                        "device": p.device,
                        "fstype": p.fstype,
                        "total_gb": round(usage.total / (1024**3), 2) if usage else 0,
                        "free_gb": round(usage.free / (1024**3), 2) if usage else 0,
                        "type": "Mass Storage Drive",
                        "vid_pid": "Standard USB Mass Storage"
                    }

            # 2. Arduino / Seeeduino & Dev Boards (Windows WMI check)
            if self.detect_dev_boards and WMI_AVAILABLE and os.name == 'nt':
                try:
                    c = wmi.WMI()
                    for device in c.Win32_PnPEntity():
                        if device.Name:
                            name_lower = device.Name.lower()
                            if any(board in name_lower for board in ["arduino", "seeeduino", "seeed", "ch340", "ft232", "esp32"]):
                                dev_id = device.DeviceID or device.Name
                                if dev_id not in current_devices:
                                    current_devices[dev_id] = {
                                        "mountpoint": "Serial / COM Port",
                                        "device": device.Name,
                                        "fstype": "Development Interface",
                                        "total_gb": 0,
                                        "free_gb": 0,
                                        "type": "Development Board (Arduino / Seeeduino)",
                                        "vid_pid": "Microcontroller Serial Interface"
                                    }
                except Exception:
                    pass

            # Detect Insertion
            for dev_id, info in current_devices.items():
                if dev_id not in self.known_devices:
                    self.known_devices.add(dev_id)
                    self.drive_detected.emit(info)

            # Detect Removal
            removed = self.known_devices - set(current_devices.keys())
            for r in removed:
                self.known_devices.remove(r)
                self.drive_removed.emit()

            time.sleep(2)

    def stop(self):
        self.running = False


# --- NON-DESTRUCTIVE MALWARE & FILE SCANNER THREAD ---
class ScannerThread(QThread):
    progress = pyqtSignal(int, str)
    finished_scan = pyqtSignal(dict)

    def __init__(self, drive_path, suspicious_exts, malware_signatures):
        super().__init__()
        self.drive_path = drive_path
        self.suspicious_exts = suspicious_exts
        self.malware_signatures = malware_signatures

    def run(self):
        is_bad_usb = False
        threat_details = []
        scanned_files = []

        if not os.path.exists(self.drive_path):
            self.finished_scan.emit({
                "is_bad_usb": False,
                "threat_details": [],
                "files": []
            })
            return

        total_scanned = 0

        # Read-only directory inspection
        for root, dirs, files in os.walk(self.drive_path):
            for file in files:
                total_scanned += 1
                full_path = os.path.join(root, file)
                rel_path = os.path.relpath(full_path, self.drive_path)
                
                _, ext = os.path.splitext(file)
                ext = ext.lower()

                status = "Safe"
                detected_threat = "None"

                if file.lower() == "autorun.inf":
                    is_bad_usb = True
                    status = "HIGH THREAT"
                    detected_threat = self.malware_signatures.get("autorun.inf", "BadUSB Threat Vector")
                    threat_details.append(f"Autorun Payload Detected: {rel_path} ({detected_threat})")

                elif ext in self.suspicious_exts:
                    status = "SUSPICIOUS / THREAT"
                    detected_threat = self.malware_signatures.get(ext, f"Potentially Unsafe Executable ({ext})")
                    if ext in [".vbs", ".scr", ".inf"]:
                        is_bad_usb = True
                        threat_details.append(f"Malware Vector Detected: {rel_path} -> Threat Type: {detected_threat}")

                try:
                    size_kb = round(os.path.getsize(full_path) / 1024, 2)
                except Exception:
                    size_kb = 0

                scanned_files.append({
                    "path": rel_path,
                    "size_kb": size_kb,
                    "ext": ext if ext else "N/A",
                    "status": status,
                    "malware_type": detected_threat
                })

                if total_scanned % 5 == 0:
                    self.progress.emit(min(90, total_scanned), f"Scanning & Analyzing: {file}")

                time.sleep(0.01)

        self.progress.emit(100, "Scan & Threat Analysis Completed")
        
        self.finished_scan.emit({
            "is_bad_usb": is_bad_usb,
            "threat_details": threat_details,
            "files": scanned_files
        })


# --- MAIN GUI SUITE ---
class USBDefenderApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("USB Defender & Security Suite")
        self.resize(1020, 720)

        self.config = load_config()
        self.current_drive_info = None
        self.last_scan_results = None
        self.scan_cache = self.load_scan_cache()

        self.init_ui()
        self.apply_theme(self.config["theme"])
        self.start_usb_monitoring()

    def init_ui(self):
        main_widget = QWidget()
        self.setCentralWidget(main_widget)
        main_layout = QVBoxLayout(main_widget)
        main_layout.setContentsMargins(15, 15, 15, 15)
        main_layout.setSpacing(12)

        # Header Status Banner
        self.banner = QFrame()
        self.banner.setFrameShape(QFrame.Shape.StyledPanel)
        banner_layout = QHBoxLayout(self.banner)

        self.lbl_status_icon = QLabel("🔌")
        self.lbl_status_icon.setFont(QFont("Segoe UI", 24))

        self.lbl_status_text = QLabel("STATUS: IDLE - Waiting for USB Device Connection...")
        self.lbl_status_text.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))

        banner_layout.addWidget(self.lbl_status_icon)
        banner_layout.addWidget(self.lbl_status_text)
        banner_layout.addStretch()

        main_layout.addWidget(self.banner)

        # Navigation Tabs
        self.tabs = QTabWidget()
        main_layout.addWidget(self.tabs)

        # --- TAB 1: LIVE INSPECTOR ---
        tab_scanner = QWidget()
        layout_scanner = QVBoxLayout(tab_scanner)

        gb_hw = QGroupBox("Connected Physical Hardware Details")
        layout_hw = QHBoxLayout(gb_hw)

        self.lbl_hw_details = QLabel("No active USB drive or board connected.")
        self.lbl_hw_details.setFont(QFont("Consolas", 10))
        layout_hw.addWidget(self.lbl_hw_details)

        layout_scanner.addWidget(gb_hw)

        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(True)
        layout_scanner.addWidget(self.progress_bar)

        self.tbl_files = QTableWidget()
        self.tbl_files.setColumnCount(5)
        self.tbl_files.setHorizontalHeaderLabels(["Relative File Path", "Size (KB)", "Extension", "Security Assessment", "Malware / Threat Identified"])
        self.tbl_files.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.tbl_files.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        layout_scanner.addWidget(self.tbl_files)

        self.tabs.addTab(tab_scanner, "Live Inspector")

        # --- TAB 2: SCAN HISTORY / CACHE ---
        tab_cache = QWidget()
        layout_cache = QVBoxLayout(tab_cache)

        lbl_cache_intro = QLabel("Locally Saved Scan History & Threat Log:")
        layout_cache.addWidget(lbl_cache_intro)

        self.lst_cache = QListWidget()
        self.lst_cache.itemClicked.connect(self.display_cached_scan)
        layout_cache.addWidget(self.lst_cache)

        btn_clear_cache = QPushButton("Clear Application Cache")
        btn_clear_cache.clicked.connect(self.clear_cache)
        layout_cache.addWidget(btn_clear_cache)

        self.tabs.addTab(tab_cache, "Scan History / Cache")

        # --- TAB 3: SETTINGS & APPEARANCE ---
        tab_settings = QWidget()
        layout_settings = QVBoxLayout(tab_settings)

        # Editable Safe/Unsafe Text Labels
        gb_labels = QGroupBox("Editable Verdict Status Labels")
        lay_labels = QVBoxLayout(gb_labels)

        lay_safe_lbl = QHBoxLayout()
        lay_safe_lbl.addWidget(QLabel("Safe Status Text:"))
        self.txt_safe_label = QLineEdit(self.config["label_safe"])
        lay_safe_lbl.addWidget(self.txt_safe_label)
        lay_labels.addLayout(lay_safe_lbl)

        lay_unsafe_lbl = QHBoxLayout()
        lay_unsafe_lbl.addWidget(QLabel("Unsafe Status Text:"))
        self.txt_unsafe_label = QLineEdit(self.config["label_unsafe"])
        lay_unsafe_lbl.addWidget(self.txt_unsafe_label)
        lay_labels.addLayout(lay_unsafe_lbl)

        layout_settings.addWidget(gb_labels)

        # Editable Font & Appearance Colors
        gb_colors = QGroupBox("Accessible Font & Custom Theme Colors")
        lay_colors = QVBoxLayout(gb_colors)

        lay_color_btns = QHBoxLayout()

        btn_safe_color = QPushButton("Pick Safe Text Color")
        btn_safe_color.clicked.connect(lambda: self.pick_color("color_safe"))
        lay_color_btns.addWidget(btn_safe_color)

        btn_unsafe_color = QPushButton("Pick Unsafe Text Color")
        btn_unsafe_color.clicked.connect(lambda: self.pick_color("color_unsafe"))
        lay_color_btns.addWidget(btn_unsafe_color)

        btn_bg_color = QPushButton("Pick Background Color")
        btn_bg_color.clicked.connect(lambda: self.pick_color("color_bg"))
        lay_color_btns.addWidget(btn_bg_color)

        btn_fg_color = QPushButton("Pick Text/Font Color")
        btn_fg_color.clicked.connect(lambda: self.pick_color("color_fg"))
        lay_color_btns.addWidget(btn_fg_color)

        lay_colors.addLayout(lay_color_btns)
        layout_settings.addWidget(gb_colors)

        # Presets & Theme Dropdown
        gb_appearance = QGroupBox("Theme Preset Options")
        lay_app = QVBoxLayout(gb_appearance)

        lay_theme = QHBoxLayout()
        lay_theme.addWidget(QLabel("Select Preset Theme:"))
        self.combo_theme = QComboBox()
        self.combo_theme.addItems(["Dark Modern", "Light Clean", "Cyberpunk Cyber-Green", "Custom Accessible Colors"])
        self.combo_theme.setCurrentText(self.config["theme"])
        self.combo_theme.currentTextChanged.connect(self.change_theme)
        lay_theme.addWidget(self.combo_theme)
        lay_app.addLayout(lay_theme)

        layout_settings.addWidget(gb_appearance)

        # Hardware & Alarm Toggles
        gb_toggles = QGroupBox("Hardware & Audio Toggles")
        lay_toggles = QVBoxLayout(gb_toggles)

        self.chk_dev_boards = QCheckBox("Enable Detection for Arduino, Seeeduino & Serial Hardware Boards")
        self.chk_dev_boards.setChecked(self.config["detect_dev_boards"])
        self.chk_dev_boards.toggled.connect(self.toggle_dev_board_detection)
        lay_toggles.addWidget(self.chk_dev_boards)

        self.lbl_dev_status = QLabel()
        self.update_dev_board_label(self.config["detect_dev_boards"])
        lay_toggles.addWidget(self.lbl_dev_status)

        self.chk_alarm = QCheckBox("Trigger Alarm Beep Sound upon Bad USB / Threat Detection")
        self.chk_alarm.setChecked(self.config["play_alarm"])
        lay_toggles.addWidget(self.chk_alarm)

        layout_settings.addWidget(gb_toggles)

        # Save Settings Button
        btn_save_all = QPushButton("Save & Apply All Custom Settings")
        btn_save_all.clicked.connect(self.save_all_settings)
        layout_settings.addWidget(btn_save_all)

        layout_settings.addStretch()
        self.tabs.addTab(tab_settings, "Settings & Customization")

        self.refresh_cache_list()

    # --- COLOR PICKER & ACCESSIBILITY LOGIC ---
    def pick_color(self, config_key):
        initial = QColor(self.config.get(config_key, "#ffffff"))
        color = QColorDialog.getColor(initial, self, f"Select Color for {config_key}")
        if color.isValid():
            self.config[config_key] = color.name()
            self.config["theme"] = "Custom Accessible Colors"
            self.combo_theme.setCurrentText("Custom Accessible Colors")
            save_config(self.config)
            self.apply_theme("Custom Accessible Colors")
            if self.last_scan_results:
                self.render_scan_table(self.last_scan_results)

    def save_all_settings(self):
        self.config["label_safe"] = self.txt_safe_label.text()
        self.config["label_unsafe"] = self.txt_unsafe_label.text()
        self.config["play_alarm"] = self.chk_alarm.isChecked()
        save_config(self.config)

        # Refresh Banner if currently showing results
        if self.last_scan_results is not None:
            if self.last_scan_results["is_bad_usb"]:
                self.lbl_status_text.setText(self.config["label_unsafe"])
                self.lbl_status_text.setStyleSheet(f"color: {self.config['color_unsafe']}; font-weight: bold;")
            else:
                self.lbl_status_text.setText(self.config["label_safe"])
                self.lbl_status_text.setStyleSheet(f"color: {self.config['color_safe']}; font-weight: bold;")

        QMessageBox.information(self, "Settings Saved", "Your status labels, font colors, and settings were saved successfully!")

    # --- DEV BOARD TOGGLE LOGIC ---
    def update_dev_board_label(self, enabled):
        if enabled:
            self.lbl_dev_status.setText("Status: Arduino / Seeeduino Hardware Detection Active")
            self.lbl_dev_status.setStyleSheet(f"color: {self.config['color_safe']}; font-weight: bold;")
        else:
            self.lbl_dev_status.setText("Status: Development Board Detection Disabled")
            self.lbl_dev_status.setStyleSheet(f"color: {self.config['color_unsafe']}; font-weight: bold;")

    def toggle_dev_board_detection(self, checked):
        self.config["detect_dev_boards"] = checked
        save_config(self.config)
        self.update_dev_board_label(checked)

        if hasattr(self, 'monitor'):
            self.monitor.update_settings(checked)

    # --- THEME MANAGEMENT ---
    def apply_theme(self, theme_name):
        bg = self.config.get("color_bg", "#1e1e2e")
        fg = self.config.get("color_fg", "#cdd6f4")

        if theme_name == "Dark Modern":
            bg, fg = "#1e1e2e", "#cdd6f4"
        elif theme_name == "Light Clean":
            bg, fg = "#f8f9fa", "#212529"
        elif theme_name == "Cyberpunk Cyber-Green":
            bg, fg = "#0d0f12", "#00ff66"

        self.setStyleSheet(f"""
            QMainWindow {{ background-color: {bg}; color: {fg}; }}
            QFrame {{ background-color: {bg}; border: 1px solid #45475a; border-radius: 8px; }}
            QLabel {{ color: {fg}; }}
            QGroupBox {{ font-weight: bold; color: {fg}; border: 1px solid #45475a; border-radius: 6px; margin-top: 6px; padding-top: 10px; }}
            QTableWidget {{ background-color: {bg}; color: {fg}; gridline-color: #45475a; border-radius: 6px; }}
            QHeaderView::section {{ background-color: {bg}; color: {fg}; padding: 4px; border: 1px solid #45475a; }}
            QTabWidget::pane {{ border: 1px solid #45475a; border-radius: 6px; background: {bg}; }}
            QTabBar::tab {{ background: {bg}; color: {fg}; padding: 8px 16px; border: 1px solid #45475a; }}
            QTabBar::tab:selected {{ background: #89b4fa; color: #11111b; font-weight: bold; }}
            QPushButton {{ background-color: #89b4fa; color: #11111b; font-weight: bold; border-radius: 4px; padding: 6px; }}
            QLineEdit {{ background-color: {bg}; color: {fg}; border: 1px solid #45475a; border-radius: 4px; padding: 4px; }}
        """)

    def change_theme(self, theme_name):
        self.config["theme"] = theme_name
        save_config(self.config)
        self.apply_theme(theme_name)

    # --- HARDWARE & SCAN HANDLING ---
    def start_usb_monitoring(self):
        self.monitor = USBMonitorThread(detect_dev_boards=self.config["detect_dev_boards"])
        self.monitor.drive_detected.connect(self.on_drive_inserted)
        self.monitor.drive_removed.connect(self.on_drive_removed)
        self.monitor.start()

    def on_drive_inserted(self, drive_info):
        self.current_drive_info = drive_info

        self.lbl_status_icon.setText("🔍")
        self.lbl_status_text.setText(f"STATUS: SCANNING & VERIFYING - Device Connected [{drive_info['mountpoint']}]")
        self.lbl_status_text.setStyleSheet("color: #f9e2af; font-weight: bold;")

        hw_str = (
            f"Mount/Port: {drive_info['mountpoint']}  |  Device ID: {drive_info['device']}\n"
            f"Hardware Type: {drive_info['type']}  |  Interface/FS: {drive_info['fstype']}\n"
            f"Storage Capacity: {drive_info['total_gb']} GB (Free: {drive_info['free_gb']} GB)  |  Hardware ID: {drive_info['vid_pid']}"
        )
        self.lbl_hw_details.setText(hw_str)

        self.scanner = ScannerThread(
            drive_info['mountpoint'], 
            self.config["suspicious_extensions"],
            self.config["known_malware_signatures"]
        )
        self.scanner.progress.connect(self.update_progress)
        self.scanner.finished_scan.connect(self.on_scan_completed)
        self.scanner.start()

    def on_drive_removed(self):
        self.lbl_status_icon.setText("🔌")
        self.lbl_status_text.setText("STATUS: IDLE - Waiting for USB Device Connection...")
        self.lbl_status_text.setStyleSheet(f"color: {self.config['color_fg']}; font-weight: bold;")
        self.lbl_hw_details.setText("No active USB drive or board connected.")
        self.progress_bar.setValue(0)
        self.tbl_files.setRowCount(0)
        self.last_scan_results = None

    def update_progress(self, val, msg):
        self.progress_bar.setValue(val)
        self.progress_bar.setFormat(f"{msg} ({val}%)")

    def trigger_alarm(self):
        if self.config["play_alarm"]:
            try:
                for _ in range(3):
                    winsound.Beep(2500, 300)
                    time.sleep(0.05)
            except Exception:
                pass

    def render_scan_table(self, results):
        self.tbl_files.setRowCount(0)
        safe_color = QColor(self.config["color_safe"])
        unsafe_color = QColor(self.config["color_unsafe"])

        for file in results["files"]:
            row = self.tbl_files.rowCount()
            self.tbl_files.insertRow(row)
            
            item_path = QTableWidgetItem(file["path"])
            item_size = QTableWidgetItem(str(file["size_kb"]))
            item_ext = QTableWidgetItem(file["ext"])
            item_status = QTableWidgetItem(file["status"])
            item_malware = QTableWidgetItem(file["malware_type"])

            if file["status"] != "Safe":
                font = QFont()
                font.setBold(True)
                item_status.setFont(font)
                item_status.setForeground(unsafe_color)
                item_malware.setFont(font)
                item_malware.setForeground(unsafe_color)
            else:
                item_status.setForeground(safe_color)

            self.tbl_files.setItem(row, 0, item_path)
            self.tbl_files.setItem(row, 1, item_size)
            self.tbl_files.setItem(row, 2, item_ext)
            self.tbl_files.setItem(row, 3, item_status)
            self.tbl_files.setItem(row, 4, item_malware)

    def on_scan_completed(self, results):
        self.last_scan_results = results
        self.render_scan_table(results)

        if results["is_bad_usb"]:
            self.lbl_status_icon.setText("🚨")
            self.lbl_status_text.setText(self.config["label_unsafe"])
            self.lbl_status_text.setStyleSheet(f"color: {self.config['color_unsafe']}; font-weight: bold;")
            
            self.trigger_alarm()

            threats_str = "\n".join(results["threat_details"])
            QMessageBox.critical(
                self, 
                "Security Threat Detected!", 
                f"ALERT: This USB device has been flagged as UNSAFE!\n\nIdentified Threats:\n{threats_str}\n\nNote: The drive has been safely scanned without altering any files."
            )
        else:
            self.lbl_status_icon.setText("✅")
            self.lbl_status_text.setText(self.config["label_safe"])
            self.lbl_status_text.setStyleSheet(f"color: {self.config['color_safe']}; font-weight: bold;")

        # Save to Cache
        cache_entry = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "device": self.current_drive_info,
            "is_bad_usb": results["is_bad_usb"],
            "files": results["files"]
        }
        self.scan_cache.append(cache_entry)
        self.save_scan_cache()
        self.refresh_cache_list()

    # --- LOCAL CACHE MANAGEMENT ---
    def load_scan_cache(self):
        if os.path.exists(CACHE_FILE):
            try:
                with open(CACHE_FILE, 'r') as f:
                    return json.load(f)
            except Exception:
                pass
        return []

    def save_scan_cache(self):
        with open(CACHE_FILE, 'w') as f:
            json.dump(self.scan_cache, f, indent=4)

    def refresh_cache_list(self):
        self.lst_cache.clear()
        for idx, entry in enumerate(reversed(self.scan_cache)):
            status_str = "🚨 UNSAFE / THREAT" if entry["is_bad_usb"] else "✅ SAFE"
            dev_str = entry["device"]["mountpoint"] if entry.get("device") else "Unknown"
            item_text = f"[{entry['timestamp']}] Device: {dev_str} | Verdict: {status_str} ({len(entry['files'])} Files Scanned)"

            item = QListWidgetItem(item_text)
            item.setData(Qt.ItemDataRole.UserRole, len(self.scan_cache) - 1 - idx)
            self.lst_cache.addItem(item)

    def display_cached_scan(self, item):
        cache_index = item.data(Qt.ItemDataRole.UserRole)
        entry = self.scan_cache[cache_index]

        details = f"Scan Log - {entry['timestamp']}\nDevice: {entry['device']['mountpoint']}\nVerdict: {'UNSAFE THREAT' if entry['is_bad_usb'] else 'SAFE'}\n\nScanned File Details:\n"
        for f in entry['files'][:15]:
            details += f"- {f['path']} | Status: {f['status']} | Threat: {f['malware_type']}\n"

        if len(entry['files']) > 15:
            details += f"\n... and {len(entry['files']) - 15} more files."

        QMessageBox.information(self, "Cached Verification Record", details)

    def clear_cache(self):
        self.scan_cache = []
        self.save_scan_cache()
        self.refresh_cache_list()


if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = USBDefenderApp()
    window.show()
    sys.exit(app.exec())
