from flask import Flask, request, jsonify, render_template
import sqlite3
from datetime import datetime
import random

app = Flask(__name__)

failed_attempts = {}

# ---------------- DATABASE ----------------
def init_db():
    conn = sqlite3.connect("logs.db")
    c = conn.cursor()

    c.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            ip TEXT,
            user TEXT,
            status TEXT,
            message TEXT
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            ip TEXT,
            user TEXT,
            severity TEXT,
            mitre TEXT,
            threat TEXT
        )
    """)

    conn.commit()
    conn.close()

init_db()

# ---------------- DASHBOARD ----------------
@app.route("/")
def dashboard():
    conn = sqlite3.connect("logs.db")
    c = conn.cursor()

    c.execute("""
        SELECT timestamp, ip, user, severity, mitre, threat
        FROM alerts
        ORDER BY id DESC
    """)

    alerts = c.fetchall()
    conn.close()

    return render_template("dashboard.html", alerts=alerts)

# ---------------- MULTI ATTACK ENGINE ----------------
attack_types = [
    {
        "type": "bruteforce",
        "severity": "HIGH",
        "mitre": "T1110",
        "threats": [
            "SSH Brute Force Attack",
            "Password Spraying Attack",
            "Credential Stuffing Attack"
        ]
    },
    {
        "type": "suspicious_login",
        "severity": "MEDIUM",
        "mitre": "T1078",
        "threats": [
            "Suspicious Login Attempt",
            "Unauthorized Access Attempt",
            "Stolen Credentials Usage"
        ]
    },
    {
        "type": "lateral_movement",
        "severity": "HIGH",
        "mitre": "T1021",
        "threats": [
            "Remote Service Login Attempt",
            "Lateral Movement Detected",
            "Internal Network Probe"
        ]
    },
    {
        "type": "recon",
        "severity": "LOW",
        "mitre": "T1046",
        "threats": [
            "Network Scanning Activity",
            "Port Scan Detected",
            "Reconnaissance Activity"
        ]
    }
]

# ---------------- INGEST ----------------
@app.route("/ingest", methods=["POST"])
def ingest():
    data = request.json
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn = sqlite3.connect("logs.db")
    c = conn.cursor()

    # store raw logs
    c.execute("""
        INSERT INTO logs(timestamp, ip, user, status, message)
        VALUES (?,?,?,?,?)
    """, (
        timestamp,
        data["ip"],
        data["user"],
        data["status"],
        data["message"]
    ))

    conn.commit()
    conn.close()

    ip = data["ip"]

    # ---------------- FAILED LOGIN TRACKING ----------------
    if data["status"] == "FAILED":
        failed_attempts[ip] = failed_attempts.get(ip, 0) + 1
    else:
        failed_attempts[ip] = 0

    # ---------------- ALERT GENERATION ----------------
    if failed_attempts[ip] >= 3:

        attack = random.choice(attack_types)

        severity = attack["severity"]
        mitre = attack["mitre"]
        threat = random.choice(attack["threats"])

        conn = sqlite3.connect("logs.db")
        c = conn.cursor()

        c.execute("""
            INSERT INTO alerts(timestamp, ip, user, severity, mitre, threat)
            VALUES (?,?,?,?,?,?)
        """, (
            timestamp,
            ip,
            data["user"],
            severity,
            mitre,
            threat
        ))

        conn.commit()
        conn.close()

        failed_attempts[ip] = 0

    return jsonify({"status": "logged"})

# ---------------- API ----------------
@app.route("/alerts")
def alerts():
    conn = sqlite3.connect("logs.db")
    c = conn.cursor()

    c.execute("""
        SELECT timestamp, ip, user, severity, mitre, threat
        FROM alerts
        ORDER BY id DESC
    """)

    data = c.fetchall()
    conn.close()

    return jsonify(data)

# ---------------- RUN ----------------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
