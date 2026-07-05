import time
import requests

log_file = "/var/log/auth.log"
url = "http://127.0.0.1:5000/ingest"

def follow(file):
    file.seek(0, 2)
    while True:
        line = file.readline()
        if not line:
            time.sleep(0.5)
            continue
        yield line

with open(log_file, "r") as f:
    for line in follow(f):
        if "Failed password" in line:
            parts = line.split()
            ip = parts[-4] if len(parts) > 4 else "unknown"

            data = {
                "ip": ip,
                "user": "ssh",
                "status": "FAILED",
                "message": line.strip()
            }

            requests.post(url, json=data)
            print("Sent:", data)
