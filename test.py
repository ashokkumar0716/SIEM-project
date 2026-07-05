import requests
import random
import time

url = "http://127.0.0.1:5000/ingest"

ips = ["192.168.1.10","192.168.1.11","10.0.0.5","172.16.0.2"]
users = ["admin","root","test","user1"]

statuses = ["FAILED","FAILED","SUCCESS"]

messages = ["login failed","wrong password","auth error","login attempt"]

print("Starting attack simulation...")

for i in range(30):

    data = {
        "ip": random.choice(ips),
        "user": random.choice(users),
        "status": random.choice(statuses),
        "message": random.choice(messages)
    }

    try:
        requests.post(url, json=data)
        print("Sent:", data)
    except Exception as e:
        print("Error:", e)

    time.sleep(0.3)
