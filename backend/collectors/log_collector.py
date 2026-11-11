"""
Example JSON-lines collector client.
This sends only events you are authorized to collect to your CyberEen server.

Usage:
  set CYBEREEN_API_URL=http://127.0.0.1:8000
  set CYBEREEN_API_KEY=replace-with-a-long-random-secret
  python -m backend.collectors.log_collector sample-events.jsonl

This starter uses a shared bearer token. Configure the same CYBEREEN_API_KEY
on the server before exposing ingestion to the internet.
"""
import json
import os
import sys
import time
import requests

from dotenv import load_dotenv

load_dotenv(override=True)

API_URL = os.getenv("CYBEREEN_API_URL", "http://127.0.0.1:8000").rstrip("/")
API_KEY = os.getenv("CYBEREEN_API_KEY", "")

def send_event(event):
    headers = {"Authorization": f"Bearer {API_KEY}"} if API_KEY else {}
    response = requests.post(f"{API_URL}/api/events", json=event, headers=headers, timeout=10)
    response.raise_for_status()
    print(response.json())

def main():
    if len(sys.argv) < 2:
        print("Usage: python -m backend.collectors.log_collector <events.jsonl>")
        raise SystemExit(2) 
    with open(sys.argv[1], encoding="utf-8") as source:
        for line in source:
            if line.strip():
                send_event(json.loads(line))
                time.sleep(0.1)

if __name__ == "__main__":
    main()
