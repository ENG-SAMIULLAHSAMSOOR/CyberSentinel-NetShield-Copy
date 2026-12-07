# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
import hashlib
import hmac
import json
import os
import sqlite3
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECRET = os.environ["CS_WEBHOOK_SECRET"].encode()
DB = "/data/alerts.db"
MAX_BODY = 1048576

def initialize():
    with sqlite3.connect(DB) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT UNIQUE NOT NULL,
                received_at TEXT NOT NULL,
                severity TEXT NOT NULL,
                payload TEXT NOT NULL
            )
        """)

class Gateway(BaseHTTPRequestHandler):

    def reply(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self.reply(200, {
                "service": "CyberSentinel Alert Gateway",
                "status": "healthy",
                "version": "0.2.0"
            })
        else:
            self.reply(404, {"error": "Not found"})

    def do_POST(self):
        if self.path != "/hooks/cybersentinel":
            return self.reply(404, {"error": "Not found"})

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self.reply(400, {"error": "Invalid length"})

        if length <= 0 or length > MAX_BODY:
            return self.reply(413, {"error": "Invalid payload size"})

        raw = self.rfile.read(length)

        expected = "sha256=" + hmac.new(
            SECRET, raw, hashlib.sha256
        ).hexdigest()

        received = self.headers.get(
            "X-Signalith-Signature", ""
        )

        if not hmac.compare_digest(
            expected.encode(), received.encode()
        ):
            return self.reply(401, {
                "error": "Invalid signature"
            })

        try:
            payload = json.loads(raw)
        except (ValueError, UnicodeError):
            return self.reply(400, {"error": "Invalid JSON"})

        if not isinstance(payload, dict):
            return self.reply(400, {"error": "Expected JSON object"})

        finding = payload.get('finding', {})
        if not isinstance(finding, dict):
            finding = {}

        severity = str(
            finding.get("severity", payload.get("severity", "unknown"))
        ).lower()

        if severity not in (
            "critical", "high", "medium",
            "low", "info"
        ):
            severity = "unknown"

        canonical = json.dumps(
            payload, sort_keys=True, separators=(",", ":")
        )

        fingerprint = hashlib.sha256(
            canonical.encode()
        ).hexdigest()

        timestamp = datetime.now(timezone.utc).isoformat()

        with sqlite3.connect(DB, timeout=10) as conn:
            cursor = conn.execute("""
                INSERT OR IGNORE INTO alerts
                (fingerprint, received_at, severity, payload)
                VALUES (?, ?, ?, ?)
            """, (
                fingerprint, timestamp, severity, canonical
            ))

            inserted = cursor.rowcount == 1

        self.reply(201 if inserted else 200, {
            "status": "accepted" if inserted else "duplicate",
            "severity": severity,
            "fingerprint": fingerprint
        })

if __name__ == "__main__":
    initialize()
    server = ThreadingHTTPServer(("0.0.0.0", 8080), Gateway)
    print("CyberSentinel Alert Gateway started", flush=True)
    server.serve_forever()