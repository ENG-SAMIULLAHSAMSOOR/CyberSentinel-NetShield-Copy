# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
"""Local CyberSentinel SOC dashboard server."""

import json
import secrets
import hmac
import os

from pathlib import Path
from http.server import (
    BaseHTTPRequestHandler,
    ThreadingHTTPServer
)
from urllib.parse import urlsplit, parse_qs

from service import SOCService

HOST = "127.0.0.1"
PORT = 8768

TOKEN_DIR = Path(os.environ.get(
    "CYBERSENTINEL_SOC_TOKEN_DIR",
    Path.home() / "AppData" / "Local" / "CyberSentinel"
))
TOKEN_FILE = TOKEN_DIR / "soc-dashboard.token"


def load_or_create_token():
    if TOKEN_FILE.exists():
        saved = TOKEN_FILE.read_text(
            encoding="ascii"
        ).strip()
        if saved:
            return saved

    TOKEN_DIR.mkdir(parents=True, exist_ok=True)
    generated = secrets.token_urlsafe(32)
    TOKEN_FILE.write_text(generated, encoding="ascii")

    try:
        import subprocess
        subprocess.run([
            "icacls",
            str(TOKEN_DIR),
            "/inheritance:r",
            "/grant:r",
            f"{os.environ.get('USERNAME', 'CURRENT')}:(OI)(CI)F",
        ], capture_output=True, text=True, timeout=5, check=False)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    return generated


TOKEN = load_or_create_token()

PAGE = Path(__file__).with_name("dashboard.html")

SERVICE = SOCService()


class Handler(BaseHTTPRequestHandler):

    def send_content(
        self, content, content_type, status=200
    ):

        if isinstance(content, str):
            content = content.encode("utf-8")

        self.send_response(status)

        self.send_header(
            "Content-Type", content_type
        )

        self.send_header(
            "Content-Length", str(len(content))
        )

        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'none'"
        )

        self.end_headers()
        self.wfile.write(content)

    def send_json(self, value, status=200):

        self.send_content(
            json.dumps(value),
            "application/json; charset=utf-8",
            status
        )

    def authorized(self):

        supplied = self.headers.get(
            "Authorization", ""
        )

        return hmac.compare_digest(
            supplied, "Bearer " + TOKEN
        )

    def do_GET(self):

        if self.headers.get("Host") not in (
            f"127.0.0.1:{PORT}",
            f"localhost:{PORT}"
        ):
            self.send_json(
                {"error": "Invalid host"}, 403
            )
            return

        url = urlsplit(self.path)

        static = {
            "/": ("dashboard.html", "text/html"),
            "/app.js": ("app.js", "text/javascript"),
            "/style.css": ("style.css", "text/css")
        }

        if url.path in static:

            filename, content_type = static[url.path]

            self.send_content(
                PAGE.with_name(filename).read_bytes(),
                content_type + "; charset=utf-8"
            )
            return

        if not self.authorized():
            self.send_json(
                {"error": "Unauthorized"}, 401
            )
            return

        try:

            if url.path == "/api/summary":
                self.send_json(SERVICE.summary())

            elif url.path == "/api/health":
                self.send_json(SERVICE.health())

            elif url.path == "/api/findings":

                query = parse_qs(url.query)

                severity = query.get(
                    "severity", [None]
                )[0]

                self.send_json(
                    SERVICE.findings(severity)
                )

            elif url.path == "/api/events":
                query = parse_qs(url.query)
                limit = query.get("limit", ["100"])[0]
                offset = query.get("offset", ["0"])[0]

                try:
                    limit_value = int(limit)
                    offset_value = int(offset)
                except (TypeError, ValueError):
                    raise ValueError("Invalid pagination")

                self.send_json(SERVICE.events(
                    channel=query.get("channel", [None])[0],
                    event_id=query.get("event_id", [None])[0],
                    host=query.get("host", [None])[0],
                    query=query.get("q", [None])[0],
                    limit=limit_value,
                    offset=offset_value,
                ))

            elif url.path == "/api/report.json":

                self.send_json({
                    "summary": SERVICE.summary(),
                    "findings": SERVICE.findings(
                        limit=1000
                    ),
                    "report_limit": 1000
                })

            elif url.path == "/api/report.csv":

                self.send_content(
                    SERVICE.csv_report(),
                    "text/csv; charset=utf-8"
                )

            elif url.path == "/api/system":
                self.send_json(SERVICE.system())

            elif url.path == "/api/network":
                self.send_json(SERVICE.network())

            elif url.path == "/api/infrastructure":
                self.send_json(SERVICE.infrastructure())

            else:
                self.send_json(
                    {"error": "Not found"}, 404
                )

        except ValueError:
            self.send_json(
                {"error": "Invalid request"}, 400
            )

        except Exception:
            self.send_json(
                {"error": "Service unavailable"}, 503
            )

    def log_message(self, format, *args):
        pass


if __name__ == "__main__":

    server = ThreadingHTTPServer(
        (HOST, PORT), Handler
    )

    print("=" * 65)
    print("CyberSentinel SOC Dashboard")
    print(f"URL: http://{HOST}:{PORT}")
    print("Local access token:")
    print(TOKEN)
    print("Keep this token private.")
    print("Press Ctrl+C to stop.")
    print("=" * 65, flush=True)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
