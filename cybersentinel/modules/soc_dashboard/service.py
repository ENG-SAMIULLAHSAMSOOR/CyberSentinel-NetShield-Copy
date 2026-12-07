# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
"""CyberSentinel read-only SOC analytics."""

import csv
import io
import json
import sqlite3
import subprocess
import psutil
import socket

from pathlib import Path
from contextlib import closing
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[3]

DATABASE = ROOT / "cybersentinel/data/live-monitor.db"

HEALTH = ROOT / (
    "cybersentinel/research_evidence/live-health.json"
)


class SOCService:

    def __init__(self, database=DATABASE):
        self.database = Path(database)

    def connect(self):
        db = sqlite3.connect(
            self.database.resolve().as_uri() + "?mode=ro",
            uri=True,
            timeout=10
        )
        db.row_factory = sqlite3.Row
        return db

    def summary(self):

        with closing(self.connect()) as db:

            result = {
                "generated_at": datetime.now(
                    timezone.utc
                ).isoformat()
            }

            for table in (
                "events", "findings", "cursors", "runs"
            ):
                result[table] = db.execute(
                    f"SELECT COUNT(*) FROM {table}"
                ).fetchone()[0]

            result["sources"] = [
                dict(row) for row in db.execute("""
                    SELECT channel, COUNT(*) AS total
                    FROM events
                    GROUP BY channel
                    ORDER BY total DESC
                """)
            ]

            result["severity"] = [
                dict(row) for row in db.execute("""
                    SELECT severity, COUNT(*) AS total
                    FROM findings
                    GROUP BY severity
                """)
            ]

            result["event_types"] = [
                dict(row) for row in db.execute("""
                    SELECT event_id, COUNT(*) AS total
                    FROM events
                    GROUP BY event_id
                    ORDER BY total DESC
                """)
            ]

            result["rules"] = [
                dict(row) for row in db.execute("""
                    SELECT rule_id, COUNT(*) AS total
                    FROM findings
                    GROUP BY rule_id
                    ORDER BY total DESC
                """)
            ]

            result["recent_runs"] = [
                dict(row) for row in db.execute("""
                    SELECT executed_at, received,
                           accepted, duplicates, findings
                    FROM runs
                    ORDER BY id DESC LIMIT 10
                """)
            ]

            result["automatic_response"] = False

            return result

    def findings(self, severity=None, limit=100):

        limit = max(1, min(int(limit), 1000))

        sql = """
            SELECT fingerprint, rule_id, severity,
                   risk_score, created_at, status, payload
            FROM findings
        """

        parameters = []

        if severity:
            if severity not in (
                "critical", "high", "medium", "low"
            ):
                raise ValueError("Invalid severity")

            sql += " WHERE severity=?"
            parameters.append(severity)

        sql += " ORDER BY created_at DESC LIMIT ?"
        parameters.append(limit)

        with closing(self.connect()) as db:

            results = []

            for row in db.execute(sql, parameters):

                item = dict(row)

                payload = json.loads(
                    item.pop("payload")
                )

                item["title"] = payload.get(
                    "title", item["rule_id"]
                )

                item["mitre"] = payload.get("mitre", "")

                item["evidence_count"] = len(
                    payload.get("evidence_event_keys", [])
                )

                results.append(item)

            return results

    def events(
        self,
        channel=None,
        event_id=None,
        host=None,
        query=None,
        limit=100,
        offset=0,
    ):
        limit = max(1, min(int(limit), 1000))
        offset = max(0, int(offset))

        sql = """
            SELECT event_key, channel, record_id, event_id,
                   event_time, host, username, destination, port,
                   indicators, group_sid
            FROM events
        """
        parameters = []
        clauses = []

        if channel:
            clauses.append("channel = ?")
            parameters.append(channel[:255])

        if event_id:
            try:
                event_id_value = int(event_id)
            except (TypeError, ValueError):
                raise ValueError("Invalid event ID")
            clauses.append("event_id = ?")
            parameters.append(event_id_value)

        if host:
            clauses.append("host LIKE ?")
            parameters.append("%" + host[:255].replace("%", r"\%").replace("_", r"\_") + "%")

        if query:
            clauses.append(
                "(CAST(event_id AS TEXT) LIKE ? ESCAPE '\\' OR "
                "CAST(record_id AS TEXT) LIKE ? ESCAPE '\\' OR "
                "channel LIKE ? ESCAPE '\\' OR "
                "host LIKE ? ESCAPE '\\' OR "
                "event_time LIKE ? ESCAPE '\\' OR "
                "CAST(port AS TEXT) LIKE ? ESCAPE '\\' OR "
                "event_key LIKE ? ESCAPE '\\' OR "
                "indicators LIKE ? ESCAPE '\\' OR "
                "username LIKE ? ESCAPE '\\' OR "
                "destination LIKE ? ESCAPE '\\')"
            )
            search = "%" + query[:255].replace("%", r"\%").replace("_", r"\_") + "%"
            parameters.extend([search] * 10)

        if clauses:
            sql += " WHERE " + " AND ".join(clauses)

        sql += " ORDER BY event_time DESC, record_id DESC LIMIT ? OFFSET ?"
        parameters.extend([limit, offset])

        with closing(self.connect()) as db:
            count_sql = "SELECT COUNT(*) FROM events"
            count_parameters = []
            if clauses:
                count_sql += " WHERE " + " AND ".join(clauses)
                count_parameters = parameters[:-2]

            total = db.execute(
                count_sql,
                count_parameters,
            ).fetchone()[0]

            rows = [
                dict(row)
                for row in db.execute(sql, parameters)
            ]

            return {
                "total": total,
                "limit": limit,
                "offset": offset,
                "items": rows,
            }

    def csv_report(self):

        output = io.StringIO()

        fields = [
            "fingerprint", "rule_id", "severity",
            "risk_score", "created_at", "status",
            "title", "mitre", "evidence_count"
        ]

        writer = csv.DictWriter(
            output, fieldnames=fields
        )

        writer.writeheader()

        writer.writerows(
            self.findings(limit=1000)
        )

        return output.getvalue()

    def system(self):
        memory = psutil.virtual_memory()
        disk = psutil.disk_usage(str(ROOT.anchor))
        per_core_percent = psutil.cpu_percent(
            interval=0.1,
            percpu=True,
        )
        overall_percent = (
            sum(per_core_percent) / len(per_core_percent)
            if per_core_percent else 0
        )

        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "cpu": {
                "overall_percent": overall_percent,
                "per_core_percent": per_core_percent,
                "logical_count": psutil.cpu_count(logical=True),
                "physical_count": psutil.cpu_count(logical=False),
            },
            "memory": {
                "total_bytes": memory.total,
                "available_bytes": memory.available,
                "used_bytes": memory.used,
                "percent": memory.percent,
            },
            "disk": {
                "total_bytes": disk.total,
                "used_bytes": disk.used,
                "free_bytes": disk.free,
                "percent": disk.percent,
            },
            "uptime_seconds": max(
                0,
                int(datetime.now(timezone.utc).timestamp()
                    - psutil.boot_time())
            ),
            "running_processes": len(psutil.pids()),
        }

    def network(self):
        counters = psutil.net_io_counters(pernic=True)
        interface_stats = psutil.net_if_stats()
        interface_addresses = psutil.net_if_addrs()
        interfaces = []

        for name, values in counters.items():
            stats = interface_stats.get(name)
            addresses = [
                address.address
                for address in interface_addresses.get(name, [])
                if address.family in (socket.AF_INET, socket.AF_INET6)
            ]
            interfaces.append({
                "name": name,
                "bytes_sent": values.bytes_sent,
                "bytes_recv": values.bytes_recv,
                "packets_sent": values.packets_sent,
                "packets_recv": values.packets_recv,
                "errors_in": values.errin,
                "errors_out": values.errout,
                "drops_in": values.dropin,
                "drops_out": values.dropout,
                "is_up": bool(stats and stats.isup),
                "speed_mbps": stats.speed if stats else 0,
                "mtu": stats.mtu if stats else 0,
                "addresses": addresses,
            })

        tcp_states = {}
        udp_count = 0
        listening_ports = set()

        try:
            connections = psutil.net_connections(kind="inet")
            for connection in connections:
                if connection.type == 1:
                    tcp_states[connection.status] = (
                        tcp_states.get(connection.status, 0) + 1
                    )
                elif connection.type == 2:
                    udp_count += 1

                if connection.status == psutil.CONN_LISTEN:
                    listening_ports.add(
                        int(connection.laddr.port)
                        if connection.laddr else 0
                    )
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            pass

        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "interfaces": sorted(
                interfaces,
                key=lambda item: item["bytes_recv"] + item["bytes_sent"],
                reverse=True,
            ),
            "tcp_connection_states": tcp_states,
            "udp_socket_count": udp_count,
            "listening_ports": sorted(
                port for port in listening_ports if port
            ),
        }

    def infrastructure(self):
        result = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "docker": {
                "available": False,
                "containers": [],
                "error": "Docker status is unavailable",
            },
        }

        try:
            completed = subprocess.run(
                [
                    "docker", "ps", "-a",
                    "--format",
                    "{{.Names}}\t{{.Status}}\t{{.Image}}",
                ],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )

            if completed.returncode == 0:
                containers = []
                for line in completed.stdout.splitlines():
                    parts = line.split("\t", 2)
                    if len(parts) == 3:
                        containers.append({
                            "name": parts[0],
                            "status": parts[1],
                            "image": parts[2],
                        })
                result["docker"] = {
                    "available": True,
                    "containers": containers,
                    "error": None,
                }
            else:
                result["docker"]["error"] = (
                    "Docker CLI returned an error"
                )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        return result

    def health(self):

        if not HEALTH.exists():
            return {"status": "unavailable"}

        return json.loads(
            HEALTH.read_text(encoding="utf-8-sig")
        )
