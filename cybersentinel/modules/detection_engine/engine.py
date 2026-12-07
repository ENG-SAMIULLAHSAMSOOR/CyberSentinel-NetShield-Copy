# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
"""CyberSentinel Custom Detection Engine v0.1.0."""

from collections import defaultdict
from datetime import datetime

RULES = {
    "CS-001": {
        "title": "Repeated Failed Authentication",
        "severity": "high",
        "risk_score": 75,
        "mitre": "T1110"
    },
    "CS-002": {
        "title": "Suspicious PowerShell Execution",
        "severity": "high",
        "risk_score": 80,
        "mitre": "T1059.001"
    },
    "CS-003": {
        "title": "Potential Privilege Escalation",
        "severity": "high",
        "risk_score": 85,
        "mitre": "TA0004"
    },
    "CS-004": {
        "title": "Potential Network Service Discovery",
        "severity": "medium",
        "risk_score": 60,
        "mitre": "T1046"
    }
}


def finding(rule_id, entity, evidence):
    return {
        "rule_id": rule_id,
        **RULES[rule_id],
        "entity": entity,
        "evidence": evidence,
        "status": "requires_review"
    }


def timestamp(event):
    return datetime.fromisoformat(
        event["timestamp"].replace("Z", "+00:00")
    ).timestamp()


def detect(events):
    findings = []
    failed_logins = defaultdict(list)
    connections = defaultdict(list)

    for event in events:
        event_type = event.get("event_type", "")
        host = event.get("host", "unknown")
        user = event.get("user", "unknown")
        process = event.get("process", "").lower()
        command = event.get("command_line", "").lower()

        if event_type == "authentication_failure":
            failed_logins[(host, user)].append(event)

        if event_type == "process_creation":
            if process in ("powershell.exe", "pwsh.exe"):
                indicators = [
                    "-encodedcommand",
                    "frombase64string",
                    "downloadstring",
                    "invoke-expression"
                ]

                matched = [
                    value for value in indicators
                    if value in command
                ]

                if matched:
                    findings.append(
                        finding("CS-002", host, matched)
                    )

        if event_type == "privilege_change":
            if event.get("unexpected") is True:
                findings.append(
                    finding("CS-003", user, [host])
                )

        if event_type == "network_connection":
            connections[host].append(event)

    for (host, user), records in failed_logins.items():
        records.sort(key=timestamp)

        for index, record in enumerate(records):
            start = timestamp(record)

            window = [
                item for item in records[index:]
                if timestamp(item) - start <= 300
            ]

            if len(window) >= 5:
                findings.append(
                    finding(
                        "CS-001",
                        f"{host}:{user}",
                        {"failed_attempts": len(window)}
                    )
                )
                break

    for host, records in connections.items():
        records.sort(key=timestamp)

        for index, record in enumerate(records):
            start = timestamp(record)

            ports = {
                str(item["destination_port"])
                for item in records[index:]
                if timestamp(item) - start <= 60
                and item.get("destination_ip")
                == record.get("destination_ip")
                and item.get("destination_port") is not None
            }

            if len(ports) >= 20:
                findings.append(
                    finding(
                        "CS-004",
                        host,
                        {
                            "destination_ip":
                                record.get("destination_ip"),
                            "unique_ports": len(ports)
                        }
                    )
                )
                break

    return findings
