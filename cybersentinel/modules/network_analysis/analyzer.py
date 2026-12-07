# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
import csv
import json
import ipaddress
from collections import Counter
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[3]
EVIDENCE = ROOT / "cybersentinel" / "research_evidence"
SOURCE = EVIDENCE / "network-baseline.csv"

with SOURCE.open(encoding="utf-8-sig") as f:
    events = list(csv.DictReader(f))

categories = Counter()
processes = Counter()
destinations = Counter()

for event in events:
    process = event.get("Process", "").lower()
    protocol = event.get("Protocol", "").lower()
    port = event.get("DestinationPort", "")
    destination = event.get("DestinationIP", "")

    processes[process] += 1
    destinations[destination] += 1

    try:
        address = ipaddress.ip_address(destination)
    except ValueError:
        categories["invalid_destination"] += 1
        continue

    if protocol == "udp" and port == "5353":
        if destination in ("224.0.0.251", "ff02::fb"):
            categories["mdns_multicast_candidate"] += 1
        else:
            categories["udp_5353_requires_review"] += 1
    else:
        categories["other_network_activity"] += 1

report = {
    "module": "CyberSentinel Network Analysis",
    "version": "0.1.0",
    "generated_at": datetime.now(timezone.utc).isoformat(),
    "total_events": len(events),
    "categories": dict(categories),
    "top_processes": processes.most_common(10),
    "top_destinations": destinations.most_common(10),
    "raw_events_preserved": True,
    "automatic_blocking": False,
    "mode": "offline_analysis"
}

output = EVIDENCE / "network-analysis-report.json"

output.write_text(
    json.dumps(report, indent=4),
    encoding="utf-8"
)

print(json.dumps(report, indent=4))
print("\nReport saved:", output)
