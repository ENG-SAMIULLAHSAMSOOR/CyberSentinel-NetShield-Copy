# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
"""CyberSentinel Windows Event Integration."""

import json
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter
from engine import detect

ROOT = Path(__file__).resolve().parents[3]
EVIDENCE = ROOT / "cybersentinel" / "research_evidence"

source = EVIDENCE / "normalized-windows-events.json"

with source.open(encoding="utf-8-sig") as f:
    events = json.load(f)

if not isinstance(events, list):
    events = [events]

for event in events:
    for field in ("process", "command_line", "user", "host"):
        event[field] = event.get(field) or ""

findings = detect(events)

report = {
    "module": "CyberSentinel Windows Integration",
    "version": "0.1.0",
    "generated_at": datetime.now(timezone.utc).isoformat(),
    "data_source": "Windows Sysmon",
    "mode": "bounded_batch",
    "events_processed": len(events),
    "event_distribution": dict(
        Counter(e["event_type"] for e in events)
    ),
    "unique_record_ids": len(
        {e["record_id"] for e in events}
    ),
    "findings_count": len(findings),
    "severity_distribution": dict(
        Counter(f["severity"] for f in findings)
    ),
    "findings": findings,
    "automatic_response": False
}

output = EVIDENCE / "windows-detection-report.json"

output.write_text(
    json.dumps(report, indent=4),
    encoding="utf-8"
)

print(json.dumps(report, indent=4))
print("\nReport saved:", output)
