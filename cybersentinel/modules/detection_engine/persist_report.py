# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
"""Import a completed detection report into persistent storage."""

import json
from pathlib import Path
from storage import FindingStore

ROOT = Path(__file__).resolve().parents[3]
EVIDENCE = ROOT / "cybersentinel" / "research_evidence"

with (EVIDENCE / "windows-detection-report.json").open(
    encoding="utf-8-sig"
) as f:
    report = json.load(f)

store = FindingStore()

for finding in report["findings"]:
    store.save_finding(finding)

store.record_run(
    report["events_processed"],
    report["findings_count"]
)

summary = store.summary()

summary["module"] = "CyberSentinel Persistent Storage"
summary["version"] = "0.1.0"
summary["automatic_response"] = False

output = EVIDENCE / "persistent-storage-report.json"

output.write_text(
    json.dumps(summary, indent=4),
    encoding="utf-8"
)

print(json.dumps(summary, indent=4))
