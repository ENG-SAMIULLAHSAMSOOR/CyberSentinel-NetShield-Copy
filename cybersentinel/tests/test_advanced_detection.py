# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
import sys
import sqlite3
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(
    0,
    str(ROOT / "cybersentinel/modules/live_monitor")
)

from monitor import LiveMonitor, RULES

CASES = [
    ("Security", 1102, "CS-LIVE-005"),
    ("Security", 4719, "CS-LIVE-006"),
    ("Security", 4720, "CS-LIVE-007"),
    ("Security", 4722, "CS-LIVE-008"),
    ("Security", 4724, "CS-LIVE-009"),
    ("Security", 4726, "CS-LIVE-010"),
    ("Security", 4733, "CS-LIVE-011"),
    ("Microsoft-Windows-Sysmon/Operational", 9, "CS-LIVE-012"),
]

def make_event(channel, event_id):
    return {
        "channel": channel,
        "record_id": 1,
        "event_id": event_id,
        "timestamp": "2026-12-05T00:00:00+00:00",
        "host": "isolated-test-host",
        "user": "test-user"
    }

@pytest.mark.parametrize("channel,event_id,rule_id", CASES)
def test_positive(tmp_path, channel, event_id, rule_id):

    path = tmp_path / "test.db"
    monitor = LiveMonitor(path)

    result = monitor.process([
        make_event(channel, event_id)
    ])

    assert result["new_findings"] == 1

    with sqlite3.connect(path) as db:
        row = db.execute(
            "SELECT rule_id, severity, risk_score FROM findings"
        ).fetchone()

    assert row[0] == rule_id
    assert row[1] == RULES[rule_id]["severity"]
    assert row[2] == RULES[rule_id]["risk_score"]

@pytest.mark.parametrize("channel,event_id,rule_id", CASES)
def test_wrong_channel(tmp_path, channel, event_id, rule_id):

    monitor = LiveMonitor(tmp_path / "test.db")

    result = monitor.process([
        make_event("Unrelated-Test-Channel", event_id)
    ])

    assert result["new_findings"] == 0

@pytest.mark.parametrize("channel,event_id,rule_id", CASES)
def test_duplicate(tmp_path, channel, event_id, rule_id):

    monitor = LiveMonitor(tmp_path / "test.db")

    event = make_event(channel, event_id)

    first = monitor.process([event])
    second = monitor.process([event])

    assert first["new_findings"] == 1
    assert second["new_findings"] == 0
    assert second["duplicates"] == 1
    assert monitor.summary()["findings"] == 1
