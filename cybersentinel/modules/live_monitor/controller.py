# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
"""Command-line controller for CyberSentinel live monitoring."""

import argparse
import json
from pathlib import Path

from monitor import LiveMonitor, ROOT, now

HEALTH = ROOT / "cybersentinel/research_evidence/live-health.json"


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "action",
        choices=["status", "cursors", "process"]
    )

    parser.add_argument("--input")

    args = parser.parse_args()
    monitor = LiveMonitor()

    if args.action == "status":
        result = monitor.summary()

    elif args.action == "cursors":
        result = monitor.cursors()

    else:

        if not args.input:
            parser.error("--input is required")

        batch = json.loads(
            Path(args.input).read_text(
                encoding="utf-8-sig"
            )
        )

        result = {
            "timestamp": now(),
            "module": "CyberSentinel Live Monitor",
            "version": "0.1.0",
            "collection": batch.get("collection", {}),
            "processing": monitor.process(
                batch["events"],
                batch["cursors"]
            ),
            "database": monitor.summary()
        }

        temporary = HEALTH.with_suffix(".tmp")

        temporary.write_text(
            json.dumps(result, indent=4),
            encoding="utf-8"
        )

        temporary.replace(HEALTH)

    print(json.dumps(result, indent=4))


if __name__ == "__main__":
    main()
