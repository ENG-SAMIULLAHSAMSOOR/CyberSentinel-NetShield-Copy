# Copyright 2026 The CyberSentinel contributors
# SPDX-License-Identifier: Apache-2.0
from pathlib import Path

path = Path("deploy/docker/docker-compose.yml")
text = path.read_text(encoding="utf-8")

old_mount = "cybersentinel-secure-config-20261203-222152:/etc/signalith:ro"
new_mount = "./signalith.yaml:/etc/signalith/signalith.yaml:ro"
old_volume = "  cybersentinel-secure-config-20261203-222152:\n    external: true\n"

if text.count(old_mount) != 1 or text.count(old_volume) != 1:
    raise SystemExit("Unexpected Compose configuration")

if not path.with_name("signalith.yaml").is_file():
    raise SystemExit("Missing CI configuration file")

text = text.replace(old_mount, new_mount)
text = text.replace(old_volume, "")
path.write_text(text, encoding="utf-8")

print("PASS: CI Compose configuration prepared")
