#!/usr/local/bin/python3

"""
Return live per-tunnel status JSON for the OPNsense WebGUI grid and Dashboard widget.
"""

import json
import os
import subprocess
import sys
import time
from typing import Any, Dict

STATUS_FILE = "/var/db/piawireguard/status.json"
CONFIG_FILE = "/usr/local/etc/piawireguard.json"


def read_wg_handshakes() -> Dict[str, int]:
    """Read live latest-handshake epochs per interface from `wg show all dump`."""
    handshakes: Dict[str, int] = {}
    try:
        proc = subprocess.run(
            ["/usr/bin/wg", "show", "all", "dump"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode != 0:
            return handshakes
        for line in proc.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) == 9:
                iface = parts[0]
                ts = int(parts[5]) if parts[5].isdigit() else 0
                handshakes[iface] = max(handshakes.get(iface, 0), ts)
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return handshakes


def collect_status() -> Dict[str, Any]:
    now = int(time.time())
    data: Dict[str, Any] = {"updated_at": now, "tunnels": {}}

    if os.path.isfile(STATUS_FILE):
        try:
            with open(STATUS_FILE, "r", encoding="utf-8") as fh:
                saved = json.load(fh)
            if isinstance(saved, dict) and isinstance(saved.get("tunnels"), dict):
                data["tunnels"] = saved["tunnels"]
                data["updated_at"] = saved.get("updated_at", now)
        except (OSError, ValueError):
            pass

    live_handshakes = read_wg_handshakes()
    for _name, info in data["tunnels"].items():
        iface = info.get("interface", "")
        if iface and iface in live_handshakes and live_handshakes[iface] > 0:
            ts = live_handshakes[iface]
            age = max(0, now - ts)
            info["handshake_epoch"] = ts
            info["handshake"] = f"{age}s ago"
            if age <= 300:
                info["status"] = "online"
            else:
                info["status"] = "stale"
        elif info.get("handshake_epoch"):
            age = max(0, now - int(info["handshake_epoch"]))
            info["handshake"] = f"{age}s ago"

    return data


def main() -> int:
    print(json.dumps(collect_status()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
