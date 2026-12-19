#!/usr/local/bin/python3

"""
Fetch and cache Private Internet Access (PIA) regions as a JSON key/value map
for OPNsense's JsonKeyValueStoreField dropdown.
"""

import argparse
import json
import os
import sys
from typing import Dict

import requests

PIA_SERVER_LIST_URL = "https://serverlist.piaservers.net/vpninfo/servers/v6"
PERSISTENT_CACHE = "/var/db/piawireguard/regions.json"
TMP_CACHE = "/tmp/piawireguard_regions.json"
USER_AGENT = "OPNsense-os-pia-wireguard/0.1.2"

FALLBACK_REGIONS: Dict[str, str] = {
    "ca_montreal": "CA Montreal [PF]",
    "ca_toronto": "CA Toronto [PF]",
    "ca_vancouver": "CA Vancouver [PF]",
    "ch": "Switzerland [PF]",
    "de_berlin": "DE Berlin [PF]",
    "de_frankfurt": "DE Frankfurt [PF]",
    "es": "Spain [PF]",
    "fr": "France [PF]",
    "nl_amsterdam": "Netherlands [PF]",
    "ro": "Romania [PF]",
    "se": "Sweden [PF]",
    "uk": "UK London [PF]",
    "uk_manchester": "UK Manchester [PF]",
    "us_east": "US East",
    "us_new_york_city": "US New York",
    "us_chicago": "US Chicago",
    "us_west": "US West",
}


def format_regions(regions_raw: list) -> Dict[str, str]:
    result: Dict[str, str] = {}
    for region in regions_raw:
        rid = str(region.get("id", "")).strip()
        name = str(region.get("name", rid)).strip()
        if not rid:
            continue
        tags = []
        if region.get("port_forward"):
            tags.append("PF")
        if region.get("geo"):
            tags.append("Geo")
        label = f"{name} [{' / '.join(tags)}]" if tags else name
        result[rid] = label
    return dict(sorted(result.items(), key=lambda kv: kv[1].lower()))


def fetch_live_regions(timeout: int = 10) -> Dict[str, str]:
    resp = requests.get(PIA_SERVER_LIST_URL, headers={"User-Agent": USER_AGENT}, timeout=timeout)
    resp.raise_for_status()
    payload = json.loads(resp.text.split("\n")[0])
    return format_regions(payload.get("regions", []))


def save_cache(path: str, data: Dict[str, str]) -> None:
    try:
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        tmp = f"{path}.tmp.{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        os.replace(tmp, path)
    except OSError:
        pass


def load_cache(path: str) -> Dict[str, str]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
            if isinstance(data, dict) and data:
                return data
    except (OSError, ValueError):
        pass
    return {}


def get_regions(force_refresh: bool = False) -> Dict[str, str]:
    try:
        regions = fetch_live_regions()
        if regions:
            save_cache(PERSISTENT_CACHE, regions)
            if force_refresh:
                save_cache(TMP_CACHE, regions)
            return regions
    except (requests.RequestException, ValueError, KeyError):
        pass

    cached = load_cache(PERSISTENT_CACHE)
    if cached:
        return cached
    return dict(FALLBACK_REGIONS)


def main() -> int:
    parser = argparse.ArgumentParser(description="List PIA WireGuard regions as JSON")
    parser.add_argument("--refresh", action="store_true", help="Force refresh both persistent and /tmp caches")
    args = parser.parse_args()
    regions = get_regions(force_refresh=args.refresh)
    print(json.dumps(regions))
    return 0


if __name__ == "__main__":
    sys.exit(main())
