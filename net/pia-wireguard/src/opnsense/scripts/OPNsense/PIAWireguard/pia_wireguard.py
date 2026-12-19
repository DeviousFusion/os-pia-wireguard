#!/usr/local/bin/python3

"""
OPNsense PIA WireGuard Plugin Backend

Automates Private Internet Access (PIA) NextGen WireGuard tunnels, server
failover/rotation, dynamic port forwarding, firewall port alias updates,
and qBittorrent/webhook port synchronization via OPNsense's native MVC bridge.

Based on FingerlessGlov3s/OPNsensePIAWireguard (BSD 3-Clause).
Copyright (c) 2020-2026 FingerlessGloves
Copyright (c) 2026 DeviousFusion
"""

import argparse
import base64
import datetime
import fcntl
import json
import logging
import logging.handlers
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

import requests
from requests.adapters import HTTPAdapter

DEFAULT_CONFIG_PATH = "/usr/local/etc/piawireguard.json"
DEFAULT_STATE_DIR = "/var/db/piawireguard"
DEFAULT_LOCK_PATH = "/var/run/piawireguard.run.lock"
DEFAULT_BRIDGE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "opnsense_bridge.php")
DEFAULT_CA_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ca.rsa.4096.crt")
DEFAULT_PHP_BIN = "/usr/local/bin/php"
DEFAULT_SYSTEM_CA = "/usr/local/share/certs/ca-root-nss.crt"

PIA_SERVER_LIST_URL = "https://serverlist.piaservers.net/vpninfo/servers/v6"
PIA_TOKEN_API_URL = "https://www.privateinternetaccess.com/api/client/v2/token"
PIA_DIP_API_URL = "https://www.privateinternetaccess.com/api/client/v2/dedicated_ip"
USER_AGENT = "OPNsense-os-pia-wireguard/0.1.1 (https://github.com/DeviousFusion/os-pia-wireguard)"

TOKEN_MAX_AGE = 23 * 3600
TOKEN_BACKOFF = 30 * 60
HANDSHAKE_MAX_AGE = 190
PORT_REFRESH_AGE = 599
WAIT_INTERVAL = 10
WAIT_SETTLE = 5
WAIT_MAXIMUM = 900

logger = logging.getLogger("piawireguard")

# Temporary in-process DNS override for PIA SAN-verified IP connections
_dns_cache: Dict[str, str] = {}
_orig_getaddrinfo = socket.getaddrinfo


def override_dns(domain: str, ip: str) -> None:
    _dns_cache[domain.lower()] = ip


def _patched_getaddrinfo(*args, **kwargs):
    host = args[0] if args else None
    if isinstance(host, str) and host.lower() in _dns_cache:
        args = (_dns_cache[host.lower()],) + args[1:]
    return _orig_getaddrinfo(*args, **kwargs)


socket.getaddrinfo = _patched_getaddrinfo


class PIAError(Exception):
    """Base error for PIA WireGuard automation."""


class PIAUnauthorized(PIAError):
    """Server returned HTTP 401 for credentials or token."""


class PIARateLimited(PIAError):
    """PIA token API returned HTTP 429."""


class CustomSSLAdapter(HTTPAdapter):
    def __init__(self, ssl_context: Optional[ssl.SSLContext] = None, **kwargs):
        self.ssl_context = ssl_context
        super().__init__(**kwargs)

    def init_poolmanager(self, *args, **kwargs):
        if self.ssl_context is not None:
            kwargs["ssl_context"] = self.ssl_context
        return super().init_poolmanager(*args, **kwargs)


def create_ssl_context(verify: Any = True) -> ssl.SSLContext:
    if isinstance(verify, str) and os.path.isfile(verify):
        ctx = ssl.create_default_context(cafile=verify)
    else:
        ctx = ssl.create_default_context()
    # PIA's CA cert fails OpenSSL 3's strict X509 check on Python 3.13+
    if hasattr(ssl, "VERIFY_X509_STRICT"):
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    if verify is False:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def create_requests_session(
    auth: Optional[Tuple[str, str]] = None,
    headers: Optional[Dict[str, str]] = None,
    verify: Any = True,
) -> requests.Session:
    session = requests.Session()
    ctx = create_ssl_context(verify)
    session.mount("https://", CustomSSLAdapter(ssl_context=ctx))
    if auth is not None:
        session.auth = auth
    session.headers.update({"User-Agent": USER_AGENT})
    if headers:
        session.headers.update(headers)
    session.verify = verify
    return session


def atomic_write_json(path: str, payload: Any, mode: int = 0o600) -> None:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp_path = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    os.fchmod(fd, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
    os.replace(tmp_path, path)


def configure_logging(debug: bool = False, use_syslog: bool = True, to_stdout: bool = False) -> None:
    level = logging.DEBUG if debug else logging.INFO
    logger.setLevel(level)
    logger.handlers.clear()
    logger.propagate = False

    if use_syslog:
        for sock_path in ("/var/run/log", "/dev/log"):
            if os.path.exists(sock_path):
                try:
                    handler = logging.handlers.SysLogHandler(address=sock_path)
                    handler.setFormatter(logging.Formatter("piawireguard: %(levelname)s %(message)s"))
                    logger.addHandler(handler)
                    break
                except OSError:
                    pass

    if to_stdout or not logger.handlers:
        stream_handler = logging.StreamHandler(sys.stdout)
        stream_handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s: %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
        )
        logger.addHandler(stream_handler)


def validate_config(cfg: Dict[str, Any]) -> None:
    name_re = re.compile(r"^[a-zA-Z0-9_]{1,24}$")
    general = cfg.get("general")
    if not isinstance(general, dict):
        raise ValueError("Missing 'general' section in configuration.")

    if not general.get("enabled", False):
        return

    for key in ("pia_username", "pia_password", "wg_prefix"):
        val = general.get(key, "")
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"general.{key} must be a non-empty string.")

    if not re.match(r"^[a-zA-Z0-9_]{1,16}$", general["wg_prefix"]):
        raise ValueError(f"Invalid general.wg_prefix: {general['wg_prefix']!r}")

    tunnels = cfg.get("tunnels", [])
    if not isinstance(tunnels, list):
        raise ValueError("'tunnels' must be a list.")

    seen_names = set()
    seen_ports = set()
    for tunnel in tunnels:
        if not isinstance(tunnel, dict):
            raise ValueError("Each tunnel entry must be an object.")
        if not tunnel.get("enabled", True):
            continue
        name = str(tunnel.get("name", "")).strip()
        if not name_re.match(name):
            raise ValueError(f"Invalid tunnel name: {name!r}")
        if name in seen_names:
            raise ValueError(f"Duplicate tunnel name: {name!r}")
        seen_names.add(name)

        port = str(tunnel.get("wg_port", "")).strip()
        if not port.isdigit() or not (1 <= int(port) <= 65535):
            raise ValueError(f"Invalid wg_port {port!r} for tunnel '{name}'")
        if port in seen_ports:
            raise ValueError(f"Duplicate wg_port {port!r} for tunnel '{name}'")
        seen_ports.add(port)

        if not str(tunnel.get("region_id", "")).strip():
            raise ValueError(f"Missing region_id for tunnel '{name}'")
        if tunnel.get("dip") and not str(tunnel.get("dip_token", "")).strip():
            raise ValueError(f"Missing dip_token for DIP-enabled tunnel '{name}'")


class OPNsenseBridge:
    """Invokes the native OPNsense PHP MVC bridge script over stdin/stdout JSON."""

    def __init__(self, php_bin: str = DEFAULT_PHP_BIN, bridge_path: str = DEFAULT_BRIDGE_PATH):
        self.php_bin = php_bin
        self.bridge_path = bridge_path

    def _call(self, action: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        input_data = json.dumps(payload or {})
        proc = subprocess.run(
            [self.php_bin, self.bridge_path, action],
            input=input_data,
            capture_output=True,
            text=True,
            timeout=60,
        )
        raw = proc.stdout.strip()
        try:
            data = json.loads(raw) if raw else {}
        except ValueError as exc:
            raise PIAError(
                f"OPNsense bridge '{action}' returned invalid JSON (rc={proc.returncode}): "
                f"stdout={raw!r} stderr={proc.stderr.strip()!r}"
            ) from exc

        if proc.returncode != 0 or data.get("status") == "error":
            msg = data.get("message") or proc.stderr.strip() or f"exit code {proc.returncode}"
            raise PIAError(f"OPNsense bridge '{action}' failed: {msg}")
        return data

    def gen_keypair(self) -> Dict[str, str]:
        return self._call("gen_keypair")

    def show_wireguard(self) -> List[Dict[str, Any]]:
        data = self._call("show_wireguard")
        return data.get("records", [])

    def ensure_tunnel(self, instance_name: str, peer_name: str, wg_port: str) -> Dict[str, Any]:
        return self._call(
            "ensure_tunnel",
            {"instance_name": instance_name, "peer_name": peer_name, "wg_port": str(wg_port)},
        )

    def apply_tunnel(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return self._call("apply_tunnel", params)

    def upsert_route(self, descr: str, network: str, gateway: str) -> Dict[str, Any]:
        return self._call("upsert_route", {"descr": descr, "network": network, "gateway": gateway})

    def upsert_port_alias(self, name: str, port: int, description: str) -> Dict[str, Any]:
        return self._call(
            "upsert_port_alias",
            {"name": name, "port": str(port), "description": description},
        )

    def inform_newip(self, interface: str) -> Dict[str, Any]:
        return self._call("inform_newip", {"interface": interface})


class TunnelRuntime:
    def __init__(self, prefix: str, cfg: Dict[str, Any]):
        self.name: str = cfg["name"]
        self.region_id: str = cfg["region_id"]
        self.wg_port: str = str(cfg["wg_port"])
        self.port_forward: bool = bool(cfg.get("port_forward", False))
        self.dip: bool = bool(cfg.get("dip", False))
        self.dip_token: str = str(cfg.get("dip_token", ""))
        self.port_sync_type: str = str(cfg.get("port_sync_type", "none"))
        self.qbit_url: str = str(cfg.get("qbit_url", "")).rstrip("/")
        self.qbit_username: str = str(cfg.get("qbit_username", ""))
        self.qbit_password: str = str(cfg.get("qbit_password", ""))
        self.webhook_url: str = str(cfg.get("webhook_url", ""))
        self.webhook_header: str = str(cfg.get("webhook_header", ""))
        self.post_config_script: str = str(cfg.get("post_config_script", "")).strip()

        self.wg_instance_name: str = f"{prefix}-{self.name}"
        self.wg_peer_name: str = f"{self.wg_instance_name}-server"
        self.port_alias_name: str = f"{prefix}_{self.name}_port"

        # Populated via OPNsense bridge
        self.server_uuid: str = ""
        self.peer_uuid: str = ""
        self.wg_instance: str = ""
        self.interface: str = ""
        self.server_pubkey: str = ""
        self.peer_pubkey: str = ""

        # Runtime cycle state
        self.needs_server_change: bool = True
        self.server_change_failed: bool = False
        self.current_server_name: str = ""
        self.current_port: int = 0
        self.port_changed: bool = False
        self.last_handshake: int = 0

    def gateway_file(self) -> str:
        return f"/tmp/wg{self.wg_instance}_router"

    def info_file(self) -> str:
        return f"/tmp/wg{self.wg_instance}_piaserverinfo"

    def port_sig_file(self) -> str:
        return f"/tmp/wg{self.wg_instance}_piaportforwardsignature"

    def web_port_file(self) -> str:
        return f"/usr/local/www/wg{self.wg_instance}_port.txt"


class PIAWireguardManager:
    def __init__(
        self,
        config: Dict[str, Any],
        bridge: Optional[OPNsenseBridge] = None,
        state_dir: str = DEFAULT_STATE_DIR,
        ca_path: str = DEFAULT_CA_PATH,
        lock_path: str = DEFAULT_LOCK_PATH,
    ):
        self.config = config
        self.general = config.get("general", {})
        self.bridge = bridge or OPNsenseBridge()
        self.state_dir = state_dir
        self.ca_path = ca_path
        self.lock_path = lock_path
        self.token_file = os.path.join(state_dir, "token.json")
        self.status_file = os.path.join(state_dir, "status.json")
        self._server_list_cache: Optional[List[Dict[str, Any]]] = None

    # ---- HTTP helpers ----

    def _http_get_json(
        self,
        session: requests.Session,
        url: str,
        params: Optional[Dict[str, Any]] = None,
        timeout: int = 10,
    ) -> Any:
        try:
            resp = session.get(url, params=params, timeout=timeout)
        except requests.RequestException as exc:
            raise PIAError(f"GET {url} failed: {exc}") from exc
        if resp.status_code == 401:
            raise PIAUnauthorized(f"GET {url} returned 401 Unauthorized")
        if resp.status_code != 200:
            raise PIAError(f"GET {url} returned HTTP {resp.status_code}: {resp.text[:200]}")
        return resp.json()

    def _http_post_json(
        self,
        session: requests.Session,
        url: str,
        payload: Any,
        timeout: int = 10,
    ) -> Any:
        try:
            resp = session.post(
                url,
                data=json.dumps(payload),
                headers={"Content-Type": "application/json"},
                timeout=timeout,
            )
        except requests.RequestException as exc:
            raise PIAError(f"POST {url} failed: {exc}") from exc
        if resp.status_code == 401:
            raise PIAUnauthorized(f"POST {url} returned 401 Unauthorized")
        if resp.status_code == 429:
            raise PIARateLimited(f"POST {url} rate limited (HTTP 429)")
        if resp.status_code != 200:
            raise PIAError(f"POST {url} returned HTTP {resp.status_code}: {resp.text[:200]}")
        return resp.json()

    # ---- PIA server list & token cache ----

    def get_server_list(self, force: bool = False) -> List[Dict[str, Any]]:
        if self._server_list_cache is None or force:
            try:
                resp = requests.get(PIA_SERVER_LIST_URL, headers={"User-Agent": USER_AGENT}, timeout=15)
            except requests.RequestException as exc:
                raise PIAError(f"Failed to fetch PIA server list: {exc}") from exc
            if resp.status_code != 200:
                raise PIAError(f"PIA server list returned HTTP {resp.status_code}")
            self._server_list_cache = json.loads(resp.text.split("\n")[0])["regions"]
        return self._server_list_cache

    def region_supports_port_forward(self, region_id: str) -> Optional[bool]:
        for region in self.get_server_list():
            if region.get("id") == region_id:
                return region.get("port_forward")
        return None

    def _read_token_cache(self) -> Dict[str, Any]:
        try:
            with open(self.token_file, "r", encoding="utf-8") as handle:
                cache = json.load(handle)
        except (OSError, ValueError):
            return {}
        if not isinstance(cache, dict) or cache.get("username") != self.general.get("pia_username"):
            return {}
        return cache

    def _save_token_cache(self, cache: Dict[str, Any]) -> None:
        try:
            atomic_write_json(self.token_file, cache, mode=0o600)
        except OSError as exc:
            logger.warning("Could not save PIA token cache: %s", exc)

    def get_pia_token(self) -> str:
        now = int(time.time())
        cache = self._read_token_cache()
        fetched = int(cache.get("fetched", 0))
        if cache.get("token") and 0 <= now - fetched < TOKEN_MAX_AGE:
            logger.debug("Reusing cached PIA token (age %ds)", now - fetched)
            return str(cache["token"])

        retry_after = int(cache.get("retry_after", 0))
        if now < retry_after <= now + TOKEN_BACKOFF:
            until = time.strftime("%H:%M:%S", time.localtime(retry_after))
            raise PIARateLimited(f"PIA token API rate-limited; backing off until {until}")

        logger.debug("Requesting new PIA auth token")
        session = create_requests_session(verify=True)
        try:
            data = self._http_post_json(
                session,
                PIA_TOKEN_API_URL,
                {
                    "username": self.general["pia_username"],
                    "password": self.general["pia_password"],
                },
            )
        except PIARateLimited:
            self._save_token_cache(
                {"username": self.general["pia_username"], "retry_after": now + TOKEN_BACKOFF}
            )
            raise

        token = data.get("token", "")
        if not token:
            raise PIAError("PIA token API response did not contain a token.")
        self._save_token_cache(
            {"username": self.general["pia_username"], "token": token, "fetched": now}
        )
        return token

    def invalidate_token(self) -> None:
        cache = self._read_token_cache()
        cache.pop("token", None)
        cache.pop("fetched", None)
        self._save_token_cache(cache)

    # ---- Routing collision detection ----

    def check_ip_in_routes(self, ip: str, exempt_if: str) -> bool:
        try:
            result = subprocess.run(
                ["netstat", "-rWnf", "inet"],
                capture_output=True,
                text=True,
                check=True,
            )
        except (OSError, subprocess.CalledProcessError) as exc:
            logger.warning("Unable to inspect routing table via netstat: %s", exc)
            return False

        for line in result.stdout.splitlines()[3:]:
            cols = line.split()
            if len(cols) >= 6 and cols[0] == ip and cols[5] != exempt_if:
                return True
        return False

    # ---- Boot readiness wait ----

    def wait_until_ready(self, wait_seconds: int, stop_event: Optional[threading.Event] = None) -> bool:
        if wait_seconds <= 0:
            return True
        wait_seconds = min(wait_seconds, WAIT_MAXIMUM)
        started = time.monotonic()
        deadline = started + wait_seconds
        logger.info("Waiting up to %ds for internet connectivity and PIA API...", wait_seconds)

        while True:
            if stop_event and stop_event.is_set():
                return False
            try:
                self.get_server_list(force=True)
                elapsed = int(time.monotonic() - started)
                logger.info("Connectivity confirmed after %ds; settling %ds", elapsed, WAIT_SETTLE)
                if stop_event:
                    stop_event.wait(WAIT_SETTLE)
                    return not stop_event.is_set()
                time.sleep(WAIT_SETTLE)
                return True
            except PIAError as exc:
                logger.debug("Not ready yet: %s", exc)

            if time.monotonic() >= deadline:
                logger.warning("Timed out waiting %ds for connectivity", wait_seconds)
                return False

            if stop_event:
                stop_event.wait(WAIT_INTERVAL)
            else:
                time.sleep(WAIT_INTERVAL)

    # ---- PIA addKey & DIP ----

    def _pia_add_key(
        self,
        tunnel: TunnelRuntime,
        wg_cn: str,
        wg_ip: str,
        pubkey: str,
        token: str,
    ) -> Dict[str, Any]:
        override_dns(wg_cn, wg_ip)
        if tunnel.dip:
            session = create_requests_session(
                auth=(f"dedicated_ip_{tunnel.dip_token}", wg_ip),
                verify=self.ca_path,
            )
            params = {"pubkey": pubkey}
        else:
            session = create_requests_session(verify=self.ca_path)
            params = {"pt": token, "pubkey": pubkey}

        return self._http_get_json(session, f"https://{wg_cn}:1337/addKey", params=params)

    def _resolve_candidates(
        self,
        tunnel: TunnelRuntime,
        dip_session: Optional[requests.Session],
    ) -> Tuple[List[Dict[str, str]], str, Optional[bool]]:
        regions = self.get_server_list()
        if tunnel.dip:
            if dip_session is None:
                raise PIAError("DIP session not initialized.")
            dip_resp = self._http_post_json(
                dip_session,
                PIA_DIP_API_URL,
                {"tokens": [tunnel.dip_token]},
            )
            dip_info = dip_resp[0]
            if dip_info.get("status") != "active":
                raise PIAError(f"PIA Dedicated IP for '{tunnel.name}' is not active.")
            region_id = dip_info["id"]
            region_pf = None
            for region in regions:
                if region.get("id") == region_id:
                    region_pf = region.get("port_forward")
                    break
            return [{"cn": dip_info["cn"], "ip": dip_info["ip"]}], region_id, region_pf

        for region in regions:
            if region.get("id") == tunnel.region_id:
                candidates = region.get("servers", {}).get("wg", [])
                return candidates, region["id"], region.get("port_forward")

        raise PIAError(f"PIA region '{tunnel.region_id}' not found for tunnel '{tunnel.name}'.")

    # ---- Port sync integrations (qBittorrent / Webhook / Post-Config Script) ----

    def _sync_state_path(self, tunnel_name: str) -> str:
        return os.path.join(self.state_dir, f"sync_{tunnel_name}.json")

    def _get_last_synced_port(self, tunnel_name: str) -> Optional[int]:
        try:
            with open(self._sync_state_path(tunnel_name), "r", encoding="utf-8") as handle:
                data = json.load(handle)
                return int(data.get("port", 0))
        except (OSError, ValueError, TypeError):
            return None

    def _save_last_synced_port(self, tunnel_name: str, port: int) -> None:
        try:
            atomic_write_json(
                self._sync_state_path(tunnel_name),
                {"port": port, "synced_at": int(time.time())},
                mode=0o600,
            )
        except OSError as exc:
            logger.warning("Could not write port sync state for '%s': %s", tunnel_name, exc)

    def sync_qbittorrent(self, tunnel: TunnelRuntime, port: int) -> bool:
        if not tunnel.qbit_url:
            return False
        session = requests.Session()
        headers = {"Referer": tunnel.qbit_url, "Origin": tunnel.qbit_url, "User-Agent": USER_AGENT}
        try:
            if tunnel.qbit_username:
                login_resp = session.post(
                    f"{tunnel.qbit_url}/api/v2/auth/login",
                    data={"username": tunnel.qbit_username, "password": tunnel.qbit_password},
                    headers=headers,
                    timeout=10,
                )
                if login_resp.status_code != 200 or "ok" not in login_resp.text.lower():
                    logger.error(
                        "qBittorrent login failed for tunnel '%s' (HTTP %s)",
                        tunnel.name,
                        login_resp.status_code,
                    )
                    return False

            pref_resp = session.post(
                f"{tunnel.qbit_url}/api/v2/app/setPreferences",
                data={"json": json.dumps({"listen_port": int(port)})},
                headers=headers,
                timeout=10,
            )
            if pref_resp.status_code != 200:
                logger.error(
                    "qBittorrent setPreferences failed for tunnel '%s' (HTTP %s: %s)",
                    tunnel.name,
                    pref_resp.status_code,
                    pref_resp.text[:200],
                )
                return False

            logger.info("Synced forwarded port %d to qBittorrent (%s) for '%s'", port, tunnel.qbit_url, tunnel.name)
            return True
        except requests.RequestException as exc:
            logger.error("qBittorrent port sync error for '%s': %s", tunnel.name, exc)
            return False

    def sync_webhook(self, tunnel: TunnelRuntime, port: int, event: str) -> bool:
        if not tunnel.webhook_url:
            return False
        headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT}
        if tunnel.webhook_header and ":" in tunnel.webhook_header:
            k, v = tunnel.webhook_header.split(":", 1)
            headers[k.strip()] = v.strip()

        payload = {
            "instance": tunnel.name,
            "interface": tunnel.interface,
            "server": tunnel.current_server_name,
            "port": port,
            "event": event,
            "timestamp": int(time.time()),
        }
        try:
            resp = requests.post(tunnel.webhook_url, json=payload, headers=headers, timeout=10)
            if 200 <= resp.status_code < 300:
                logger.info("Delivered webhook (%s, port=%d) for '%s'", event, port, tunnel.name)
                return True
            logger.error(
                "Webhook failed for '%s' (HTTP %s: %s)",
                tunnel.name,
                resp.status_code,
                resp.text[:200],
            )
            return False
        except requests.RequestException as exc:
            logger.error("Webhook request error for '%s': %s", tunnel.name, exc)
            return False

    def run_post_config_script(self, tunnel: TunnelRuntime) -> None:
        if not tunnel.post_config_script:
            return
        cmd = [tunnel.post_config_script, tunnel.name]
        if tunnel.current_port:
            cmd.append(str(tunnel.current_port))
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            if res.returncode != 0:
                logger.warning(
                    "Post-config script '%s' exited %d: %s",
                    tunnel.post_config_script,
                    res.returncode,
                    res.stderr.strip() or res.stdout.strip(),
                )
            else:
                logger.debug("Post-config script '%s' succeeded for '%s'", tunnel.post_config_script, tunnel.name)
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("Failed to run post-config script '%s': %s", tunnel.post_config_script, exc)

    # ---- Status persistence ----

    def _write_status(self, tunnels: List[TunnelRuntime], now: int) -> None:
        payload: Dict[str, Any] = {"updated_at": now, "tunnels": {}}
        for t in tunnels:
            handshake_age = (now - t.last_handshake) if t.last_handshake > 0 else None
            if t.server_change_failed:
                status = "error"
            elif handshake_age is not None and handshake_age <= 300:
                status = "online"
            elif handshake_age is not None:
                status = "stale"
            elif t.current_server_name:
                status = "connecting"
            else:
                status = "offline"

            payload["tunnels"][t.name] = {
                "interface": t.interface,
                "server": t.current_server_name,
                "status": status,
                "port": str(t.current_port) if t.current_port else "",
                "handshake_epoch": t.last_handshake,
                "handshake": f"{handshake_age}s ago" if handshake_age is not None else "Never",
                "region": t.region_id,
            }
        try:
            atomic_write_json(self.status_file, payload, mode=0o644)
        except OSError as exc:
            logger.warning("Failed to write status file %s: %s", self.status_file, exc)

    # ---- Core reconciliation cycle ----

    def run_once(self, change_server: Optional[str] = None) -> bool:
        if not self.general.get("enabled", False):
            logger.info("PIA WireGuard is disabled in configuration; skipping run.")
            return True

        prefix = self.general.get("wg_prefix", "pia")
        enabled_cfgs = [t for t in self.config.get("tunnels", []) if t.get("enabled", True)]
        if not enabled_cfgs:
            logger.info("No enabled PIA WireGuard tunnels configured.")
            self._write_status([], int(time.time()))
            return True

        tunnels: List[TunnelRuntime] = []
        for tcfg in enabled_cfgs:
            tunnel = TunnelRuntime(prefix, tcfg)
            info = self.bridge.ensure_tunnel(tunnel.wg_instance_name, tunnel.wg_peer_name, tunnel.wg_port)
            tunnel.server_uuid = info["server_uuid"]
            tunnel.peer_uuid = info["peer_uuid"]
            tunnel.wg_instance = str(info["wg_instance"])
            tunnel.interface = info["interface"]
            tunnel.server_pubkey = info.get("server_pubkey", "")
            tunnel.peer_pubkey = info.get("peer_pubkey", "")
            tunnels.append(tunnel)

        # Evaluate handshake health
        now = int(time.time())
        wg_records = self.bridge.show_wireguard()
        peer_by_pubkey = {
            rec["public-key"]: rec for rec in wg_records if rec.get("type") == "peer" and rec.get("public-key")
        }

        for tunnel in tunnels:
            # Load cached server name/port if available
            if os.path.isfile(tunnel.info_file()):
                try:
                    with open(tunnel.info_file(), "r", encoding="utf-8") as fh:
                        tunnel.current_server_name = json.load(fh).get("server_name", "")
                except (OSError, ValueError):
                    pass
            if os.path.isfile(tunnel.port_sig_file()):
                try:
                    with open(tunnel.port_sig_file(), "r", encoding="utf-8") as fh:
                        tunnel.current_port = int(json.load(fh).get("port", 0))
                except (OSError, ValueError, TypeError):
                    pass

            peer_rec = peer_by_pubkey.get(tunnel.peer_pubkey)
            if peer_rec is not None:
                tunnel.last_handshake = int(peer_rec.get("latest-handshake", 0))
                age = now - tunnel.last_handshake if tunnel.last_handshake > 0 else HANDSHAKE_MAX_AGE + 1
                if change_server in (tunnel.name, "all"):
                    logger.info("Tunnel '%s': forced server rotation requested", tunnel.name)
                    tunnel.needs_server_change = True
                elif age > HANDSHAKE_MAX_AGE:
                    logger.info("Tunnel '%s': handshake stale (%ds ago); rebuilding", tunnel.name, age)
                    tunnel.needs_server_change = True
                elif not os.path.isfile(tunnel.gateway_file()):
                    logger.info("Tunnel '%s': gateway file missing (post-reboot); rebuilding", tunnel.name)
                    tunnel.needs_server_change = True
                else:
                    logger.debug("Tunnel '%s': healthy (handshake %ds ago)", tunnel.name, age)
                    tunnel.needs_server_change = False
            else:
                logger.info("Tunnel '%s': peer not yet active; configuring", tunnel.name)
                tunnel.needs_server_change = True

        # Prepare DIP session once if any DIP tunnel needs rotation
        dip_session: Optional[requests.Session] = None
        if any(t.needs_server_change and t.dip for t in tunnels):
            token = self.get_pia_token()
            ca_verify = DEFAULT_SYSTEM_CA if os.path.isfile(DEFAULT_SYSTEM_CA) else True
            dip_session = create_requests_session(
                headers={"Authorization": f"Token {token}", "Content-Type": "application/json"},
                verify=ca_verify,
            )

        assigned_vips = set()
        tunnel_gateway = (self.general.get("tunnel_gateway") or "").strip()

        # Reconfigure tunnels needing a server change
        for tunnel in tunnels:
            if not tunnel.needs_server_change:
                continue
            try:
                candidates, region_id, region_pf = self._resolve_candidates(tunnel, dip_session)
                if not candidates:
                    logger.error("Tunnel '%s': no PIA WireGuard servers listed for region '%s'", tunnel.name, region_id)
                    tunnel.server_change_failed = True
                    continue

                if tunnel.port_forward and region_pf is False:
                    logger.warning(
                        "Tunnel '%s': region '%s' does not support port forwarding; disabling PF for this run",
                        tunnel.name,
                        region_id,
                    )
                    tunnel.port_forward = False

                pia_token = "" if tunnel.dip else self.get_pia_token()
                new_keypair = self.bridge.gen_keypair()

                selected_info = None
                selected_cn = ""
                tried: List[str] = []

                for cand in candidates:
                    wg_cn = cand["cn"]
                    wg_ip = cand["ip"]
                    tried.append(wg_cn)

                    if tunnel_gateway:
                        self.bridge.upsert_route(tunnel.wg_peer_name, f"{wg_ip}/32", tunnel_gateway)

                    try:
                        cand_info = self._pia_add_key(tunnel, wg_cn, wg_ip, new_keypair["pubkey"], pia_token)
                    except PIAUnauthorized:
                        if not tunnel.dip:
                            self.invalidate_token()
                        raise

                    vip = cand_info["server_vip"]
                    if vip in assigned_vips or self.check_ip_in_routes(vip, tunnel.interface):
                        logger.warning(
                            "Tunnel '%s': gateway VIP %s on %s clashes with another tunnel; trying next server",
                            tunnel.name,
                            vip,
                            wg_cn,
                        )
                        continue

                    selected_info = cand_info
                    selected_cn = wg_cn
                    break

                if selected_info is None:
                    logger.error(
                        "Tunnel '%s': all candidate servers in '%s' (%s) had VIP collisions",
                        tunnel.name,
                        region_id,
                        ", ".join(tried),
                    )
                    tunnel.server_change_failed = True
                    continue

                assigned_vips.add(selected_info["server_vip"])
                selected_info["server_name"] = selected_cn
                selected_info["region_id"] = region_id
                selected_info["region_port_forward"] = region_pf
                atomic_write_json(tunnel.info_file(), selected_info, mode=0o600)

                self.bridge.apply_tunnel(
                    {
                        "server_uuid": tunnel.server_uuid,
                        "peer_uuid": tunnel.peer_uuid,
                        "wg_port": tunnel.wg_port,
                        "pubkey": new_keypair["pubkey"],
                        "privkey": new_keypair["privkey"],
                        "peer_ip": selected_info["peer_ip"],
                        "server_vip": selected_info["server_vip"],
                        "server_ip": selected_info["server_ip"],
                        "server_port": selected_info["server_port"],
                        "server_key": selected_info["server_key"],
                    }
                )

                with open(tunnel.gateway_file(), "w", encoding="utf-8") as gw_fh:
                    gw_fh.write(selected_info["server_vip"])

                self.bridge.inform_newip(tunnel.interface)
                tunnel.current_server_name = selected_cn
                tunnel.peer_pubkey = selected_info["server_key"]
                logger.info(
                    "Tunnel '%s' (%s) connected to PIA server %s (%s)",
                    tunnel.name,
                    tunnel.interface,
                    selected_cn,
                    selected_info["server_ip"],
                )
            except PIAError as exc:
                logger.error("Tunnel '%s' configuration failed: %s", tunnel.name, exc)
                tunnel.server_change_failed = True

        # Wait briefly before port-forward API calls if any PF tunnel just changed server
        if any(t.port_forward and t.needs_server_change and not t.server_change_failed for t in tunnels):
            logger.debug("Waiting 10s for WireGuard tunnel(s) to settle before port-forwarding requests")
            time.sleep(10)

        # Process port forwarding for each tunnel
        for tunnel in tunnels:
            if not tunnel.port_forward or tunnel.server_change_failed:
                continue
            try:
                self._process_port_forward(tunnel, now)
            except PIAError as exc:
                logger.error("Port forwarding failed for tunnel '%s': %s", tunnel.name, exc)

        # Sync ports (qBittorrent / Webhook) and post-config scripts
        for tunnel in tunnels:
            if tunnel.server_change_failed:
                continue
            self._run_integrations(tunnel)

        # Refresh handshake timestamps for status output
        try:
            post_records = self.bridge.show_wireguard()
            post_peers = {
                r["public-key"]: r for r in post_records if r.get("type") == "peer" and r.get("public-key")
            }
            for tunnel in tunnels:
                rec = post_peers.get(tunnel.peer_pubkey)
                if rec:
                    tunnel.last_handshake = int(rec.get("latest-handshake", 0))
        except PIAError:
            pass

        self._write_status(tunnels, int(time.time()))
        return not any(t.server_change_failed for t in tunnels)

    def _process_port_forward(self, tunnel: TunnelRuntime, now: int) -> None:
        if not os.path.isfile(tunnel.info_file()):
            raise PIAError(f"Missing server info file {tunnel.info_file()}")
        with open(tunnel.info_file(), "r", encoding="utf-8") as fh:
            server_info = json.load(fh)

        region_pf = server_info.get("region_port_forward")
        if region_pf is None:
            rid = server_info.get("region_id", "" if tunnel.dip else tunnel.region_id)
            if rid:
                region_pf = self.region_supports_port_forward(rid)
                if region_pf is not None:
                    server_info["region_id"] = rid
                    server_info["region_port_forward"] = region_pf
                    atomic_write_json(tunnel.info_file(), server_info, mode=0o600)
        if region_pf is False:
            logger.warning("Tunnel '%s': connected region does not support port forwarding", tunnel.name)
            return

        sig: Optional[Dict[str, Any]] = None
        new_port_required = tunnel.needs_server_change
        port_refresh = False

        if os.path.isfile(tunnel.port_sig_file()):
            try:
                with open(tunnel.port_sig_file(), "r", encoding="utf-8") as fh:
                    sig = json.load(fh)
            except (OSError, ValueError):
                new_port_required = True
        else:
            new_port_required = True

        if sig is not None and not new_port_required:
            expiry_raw = str(sig.get("expires_at", ""))
            if "." in expiry_raw:
                expiry_raw = expiry_raw.split(".")[0].replace("T", " ").replace("Z", "")
            else:
                expiry_raw = expiry_raw.replace("T", " ").replace("Z", "")
            try:
                expiry_dt = datetime.datetime.strptime(expiry_raw, "%Y-%m-%d %H:%M:%S")
                now_utc = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
                if (expiry_dt - now_utc).days <= 1:
                    logger.info("Tunnel '%s': forwarded port expiring soon; requesting new port", tunnel.name)
                    new_port_required = True
            except ValueError:
                new_port_required = True

            refresh_age = now - int(sig.get("refresh_epoch", 0))
            if refresh_age > PORT_REFRESH_AGE:
                port_refresh = True

        pf_session = create_requests_session(verify=self.ca_path)
        override_dns(server_info["server_name"], server_info["server_vip"])

        if new_port_required:
            port_refresh = True
            token = self.get_pia_token()
            try:
                sig = self._http_get_json(
                    pf_session,
                    f"https://{server_info['server_name']}:19999/getSignature",
                    params={"token": token},
                )
            except PIAUnauthorized:
                self.invalidate_token()
                raise
            if sig.get("status") != "OK":
                raise PIAError(f"getSignature returned non-OK status: {sig}")
            payload_info = json.loads(base64.b64decode(sig["payload"]).decode("utf-8"))
            sig["expires_at"] = payload_info["expires_at"]
            sig["port"] = int(payload_info["port"])
            tunnel.current_port = int(sig["port"])
            tunnel.port_changed = True
            logger.info("Tunnel '%s': allocated forwarded port %d", tunnel.name, tunnel.current_port)

        if port_refresh and sig is not None:
            bind_resp = self._http_get_json(
                pf_session,
                f"https://{server_info['server_name']}:19999/bindPort",
                params={"payload": sig["payload"], "signature": sig["signature"]},
            )
            if bind_resp.get("status") != "OK":
                if os.path.isfile(tunnel.port_sig_file()):
                    os.remove(tunnel.port_sig_file())
                raise PIAError(f"bindPort returned non-OK status: {bind_resp}")

            sig["refresh_epoch"] = now
            atomic_write_json(tunnel.port_sig_file(), sig, mode=0o600)
            tunnel.current_port = int(sig["port"])
            logger.debug("Tunnel '%s': refreshed port %d lease", tunnel.name, tunnel.current_port)

        if tunnel.current_port:
            if self.general.get("publish_port_file", False):
                try:
                    with open(tunnel.web_port_file(), "w", encoding="utf-8") as fh:
                        fh.write(str(tunnel.current_port))
                except OSError as exc:
                    logger.warning("Could not write web port file %s: %s", tunnel.web_port_file(), exc)

            if new_port_required:
                res = self.bridge.upsert_port_alias(
                    tunnel.port_alias_name,
                    tunnel.current_port,
                    f"PIA WireGuard forwarded port for instance {tunnel.name}",
                )
                if res.get("changed"):
                    logger.info(
                        "Updated firewall alias '%s' to port %d",
                        tunnel.port_alias_name,
                        tunnel.current_port,
                    )

    def _run_integrations(self, tunnel: TunnelRuntime) -> None:
        port = tunnel.current_port
        last_synced = self._get_last_synced_port(tunnel.name)
        port_needs_sync = port > 0 and (tunnel.port_changed or last_synced != port)

        if tunnel.port_sync_type == "qbittorrent" and port_needs_sync:
            if self.sync_qbittorrent(tunnel, port):
                self._save_last_synced_port(tunnel.name, port)
        elif tunnel.port_sync_type == "webhook" and (port_needs_sync or tunnel.needs_server_change):
            event = "port_updated" if port_needs_sync else "server_changed"
            if self.sync_webhook(tunnel, port, event) and port > 0:
                self._save_last_synced_port(tunnel.name, port)

        if tunnel.post_config_script and (tunnel.needs_server_change or tunnel.port_changed):
            self.run_post_config_script(tunnel)


def acquire_lock(lock_path: str):
    parent = os.path.dirname(lock_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    handle = open(lock_path, "a+", encoding="utf-8")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.seek(0)
        holder = handle.read().strip()
        handle.close()
        raise PIAError(f"Another run is already in progress (pid {holder})")
    handle.seek(0)
    handle.truncate()
    handle.write(str(os.getpid()))
    handle.flush()
    return handle


def load_config(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    validate_config(cfg)
    return cfg


def main(argv: Optional[List[str]] = None) -> int:
    # Work around requests env var overriding explicit CA/verify settings
    os.environ.pop("REQUESTS_CA_BUNDLE", None)

    parser = argparse.ArgumentParser(description="OPNsense PIA WireGuard manager")
    parser.add_argument("-c", "--config", default=DEFAULT_CONFIG_PATH, help="Path to JSON config")
    parser.add_argument("--daemon", action="store_true", help="Run continuously in background loop")
    parser.add_argument("--changeserver", metavar="NAME", help="Force server rotation for tunnel NAME or 'all'")
    parser.add_argument("--wait", metavar="SECONDS", type=int, help="Wait for WAN/API readiness before running")
    parser.add_argument("--debug", action="store_true", help="Enable debug logging")
    parser.add_argument("--stdout", action="store_true", help="Log to stdout in addition to syslog")
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
    except (OSError, ValueError) as exc:
        configure_logging(debug=args.debug, use_syslog=True, to_stdout=True)
        logger.error("Configuration error (%s): %s", args.config, exc)
        return 1

    general = config.get("general", {})
    debug = args.debug or bool(general.get("debug", False))
    configure_logging(debug=debug, use_syslog=True, to_stdout=args.stdout or not args.daemon)

    stop_event = threading.Event()

    def _handle_signal(signum, _frame):
        logger.info("Received signal %d; shutting down cleanly", signum)
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    manager = PIAWireguardManager(config)

    if args.daemon:
        check_interval = max(60, int(general.get("check_interval", 300)))
        boot_wait = args.wait if args.wait is not None else int(general.get("boot_wait", 300))
        logger.info("Starting PIA WireGuard daemon (interval=%ds, boot_wait=%ds)", check_interval, boot_wait)

        if boot_wait > 0:
            manager.wait_until_ready(boot_wait, stop_event=stop_event)

        while not stop_event.is_set():
            try:
                # Reload config on each tick so template updates take effect cleanly
                config = load_config(args.config)
                manager = PIAWireguardManager(config)
                check_interval = max(60, int(config.get("general", {}).get("check_interval", 300)))
                lock_fh = acquire_lock(manager.lock_path)
                try:
                    manager.run_once()
                finally:
                    lock_fh.close()
            except PIAError as exc:
                logger.warning("Daemon cycle skipped/failed: %s", exc)
            except Exception as exc:  # pragma: no cover
                logger.exception("Unexpected error in daemon cycle: %s", exc)

            stop_event.wait(check_interval)

        logger.info("PIA WireGuard daemon stopped")
        return 0

    # One-shot mode (manual check, boot hook, or server rotation)
    if args.wait is not None and args.wait > 0:
        if not manager.wait_until_ready(args.wait, stop_event=stop_event):
            return 1

    try:
        lock_fh = acquire_lock(manager.lock_path)
    except PIAError as exc:
        logger.warning("Skipping run: %s", exc)
        return 0

    try:
        ok = manager.run_once(change_server=args.changeserver)
        return 0 if ok else 1
    except PIAError as exc:
        logger.error("Run failed: %s", exc)
        return 1
    finally:
        lock_fh.close()


if __name__ == "__main__":
    sys.exit(main())
