import base64
import json
import os
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

SCRIPTS_DIR = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        "..",
        "net",
        "pia-wireguard",
        "src",
        "opnsense",
        "scripts",
        "OPNsense",
        "PIAWireguard",
    )
)
sys.path.insert(0, SCRIPTS_DIR)

import list_regions  # noqa: E402
import pia_wireguard  # noqa: E402
import status as wg_status  # noqa: E402


class FakeBridge:
    def __init__(self, wg_records=None):
        self.wg_records = wg_records if wg_records is not None else []
        self.applied_tunnels = []
        self.routes = []
        self.aliases = []
        self.newips = []
        self._key_seq = 0

    def ensure_tunnel(self, instance_name, peer_name, wg_port):
        return {
            "status": "ok",
            "server_uuid": f"srv-{instance_name}",
            "peer_uuid": f"peer-{peer_name}",
            "wg_instance": "0",
            "interface": "wg0",
            "server_pubkey": "OLD_SERVER_PUBKEY",
            "peer_pubkey": "EXISTING_PEER_PUBKEY",
            "gateway": "10.0.0.1",
        }

    def gen_keypair(self):
        self._key_seq += 1
        return {
            "status": "ok",
            "pubkey": f"PUBKEY_{self._key_seq}",
            "privkey": f"PRIVKEY_{self._key_seq}",
        }

    def show_wireguard(self):
        return list(self.wg_records)

    def apply_tunnel(self, params):
        self.applied_tunnels.append(params)
        return {"status": "ok"}

    def upsert_route(self, descr, network, gateway):
        self.routes.append((descr, network, gateway))
        return {"status": "ok", "changed": True}

    def upsert_port_alias(self, name, port, description):
        self.aliases.append((name, int(port), description))
        return {"status": "ok", "changed": True}

    def inform_newip(self, interface):
        self.newips.append(interface)
        return {"status": "ok"}


def sample_config(port_sync_type="none", **overrides):
    tunnel = {
        "enabled": True,
        "name": "london",
        "region_id": "uk",
        "wg_port": "51815",
        "port_forward": True,
        "dip": False,
        "dip_token": "",
        "port_sync_type": port_sync_type,
        "qbit_url": "http://192.168.1.50:8080",
        "qbit_username": "admin",
        "qbit_password": "secret",
        "webhook_url": "https://hook.local/pia",
        "webhook_header": "Authorization: Bearer tok123",
        "post_config_script": "",
    }
    tunnel.update(overrides)
    return {
        "general": {
            "enabled": True,
            "pia_username": "p1234567",
            "pia_password": "password123",
            "wg_prefix": "pia",
            "check_interval": 300,
            "boot_wait": 0,
            "tunnel_gateway": "",
            "publish_port_file": False,
            "debug": False,
        },
        "tunnels": [tunnel],
    }


class TestValidationAndRegions(unittest.TestCase):
    def test_valid_config_passes(self):
        pia_wireguard.validate_config(sample_config())

    def test_duplicate_wg_port_rejected(self):
        cfg = sample_config()
        second = dict(cfg["tunnels"][0], name="amsterdam")
        cfg["tunnels"].append(second)
        with self.assertRaises(ValueError):
            pia_wireguard.validate_config(cfg)

    def test_duplicate_name_rejected(self):
        cfg = sample_config()
        second = dict(cfg["tunnels"][0], wg_port="51816")
        cfg["tunnels"].append(second)
        with self.assertRaises(ValueError):
            pia_wireguard.validate_config(cfg)

    def test_dip_requires_token(self):
        cfg = sample_config(dip=True, dip_token="")
        with self.assertRaises(ValueError):
            pia_wireguard.validate_config(cfg)

    def test_disabled_service_skips_credential_check(self):
        cfg = sample_config()
        cfg["general"]["enabled"] = False
        cfg["general"]["pia_username"] = ""
        cfg["general"]["pia_password"] = ""
        pia_wireguard.validate_config(cfg)

    def test_format_regions_labels(self):
        raw = [
            {"id": "us_east", "name": "US East", "port_forward": False, "geo": False},
            {"id": "uk", "name": "UK London", "port_forward": True, "geo": False},
            {"id": "de_berlin", "name": "DE Berlin", "port_forward": True, "geo": True},
        ]
        formatted = list_regions.format_regions(raw)
        self.assertEqual(formatted["us_east"], "US East")
        self.assertEqual(formatted["uk"], "UK London [PF]")
        self.assertEqual(formatted["de_berlin"], "DE Berlin [PF / Geo]")


class TestPIAManagerWorkflow(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.state_dir = self.tmpdir.name
        self.lock_path = os.path.join(self.state_dir, "test.lock")

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_token_cache_reuse_and_invalidation(self):
        cfg = sample_config()
        mgr = pia_wireguard.PIAWireguardManager(
            cfg, bridge=FakeBridge(), state_dir=self.state_dir, lock_path=self.lock_path
        )

        with patch.object(mgr, "_http_post_json", return_value={"token": "TOK_ABC"}) as mock_post:
            t1 = mgr.get_pia_token()
            t2 = mgr.get_pia_token()
            self.assertEqual(t1, "TOK_ABC")
            self.assertEqual(t2, "TOK_ABC")
            self.assertEqual(mock_post.call_count, 1)

            mgr.invalidate_token()
            mock_post.return_value = {"token": "TOK_NEW"}
            t3 = mgr.get_pia_token()
            self.assertEqual(t3, "TOK_NEW")
            self.assertEqual(mock_post.call_count, 2)

    def test_rate_limit_backoff(self):
        cfg = sample_config()
        mgr = pia_wireguard.PIAWireguardManager(
            cfg, bridge=FakeBridge(), state_dir=self.state_dir, lock_path=self.lock_path
        )

        with patch.object(mgr, "_http_post_json", side_effect=pia_wireguard.PIARateLimited("429")):
            with self.assertRaises(pia_wireguard.PIARateLimited):
                mgr.get_pia_token()

        # Second call should back off without hitting HTTP again
        with patch.object(mgr, "_http_post_json") as mock_post:
            with self.assertRaises(pia_wireguard.PIARateLimited):
                mgr.get_pia_token()
            mock_post.assert_not_called()

    def test_full_tunnel_setup_port_forward_and_qbit_sync(self):
        cfg = sample_config(port_sync_type="qbittorrent")
        cfg["general"]["tunnel_gateway"] = "WAN2_DHCP"
        bridge = FakeBridge(wg_records=[])
        mgr = pia_wireguard.PIAWireguardManager(
            cfg, bridge=bridge, state_dir=self.state_dir, lock_path=self.lock_path
        )

        # Redirect /tmp file paths inside TunnelRuntime to our temporary directory
        tmp_gw = os.path.join(self.state_dir, "wg0_router")
        tmp_info = os.path.join(self.state_dir, "wg0_info")
        tmp_sig = os.path.join(self.state_dir, "wg0_sig")

        pf_payload = base64.b64encode(
            json.dumps({"port": 41823, "expires_at": "2099-01-01T00:00:00.000000Z"}).encode()
        ).decode()

        def fake_get_json(session, url, params=None, timeout=10):
            if "/addKey" in url:
                return {
                    "status": "OK",
                    "peer_ip": "10.20.30.40",
                    "server_vip": "10.20.0.1",
                    "server_ip": "198.51.100.10",
                    "server_port": 1337,
                    "server_key": "PIA_SERVER_PUBKEY",
                }
            if "/getSignature" in url:
                return {"status": "OK", "payload": pf_payload, "signature": "SIG123"}
            if "/bindPort" in url:
                return {"status": "OK", "message": "port is bound"}
            raise AssertionError(f"Unexpected GET {url}")

        regions = [
            {
                "id": "uk",
                "name": "UK London",
                "port_forward": True,
                "servers": {"wg": [{"cn": "london401", "ip": "198.51.100.10"}]},
            }
        ]

        with (
            patch.object(pia_wireguard.TunnelRuntime, "gateway_file", return_value=tmp_gw),
            patch.object(pia_wireguard.TunnelRuntime, "info_file", return_value=tmp_info),
            patch.object(pia_wireguard.TunnelRuntime, "port_sig_file", return_value=tmp_sig),
            patch.object(mgr, "get_server_list", return_value=regions),
            patch.object(mgr, "get_pia_token", return_value="TOKEN_XYZ"),
            patch.object(mgr, "_http_get_json", side_effect=fake_get_json),
            patch.object(mgr, "check_ip_in_routes", return_value=False),
            patch.object(mgr, "sync_qbittorrent", return_value=True) as mock_qbit,
            patch("pia_wireguard.time.sleep", return_value=None),
        ):
            ok = mgr.run_once()

        self.assertTrue(ok)
        self.assertEqual(len(bridge.routes), 1)
        self.assertEqual(bridge.routes[0], ("pia-london-server", "198.51.100.10/32", "WAN2_DHCP"))
        self.assertEqual(len(bridge.applied_tunnels), 1)
        self.assertEqual(bridge.applied_tunnels[0]["peer_ip"], "10.20.30.40")
        self.assertEqual(bridge.newips, ["wg0"])
        self.assertEqual(bridge.aliases[0][0], "pia_london_port")
        self.assertEqual(bridge.aliases[0][1], 41823)
        mock_qbit.assert_called_once()
        self.assertEqual(mock_qbit.call_args[0][1], 41823)
        self.assertEqual(mgr._get_last_synced_port("london"), 41823)

        # Verify status file was persisted
        with open(mgr.status_file, "r", encoding="utf-8") as fh:
            st = json.load(fh)
        self.assertEqual(st["tunnels"]["london"]["server"], "london401")
        self.assertEqual(st["tunnels"]["london"]["port"], "41823")

    def test_qbittorrent_http_calls(self):
        cfg = sample_config(port_sync_type="qbittorrent")
        mgr = pia_wireguard.PIAWireguardManager(
            cfg, bridge=FakeBridge(), state_dir=self.state_dir, lock_path=self.lock_path
        )
        tunnel = pia_wireguard.TunnelRuntime("pia", cfg["tunnels"][0])

        mock_session = MagicMock()
        login_resp = MagicMock(status_code=200, text="Ok.")
        pref_resp = MagicMock(status_code=200, text="")
        mock_session.post.side_effect = [login_resp, pref_resp]

        with patch("pia_wireguard.requests.Session", return_value=mock_session):
            self.assertTrue(mgr.sync_qbittorrent(tunnel, 54321))

        self.assertEqual(mock_session.post.call_count, 2)
        pref_call = mock_session.post.call_args_list[1]
        self.assertTrue(pref_call[0][0].endswith("/api/v2/app/setPreferences"))
        self.assertEqual(json.loads(pref_call[1]["data"]["json"]), {"listen_port": 54321})

    def test_webhook_http_call(self):
        cfg = sample_config(port_sync_type="webhook")
        mgr = pia_wireguard.PIAWireguardManager(
            cfg, bridge=FakeBridge(), state_dir=self.state_dir, lock_path=self.lock_path
        )
        tunnel = pia_wireguard.TunnelRuntime("pia", cfg["tunnels"][0])
        tunnel.interface = "wg0"
        tunnel.current_server_name = "london401"

        mock_resp = MagicMock(status_code=200, text="ok")
        with patch("pia_wireguard.requests.post", return_value=mock_resp) as mock_post:
            self.assertTrue(mgr.sync_webhook(tunnel, 44444, "port_updated"))

        kwargs = mock_post.call_args[1]
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer tok123")
        self.assertEqual(kwargs["json"]["port"], 44444)
        self.assertEqual(kwargs["json"]["instance"], "london")

    def test_vip_collision_falls_back_to_second_server(self):
        cfg = sample_config(port_forward=False)
        bridge = FakeBridge(wg_records=[])
        mgr = pia_wireguard.PIAWireguardManager(
            cfg, bridge=bridge, state_dir=self.state_dir, lock_path=self.lock_path
        )
        tmp_gw = os.path.join(self.state_dir, "wg0_router")
        tmp_info = os.path.join(self.state_dir, "wg0_info")

        regions = [
            {
                "id": "uk",
                "name": "UK London",
                "port_forward": True,
                "servers": {
                    "wg": [
                        {"cn": "london401", "ip": "198.51.100.1"},
                        {"cn": "london402", "ip": "198.51.100.2"},
                    ]
                },
            }
        ]

        def fake_add_key(session, url, params=None, timeout=10):
            if "london401" in url:
                return {
                    "status": "OK",
                    "peer_ip": "10.20.1.2",
                    "server_vip": "10.20.0.1",
                    "server_ip": "198.51.100.1",
                    "server_port": 1337,
                    "server_key": "KEY_1",
                }
            return {
                "status": "OK",
                "peer_ip": "10.20.2.2",
                "server_vip": "10.20.0.2",
                "server_ip": "198.51.100.2",
                "server_port": 1337,
                "server_key": "KEY_2",
            }

        def fake_route_check(ip, exempt_if):
            return ip == "10.20.0.1"

        with (
            patch.object(pia_wireguard.TunnelRuntime, "gateway_file", return_value=tmp_gw),
            patch.object(pia_wireguard.TunnelRuntime, "info_file", return_value=tmp_info),
            patch.object(mgr, "get_server_list", return_value=regions),
            patch.object(mgr, "get_pia_token", return_value="TOK"),
            patch.object(mgr, "_http_get_json", side_effect=fake_add_key),
            patch.object(mgr, "check_ip_in_routes", side_effect=fake_route_check),
        ):
            self.assertTrue(mgr.run_once())

        self.assertEqual(len(bridge.applied_tunnels), 1)
        self.assertEqual(bridge.applied_tunnels[0]["server_ip"], "198.51.100.2")
        self.assertEqual(bridge.applied_tunnels[0]["server_vip"], "10.20.0.2")

    def test_healthy_tunnel_skips_server_change_and_refreshes_port(self):
        now = int(time.time())
        cfg = sample_config(port_forward=True)
        bridge = FakeBridge(
            wg_records=[
                {
                    "type": "peer",
                    "public-key": "EXISTING_PEER_PUBKEY",
                    "latest-handshake": now - 30,
                }
            ]
        )
        mgr = pia_wireguard.PIAWireguardManager(
            cfg, bridge=bridge, state_dir=self.state_dir, lock_path=self.lock_path
        )
        tmp_gw = os.path.join(self.state_dir, "wg0_router")
        tmp_info = os.path.join(self.state_dir, "wg0_info")
        tmp_sig = os.path.join(self.state_dir, "wg0_sig")

        with open(tmp_gw, "w", encoding="utf-8") as fh:
            fh.write("10.20.0.1")
        pia_wireguard.atomic_write_json(
            tmp_info,
            {
                "server_name": "london401",
                "server_vip": "10.20.0.1",
                "region_id": "uk",
                "region_port_forward": True,
            },
        )
        pia_wireguard.atomic_write_json(
            tmp_sig,
            {
                "payload": "PAYLOAD",
                "signature": "SIG",
                "port": 41823,
                "expires_at": "2099-01-01T00:00:00Z",
                "refresh_epoch": now - 700,
            },
        )

        called_urls = []

        def fake_get(session, url, params=None, timeout=10):
            called_urls.append(url)
            return {"status": "OK"}

        with (
            patch.object(pia_wireguard.TunnelRuntime, "gateway_file", return_value=tmp_gw),
            patch.object(pia_wireguard.TunnelRuntime, "info_file", return_value=tmp_info),
            patch.object(pia_wireguard.TunnelRuntime, "port_sig_file", return_value=tmp_sig),
            patch.object(mgr, "_http_get_json", side_effect=fake_get),
        ):
            self.assertTrue(mgr.run_once())

        # Tunnel was healthy so no server change, only bindPort keepalive
        self.assertEqual(bridge.applied_tunnels, [])
        self.assertEqual(len(called_urls), 1)
        self.assertIn("/bindPort", called_urls[0])

    def test_post_config_script_invoked_with_name_and_port(self):
        cfg = sample_config(post_config_script="/conf/notify.sh")
        mgr = pia_wireguard.PIAWireguardManager(
            cfg, bridge=FakeBridge(), state_dir=self.state_dir, lock_path=self.lock_path
        )
        tunnel = pia_wireguard.TunnelRuntime("pia", cfg["tunnels"][0])
        tunnel.current_port = 51234

        mock_proc = MagicMock(returncode=0, stdout="ok", stderr="")
        with patch("pia_wireguard.subprocess.run", return_value=mock_proc) as mock_run:
            mgr.run_post_config_script(tunnel)

        mock_run.assert_called_once()
        self.assertEqual(mock_run.call_args[0][0], ["/conf/notify.sh", "london", "51234"])

    def test_process_lock_rejects_concurrent_holder(self):
        lock1 = pia_wireguard.acquire_lock(self.lock_path)
        try:
            with self.assertRaises(pia_wireguard.PIAError):
                pia_wireguard.acquire_lock(self.lock_path)
        finally:
            lock1.close()

    def test_status_merges_live_handshakes(self):
        now = int(time.time())
        status_path = os.path.join(self.state_dir, "status.json")
        pia_wireguard.atomic_write_json(
            status_path,
            {
                "updated_at": now - 60,
                "tunnels": {
                    "london": {
                        "interface": "wg0",
                        "server": "london401",
                        "status": "stale",
                        "port": "41823",
                        "handshake_epoch": now - 400,
                    }
                },
            },
        )
        with (
            patch.object(wg_status, "STATUS_FILE", status_path),
            patch.object(wg_status, "read_wg_handshakes", return_value={"wg0": now - 15}),
        ):
            res = wg_status.collect_status()

        self.assertEqual(res["tunnels"]["london"]["status"], "online")
        self.assertEqual(res["tunnels"]["london"]["port"], "41823")

    def test_list_regions_falls_back_when_offline(self):
        with (
            patch.object(list_regions, "fetch_live_regions", side_effect=list_regions.requests.RequestException("offline")),
            patch.object(list_regions, "PERSISTENT_CACHE", os.path.join(self.state_dir, "missing.json")),
        ):
            regions = list_regions.get_regions()
        self.assertIn("uk", regions)
        self.assertIn("[PF]", regions["uk"])


if __name__ == "__main__":
    unittest.main()
