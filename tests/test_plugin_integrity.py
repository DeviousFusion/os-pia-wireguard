import configparser
import glob
import json
import os
import re
import stat
import unittest
import xml.etree.ElementTree as ET

from jinja2 import Environment, FileSystemLoader

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PLUGIN_ROOT = os.path.join(REPO_ROOT, "net", "pia-wireguard")
SRC_ROOT = os.path.join(PLUGIN_ROOT, "src")
MODEL_XML = os.path.join(
    SRC_ROOT, "opnsense", "mvc", "app", "models", "OPNsense", "PIAWireguard", "PIAWireguard.xml"
)
FORMS_DIR = os.path.join(
    SRC_ROOT, "opnsense", "mvc", "app", "controllers", "OPNsense", "PIAWireguard", "forms"
)
TEMPLATES_DIR = os.path.join(
    SRC_ROOT, "opnsense", "service", "templates", "OPNsense", "PIAWireguard"
)
ACTIONS_CONF = os.path.join(
    SRC_ROOT, "opnsense", "service", "conf", "actions.d", "actions_piawireguard.conf"
)


class MockOPNsenseHelpers:
    def __init__(self, data):
        self.data = data

    def _lookup(self, dotted):
        cur = self.data
        for part in dotted.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return None
        return cur

    def exists(self, dotted):
        return self._lookup(dotted) is not None

    def empty(self, dotted):
        val = self._lookup(dotted)
        return val in (None, "", "0", False, [])

    def toList(self, dotted):
        val = self._lookup(dotted)
        if val is None:
            return []
        return val if isinstance(val, list) else [val]


class TestPluginIntegrity(unittest.TestCase):
    def test_all_xml_files_are_well_formed(self):
        xml_files = glob.glob(os.path.join(SRC_ROOT, "**", "*.xml"), recursive=True)
        self.assertGreaterEqual(len(xml_files), 6)
        for path in xml_files:
            with self.subTest(path=os.path.relpath(path, REPO_ROOT)):
                ET.parse(path)

    def test_makefile_and_pkg_descr(self):
        makefile_path = os.path.join(PLUGIN_ROOT, "Makefile")
        pkg_descr_path = os.path.join(PLUGIN_ROOT, "pkg-descr")
        self.assertTrue(os.path.isfile(makefile_path))
        self.assertTrue(os.path.isfile(pkg_descr_path))

        with open(makefile_path, "r", encoding="utf-8") as fh:
            content = fh.read()
        for required in ("PLUGIN_NAME=", "PLUGIN_VERSION=", "PLUGIN_COMMENT=", "PLUGIN_NO_ABI="):
            self.assertIn(required, content)

    def test_general_form_fields_match_model(self):
        model_root = ET.parse(MODEL_XML).getroot()
        general_el = model_root.find("./items/general")
        self.assertIsNotNone(general_el)
        model_fields = {child.tag for child in general_el}

        form_root = ET.parse(os.path.join(FORMS_DIR, "general.xml")).getroot()
        for field in form_root.findall("./field"):
            field_id = field.findtext("id", "")
            self.assertTrue(field_id.startswith("piawireguard.general."), f"Unexpected form id: {field_id}")
            leaf = field_id.split(".")[-1]
            self.assertIn(leaf, model_fields, f"Form field {field_id} missing from PIAWireguard.xml")

    def test_tunnel_dialog_fields_match_model(self):
        model_root = ET.parse(MODEL_XML).getroot()
        tunnel_el = model_root.find("./items/tunnels/tunnel")
        self.assertIsNotNone(tunnel_el)
        model_fields = {child.tag for child in tunnel_el}

        form_root = ET.parse(os.path.join(FORMS_DIR, "dialogTunnel.xml")).getroot()
        for field in form_root.findall("./field"):
            field_id = field.findtext("id", "")
            self.assertTrue(field_id.startswith("tunnel."), f"Unexpected dialog field id: {field_id}")
            leaf = field_id.split(".")[-1]
            self.assertIn(leaf, model_fields, f"Dialog field {field_id} missing from PIAWireguard.xml")

    def test_configd_actions_reference_existing_executables(self):
        parser = configparser.ConfigParser()
        parser.read(ACTIONS_CONF, encoding="utf-8")

        expected_sections = {
            "start",
            "stop",
            "restart",
            "status",
            "monitor",
            "rotate",
            "regions",
            "regions_refresh",
            "tunnel_status",
        }
        self.assertTrue(expected_sections.issubset(set(parser.sections())))

        for section in parser.sections():
            cmd = parser.get(section, "command")
            for token in cmd.split():
                if token.startswith("/usr/local/"):
                    rel = token[len("/usr/local/") :]
                    if rel.startswith(("etc/rc.d/piawireguard", "opnsense/scripts/OPNsense/PIAWireguard/")):
                        local_path = os.path.join(SRC_ROOT, rel)
                        self.assertTrue(
                            os.path.isfile(local_path),
                            f"Action [{section}] references missing file: {local_path}",
                        )
                        mode = os.stat(local_path).st_mode
                        self.assertTrue(
                            bool(mode & stat.S_IXUSR),
                            f"Script referenced by [{section}] is not executable: {local_path}",
                        )

    def test_php_and_xml_configd_calls_exist_in_actions(self):
        parser = configparser.ConfigParser()
        parser.read(ACTIONS_CONF, encoding="utf-8")
        defined_actions = set(parser.sections())

        pattern = re.compile(r"piawireguard\s+([a-z_]+)")
        files_to_scan = glob.glob(os.path.join(SRC_ROOT, "**", "*.php"), recursive=True)
        files_to_scan += glob.glob(os.path.join(SRC_ROOT, "**", "*.inc"), recursive=True)
        files_to_scan += [MODEL_XML]

        for path in files_to_scan:
            with open(path, "r", encoding="utf-8") as fh:
                text = fh.read()
            for match in pattern.finditer(text):
                action = match.group(1)
                if action in ("service", "plugin", "wireguard", "tunnels", "manager"):
                    continue
                self.assertIn(
                    action,
                    defined_actions,
                    f"Action 'piawireguard {action}' referenced in {os.path.relpath(path, REPO_ROOT)} not in actions_piawireguard.conf",
                )

    def test_jinja2_templates_render_empty_and_multi_tunnel(self):
        env = Environment(loader=FileSystemLoader(TEMPLATES_DIR))

        # Empty / freshly installed config
        empty_ctx = {"OPNsense": {"PIAWireguard": {"general": {}}}, "helpers": MockOPNsenseHelpers({})}
        parsed_empty = json.loads(env.get_template("piawireguard.json").render(**empty_ctx))
        self.assertFalse(parsed_empty["general"]["enabled"])
        self.assertEqual(parsed_empty["general"]["check_interval"], 300)
        self.assertEqual(parsed_empty["general"]["boot_wait"], 300)
        self.assertEqual(parsed_empty["tunnels"], [])

        rc_empty = env.get_template("rc.conf.d").render(**empty_ctx)
        self.assertIn('piawireguard_enable="NO"', rc_empty)

        # Populated multi-tunnel config with tricky password characters
        full_data = {
            "OPNsense": {
                "PIAWireguard": {
                    "general": {
                        "enabled": "1",
                        "pia_username": "p1234567",
                        "pia_password": 'p@ss"word\\123',
                        "wg_prefix": "pia",
                        "check_interval": "180",
                        "boot_wait": "120",
                        "tunnel_gateway": "WAN2_DHCP",
                        "publish_port_file": "1",
                        "debug": "1",
                    },
                    "tunnels": {
                        "tunnel": [
                            {
                                "@uuid": "1111-1111",
                                "enabled": "1",
                                "name": "london",
                                "region_id": "uk",
                                "wg_port": "51815",
                                "port_forward": "1",
                                "dip": "0",
                                "dip_token": "",
                                "port_sync_type": "qbittorrent",
                                "qbit_url": "http://192.168.1.50:8080",
                                "qbit_username": "admin",
                                "qbit_password": 'q"bit',
                                "webhook_url": "",
                                "webhook_header": "",
                                "post_config_script": "/conf/hook.sh",
                                "description": "UK tunnel",
                            },
                            {
                                "@uuid": "2222-2222",
                                "enabled": "0",
                                "name": "amsterdam",
                                "region_id": "nl_amsterdam",
                                "wg_port": "51816",
                                "port_forward": "0",
                                "dip": "0",
                                "dip_token": "",
                                "port_sync_type": "none",
                                "qbit_url": "",
                                "qbit_username": "",
                                "qbit_password": "",
                                "webhook_url": "",
                                "webhook_header": "",
                                "post_config_script": "",
                                "description": "NL tunnel",
                            },
                        ]
                    },
                }
            }
        }
        parsed_full = json.loads(
            env.get_template("piawireguard.json").render(
                OPNsense=full_data["OPNsense"], helpers=MockOPNsenseHelpers(full_data)
            )
        )
        self.assertTrue(parsed_full["general"]["enabled"])
        self.assertEqual(parsed_full["general"]["pia_password"], 'p@ss"word\\123')
        self.assertEqual(len(parsed_full["tunnels"]), 2)
        self.assertTrue(parsed_full["tunnels"][0]["enabled"])
        self.assertEqual(parsed_full["tunnels"][0]["qbit_password"], 'q"bit')
        self.assertFalse(parsed_full["tunnels"][1]["enabled"])

        rc_full = env.get_template("rc.conf.d").render(
            OPNsense=full_data["OPNsense"], helpers=MockOPNsenseHelpers(full_data)
        )
        self.assertIn('piawireguard_enable="YES"', rc_full)

    def test_update_only_text_fields_not_cast_to_string_in_php(self):
        model_root = ET.parse(MODEL_XML).getroot()
        secret_fields = [
            el.tag
            for el in model_root.iter()
            if el.attrib.get("type") == "UpdateOnlyTextField"
        ]
        self.assertIn("pia_password", secret_fields)
        self.assertIn("dip_token", secret_fields)

        php_files = glob.glob(os.path.join(SRC_ROOT, "**", "*.php"), recursive=True)
        for path in php_files:
            with open(path, "r", encoding="utf-8") as fh:
                text = fh.read()
            for field in secret_fields:
                self.assertNotRegex(
                    text,
                    rf"\(\s*string\s*\)\s*\$[A-Za-z0-9_>-]*->{re.escape(field)}\b",
                    f"UpdateOnlyTextField '{field}' is cast to (string) in {os.path.relpath(path, REPO_ROOT)}; use ->getValue() instead",
                )

    def test_rc_d_procname_matches_daemon_command(self):
        rc_path = os.path.join(SRC_ROOT, "etc", "rc.d", "piawireguard")
        with open(rc_path, "r", encoding="utf-8") as fh:
            text = fh.read()
        cmd_match = re.search(r'^command="([^"]+)"', text, re.MULTILINE)
        proc_match = re.search(r'^procname="([^"]+)"', text, re.MULTILINE)
        self.assertIsNotNone(cmd_match)
        self.assertIsNotNone(proc_match)
        self.assertEqual(
            proc_match.group(1),
            cmd_match.group(1),
            "rc.d procname must match command when pidfile stores daemon(8)'s PID",
        )

    def test_bridge_attaches_new_peer_in_fresh_subprocess(self):
        bridge_path = os.path.join(SRC_ROOT, "opnsense", "scripts", "OPNsense", "PIAWireguard", "opnsense_bridge.php")
        with open(bridge_path, "r", encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("case 'attach_peer':", text)
        self.assertIn("runSelfBridge('attach_peer'", text)


if __name__ == "__main__":
    unittest.main()
