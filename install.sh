#!/bin/sh
#
# Direct installer/uninstaller for os-pia-wireguard on OPNsense (development / manual install).
# For production, prefer installing the FreeBSD .pkg artifact from GitHub Releases.
#

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SRC_DIR="${SCRIPT_DIR}/net/pia-wireguard/src"
PREFIX="/usr/local"

usage() {
    echo "Usage: $0 [install|uninstall]"
    exit 1
}

do_install() {
    if [ ! -d "${SRC_DIR}" ]; then
        echo "Error: ${SRC_DIR} not found." >&2
        exit 1
    fi

    echo ">>> Installing os-pia-wireguard files into ${PREFIX}..."
    (cd "${SRC_DIR}" && tar -cpf - .) | tar -C "${PREFIX}" -xpf -

    chmod 0755 \
        "${PREFIX}/etc/rc.d/piawireguard" \
        "${PREFIX}/opnsense/scripts/OPNsense/PIAWireguard/pia_wireguard.py" \
        "${PREFIX}/opnsense/scripts/OPNsense/PIAWireguard/opnsense_bridge.php" \
        "${PREFIX}/opnsense/scripts/OPNsense/PIAWireguard/list_regions.py" \
        "${PREFIX}/opnsense/scripts/OPNsense/PIAWireguard/status.py" \
        "${PREFIX}/opnsense/scripts/OPNsense/PIAWireguard/setup.sh"

    "${PREFIX}/opnsense/scripts/OPNsense/PIAWireguard/setup.sh"

    echo ">>> Reloading OPNsense configd, syslog, templates, and menu cache..."
    service configd restart
    /usr/local/sbin/configctl template reload OPNsense/Syslog >/dev/null 2>&1 || true
    /usr/local/sbin/configctl template reload OPNsense/PIAWireguard >/dev/null 2>&1 || true
    /usr/local/sbin/configctl syslog reload >/dev/null 2>&1 || true
    /usr/local/opnsense/mvc/script/run_migrations.php OPNsense/PIAWireguard >/dev/null 2>&1 || true
    rm -f /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json

    echo ">>> Done! Open OPNsense WebGUI -> VPN -> PIA WireGuard."
}

do_uninstall() {
    echo ">>> Stopping piawireguard service..."
    if [ -x "${PREFIX}/etc/rc.d/piawireguard" ]; then
        "${PREFIX}/etc/rc.d/piawireguard" onestop >/dev/null 2>&1 || true
    fi

    echo ">>> Removing installed files..."
    (cd "${SRC_DIR}" && find * -type f) | while IFS= read -r rel; do
        rm -f "${PREFIX}/${rel}"
    done

    rm -f /etc/rc.conf.d/piawireguard /usr/local/etc/piawireguard.json
    service configd restart
    /usr/local/sbin/configctl template reload OPNsense/Syslog >/dev/null 2>&1 || true
    /usr/local/sbin/configctl syslog reload >/dev/null 2>&1 || true
    rm -f /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json
    echo ">>> Uninstalled os-pia-wireguard."
}

case "${1:-install}" in
    install) do_install ;;
    uninstall) do_uninstall ;;
    *) usage ;;
esac
