# os-pia-wireguard

An OPNsense plugin for automating **Private Internet Access (PIA) NextGen WireGuard** tunnels, server failover/rotation, dynamic port forwarding with OPNsense firewall alias updates, and **qBittorrent / HTTP Webhook** port synchronization.

> **Status: Alpha (v0.1.0)** — This plugin is in early development and has not yet been tested across all OPNsense configurations. Back up your OPNsense configuration before installing.

Derived from [`FingerlessGlov3s/OPNsensePIAWireguard`](https://github.com/FingerlessGlov3s/OPNsensePIAWireguard), structured as an OPNsense MVC plugin.

---

## Features

- **Native OPNsense WebGUI (`VPN → PIA WireGuard`):** Configure credentials, multi-tunnel regions, port forwarding, Dedicated IPs, and port-sync integrations right from the UI—no editing JSON files over SSH.
- **Zero API Keys Required:** Uses an internal OPNsense PHP MVC bridge (`opnsense_bridge.php`) to manage WireGuard instances, peers, firewall port aliases, and optional multi-WAN static routes directly—eliminating manual `WireguardAPI` user and API key creation.
- **Native FreeBSD `rc.d` Daemon & Boot Readiness:** Automatically waits for WAN connectivity on boot, checks WireGuard handshakes on your configured interval, rotates keys on server changes, and refreshes PIA's 15-minute port-forwarding lease.
- **Live Status Grid, Dashboard Widget & Dedicated Log File:**
  - Live interface (`wgX`), connected PIA server, handshake age, and forwarded port directly in the Tunnels grid.
  - Native OPNsense Dashboard widget (`PIA WireGuard`).
  - Dedicated syslog facility viewable under `VPN → PIA WireGuard → Log File` (tokens and passwords are never logged).
- **Built-in Port Sync (with automatic retry):**
  - **qBittorrent WebUI API v2:** Automatically updates `listen_port` whenever PIA allocates or changes your forwarded port (retries on the next check if qBittorrent was temporarily offline).
  - **Generic HTTP Webhook:** Sends a JSON POST (`instance`, `interface`, `server`, `port`, `event`, `timestamp`) with optional custom headers.
  - **Custom Post-Config Script:** Optional local executable hook invoked as `<script> <tunnel_name> [forwarded_port]`.
- **Multi-Tunnel & Multi-WAN Safe:** Automatic PIA gateway VIP collision detection across multiple tunnels, token caching with 429 rate-limit backoff, and optional outgoing WAN gateway pinning (`tunnel_gateway`).

---

## Requirements

- **OPNsense 25.7+** (tested target: FreeBSD 14 / FreeBSD 15 OPNsense with kernel WireGuard)
- A Private Internet Access (PIA) account

---

## Installation

### Option 1: Install the FreeBSD `.pkg` (Recommended)

Download the latest `.pkg` from [GitHub Releases](https://github.com/DeviousFusion/os-pia-wireguard/releases) onto your OPNsense router and install it via SSH (replace `<version>` with the desired release tag, e.g. `0.1.0`):

```sh
fetch https://github.com/DeviousFusion/os-pia-wireguard/releases/download/v<version>/os-pia-wireguard-devel-<version>.pkg
pkg add os-pia-wireguard-devel-<version>.pkg
```

Refresh your OPNsense WebGUI and navigate to **VPN → PIA WireGuard**.

### Option 2: Direct Install from Git (Development / Testing)

```sh
pkg install -y git-lite
git clone https://github.com/DeviousFusion/os-pia-wireguard.git /tmp/os-pia-wireguard
sh /tmp/os-pia-wireguard/install.sh install
```

To uninstall:

```sh
sh /tmp/os-pia-wireguard/install.sh uninstall
```

---

## Initial Setup Guide

### 1. Configure Credentials & Add a Tunnel
1. Open **VPN → PIA WireGuard → General Settings**:
   - Check **Enable**.
   - Enter your **PIA Username** and **PIA Password**.
   - *(Optional, Multi-WAN only)* Select an **Outgoing WAN Gateway** (never select a PIA tunnel gateway here).
2. Switch to the **Tunnels** tab and click **+**:
   - **Tunnel Name:** e.g. `london` (creates `pia-london`, `pia-london-server`, and `pia_london_port`).
   - **PIA Region:** Select a region (regions marked `[PF]` support port forwarding).
   - **Local WireGuard Port:** Unique UDP port (e.g. `51815`).
   - **Enable Port Forwarding:** Check if you want PIA dynamic port forwarding + firewall alias updates.
   - **Port Sync Integration:** Choose **qBittorrent WebUI API** (enter e.g. `http://192.168.1.50:8080`) or **Generic HTTP Webhook** if desired.
3. Click **Save**, then click **Apply**. The daemon will create the WireGuard instance (`wg0`, `wg1`, etc.) and peer automatically.

### 2. Assign the WireGuard Interface & Gateway (One-Time OPNsense Step)
1. Go to **Interfaces → Assignments**, select the new `wgX` device, click **+**, open it, check **Enable Interface**, rename it (e.g. `WAN_PIA_LONDON`), and **Save & Apply** (leave IPv4/IPv6 as None).
2. Go to **System → Gateways → Configuration → +**:
   - **Name:** `WAN_PIA_LONDON_IPv4`
   - **Interface:** `WAN_PIA_LONDON`
   - **Far Gateway:** Checked
   - **Disable Gateway Monitoring:** Unchecked (set a Monitor IP such as `1.1.1.1` if not already used by another gateway)
   - Click **Save & Apply**.
3. Go back to **VPN → PIA WireGuard** and click the **Rotate PIA server** (`↻`) button on your tunnel so OPNsense picks up the dynamic gateway immediately.

### 3. Recommended Firewall Rules (MSS Clamping, Policy-Based Routing & Killswitch)
- **MSS Clamping (`Firewall → Settings → Normalization`):** Add a rule on `WAN_PIA_LONDON` with **Max MSS = `1380`** (WireGuard MTU 1420 − 40).
- **Outbound NAT (`Firewall → NAT → Outbound`):** Set **Hybrid** mode and add a NAT rule on `WAN_PIA_LONDON` translating your VPN client alias (`VPN_Clients`) to `Interface address`.
- **Policy-Based Routing (`Firewall → Rules → LAN`):** Add a Pass rule above your default allow rule:
  - **Source:** `VPN_Clients`
  - **Destination:** `!RFC1918` (inverted local networks alias)
  - **Gateway:** `WAN_PIA_LONDON_IPv4`
  - **Advanced → Set local tag:** `NO_WAN_EGRESS`
- **Killswitch (`Firewall → Rules → Floating`):** Add a **Block** rule with **Quick** checked, **Interface:** `WAN`, **Direction:** `out`, **Match local tag:** `NO_WAN_EGRESS`.
- **Port Forwarding NAT (`Firewall → NAT → Port Forward`):** If port forwarding is enabled, add a NAT rule on `WAN_PIA_LONDON`, **Protocol:** `TCP/UDP`, **Destination:** `WAN_PIA_LONDON address`, **Destination port range:** alias `pia_london_port`, **Redirect target IP:** your download client IP, **Redirect target port:** alias `pia_london_port`.

---

## Testing & Building Locally

Run the lint checks and Python unit/integrity test suite locally:

```sh
make check
```

On FreeBSD, build the `.pkg` directly into `dist/`:

```sh
make build
```

CI builds and verifies the FreeBSD `.pkg` automatically on every push and pull request, attaching the package as a workflow artifact. Tagging a release (e.g. `v0.1.0`) publishes the `.pkg` and `SHA256SUMS` to GitHub Releases.

---

## License & Attribution

Licensed under the **BSD 3-Clause License** — see [LICENSE](LICENSE).

- Original OPNsense PIA WireGuard automation script by **FingerlessGloves** ([`FingerlessGlov3s/OPNsensePIAWireguard`](https://github.com/FingerlessGlov3s/OPNsensePIAWireguard)).
- OPNsense MVC plugin architecture, PHP bridge, `rc.d` daemon, Dashboard widget, and qBittorrent/webhook integrations by **DeviousFusion**.

`WireGuard` is a registered trademark of Jason A. Donenfeld. `Private Internet Access` is a trademark of Private Internet Access, Inc.
