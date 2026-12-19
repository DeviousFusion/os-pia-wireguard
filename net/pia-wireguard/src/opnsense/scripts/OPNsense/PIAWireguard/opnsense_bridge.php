#!/usr/local/bin/php
<?php

/*
 * Copyright (C) 2026 DeviousFusion
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * 3. Neither the name of the copyright holder nor the names of its
 *    contributors may be used to endorse or promote products derived from
 *    this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

require_once('script/load_phalcon.php');
require_once('util.inc');
require_once('config.inc');

use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Firewall\Alias;
use OPNsense\Routes\Route;
use OPNsense\System\StaticRoute;
use OPNsense\Wireguard\Client;
use OPNsense\Wireguard\General;
use OPNsense\Wireguard\Server;

function respond(array $data, int $exitCode = 0): void
{
    echo json_encode($data) . "\n";
    exit($exitCode);
}

function fail(string $message, array $extra = []): void
{
    respond(array_merge(['status' => 'error', 'message' => $message], $extra), 1);
}

function formatValidationErrors($messages): string
{
    $out = [];
    foreach ($messages as $msg) {
        $out[] = $msg->getField() . ': ' . $msg->getMessage();
    }
    return implode('; ', $out);
}

function saveModel($model, string $context): void
{
    $messages = $model->performValidation();
    if (count($messages) > 0) {
        Config::getInstance()->unlock();
        fail("Validation failed for {$context}: " . formatValidationErrors($messages));
    }
    $model->serializeToConfig();
    Config::getInstance()->save();
}

function generateKeyPair(Backend $backend): array
{
    $raw = $backend->configdRun('wireguard gen_keypair');
    $pair = json_decode($raw, true);
    if (!is_array($pair) || ($pair['status'] ?? '') !== 'ok' || empty($pair['pubkey']) || empty($pair['privkey'])) {
        fail('Failed to generate WireGuard keypair via configd.');
    }
    return $pair;
}

function actionGenKeypair(): void
{
    $backend = new Backend();
    $pair = generateKeyPair($backend);
    respond(['status' => 'ok', 'pubkey' => trim($pair['pubkey']), 'privkey' => trim($pair['privkey'])]);
}

function actionShowWireguard(): void
{
    $backend = new Backend();
    $raw = $backend->configdRun('wireguard show');
    $decoded = json_decode($raw, true);
    if (!is_array($decoded)) {
        fail('Failed to query wireguard show from configd.');
    }
    respond($decoded);
}

function runSelfBridge(string $action, array $payload): array
{
    $cmd = [PHP_BINARY, __FILE__, $action];
    $descriptors = [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];
    $proc = proc_open($cmd, $descriptors, $pipes);
    if (!is_resource($proc)) {
        fail("Failed to spawn bridge subprocess for action '{$action}'.");
    }
    fwrite($pipes[0], json_encode($payload));
    fclose($pipes[0]);
    $stdout = stream_get_contents($pipes[1]);
    $stderr = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $rc = proc_close($proc);

    $decoded = json_decode(trim((string)$stdout), true);
    if (!is_array($decoded)) {
        fail("Bridge subprocess '{$action}' returned invalid JSON (rc={$rc}): " . trim($stderr ?: $stdout));
    }
    if ($rc !== 0 || ($decoded['status'] ?? '') === 'error') {
        fail("Bridge subprocess '{$action}' failed: " . ($decoded['message'] ?? trim($stderr)));
    }
    return $decoded;
}

function actionAttachPeer(array $payload): void
{
    $serverUuid = trim((string)($payload['server_uuid'] ?? ''));
    $peerUuid = trim((string)($payload['peer_uuid'] ?? ''));
    if ($serverUuid === '' || $peerUuid === '') {
        fail('attach_peer requires server_uuid and peer_uuid.');
    }

    $cfg = Config::getInstance();
    $cfg->lock();

    $serverModel = new Server();
    $serverNode = $serverModel->getNodeByReference('servers.server.' . $serverUuid);
    if ($serverNode === null) {
        $cfg->unlock();
        fail("WireGuard server UUID not found: {$serverUuid}");
    }

    $currentPeers = array_filter(explode(',', (string)$serverNode->peers));
    if (!in_array($peerUuid, $currentPeers, true)) {
        $serverNode->peers = $peerUuid;
        saveModel($serverModel, 'Wireguard Server (attach peer)');
    } else {
        $cfg->unlock();
    }

    respond(['status' => 'ok']);
}

function actionEnsureTunnel(array $payload): void
{
    $instanceName = trim((string)($payload['instance_name'] ?? ''));
    $peerName = trim((string)($payload['peer_name'] ?? ''));
    $wgPort = trim((string)($payload['wg_port'] ?? ''));

    if ($instanceName === '' || $peerName === '' || $wgPort === '') {
        fail('ensure_tunnel requires instance_name, peer_name, and wg_port.');
    }

    $backend = new Backend();
    $cfg = Config::getInstance();
    $cfg->lock();
    $locked = true;

    $serverModel = new Server();
    $serverNode = null;
    $serverUuid = '';
    foreach ($serverModel->servers->server->iterateItems() as $uuid => $srv) {
        if ((string)$srv->name === $instanceName) {
            $serverNode = $srv;
            $serverUuid = (string)$uuid;
            break;
        }
    }

    $serverChanged = false;
    if ($serverNode === null) {
        $keyPair = generateKeyPair($backend);
        $serverNode = $serverModel->servers->server->Add();
        $serverUuid = (string)$serverNode->getAttribute('uuid');
        $serverNode->enabled = '0';
        $serverNode->name = $instanceName;
        $serverNode->pubkey = trim($keyPair['pubkey']);
        $serverNode->privkey = trim($keyPair['privkey']);
        $serverNode->port = $wgPort;
        $serverNode->tunneladdress = '192.0.0.2/32';
        $serverNode->disableroutes = '1';
        $serverNode->gateway = '192.0.0.1';
        saveModel($serverModel, 'Wireguard Server (create)');
        $locked = false;
        $serverChanged = true;

        // Reload to ensure AutoNumberField instance ID is materialized
        $cfg->lock();
        $locked = true;
        $serverModel = new Server();
        $serverNode = $serverModel->getNodeByReference('servers.server.' . $serverUuid);
    }

    $clientModel = new Client();
    $peerNode = null;
    $peerUuid = '';
    $peerCreated = false;

    // Prefer already linked peer on the server
    $linkedPeers = array_filter(explode(',', (string)$serverNode->peers));
    foreach ($linkedPeers as $candidateUuid) {
        $candidate = $clientModel->getNodeByReference('clients.client.' . $candidateUuid);
        if ($candidate !== null) {
            $peerNode = $candidate;
            $peerUuid = (string)$candidateUuid;
            break;
        }
    }

    // Fallback: locate peer by name
    if ($peerNode === null) {
        foreach ($clientModel->clients->client->iterateItems() as $uuid => $cli) {
            if ((string)$cli->name === $peerName) {
                $peerNode = $cli;
                $peerUuid = (string)$uuid;
                break;
            }
        }
    }

    if ($peerNode === null) {
        $peerNode = $clientModel->clients->client->Add();
        $peerUuid = (string)$peerNode->getAttribute('uuid');
        $peerNode->enabled = '1';
        $peerNode->name = $peerName;
        $peerNode->pubkey = base64_encode(random_bytes(32));
        $peerNode->tunneladdress = '0.0.0.0/0';
        $peerNode->keepalive = '25';
        saveModel($clientModel, 'Wireguard Client (create)');
        $locked = false;
        $peerCreated = true;
    }

    // Ensure peer is attached to the server instance.
    // ModelRelationField statically caches target model UUIDs per PHP process,
    // so when a peer was just created we attach it in a fresh subprocess.
    $currentPeers = array_filter(explode(',', (string)$serverNode->peers));
    if (!in_array($peerUuid, $currentPeers, true)) {
        if ($peerCreated) {
            if ($locked) {
                $cfg->unlock();
                $locked = false;
            }
            runSelfBridge('attach_peer', [
                'server_uuid' => $serverUuid,
                'peer_uuid' => $peerUuid,
            ]);
        } else {
            if (!$locked) {
                $cfg->lock();
                $locked = true;
            }
            $serverModel = new Server();
            $serverNode = $serverModel->getNodeByReference('servers.server.' . $serverUuid);
            $serverNode->peers = $peerUuid;
            saveModel($serverModel, 'Wireguard Server (attach peer)');
            $locked = false;
        }
    } elseif ($locked) {
        $cfg->unlock();
        $locked = false;
    }

    if ($serverChanged) {
        $backend->configdRun('interface invoke registration');
        $backend->configdRun('!interface list assign-opts', false, 20);
    }

    $wgInstance = (string)$serverNode->instance;
    respond([
        'status' => 'ok',
        'server_uuid' => $serverUuid,
        'peer_uuid' => $peerUuid,
        'wg_instance' => $wgInstance,
        'interface' => 'wg' . $wgInstance,
        'server_pubkey' => trim((string)$serverNode->pubkey),
        'peer_pubkey' => trim((string)$peerNode->pubkey),
        'gateway' => (string)$serverNode->gateway,
    ]);
}

function actionApplyTunnel(array $payload): void
{
    $required = [
        'server_uuid', 'peer_uuid', 'wg_port', 'pubkey', 'privkey',
        'peer_ip', 'server_vip', 'server_ip', 'server_port', 'server_key'
    ];
    foreach ($required as $field) {
        if (!isset($payload[$field]) || trim((string)$payload[$field]) === '') {
            fail("apply_tunnel missing required field: {$field}");
        }
    }

    $cfg = Config::getInstance();
    $cfg->lock();

    $serverModel = new Server();
    $serverNode = $serverModel->getNodeByReference('servers.server.' . $payload['server_uuid']);
    if ($serverNode === null) {
        $cfg->unlock();
        fail('WireGuard server UUID not found: ' . $payload['server_uuid']);
    }

    $serverNode->enabled = '1';
    $serverNode->dns = '';
    $serverNode->gateway = trim((string)$payload['server_vip']);
    $serverNode->peers = trim((string)$payload['peer_uuid']);
    $serverNode->pubkey = trim((string)$payload['pubkey']);
    $serverNode->privkey = trim((string)$payload['privkey']);
    $serverNode->port = trim((string)$payload['wg_port']);
    $serverNode->tunneladdress = trim((string)$payload['peer_ip']) . '/32';
    $serverNode->disableroutes = '1';
    saveModel($serverModel, 'Wireguard Server (update)');

    $cfg->lock();
    $clientModel = new Client();
    $peerNode = $clientModel->getNodeByReference('clients.client.' . $payload['peer_uuid']);
    if ($peerNode === null) {
        $cfg->unlock();
        fail('WireGuard peer UUID not found: ' . $payload['peer_uuid']);
    }

    $peerNode->enabled = '1';
    $peerNode->serveraddress = trim((string)$payload['server_ip']);
    $peerNode->serverport = (string)$payload['server_port'];
    $peerNode->pubkey = trim((string)$payload['server_key']);
    $peerNode->tunneladdress = '0.0.0.0/0';
    $peerNode->keepalive = '25';
    saveModel($clientModel, 'Wireguard Client (update)');

    $cfg->lock();
    $generalModel = new General();
    if ((string)$generalModel->enabled !== '1') {
        $generalModel->enabled = '1';
        saveModel($generalModel, 'Wireguard General (enable)');
    } else {
        $cfg->unlock();
    }

    $backend = new Backend();
    $backend->configdRun('interface invoke registration');
    $backend->configdRun('!interface list assign-opts', false, 20);
    $backend->configdRun('template reload OPNsense/Wireguard');
    $backend->configdpRun('wireguard configure');

    respond(['status' => 'ok']);
}

function actionUpsertRoute(array $payload): void
{
    $descr = trim((string)($payload['descr'] ?? ''));
    $network = trim((string)($payload['network'] ?? ''));
    $gateway = trim((string)($payload['gateway'] ?? ''));

    if ($descr === '' || $network === '' || $gateway === '') {
        fail('upsert_route requires descr, network, and gateway.');
    }

    $cfg = Config::getInstance();
    $cfg->lock();

    $routeModel = new Route();
    $targetNode = null;
    $oldNetwork = null;

    foreach ($routeModel->route->iterateItems() as $route) {
        if ((string)$route->descr === $descr) {
            $targetNode = $route;
            $oldNetwork = (string)$route->network;
            break;
        }
    }

    $changed = false;
    if ($targetNode === null) {
        $targetNode = $routeModel->route->Add();
        if (isset($targetNode->enabled)) {
            $targetNode->enabled = '1';
        } elseif (isset($targetNode->disabled)) {
            $targetNode->disabled = '0';
        }
        $targetNode->network = $network;
        $targetNode->gateway = $gateway;
        $targetNode->descr = $descr;
        $changed = true;
    } else {
        $isActive = isset($targetNode->enabled)
            ? ((string)$targetNode->enabled === '1')
            : ((string)$targetNode->disabled === '0');
        if (
            (string)$targetNode->network !== $network ||
            (string)$targetNode->gateway !== $gateway ||
            !$isActive
        ) {
            if (isset($targetNode->enabled)) {
                $targetNode->enabled = '1';
            } elseif (isset($targetNode->disabled)) {
                $targetNode->disabled = '0';
            }
            $targetNode->network = $network;
            $targetNode->gateway = $gateway;
            $changed = true;
        }
    }

    if ($changed) {
        saveModel($routeModel, 'Static Route');
        if (!empty($oldNetwork) && $oldNetwork !== $network) {
            StaticRoute::claim($oldNetwork);
        }
        $res = trim((new Backend())->configdRun('interface routes configure'));
        if ($res !== 'OK') {
            fail("Failed to reconfigure routes: {$res}");
        }
    } else {
        $cfg->unlock();
    }

    respond(['status' => 'ok', 'changed' => $changed]);
}

function actionUpsertPortAlias(array $payload): void
{
    $name = trim((string)($payload['name'] ?? ''));
    $port = trim((string)($payload['port'] ?? ''));
    $description = trim((string)($payload['description'] ?? 'PIA WireGuard forwarded port'));

    if ($name === '' || $port === '' || !ctype_digit($port)) {
        fail('upsert_port_alias requires name and numeric port.');
    }

    $cfg = Config::getInstance();
    $cfg->lock();

    $aliasModel = new Alias();
    $node = $aliasModel->getByName($name, true);
    $changed = false;

    if ($node === null) {
        $node = $aliasModel->aliases->alias->Add();
        $node->enabled = '1';
        $node->name = $name;
        $node->type = 'port';
        $node->description = $description;
        $node->content = $port;
        $changed = true;
    } elseif (trim((string)$node->content) !== $port || (string)$node->type !== 'port' || (string)$node->enabled !== '1') {
        $node->enabled = '1';
        $node->type = 'port';
        $node->content = $port;
        $changed = true;
    }

    if ($changed) {
        saveModel($aliasModel, 'Firewall Alias');
        $backend = new Backend();
        $backend->configdRun('filter reload skip_alias');
        $backend->configdRun('template reload OPNsense/Filter');
        $raw = $backend->configdRun('filter refresh_aliases');
        $decoded = json_decode($raw, true);
        if (is_array($decoded) && !empty($decoded['messages'])) {
            fail('Alias refresh error: ' . implode('; ', $decoded['messages']));
        }
    } else {
        $cfg->unlock();
    }

    respond(['status' => 'ok', 'changed' => $changed]);
}

function actionInformNewip(array $payload): void
{
    $iface = trim((string)($payload['interface'] ?? ''));
    if ($iface === '' || !preg_match('/^wg[0-9]+$/', $iface)) {
        fail('inform_newip requires a valid wgN interface name.');
    }
    $backend = new Backend();
    // Run twice to match OPNsense dynamic gateway reload behavior
    $backend->configdpRun('interface newip', [$iface, 'force']);
    $backend->configdpRun('interface newip', [$iface, 'force']);
    respond(['status' => 'ok']);
}

$action = $argv[1] ?? '';
$stdin = stream_get_contents(STDIN);
$payload = [];
if (trim((string)$stdin) !== '') {
    $payload = json_decode($stdin, true);
    if (!is_array($payload)) {
        fail('Invalid JSON payload on stdin.');
    }
}

try {
    switch ($action) {
        case 'gen_keypair':
            actionGenKeypair();
            break;
        case 'show_wireguard':
            actionShowWireguard();
            break;
        case 'ensure_tunnel':
            actionEnsureTunnel($payload);
            break;
        case 'attach_peer':
            actionAttachPeer($payload);
            break;
        case 'apply_tunnel':
            actionApplyTunnel($payload);
            break;
        case 'upsert_route':
            actionUpsertRoute($payload);
            break;
        case 'upsert_port_alias':
            actionUpsertPortAlias($payload);
            break;
        case 'inform_newip':
            actionInformNewip($payload);
            break;
        default:
            fail("Unknown action: {$action}");
    }
} catch (\Throwable $e) {
    try {
        Config::getInstance()->unlock();
    } catch (\Throwable $ignored) {
    }
    fail($e->getMessage());
}
