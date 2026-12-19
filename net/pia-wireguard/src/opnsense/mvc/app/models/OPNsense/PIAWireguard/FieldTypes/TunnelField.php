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

namespace OPNsense\PIAWireguard\FieldTypes;

use OPNsense\Base\FieldTypes\ArrayField;
use OPNsense\Core\Backend;

class TunnelField extends ArrayField
{
    private static $current_status = null;

    private function applyStatus($node)
    {
        $name = (string)$node->name;
        if (isset(self::$current_status[$name])) {
            $st = self::$current_status[$name];
            $node->current_interface->setValue((string)($st['interface'] ?? ''));
            $node->current_server->setValue((string)($st['server'] ?? ''));
            $node->current_status->setValue((string)($st['status'] ?? 'unknown'));
            $node->current_port->setValue((string)($st['port'] ?? ''));
            $node->current_handshake->setValue((string)($st['handshake'] ?? ''));
        } else {
            $node->current_status->setValue((string)$node->enabled === '1' ? 'pending' : 'disabled');
        }
    }

    protected function actionPostLoadingEvent()
    {
        if (self::$current_status === null) {
            self::$current_status = [];
            $raw = (new Backend())->configdRun('piawireguard tunnel_status');
            $decoded = json_decode($raw, true);
            if (is_array($decoded) && isset($decoded['tunnels']) && is_array($decoded['tunnels'])) {
                self::$current_status = $decoded['tunnels'];
            }
        }
        foreach ($this->internalChildnodes as $node) {
            if (!$node->getInternalIsVirtual()) {
                $this->applyStatus($node);
            }
        }
        return parent::actionPostLoadingEvent();
    }
}
