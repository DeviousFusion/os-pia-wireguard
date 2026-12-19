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

namespace OPNsense\PIAWireguard\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\Backend;

class TunnelsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'tunnel';
    protected static $internalModelClass = 'OPNsense\PIAWireguard\PIAWireguard';

    public function searchItemAction()
    {
        return $this->searchBase(
            'tunnels.tunnel',
            [
                'enabled',
                'name',
                'region_id',
                'wg_port',
                'port_forward',
                'dip',
                'port_sync_type',
                'description',
                'current_interface',
                'current_server',
                'current_status',
                'current_port',
                'current_handshake'
            ],
            'name'
        );
    }

    public function getItemAction($uuid = null)
    {
        return $this->getBase('tunnel', 'tunnels.tunnel', $uuid);
    }

    public function setItemAction($uuid)
    {
        return $this->setBase('tunnel', 'tunnels.tunnel', $uuid);
    }

    public function addItemAction()
    {
        return $this->addBase('tunnel', 'tunnels.tunnel');
    }

    public function delItemAction($uuid)
    {
        return $this->delBase('tunnels.tunnel', $uuid);
    }

    public function toggleItemAction($uuid, $enabled = null)
    {
        return $this->toggleBase('tunnels.tunnel', $uuid, $enabled);
    }

    /**
     * Trigger a PIA server rotation for a single tunnel UUID or "all".
     * @param string|null $uuid tunnel UUID or "all"
     * @return array
     */
    public function rotateServerAction($uuid = null)
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }

        if (empty((string)$this->getModel()->general->enabled)) {
            throw new UserException(gettext('PIA WireGuard service must be enabled before rotating servers.'));
        }

        $target = 'all';
        if (!empty($uuid) && $uuid !== 'all') {
            $node = $this->getModel()->getNodeByReference('tunnels.tunnel.' . $uuid);
            if ($node === null) {
                throw new UserException(gettext('Tunnel not found.'));
            }
            if ((string)$node->enabled !== '1') {
                throw new UserException(gettext('Cannot rotate server for a disabled tunnel.'));
            }
            $target = (string)$node->name;
        }

        $backend = new Backend();
        $output = trim($backend->configdpRun('piawireguard rotate', [$target], true));
        return [
            'status' => 'ok',
            'target' => $target,
            'message' => $output !== '' ? $output : gettext('Server rotation started in background.')
        ];
    }
}
