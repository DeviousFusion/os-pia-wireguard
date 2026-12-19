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

use OPNsense\Base\ApiMutableServiceControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\Backend;

class ServiceController extends ApiMutableServiceControllerBase
{
    protected static $internalServiceClass = '\OPNsense\PIAWireguard\PIAWireguard';
    protected static $internalServiceEnabled = 'general.enabled';
    protected static $internalServiceTemplate = 'OPNsense/PIAWireguard';
    protected static $internalServiceName = 'piawireguard';

    /**
     * Trigger an immediate tunnel health check & port-forward sync in the background.
     * @return array
     */
    public function checkNowAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        if (!$this->serviceEnabled()) {
            throw new UserException(gettext('PIA WireGuard service is disabled.'));
        }
        (new Backend())->configdRun('piawireguard monitor', true);
        return ['status' => 'ok'];
    }

    /**
     * Refresh the cached PIA region list immediately.
     * @return array
     */
    public function refreshRegionsAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $raw = (new Backend())->configdRun('piawireguard regions_refresh');
        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            throw new UserException(gettext('Failed to refresh PIA region list. Check internet connectivity and logs.'));
        }
        return [
            'status' => 'ok',
            'count' => count($decoded)
        ];
    }
}
