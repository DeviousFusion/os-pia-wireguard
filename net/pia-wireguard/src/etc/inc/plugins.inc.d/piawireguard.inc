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

function piawireguard_services()
{
    $services = [];
    $cnf = \OPNsense\Core\Config::getInstance()->object();
    $is_enabled = false;
    if (
        isset($cnf->OPNsense->PIAWireguard->general->enabled) &&
        (string)$cnf->OPNsense->PIAWireguard->general->enabled === '1'
    ) {
        $is_enabled = true;
    }

    if ($is_enabled) {
        $services[] = [
            'description' => gettext('PIA WireGuard Manager'),
            'configd' => [
                'restart' => ['piawireguard restart'],
                'start' => ['piawireguard start'],
                'stop' => ['piawireguard stop'],
            ],
            'name' => 'piawireguard',
            'pidfile' => '/var/run/piawireguard.pid',
        ];
    }

    return $services;
}

function piawireguard_xmlrpc_sync()
{
    return [
        [
            'description' => gettext('PIA WireGuard'),
            'section' => 'OPNsense.PIAWireguard',
            'services' => ['piawireguard'],
            'id' => 'piawireguard',
        ],
    ];
}

function piawireguard_syslog()
{
    return [
        'piawireguard' => [
            'facility' => ['piawireguard'],
        ],
    ];
}
