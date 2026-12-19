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

namespace OPNsense\PIAWireguard;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

class PIAWireguard extends BaseModel
{
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);

        if ((string)$this->general->enabled === '1') {
            if (trim((string)$this->general->pia_username) === '') {
                $messages->appendMessage(new Message(
                    gettext('PIA username is required when the service is enabled.'),
                    'general.pia_username'
                ));
            }
            if (trim($this->general->pia_password->getValue()) === '') {
                $messages->appendMessage(new Message(
                    gettext('PIA password is required when the service is enabled.'),
                    'general.pia_password'
                ));
            }
        }

        foreach ($this->tunnels->tunnel->iterateItems() as $tunnel) {
            if (!$validateFullModel && !$tunnel->isFieldChanged()) {
                continue;
            }

            $ref = $tunnel->__reference;

            if ((string)$tunnel->dip === '1' && trim($tunnel->dip_token->getValue()) === '') {
                $messages->appendMessage(new Message(
                    gettext('A Dedicated IP token is required when Dedicated IP mode is enabled.'),
                    $ref . '.dip_token'
                ));
            }

            $syncType = (string)$tunnel->port_sync_type;
            if ($syncType === 'qbittorrent') {
                $qbitUrl = trim((string)$tunnel->qbit_url);
                if ($qbitUrl === '' || filter_var($qbitUrl, FILTER_VALIDATE_URL) === false) {
                    $messages->appendMessage(new Message(
                        gettext('A valid qBittorrent WebUI URL is required (e.g. http://192.168.1.50:8080).'),
                        $ref . '.qbit_url'
                    ));
                }
            } elseif ($syncType === 'webhook') {
                $webhookUrl = trim((string)$tunnel->webhook_url);
                if ($webhookUrl === '' || filter_var($webhookUrl, FILTER_VALIDATE_URL) === false) {
                    $messages->appendMessage(new Message(
                        gettext('A valid webhook URL is required.'),
                        $ref . '.webhook_url'
                    ));
                }
                $header = trim((string)$tunnel->webhook_header);
                if ($header !== '' && strpos($header, ':') === false) {
                    $messages->appendMessage(new Message(
                        gettext('Custom header must be formatted as "Header-Name: value".'),
                        $ref . '.webhook_header'
                    ));
                }
            }
        }

        return $messages;
    }
}
