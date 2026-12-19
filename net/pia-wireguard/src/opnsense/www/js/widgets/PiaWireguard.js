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

export default class PiaWireguard extends BaseTableWidget {
    constructor() {
        super();
    }

    getGridOptions() {
        return {
            sizeToContent: 650
        };
    }

    getMarkup() {
        let $container = $('<div></div>');
        let $table = this.createTable('piaWgTable', {
            headerPosition: 'top',
            headers: [
                this.translations.tunnel,
                this.translations.details
            ]
        });
        $container.append($table);
        return $container;
    }

    async onWidgetTick() {
        const statusData = await this.ajaxCall(`/api/piawireguard/service/${'status'}`);
        if (!statusData || statusData.status !== 'running') {
            this.displayMessage(this.translations.servicedisabled);
            return;
        }

        const tunnelData = await this.ajaxCall(`/api/piawireguard/tunnels/${'search_item'}`);
        if (!tunnelData || !tunnelData.rows || tunnelData.rows.length === 0) {
            this.displayMessage(this.translations.notunnels);
            return;
        }

        this.processTunnels(tunnelData.rows);
    }

    displayMessage(message) {
        const $msg = $(`
            <div class="error-message">
                <a href="/ui/piawireguard/">${message}</a>
            </div>
        `);
        $('#piaWgTable').empty().append($msg);
    }

    escapeHtml(str) {
        return $('<div/>').text(str || '').html();
    }

    processTunnels(tunnels) {
        if (!this.dataChanged('tunnels', tunnels)) {
            return;
        }

        $('.piawg-tooltip').tooltip('hide');

        let rows = [];
        tunnels.forEach(t => {
            const st = t.current_status || 'unknown';
            let colorClass = 'text-danger';
            if (st === 'online') {
                colorClass = 'text-success';
            } else if (st === 'stale' || st === 'connecting' || st === 'pending') {
                colorClass = 'text-warning';
            } else if (st === 'disabled' || t.enabled !== '1') {
                colorClass = 'text-muted';
            }

            const iface = this.escapeHtml(t.current_interface || this.translations.undefined);
            const server = this.escapeHtml(t.current_server || this.translations.undefined);
            const handshake = this.escapeHtml(t.current_handshake || this.translations.undefined);
            const port = t.port_forward === '1'
                ? this.escapeHtml(t.current_port || this.translations.undefined)
                : this.translations.off;

            rows.push([
                `
                    <div class="piawg-name">
                        <i class="fa fa-circle ${colorClass} piawg-tooltip" title="${this.escapeHtml(st)}"></i>
                        &nbsp;<a href="/ui/piawireguard/">${this.escapeHtml(t.name)}</a>
                        <small class="text-muted">(${iface})</small>
                    </div>
                    <div><em>${this.translations.server}:</em> ${server}</div>
                `,
                `
                    <div class="piawg-details">
                        <div><em>${this.translations.port}:</em> <code>${port}</code></div>
                        <div><em>${this.translations.handshake}:</em> ${handshake}</div>
                    </div>
                `
            ]);
        });

        super.updateTable('piaWgTable', rows);
        $('.piawg-tooltip').tooltip({container: 'body'});
    }

    onWidgetResize(elem, width, height) {
        if (width < 320) {
            $('#header_piaWgTable').hide();
            $('.piawg-details').parent().hide();
        } else {
            $('#header_piaWgTable').show();
            $('.piawg-details').parent().show();
        }
        return true;
    }
}
