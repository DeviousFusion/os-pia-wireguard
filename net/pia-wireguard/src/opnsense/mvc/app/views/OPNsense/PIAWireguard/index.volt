{#
 # Copyright (C) 2026 DeviousFusion
 # All rights reserved.
 #
 # Redistribution and use in source and binary forms, with or without
 # modification, are permitted provided that the following conditions are met:
 #
 # 1. Redistributions of source code must retain the above copyright notice,
 #    this list of conditions and the following disclaimer.
 #
 # 2. Redistributions in binary form must reproduce the above copyright
 #    notice, this list of conditions and the following disclaimer in the
 #    documentation and/or other materials provided with the distribution.
 #
 # 3. Neither the name of the copyright holder nor the names of its
 #    contributors may be used to endorse or promote products derived from
 #    this software without specific prior written permission.
 #
 # THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 # INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 # AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 # AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 # OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 # SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 # INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 # CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 # ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 # POSSIBILITY OF SUCH DAMAGE.
 #}

<script>
    $(document).ready(function() {
        function updateDialogVisibility() {
            const syncType = $("#tunnel\\.port_sync_type").val();
            $("#frm_DialogTunnel .optional_sync").each(function() {
                const $el = $(this);
                if ($el.hasClass("sync_" + syncType)) {
                    $el.prop("disabled", false);
                    $el.closest("tr").show();
                } else {
                    $el.prop("disabled", true);
                    $el.closest("tr").hide();
                }
            });

            const dipEnabled = $("#tunnel\\.dip").is(":checked");
            $("#frm_DialogTunnel .optional_dip").each(function() {
                const $el = $(this);
                if (dipEnabled) {
                    $el.prop("disabled", false);
                    $el.closest("tr").show();
                } else {
                    $el.prop("disabled", true);
                    $el.closest("tr").hide();
                }
            });
        }

        function rotateTunnel(uuid, $icon) {
            if ($icon.hasClass('fa-spin')) {
                return;
            }
            $icon.addClass('fa-spin');
            ajaxCall('/api/piawireguard/tunnels/rotate_server/' + encodeURIComponent(uuid), {}, function(data, status) {
                setTimeout(function() {
                    $icon.removeClass('fa-spin');
                    $('#grid-tunnels').bootgrid('reload');
                }, 4000);
            });
        }

        $("#grid-tunnels").UIBootgrid({
            search: '/api/piawireguard/tunnels/search_item',
            get: '/api/piawireguard/tunnels/get_item/',
            set: '/api/piawireguard/tunnels/set_item/',
            add: '/api/piawireguard/tunnels/add_item/',
            del: '/api/piawireguard/tunnels/del_item/',
            toggle: '/api/piawireguard/tunnels/toggle_item/',
            options: {
                formatters: {
                    statusbadge: function(column, row) {
                        const st = row.current_status || 'unknown';
                        if (st === 'online') {
                            return '<span class="label label-success">{{ lang._("Online") }}</span>';
                        } else if (st === 'stale') {
                            return '<span class="label label-warning">{{ lang._("Stale") }}</span>';
                        } else if (st === 'disabled') {
                            return '<span class="label label-default">{{ lang._("Disabled") }}</span>';
                        } else if (st === 'pending') {
                            return '<span class="label label-info">{{ lang._("Pending") }}</span>';
                        }
                        return '<span class="label label-danger">' + $('<div/>').text(st).html() + '</span>';
                    },
                    portbadge: function(column, row) {
                        if (row.port_forward !== '1') {
                            return '<span class="text-muted">{{ lang._("Off") }}</span>';
                        }
                        if (row.current_port) {
                            return '<code>' + $('<div/>').text(row.current_port).html() + '</code>';
                        }
                        return '<span class="text-muted">—</span>';
                    }
                }
            },
            commands: {
                rotate: {
                    method: function() {
                        rotateTunnel($(this).data('row-id'), $(this).find('span'));
                    },
                    filter: function(cell) {
                        return cell.getData().enabled === '1';
                    },
                    classname: 'fa fa-fw fa-refresh',
                    title: "{{ lang._('Rotate PIA server') }}",
                    sequence: 50
                }
            }
        });

        const data_get_map = {'frm_general_settings': '/api/piawireguard/settings/get'};
        mapDataToFormUI(data_get_map).done(function() {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
            updateServiceControlUI('piawireguard');
        });

        $("#reconfigureAct").SimpleActionButton({
            onPreAction: function() {
                const dfObj = new $.Deferred();
                saveFormToEndpoint('/api/piawireguard/settings/set', 'frm_general_settings', function() {
                    dfObj.resolve();
                }, true, function() {
                    dfObj.reject();
                });
                return dfObj;
            },
            onAction: function(data, status) {
                updateServiceControlUI('piawireguard');
                $('#piawgChangeMessage').hide();
                setTimeout(function() {
                    $('#grid-tunnels').bootgrid('reload');
                }, 2000);
            }
        });

        $("#checkNowAct").SimpleActionButton({
            onAction: function() {
                setTimeout(function() {
                    $('#grid-tunnels').bootgrid('reload');
                }, 3000);
            }
        });

        $("#refreshRegionsAct").SimpleActionButton();

        $("#tunnel\\.port_sync_type").change(updateDialogVisibility);
        $("#tunnel\\.dip").change(updateDialogVisibility);
        $('#DialogTunnel').on('shown.bs.modal', function() {
            updateDialogVisibility();
        });
    });
</script>

<ul class="nav nav-tabs" data-tabs="tabs" id="maintabs">
    <li class="active"><a data-toggle="tab" id="tunnels_tab" href="#tab_tunnels">{{ lang._('Tunnels') }}</a></li>
    <li><a data-toggle="tab" id="general_tab" href="#tab_general">{{ lang._('General Settings') }}</a></li>
</ul>

<div class="tab-content content-box">
    <div id="tab_tunnels" class="tab-pane fade in active">
        <table id="grid-tunnels" class="table table-condensed table-hover table-striped table-responsive"
               data-editDialog="DialogTunnel" data-editAlert="piawgChangeMessage">
            <thead>
                <tr>
                    <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                    <th data-column-id="enabled" data-width="6em" data-type="string" data-formatter="rowtoggle">{{ lang._('Enabled') }}</th>
                    <th data-column-id="name" data-type="string">{{ lang._('Name') }}</th>
                    <th data-column-id="region_id" data-type="string">{{ lang._('Region') }}</th>
                    <th data-column-id="current_interface" data-width="6em" data-type="string">{{ lang._('Interface') }}</th>
                    <th data-column-id="current_server" data-type="string">{{ lang._('PIA Server') }}</th>
                    <th data-column-id="current_status" data-width="7em" data-type="string" data-formatter="statusbadge">{{ lang._('Status') }}</th>
                    <th data-column-id="current_port" data-width="7em" data-type="string" data-formatter="portbadge">{{ lang._('Fwd Port') }}</th>
                    <th data-column-id="current_handshake" data-type="string">{{ lang._('Handshake') }}</th>
                    <th data-column-id="description" data-type="string">{{ lang._('Description') }}</th>
                    <th data-column-id="commands" data-width="9em" data-formatter="commands" data-sortable="false">{{ lang._('Commands') }}</th>
                </tr>
            </thead>
            <tbody>
            </tbody>
            <tfoot>
                <tr>
                    <td></td>
                    <td>
                        <button data-action="add" type="button" class="btn btn-xs btn-primary"><span class="fa fa-fw fa-plus"></span></button>
                        <button data-action="deleteSelected" type="button" class="btn btn-xs btn-default"><span class="fa fa-fw fa-trash-o"></span></button>
                    </td>
                </tr>
            </tfoot>
        </table>
    </div>
    <div id="tab_general" class="tab-pane fade in">
        {{ partial("layout_partials/base_form", ['fields': formGeneralSettings, 'id': 'frm_general_settings']) }}
    </div>
</div>

<section class="page-content-main">
    <div class="content-box">
        <div class="col-md-12">
            <br/>
            <div id="piawgChangeMessage" class="alert alert-info" style="display: none" role="alert">
                {{ lang._('After changing tunnel settings, click Apply below to regenerate the configuration and reload the service.') }}
            </div>
            <button class="btn btn-primary" id="reconfigureAct"
                    data-endpoint='/api/piawireguard/service/reconfigure'
                    data-label="{{ lang._('Apply') }}"
                    data-service-widget="piawireguard"
                    data-error-title="{{ lang._('Error reconfiguring PIA WireGuard') }}"
                    type="button">
            </button>
            <button class="btn btn-default" id="checkNowAct"
                    data-endpoint='/api/piawireguard/service/check_now'
                    data-label="{{ lang._('Check Tunnels Now') }}"
                    data-error-title="{{ lang._('Error running tunnel check') }}"
                    type="button">
            </button>
            <button class="btn btn-default" id="refreshRegionsAct"
                    data-endpoint='/api/piawireguard/service/refresh_regions'
                    data-label="{{ lang._('Refresh PIA Regions') }}"
                    data-error-title="{{ lang._('Error refreshing PIA regions') }}"
                    type="button">
            </button>
            <br/><br/>
        </div>
    </div>
</section>

{{ partial("layout_partials/base_dialog", ['fields': formDialogTunnel, 'id': 'DialogTunnel', 'label': lang._('Edit PIA WireGuard Tunnel')]) }}
