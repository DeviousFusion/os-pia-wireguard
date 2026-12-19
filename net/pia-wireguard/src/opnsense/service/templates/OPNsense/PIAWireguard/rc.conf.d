{% if not helpers.empty('OPNsense.PIAWireguard.general.enabled') %}
piawireguard_enable="YES"
{% else %}
piawireguard_enable="NO"
{% endif %}
