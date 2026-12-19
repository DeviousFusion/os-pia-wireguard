#!/bin/sh

mkdir -p /var/db/piawireguard
chmod 0700 /var/db/piawireguard

if [ -f /usr/local/etc/piawireguard.json ]; then
    chmod 0600 /usr/local/etc/piawireguard.json
fi
