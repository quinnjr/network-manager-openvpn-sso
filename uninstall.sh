#!/bin/bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Joseph R. Quinn
#
# Uninstall script for nm-openvpn-sso NetworkManager plugin.
# Use the same PREFIX/LIBDIR/SYSCONFDIR as for install.sh.

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'

info() { echo -e "${GREEN}[INFO]${NC} $1"; }
error() {
    echo -e "${RED}[ERROR]${NC} $1"
    exit 1
}

if [[ $EUID -ne 0 ]]; then
    error "This script must be run as root (use sudo)"
fi

PREFIX="${PREFIX:-/usr}"
LIBDIR="${LIBDIR:-$PREFIX/lib}"
SYSCONFDIR="${SYSCONFDIR:-/etc}"

if [[ "$PREFIX" == "/usr" ]]; then
    NM_VPN_DIR="/usr/lib/NetworkManager/VPN"
    DBUS_SYSTEM_CONF="/usr/share/dbus-1/system.d"
else
    NM_VPN_DIR="$SYSCONFDIR/NetworkManager/VPN"
    DBUS_SYSTEM_CONF="$SYSCONFDIR/dbus-1/system.d"
fi

QT_PLUGIN_DIRS=("$LIBDIR/qt6/plugins")
for qtpaths in qtpaths6 qtpaths-qt6 /usr/lib/qt6/bin/qtpaths; do
    if command -v "$qtpaths" &>/dev/null; then
        dir="$("$qtpaths" --query QT_INSTALL_PLUGINS 2>/dev/null || true)"
        [[ -n "$dir" ]] && QT_PLUGIN_DIRS+=("$dir")
    fi
done

info "Removing files..."
rm -f "$LIBDIR/nm-openvpn-sso-service"
rm -f "$LIBDIR/nm-openvpn-sso-auth-dialog"
rm -f "$LIBDIR/NetworkManager/libnm-vpn-plugin-openvpn-sso.so"
rm -f "$LIBDIR/NetworkManager/libnm-vpn-plugin-openvpn-sso-editor.so"
rm -f "$LIBDIR/NetworkManager/libnm-gtk4-vpn-plugin-openvpn-sso-editor.so"
rm -f "$NM_VPN_DIR/nm-openvpn-sso-service.name"
rm -f "$DBUS_SYSTEM_CONF/org.freedesktop.NetworkManager.openvpn-sso.conf"
rm -f "$PREFIX/bin/vpn-sso-connect"
rm -f "$PREFIX/share/applications/vpn-sso-connect.desktop"
for dir in "${QT_PLUGIN_DIRS[@]}"; do
    rm -f "$dir/plasma/network/vpn/plasmanetworkmanagement_openvpnssoui.so"
done
rm -rf /var/lib/nm-openvpn-sso

info "Reloading daemons..."
dbus-send --system --type=method_call --dest=org.freedesktop.DBus \
    /org/freedesktop/DBus org.freedesktop.DBus.ReloadConfig 2>/dev/null || true

info "Restarting NetworkManager..."
systemctl restart NetworkManager

info "Uninstall complete!"
