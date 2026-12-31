#!/bin/bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Joseph R. Quinn
#
# Install script for nm-openvpn-sso NetworkManager plugin.
#
# Works from a release tarball (prebuilt binary next to this script) and from
# a source checkout after "cargo build --release" (and, for GNOME and KDE
# Plasma, the editor plugin builds). It never builds anything itself: building
# as root would need root's Rust toolchain and leave root-owned build
# directories.

set -euo pipefail

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

info() { echo -e "${GREEN}[INFO]${NC} $1"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
error() {
    echo -e "${RED}[ERROR]${NC} $1"
    exit 1
}

# Check if running as root
if [[ $EUID -ne 0 ]]; then
    error "This script must be run as root (use sudo)"
fi

cd "$(dirname "$0")"

# Installation prefix
PREFIX="${PREFIX:-/usr}"
LIBDIR="${LIBDIR:-$PREFIX/lib}"
SYSCONFDIR="${SYSCONFDIR:-/etc}"

# NetworkManager reads VPN plugin files only from /usr/lib/NetworkManager/VPN
# and /etc/NetworkManager/VPN; the system bus reads policies only from
# /usr/share/dbus-1/system.d and /etc/dbus-1/system.d. Outside /usr, use /etc.
if [[ "$PREFIX" == "/usr" ]]; then
    NM_VPN_DIR="/usr/lib/NetworkManager/VPN"
    DBUS_SYSTEM_CONF="/usr/share/dbus-1/system.d"
else
    NM_VPN_DIR="$SYSCONFDIR/NetworkManager/VPN"
    DBUS_SYSTEM_CONF="$SYSCONFDIR/dbus-1/system.d"
fi
SERVICE_BINARY="$LIBDIR/nm-openvpn-sso-service"
AUTH_DIALOG="$LIBDIR/nm-openvpn-sso-auth-dialog"
GNOME_PLUGIN_DIR="$LIBDIR/NetworkManager"
DESKTOP_DIR="$PREFIX/share/applications"
BIN_DIR="$PREFIX/bin"

# Locate the files: release tarball layout first, then the source checkout
if [[ -f nm-openvpn-sso-service ]]; then
    BINARY="nm-openvpn-sso-service"
elif [[ -f target/release/nm-openvpn-sso-service ]]; then
    BINARY="target/release/nm-openvpn-sso-service"
else
    error "nm-openvpn-sso-service not found. In a source checkout, build it first as your user: cargo build --release"
fi
[[ -d data ]] || error "data/ directory not found next to install.sh"

# Install binary
info "Installing $SERVICE_BINARY..."
install -Dm755 "$BINARY" "$SERVICE_BINARY"

# Older versions cached session tokens here; nothing uses them anymore
rm -rf /var/lib/nm-openvpn-sso

# Install the VPN auth dialog (GNOME Shell runs it, see the .name file)
info "Installing $AUTH_DIALOG..."
install -Dm755 data/nm-openvpn-sso-auth-dialog.sh "$AUTH_DIALOG"

# Install the GNOME connection editor if it was built
GNOME_BUILD_DIR="gnome-nm-plugin/build"
GNOME_LIBS=(libnm-vpn-plugin-openvpn-sso.so
    libnm-vpn-plugin-openvpn-sso-editor.so
    libnm-gtk4-vpn-plugin-openvpn-sso-editor.so)
GNOME_INSTALLED=true
for lib in "${GNOME_LIBS[@]}"; do
    [[ -f "$GNOME_BUILD_DIR/$lib" ]] || GNOME_INSTALLED=false
done
if [[ "$GNOME_INSTALLED" == "true" ]]; then
    info "Installing GNOME connection editor to $GNOME_PLUGIN_DIR..."
    for lib in "${GNOME_LIBS[@]}"; do
        install -Dm755 "$GNOME_BUILD_DIR/$lib" "$GNOME_PLUGIN_DIR/$lib"
    done
fi

# Install NetworkManager plugin file, pointing at the installed files
info "Installing NetworkManager plugin configuration to $NM_VPN_DIR..."
mkdir -p "$NM_VPN_DIR"
sed -e "s|^program=.*|program=$SERVICE_BINARY|" \
    -e "s|^plugin=.*|plugin=$GNOME_PLUGIN_DIR/${GNOME_LIBS[0]}|" \
    -e "s|^auth-dialog=.*|auth-dialog=$AUTH_DIALOG|" \
    data/nm-openvpn-sso-service.name \
    >"$NM_VPN_DIR/nm-openvpn-sso-service.name"
chmod 644 "$NM_VPN_DIR/nm-openvpn-sso-service.name"

# Install D-Bus policy
info "Installing D-Bus policy to $DBUS_SYSTEM_CONF..."
install -Dm644 data/org.freedesktop.NetworkManager.openvpn-sso.conf \
    "$DBUS_SYSTEM_CONF/org.freedesktop.NetworkManager.openvpn-sso.conf"

# Install helper script
info "Installing VPN helper script..."
install -Dm755 data/vpn-sso-connect.sh "$BIN_DIR/vpn-sso-connect"

# Install desktop file
info "Installing desktop entry..."
install -Dm644 data/vpn-sso-connect.desktop "$DESKTOP_DIR/vpn-sso-connect.desktop"

# Install the plasma-nm plugin if it was built
PLASMA_PLUGIN="plasma-nm-plugin/build/plasmanetworkmanagement_openvpnssoui.so"
PLASMA_INSTALLED=false
if [[ -f "$PLASMA_PLUGIN" ]]; then
    QT_PLUGIN_DIR=""
    for qtpaths in qtpaths6 qtpaths-qt6 /usr/lib/qt6/bin/qtpaths; do
        if command -v "$qtpaths" &>/dev/null; then
            QT_PLUGIN_DIR="$("$qtpaths" --query QT_INSTALL_PLUGINS 2>/dev/null || true)"
            [[ -n "$QT_PLUGIN_DIR" ]] && break
        fi
    done
    if [[ -z "$QT_PLUGIN_DIR" ]]; then
        QT_PLUGIN_DIR="$LIBDIR/qt6/plugins"
        warn "qtpaths6 not found; assuming Qt plugins live in $QT_PLUGIN_DIR"
    fi
    info "Installing plasma-nm plugin to $QT_PLUGIN_DIR/plasma/network/vpn..."
    install -Dm755 "$PLASMA_PLUGIN" \
        "$QT_PLUGIN_DIR/plasma/network/vpn/plasmanetworkmanagement_openvpnssoui.so"
    PLASMA_INSTALLED=true
fi

# Reload daemons
info "Reloading system daemons..."
dbus-send --system --type=method_call --dest=org.freedesktop.DBus \
    /org/freedesktop/DBus org.freedesktop.DBus.ReloadConfig 2>/dev/null || true

# Update desktop database
update-desktop-database "$DESKTOP_DIR" 2>/dev/null || true

# Restart NetworkManager to pick up the new plugin
info "Restarting NetworkManager..."
systemctl restart NetworkManager

info "Installation complete!"
echo ""
echo "The OpenVPN SSO plugin is now available in NetworkManager."
echo ""
echo "To add a VPN connection (needs NetworkManager's OpenVPN plugin for the import):"
echo "  nmcli connection import type openvpn file your-config.ovpn"
echo "  nmcli connection modify \"connection-name\" vpn.service-type org.freedesktop.NetworkManager.openvpn-sso"
echo ""
echo "To connect:"
echo "  nmcli connection up \"connection-name\""
echo ""
echo "Or use the 'VPN SSO Connect' app from your application menu."
if [[ "$GNOME_INSTALLED" != "true" && -d gnome-nm-plugin ]]; then
    echo ""
    echo "Note: GNOME Settings and nm-connection-editor can't edit these connections yet."
    echo "To add the GNOME connection editor, build it as your user and re-run this script:"
    echo "  make -C gnome-nm-plugin"
fi
if [[ "$PLASMA_INSTALLED" != "true" && -d plasma-nm-plugin ]]; then
    echo ""
    echo "Note: KDE Plasma users may see 'missing support' in the network applet."
    echo "To add Plasma integration, build the plugin as your user and re-run this script:"
    echo "  cmake -B plasma-nm-plugin/build -S plasma-nm-plugin && cmake --build plasma-nm-plugin/build"
fi
