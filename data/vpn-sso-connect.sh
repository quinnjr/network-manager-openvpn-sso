#!/bin/bash
# VPN SSO Connection Helper
# This script helps connect to SSO-enabled VPN connections on KDE and other desktops

set -euo pipefail

SERVICE_TYPE="org.freedesktop.NetworkManager.openvpn-sso"

# Colors for output (only on a terminal)
if [[ -t 1 ]]; then
    RED='\033[0;31m'
    GREEN='\033[0;32m'
    YELLOW='\033[1;33m'
    NC='\033[0m' # No Color
else
    RED='' GREEN='' YELLOW='' NC=''
fi

notify() {
    notify-send "$@" 2>/dev/null || true
}

# Print the UUIDs of all SSO VPN connections, one per line. UUIDs are used
# instead of names: names may contain spaces, colons or shell syntax.
get_sso_uuids() {
    local uuid type
    while IFS=: read -r uuid type; do
        [[ "$type" == "vpn" ]] || continue
        if [[ "$(nmcli -g vpn.service-type connection show uuid "$uuid" 2>/dev/null)" == "$SERVICE_TYPE" ]]; then
            printf '%s\n' "$uuid"
        fi
    done < <(nmcli -t -f UUID,TYPE connection show)
}

# Name of a connection given by UUID
connection_name() {
    nmcli -g connection.id connection show uuid "$1"
}

# Find a connection given by name or UUID; prints its UUID
resolve_connection() {
    local uuid
    while IFS= read -r uuid; do
        if [[ "$uuid" == "$1" || "$(connection_name "$uuid")" == "$1" ]]; then
            printf '%s\n' "$uuid"
            return 0
        fi
    done < <(get_sso_uuids)
    echo -e "${RED}No SSO VPN connection named '$1'.${NC}" >&2
    return 1
}

is_active() {
    [[ "$(nmcli -g GENERAL.STATE connection show uuid "$1" 2>/dev/null)" == "activated" ]]
}

# Show connection status
show_status() {
    local name
    name="$(connection_name "$1")"
    if is_active "$1"; then
        echo -e "${GREEN}●${NC} $name (connected)"
    else
        echo -e "${RED}○${NC} $name (disconnected)"
    fi
}

# Connect to VPN
connect_vpn() {
    local name
    name="$(connection_name "$1")"
    echo -e "${YELLOW}Connecting to $name...${NC}"
    echo "Your browser will open for SSO authentication."
    if nmcli connection up uuid "$1"; then
        echo -e "${GREEN}Successfully connected to $name${NC}"
        notify "VPN Connected" "Successfully connected to $name" -i network-vpn
    else
        echo -e "${RED}Failed to connect to $name${NC}"
        notify "VPN Connection Failed" "Failed to connect to $name" -i network-error
        return 1
    fi
}

# Disconnect from VPN
disconnect_vpn() {
    local name
    name="$(connection_name "$1")"
    echo -e "${YELLOW}Disconnecting from $name...${NC}"
    if nmcli connection down uuid "$1"; then
        echo -e "${GREEN}Disconnected from $name${NC}"
        notify "VPN Disconnected" "Disconnected from $name" -i network-offline
    else
        echo -e "${RED}Failed to disconnect from $name${NC}"
        notify "VPN Disconnect Failed" "Failed to disconnect from $name" -i network-error
        return 1
    fi
}

# Toggle connection
toggle_vpn() {
    if is_active "$1"; then
        disconnect_vpn "$1"
    else
        connect_vpn "$1"
    fi
}

# Status of all connections; also as a notification when not on a terminal
# (e.g. the desktop entry's "Show VPN Status" action)
status_all() {
    local uuid lines=""
    while IFS= read -r uuid; do
        lines+="$(show_status "$uuid")"$'\n'
    done < <(get_sso_uuids)
    if [[ -z "$lines" ]]; then
        lines="No SSO VPN connections found."$'\n'
    fi
    printf '%s' "$lines"
    if [[ ! -t 1 ]]; then
        notify "VPN Status" "$lines" -i network-vpn
    fi
}

# Main menu using kdialog if available, otherwise CLI
main() {
    local -a uuids
    mapfile -t uuids < <(get_sso_uuids)

    if [[ ${#uuids[@]} -eq 0 ]]; then
        echo -e "${RED}No SSO VPN connections found.${NC}"
        echo "Import a connection with: nmcli connection import type openvpn file your-config.ovpn"
        echo "Then configure it: nmcli connection modify \"name\" vpn.service-type $SERVICE_TYPE"
        notify "VPN SSO Connect" "No SSO VPN connections found." -i network-error
        exit 1
    fi

    # If only one connection, toggle it directly
    if [[ ${#uuids[@]} -eq 1 ]]; then
        toggle_vpn "${uuids[0]}"
        exit
    fi

    # Try kdialog for KDE, fall back to CLI
    if command -v kdialog &>/dev/null && [[ -n "${DISPLAY:-}" || -n "${WAYLAND_DISPLAY:-}" ]]; then
        # kdialog --menu takes tag/label pairs; the UUID is the tag
        local -a items=()
        local uuid
        for uuid in "${uuids[@]}"; do
            if is_active "$uuid"; then
                items+=("$uuid" "● $(connection_name "$uuid") - Connected, click to disconnect")
            else
                items+=("$uuid" "○ $(connection_name "$uuid") - Disconnected, click to connect")
            fi
        done

        local selected
        selected=$(kdialog --menu "Select VPN Connection" "${items[@]}" 2>/dev/null) || exit 0
        if [[ -n "$selected" ]]; then
            toggle_vpn "$selected"
        fi
    elif [[ -t 0 ]]; then
        # CLI fallback
        echo "SSO VPN Connections:"
        echo "===================="
        local i=1 uuid
        for uuid in "${uuids[@]}"; do
            echo -n "  $i) "
            show_status "$uuid"
            i=$((i + 1))
        done
        echo ""
        local choice
        read -r -p "Enter number to toggle (or 'q' to quit): " choice || exit 0

        if [[ "$choice" =~ ^[0-9]+$ ]] && ((choice >= 1 && choice <= ${#uuids[@]})); then
            toggle_vpn "${uuids[$((choice - 1))]}"
        fi
    else
        # Started without a terminal and without kdialog: nowhere to ask
        notify "VPN SSO Connect" "Several SSO VPN connections exist. Run vpn-sso-connect --toggle NAME in a terminal." -i network-vpn
        exit 1
    fi
}

# Handle command line arguments
case "${1:-}" in
    --list)
        while IFS= read -r uuid; do
            connection_name "$uuid"
        done < <(get_sso_uuids)
        ;;
    --status)
        status_all
        ;;
    --connect | --disconnect | --toggle)
        if [[ -z "${2:-}" ]]; then
            echo "Usage: $0 $1 <connection-name>"
            exit 1
        fi
        uuid="$(resolve_connection "$2")"
        case "$1" in
            --connect) connect_vpn "$uuid" ;;
            --disconnect) disconnect_vpn "$uuid" ;;
            --toggle) toggle_vpn "$uuid" ;;
        esac
        ;;
    --help | -h)
        echo "VPN SSO Connection Helper"
        echo ""
        echo "Usage: $0 [OPTION] [CONNECTION]"
        echo ""
        echo "Options:"
        echo "  --list              List all SSO VPN connections"
        echo "  --status            Show status of all SSO VPN connections"
        echo "  --connect NAME      Connect to specified VPN"
        echo "  --disconnect NAME   Disconnect from specified VPN"
        echo "  --toggle NAME       Toggle connection state"
        echo "  --help              Show this help"
        echo ""
        echo "NAME may also be the connection's UUID."
        echo "Without arguments, shows an interactive menu."
        ;;
    *)
        main
        ;;
esac
