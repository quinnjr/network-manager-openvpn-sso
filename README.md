# NetworkManager OpenVPN SSO Plugin

A NetworkManager VPN plugin that adds OAuth 2.0 / OIDC Single Sign-On (SSO) support for OpenVPN connections.

[![CI](https://github.com/quinnjr/network-manager-openvpn-sso/actions/workflows/ci.yml/badge.svg)](https://github.com/quinnjr/network-manager-openvpn-sso/actions/workflows/ci.yml)
[![Release](https://github.com/quinnjr/network-manager-openvpn-sso/actions/workflows/release.yml/badge.svg)](https://github.com/quinnjr/network-manager-openvpn-sso/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Features

- **Browser-based SSO authentication** - Opens your default browser for OAuth/OIDC login
- **Automatic OAuth discovery** - Discovers authentication URLs from the OpenVPN server
- **Desktop notifications** - Shows connection status via system notifications
- **Full NetworkManager integration** - Works seamlessly with NetworkManager and network applets

## Installation

### Arch Linux

Install `networkmanager-openvpn-sso` from the AUR, or the packages from the releases:

```bash
sudo pacman -U networkmanager-openvpn-sso-[0-9]*.pkg.tar.zst
# KDE Plasma network applet support (optional)
sudo pacman -U networkmanager-openvpn-sso-plasma-*.pkg.tar.zst
```

### Debian / Ubuntu

```bash
sudo dpkg -i networkmanager-openvpn-sso_*_amd64.deb
sudo apt-get install -f  # Install any missing dependencies
```

### Fedora / RHEL / CentOS

```bash
sudo dnf install networkmanager-openvpn-sso-*.x86_64.rpm
```

### Other Linux Distributions

```bash
# Download and extract the tarball
tar -xzf nm-openvpn-sso-service-linux-x86_64.tar.gz

# Run the install script
sudo ./install.sh
```

## Usage

### Importing an OpenVPN Configuration

1. Import your `.ovpn` file using NetworkManager. The import is done by NetworkManager's own OpenVPN plugin, so it must be installed (`networkmanager-openvpn` on Arch, `network-manager-openvpn` on Debian/Ubuntu, `NetworkManager-openvpn` on Fedora):

```bash
nmcli connection import type openvpn file your-vpn-config.ovpn
```

2. Modify the connection to use the SSO plugin:

```bash
# Get the connection name
nmcli connection show | grep vpn

# Update to use SSO plugin
nmcli connection modify "your-vpn-name" vpn.service-type org.freedesktop.NetworkManager.openvpn-sso
```

3. Connect to the VPN:

```bash
nmcli connection up "your-vpn-name"
```

Your default browser will open for SSO authentication. After successful login, the VPN connection will be established automatically.

### Using with Network Manager GUI

#### GNOME and other desktops

This project includes a **connection editor** for GNOME Settings and `nm-connection-editor`. It shows the username, the configuration file and optional gateway, port and protocol overrides. Saving keeps the connection's other settings, such as ones set with `nmcli`. It doesn't import `.ovpn` files; add a VPN of type "OpenVPN SSO" and choose the file, or import it with `nmcli` as above.

The Arch, Debian and Fedora packages include the editor. The release tarball doesn't; from source, see [Building from Source](#building-from-source). Log out and back in after installing, because GNOME Shell reads the list of VPN plugins only at startup.

You can connect from the system menu, with `nmcli connection up` or with the `vpn-sso-connect` helper (also in the application menu as "VPN SSO Connect").

#### KDE Plasma

This project includes a native **plasma-nm UI plugin** that integrates directly with KDE Plasma's network applet. When installed, you can:

- Create, configure, and manage OpenVPN SSO connections from Plasma's network settings
- Import `.ovpn` files directly through the Plasma UI
- Connect and disconnect from the system tray network applet

On Arch Linux it is the separate package `networkmanager-openvpn-sso-plasma`; from source, see [Building from Source](#building-from-source). The Debian/Fedora packages and the release tarball don't include it.

**If the plugin is not installed**, you can still use:

1. **Command line**: `nmcli connection up "your-vpn-name"`
2. **vpn-sso-connect**: Helper script with KDialog integration (installed with this package)

## Requirements

- NetworkManager
- OpenVPN
- D-Bus
- A graphical session (for browser-based authentication)
- NetworkManager's OpenVPN plugin, to import `.ovpn` files with `nmcli`

## Building from Source

### Prerequisites

```bash
# Arch Linux
sudo pacman -S rust cargo dbus openssl pkgconf

# For the GNOME connection editor (optional)
sudo pacman -S make libnm gtk3 gtk4

# For KDE Plasma integration (optional)
sudo pacman -S extra-cmake-modules qt6-base networkmanager-qt kio ki18n kcoreaddons plasma-nm

# Debian/Ubuntu
sudo apt-get install rustc cargo libdbus-1-dev libssl-dev pkg-config
# For the GNOME connection editor (optional)
sudo apt-get install make libnm-dev libgtk-3-dev libgtk-4-dev

# Fedora
sudo dnf install rust cargo dbus-devel openssl-devel pkg-config
# For the GNOME connection editor (optional)
sudo dnf install make NetworkManager-libnm-devel gtk3-devel gtk4-devel
```

### Build

```bash
git clone https://github.com/quinnjr/network-manager-openvpn-sso.git
cd network-manager-openvpn-sso
cargo build --release

# GNOME connection editor (optional, needs the GNOME packages above)
make -C gnome-nm-plugin

# KDE Plasma network applet support (optional, needs the KDE packages above)
cmake -B plasma-nm-plugin/build -S plasma-nm-plugin
cmake --build plasma-nm-plugin/build
```

Build as your normal user; `install.sh` only installs what was built.

### Install

```bash
sudo ./install.sh
```

`install.sh` installs under `/usr` by default. With `PREFIX` set to anything else (e.g. `sudo PREFIX=/usr/local ./install.sh`), the NetworkManager plugin file and the D-Bus policy go under `/etc`, the only other place NetworkManager and D-Bus read them from. Pass the same `PREFIX` to `uninstall.sh`.

### Uninstall

```bash
sudo ./uninstall.sh
```

## Configuration

A connection either points at an OpenVPN config file (`vpn.data` key `config`, as created by the Plasma import; OpenVPN runs from that file's folder, so relative `ca`/`cert`/`key` paths work), or carries the individual settings that `nmcli connection import` writes. From those the plugin uses `remote`, `port`, `proto-tcp`, `dev`, `dev-type`, `tap-dev`, `ca`, `cert`, `key`, `ta`, `ta-dir`, `tls-crypt`, `tls-crypt-v2`, `tls-cipher`, `tls-version-min`, `tls-version-max`, `cipher`, `data-ciphers`, `data-ciphers-fallback`, `auth`, `remote-cert-tls`, `ns-cert-type`, `verify-x509-name`, `crl-verify-file`, `crl-verify-dir`, `extra-certs`, `comp-lzo`, `compress`, `allow-compression`, `tunnel-mtu`, `fragment-size`, `mssfix`, `reneg-seconds`, `ping`, `ping-exit`, `ping-restart`, `connect-timeout`, `float`, `remote-random` and `username`. Other settings are ignored; for those, point the connection at the `.ovpn` file instead.

### Config files and security

OpenVPN runs as root, but any desktop user can create a VPN connection. So a config file can only use everything OpenVPN offers if nobody but root can change it: the file is in `/etc/openvpn`, and the file and all folders above it belong to root and aren't writable for others.

From any other config file, such as one in your home folder, the plugin only takes the usual client options. It leaves out scripts (`up`, `down`, ...) and logs that. Options like `plugin` or `config` make the connection fail with a message that names the line. If you need them and trust the file, install it as root:

```bash
sudo install -Dm600 your-vpn-config.ovpn /etc/openvpn/your-vpn-config.ovpn
nmcli connection modify "your-vpn-name" +vpn.data config=/etc/openvpn/your-vpn-config.ovpn
```

### Which traffic uses the VPN

NetworkManager sends all traffic through the VPN unless the connection says otherwise, for IPv4 and IPv6 separately. OpenVPN doesn't tell the plugin whether the server pushed `redirect-gateway`, so the connection's own settings decide, as with NetworkManager's OpenVPN plugin. To use the VPN only for the routes the server pushes:

```bash
nmcli connection modify "your-vpn-name" ipv4.never-default yes ipv6.never-default yes
```

IPv6 traffic can only use the VPN if the server assigns an IPv6 address. If it doesn't, IPv6 keeps using your normal connection; the plugin notes that in the log.

### Sessions

The plugin doesn't store session tokens. Each connection starts with a browser login, and the session then lasts as long as the server allows: OpenVPN renews it on renegotiation with the token the server issued (`auth-gen-token`). When the server rejects that token, the plugin ends the connection and NetworkManager reports it as failed; connect again to log in.

## Troubleshooting

### Browser doesn't open

Ensure you have a default browser set and that `xdg-open` or your browser is accessible. The plugin will try multiple methods to open the browser:

1. `xdg-open` run in the user's session via `systemd-run --user`
2. `xdg-open` run via `runuser -u <user>` if the above fails
3. A direct browser launch via `runuser -u <user>`, trying in order: `vivaldi-stable`, `vivaldi`, `firefox`, `chromium`, `google-chrome-stable`, `brave`

### Connection times out

Check the NetworkManager logs for details:

```bash
journalctl -u NetworkManager -f
```

If the log says that the plugin cannot receive the login on localhost port 19823, another program uses that port. Servers that complete the login themselves, such as openvpn-auth-oauth2, still work. Others need the port free.

### VPN connects but no network access

Verify that the VPN routes are correctly applied:

```bash
ip route | grep tun
ip -6 route | grep tun
```

### KDE Plasma shows "missing support" message

This means the plasma-nm UI plugin is not installed. On Arch Linux, install `networkmanager-openvpn-sso-plasma`. From source, install the KDE build dependencies, build the plugin as your user and re-run the installer:

```bash
# Arch Linux
sudo pacman -S extra-cmake-modules qt6-base networkmanager-qt kio ki18n kcoreaddons plasma-nm
cmake -B plasma-nm-plugin/build -S plasma-nm-plugin
cmake --build plasma-nm-plugin/build
sudo ./install.sh
```

The VPN still works without the plugin—use `nmcli` or `vpn-sso-connect` to connect.

## How It Works

1. NetworkManager activates the VPN connection
2. The plugin starts OpenVPN with management interface enabled
3. OpenVPN connects to the server and receives an SSO authentication URL
4. The plugin opens your browser to the authentication URL
5. After successful authentication, the server provides credentials
6. The plugin completes the VPN connection and configures networking

## License

MIT License - see [LICENSE](LICENSE) for details.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## Support

- [GitHub Issues](https://github.com/quinnjr/network-manager-openvpn-sso/issues)

---

Made with ❤️ by [Joseph R. Quinn](https://github.com/quinnjr)
