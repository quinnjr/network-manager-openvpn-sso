# Maintainer: Joseph R. Quinn <quinn.josephr@protonmail.com>
pkgbase=networkmanager-openvpn-sso
pkgname=('networkmanager-openvpn-sso' 'networkmanager-openvpn-sso-plasma')
pkgver=0.5.1
pkgrel=1
pkgdesc="NetworkManager VPN plugin for OpenVPN with SSO/OAuth authentication"
arch=('x86_64')
url="https://github.com/quinnjr/network-manager-openvpn-sso"
license=('MIT')
makedepends=('cargo' 'cmake' 'openvpn' 'libnm' 'gtk3' 'gtk4' 'extra-cmake-modules' 'qt6-base' 'networkmanager-qt' 'kio' 'ki18n' 'kcoreaddons' 'plasma-nm')
# !lto: makepkg's -flto CFLAGS produce GCC bitcode objects for aws-lc's C code
# that rust's lld cannot link (undefined C symbols at link time)
# !debug: the binary is stripped by the release profile already
options=('!lto' '!debug')
source=()
sha256sums=()

build() {
    cd "$startdir"
    cargo build --release --locked

    # The GNOME connection editor (GTK 4 for GNOME Settings, GTK 3 for
    # nm-connection-editor), also built outside the source tree
    make -C gnome-nm-plugin BUILDDIR="$srcdir/gnome-build"

    # The plasma-nm plugin; built outside the source tree so that a build
    # directory left over from a manual build is never packaged
    cmake -B "$srcdir/plasma-build" -S plasma-nm-plugin -DCMAKE_BUILD_TYPE=None
    cmake --build "$srcdir/plasma-build"
}

package_networkmanager-openvpn-sso() {
    depends=('networkmanager' 'libnm' 'glib2' 'openvpn' 'dbus' 'bash' 'libgcc' 'glibc')
    optdepends=('networkmanager-openvpn: import .ovpn files with nmcli'
                'networkmanager-openvpn-sso-plasma: KDE Plasma network applet integration'
                'gtk4: connection editor in GNOME Settings'
                'gtk3: connection editor in nm-connection-editor')
    conflicts=('networkmanager-openvpn-sso-git')

    cd "$startdir"

    # Install binary (same location pattern as nm-openvpn-service)
    install -Dm755 "target/release/nm-openvpn-sso-service" \
        "$pkgdir/usr/lib/nm-openvpn-sso-service"

    # Install the VPN auth dialog and the GNOME connection editor (both
    # referenced by the .name file)
    install -Dm755 "data/nm-openvpn-sso-auth-dialog.sh" \
        "$pkgdir/usr/lib/nm-openvpn-sso-auth-dialog"
    make -C gnome-nm-plugin install BUILDDIR="$srcdir/gnome-build" \
        DESTDIR="$pkgdir" PLUGINDIR=/usr/lib/NetworkManager

    # Install NetworkManager VPN plugin name file
    install -Dm644 "data/nm-openvpn-sso-service.name" \
        "$pkgdir/usr/lib/NetworkManager/VPN/nm-openvpn-sso-service.name"

    # Install D-Bus policy (allows root to own the bus name)
    install -Dm644 "data/org.freedesktop.NetworkManager.openvpn-sso.conf" \
        "$pkgdir/usr/share/dbus-1/system.d/nm-openvpn-sso-service.conf"

    # Install helper script for KDE/CLI users
    install -Dm755 "data/vpn-sso-connect.sh" \
        "$pkgdir/usr/bin/vpn-sso-connect"

    # Install desktop entry
    install -Dm644 "data/vpn-sso-connect.desktop" \
        "$pkgdir/usr/share/applications/vpn-sso-connect.desktop"

    # Install license
    install -Dm644 "LICENSE" "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
}

package_networkmanager-openvpn-sso-plasma() {
    pkgdesc="KDE Plasma network applet support for networkmanager-openvpn-sso"
    depends=('networkmanager-openvpn-sso' 'plasma-nm' 'qt6-base' 'networkmanager-qt' 'kio' 'ki18n'
             'kcoreaddons' 'libnm' 'glib2' 'libgcc' 'libstdc++' 'glibc')

    cd "$startdir"

    install -Dm755 "$srcdir/plasma-build/plasmanetworkmanagement_openvpnssoui.so" \
        "$pkgdir/usr/lib/qt6/plugins/plasma/network/vpn/plasmanetworkmanagement_openvpnssoui.so"
    install -Dm644 "LICENSE" "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
}
