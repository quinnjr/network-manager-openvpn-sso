// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Joseph R. Quinn

//! Checks OpenVPN config files before OpenVPN runs them as root.
//!
//! NetworkManager lets any active desktop user create VPN connections, by
//! default without a password, and a config file can run scripts, load plugins
//! and write files. So only files that nobody but root can change (in
//! `/etc/openvpn`) are run as they are. Any other file is read once, reduced to
//! the options in `ALLOWED`, and handed to OpenVPN on stdin, so it can't be
//! exchanged after the check.

use anyhow::{bail, Context, Result};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use tracing::warn;

/// Config files in here run unrestricted if only root can change them.
const TRUSTED_DIR: &str = "/etc/openvpn";

const MAX_SIZE: u64 = 1024 * 1024;

/// OpenVPN reads lines into a buffer of 256 bytes. Longer ones would be split
/// there, and their second part read as a line of its own.
const MAX_LINE: usize = 250;

/// Options a config file may use wherever it is. They must not run programs,
/// load libraries, write files, read further options, or send the content of a
/// local file to the server.
const ALLOWED: &[&str] = &[
    "allow-compression",
    "allow-pull-fqdn",
    "allow-recursive-routing",
    "auth",
    "auth-nocache",
    "auth-retry",
    "bind",
    "block-ipv6",
    "ca",
    "cert",
    "cipher",
    "client",
    "comp-lzo",
    "comp-noadapt",
    "compat-mode",
    "compress",
    "connect-retry",
    "connect-retry-max",
    "connect-timeout",
    "crl-verify",
    "data-ciphers",
    "data-ciphers-fallback",
    "dev",
    "dev-type",
    "dhcp-option",
    "disable-dco",
    "disable-occ",
    "dns",
    "ecdh-curve",
    "explicit-exit-notify",
    "extra-certs",
    "fast-io",
    "float",
    "fragment",
    "hand-window",
    "http-proxy-retry",
    "ifconfig",
    "ifconfig-ipv6",
    "ifconfig-nowarn",
    "ignore-unknown-option",
    "inactive",
    "keepalive",
    "key",
    "key-direction",
    "keysize",
    "link-mtu",
    "local",
    "lport",
    "mark",
    "max-routes",
    "mssfix",
    "mtu-disc",
    "mtu-test",
    "multihome",
    "mute",
    "mute-replay-warnings",
    "ncp-ciphers",
    "ncp-disable",
    "nobind",
    "ns-cert-type",
    "passtos",
    "peer-fingerprint",
    "persist-key",
    "persist-local-ip",
    "persist-remote-ip",
    "persist-tun",
    "ping",
    "ping-exit",
    "ping-restart",
    "ping-timer-rem",
    "pkcs12",
    "port",
    "preresolve",
    "proto",
    "proto-force",
    "pull",
    "pull-filter",
    "push-peer-info",
    "rcvbuf",
    "redirect-gateway",
    "redirect-private",
    "remap-usr1",
    "remote",
    "remote-cert-eku",
    "remote-cert-ku",
    "remote-cert-tls",
    "remote-random",
    "remote-random-hostname",
    "reneg-bytes",
    "reneg-pkts",
    "reneg-sec",
    "replay-window",
    "resolv-retry",
    "route",
    "route-delay",
    "route-gateway",
    "route-ipv6",
    "route-ipv6-gateway",
    "route-method",
    "route-metric",
    "route-nopull",
    "rport",
    "server-poll-timeout",
    "session-timeout",
    "shaper",
    "sndbuf",
    "socket-flags",
    "socks-proxy-retry",
    "static-challenge",
    "tcp-nodelay",
    "tls-auth",
    "tls-cert-profile",
    "tls-cipher",
    "tls-ciphersuites",
    "tls-client",
    "tls-crypt",
    "tls-crypt-v2",
    "tls-exit",
    "tls-groups",
    "tls-timeout",
    "tls-version-max",
    "tls-version-min",
    "topology",
    "tran-window",
    "tun-ipv6",
    "tun-mtu",
    "tun-mtu-extra",
    "tun-mtu-max",
    "txqueuelen",
    "verb",
    "verify-hash",
    "verify-x509-name",
    "x509-username-field",
];

/// Options that are left out with a warning instead of refusing the file. They
/// are common in client profiles and not needed here: NetworkManager applies
/// DNS settings and routes, and the plugin runs OpenVPN and answers the login.
const IGNORED: &[&str] = &[
    "askpass",
    "auth-user-pass",
    "block-outside-dns",
    "daemon",
    "dns-updown",
    "down",
    "down-pre",
    "group",
    "ipchange",
    "log",
    "log-append",
    "machine-readable-output",
    "mlock",
    "nice",
    "register-dns",
    "route-noexec",
    "route-pre-down",
    "route-up",
    "script-security",
    "status",
    "status-version",
    "suppress-timestamps",
    "syslog",
    "up",
    "up-delay",
    "up-restart",
    "user",
    "writepid",
];

/// Files that can be embedded as `<name>...</name>`.
const INLINE: &[&str] = &[
    "ca",
    "cert",
    "crl-verify",
    "extra-certs",
    "key",
    "peer-fingerprint",
    "pkcs12",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
];

/// A checked config file.
#[derive(Debug, PartialEq, Eq)]
pub enum Profile {
    /// Only root can change the file: OpenVPN reads it itself.
    Trusted(PathBuf),
    /// The allowed options of any other file, for OpenVPN's stdin, and the
    /// folder that relative file names in it refer to.
    Restricted { dir: PathBuf, options: String },
}

impl Profile {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.is_absolute() {
            bail!("The path of the OpenVPN config file must be absolute");
        }
        let path = path
            .canonicalize()
            .with_context(|| format!("Cannot open the OpenVPN config file {}", path.display()))?;
        if path.starts_with(TRUSTED_DIR) && only_writable_by_root(&path) {
            return Ok(Self::Trusted(path));
        }

        // Checked before opening: opening a pipe would block.
        if !path.metadata()?.is_file() {
            bail!("The OpenVPN config {} is not a file", path.display());
        }
        let mut content = Vec::new();
        std::fs::File::open(&path)
            .and_then(|file| file.take(MAX_SIZE + 1).read_to_end(&mut content))
            .with_context(|| format!("Cannot read the OpenVPN config file {}", path.display()))?;
        if content.len() as u64 > MAX_SIZE {
            bail!("The OpenVPN config file {} is too large", path.display());
        }
        let options = restrict(&String::from_utf8_lossy(&content))
            .with_context(|| format!("Cannot use the OpenVPN config file {}", path.display()))?;
        Ok(Self::Restricted {
            dir: path.parent().unwrap_or(Path::new("/")).to_path_buf(),
            options,
        })
    }
}

/// Whether the file and all folders above it belong to root and can't be
/// changed by anyone else.
fn only_writable_by_root(path: &Path) -> bool {
    path.ancestors().all(|p| {
        p.metadata()
            .is_ok_and(|meta| meta.uid() == 0 && meta.mode() & 0o022 == 0)
    })
}

/// Reduce the content of a config file to the allowed options.
///
/// Every option is written anew with quoted parameters, so OpenVPN can't read
/// a line differently than this check. Errors name the line but never quote it:
/// the user may not be allowed to read the file the connection points at.
fn restrict(content: &str) -> Result<String> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut result = String::new();
    let mut in_connection = false;
    let mut lines = content.lines().zip(1..);

    while let Some((line, number)) = lines.next() {
        let words = split_words(line).with_context(|| format!("Line {number}"))?;
        let Some((name, params)) = words.split_first() else {
            continue;
        };

        if let Some(tag) = name.strip_prefix('<').and_then(|n| n.strip_suffix('>')) {
            match tag {
                "connection" if !in_connection => in_connection = true,
                "/connection" if in_connection => in_connection = false,
                _ if INLINE.contains(&tag) => {
                    let mut text = format!("<{tag}>\n");
                    let end = format!("</{tag}>");
                    loop {
                        let Some((line, number)) = lines.next() else {
                            bail!("Line {number}: the <{tag}> section has no end");
                        };
                        let line = line.trim();
                        if line == end {
                            break;
                        }
                        if line.len() > MAX_LINE || line.contains("</") || has_control(line) {
                            bail!("Line {number}: invalid content in the <{tag}> section");
                        }
                        text.push_str(line);
                        text.push('\n');
                    }
                    result.push_str(&text);
                    result.push_str(&end);
                    result.push('\n');
                    continue;
                }
                // Embedded credentials; the plugin answers the login
                "auth-user-pass" => {
                    warn!("Ignoring <auth-user-pass> in the OpenVPN config file");
                    if !lines.any(|(line, _)| line.trim() == "</auth-user-pass>") {
                        bail!("Line {number}: the <auth-user-pass> section has no end");
                    }
                    continue;
                }
                _ => bail!("Line {number}: this section is not allowed{TRUST_HINT}"),
            }
            result.push_str(&format!("<{tag}>\n"));
            continue;
        }

        // OpenVPN accepts options with their command line dashes as well
        let name = name.strip_prefix("--").unwrap_or(name);
        if !is_allowed(name, params).with_context(|| format!("Line {number}"))? {
            warn!("Ignoring '{name}' in the OpenVPN config file");
            continue;
        }
        let mut option = name.to_string();
        for param in params {
            option.push_str(" \"");
            for c in param.chars() {
                if c == '"' || c == '\\' {
                    option.push('\\');
                }
                option.push(c);
            }
            option.push('"');
        }
        if option.len() > MAX_LINE {
            bail!("Line {number} is too long");
        }
        result.push_str(&option);
        result.push('\n');
    }
    if in_connection {
        bail!("The <connection> section has no end");
    }
    Ok(result)
}

const TRUST_HINT: &str = " in a config file that users can change. If you trust the file, have \
                          root store it in /etc/openvpn, writable only by root";

/// Whether to pass an option on (true) or leave it out (false); an error if
/// the file can't be used.
fn is_allowed(name: &str, params: &[String]) -> Result<bool> {
    if ALLOWED.contains(&name) {
        return Ok(true);
    }
    if IGNORED.contains(&name) {
        return Ok(false);
    }
    match (name, params) {
        // "setenv opt <option>" is an option that may be unknown
        ("setenv", [opt, name, params @ ..]) if opt == "opt" => {
            Ok(is_allowed(name, params).unwrap_or(false))
        }
        // Other variables could affect the programs OpenVPN starts
        ("setenv", [variable, ..]) => Ok(["UV_", "IV_"].iter().any(|p| variable.starts_with(p))
            || variable == "CLIENT_CERT"
            || variable == "FORWARD_COMPATIBLE"),
        ("setenv-safe", _) => Ok(true),
        // A third parameter names a file with credentials, sent to the proxy
        ("http-proxy" | "socks-proxy", [_] | [_, _]) => Ok(true),
        ("http-proxy", [_, _, auto, ..]) if auto == "auto" || auto == "auto-nct" => Ok(true),
        ("http-proxy" | "socks-proxy", _) => {
            bail!("'{name}' with a credentials file is not allowed{TRUST_HINT}")
        }
        ("http-proxy-option", _) => Ok(true),
        _ => bail!("this option is not allowed{TRUST_HINT}"),
    }
}

fn has_control(text: &str) -> bool {
    text.chars().any(|c| c.is_control() && c != '\t')
}

/// Split a line into words the way OpenVPN does: double quotes and backslashes
/// escape, single quotes keep everything, "#" and ";" start a comment.
fn split_words(line: &str) -> Result<Vec<String>> {
    let mut words = Vec::new();
    let mut chars = line.trim().chars().peekable();
    loop {
        while chars.next_if(|c| c.is_ascii_whitespace()).is_some() {}
        if matches!(chars.peek(), None | Some('#' | ';')) {
            return Ok(words);
        }
        let mut word = String::new();
        let mut quote = None;
        loop {
            match (chars.next(), quote) {
                (None, None) => break,
                (None, Some(_)) => bail!("a quote is not closed"),
                (Some(c), Some(q)) if c == q => quote = None,
                (Some('\\'), None | Some('"')) => {
                    word.push(chars.next().context("nothing follows the backslash")?);
                }
                (Some(c @ ('"' | '\'')), None) => quote = Some(c),
                (Some(c), None) if c.is_ascii_whitespace() => break,
                (Some(c), _) => word.push(c),
            }
        }
        if has_control(&word) {
            bail!("control characters are not allowed");
        }
        words.push(word);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn error(content: &str) -> String {
        format!("{:#}", restrict(content).unwrap_err())
    }

    #[test]
    fn restrict_keeps_a_typical_client_profile() {
        let profile = "\u{feff}# comment\r\nclient\r\ndev tun\r\nremote vpn.example.com 1194 # x\r\n\
                       ca 'my ca.crt'\r\nsetenv CLIENT_CERT 0\r\n<connection>\r\nremote b.example.com\r\n\
                       </connection>\r\n<ca>\r\n-----BEGIN CERTIFICATE-----\r\nMII+/=\r\n</ca>\r\n";
        assert_eq!(
            restrict(profile).unwrap(),
            "client\ndev \"tun\"\nremote \"vpn.example.com\" \"1194\"\nca \"my ca.crt\"\n\
             setenv \"CLIENT_CERT\" \"0\"\n<connection>\nremote \"b.example.com\"\n</connection>\n\
             <ca>\n-----BEGIN CERTIFICATE-----\nMII+/=\n</ca>\n"
        );
    }

    #[test]
    fn restrict_keeps_options_of_older_profiles() {
        // OpenVPN 2.6 still accepts these, some without any effect
        assert_eq!(
            restrict("tun-ipv6\nmax-routes 200\nhttp-proxy-retry\ncompat-mode 2.4.0\n").unwrap(),
            "tun-ipv6\nmax-routes \"200\"\nhttp-proxy-retry\ncompat-mode \"2.4.0\"\n"
        );
    }

    #[test]
    fn restrict_leaves_out_scripts_and_what_the_plugin_does_itself() {
        let profile = "client\nscript-security 2\nup /tmp/x.sh\n--down /tmp/x.sh\nuser nobody\n\
                       auth-user-pass /etc/shadow\nlog /etc/x\nsetenv LD_PRELOAD /tmp/x.so\n\
                       setenv opt up /tmp/x.sh\nsetenv opt plugin /tmp/x.so\n\
                       <auth-user-pass>\na\nb\n</auth-user-pass>\nnobind\n";
        assert_eq!(restrict(profile).unwrap(), "client\nnobind\n");
    }

    #[test]
    fn restrict_refuses_dangerous_options() {
        for option in [
            "plugin /tmp/x.so",
            "--plugin /tmp/x.so",
            "\"plugin\" /tmp/x.so",
            "pl\\ugin /tmp/x.so",
            "config /tmp/other.ovpn",
            "tls-verify /tmp/x.sh",
            "engine /tmp/x.so",
            "providers /tmp/x.so",
            "pkcs11-providers /tmp/x.so",
            "iproute /tmp/x.sh",
            "tls-export-cert /etc",
            "management /tmp/s unix",
            "cd /tmp",
            "http-proxy example.com 80 /etc/shadow",
            "socks-proxy example.com 1080 /etc/shadow",
            "<connection>\nplugin /tmp/x.so\n</connection>",
        ] {
            assert!(error(option).contains("not allowed"), "{option}");
        }
    }

    #[test]
    fn restrict_refuses_what_openvpn_could_read_differently() {
        let long = "x".repeat(MAX_LINE);
        for content in [
            format!("remote {long}"),
            format!("<ca>\n{long} plugin /tmp/x.so\n</ca>"),
            "<ca>\n</ca> x\nplugin /tmp/x.so\n</ca>".to_string(),
            "<ca>\n</connection>\n</ca>".to_string(),
            "<ca>\nabc".to_string(),
            "<connection>\nnobind".to_string(),
            "remote a\0b".to_string(),
            "remote \"a\rplugin x\"".to_string(),
            "remote \"a".to_string(),
        ] {
            assert!(restrict(&content).is_err(), "{content:?}");
        }
        // Line breaks can't get into a parameter; quotes are escaped anew
        assert_eq!(restrict(r#"dev "a\"b""#).unwrap(), "dev \"a\\\"b\"\n");
    }

    #[test]
    fn errors_do_not_quote_the_file() {
        let message = error("client\nroot:$6$secret:19000::::::\n");
        assert!(message.contains("Line 2"), "{message}");
        assert!(!message.contains("secret"), "{message}");
    }

    #[test]
    fn load_restricts_files_that_users_can_change() {
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nm-openvpn-sso-profile-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("test.ovpn");
        std::fs::write(&file, "client\n").unwrap();
        let loaded = Profile::load(&file);
        let folder = Profile::load(&dir);
        std::fs::remove_dir_all(&dir).unwrap();

        assert_eq!(
            loaded.unwrap(),
            Profile::Restricted {
                dir,
                options: "client\n".to_string()
            }
        );
        assert!(folder.is_err());
        assert!(Profile::load(Path::new("relative.ovpn")).is_err());
    }
}
