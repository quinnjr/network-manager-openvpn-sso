// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Joseph R. Quinn

//! Connection configuration parsing and management

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use tracing::{debug, warn};
use zbus::{OwnedVariant, Variant};

use crate::profile::Profile;

/// VPN connection settings extracted from NetworkManager
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConnectionConfig {
    /// Unique connection identifier (used for keyring storage)
    pub uuid: String,
    /// Human-readable connection name
    pub id: String,
    /// Path to the .ovpn configuration file (None for NM-imported connections)
    pub config_path: Option<PathBuf>,
    /// Optional server override
    pub remote: Option<String>,
    /// Optional port override
    pub port: Option<u16>,
    /// Optional protocol override (udp/tcp)
    pub protocol: Option<String>,
    /// VPN account username (from vpn.data "username").
    ///
    /// Servers that bind their session token to the account name (e.g.
    /// openvpn-auth-oauth2 replacing the username with the SSO identity)
    /// reject the token at renegotiation unless the client sends that same
    /// name. Without it, a placeholder is sent.
    pub username: Option<String>,
    /// Password for initial auth (placeholder for SSO)
    pub password: Option<String>,
    /// Additional OpenVPN arguments. Not populated by `from_nm_settings` — no
    /// NetworkManager setting is mapped to this field today. It exists for
    /// programmatic use (e.g. callers constructing a `ConnectionConfig`
    /// directly) rather than end-user configuration via NM.
    pub extra_args: Vec<String>,
    /// CA certificate path (from vpn.data "ca")
    pub ca: Option<String>,
    /// Client certificate path (from vpn.data "cert")
    pub cert: Option<String>,
    /// Client key path (from vpn.data "key")
    pub key: Option<String>,
    /// TLS auth key path (from vpn.data "ta")
    pub ta: Option<String>,
    /// TLS auth key direction (from vpn.data "ta-dir")
    pub ta_dir: Option<String>,
    /// Cipher algorithm (from vpn.data "cipher")
    pub cipher: Option<String>,
    /// Auth/digest algorithm (from vpn.data "auth")
    pub auth: Option<String>,
    /// Tunnel device type (from vpn.data "dev")
    pub dev: Option<String>,
    /// Remote cert TLS check (from vpn.data "remote-cert-tls")
    pub remote_cert_tls: Option<String>,
    /// Connection type: tls, password, etc. (from vpn.data "connection-type")
    pub connection_type: Option<String>,
    /// Further NetworkManager-openvpn settings, as OpenVPN arguments (see
    /// `NM_OPTIONS`)
    pub nm_options: Vec<String>,
}

/// How a NetworkManager-openvpn `vpn.data` key maps to an OpenVPN option.
enum NmOption {
    /// `--flag <value>`
    Value(&'static str),
    /// `--flag` when the value is "yes"
    Flag(&'static str),
}

/// NetworkManager-openvpn keys passed on to OpenVPN in addition to the
/// dedicated fields above, in the order given here.
const NM_OPTIONS: &[(&str, NmOption)] = &[
    ("tls-crypt", NmOption::Value("--tls-crypt")),
    ("tls-crypt-v2", NmOption::Value("--tls-crypt-v2")),
    ("tls-cipher", NmOption::Value("--tls-cipher")),
    ("tls-version-min", NmOption::Value("--tls-version-min")),
    ("tls-version-max", NmOption::Value("--tls-version-max")),
    ("data-ciphers", NmOption::Value("--data-ciphers")),
    (
        "data-ciphers-fallback",
        NmOption::Value("--data-ciphers-fallback"),
    ),
    ("crl-verify-file", NmOption::Value("--crl-verify")),
    ("extra-certs", NmOption::Value("--extra-certs")),
    ("dev-type", NmOption::Value("--dev-type")),
    ("tunnel-mtu", NmOption::Value("--tun-mtu")),
    ("fragment-size", NmOption::Value("--fragment")),
    ("reneg-seconds", NmOption::Value("--reneg-sec")),
    ("ping", NmOption::Value("--ping")),
    ("ping-exit", NmOption::Value("--ping-exit")),
    ("ping-restart", NmOption::Value("--ping-restart")),
    ("connect-timeout", NmOption::Value("--connect-timeout")),
    ("allow-compression", NmOption::Value("--allow-compression")),
    ("float", NmOption::Flag("--float")),
    ("remote-random", NmOption::Flag("--remote-random")),
];

/// One entry of NetworkManager-openvpn's `remote` list: "host",
/// "host:port", "host:port:proto", with IPv6 addresses in brackets.
#[derive(Debug, PartialEq, Eq)]
struct Remote<'a> {
    host: &'a str,
    port: Option<&'a str>,
    proto: Option<&'a str>,
}

/// Parse NetworkManager-openvpn's `remote` value: entries separated by
/// commas and/or spaces.
fn parse_remotes(value: &str) -> Vec<Remote<'_>> {
    value
        .split([',', ' '])
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            let (host, rest) = if let Some(bracketed) = entry.strip_prefix('[') {
                match bracketed.split_once(']') {
                    Some((host, rest)) => (host, rest.strip_prefix(':').unwrap_or(rest)),
                    None => (entry, ""),
                }
            } else if is_bare_ipv6(entry) {
                (entry, "")
            } else {
                entry.split_once(':').unwrap_or((entry, ""))
            };
            let (port, proto) = rest.split_once(':').unwrap_or((rest, ""));
            Remote {
                host,
                port: Some(port).filter(|p| !p.is_empty()),
                proto: Some(proto).filter(|p| !p.is_empty()),
            }
        })
        .collect()
}

/// Whether a remote entry without brackets is an IPv6 address rather than
/// "host:port:proto": three or more colons, or two where the middle part is
/// not a port number ("fe80::1", "::1").
fn is_bare_ipv6(entry: &str) -> bool {
    let parts: Vec<&str> = entry.split(':').collect();
    match parts.len() {
        0..=2 => false,
        3 => parts[0].is_empty() || parts[1].parse::<u16>().is_err(),
        _ => true,
    }
}

/// Split NetworkManager's "verify-x509-name" ("type:name") into OpenVPN's
/// `--verify-x509-name name type`.
fn verify_x509_name_args(value: &str) -> Vec<String> {
    match value.split_once(':') {
        Some((kind @ ("subject" | "name" | "name-prefix"), name)) => vec![
            "--verify-x509-name".to_string(),
            name.to_string(),
            kind.to_string(),
        ],
        _ => vec!["--verify-x509-name".to_string(), value.to_string()],
    }
}

/// Refuse a value that OpenVPN would take for an option of its own instead of
/// a parameter: any user can create connections, and options such as --plugin
/// run code as root.
fn check_parameter(value: &str) -> Result<()> {
    if value.starts_with("--") {
        return Err(anyhow!("Invalid value in the VPN settings: {}", value));
    }
    Ok(())
}

impl ConnectionConfig {
    /// Parse connection settings from NetworkManager D-Bus format
    /// The format is a{sa{sv}} - dict of setting-name -> dict of key -> variant
    pub fn from_nm_settings(
        settings: &HashMap<String, HashMap<String, OwnedVariant>>,
    ) -> Result<Self> {
        // Extract connection section
        let connection = settings
            .get("connection")
            .ok_or_else(|| anyhow!("Missing 'connection' settings section"))?;

        let uuid = get_string(connection, "uuid")?;
        let id = get_string(connection, "id").unwrap_or_else(|_| "OpenVPN SSO".to_string());

        // Extract VPN section
        let vpn = settings
            .get("vpn")
            .ok_or_else(|| anyhow!("Missing 'vpn' settings section"))?;

        // Get VPN data (nested dict)
        let vpn_data = get_string_dict(vpn, "data").unwrap_or_default();

        // Values become OpenVPN parameters, either whole or in these parts.
        for value in vpn_data.values() {
            check_parameter(value)?;
        }
        for remote in vpn_data
            .get("remote")
            .map(|r| parse_remotes(r))
            .iter()
            .flatten()
        {
            for part in [Some(remote.host), remote.port, remote.proto] {
                check_parameter(part.unwrap_or_default())?;
            }
        }
        if let Some(name) = vpn_data.get("verify-x509-name") {
            for part in &verify_x509_name_args(name)[1..] {
                check_parameter(part)?;
            }
        }

        let config_path = vpn_data.get("config").map(PathBuf::from);

        // Parse individual NM settings (used when config_path is None)
        let ca = vpn_data.get("ca").cloned();
        let cert = vpn_data.get("cert").cloned();
        let key = vpn_data.get("key").cloned();
        let ta = vpn_data.get("ta").cloned();
        let ta_dir = vpn_data.get("ta-dir").cloned();
        let cipher = vpn_data.get("cipher").cloned();
        let auth = vpn_data.get("auth").cloned();
        // NetworkManager-openvpn marks TAP as "tap-dev" = "yes"
        let dev = vpn_data.get("dev").cloned().or_else(|| {
            (vpn_data.get("tap-dev").map(String::as_str) == Some("yes")).then(|| "tap".to_string())
        });
        // "ns-cert-type" is the legacy form of the same check (and gone
        // from OpenVPN 2.6); its values "server"/"client" mean the same
        let remote_cert_tls = vpn_data
            .get("remote-cert-tls")
            .or_else(|| vpn_data.get("ns-cert-type"))
            .cloned();
        let connection_type = vpn_data.get("connection-type").cloned();

        // Validate: need either a config file or at least a CA cert
        if config_path.is_none() && ca.is_none() {
            return Err(anyhow!(
                "Missing OpenVPN config: need either vpn.data.config path or vpn.data.ca certificate"
            ));
        }

        let remote = vpn_data.get("remote").cloned();
        let port = vpn_data.get("port").and_then(|p| p.parse().ok());
        // "proto" is this plugin's own key; NetworkManager-openvpn stores TCP
        // as "proto-tcp" = "yes".
        let protocol = vpn_data.get("proto").cloned().or_else(|| {
            (vpn_data.get("proto-tcp").map(String::as_str) == Some("yes"))
                .then(|| "tcp-client".to_string())
        });

        let mut nm_options = Vec::new();
        for (key, option) in NM_OPTIONS {
            let Some(value) = vpn_data.get(*key) else {
                continue;
            };
            match option {
                NmOption::Value(flag) => {
                    nm_options.extend([flag.to_string(), value.clone()]);
                }
                NmOption::Flag(flag) => {
                    if value == "yes" {
                        nm_options.push(flag.to_string());
                    }
                }
            }
        }
        if let Some(value) = vpn_data.get("verify-x509-name") {
            nm_options.extend(verify_x509_name_args(value));
        }
        if let Some(dir) = vpn_data.get("crl-verify-dir") {
            nm_options.extend(["--crl-verify".to_string(), dir.clone(), "dir".to_string()]);
        }
        // "yes" means the option without its optional argument
        if let Some(value) = vpn_data.get("comp-lzo") {
            let value = if value == "no-by-default" {
                "no"
            } else {
                value.as_str()
            };
            nm_options.extend(["--comp-lzo".to_string(), value.to_string()]);
        }
        for (key, flag) in [("compress", "--compress"), ("mssfix", "--mssfix")] {
            if let Some(value) = vpn_data.get(key) {
                nm_options.push(flag.to_string());
                if value != "yes" {
                    nm_options.push(value.clone());
                }
            }
        }
        let username = vpn_data
            .get("username")
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty());

        // Get secrets section for password
        let vpn_secrets = get_string_dict(vpn, "secrets").unwrap_or_default();
        let password = vpn_secrets.get("password").cloned();

        Ok(Self {
            uuid,
            id,
            config_path,
            remote,
            port,
            protocol,
            username,
            password,
            extra_args: Vec::new(),
            ca,
            cert,
            key,
            ta,
            ta_dir,
            cipher,
            auth,
            dev,
            remote_cert_tls,
            connection_type,
            nm_options,
        })
    }

    /// Build OpenVPN command line arguments. `profile` is the checked config
    /// file, if the connection has one (`config_path`).
    pub fn build_openvpn_args(
        &self,
        management_socket: &str,
        profile: Option<&Profile>,
    ) -> Vec<String> {
        let mut args = Vec::new();

        if let Some(profile) = profile {
            // .ovpn file mode: use --config. Files named in it (ca, cert, ...)
            // are usually relative to its folder, so run OpenVPN from there.
            let (dir, config) = match profile {
                Profile::Trusted(path) => (path.parent(), path.to_string_lossy().to_string()),
                Profile::Restricted { dir, .. } => (Some(dir.as_path()), "stdin".to_string()),
            };
            if let Some(dir) = dir {
                args.extend(["--cd".to_string(), dir.to_string_lossy().to_string()]);
            }
            args.extend(["--config".to_string(), config]);
        } else {
            // NM-imported mode: build from individual settings
            args.extend([
                "--client".to_string(),
                "--nobind".to_string(),
                "--dev".to_string(),
                self.dev.clone().unwrap_or_else(|| "tun".to_string()),
                "--persist-key".to_string(),
                "--persist-tun".to_string(),
                "--resolv-retry".to_string(),
                "infinite".to_string(),
            ]);

            if let Some(ref ca) = self.ca {
                args.extend(["--ca".to_string(), ca.clone()]);
            }
            if let Some(ref cert) = self.cert {
                args.extend(["--cert".to_string(), cert.clone()]);
            }
            if let Some(ref key) = self.key {
                args.extend(["--key".to_string(), key.clone()]);
            }
            if let Some(ref ta) = self.ta {
                args.push("--tls-auth".to_string());
                args.push(ta.clone());
                if let Some(ref dir) = self.ta_dir {
                    args.push(dir.clone());
                }
            }
            if let Some(ref cipher) = self.cipher {
                args.extend(["--cipher".to_string(), cipher.clone()]);
            }
            if let Some(ref auth) = self.auth {
                args.extend(["--auth".to_string(), auth.clone()]);
            }
            if let Some(ref remote_cert_tls) = self.remote_cert_tls {
                args.extend(["--remote-cert-tls".to_string(), remote_cert_tls.clone()]);
            }
            args.extend(self.nm_options.iter().cloned());
        }

        // Common: management interface
        args.extend([
            "--management".to_string(),
            management_socket.to_string(),
            "unix".to_string(),
            "--management-query-passwords".to_string(),
            "--management-hold".to_string(),
            // Only a config file that nobody but root can change may run scripts
            "--script-security".to_string(),
            match profile {
                Some(Profile::Trusted(_)) => "2".to_string(),
                _ => "1".to_string(),
            },
            // The SSO flow starts with placeholder credentials answered via the
            // management interface. Without this, OpenVPN refuses to start when
            // the profile has neither auth-user-pass nor a client certificate.
            "--auth-user-pass".to_string(),
            // Announce web-based login support (sent to the server as peer info).
            // Servers such as openvpn-auth-oauth2 reject clients without it
            // instead of answering with a WEB_AUTH/OPEN_URL login URL.
            "--setenv".to_string(),
            "IV_SSO".to_string(),
            "openurl,webauth".to_string(),
            // Like NetworkManager-openvpn: OpenVPN only creates the tunnel
            // device, and NetworkManager configures addresses, routes and DNS
            // from the tunnel environment reported via the management interface.
            "--management-up-down".to_string(),
            "--ifconfig-noexec".to_string(),
            "--route-noexec".to_string(),
        ]);

        // Common: apply overrides
        if let Some(ref remote) = self.remote {
            for entry in parse_remotes(remote) {
                args.extend(["--remote".to_string(), entry.host.to_string()]);
                if let Some(port) = entry.port {
                    args.push(port.to_string());
                    if let Some(proto) = entry.proto {
                        args.push(proto.to_string());
                    }
                }
            }
        }

        if let Some(port) = self.port {
            args.extend(["--port".to_string(), port.to_string()]);
        }

        if let Some(ref proto) = self.protocol {
            args.extend(["--proto".to_string(), proto.clone()]);
        }

        args.extend(self.extra_args.clone());

        args
    }
}

fn get_string(dict: &HashMap<String, OwnedVariant>, key: &str) -> Result<String> {
    let value = dict
        .get(key)
        .ok_or_else(|| anyhow!("Missing key: {}", key))?;
    match &**value {
        Variant::Str(s) if !s.is_empty() => Ok(s.to_string()),
        _ => Err(anyhow!("Key {} is not a string or is empty", key)),
    }
}

/// Read an a{ss} dictionary such as vpn.data or vpn.secrets. Values are not
/// logged: vpn.secrets holds the password.
fn get_string_dict(
    dict: &HashMap<String, OwnedVariant>,
    key: &str,
) -> Option<HashMap<String, String>> {
    let Variant::Dict(entries) = &**dict.get(key)? else {
        warn!("vpn.{} is not a dictionary", key);
        return None;
    };
    let result: HashMap<String, String> = entries
        .iter()
        .filter_map(|(k, v)| match (k, v) {
            (Variant::Str(k), Variant::Str(v)) => Some((k.to_string(), v.to_string())),
            _ => None,
        })
        .collect();
    debug!("vpn.{} keys: {:?}", key, result.keys().collect::<Vec<_>>());
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a `connection` settings section with the given uuid/id.
    fn connection_section(uuid: &str, id: &str) -> HashMap<String, OwnedVariant> {
        use zbus::Str;

        let mut connection = HashMap::new();
        connection.insert(
            "uuid".to_string(),
            OwnedVariant::from(Str::from(uuid.to_string())),
        );
        connection.insert(
            "id".to_string(),
            OwnedVariant::from(Str::from(id.to_string())),
        );
        connection
    }

    /// Build a `vpn` settings section whose `data` key is a string->string
    /// dict built from `data`, matching the shape NetworkManager sends over
    /// D-Bus (a{sv} with a nested a{ss} for "data").
    fn vpn_section(data: &[(&str, &str)]) -> HashMap<String, OwnedVariant> {
        let data_map: HashMap<String, String> = data
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let mut vpn = HashMap::new();
        vpn.insert("data".to_string(), OwnedVariant::from(data_map));
        vpn
    }

    fn settings_with(
        connection: HashMap<String, OwnedVariant>,
        vpn: HashMap<String, OwnedVariant>,
    ) -> HashMap<String, HashMap<String, OwnedVariant>> {
        let mut settings = HashMap::new();
        settings.insert("connection".to_string(), connection);
        settings.insert("vpn".to_string(), vpn);
        settings
    }

    #[test]
    fn from_nm_settings_config_file_mode_with_required_keys() {
        let connection =
            connection_section("11111111-1111-1111-1111-111111111111", "Test Connection");
        let vpn = vpn_section(&[
            ("config", "/etc/openvpn/client/test.ovpn"),
            ("remote", "vpn.example.com:1194"),
            ("proto", "udp"),
        ]);
        let settings = settings_with(connection, vpn);

        let config = ConnectionConfig::from_nm_settings(&settings)
            .expect("config-file based settings should parse");

        assert_eq!(config.uuid, "11111111-1111-1111-1111-111111111111");
        assert_eq!(config.id, "Test Connection");
        assert_eq!(
            config.config_path,
            Some(PathBuf::from("/etc/openvpn/client/test.ovpn"))
        );
        assert_eq!(config.remote, Some("vpn.example.com:1194".to_string()));
        assert_eq!(config.protocol, Some("udp".to_string()));
        assert!(config.extra_args.is_empty());
        assert!(config.ca.is_none());
    }

    #[test]
    fn from_nm_settings_missing_required_keys_errors() {
        // No "config" and no "ca" in vpn.data — from_nm_settings should
        // reject this as there's no way to build an OpenVPN invocation.
        let connection =
            connection_section("22222222-2222-2222-2222-222222222222", "Broken Connection");
        let vpn = vpn_section(&[("remote", "vpn.example.com:1194")]);
        let settings = settings_with(connection, vpn);

        let result = ConnectionConfig::from_nm_settings(&settings);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("Missing OpenVPN config"),
            "unexpected error message: {err}"
        );
    }

    #[test]
    fn from_nm_settings_missing_connection_section_errors() {
        let vpn = vpn_section(&[("config", "/etc/openvpn/client/test.ovpn")]);
        let mut settings = HashMap::new();
        settings.insert("vpn".to_string(), vpn);

        let result = ConnectionConfig::from_nm_settings(&settings);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("Missing 'connection' settings section"),
            "unexpected error message: {err}"
        );
    }

    #[test]
    fn from_nm_settings_trims_username_and_ignores_a_blank_one() {
        for (value, expected) in [("  jdoe ", Some("jdoe".to_string())), ("   ", None)] {
            let connection = connection_section("44444444-4444-4444-4444-444444444444", "Work");
            let vpn = vpn_section(&[
                ("config", "/etc/openvpn/client/test.ovpn"),
                ("username", value),
            ]);

            let config =
                ConnectionConfig::from_nm_settings(&settings_with(connection, vpn)).unwrap();
            assert_eq!(config.username, expected);
        }
    }

    #[test]
    fn from_nm_settings_nm_imported_mode_with_ca() {
        // No "config" key, but a "ca" key satisfies the required-keys check
        // and puts the config in NM-imported (individual settings) mode.
        let connection = connection_section(
            "33333333-3333-3333-3333-333333333333",
            "Imported Connection",
        );
        let vpn = vpn_section(&[
            ("ca", "/etc/openvpn/client/ca.crt"),
            ("cert", "/etc/openvpn/client/client.crt"),
            ("key", "/etc/openvpn/client/client.key"),
            ("dev", "tun"),
        ]);
        let settings = settings_with(connection, vpn);

        let config = ConnectionConfig::from_nm_settings(&settings)
            .expect("NM-imported settings with ca should parse");

        assert!(config.config_path.is_none());
        assert_eq!(config.ca, Some("/etc/openvpn/client/ca.crt".to_string()));
        assert_eq!(
            config.cert,
            Some("/etc/openvpn/client/client.crt".to_string())
        );
        assert_eq!(config.dev, Some("tun".to_string()));
    }

    #[test]
    fn build_openvpn_args_config_file_mode() {
        let config = ConnectionConfig {
            uuid: "uuid".to_string(),
            id: "id".to_string(),
            config_path: Some(PathBuf::from("/etc/openvpn/client/test.ovpn")),
            remote: None,
            port: None,
            protocol: None,
            username: None,
            password: None,
            extra_args: Vec::new(),
            ca: None,
            cert: None,
            key: None,
            ta: None,
            ta_dir: None,
            cipher: None,
            auth: None,
            dev: None,
            remote_cert_tls: None,
            connection_type: None,
            nm_options: Vec::new(),
        };

        let profile = Profile::Trusted("/etc/openvpn/client/test.ovpn".into());
        let args = config.build_openvpn_args("/run/user/1000/openvpn-sso.sock", Some(&profile));

        assert_eq!(
            args[..4],
            [
                "--cd",
                "/etc/openvpn/client",
                "--config",
                "/etc/openvpn/client/test.ovpn"
            ]
        );
        assert!(!args.iter().any(|a| a == "--client"));

        let mgmt_idx = args
            .iter()
            .position(|a| a == "--management")
            .expect("--management flag should be present");
        assert_eq!(args[mgmt_idx + 1], "/run/user/1000/openvpn-sso.sock");
        assert_eq!(args[mgmt_idx + 2], "unix");
        assert!(args.iter().any(|a| a == "--management-query-passwords"));
        assert!(args.iter().any(|a| a == "--management-hold"));
        assert!(args.iter().any(|a| a == "--script-security"));
        assert!(args.iter().any(|a| a == "--auth-user-pass"));
        assert!(args
            .windows(3)
            .any(|w| w[0] == "--setenv" && w[1] == "IV_SSO" && w[2] == "openurl,webauth"));
        assert!(args.iter().any(|a| a == "--management-up-down"));
        assert!(args.iter().any(|a| a == "--ifconfig-noexec"));
        assert!(args.iter().any(|a| a == "--route-noexec"));
    }

    #[test]
    fn build_openvpn_args_nm_imported_mode() {
        let config = ConnectionConfig {
            uuid: "uuid".to_string(),
            id: "id".to_string(),
            config_path: None,
            remote: Some("vpn.example.com:1194".to_string()),
            port: None,
            protocol: Some("udp".to_string()),
            username: None,
            password: None,
            extra_args: vec!["--verb".to_string(), "3".to_string()],
            ca: Some("/etc/openvpn/client/ca.crt".to_string()),
            cert: Some("/etc/openvpn/client/client.crt".to_string()),
            key: Some("/etc/openvpn/client/client.key".to_string()),
            ta: Some("/etc/openvpn/client/ta.key".to_string()),
            ta_dir: Some("1".to_string()),
            cipher: Some("AES-256-GCM".to_string()),
            auth: Some("SHA256".to_string()),
            dev: Some("tun".to_string()),
            remote_cert_tls: Some("server".to_string()),
            connection_type: Some("tls".to_string()),
            nm_options: vec![
                "--tls-crypt".to_string(),
                "/etc/openvpn/client/tc.key".to_string(),
            ],
        };

        let args = config.build_openvpn_args("/run/user/1000/openvpn-sso.sock", None);

        assert!(args.iter().any(|a| a == "--client"));
        assert!(!args.iter().any(|a| a == "--config"));

        assert!(args
            .windows(2)
            .any(|w| w[0] == "--ca" && w[1] == "/etc/openvpn/client/ca.crt"));
        assert!(args
            .windows(2)
            .any(|w| w[0] == "--cert" && w[1] == "/etc/openvpn/client/client.crt"));
        assert!(args
            .windows(2)
            .any(|w| w[0] == "--key" && w[1] == "/etc/openvpn/client/client.key"));
        assert!(args
            .windows(3)
            .any(|w| w[0] == "--tls-auth" && w[1] == "/etc/openvpn/client/ta.key" && w[2] == "1"));

        let mgmt_idx = args
            .iter()
            .position(|a| a == "--management")
            .expect("--management flag should be present");
        assert_eq!(args[mgmt_idx + 1], "/run/user/1000/openvpn-sso.sock");
        assert_eq!(args[mgmt_idx + 2], "unix");
        assert!(args.iter().any(|a| a == "--management-query-passwords"));
        assert!(args.iter().any(|a| a == "--management-hold"));
        assert!(args.iter().any(|a| a == "--auth-user-pass"));

        // "host:port" remote is split into --remote host port
        assert!(args
            .windows(3)
            .any(|w| w[0] == "--remote" && w[1] == "vpn.example.com" && w[2] == "1194"));
        assert!(args.windows(2).any(|w| w[0] == "--proto" && w[1] == "udp"));
        assert!(args
            .windows(2)
            .any(|w| w[0] == "--tls-crypt" && w[1] == "/etc/openvpn/client/tc.key"));

        // extra_args are appended at the end
        assert_eq!(args[args.len() - 2], "--verb");
        assert_eq!(args[args.len() - 1], "3");
    }

    #[test]
    fn from_nm_settings_reads_strings_verbatim() {
        let connection =
            connection_section("44444444-4444-4444-4444-444444444444", r#"Say "hi" \o/"#);
        let vpn = vpn_section(&[("config", "/etc/openvpn/client/test.ovpn")]);
        let config = ConnectionConfig::from_nm_settings(&settings_with(connection, vpn)).unwrap();
        assert_eq!(config.id, r#"Say "hi" \o/"#);
    }

    #[test]
    fn from_nm_settings_maps_networkmanager_openvpn_keys() {
        let connection = connection_section("55555555-5555-5555-5555-555555555555", "Imported");
        let vpn = vpn_section(&[
            ("ca", "/etc/openvpn/client/ca.crt"),
            ("proto-tcp", "yes"),
            ("tls-crypt", "/etc/openvpn/client/tc.key"),
            ("data-ciphers", "AES-256-GCM:CHACHA20-POLY1305"),
            ("verify-x509-name", "name:vpn.example.com"),
            ("float", "no"),
            ("remote-random", "yes"),
            ("tap-dev", "yes"),
            ("ns-cert-type", "server"),
            ("comp-lzo", "no-by-default"),
            ("mssfix", "yes"),
            ("connect-timeout", "30"),
        ]);
        let config = ConnectionConfig::from_nm_settings(&settings_with(connection, vpn)).unwrap();

        assert_eq!(config.protocol.as_deref(), Some("tcp-client"));
        assert_eq!(
            config.nm_options,
            [
                "--tls-crypt",
                "/etc/openvpn/client/tc.key",
                "--data-ciphers",
                "AES-256-GCM:CHACHA20-POLY1305",
                "--connect-timeout",
                "30",
                "--remote-random",
                "--verify-x509-name",
                "vpn.example.com",
                "name",
                "--comp-lzo",
                "no",
                "--mssfix",
            ]
        );
        assert_eq!(config.dev.as_deref(), Some("tap"));
        assert_eq!(config.remote_cert_tls.as_deref(), Some("server"));
    }

    #[test]
    fn build_openvpn_args_passes_a_restricted_profile_on_stdin() {
        let profile = Profile::Restricted {
            dir: "/home/user/vpn".into(),
            options: "client\n".to_string(),
        };
        let args = ConnectionConfig::default().build_openvpn_args("/run/sock", Some(&profile));
        assert_eq!(args[..4], ["--cd", "/home/user/vpn", "--config", "stdin"]);
        assert!(args.windows(2).any(|w| w == ["--script-security", "1"]));
    }

    #[test]
    fn from_nm_settings_refuses_values_that_add_openvpn_options() {
        for (key, value) in [
            ("remote", "[a]:--plugin:/tmp/x.so"),
            ("remote", "a.example.com,--plugin:/tmp/x.so"),
            ("verify-x509-name", "name:--plugin"),
            ("ta", "--plugin"),
            ("proto", "--plugin"),
            ("tls-crypt", "--config"),
        ] {
            let connection = connection_section("66666666-6666-6666-6666-666666666666", "Bad");
            let vpn = vpn_section(&[("ca", "/x/ca.crt"), (key, value)]);
            let result = ConnectionConfig::from_nm_settings(&settings_with(connection, vpn));
            assert!(result.is_err(), "{key} = {value}");
        }
    }

    #[test]
    fn parse_remotes_handles_lists_protocols_and_ipv6() {
        assert_eq!(
            parse_remotes("a.example.com:1194:udp, b.example.com tcp.example.com:443:tcp-client [2001:db8::1]:1195 2001:db8::2"),
            vec![
                Remote { host: "a.example.com", port: Some("1194"), proto: Some("udp") },
                Remote { host: "b.example.com", port: None, proto: None },
                Remote { host: "tcp.example.com", port: Some("443"), proto: Some("tcp-client") },
                Remote { host: "2001:db8::1", port: Some("1195"), proto: None },
                Remote { host: "2001:db8::2", port: None, proto: None },
            ]
        );
        assert_eq!(
            parse_remotes("fe80::1 ::1"),
            vec![
                Remote {
                    host: "fe80::1",
                    port: None,
                    proto: None
                },
                Remote {
                    host: "::1",
                    port: None,
                    proto: None
                },
            ]
        );
    }
}
