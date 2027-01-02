// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Joseph R. Quinn

//! OpenVPN process management and management interface protocol

use anyhow::{anyhow, Context, Result};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

use crate::config::ConnectionConfig;
use crate::profile::Profile;

/// Events from the OpenVPN management interface
#[derive(Debug, Clone)]
pub enum VpnEvent {
    /// Connection state changed
    State(VpnState),
    /// Authentication required (with optional auth URL for SSO)
    AuthRequired { auth_url: Option<String> },
    /// Connection established with config
    Connected(Box<VpnConfig>),
    /// Connection failed
    Failed(String),
    /// Log message
    Log(String),
}

/// VPN connection states (matching NM states)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum VpnState {
    Unknown = 0,
    Init = 1,
    Shutdown = 2,
    Starting = 3,
    Started = 4,
    Stopping = 5,
    Stopped = 6,
    // NM-specific states
    NeedAuth = 7,
    Connecting = 8,
    GettingConfig = 9,
    Connected = 10,
    Failed = 11,
}

/// Tunnel configuration for NetworkManager, built from the environment OpenVPN
/// reports on tunnel up (`--management-up-down`). It holds what
/// NetworkManager-openvpn's helper script derives from the same variables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VpnConfig {
    /// Tunnel device (`dev`)
    pub tun_device: Option<String>,
    /// Public address of the VPN server (`trusted_ip` or `trusted_ip6`)
    pub external_gateway: Option<IpAddr>,
    /// Our address inside the tunnel (`ifconfig_local`)
    pub local_ip: Option<Ipv4Addr>,
    /// Peer address for point-to-point topologies (`ifconfig_remote`)
    pub ptp: Option<Ipv4Addr>,
    /// Prefix length of `local_ip`
    pub prefix: Option<u32>,
    /// Gateway inside the tunnel (`route_vpn_gateway`)
    pub internal_gateway: Option<Ipv4Addr>,
    /// Tunnel MTU (`tun_mtu`)
    pub mtu: Option<u32>,
    /// Pushed `dhcp-option DNS` servers
    pub dns_servers: Vec<Ipv4Addr>,
    /// Pushed `dhcp-option DOMAIN` followed by `DOMAIN-SEARCH` entries
    pub domains: Vec<String>,
    /// Pushed routes (`route_network_N` etc.)
    pub routes: Vec<Route>,
    /// IPv6 side of the tunnel; None if the server assigned no IPv6 address
    pub ip6: Option<Ip6Config>,
}

/// IPv6 configuration of the tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ip6Config {
    /// Our address inside the tunnel (`ifconfig_ipv6_local`)
    pub address: Ipv6Addr,
    /// Prefix length of `address` (`ifconfig_ipv6_netbits`)
    pub prefix: u32,
    /// Gateway for the default route, on TAP devices only: a TUN device has no
    /// neighbors, so OpenVPN itself uses no IPv6 gateway there either.
    pub internal_gateway: Option<Ipv6Addr>,
    /// Pushed `dhcp-option DNS` servers with an IPv6 address
    pub dns_servers: Vec<Ipv6Addr>,
    /// Pushed routes (`route_ipv6_network_N` etc.)
    pub routes: Vec<Route6>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub network: Ipv4Addr,
    pub prefix: u32,
    pub gateway: Option<Ipv4Addr>,
    pub metric: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route6 {
    pub network: Ipv6Addr,
    pub prefix: u32,
    pub gateway: Option<Ipv6Addr>,
    pub metric: u32,
}

impl VpnConfig {
    /// Build the configuration from OpenVPN's tunnel-up environment, following
    /// nm-openvpn-service-openvpn-helper.
    pub fn from_openvpn_env(env: &HashMap<String, String>) -> Self {
        let ip = |name: &str| env.get(name).and_then(|v| v.parse::<Ipv4Addr>().ok());

        let tun_device = env.get("dev").filter(|d| !d.is_empty()).cloned();
        let is_tap = tun_device.as_deref().is_some_and(|d| d.starts_with("tap"));

        let local_ip = ip("ifconfig_local");
        let mut ptp = None;
        let mut prefix = None;

        // With "topology subnet" OpenVPN puts the netmask into ifconfig_remote.
        if let Some(remote) = ip("ifconfig_remote") {
            if remote.octets()[0] == 255 {
                prefix = Some(netmask_to_prefix(remote));
            } else {
                ptp = Some(remote);
            }
        }
        if let Some(netmask) = ip("ifconfig_netmask") {
            prefix = Some(netmask_to_prefix(netmask));
        } else if !is_tap && local_ip.is_some() && prefix.is_none() {
            prefix = Some(32);
        }

        let mut routes = Vec::new();
        for i in 1.. {
            let Some(network) = env.get(&format!("route_network_{}", i)) else {
                break;
            };
            let (Ok(network), Some(netmask)) = (
                network.parse::<Ipv4Addr>(),
                ip(&format!("route_netmask_{}", i)),
            ) else {
                warn!("Ignoring invalid pushed route #{}", i);
                continue;
            };
            routes.push(Route {
                network,
                prefix: netmask_to_prefix(netmask),
                gateway: ip(&format!("route_gateway_{}", i)),
                metric: env
                    .get(&format!("route_metric_{}", i))
                    .and_then(|m| m.parse().ok())
                    .unwrap_or(0),
            });
        }

        let mut dns_servers = Vec::new();
        let mut dns_servers6 = Vec::new();
        let mut domains = Vec::new();
        let mut search_domains = Vec::new();
        for i in 1.. {
            let Some(option) = env.get(&format!("foreign_option_{}", i)) else {
                break;
            };
            let Some(option) = option.strip_prefix("dhcp-option ") else {
                continue;
            };
            if let Some(servers) = option.strip_prefix("DNS ") {
                for server in servers.split(' ').filter_map(|s| s.parse().ok()) {
                    match server {
                        IpAddr::V4(server) => dns_servers.push(server),
                        IpAddr::V6(server) => dns_servers6.push(server),
                    }
                }
            } else if let Some(domain) = option.strip_prefix("DOMAIN ") {
                domains.push(domain.to_string());
            } else if let Some(domain) = option.strip_prefix("DOMAIN-SEARCH ") {
                search_domains.push(domain.to_string());
            }
        }
        domains.extend(search_domains);
        domains.retain(|d| (1..=255).contains(&d.len()));

        let external_gateway = ["trusted_ip6", "trusted_ip", "remote_1"]
            .iter()
            .find_map(|name| env.get(*name)?.parse().ok());

        Self {
            tun_device,
            external_gateway,
            local_ip,
            ptp,
            prefix,
            internal_gateway: ip("route_vpn_gateway"),
            mtu: env.get("tun_mtu").and_then(|m| m.parse().ok()),
            dns_servers,
            domains,
            routes,
            ip6: Ip6Config::from_openvpn_env(env, is_tap, dns_servers6),
        }
    }

    /// Build the configuration when OpenVPN reports CONNECTED, from the
    /// tunnel-up environment and the fields of the state line
    /// (">STATE:time,CONNECTED,SUCCESS,local,remote,port,local addr,local port,local IPv6").
    fn from_connected_state(env: &HashMap<String, String>, state: &[&str]) -> Self {
        let mut config = Self::from_openvpn_env(env);

        // The state line names the server of this very connection. The
        // environment can be older: OpenVPN reports it when the tunnel device
        // comes up, not on a reconnect that keeps the device.
        if let Some(remote) = state.get(4).and_then(|ip| ip.parse::<IpAddr>().ok()) {
            config.external_gateway = Some(remote.to_canonical());
        }

        // Fall back to the tunnel addresses in the state line.
        if config.local_ip.is_none() {
            config.local_ip = state.get(3).and_then(|ip| ip.parse().ok());
            config.prefix = config.local_ip.map(|_| 32);
        }
        if config.ip6.is_none() {
            config.ip6 = state
                .get(8)
                .and_then(|ip| ip.parse().ok())
                .map(|address| Ip6Config {
                    address,
                    prefix: 128,
                    internal_gateway: None,
                    dns_servers: Vec::new(),
                    routes: Vec::new(),
                });
        }
        config
    }
}

impl Ip6Config {
    fn from_openvpn_env(
        env: &HashMap<String, String>,
        is_tap: bool,
        dns_servers: Vec<Ipv6Addr>,
    ) -> Option<Self> {
        // OpenVPN writes "::" for an address that is not set.
        let ip = |name: &str| {
            env.get(name)
                .and_then(|v| v.parse::<Ipv6Addr>().ok())
                .filter(|ip| !ip.is_unspecified())
        };

        let address = ip("ifconfig_ipv6_local")?;
        let prefix = env
            .get("ifconfig_ipv6_netbits")
            .and_then(|bits| bits.parse().ok())
            .filter(|bits| *bits <= 128)
            .unwrap_or(128);
        // Not the peer address: like NetworkManager-openvpn's helper, take it
        // as the gateway of routes that name none.
        let remote = ip("ifconfig_ipv6_remote").filter(|remote| *remote != address);

        let mut routes = Vec::new();
        for i in 1.. {
            let Some(network) = env.get(&format!("route_ipv6_network_{}", i)) else {
                break;
            };
            let parsed = network.split_once('/').and_then(|(network, prefix)| {
                let network = network.parse::<Ipv6Addr>().ok()?;
                let prefix = prefix.parse::<u32>().ok().filter(|p| *p <= 128)?;
                Some((network, prefix))
            });
            let Some((network, prefix)) = parsed else {
                warn!("Ignoring invalid pushed IPv6 route #{}", i);
                continue;
            };
            routes.push(Route6 {
                network,
                prefix,
                gateway: ip(&format!("route_ipv6_gateway_{}", i)).or(remote),
                metric: env
                    .get(&format!("route_ipv6_metric_{}", i))
                    .and_then(|m| m.parse().ok())
                    .unwrap_or(0),
            });
        }

        Some(Self {
            address,
            prefix,
            internal_gateway: remote.filter(|_| is_tap),
            dns_servers,
            routes,
        })
    }
}

fn netmask_to_prefix(netmask: Ipv4Addr) -> u32 {
    u32::from(netmask).leading_ones()
}

/// Runs the browser login for a login URL and the server's base URL. An error
/// means that the login failed for good (see `oauth::authenticate_sso`).
type LoginFn = fn(String, String) -> Pin<Box<dyn Future<Output = Result<()>> + Send>>;

/// OpenVPN process manager
pub struct OpenVpnManager {
    config: ConnectionConfig,
    socket_path: PathBuf,
    process: Option<Child>,
    /// Last lines OpenVPN printed
    output: OutputTail,
    event_tx: mpsc::Sender<VpnEvent>,
    /// Cached auth URL from server (received via >INFO:)
    pending_auth_url: Option<String>,
    /// Flag to track if SSO browser auth has been initiated (to prevent duplicates)
    sso_auth_initiated: bool,
    /// Background task running the browser login (see `start_browser_login`)
    sso_task: Option<JoinHandle<Result<()>>>,
    /// The browser login itself; tests replace it
    login: LoginFn,
}

impl OpenVpnManager {
    pub fn new(config: ConnectionConfig, event_tx: mpsc::Sender<VpnEvent>) -> Self {
        // Same location as NetworkManager-openvpn's management socket: the openvpn
        // AppArmor profile (e.g. on Ubuntu) allows @{run}/NetworkManager/nm-openvpn-*
        // but denies creating the socket in /tmp.
        //
        // Every manager gets its own socket: a previous connection of the same
        // profile may still be shutting down, and its cleanup removes its socket.
        static INSTANCE: AtomicU64 = AtomicU64::new(0);
        let instance = INSTANCE.fetch_add(1, Ordering::Relaxed);
        let socket_path =
            PathBuf::from(format!("{}-{}.sock", socket_prefix(&config.uuid), instance));

        Self {
            config,
            socket_path,
            process: None,
            output: OutputTail::default(),
            event_tx,
            pending_auth_url: None,
            sso_auth_initiated: false,
            sso_task: None,
            login: |auth_url, server_base_url| {
                Box::pin(async move {
                    crate::oauth::authenticate_sso(&auth_url, &server_base_url).await
                })
            },
        }
    }

    /// Start OpenVPN and manage the connection.
    ///
    /// Returns when the management session ends. Any error is also reported as
    /// `VpnEvent::Failed`, so NetworkManager learns about it right away instead
    /// of waiting for its activation timeout.
    pub async fn connect(&mut self) -> Result<()> {
        let result = self.start_and_manage().await;
        if let Err(ref e) = result {
            self.event_tx
                .send(VpnEvent::Failed(format!("{:#}", e)))
                .await
                .ok();
        }
        result
    }

    async fn start_and_manage(&mut self) -> Result<()> {
        // Kill any stale openvpn processes using the same management socket
        self.kill_stale_openvpn_processes().await;

        // Clean up old socket if exists
        let _ = tokio::fs::remove_file(&self.socket_path).await;

        let profile = self
            .config
            .config_path
            .as_deref()
            .map(Profile::load)
            .transpose()?;

        // Build OpenVPN arguments
        let args = self
            .config
            .build_openvpn_args(self.socket_path.to_str().unwrap(), profile.as_ref());

        info!("Starting OpenVPN with args: {:?}", args);

        // Start OpenVPN process
        let mut child = Command::new("openvpn")
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("Failed to start OpenVPN process")?;

        let pid = child.id();
        info!("OpenVPN started with PID: {:?}", pid);

        self.output.follow(&mut child);
        let stdin = child.stdin.take();
        self.process = Some(child);

        // Closes stdin when done. If OpenVPN exits early instead of reading
        // everything, waiting for the socket reports why.
        if let (Some(mut stdin), Some(Profile::Restricted { options, .. })) = (stdin, profile) {
            stdin.write_all(options.as_bytes()).await.ok();
        }

        // Wait for management socket to be ready
        self.wait_for_socket().await?;

        // Connect to management interface and handle events
        self.run_management_loop().await
    }

    /// Kill any stale openvpn processes of this connection profile (any of its
    /// management sockets). This handles the case where a previous connection
    /// attempt left orphan processes.
    async fn kill_stale_openvpn_processes(&self) {
        let socket_str = format!("{}-", socket_prefix(&self.config.uuid));
        match Command::new("pkill")
            .args(["-f", &format!("openvpn.*{}", regex_escape(&socket_str))])
            .output()
            .await
        {
            Ok(output) if output.status.success() => {
                info!("Killed stale openvpn processes using socket {}", socket_str);
                // Give processes time to exit
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
            _ => {}
        }
    }

    /// Wait for the management socket to become available
    async fn wait_for_socket(&mut self) -> Result<()> {
        for _ in 0..50 {
            if self.socket_path.exists() {
                return Ok(());
            }
            // Check if OpenVPN has already exited (e.g., config error)
            if let Some(ref mut child) = self.process {
                if let Ok(Some(status)) = child.try_wait() {
                    let output = self.output.finish().await;
                    error!("OpenVPN exited early with status: {}", status);
                    if !output.is_empty() {
                        error!("OpenVPN output: {}", output);
                    }
                    return Err(anyhow!(
                        "OpenVPN exited with status {} before creating management socket. Output: {}",
                        status,
                        output
                    ));
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        Err(anyhow!("Management socket not created after 5s"))
    }

    /// Main management interface loop
    async fn run_management_loop(&mut self) -> Result<()> {
        let stream = UnixStream::connect(&self.socket_path)
            .await
            .context("Failed to connect to management socket")?;

        let (reader, mut writer) = stream.into_split();
        // next_line() keeps a partly read line when select! drops it
        let mut lines = BufReader::new(reader).lines();

        // State tracking
        // Environment of the last tunnel-up event (--management-up-down)
        let mut tunnel_env: HashMap<String, String> = HashMap::new();
        let mut connected = false;
        // Whether it is up now, i.e. not reconnecting
        let mut tunnel_up = false;
        // Why OpenVPN last restarted the connection (">STATE:...,RECONNECTING,<reason>")
        let mut reconnect_reason: Option<String> = None;

        // Send initial commands
        // OpenVPN announces its startup hold (">HOLD:") to every client that
        // connects, so the release is sent from the >HOLD handling below.
        writer.write_all(b"state on\n").await?;

        self.event_tx
            .send(VpnEvent::State(VpnState::Starting))
            .await
            .ok();

        loop {
            // Lines first: a CONNECTED that is already there settles the login.
            let line = tokio::select! {
                biased;
                line = lines.next_line() => line?,
                error = login_failure(&mut self.sso_task) => {
                    if tunnel_up {
                        // OpenVPN keeps running; the server decides what a
                        // failed login means for the session.
                        warn!("Browser login failed while connected: {}", error);
                        continue;
                    }
                    return Err(error.context("Browser login failed"));
                }
            };

            let Some(line) = line else {
                warn!("Management connection closed");
                if !connected {
                    // OpenVPN exited during startup or authentication
                    // (e.g. AUTH_FAILED); there is no connection to report.
                    return Err(anyhow!(
                        "OpenVPN exited before the connection was established"
                    ));
                }
                self.event_tx
                    .send(VpnEvent::State(VpnState::Stopped))
                    .await
                    .ok();
                break;
            };

            let line = line.trim();
            info!("MGMT: {}", redact_tokens(line));

            // Parse management interface messages
            if let Some(request) = line.strip_prefix(">PASSWORD:") {
                let request = request.trim();

                // The server's session token (">PASSWORD:Auth-Token:..."). OpenVPN
                // keeps it in memory and uses it on renegotiation by itself. We
                // don't store it: a later connection presenting it would inherit
                // this session's start time, and with it the server's expiry.
                if request.starts_with("Auth-Token:") {
                    continue;
                }

                if request.starts_with("Verification Failed") {
                    // Once connected, a failed verification means the server
                    // rejected the session token on renegotiation. OpenVPN
                    // restarts the connection next; see the >HOLD handling.
                    if connected {
                        warn!("Server rejected the session credentials");
                        continue;
                    }
                    // Before that, it is AUTH_FAILED: OpenVPN (without
                    // --auth-retry) exits next, so a login URL in the message
                    // could not be used any more. Web logins arrive as
                    // AUTH_PENDING/WEB_AUTH/OPEN_URL instead.
                    return Err(anyhow!(
                        "The server rejected the login ({})",
                        redact_tokens(request)
                    ));
                }

                if let Some(prompt) = PasswordPrompt::parse(request) {
                    if prompt.kind != "Auth" {
                        return Err(anyhow!(
                            "OpenVPN asks for the '{}' password, which this plugin cannot supply",
                            prompt.kind
                        ));
                    }
                    // A login URL may come with the request itself.
                    if let Some(url) = extract_auth_url(request) {
                        self.pending_auth_url = Some(url);
                    }

                    // Answer with the configured credentials, or placeholders:
                    // the server replies with the web login (WEB_AUTH/OPEN_URL),
                    // which arrives as a separate message.
                    // OpenVPN sends the username again with the session token at
                    // every renegotiation, so it must be the real account name
                    // on servers that bind the token to it.
                    if prompt.wants_username && self.config.username.is_none() {
                        info!(
                            "No username configured, sending placeholder \"{}\"",
                            PLACEHOLDER_USERNAME
                        );
                    }
                    let username = self
                        .config
                        .username
                        .as_deref()
                        .unwrap_or(PLACEHOLDER_USERNAME);
                    let password = self.config.password.as_deref().unwrap_or("oauth");
                    if prompt.wants_username {
                        writer
                            .write_all(
                                format!("username \"Auth\" {}\n", mgmt_quote(username)?).as_bytes(),
                            )
                            .await?;
                    }
                    writer
                        .write_all(
                            format!("password \"Auth\" {}\n", mgmt_quote(password)?).as_bytes(),
                        )
                        .await?;
                    writer.flush().await?;
                    info!("Sent credentials, waiting for the server's login request");

                    if let Some(url) = self.pending_auth_url.clone() {
                        self.begin_login(&url).await;
                    }
                }
            } else if line.starts_with(">STATE:") {
                // State change
                let parts: Vec<&str> = line.strip_prefix(">STATE:").unwrap().split(',').collect();

                if parts.len() >= 2 {
                    let state_name = parts[1];
                    match state_name {
                        "CONNECTING" => {
                            self.event_tx
                                .send(VpnEvent::State(VpnState::Connecting))
                                .await
                                .ok();
                        }
                        "WAIT" => {
                            self.event_tx
                                .send(VpnEvent::State(VpnState::Starting))
                                .await
                                .ok();
                        }
                        "AUTH" => {
                            self.event_tx
                                .send(VpnEvent::State(VpnState::NeedAuth))
                                .await
                                .ok();
                        }
                        "AUTH_PENDING" => {
                            // AUTH_PENDING indicates the server wants external authentication
                            // (e.g., OAuth/SSO). The OPEN_URL is in the state details.
                            let full_state = parts[2..].join(",");
                            info!("AUTH_PENDING state details: {}", full_state);

                            if let Some(url) = extract_open_url(&full_state) {
                                info!("Received SSO auth URL from AUTH_PENDING: {}", url);
                                self.pending_auth_url = Some(url.clone());
                                self.begin_login(&url).await;
                            } else {
                                warn!(
                                    "AUTH_PENDING state but no OPEN_URL found in: {}",
                                    full_state
                                );
                            }

                            self.event_tx
                                .send(VpnEvent::State(VpnState::NeedAuth))
                                .await
                                .ok();
                        }
                        "GET_CONFIG" => {
                            self.event_tx
                                .send(VpnEvent::State(VpnState::GettingConfig))
                                .await
                                .ok();
                        }
                        "CONNECTED" => {
                            // Servers that complete the web login themselves (e.g.
                            // openvpn-auth-oauth2) never call back to localhost.
                            self.stop_browser_login();
                            connected = true;
                            tunnel_up = true;

                            let vpn_config = VpnConfig::from_connected_state(&tunnel_env, &parts);

                            self.event_tx
                                .send(VpnEvent::State(VpnState::Connected))
                                .await
                                .ok();
                            self.event_tx
                                .send(VpnEvent::Connected(Box::new(vpn_config)))
                                .await
                                .ok();
                        }
                        "RECONNECTING" => {
                            reconnect_reason = parts.get(2).map(|r| r.to_string());
                            tunnel_up = false;
                            // A login still in progress belongs to the session
                            // that just ended. The server asks for a new one,
                            // with a new URL, if it wants one.
                            self.stop_browser_login();
                            // NetworkManager treats Started -> Starting as a
                            // reconnect and shows the connection as connecting.
                            self.event_tx
                                .send(VpnEvent::State(VpnState::Starting))
                                .await
                                .ok();
                        }
                        "EXITING" => {
                            self.event_tx
                                .send(VpnEvent::State(VpnState::Stopping))
                                .await
                                .ok();
                        }
                        _ => {}
                    }
                }
            } else if let Some(updown) = line.strip_prefix(">UPDOWN:") {
                // Tunnel up/down notification (--management-up-down): "UP" or
                // "DOWN", then the script environment as "ENV,name=value"
                // lines terminated by "ENV,END".
                if updown == "UP" {
                    tunnel_env.clear();
                } else if let Some((name, value)) = updown
                    .strip_prefix("ENV,")
                    .and_then(|var| var.split_once('='))
                {
                    tunnel_env.insert(name.to_string(), value.to_string());
                }
            } else if line.starts_with(">INFO:") || line.starts_with(">INFOMSG:") {
                // Info message (may contain a web-auth URL)
                let info = line
                    .strip_prefix(">INFO:")
                    .or_else(|| line.strip_prefix(">INFOMSG:"))
                    .unwrap_or(line);
                info!("Server INFO: {}", redact_tokens(info));

                if let Some(url) = extract_auth_url(info) {
                    info!("Received auth URL from server: {}", url);
                    self.pending_auth_url = Some(url.clone());
                    self.begin_login(&url).await;
                }
            } else if line.starts_with(">HOLD:") {
                // With --management-hold OpenVPN waits for "hold release" at
                // startup and after every restart, before or after the tunnel
                // came up.
                if let Some(reason) = reconnect_reason.as_deref().filter(|r| needs_new_login(r)) {
                    // Reconnecting would only resend the rejected credentials;
                    // the user has to log in again in the browser.
                    return Err(anyhow!(session_ended_message(
                        reason,
                        self.config.username.is_some(),
                        &self.config.uuid,
                    )));
                }
                writer.write_all(b"hold release\n").await?;
            } else if line.starts_with(">BYTECOUNT:") {
                // Byte count - connection is active
            } else if line.starts_with("SUCCESS:") {
                // Command succeeded
            } else if line.starts_with("ERROR:") {
                warn!("OpenVPN error: {}", line);
            } else if line.starts_with(">FATAL:") {
                let msg = line.strip_prefix(">FATAL:").unwrap_or(line);
                error!("OpenVPN fatal error: {}", msg);
                return Err(anyhow!("OpenVPN fatal: {}", msg));
            } else if line.starts_with(">LOG:") {
                let log = line.strip_prefix(">LOG:").unwrap_or(line);
                self.event_tx
                    .send(VpnEvent::Log(log.to_string()))
                    .await
                    .ok();
            }
        }

        Ok(())
    }

    /// Report the login URL and start the browser login for it (once). A URL
    /// that can't be used is logged; the server's answer (or its timeout)
    /// decides the outcome either way.
    async fn begin_login(&mut self, url: &str) {
        self.event_tx
            .send(VpnEvent::AuthRequired {
                auth_url: Some(url.to_string()),
            })
            .await
            .ok();
        if let Err(e) = self.start_browser_login(url) {
            error!("Cannot start the browser login: {}", e);
        }
    }

    /// Start the browser-based SSO login in a background task.
    ///
    /// The flow:
    /// 1. Start a localhost HTTP server on port 19823 to receive the OAuth callback
    /// 2. Open the browser to the VPN server's /auth/start (which redirects to Google)
    /// 3. Google authenticates the user and redirects to localhost:19823/oauth/callback
    /// 4. We receive the auth code and POST it to the VPN server's /auth/complete
    /// 5. The VPN server exchanges the code for a token, verifies the user, and
    ///    completes the VPN authentication by sending PUSH_REPLY
    ///
    /// Servers implementing standard OpenVPN web auth (WEB_AUTH/OPEN_URL, e.g.
    /// openvpn-auth-oauth2) complete the login themselves and never call back to
    /// localhost. Either way success is reported through the management
    /// interface, so this must not block the management loop: it returns right
    /// away, and the task is stopped once OpenVPN reports CONNECTED. The loop
    /// ends the connection attempt if the task reports a failure.
    fn start_browser_login(&mut self, auth_url: &str) -> Result<()> {
        // Prevent duplicate browser launches
        if self.sso_auth_initiated {
            info!("SSO auth already initiated, skipping duplicate browser open");
            return Ok(());
        }

        info!("Starting SSO authentication with URL: {}", auth_url);

        // The login completes at /auth/complete on the server that issued the
        // URL (same scheme, host and port).
        let auth_url = parse_login_url(auth_url)?;
        let server_base_url = auth_url.origin().ascii_serialization();

        self.sso_auth_initiated = true;
        self.sso_task = Some(tokio::spawn((self.login)(
            auth_url.to_string(),
            server_base_url,
        )));
        Ok(())
    }

    /// Stop a running browser login task (and its localhost callback server).
    /// A later login request (e.g. after the server ended the session) may
    /// open the browser again.
    fn stop_browser_login(&mut self) {
        if let Some(task) = self.sso_task.take() {
            task.abort();
        }
        self.sso_auth_initiated = false;
        self.pending_auth_url = None;
    }

    /// Disconnect the VPN
    pub async fn disconnect(&mut self) -> Result<()> {
        self.stop_browser_login();

        if let Some(ref mut child) = self.process {
            info!("Stopping OpenVPN process");

            // Try graceful shutdown via management interface first
            if let Ok(stream) = UnixStream::connect(&self.socket_path).await {
                let (_, mut writer) = stream.into_split();
                let _ = writer.write_all(b"signal SIGTERM\n").await;
            }

            // Give it a moment to shut down gracefully, then force it
            let graceful =
                tokio::time::timeout(std::time::Duration::from_secs(2), child.wait()).await;
            if !matches!(graceful, Ok(Ok(_))) {
                let _ = child.kill().await;
                let _ = child.wait().await;
            }

            self.process = None;
        }

        // Clean up socket
        let _ = tokio::fs::remove_file(&self.socket_path).await;

        self.event_tx
            .send(VpnEvent::State(VpnState::Stopped))
            .await
            .ok();

        Ok(())
    }

    /// Check if process is still running
    #[allow(dead_code)]
    pub fn is_running(&mut self) -> bool {
        if let Some(ref mut child) = self.process {
            match child.try_wait() {
                Ok(None) => true, // Still running
                _ => false,
            }
        } else {
            false
        }
    }
}

/// The last lines OpenVPN printed to stdout and stderr, for error messages.
///
/// Both pipes have to be read for as long as OpenVPN runs: once a pipe is
/// full, OpenVPN blocks on its next log line, and the tunnel with it.
#[derive(Default)]
struct OutputTail {
    lines: Arc<Mutex<VecDeque<String>>>,
    readers: Vec<JoinHandle<()>>,
}

impl OutputTail {
    const MAX_LINES: usize = 20;

    /// Read the output of `child` in the background until it closes.
    fn follow(&mut self, child: &mut Child) {
        self.lines = Arc::default();
        self.readers.clear();
        if let Some(stdout) = child.stdout.take() {
            self.read(stdout);
        }
        if let Some(stderr) = child.stderr.take() {
            self.read(stderr);
        }
    }

    fn read(&mut self, pipe: impl AsyncRead + Send + Unpin + 'static) {
        let lines = self.lines.clone();
        self.readers.push(tokio::spawn(async move {
            let mut pipe = BufReader::new(pipe);
            let mut line = Vec::new();
            // Bytes, not lines(): that stops at text that is not UTF-8.
            while matches!(pipe.read_until(b'\n', &mut line).await, Ok(n) if n > 0) {
                let text = redact_tokens(String::from_utf8_lossy(&line).trim_end());
                debug!("OpenVPN: {}", text);
                let mut lines = lines.lock().unwrap_or_else(|e| e.into_inner());
                if lines.len() == Self::MAX_LINES {
                    lines.pop_front();
                }
                lines.push_back(text);
                line.clear();
            }
        }));
    }

    /// The last lines after OpenVPN exited.
    async fn finish(&mut self) -> String {
        for reader in self.readers.drain(..) {
            // A process that OpenVPN started may still hold the pipe open.
            let _ = tokio::time::timeout(std::time::Duration::from_secs(1), reader).await;
        }
        let lines = self.lines.lock().unwrap_or_else(|e| e.into_inner());
        lines.iter().cloned().collect::<Vec<_>>().join("\n")
    }
}

/// Wait until the browser login fails, and return why. Never returns while
/// there is no login or after one that did not fail.
async fn login_failure(task: &mut Option<JoinHandle<Result<()>>>) -> anyhow::Error {
    if let Some(running) = task {
        let result = running.await;
        *task = None;
        match result {
            Ok(Ok(())) => info!("Browser login finished, waiting for the server"),
            Ok(Err(e)) => return e,
            Err(e) => return anyhow!("The login task stopped: {}", e),
        }
    }
    std::future::pending().await
}

/// Parse a login URL sent by the server. Only web pages are accepted: the URL
/// is handed to the desktop, which would open other kinds of links in whatever
/// application is registered for them.
fn parse_login_url(auth_url: &str) -> Result<url::Url> {
    match url::Url::parse(auth_url) {
        Ok(url) if matches!(url.scheme(), "http" | "https") && url.has_host() => Ok(url),
        _ => Err(anyhow!("Not a web address: {}", auth_url)),
    }
}

/// A credential request (">PASSWORD:Need 'Auth' username/password").
#[derive(Debug, PartialEq, Eq)]
struct PasswordPrompt<'a> {
    /// What the password is for: "Auth", "Private Key", "HTTP Proxy", ...
    kind: &'a str,
    /// Whether a username is asked for as well
    wants_username: bool,
}

impl<'a> PasswordPrompt<'a> {
    fn parse(request: &'a str) -> Option<Self> {
        let rest = request.strip_prefix("Need '")?;
        let (kind, rest) = rest.split_once('\'')?;
        Some(Self {
            kind,
            wants_username: rest.trim_start().starts_with("username/password"),
        })
    }
}

/// Quote a value for a management interface command, escaping backslashes
/// and double quotes. Line breaks would end the command, so they are refused.
fn mgmt_quote(value: &str) -> Result<String> {
    if value.contains(['\n', '\r', '\0']) {
        return Err(anyhow!("Credentials must not contain line breaks"));
    }
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for c in value.chars() {
        if c == '\\' || c == '"' {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    quoted.push('"');
    Ok(quoted)
}

/// Common start of the management socket paths of a connection profile, in
/// the same location as NetworkManager-openvpn's: the openvpn AppArmor profile
/// (e.g. on Ubuntu) allows @{run}/NetworkManager/nm-openvpn-* but denies /tmp.
fn socket_prefix(uuid: &str) -> String {
    format!("/run/NetworkManager/nm-openvpn-sso-{}", uuid)
}

/// Escape regex metacharacters for pkill's pattern.
fn regex_escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        if "\\.+*?()|[]{}^$".contains(c) {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    escaped
}

/// Username sent when the connection has none configured.
const PLACEHOLDER_USERNAME: &str = "oauth";

/// Error reported when the server rejects the session credentials on a
/// running connection.
///
/// OpenVPN resends the username with the session token at every renegotiation
/// (hourly by default). Servers that bind the token to the account name reject
/// it when the username is the placeholder, so without a configured username
/// that is the likely cause.
fn session_ended_message(reason: &str, username_configured: bool, uuid: &str) -> String {
    let mut message = format!(
        "The server ended the VPN session ({}); connect again to log in",
        reason
    );
    if !username_configured && reason.contains("auth-token") {
        message.push_str(&format!(
            ". No username is set for this connection. If the session keeps ending \
             about an hour after connecting, set your VPN username: \
             nmcli connection modify {} +vpn.data username=<your-username>",
            uuid
        ));
    }
    message
}

/// Whether OpenVPN restarted the connection because the server rejected our
/// credentials (">STATE:...,RECONNECTING,auth-failure (auth-token)"), so only a
/// new browser login can bring the tunnel back.
fn needs_new_login(reconnect_reason: &str) -> bool {
    reconnect_reason.starts_with("auth-failure")
}

/// Extract OPEN_URL from an OpenVPN AUTH_PENDING state message.
/// The state details may look like: "timeout 120,OPEN_URL:http://host:port/path?query"
/// and are comma separated, so the URL ends at a comma there.
fn extract_open_url(message: &str) -> Option<String> {
    extract_open_url_until(message, |c| c == ',' || c.is_whitespace())
}

fn extract_open_url_until(message: &str, is_end: impl Fn(char) -> bool) -> Option<String> {
    if let Some(pos) = message.find("OPEN_URL:") {
        let url_start = pos + "OPEN_URL:".len();
        let url_end = message[url_start..]
            .find(is_end)
            .map(|i| url_start + i)
            .unwrap_or(message.len());
        let url = &message[url_start..url_end];
        if !url.is_empty() {
            return Some(url.to_string());
        }
    }
    None
}

/// Extract auth URL from OpenVPN message
fn extract_auth_url(message: &str) -> Option<String> {
    // Look for common patterns in web-auth messages
    // Pattern 1: WEB_AUTH:<flags>:<url>, flags possibly empty ("WEB_AUTH::<url>")
    if let Some(start) = message.find("WEB_AUTH:") {
        let rest = &message[start + "WEB_AUTH:".len()..];
        if let Some((_flags, url)) = rest.split_once(':') {
            let url = url.split_whitespace().next().unwrap_or("");
            if !url.is_empty() {
                return Some(url.to_string());
            }
        }
    }

    // Pattern 1b: OPEN_URL:http://... in a message of its own (">INFOMSG:"),
    // where a comma belongs to the URL (e.g. in its query)
    if let Some(url) = extract_open_url_until(message, char::is_whitespace) {
        return Some(url);
    }

    // Pattern 2: AUTH_PENDING with URL
    if message.contains("http://") || message.contains("https://") {
        // Try to extract URL
        for word in message.split_whitespace() {
            if word.starts_with("http://") || word.starts_with("https://") {
                return Some(word.trim_matches(|c| c == '"' || c == '\'').to_string());
            }
        }
    }

    // Pattern 3: CRV1 challenge (base64 encoded)
    if message.starts_with("CRV1:") {
        // Decode and parse CRV1 challenge
        // Format: CRV1:flags:state_id:username:challenge_text
        let parts: Vec<&str> = message.splitn(5, ':').collect();
        if parts.len() >= 5 {
            let challenge = parts[4];
            // Challenge text might contain the URL
            if challenge.contains("http") {
                for word in challenge.split_whitespace() {
                    if word.starts_with("http://") || word.starts_with("https://") {
                        return Some(word.trim_matches(|c| c == '"' || c == '\'').to_string());
                    }
                }
            }
        }
    }

    None
}

/// Hide session tokens in management lines before they are logged.
///
/// The server's auth-token (">PASSWORD:Auth-Token:SESS_ID_...", "auth-token,..."
/// in pushed options, "AUTH_TOKEN:...") lets anyone reconnect without logging in,
/// so it must not end up in the system journal.
fn redact_tokens(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let mut result = String::with_capacity(line.len());
    let mut pos = 0;
    while let Some(found) = ["auth-token", "auth_token"]
        .iter()
        .filter_map(|marker| lower[pos..].find(marker).map(|i| pos + i + marker.len()))
        .min()
    {
        // Keep the marker and its separator, drop the value up to the next
        // separator. Without a separator the marker is just a word, as in
        // "RECONNECTING,auth-failure (auth-token)".
        let value_start = match line[found..].chars().next() {
            Some(':') | Some(',') | Some(' ') => found + 1,
            _ => {
                result.push_str(&line[pos..found]);
                pos = found;
                continue;
            }
        };
        let value_end = line[value_start..]
            .find([',', ' '])
            .map(|i| value_start + i)
            .unwrap_or(line.len());
        result.push_str(&line[pos..value_start]);
        if value_end > value_start {
            result.push_str("[redacted]");
        }
        pos = value_end;
    }
    result.push_str(&line[pos..]);
    result
}

impl Drop for OpenVpnManager {
    fn drop(&mut self) {
        self.stop_browser_login();

        if let Some(ref mut child) = self.process {
            // Best effort cleanup
            let _ = child.start_kill();
        }
        // Clean up socket
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- VpnConfig::from_openvpn_env ------------------------------------------

    fn env(vars: &[(&str, &str)]) -> HashMap<String, String> {
        vars.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn ip6(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    #[test]
    fn from_openvpn_env_net30_topology_with_routes_and_dns() {
        let config = VpnConfig::from_openvpn_env(&env(&[
            ("dev", "tun0"),
            ("trusted_ip", "80.150.73.4"),
            ("ifconfig_local", "10.20.93.66"),
            ("ifconfig_remote", "10.20.93.65"),
            ("route_vpn_gateway", "10.20.93.65"),
            ("tun_mtu", "1500"),
            ("route_network_1", "10.20.10.0"),
            ("route_netmask_1", "255.255.255.0"),
            ("route_gateway_1", "10.20.93.65"),
            ("route_network_2", "10.20.20.0"),
            ("route_netmask_2", "255.255.255.0"),
            ("route_gateway_2", "10.20.93.65"),
            ("route_metric_2", "50"),
            (
                "foreign_option_1",
                "dhcp-option DOMAIN-SEARCH intern.example.com",
            ),
            ("foreign_option_2", "dhcp-option DNS 10.20.20.1"),
            ("foreign_option_3", "dhcp-option DOMAIN example.com"),
            ("foreign_option_4", "block-outside-dns"),
        ]));

        assert_eq!(config.tun_device.as_deref(), Some("tun0"));
        assert_eq!(config.external_gateway, Some(ip("80.150.73.4").into()));
        assert_eq!(config.local_ip, Some(ip("10.20.93.66")));
        assert_eq!(config.ptp, Some(ip("10.20.93.65")));
        assert_eq!(config.prefix, Some(32));
        assert_eq!(config.internal_gateway, Some(ip("10.20.93.65")));
        assert_eq!(config.mtu, Some(1500));
        assert_eq!(
            config.routes,
            vec![
                Route {
                    network: ip("10.20.10.0"),
                    prefix: 24,
                    gateway: Some(ip("10.20.93.65")),
                    metric: 0,
                },
                Route {
                    network: ip("10.20.20.0"),
                    prefix: 24,
                    gateway: Some(ip("10.20.93.65")),
                    metric: 50,
                },
            ]
        );
        assert_eq!(config.dns_servers, vec![ip("10.20.20.1")]);
        // DOMAIN entries come first, then DOMAIN-SEARCH
        assert_eq!(config.domains, vec!["example.com", "intern.example.com"]);
        assert_eq!(config.ip6, None);
    }

    /// What OpenVPN 2.6 reports for a server with `server-ipv6 fd00:8::/64`.
    fn dual_stack_env() -> Vec<(&'static str, &'static str)> {
        vec![
            ("dev", "tun0"),
            ("trusted_ip", "80.150.73.4"),
            ("ifconfig_local", "10.8.0.2"),
            ("ifconfig_netmask", "255.255.255.0"),
            ("ifconfig_ipv6_local", "fd00:8::1000"),
            ("ifconfig_ipv6_netbits", "64"),
            ("ifconfig_ipv6_remote", "fd00:8::1"),
            ("route_ipv6_network_1", "2000::/3"),
            ("route_ipv6_gateway_1", "fd00:8::1"),
            ("route_ipv6_network_2", "not-an-ip/64"),
            ("route_ipv6_network_3", "fd00:99::/48"),
            ("route_ipv6_gateway_3", "::"),
            ("route_ipv6_metric_3", "50"),
            ("foreign_option_1", "dhcp-option DNS fd00:8::53"),
            ("foreign_option_2", "dhcp-option DNS 10.8.0.1"),
        ]
    }

    #[test]
    fn from_openvpn_env_reads_ipv6_address_routes_and_dns() {
        let config = VpnConfig::from_openvpn_env(&env(&dual_stack_env()));

        assert_eq!(config.local_ip, Some(ip("10.8.0.2")));
        assert_eq!(config.dns_servers, vec![ip("10.8.0.1")]);
        assert_eq!(
            config.ip6,
            Some(Ip6Config {
                address: ip6("fd00:8::1000"),
                prefix: 64,
                internal_gateway: None,
                dns_servers: vec![ip6("fd00:8::53")],
                routes: vec![
                    Route6 {
                        network: ip6("2000::"),
                        prefix: 3,
                        gateway: Some(ip6("fd00:8::1")),
                        metric: 0,
                    },
                    // Without a gateway of its own it takes ifconfig_ipv6_remote
                    Route6 {
                        network: ip6("fd00:99::"),
                        prefix: 48,
                        gateway: Some(ip6("fd00:8::1")),
                        metric: 50,
                    },
                ],
            })
        );
    }

    #[test]
    fn from_openvpn_env_uses_the_ipv6_gateway_on_tap_devices() {
        let mut vars = dual_stack_env();
        vars[0] = ("dev", "tap0");
        let config = VpnConfig::from_openvpn_env(&env(&vars));

        assert_eq!(config.ip6.unwrap().internal_gateway, Some(ip6("fd00:8::1")));
    }

    #[test]
    fn from_openvpn_env_accepts_an_ipv6_only_tunnel() {
        let config = VpnConfig::from_openvpn_env(&env(&[
            ("dev", "tun0"),
            ("trusted_ip6", "2001:db8::1"),
            ("ifconfig_ipv6_local", "fd00:8::1000"),
            ("ifconfig_ipv6_netbits", "64"),
        ]));

        assert_eq!(config.local_ip, None);
        assert_eq!(config.external_gateway, Some(ip6("2001:db8::1").into()));
        assert_eq!(config.ip6.unwrap().address, ip6("fd00:8::1000"));
    }

    #[test]
    fn from_connected_state_takes_the_server_address_of_this_connection() {
        // Reconnected over IPv4; the environment is from the IPv6 connection.
        let mut vars = dual_stack_env();
        vars.push(("trusted_ip6", "2001:db8::1"));
        let state: Vec<&str> =
            "1798580715,CONNECTED,SUCCESS,10.8.0.2,80.150.73.4,1194,,,fd00:8::1000"
                .split(',')
                .collect();
        let config = VpnConfig::from_connected_state(&env(&vars), &state);

        assert_eq!(config.external_gateway, Some(ip("80.150.73.4").into()));
        assert_eq!(config.prefix, Some(24));
        assert_eq!(config.ip6.unwrap().prefix, 64);
    }

    #[test]
    fn from_connected_state_falls_back_to_the_addresses_in_the_state() {
        let state: Vec<&str> =
            "1798580715,CONNECTED,SUCCESS,10.8.0.2,2001:db8::1,1194,,,fd00:8::1000"
                .split(',')
                .collect();
        let config = VpnConfig::from_connected_state(&HashMap::new(), &state);

        assert_eq!(config.external_gateway, Some(ip6("2001:db8::1").into()));
        assert_eq!(
            (config.local_ip, config.prefix),
            (Some(ip("10.8.0.2")), Some(32))
        );
        let ip6_config = config.ip6.unwrap();
        assert_eq!(
            (ip6_config.address, ip6_config.prefix),
            (ip6("fd00:8::1000"), 128)
        );
    }

    #[test]
    fn from_openvpn_env_subnet_topology_takes_prefix_from_netmask_in_ifconfig_remote() {
        let config = VpnConfig::from_openvpn_env(&env(&[
            ("dev", "tun1"),
            ("ifconfig_local", "10.8.0.6"),
            ("ifconfig_remote", "255.255.255.0"),
        ]));

        assert_eq!(config.local_ip, Some(ip("10.8.0.6")));
        assert_eq!(config.ptp, None);
        assert_eq!(config.prefix, Some(24));
    }

    #[test]
    fn from_openvpn_env_prefers_ifconfig_netmask() {
        let config = VpnConfig::from_openvpn_env(&env(&[
            ("dev", "tap0"),
            ("ifconfig_local", "192.168.5.10"),
            ("ifconfig_netmask", "255.255.252.0"),
        ]));

        assert_eq!(config.prefix, Some(22));
    }

    #[test]
    fn from_openvpn_env_skips_invalid_routes_and_stops_at_first_gap() {
        let config = VpnConfig::from_openvpn_env(&env(&[
            ("route_network_1", "not-an-ip"),
            ("route_netmask_1", "255.255.255.0"),
            ("route_network_2", "10.1.0.0"),
            ("route_netmask_2", "255.255.0.0"),
            ("route_network_4", "10.2.0.0"),
            ("route_netmask_4", "255.255.0.0"),
        ]));

        assert_eq!(
            config.routes,
            vec![Route {
                network: ip("10.1.0.0"),
                prefix: 16,
                gateway: None,
                metric: 0,
            }]
        );
    }

    #[test]
    fn from_openvpn_env_without_variables_is_empty() {
        assert_eq!(
            VpnConfig::from_openvpn_env(&HashMap::new()),
            VpnConfig::default()
        );
    }

    // -- extract_auth_url -------------------------------------------------

    #[test]
    fn extract_auth_url_finds_web_auth_double_colon_url() {
        let msg = "WEB_AUTH::http://example.com/auth/start?state=abc flags,more";
        assert_eq!(
            extract_auth_url(msg),
            Some("http://example.com/auth/start?state=abc".to_string())
        );
    }

    #[test]
    fn extract_auth_url_finds_open_url_from_auth_pending_state() {
        let msg = "timeout 120,OPEN_URL:http://34.214.23.25:9000/auth/start?state=xyz";
        assert_eq!(
            extract_auth_url(msg),
            Some("http://34.214.23.25:9000/auth/start?state=xyz".to_string())
        );
    }

    #[test]
    fn extract_auth_url_finds_crv1_challenge_url() {
        let msg = "CRV1:R,E:1234567890:someuser:Please authenticate at http://example.com/verify";
        assert_eq!(
            extract_auth_url(msg),
            Some("http://example.com/verify".to_string())
        );
    }

    #[test]
    fn extract_auth_url_finds_bare_url_in_message() {
        let msg = "AUTH_PENDING please visit https://sso.example.com/login now";
        assert_eq!(
            extract_auth_url(msg),
            Some("https://sso.example.com/login".to_string())
        );
    }

    #[test]
    fn extract_auth_url_returns_none_when_no_url_present() {
        let msg = "Verification Failed: no url in this message at all";
        assert_eq!(extract_auth_url(msg), None);
    }

    // -- PasswordPrompt / mgmt_quote ---------------------------------------

    #[test]
    fn password_prompt_parses_kind_and_username() {
        assert_eq!(
            PasswordPrompt::parse("Need 'Auth' username/password"),
            Some(PasswordPrompt {
                kind: "Auth",
                wants_username: true
            })
        );
        assert_eq!(
            PasswordPrompt::parse("Need 'Private Key' password"),
            Some(PasswordPrompt {
                kind: "Private Key",
                wants_username: false
            })
        );
        assert_eq!(PasswordPrompt::parse("Verification Failed: 'Auth'"), None);
    }

    #[test]
    fn mgmt_quote_escapes_quotes_and_backslashes() {
        assert_eq!(mgmt_quote("oauth").unwrap(), "\"oauth\"");
        assert_eq!(mgmt_quote(r#"a"b\c"#).unwrap(), r#""a\"b\\c""#);
        assert!(mgmt_quote("a\nhold release").is_err());
    }

    #[test]
    fn extract_auth_url_finds_web_auth_url_with_flags() {
        let msg = "WEB_AUTH:proxy,hidden:https://sso.example.com/login?x=1";
        assert_eq!(
            extract_auth_url(msg),
            Some("https://sso.example.com/login?x=1".to_string())
        );
    }

    // -- needs_new_login ----------------------------------------------------

    #[test]
    fn needs_new_login_after_rejected_credentials() {
        assert!(needs_new_login("auth-failure (auth-token)"));
        assert!(needs_new_login("auth-failure"));
        assert!(!needs_new_login("ping-restart"));
        assert!(!needs_new_login("connection-reset"));
    }

    // -- session_ended_message ----------------------------------------------

    #[test]
    fn session_ended_message_suggests_username_when_none_is_set() {
        let msg = session_ended_message("auth-failure (auth-token)", false, "test-uuid");
        assert!(msg.starts_with("The server ended the VPN session (auth-failure (auth-token))"));
        assert!(msg.contains("nmcli connection modify test-uuid +vpn.data username="));
    }

    #[test]
    fn session_ended_message_without_hint_when_username_is_set() {
        assert_eq!(
            session_ended_message("auth-failure (auth-token)", true, "test-uuid"),
            "The server ended the VPN session (auth-failure (auth-token)); connect again to log in"
        );
    }

    #[test]
    fn session_ended_message_without_hint_for_other_failures() {
        assert!(!session_ended_message("auth-failure", false, "test-uuid").contains("nmcli"));
    }

    // -- extract_open_url ---------------------------------------------------

    #[test]
    fn extract_open_url_stops_at_comma() {
        let msg = "timeout 120,OPEN_URL:http://host:9000/auth,ping 10";
        assert_eq!(
            extract_open_url(msg),
            Some("http://host:9000/auth".to_string())
        );
    }

    #[test]
    fn extract_auth_url_keeps_commas_of_an_infomsg_open_url() {
        let msg = "OPEN_URL:https://sso.example.com/login?scope=a,b&x=1";
        assert_eq!(
            extract_auth_url(msg),
            Some("https://sso.example.com/login?scope=a,b&x=1".to_string())
        );
    }

    #[test]
    fn regex_escape_escapes_metacharacters() {
        assert_eq!(regex_escape("/run/a.b-1"), "/run/a\\.b-1");
    }

    #[test]
    fn extract_open_url_returns_none_when_absent() {
        let msg = "timeout 120,no url here";
        assert_eq!(extract_open_url(msg), None);
    }

    // -- redact_tokens ------------------------------------------------------

    #[test]
    fn redact_tokens_hides_auth_token_password_line() {
        assert_eq!(
            redact_tokens(">PASSWORD:Auth-Token:SESS_ID_AT_Axc0gorcKywz"),
            ">PASSWORD:Auth-Token:[redacted]"
        );
    }

    #[test]
    fn redact_tokens_hides_pushed_auth_token_and_keeps_other_options() {
        assert_eq!(
            redact_tokens("PUSH_REPLY,route 10.0.0.0,auth-token SESS_ID_AT_abc,ping 10"),
            "PUSH_REPLY,route 10.0.0.0,auth-token [redacted],ping 10"
        );
        assert_eq!(
            redact_tokens("auth-token,SESS_ID_AT_abc,auth_token:xyz"),
            "auth-token,[redacted],auth_token:[redacted]"
        );
    }

    #[test]
    fn redact_tokens_leaves_lines_without_tokens_unchanged() {
        let line = ">STATE:1793908794,CONNECTED,SUCCESS,10.20.93.78,80.150.73.4,11194,,";
        assert_eq!(redact_tokens(line), line);
    }
    #[test]
    fn redact_tokens_leaves_marker_without_value_unchanged() {
        let line = ">STATE:1794002794,RECONNECTING,auth-failure (auth-token),,,,,";
        assert_eq!(redact_tokens(line), line);
    }

    // -- login URL ----------------------------------------------------------

    #[test]
    fn parse_login_url_accepts_web_addresses_only() {
        for url in [
            "https://sso.example.com/login?x=1",
            "http://10.0.0.1:9000/auth/start",
        ] {
            assert_eq!(parse_login_url(url).unwrap().as_str(), url);
        }
        for url in [
            "file:///etc/hostname",
            "ftp://host.example/file",
            "app://host.example/path",
            "mailto:someone@example.com",
            "no-url",
        ] {
            assert!(parse_login_url(url).is_err(), "{url} should be refused");
        }
    }

    // -- management loop ----------------------------------------------------

    /// A manager whose management socket is served by the test instead of
    /// OpenVPN, and whose browser login is `login`.
    struct Session {
        manager: JoinHandle<Result<()>>,
        openvpn: BufReader<UnixStream>,
        _events: mpsc::Receiver<VpnEvent>,
    }

    impl Session {
        async fn start(login: LoginFn) -> Self {
            static COUNT: AtomicU64 = AtomicU64::new(0);
            let (tx, rx) = mpsc::channel(100);
            let mut manager = OpenVpnManager::new(ConnectionConfig::default(), tx);
            manager.login = login;
            manager.socket_path = std::env::temp_dir().join(format!(
                "nm-openvpn-sso-test-{}-{}.sock",
                std::process::id(),
                COUNT.fetch_add(1, Ordering::Relaxed)
            ));
            let listener = tokio::net::UnixListener::bind(&manager.socket_path).unwrap();
            let manager = tokio::spawn(async move { manager.run_management_loop().await });
            let (stream, _) = listener.accept().await.unwrap();
            Self {
                manager,
                openvpn: BufReader::new(stream),
                _events: rx,
            }
        }

        async fn send(&mut self, lines: &str) {
            self.openvpn.write_all(lines.as_bytes()).await.unwrap();
        }

        /// Have the plugin answer a hold, so that everything before is handled.
        async fn sync(&mut self) {
            self.send(">HOLD:Waiting for hold release:0\n").await;
            let mut line = String::new();
            while line.trim() != "hold release" {
                line.clear();
                assert_ne!(self.openvpn.read_line(&mut line).await.unwrap(), 0);
            }
        }

        async fn result(self) -> Result<()> {
            tokio::time::timeout(std::time::Duration::from_secs(5), self.manager)
                .await
                .expect("the management loop should have ended")
                .unwrap()
        }
    }

    const LOGIN_REQUEST: &str = ">INFOMSG:WEB_AUTH::https://sso.example.com/login\n";

    #[tokio::test]
    async fn failed_browser_login_ends_the_connection_attempt() {
        let mut session =
            Session::start(|_, _| Box::pin(async { Err(anyhow!("the server said no")) })).await;
        session.send(LOGIN_REQUEST).await;

        let error = format!("{:#}", session.result().await.unwrap_err());
        assert_eq!(error, "Browser login failed: the server said no");
    }

    #[tokio::test]
    async fn login_without_a_callback_leaves_the_outcome_to_the_server() {
        // What authenticate_sso() returns when nothing calls back
        let mut session = Session::start(|_, _| Box::pin(async { Ok(()) })).await;
        session.send(LOGIN_REQUEST).await;
        session.sync().await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        session.sync().await;

        assert!(!session.manager.is_finished());
    }

    #[tokio::test]
    async fn failed_login_does_not_end_an_established_connection() {
        let mut session = Session::start(|_, _| Box::pin(async { Err(anyhow!("no")) })).await;
        session
            .send(">STATE:1,CONNECTED,SUCCESS,10.8.0.2,192.0.2.1,1194,,\n")
            .await;
        session.send(LOGIN_REQUEST).await;
        session.sync().await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        session.sync().await;

        assert!(!session.manager.is_finished());
    }

    #[tokio::test]
    async fn restart_before_connecting_opens_the_new_login_url() {
        static OPENED: Mutex<Vec<String>> = Mutex::new(Vec::new());
        let mut session = Session::start(|url, _| {
            OPENED.lock().unwrap().push(url);
            Box::pin(std::future::pending())
        })
        .await;

        session
            .send(">INFOMSG:WEB_AUTH::https://sso.example.com/login?id=1\n")
            .await;
        // The same request again does not open a second page...
        session
            .send(">INFOMSG:WEB_AUTH::https://sso.example.com/login?id=1\n")
            .await;
        // ...but a new session needs a new login.
        session
            .send(">STATE:1,RECONNECTING,ping-restart,,,,,\n")
            .await;
        session.sync().await;
        session
            .send(">INFOMSG:WEB_AUTH::https://sso.example.com/login?id=2\n")
            .await;
        session.sync().await;

        assert_eq!(
            *OPENED.lock().unwrap(),
            [
                "https://sso.example.com/login?id=1",
                "https://sso.example.com/login?id=2"
            ]
        );
    }

    // -- OpenVPN's output ---------------------------------------------------

    fn shell(script: &str) -> Child {
        Command::new("sh")
            .args(["-c", script])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    }

    #[tokio::test]
    async fn output_is_read_while_openvpn_runs() {
        // Far more than a pipe holds (64 KiB), and not valid UTF-8.
        let mut child = shell(
            r#"i=0; while [ $i -lt 4000 ]; do printf '\377%099d\n' $i; i=$((i+1)); done
               echo last >&2"#,
        );
        let mut output = OutputTail::default();
        output.follow(&mut child);

        tokio::time::timeout(std::time::Duration::from_secs(20), child.wait())
            .await
            .expect("the process should not block on its output")
            .unwrap();
        let tail = output.finish().await;
        assert_eq!(tail.lines().count(), OutputTail::MAX_LINES);
        assert!(tail.lines().any(|line| line == "last"));
    }

    #[tokio::test]
    async fn early_exit_reports_what_openvpn_printed() {
        let (tx, _rx) = mpsc::channel(8);
        let mut manager = OpenVpnManager::new(ConnectionConfig::default(), tx);
        // OpenVPN prints its errors to stdout
        let mut child = shell("echo 'Options error: no such option'; exit 1");
        manager.output.follow(&mut child);
        manager.process = Some(child);

        let error = manager.wait_for_socket().await.unwrap_err().to_string();
        assert!(error.contains("Options error: no such option"), "{error}");
    }
}
