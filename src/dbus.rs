// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Joseph R. Quinn

//! D-Bus interface implementing NetworkManager VPN Plugin

use anyhow::{anyhow, Result};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot, RwLock};
use tracing::{debug, error, info, warn};
use zbus::{interface, Connection};
use zbus::{OwnedVariant, Variant};

use crate::config::ConnectionConfig;
use crate::openvpn::{OpenVpnManager, VpnConfig, VpnEvent, VpnState};

/// D-Bus service name
const SERVICE_NAME: &str = "org.freedesktop.NetworkManager.openvpn-sso";

/// D-Bus object path
const OBJECT_PATH: &str = "/org/freedesktop/NetworkManager/VPN/Plugin";

/// NM VPN Plugin states
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum NMVpnServiceState {
    Unknown = 0,
    Init = 1,
    Shutdown = 2,
    Starting = 3,
    Started = 4,
    Stopping = 5,
    Stopped = 6,
}

/// NM VPN failure reasons
#[repr(u32)]
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
enum NMVpnPluginFailure {
    LoginFailed = 0,
    ConnectFailed = 1,
    BadIpConfig = 2,
}

/// Errors of the VPN plugin interface, named as NetworkManager's
/// (NM_VPN_PLUGIN_ERROR, "org.freedesktop.NetworkManager.VPN.Error.*").
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.NetworkManager.VPN.Error")]
pub enum VpnPluginError {
    #[zbus(error)]
    ZBus(zbus::Error),
    /// The connection settings are unusable
    BadArguments(String),
    /// A connection is already being made or up
    AlreadyStarted(String),
}

/// Shared plugin state
pub struct PluginState {
    pub state: NMVpnServiceState,
    /// Counts Connect calls. Each connection's tasks remember theirs and
    /// stop acting once a newer connection has started, so a late event from
    /// an old connection (e.g. its "stopped") cannot end the new one.
    pub generation: u64,
    /// Asks the task running `OpenVpnManager::connect` to disconnect. That
    /// task owns the manager for the whole lifetime of the connection.
    pub stop_tx: Option<oneshot::Sender<()>>,
}

impl Default for PluginState {
    fn default() -> Self {
        Self {
            state: NMVpnServiceState::Init,
            generation: 0,
            stop_tx: None,
        }
    }
}

/// The VPN Plugin D-Bus object
pub struct VpnPlugin {
    inner_state: Arc<RwLock<PluginState>>,
    connection: Connection,
}

/// Section and key names of NetworkManager settings, for logging. The values
/// are left out: the "vpn" section carries the secrets.
fn settings_keys(settings: &HashMap<String, HashMap<String, OwnedVariant>>) -> Vec<String> {
    let mut keys: Vec<String> = settings
        .iter()
        .flat_map(|(section, data)| data.keys().map(move |key| format!("{}.{}", section, key)))
        .collect();
    keys.sort();
    keys
}

#[interface(name = "org.freedesktop.NetworkManager.VPN.Plugin")]
impl VpnPlugin {
    /// Connect to VPN
    async fn connect(
        &mut self,
        connection: HashMap<String, HashMap<String, OwnedVariant>>,
    ) -> Result<(), VpnPluginError> {
        info!("Connect called");
        debug!("Connection settings: {:?}", settings_keys(&connection));

        // Parse connection config
        let config = ConnectionConfig::from_nm_settings(&connection)
            .map_err(|e| VpnPluginError::BadArguments(e.to_string()))?;

        info!("Connecting to VPN: {} ({})", config.id, config.uuid);

        let (tx, rx) = mpsc::channel(100);
        let mut manager = OpenVpnManager::new(config, tx);
        let (stop_tx, mut stop_rx) = oneshot::channel();

        let generation = {
            let mut state = self.inner_state.write().await;
            // One connection at a time (supports-multiple-connections=false).
            // NetworkManager tracks the plugin's signals, not connections, so
            // replacing a running connection would leave it unaware that the
            // previous one ended. libnm's plugins answer the same way.
            if state.stop_tx.is_some() {
                return Err(VpnPluginError::AlreadyStarted(
                    "A VPN connection is already active".to_string(),
                ));
            }
            state.stop_tx = Some(stop_tx);
            state.generation += 1;
            state.state = NMVpnServiceState::Starting;
            state.generation
        };

        // Run the connection in the background. The manager lives in this
        // task; dropping it at the end stops a still running OpenVPN.
        let task_state = self.inner_state.clone();
        tokio::spawn(async move {
            let result = tokio::select! {
                result = manager.connect() => Some(result),
                _ = &mut stop_rx => None,
            };
            match result {
                Some(Ok(())) => {
                    info!("OpenVPN management session ended");
                }
                Some(Err(e)) => {
                    error!("VPN connection failed: {:#}", e);
                    // OpenVPN may still be running, e.g. waiting for a hold
                    // release after the server rejected the session.
                    if let Err(e) = manager.disconnect().await {
                        warn!("Error during disconnect: {}", e);
                    }
                }
                None => {
                    // Disconnect was requested while connecting/connected.
                    // Dropping the connect future closed our management
                    // connection, so disconnect() can open its own.
                    if let Err(e) = manager.disconnect().await {
                        warn!("Error during disconnect: {}", e);
                    }
                }
            }

            let mut state = task_state.write().await;
            if state.generation == generation {
                state.stop_tx = None;
            }
        });

        tokio::spawn(process_vpn_events(
            rx,
            self.inner_state.clone(),
            self.connection.clone(),
            generation,
        ));

        Ok(())
    }

    /// Connect interactively (same as connect for us)
    async fn connect_interactive(
        &mut self,
        connection: HashMap<String, HashMap<String, OwnedVariant>>,
        _details: HashMap<String, OwnedVariant>,
    ) -> Result<(), VpnPluginError> {
        self.connect(connection).await
    }

    /// Check if secrets are needed
    async fn need_secrets(
        &self,
        connection: HashMap<String, HashMap<String, OwnedVariant>>,
    ) -> Result<String, VpnPluginError> {
        info!("NeedSecrets called");
        debug!("Connection settings: {:?}", settings_keys(&connection));

        // Parse config to get connection UUID
        let config = ConnectionConfig::from_nm_settings(&connection).map_err(|e| {
            error!("Failed to parse connection config: {}", e);
            VpnPluginError::BadArguments(e.to_string())
        })?;

        info!(
            "Parsed config: uuid={}, id={}, config_path={:?}, ca={:?}",
            config.uuid, config.id, config.config_path, config.ca
        );

        // Auth is handled entirely via browser SSO, so we never ask NM to
        // prompt for secrets. Return empty string = no secrets needed.
        Ok(String::new())
    }

    /// Disconnect from VPN
    async fn disconnect(&mut self) -> zbus::fdo::Result<()> {
        info!("Disconnect called");

        let stop_tx = {
            let mut state = self.inner_state.write().await;
            state.state = NMVpnServiceState::Stopping;
            state.stop_tx.take()
        };

        // A running connection stops OpenVPN and then reports Stopped.
        if let Some(stop_tx) = stop_tx {
            if stop_tx.send(()).is_ok() {
                return Ok(());
            }
        }

        // Nothing is running (any more): report Stopped ourselves.
        self.inner_state.write().await.state = NMVpnServiceState::Stopped;
        if let Err(e) =
            emit_state_changed(&self.connection, NMVpnServiceState::Stopped as u32).await
        {
            warn!("Failed to emit StateChanged signal: {}", e);
        }

        Ok(())
    }

    // The following methods (set_config, set_ip4_config, set_ip6_config,
    // new_secrets, set_failure) are required by the
    // org.freedesktop.NetworkManager.VPN.Plugin D-Bus interface, but are
    // intentionally no-ops here: this plugin parses OpenVPN's own output
    // and emits Config/Ip4Config/Ip6Config/Failure as outbound signals itself (see
    // emit_config/emit_ip_config/emit_failure below in this file), rather
    // than relying on an external helper calling back into these methods.

    /// Set generic configuration
    async fn set_config(&self, _config: HashMap<String, OwnedVariant>) -> zbus::fdo::Result<()> {
        debug!("SetConfig called");
        Ok(())
    }

    /// Set IPv4 configuration
    async fn set_ip4_config(
        &self,
        _config: HashMap<String, OwnedVariant>,
    ) -> zbus::fdo::Result<()> {
        debug!("SetIp4Config called");
        Ok(())
    }

    /// Set IPv6 configuration
    async fn set_ip6_config(
        &self,
        _config: HashMap<String, OwnedVariant>,
    ) -> zbus::fdo::Result<()> {
        debug!("SetIp6Config called");
        Ok(())
    }

    /// Called when new secrets are available
    async fn new_secrets(
        &self,
        _connection: HashMap<String, HashMap<String, OwnedVariant>>,
    ) -> zbus::fdo::Result<()> {
        debug!("NewSecrets called");
        Ok(())
    }

    /// Set failure notification
    async fn set_failure(&self, reason: String) -> zbus::fdo::Result<()> {
        error!("SetFailure called: {}", reason);
        Ok(())
    }

    /// Current state property
    #[zbus(property, name = "State")]
    async fn vpn_state(&self) -> u32 {
        let state = self.inner_state.read().await;
        state.state as u32
    }

    // Note: Signals (StateChanged, Config, Ip4Config, Ip6Config, Failure) are emitted
    // directly via connection.emit_signal() in process_vpn_events()
}

/// Process VPN events and emit D-Bus signals
async fn process_vpn_events(
    mut rx: mpsc::Receiver<VpnEvent>,
    state: Arc<RwLock<PluginState>>,
    connection: Connection,
    generation: u64,
) {
    while let Some(event) = rx.recv().await {
        if state.read().await.generation != generation {
            debug!("Dropping event of a superseded connection: {:?}", event);
            break;
        }
        match event {
            VpnEvent::State(vpn_state) => {
                debug!("VPN state: {:?}", vpn_state);

                // Map VPN states to NM states
                // During auth/config phases, stay in Starting - don't emit Unknown
                let (nm_state, should_emit) = match vpn_state {
                    VpnState::Starting | VpnState::Connecting => {
                        (NMVpnServiceState::Starting, true)
                    }
                    VpnState::Init => (NMVpnServiceState::Init, true),
                    // During auth phases, keep as Starting but don't spam state signals
                    VpnState::NeedAuth | VpnState::GettingConfig => {
                        (NMVpnServiceState::Starting, false)
                    }
                    VpnState::Connected => (NMVpnServiceState::Started, false), // Handled in VpnEvent::Connected
                    VpnState::Stopping => (NMVpnServiceState::Stopping, true),
                    VpnState::Stopped | VpnState::Failed | VpnState::Shutdown => {
                        (NMVpnServiceState::Stopped, true)
                    }
                    _ => (NMVpnServiceState::Starting, false), // Default to Starting for unknown
                };

                {
                    let mut state_guard = state.write().await;
                    state_guard.state = nm_state;
                }

                // Only emit state changes for certain transitions
                if should_emit {
                    if let Err(e) = emit_state_changed(&connection, nm_state as u32).await {
                        warn!("Failed to emit StateChanged signal: {}", e);
                    }
                }
            }
            VpnEvent::AuthRequired { auth_url } => {
                // Just log - the browser auth is already handled by openvpn.rs
                // to avoid duplicate browser windows
                info!("Auth required event received, URL: {:?}", auth_url);
            }
            VpnEvent::Connected(vpn_config) => {
                info!("VPN connected: {:?}", vpn_config);

                let ip4_config = build_ip4_config(&vpn_config);
                let ip6_config = build_ip6_config(&vpn_config);
                if ip4_config.is_none() && ip6_config.is_none() {
                    error!("OpenVPN reported no IP address for the tunnel");
                    let stop_tx = {
                        let mut state_guard = state.write().await;
                        state_guard.state = NMVpnServiceState::Stopped;
                        state_guard.stop_tx.take()
                    };
                    if let Err(e) = emit_failure(&connection, NMVpnPluginFailure::BadIpConfig).await
                    {
                        warn!("Failed to emit Failure signal: {}", e);
                    }
                    if let Err(e) =
                        emit_state_changed(&connection, NMVpnServiceState::Stopped as u32).await
                    {
                        warn!("Failed to emit StateChanged signal: {}", e);
                    }
                    if let Some(stop_tx) = stop_tx {
                        let _ = stop_tx.send(());
                    }
                    continue;
                }
                if ip6_config.is_none() {
                    // Worth knowing for a VPN that is meant to carry all traffic
                    info!("The server assigned no IPv6 address: IPv6 traffic does not use the VPN");
                }

                // Update state to Started/Connected
                {
                    let mut state_guard = state.write().await;
                    state_guard.state = NMVpnServiceState::Started;
                }

                // First emit Config signal with tunnel device info
                if let Err(e) = emit_config(&connection, &vpn_config).await {
                    warn!("Failed to emit Config signal: {}", e);
                }

                // Then the IP configuration. NetworkManager waits for each one
                // that Config announced (has-ip4, has-ip6).
                for (signal, config) in [("Ip4Config", ip4_config), ("Ip6Config", ip6_config)] {
                    let Some(config) = config else { continue };
                    if let Err(e) = emit_ip_config(&connection, signal, config).await {
                        warn!("{}", e);
                    }
                }

                // Finally report the plugin as started. StateChanged carries the
                // service state (NMVpnServiceState), not the connection state:
                // 5 would mean "stopping".
                if let Err(e) =
                    emit_state_changed(&connection, NMVpnServiceState::Started as u32).await
                {
                    warn!("Failed to emit StateChanged signal: {}", e);
                }
            }
            VpnEvent::Failed(reason) => {
                error!("VPN failed: {}", reason);
                state.write().await.state = NMVpnServiceState::Stopped;

                if let Err(e) = emit_failure(&connection, NMVpnPluginFailure::ConnectFailed).await {
                    warn!("Failed to emit Failure signal: {}", e);
                }

                // NetworkManager only gives up on the activation once the
                // plugin reports that it stopped; Failure alone leaves it
                // waiting for its timeout.
                if let Err(e) =
                    emit_state_changed(&connection, NMVpnServiceState::Stopped as u32).await
                {
                    warn!("Failed to emit StateChanged signal: {}", e);
                }
            }
            VpnEvent::Log(msg) => {
                debug!("OpenVPN: {}", msg);
            }
        }
    }
}

/// Emit StateChanged signal
async fn emit_state_changed(connection: &Connection, state: u32) -> Result<()> {
    info!("Emitting StateChanged signal with state: {}", state);
    connection
        .emit_signal(
            None::<&str>,
            OBJECT_PATH,
            "org.freedesktop.NetworkManager.VPN.Plugin",
            "StateChanged",
            &(state,),
        )
        .await
        .map_err(|e| anyhow!("Failed to emit signal: {}", e))
}

/// NetworkManager expects IPv4 addresses as u32 holding the address in network
/// byte order (an `in_addr_t`), not the numeric value of the address.
fn nm_ip4(addr: Ipv4Addr) -> u32 {
    u32::from_ne_bytes(addr.octets())
}

/// NetworkManager expects IPv6 addresses as byte arrays (`ay`) in network order.
fn nm_ip6(addr: Ipv6Addr) -> Vec<u8> {
    addr.octets().to_vec()
}

/// Build the generic VPN configuration (the Config signal)
fn build_config(vpn_config: &VpnConfig) -> HashMap<&'static str, Variant<'static>> {
    let mut config = HashMap::new();

    let tundev = vpn_config
        .tun_device
        .clone()
        .unwrap_or_else(|| "tun0".to_string());
    config.insert("tundev", Variant::new(tundev));

    // Public address of the VPN server; NetworkManager keeps it routed outside
    // the tunnel.
    if let Some(gateway) = vpn_config.external_gateway {
        let gateway = match gateway {
            IpAddr::V4(gateway) => Variant::new(nm_ip4(gateway)),
            IpAddr::V6(gateway) => Variant::new(nm_ip6(gateway)),
        };
        config.insert("gateway", gateway);
    }
    if let Some(mtu) = vpn_config.mtu {
        config.insert("mtu", Variant::new(mtu));
    }
    config.insert("has-ip4", Variant::new(vpn_config.local_ip.is_some()));
    config.insert("has-ip6", Variant::new(vpn_config.ip6.is_some()));

    config
}

/// Build the IPv4 configuration (the Ip4Config signal); None without an address
fn build_ip4_config(vpn_config: &VpnConfig) -> Option<HashMap<&'static str, Variant<'static>>> {
    let local_ip = vpn_config.local_ip?;
    let mut config = HashMap::new();

    config.insert("address", Variant::new(nm_ip4(local_ip)));
    if let Some(prefix) = vpn_config.prefix {
        config.insert("prefix", Variant::new(prefix));
    }
    if let Some(ptp) = vpn_config.ptp {
        config.insert("ptp", Variant::new(nm_ip4(ptp)));
    }
    if let Some(gateway) = vpn_config.internal_gateway {
        config.insert("internal-gateway", Variant::new(nm_ip4(gateway)));
    }
    if !vpn_config.routes.is_empty() {
        let routes: Vec<Vec<u32>> = vpn_config
            .routes
            .iter()
            .map(|r| {
                vec![
                    nm_ip4(r.network),
                    r.prefix,
                    r.gateway.map(nm_ip4).unwrap_or(0),
                    r.metric,
                ]
            })
            .collect();
        config.insert("routes", Variant::new(routes));
    }
    if !vpn_config.dns_servers.is_empty() {
        let dns: Vec<u32> = vpn_config.dns_servers.iter().copied().map(nm_ip4).collect();
        config.insert("dns", Variant::new(dns));
    }
    if !vpn_config.domains.is_empty() {
        config.insert("domains", Variant::new(vpn_config.domains.clone()));
    }

    Some(config)
}

/// Build the IPv6 configuration (the Ip6Config signal); None without an address
fn build_ip6_config(vpn_config: &VpnConfig) -> Option<HashMap<&'static str, Variant<'static>>> {
    let ip6 = vpn_config.ip6.as_ref()?;
    let mut config = HashMap::new();

    config.insert("address", Variant::new(nm_ip6(ip6.address)));
    config.insert("prefix", Variant::new(ip6.prefix));
    if let Some(gateway) = ip6.internal_gateway {
        config.insert("internal-gateway", Variant::new(nm_ip6(gateway)));
    }
    if !ip6.routes.is_empty() {
        let routes: Vec<(Vec<u8>, u32, Vec<u8>, u32)> = ip6
            .routes
            .iter()
            .map(|r| {
                (
                    nm_ip6(r.network),
                    r.prefix,
                    nm_ip6(r.gateway.unwrap_or(Ipv6Addr::UNSPECIFIED)),
                    r.metric,
                )
            })
            .collect();
        config.insert("routes", Variant::new(routes));
    }
    if !ip6.dns_servers.is_empty() {
        let dns: Vec<Vec<u8>> = ip6.dns_servers.iter().copied().map(nm_ip6).collect();
        config.insert("dns", Variant::new(dns));
    }
    // Search domains apply to both IPv4 and IPv6
    if !vpn_config.domains.is_empty() {
        config.insert("domains", Variant::new(vpn_config.domains.clone()));
    }

    Some(config)
}

/// Emit Config signal with tunnel device info
async fn emit_config(connection: &Connection, vpn_config: &VpnConfig) -> Result<()> {
    let config = build_config(vpn_config);
    info!("Emitting Config signal: {:?}", config);
    connection
        .emit_signal(
            None::<&str>,
            OBJECT_PATH,
            "org.freedesktop.NetworkManager.VPN.Plugin",
            "Config",
            &(config,),
        )
        .await
        .map_err(|e| anyhow!("Failed to emit Config signal: {}", e))
}

/// Emit an IP configuration signal ("Ip4Config" or "Ip6Config")
async fn emit_ip_config(
    connection: &Connection,
    signal: &'static str,
    config: HashMap<&'static str, Variant<'static>>,
) -> Result<()> {
    info!("Emitting {} signal: {:?}", signal, config);
    connection
        .emit_signal(
            None::<&str>,
            OBJECT_PATH,
            "org.freedesktop.NetworkManager.VPN.Plugin",
            signal,
            &(config,),
        )
        .await
        .map_err(|e| anyhow!("Failed to emit {} signal: {}", signal, e))
}

/// Emit Failure signal
async fn emit_failure(connection: &Connection, reason: NMVpnPluginFailure) -> Result<()> {
    info!("Emitting Failure signal with reason: {:?}", reason);
    connection
        .emit_signal(
            None::<&str>,
            OBJECT_PATH,
            "org.freedesktop.NetworkManager.VPN.Plugin",
            "Failure",
            &(reason as u32,),
        )
        .await
        .map_err(|e| anyhow!("Failed to emit signal: {}", e))
}

/// Run the D-Bus service
pub async fn run_service() -> Result<()> {
    // Connect to the system bus first
    let connection = Connection::system()
        .await
        .map_err(|e| anyhow!("Failed to connect to system bus: {}", e))?;

    let plugin = VpnPlugin {
        inner_state: Arc::new(RwLock::new(PluginState::default())),
        connection: connection.clone(),
    };

    // Register the object
    connection
        .object_server()
        .at(OBJECT_PATH, plugin)
        .await
        .map_err(|e| anyhow!("Failed to register object: {}", e))?;

    // Request the service name
    connection
        .request_name(SERVICE_NAME)
        .await
        .map_err(|e| anyhow!("Failed to request service name: {}", e))?;

    info!("D-Bus service registered as {}", SERVICE_NAME);
    info!("Listening on {}", OBJECT_PATH);

    // Keep the service running
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openvpn::{Ip6Config, Route, Route6};

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn ip6(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    fn sample_config() -> VpnConfig {
        VpnConfig {
            tun_device: Some("tun0".to_string()),
            external_gateway: Some(ip("80.150.73.4").into()),
            local_ip: Some(ip("10.20.93.66")),
            ptp: Some(ip("10.20.93.65")),
            prefix: Some(32),
            internal_gateway: Some(ip("10.20.93.65")),
            mtu: Some(1500),
            dns_servers: vec![ip("10.20.20.1")],
            domains: vec!["example.com".to_string()],
            routes: vec![Route {
                network: ip("10.20.10.0"),
                prefix: 24,
                gateway: Some(ip("10.20.93.65")),
                metric: 0,
            }],
            ip6: None,
        }
    }

    fn sample_ip6_config() -> Ip6Config {
        Ip6Config {
            address: ip6("fd00:8::1000"),
            prefix: 64,
            internal_gateway: Some(ip6("fd00:8::1")),
            dns_servers: vec![ip6("fd00:8::53")],
            routes: vec![
                Route6 {
                    network: ip6("fd00:99::"),
                    prefix: 48,
                    gateway: Some(ip6("fd00:8::1")),
                    metric: 50,
                },
                Route6 {
                    network: ip6("fd00:98::"),
                    prefix: 48,
                    gateway: None,
                    metric: 0,
                },
            ],
        }
    }

    #[test]
    fn nm_ip4_uses_network_byte_order() {
        // The first octet must be the first byte in memory, like in_addr_t.
        assert_eq!(nm_ip4(ip("10.20.93.66")).to_ne_bytes(), [10, 20, 93, 66]);
        #[cfg(target_endian = "little")]
        assert_eq!(nm_ip4(ip("10.20.93.66")), 0x425D_140A);
    }

    #[test]
    fn build_config_uses_networkmanager_keys() {
        let config = build_config(&sample_config());

        assert_eq!(config["tundev"], Variant::new("tun0"));
        assert_eq!(config["gateway"], Variant::new(nm_ip4(ip("80.150.73.4"))));
        assert_eq!(config["mtu"], Variant::new(1500u32));
        assert_eq!(config["has-ip4"], Variant::new(true));
        assert_eq!(config["has-ip6"], Variant::new(false));
    }

    #[test]
    fn build_config_announces_ipv6() {
        let mut vpn_config = sample_config();
        vpn_config.external_gateway = Some(ip6("2001:db8::1").into());
        vpn_config.ip6 = Some(sample_ip6_config());
        let config = build_config(&vpn_config);

        assert_eq!(config["has-ip6"], Variant::new(true));
        assert_eq!(config["gateway"], Variant::new(nm_ip6(ip6("2001:db8::1"))));
        assert_eq!(config["gateway"].value_signature(), "ay");
    }

    #[test]
    fn build_ip6_config_uses_networkmanager_keys() {
        let mut vpn_config = sample_config();
        vpn_config.ip6 = Some(sample_ip6_config());
        let config = build_ip6_config(&vpn_config).unwrap();

        assert_eq!(config["address"], Variant::new(nm_ip6(ip6("fd00:8::1000"))));
        assert_eq!(config["prefix"], Variant::new(64u32));
        assert_eq!(
            config["internal-gateway"],
            Variant::new(nm_ip6(ip6("fd00:8::1")))
        );
        assert_eq!(
            config["routes"],
            Variant::new(vec![
                (
                    nm_ip6(ip6("fd00:99::")),
                    48u32,
                    nm_ip6(ip6("fd00:8::1")),
                    50u32
                ),
                (nm_ip6(ip6("fd00:98::")), 48u32, vec![0u8; 16], 0u32),
            ])
        );
        assert_eq!(config["dns"], Variant::new(vec![nm_ip6(ip6("fd00:8::53"))]));
        assert_eq!(
            config["domains"],
            Variant::new(vec!["example.com".to_string()])
        );
        for (key, signature) in [
            ("address", "ay"),
            ("internal-gateway", "ay"),
            ("routes", "a(ayuayu)"),
            ("dns", "aay"),
        ] {
            assert_eq!(config[key].value_signature(), signature, "{key}");
        }
    }

    #[test]
    fn build_ip6_config_without_address_is_none() {
        assert!(build_ip6_config(&sample_config()).is_none());
    }

    #[test]
    fn build_ip4_config_uses_networkmanager_keys() {
        let config = build_ip4_config(&sample_config()).unwrap();

        assert_eq!(config["address"], Variant::new(nm_ip4(ip("10.20.93.66"))));
        assert_eq!(config["prefix"], Variant::new(32u32));
        assert_eq!(config["ptp"], Variant::new(nm_ip4(ip("10.20.93.65"))));
        assert_eq!(
            config["internal-gateway"],
            Variant::new(nm_ip4(ip("10.20.93.65")))
        );
        assert_eq!(
            config["routes"],
            Variant::new(vec![vec![
                nm_ip4(ip("10.20.10.0")),
                24u32,
                nm_ip4(ip("10.20.93.65")),
                0u32
            ]])
        );
        assert_eq!(config["dns"], Variant::new(vec![nm_ip4(ip("10.20.20.1"))]));
        assert_eq!(
            config["domains"],
            Variant::new(vec!["example.com".to_string()])
        );
        assert_eq!(config["routes"].value_signature(), "aau");
    }

    #[test]
    fn build_ip4_config_without_address_is_none() {
        let mut vpn_config = sample_config();
        vpn_config.local_ip = None;

        assert!(build_ip4_config(&vpn_config).is_none());
        assert_eq!(build_config(&vpn_config)["has-ip4"], Variant::new(false));
    }
}
