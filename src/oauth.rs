// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Joseph R. Quinn

//! OAuth 2.0 browser-based authentication flow

use anyhow::{anyhow, Context, Result};
use axum::{
    extract::{Query, State},
    response::{Html, IntoResponse},
    routing::get,
    Router,
};
use serde::Deserialize;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tracing::{debug, error, info, warn};

/// Channel type for sending the OAuth result from the callback handler
type OAuthResultSender = Arc<tokio::sync::Mutex<Option<oneshot::Sender<Result<(String, String)>>>>>;

/// Aborts the wrapped task when dropped.
///
/// Used for the localhost callback servers: they must stop (and release their
/// port) on every exit path - success, error, timeout, or the surrounding task
/// being cancelled - otherwise every later login fails with "Failed to bind".
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The localhost port for receiving the OAuth callback from Google.
/// This must match CLIENT_OAUTH_CALLBACK_PORT on the server side.
const LOCAL_OAUTH_CALLBACK_PORT: u16 = 19823;

/// Perform SSO authentication with a localhost callback server.
///
/// Flow:
/// 1. Start localhost HTTP server on LOCAL_OAUTH_CALLBACK_PORT
/// 2. Open browser to auth_url (VPN server's /auth/start, which redirects to Google)
/// 3. Google authenticates user, redirects to localhost:LOCAL_OAUTH_CALLBACK_PORT/oauth/callback
/// 4. We receive code + state, POST them to VPN server's /auth/complete
/// 5. VPN server exchanges code, verifies user, sends PUSH_REPLY through VPN tunnel
///
/// An error means that this login can no longer succeed. That does not include
/// a callback that never comes, or can't be received because the port is in use:
/// servers that complete the login themselves don't send one, and nothing tells
/// them apart, so the caller has to wait for the server either way.
pub async fn authenticate_sso(auth_url: &str, server_base_url: &str) -> Result<()> {
    // Looked up for each login, because another user may have logged in since
    let session = tokio::task::spawn_blocking(find_graphical_session)
        .await
        .unwrap_or(None);
    let browser_session = session.clone();

    run_login(
        auth_url,
        server_base_url,
        LOCAL_OAUTH_CALLBACK_PORT,
        move |url| try_open_browser(url, browser_session.as_ref()),
        |summary, body| show_notification(session.as_ref(), summary, body),
    )
    .await
}

/// The login itself. `open_browser` returns whether a browser was started.
async fn run_login(
    auth_url: &str,
    server_base_url: &str,
    callback_port: u16,
    open_browser: impl FnOnce(&str) -> bool + Send + 'static,
    notify: impl Fn(&str, &str),
) -> Result<()> {
    info!("Starting SSO authentication flow");
    info!("  Auth URL: {}", auth_url);
    info!("  Server base: {}", server_base_url);

    // Create channel for receiving the OAuth callback result
    let (callback_tx, callback_rx) = oneshot::channel::<Result<(String, String)>>();
    let callback_tx = Arc::new(tokio::sync::Mutex::new(Some(callback_tx)));

    // Start localhost callback server
    let server = match bind_callback_port(callback_port).await {
        Ok(listener) => {
            info!(
                "OAuth callback server listening on localhost:{}",
                callback_port
            );
            let app = Router::new()
                .route("/oauth/callback", get(handle_sso_callback))
                .with_state(Arc::new(SsoCallbackState {
                    result_tx: callback_tx,
                }));
            Some(AbortOnDrop(tokio::spawn(async move {
                axum::serve(listener, app)
                    .await
                    .map_err(|e| error!("OAuth callback server error: {}", e))
                    .ok();
            })))
        }
        Err(e) => {
            warn!(
                "{:#}. The login only works if the VPN server completes it itself",
                e
            );
            None
        }
    };

    // Open browser
    let url_owned = auth_url.to_string();
    let browser_opened = tokio::task::spawn_blocking(move || open_browser(&url_owned))
        .await
        .unwrap_or(false);

    let port_warning = match server {
        Some(_) => String::new(),
        None => format!(
            "\nIf the VPN does not connect after that, close the program that uses port {} and try again.",
            callback_port
        ),
    };
    if browser_opened {
        info!("Browser opened for SSO authentication");
        notify(
            "VPN Authentication",
            &format!("Please complete login in your browser...{}", port_warning),
        );
    } else {
        warn!("Could not open browser automatically");
        notify(
            "VPN SSO Login Required",
            &format!("Please open: {}{}", auth_url, port_warning),
        );
    }

    info!("SSO Login URL: {}", auth_url);

    // Kept until the callback was handled
    let Some(_server) = server else {
        return Ok(());
    };

    // Wait for the callback with timeout (120 seconds to match AUTH_PENDING timeout)
    let Ok(result) = tokio::time::timeout(std::time::Duration::from_secs(120), callback_rx).await
    else {
        info!("No login callback after 120s, leaving the outcome to the server");
        return Ok(());
    };
    let (code, state) = result.map_err(|_| anyhow!("SSO callback channel dropped"))??;
    info!("Received OAuth callback with state: {}", state);

    // POST the auth code to the VPN server
    let complete_url = format!("{}/auth/complete", server_base_url);
    info!("Forwarding auth code to VPN server: {}", complete_url);

    let http_client = reqwest::Client::new();
    let response = match http_client
        .post(&complete_url)
        .json(&serde_json::json!({
            "code": code,
            "state": state,
        }))
        .timeout(std::time::Duration::from_secs(30))
        .send()
        .await
    {
        Ok(response) => response,
        // The server may have received the code and complete the login.
        Err(e) if e.is_timeout() && !e.is_connect() => {
            warn!("No answer from the VPN server to the auth code: {}", e);
            return Ok(());
        }
        Err(e) => return Err(e).context("Failed to send auth code to VPN server"),
    };

    if response.status().is_success() {
        info!("VPN server accepted OAuth authentication");
        notify("VPN Authentication", "Login successful! VPN connecting...");
    } else {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        error!("VPN server rejected OAuth: {} - {}", status, body);
        return Err(anyhow!("VPN server rejected authentication: {}", body));
    }

    Ok(())
}

/// Listen on the localhost callback port. A login that was just stopped may
/// take a moment to release it.
async fn bind_callback_port(port: u16) -> Result<TcpListener> {
    let mut attempts = 5;
    loop {
        match TcpListener::bind(("127.0.0.1", port)).await {
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && attempts > 1 => {
                attempts -= 1;
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            result => {
                return result.context(format!(
                    "Cannot receive the login on localhost port {}",
                    port
                ))
            }
        }
    }
}

/// Shared state for the SSO callback handler
struct SsoCallbackState {
    result_tx: OAuthResultSender,
}

/// Query parameters from Google's OAuth redirect
#[derive(Debug, Deserialize)]
struct SsoCallbackParams {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

/// Handle the OAuth callback from Google on localhost
async fn handle_sso_callback(
    State(state): State<Arc<SsoCallbackState>>,
    Query(params): Query<SsoCallbackParams>,
) -> impl IntoResponse {
    debug!(
        "Received OAuth callback on localhost: code={}, state={}, error={:?}",
        // Never the code itself: it is a credential
        if params.code.is_some() {
            "received"
        } else {
            "none"
        },
        params.state.as_deref().unwrap_or("none"),
        params.error
    );

    // Not a login result, so keep waiting for one.
    if params.code.is_none() && params.error.is_none() {
        return Html(error_page("No authorization code received"));
    }

    let tx = {
        let mut guard = state.result_tx.lock().await;
        guard.take()
    };

    if let Some(error) = params.error {
        let desc = params.error_description.unwrap_or_else(|| error.clone());
        if let Some(tx) = tx {
            let _ = tx.send(Err(anyhow!("OAuth error: {}", desc)));
        }
        return Html(error_page(&desc));
    }

    let code = params.code.unwrap_or_default();
    let oauth_state = params.state.unwrap_or_default();

    // Send the code + state to the main task
    if let Some(tx) = tx {
        let _ = tx.send(Ok((code, oauth_state)));
    }

    // Show a "please wait" page - the main task will POST to the VPN server
    Html(r#"<!DOCTYPE html>
<html><head><title>OpenVPN SSO - Authenticating</title>
<style>body{font-family:system-ui;display:flex;justify-content:center;align-items:center;height:100vh;margin:0;background:#1a1a2e;color:#eee}
.card{background:#16213e;border-radius:12px;padding:40px;text-align:center;box-shadow:0 8px 32px rgba(0,0,0,.3)}
h1{color:#4ecca3;margin-bottom:10px}p{color:#aaa}.spinner{width:40px;height:40px;border:4px solid rgba(78,204,163,.2);border-top:4px solid #4ecca3;border-radius:50%;animation:spin 1s linear infinite;margin:20px auto}
@keyframes spin{to{transform:rotate(360deg)}}</style></head>
<body><div class="card"><div class="spinner"></div><h1>Authenticating...</h1>
<p>Completing VPN authentication. You can close this window shortly.</p></div>
<script>setTimeout(()=>{document.querySelector('h1').textContent='✓ Authenticated';document.querySelector('.spinner').style.display='none';document.querySelector('p').textContent='VPN connection is being established. You can close this window.'},3000)</script>
</body></html>"#.to_string())
}

/// Try to open a browser, using multiple methods
/// Returns true if browser was successfully launched
fn try_open_browser(url: &str, session: Option<&GraphicalSession>) -> bool {
    // When running as root (NetworkManager service), we need to launch
    // the browser as the actual logged-in user with their display environment

    info!("Attempting to open browser for URL: {}", url);

    if let Some((user, uid, user_env)) = session {
        info!("Found graphical user: {}", user);

        // Method 1 (preferred): Use systemd-run --user to run in the user's session scope.
        // This inherits the user's full environment (DISPLAY, WAYLAND_DISPLAY, DBUS, etc.)
        // and properly communicates with existing browser instances.
        {
            let mut cmd = std::process::Command::new("systemd-run");
            cmd.args([
                "--user",
                &format!("--machine={}@", user),
                "--collect",
                "--no-block",
                "--quiet",
                // xdg-open exits right after spawning the browser. With the default
                // ExitType=main the unit then stops and kills its whole cgroup,
                // including a freshly started browser.
                "--property=ExitType=cgroup",
                "xdg-open",
                url,
            ]);

            info!(
                "Running: systemd-run --user --machine={}@ --property=ExitType=cgroup xdg-open {}",
                user, url
            );
            match cmd.output() {
                Ok(output) if output.status.success() => {
                    info!("Browser opened via systemd-run --user (using default browser)");
                    return true;
                }
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    warn!(
                        "systemd-run --user failed (status {:?}): {}",
                        output.status,
                        stderr.trim()
                    );
                }
                Err(e) => {
                    warn!("systemd-run failed to execute: {}", e);
                }
            }
        }

        let xdg_runtime = format!("/run/user/{}", uid);

        info!("User graphical env: {:?}", user_env);

        // Method 2: Try xdg-open with user's environment via runuser
        {
            let mut cmd = std::process::Command::new("runuser");
            cmd.args(["-u", user, "--"]);

            // Ensure PATH includes standard locations
            cmd.env(
                "PATH",
                "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin",
            );

            for (key, value) in user_env {
                cmd.env(key, value);
            }
            cmd.env("XDG_RUNTIME_DIR", &xdg_runtime);
            cmd.arg("xdg-open").arg(url);

            info!("Running: runuser -u {} -- xdg-open {}", user, url);
            match cmd.spawn() {
                Ok(mut child) => {
                    // Wait a moment to see if xdg-open immediately fails
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    match child.try_wait() {
                        Ok(Some(status)) if !status.success() => {
                            warn!("xdg-open exited with non-zero status: {:?}", status);
                            // Continue to try direct browsers
                        }
                        Ok(Some(_)) => {
                            info!("Browser opened via runuser xdg-open (using default browser)");
                            return true;
                        }
                        Ok(None) => {
                            // Still running, likely working
                            info!("Browser opened via runuser xdg-open (using default browser)");
                            return true;
                        }
                        Err(e) => {
                            warn!("Failed to check xdg-open status: {}", e);
                            return true; // Assume success
                        }
                    }
                }
                Err(e) => {
                    warn!("runuser xdg-open failed to spawn: {}", e);
                }
            }
        }

        // Method 3: Try browsers directly (fallback)
        for browser in &[
            "vivaldi-stable",
            "vivaldi",
            "firefox",
            "chromium",
            "google-chrome-stable",
            "brave",
        ] {
            let mut cmd = std::process::Command::new("runuser");
            cmd.args(["-u", user, "--"]);

            // Ensure PATH includes standard locations
            cmd.env(
                "PATH",
                "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin",
            );

            // Set essential environment variables
            for (key, value) in user_env {
                cmd.env(key, value);
            }
            cmd.env("XDG_RUNTIME_DIR", &xdg_runtime);

            info!("Trying browser: runuser -u {} -- {} {}", user, browser, url);
            cmd.arg(browser).arg(url);

            match cmd.spawn() {
                Ok(_) => {
                    info!("Browser opened via runuser -u {} {}", user, browser);
                    return true;
                }
                Err(e) => {
                    // Only log if the browser exists but failed for another reason
                    if e.kind() != std::io::ErrorKind::NotFound {
                        warn!("Failed to launch {} via runuser: {}", browser, e);
                    }
                }
            }
        }
    } else {
        warn!("Could not find graphical user session");
    }

    // Don't start a browser as root instead; the caller shows the URL.
    false
}

/// A discovered graphical session: (username, uid, environment variables).
type GraphicalSession = (String, u32, Vec<(String, String)>);

/// Find the active graphical user, their UID, and their graphical environment.
///
/// This shells out to `loginctl` and `ps` and reads up to 100
/// `/proc/<pid>/environ` files, so it's done once per login.
fn find_graphical_session() -> Option<GraphicalSession> {
    let user = find_graphical_user()?;
    let Some(uid) = get_uid_for_user(&user) else {
        warn!("Could not get UID for user {}", user);
        return None;
    };
    let user_env = get_user_graphical_env(&user, uid);
    Some((user, uid, user_env))
}

/// Find the username of an active graphical session
fn find_graphical_user() -> Option<String> {
    let output = std::process::Command::new("loginctl")
        .args(["list-sessions", "--no-legend"])
        .output()
        .ok()?;

    let sessions = String::from_utf8_lossy(&output.stdout);
    info!("loginctl sessions: {}", sessions.trim());

    let mut candidates = Vec::new();
    for line in sessions.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let (session_id, user) = (parts[0], parts[2]);

        let mut show = std::process::Command::new("loginctl");
        show.args(["show-session", session_id]);
        for property in ["Class", "Type", "State", "Active"] {
            show.args(["-p", property]);
        }
        // The session may have ended in the meantime
        let Ok(output) = show.output() else {
            continue;
        };

        let session_info = String::from_utf8_lossy(&output.stdout).into_owned();
        info!(
            "Session {} for {}: {}",
            session_id,
            user,
            session_info.replace('\n', " ")
        );
        candidates.push((user.to_string(), session_info));
    }

    choose_user(&candidates)
}

/// Choose whose session to use, from the user and the `loginctl show-session`
/// properties of each session.
fn choose_user(sessions: &[(String, String)]) -> Option<String> {
    let is = |info: &str, property: &str| info.lines().any(|line| line == property);
    // Not the login screen or a service manager, which can belong to e.g. gdm
    let is_user_session = |info: &str| {
        info.lines()
            .find_map(|line| line.strip_prefix("Class="))
            .is_none_or(|class| class.starts_with("user"))
    };
    let mut users = sessions
        .iter()
        .filter(|(user, info)| user != "root" && is_user_session(info));

    let graphical = users.clone().find(|(_, info)| {
        (is(info, "Type=x11") || is(info, "Type=wayland"))
            && (is(info, "Active=yes") || is(info, "State=active"))
    });
    if let Some((user, _)) = graphical {
        info!("Found active graphical session for user: {}", user);
        return Some(user.clone());
    }

    // Fallback: any non-root user with a session
    let (user, _) = users.next()?;
    warn!("Using fallback non-graphical user: {}", user);
    Some(user.clone())
}

/// Get graphical environment variables from a user's processes
fn get_user_graphical_env(_username: &str, uid: u32) -> Vec<(String, String)> {
    let mut env_vars = Vec::new();
    let needed_vars = [
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XDG_CURRENT_DESKTOP",
        "DBUS_SESSION_BUS_ADDRESS",
        "XAUTHORITY",
        "GDK_BACKEND",
        "QT_QPA_PLATFORM",
    ];

    // Get list of PIDs for this user using ps command (more reliable)
    let ps_output = match std::process::Command::new("ps")
        .args(["-u", &uid.to_string(), "-o", "pid="])
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            warn!("Failed to run ps: {}", e);
            return get_fallback_env(uid);
        }
    };

    let ps_stdout = String::from_utf8_lossy(&ps_output.stdout);
    let pids: Vec<&str> = ps_stdout.split_whitespace().collect();

    info!("Checking {} processes for user {}", pids.len(), uid);

    for pid_str in pids.iter().take(100) {
        // Limit to first 100 processes
        let environ_path = format!("/proc/{}/environ", pid_str.trim());

        // Read environment file
        let environ = match std::fs::read(&environ_path) {
            Ok(e) => e,
            Err(_) => continue,
        };

        for var in environ.split(|&b| b == 0) {
            if let Ok(s) = std::str::from_utf8(var) {
                if let Some((key, value)) = s.split_once('=') {
                    if needed_vars.contains(&key) && !env_vars.iter().any(|(k, _)| k == key) {
                        info!("Found {}={} from PID {}", key, value, pid_str);
                        env_vars.push((key.to_string(), value.to_string()));
                    }
                }
            }
        }

        // If we have DISPLAY or WAYLAND_DISPLAY, we have enough
        if env_vars
            .iter()
            .any(|(k, _)| k == "DISPLAY" || k == "WAYLAND_DISPLAY")
        {
            info!("Found display env, stopping search");
            break;
        }
    }

    // If we didn't find display env, use fallback
    if !env_vars
        .iter()
        .any(|(k, _)| k == "DISPLAY" || k == "WAYLAND_DISPLAY")
    {
        warn!("No display env found in processes, using fallback");
        return get_fallback_env(uid);
    }

    env_vars
}

/// Get fallback environment variables based on common defaults
fn get_fallback_env(uid: u32) -> Vec<(String, String)> {
    let mut env_vars = Vec::new();
    let xdg_runtime = format!("/run/user/{}", uid);

    // Check if Wayland socket exists
    let wayland_socket = format!("{}/wayland-0", xdg_runtime);
    if std::path::Path::new(&wayland_socket).exists() {
        info!("Wayland socket found at {}", wayland_socket);
        env_vars.push(("WAYLAND_DISPLAY".to_string(), "wayland-0".to_string()));
        env_vars.push(("XDG_RUNTIME_DIR".to_string(), xdg_runtime.clone()));
        // Also set DISPLAY for XWayland apps
        env_vars.push(("DISPLAY".to_string(), ":1".to_string()));

        // Try to detect the desktop environment from common indicators
        let kde_indicators = [
            format!("{}/kwin_wayland", xdg_runtime),
            format!("{}/kwallet5.socket", xdg_runtime),
            format!("{}/kwalletd5.socket", xdg_runtime),
        ];
        let gnome_indicators = [format!("{}/gnome-shell", xdg_runtime)];

        let is_kde = kde_indicators
            .iter()
            .any(|p| std::path::Path::new(p).exists())
            || std::fs::read_dir(&xdg_runtime)
                .map(|d| {
                    d.into_iter().any(|e| {
                        let name = e
                            .ok()
                            .map(|e| e.file_name().to_string_lossy().to_lowercase())
                            .unwrap_or_default();
                        name.contains("plasma") || name.contains("kwin") || name.starts_with("ksm")
                    })
                })
                .unwrap_or(false);

        let is_gnome = gnome_indicators
            .iter()
            .any(|p| std::path::Path::new(p).exists());

        if is_kde {
            info!("Detected KDE Plasma session");
            env_vars.push(("XDG_CURRENT_DESKTOP".to_string(), "KDE".to_string()));
            env_vars.push(("XDG_SESSION_DESKTOP".to_string(), "KDE".to_string()));
            env_vars.push(("KDE_SESSION_VERSION".to_string(), "5".to_string()));
        } else if is_gnome {
            info!("Detected GNOME session");
            env_vars.push(("XDG_CURRENT_DESKTOP".to_string(), "GNOME".to_string()));
        } else {
            // Default to generic - but still set XDG_CURRENT_DESKTOP for xdg-open to work
            info!("Could not detect specific DE, using generic wayland settings");
            env_vars.push(("XDG_CURRENT_DESKTOP".to_string(), "X-Generic".to_string()));
        }

        // Set DBUS session address
        let dbus_socket = format!("{}/bus", xdg_runtime);
        if std::path::Path::new(&dbus_socket).exists() {
            env_vars.push((
                "DBUS_SESSION_BUS_ADDRESS".to_string(),
                format!("unix:path={}", dbus_socket),
            ));
        }
    } else {
        // Assume X11
        info!("No Wayland socket, assuming X11 with DISPLAY=:0");
        env_vars.push(("DISPLAY".to_string(), ":0".to_string()));
        env_vars.push(("XDG_RUNTIME_DIR".to_string(), xdg_runtime));
    }

    env_vars
}

/// Get the UID for a username
fn get_uid_for_user(username: &str) -> Option<u32> {
    let output = std::process::Command::new("id")
        .args(["-u", username])
        .output()
        .ok()?;

    String::from_utf8_lossy(&output.stdout).trim().parse().ok()
}

/// Show a desktop notification to the logged-in user, in the background.
fn show_notification(session: Option<&GraphicalSession>, summary: &str, body: &str) {
    let Some((user, uid, user_env)) = session else {
        debug!("No user session to show a notification in");
        return;
    };
    let mut command = notification_command(user, *uid, user_env, summary, body);

    std::thread::spawn(move || match command.output() {
        Ok(output) if output.status.success() => {}
        Ok(output) => warn!(
            "Failed to show notification: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ),
        Err(e) => warn!("Failed to show notification: {}", e),
    });
}

/// The command that sends a notification from the user's session.
///
/// The service runs as root, which has no session bus, and the user's bus only
/// accepts the user. busctl is part of systemd, like the tools that open the
/// browser.
fn notification_command(
    user: &str,
    uid: u32,
    user_env: &[(String, String)],
    summary: &str,
    body: &str,
) -> std::process::Command {
    let mut cmd = std::process::Command::new("runuser");
    cmd.args(["-u", user, "--", "busctl", "--user", "--quiet"]);
    cmd.args([
        // The texts below may start with a dash
        "--",
        "call",
        "org.freedesktop.Notifications",
        "/org/freedesktop/Notifications",
        "org.freedesktop.Notifications",
        "Notify",
        // app name, replaces id, icon, summary, body, actions, hints, timeout
        "susssasa{sv}i",
        "OpenVPN SSO",
        "0",
        "",
        summary,
        body,
        "0",
        "0",
        "5000",
    ]);
    cmd.env("XDG_RUNTIME_DIR", format!("/run/user/{}", uid));
    // Unset means XDG_RUNTIME_DIR/bus; never use the service's own
    cmd.env_remove("DBUS_SESSION_BUS_ADDRESS");
    for (key, value) in user_env {
        if key == "DBUS_SESSION_BUS_ADDRESS" {
            cmd.env(key, value);
        }
    }
    cmd
}

/// Escape text for inclusion in HTML. The error text comes from the
/// callback's query string, i.e. from whoever opened the URL.
fn html_escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(c),
        }
    }
    escaped
}

/// HTML page for auth errors
fn error_page(message: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html>
<head>
    <title>Authentication Failed</title>
    <style>
        body {{
            font-family: system-ui, -apple-system, sans-serif;
            display: flex;
            justify-content: center;
            align-items: center;
            height: 100vh;
            margin: 0;
            background: linear-gradient(135deg, #ef4444 0%, #dc2626 100%);
        }}
        .container {{
            text-align: center;
            background: white;
            padding: 3rem;
            border-radius: 1rem;
            box-shadow: 0 10px 40px rgba(0,0,0,0.2);
        }}
        .error-icon {{
            font-size: 4rem;
            color: #ef4444;
        }}
        h1 {{ color: #1f2937; margin: 1rem 0 0.5rem; }}
        p {{ color: #6b7280; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="error-icon">✗</div>
        <h1>Authentication Failed</h1>
        <p>{}</p>
    </div>
</body>
</html>"#,
        html_escape(message)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_page_escapes_the_message() {
        let page = error_page("<script>alert('x')</script> & \"more\"");
        assert!(!page.contains("<script>"));
        assert!(
            page.contains("&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt; &amp; &quot;more&quot;")
        );
    }

    #[tokio::test]
    async fn abort_on_drop_releases_the_listening_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let guard = AbortOnDrop(tokio::spawn(async move {
            loop {
                let _ = listener.accept().await;
            }
        }));

        drop(guard);
        // Let the runtime cancel the task, which drops the listener.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        TcpListener::bind(addr)
            .await
            .expect("port should be free again after the guard was dropped");
    }

    #[tokio::test]
    async fn bind_callback_port_waits_for_a_stopped_login_to_release_it() {
        let listener = bind_callback_port(0).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            drop(listener);
        });

        let listener = bind_callback_port(port).await.expect("released in time");
        let error = bind_callback_port(port).await.unwrap_err().to_string();
        assert!(error.contains(&port.to_string()), "{error}");
        drop(listener);
    }

    #[tokio::test]
    async fn callback_without_a_result_keeps_the_login_waiting() {
        let (tx, mut rx) = oneshot::channel();
        let state = Arc::new(SsoCallbackState {
            result_tx: Arc::new(tokio::sync::Mutex::new(Some(tx))),
        });
        let params = |code: Option<&str>| SsoCallbackParams {
            code: code.map(str::to_string),
            state: Some("s".to_string()),
            error: None,
            error_description: None,
        };

        handle_sso_callback(State(state.clone()), Query(params(None))).await;
        assert!(rx.try_recv().is_err());

        handle_sso_callback(State(state), Query(params(Some("c")))).await;
        assert_eq!(
            rx.try_recv().unwrap().unwrap(),
            ("c".to_string(), "s".to_string())
        );
    }

    #[test]
    fn notifications_are_sent_from_the_users_session() {
        let user_env = [
            ("DISPLAY".to_string(), ":0".to_string()),
            (
                "DBUS_SESSION_BUS_ADDRESS".to_string(),
                "unix:path=/tmp/bus".to_string(),
            ),
        ];
        let command = notification_command("alice", 1000, &user_env, "Summary", "-body");

        let args: Vec<_> = command.get_args().map(|a| a.to_str().unwrap()).collect();
        assert_eq!(args[..5], ["-u", "alice", "--", "busctl", "--user"]);
        // The texts are arguments of the message, never options of busctl
        let options_end = args.iter().rposition(|a| *a == "--").unwrap();
        assert_eq!(args[options_end + 1], "call");
        assert!(args[options_end..].ends_with(&["Summary", "-body", "0", "0", "5000"]));
        let env: Vec<_> = command
            .get_envs()
            .map(|(k, v)| (k.to_str().unwrap(), v.and_then(|v| v.to_str())))
            .collect();
        assert_eq!(
            env,
            [
                ("DBUS_SESSION_BUS_ADDRESS", Some("unix:path=/tmp/bus")),
                ("XDG_RUNTIME_DIR", Some("/run/user/1000")),
            ]
        );
    }

    #[tokio::test]
    async fn busy_callback_port_still_opens_the_browser() {
        let other_program = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = other_program.local_addr().unwrap().port();
        let (opened_tx, opened_rx) = std::sync::mpsc::channel();
        let notified = std::sync::Mutex::new(Vec::new());

        run_login(
            "https://vpn.example.com/login",
            "https://vpn.example.com",
            port,
            move |url| opened_tx.send(url.to_string()).is_ok(),
            |_, body| notified.lock().unwrap().push(body.to_string()),
        )
        .await
        .expect("the server may complete the login itself");

        assert_eq!(opened_rx.recv().unwrap(), "https://vpn.example.com/login");
        let notified = notified.into_inner().unwrap();
        assert_eq!(notified.len(), 1);
        assert!(notified[0].contains(&format!("port {}", port)));
    }

    #[tokio::test]
    async fn callback_with_non_ascii_code_is_passed_on() {
        // The log line is only built when debug logging is on
        let _logging = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::DEBUG)
                .with_test_writer()
                .finish(),
        );
        let (tx, rx) = oneshot::channel();
        let state = Arc::new(SsoCallbackState {
            result_tx: Arc::new(tokio::sync::Mutex::new(Some(tx))),
        });
        let code = "aaaaaaaaa\u{e9}";
        let params = SsoCallbackParams {
            code: Some(code.to_string()),
            state: Some("state".to_string()),
            error: None,
            error_description: None,
        };

        handle_sso_callback(State(state), Query(params)).await;

        assert_eq!(
            rx.await.unwrap().unwrap(),
            (code.to_string(), "state".to_string())
        );
    }

    #[test]
    fn login_screen_and_inactive_users_are_not_chosen() {
        let session = |user: &str, class: &str, kind: &str, state: &str| {
            (
                user.to_string(),
                format!("Type={}\nClass={}\nState={}\n", kind, class, state),
            )
        };
        let greeter = session("gdm", "greeter", "wayland", "active");
        let manager = session("gdm", "manager", "unspecified", "active");
        let away = session("alice", "user", "wayland", "online");
        let active = session("bob", "user", "wayland", "active");

        assert_eq!(choose_user(&[greeter.clone(), manager.clone()]), None);
        assert_eq!(
            choose_user(&[greeter.clone(), manager, away.clone(), active]).as_deref(),
            Some("bob")
        );
        assert_eq!(choose_user(&[greeter, away]).as_deref(), Some("alice"));
    }
}
