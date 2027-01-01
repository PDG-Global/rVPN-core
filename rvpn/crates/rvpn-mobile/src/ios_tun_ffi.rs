// Copyright (C) 2024-2026 PDG Global Limited (Hong Kong)
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// This file is part of rVPN.
//
// rVPN is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// rVPN is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with rVPN.  If not, see <https://www.gnu.org/licenses/>.

// iOS Direct TUN FFI - FFI bridge for IosTunClient
//
// This module provides FFI exports for the IosTunClient, allowing Swift
// to use Direct TUN mode without the legacy TunBridge/packet_processor.

use std::ffi::{c_char, c_int, CStr, CString};
use std::sync::Arc;
use std::sync::Mutex;

use tracing::{error, info, warn};

use crate::ffi::TunConfig;
use crate::ios_tun::IosTunClient;
use base64::Engine;
use rvpn_core::crypto::IdentityKey;

#[cfg(feature = "dns")]
use crate::dns_server::DnsServer;
#[cfg(feature = "dns")]
use crate::doh_client::DohClient;
#[cfg(feature = "dns")]
use crate::flow_connector::FlowConnectorConfig;
#[cfg(feature = "dns")]
use rvpn_split_tunnel::{DnsResolver, SplitTunnel, SplitTunnelConfig};

// Global singleton for the TUN client (iOS only runs one VPN at a time)
static TUN_CLIENT: Mutex<Option<Arc<IosTunClient>>> = Mutex::new(None);

// Tokio runtime that drives the TUN client's tasks.
//
// Owned here (NOT inside `IosTunClient`) because `Runtime::drop` calls
// `BlockingPool::shutdown` synchronously, which panics if invoked from
// within an async context. Holding the runtime in this static guarantees
// it is only ever dropped from `rvpn_tun_destroy` — which is called by
// Swift's stop thread, i.e. off any tokio worker.
static TUN_RUNTIME: Mutex<Option<tokio::runtime::Runtime>> = Mutex::new(None);

// Global last error message
static LAST_ERROR: Mutex<Option<String>> = Mutex::new(None);

// Atomic flag to prevent duplicate client creation during iOS double-startTunnel race
static TUN_CLIENT_CREATING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

// Global DNS proxy task handle (used by macOS Direct TUN, which intercepts DNS
// at the packet layer and forwards to this local proxy; iOS passes
// enable_dns_proxy=false and uses the separate NEDNSProxyProvider extension).
// Aborted on rvpn_tun_stop.
#[cfg(feature = "dns")]
static DNS_PROXY_HANDLE: Mutex<Option<tokio::task::JoinHandle<()>>> = Mutex::new(None);

/// Parse the configured custom resolver list: IPv4 literals only
/// (anything else drops with a warning), private/LAN, loopback,
/// link-local, multicast, unspecified or reserved entries REFUSED (#67
/// ruling — they would have to leave via the physical interface, which
/// the kill switch forbids), deduped and capped at 4 (desktop's cap).
#[cfg(feature = "dns")]
fn parse_custom_resolvers(list: &[String]) -> Vec<std::net::Ipv4Addr> {
    let mut resolvers: Vec<std::net::Ipv4Addr> = Vec::new();
    for raw in list {
        match raw.trim().parse::<std::net::Ipv4Addr>() {
            Ok(v4) => {
                if let Some(why) = crate::tunnel_dns::custom_dns_entry_error_v4(&v4) {
                    warn!(
                        "[IOS_TUN_FFI] custom dns_servers entry {raw} refused: {why}; \
                         custom resolvers must be public IPv4 addresses"
                    );
                } else if !resolvers.contains(&v4) {
                    resolvers.push(v4);
                }
            }
            Err(_) => {
                warn!("[IOS_TUN_FFI] custom dns_servers entry {raw:?} is not an IPv4 literal; ignoring it")
            }
        }
        if resolvers.len() >= 4 {
            break;
        }
    }
    resolvers
}

/// Whether custom dns_mode fell back to the server leg: the mode is
/// custom but the list parses to nothing usable. Computed on read
///like Android's dns_custom_fell_back — never a static flag
/// that could be set late, cleared early, or survive a reconnect.
#[cfg(feature = "dns")]
fn custom_dns_fell_back(mode: &str, list: &[String]) -> bool {
    dns_plan_is_custom(mode) && parse_custom_resolvers(list).is_empty()
}

/// The one place the resolved mode string is compared: the
/// builder and the fell-back read MUST agree on it. dns_mode() already
/// lowercased and validated the value.
#[cfg(feature = "dns")]
fn dns_plan_is_custom(mode: &str) -> bool {
    mode == "custom"
}

/// The resolved DNS plan for a session: every leg and wiring
/// decision rides on this — never on the raw mode string. A custom
/// profile that falls back (empty list, all entries refused, client
/// build error) has NO custom client, so its /dns legs start; an
/// active custom client suppresses them. The call site only
/// reads the fields, so the whole decision is testable.
#[cfg(feature = "dns")]
struct DnsPlan {
    custom_client: Option<Arc<crate::tunnel_dns::TunnelDnsClient>>,
    start_default_leg: bool,
    start_extra_legs: bool,
}

/// Resolve the DNS plan from the profile: custom mode with usable
/// resolvers builds the client and starts no legs; any fall-back path
/// leaves the client None and the legs start.
#[cfg(feature = "dns")]
fn resolve_dns_plan(
    mode: &str,
    list: &[String],
    tun_ip: Arc<std::sync::Mutex<Option<std::net::Ipv4Addr>>>,
    demux: Arc<crate::tunnel_dns::DnsDemux>,
    uplink: crate::tunnel_dns::Uplink,
) -> DnsPlan {
    let custom_client = if dns_plan_is_custom(mode) {
        let resolvers = parse_custom_resolvers(list);
        if resolvers.is_empty() {
            warn!("[IOS_TUN_FFI] dns_mode = custom but no usable dns_servers entries; using the server-advertised resolvers");
            None
        } else {
            match crate::tunnel_dns::TunnelDnsClient::new(resolvers.clone(), tun_ip, demux, uplink)
            {
                Ok(custom) => {
                    info!("[IOS_TUN_FFI] DNS proxy: custom mode, user resolvers {resolvers:?}");
                    Some(Arc::new(custom))
                }
                Err(e) => {
                    // Unreachable when the entry filter above ran; treat
                    // like an unusable list rather than break DNS (the
                    // fell-back read then says 1 only when the list is
                    // empty, so a refused non-empty list is logged here
                    // as the closest truth).
                    error!("[IOS_TUN_FFI] custom resolver list refused by the client: {e}; using the server-advertised resolvers");
                    None
                }
            }
        }
    } else {
        None
    };
    let legs = custom_client.is_none();
    DnsPlan {
        custom_client,
        start_default_leg: legs,
        start_extra_legs: legs,
    }
}

/// The custom-mode per-exit uplink hook: given a routed name's
/// exit, lazily start its session and hand back an uplink bound to it.
#[cfg(feature = "dns")]
type ExitUplinkHook = Arc<dyn Fn(&str) -> Option<crate::tunnel_dns::Uplink> + Send + Sync>;

/// 1 when the running tunnel asked for custom DNS but fell back to the
/// server-advertised resolvers; 0 otherwise. Read after connect — the
/// answer derives from the profile's config, so it is correct the
/// moment the client exists.
#[cfg(feature = "dns")]
#[no_mangle]
pub extern "C" fn rvpn_tun_dns_custom_fell_back() -> c_int {
    match TUN_CLIENT.lock().unwrap().as_ref() {
        Some(client) => {
            custom_dns_fell_back(&client.dns_mode(), client.config_dns_servers()) as c_int
        }
        None => 0,
    }
}

/// Update the physical network's DNS servers while the tunnel is
/// running (option B, #79): the app calls this from its path/network
/// monitor when the interface or DHCP DNS changes (Wi-Fi to cellular
/// handover). `servers_json` is a JSON array of IP literals with
/// optional port (same shape as the config's physicalDnsServers).
/// Returns 0 on success (including "no DNS proxy running" — the next
/// start takes the config value), -1 on a malformed argument.
///
/// # Safety
///
/// `servers_json` must be a valid NUL-terminated C string, or null.
#[no_mangle]
pub unsafe extern "C" fn rvpn_tun_update_physical_dns(servers_json: *const c_char) -> c_int {
    if servers_json.is_null() {
        set_last_error("servers_json is null");
        return -1;
    }
    let json_str = unsafe {
        match std::ffi::CStr::from_ptr(servers_json).to_str() {
            Ok(s) => s,
            Err(_) => {
                set_last_error("servers_json is not valid UTF-8");
                return -1;
            }
        }
    };
    let raw: Vec<String> = match serde_json::from_str(json_str) {
        Ok(v) => v,
        Err(e) => {
            set_last_error(&format!("servers_json is not a string array: {e}"));
            return -1;
        }
    };
    crate::dns_server::update_physical_dns_runtime(
        crate::dns_server::DnsServer::parse_physical_dns_servers(&raw),
    );
    0
}

/// Mark the physical DNS list stale (iOS only): after a
/// path change with no re-discovery API, bypass lookups ride the
/// tunnel until the next rvpn_tun_update_physical_dns. Always returns
/// 0 (no running server is a no-op; the next start takes the config).
#[no_mangle]
pub extern "C" fn rvpn_tun_mark_physical_dns_stale() -> c_int {
    crate::dns_server::mark_physical_dns_stale_runtime();
    0
}

// ============================================================================
// Core Runtime Functions
// ============================================================================

/// Initialize the R-VPN runtime
/// - Returns: 0 on success, -1 on error
#[no_mangle]
pub extern "C" fn rvpn_initialize() -> c_int {
    init_tracing();
    info!("[IOS_TUN_FFI] rvpn_initialize() called - R-VPN runtime initialized");
    SUCCESS
}

/// Initialize tracing subscriber (idempotent)
fn init_tracing() {
    use tracing_subscriber::prelude::*;

    if TRACING_INITIALIZED
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        )
        .is_err()
    {
        return; // Already initialized
    }

    // Simple max-level filter — no EnvFilter/regex dependency.
    // Defaults to ERROR (safe for iOS jetsam-constrained extension); macOS sets
    // RVPN_LOG_LEVEL=info from Swift before rvpn_initialize() for diagnostics.
    let filter = match std::env::var("RVPN_LOG_LEVEL").as_deref() {
        Ok("trace") => tracing_subscriber::filter::LevelFilter::TRACE,
        Ok("debug") => tracing_subscriber::filter::LevelFilter::DEBUG,
        Ok("info") => tracing_subscriber::filter::LevelFilter::INFO,
        Ok("warn") => tracing_subscriber::filter::LevelFilter::WARN,
        _ => tracing_subscriber::filter::LevelFilter::ERROR,
    };

    tracing_subscriber::registry()
        .with(OsLogLayer)
        .with(filter)
        .init();
}

/// Set the last error message
pub fn set_last_error(msg: &str) {
    let mut guard = LAST_ERROR.lock().unwrap();
    *guard = Some(msg.to_string());
}

/// Clear at the start of every connection attempt so a read after a
/// failed attempt provably returns THAT attempt's error, never a
/// previous one's leftover (a stale mismatch must never re-stage the
/// identity dialog with old pins).
fn clear_last_error() {
    let mut guard = LAST_ERROR.lock().unwrap();
    *guard = None;
}

/// Get the last error message
/// - Returns: Error message C string, or nil if no error
///   Caller must free with rvpn_free_string()
#[no_mangle]
pub extern "C" fn rvpn_last_error() -> *mut c_char {
    let guard = LAST_ERROR.lock().unwrap();
    match guard.as_ref() {
        Some(msg) if !msg.is_empty() => match CString::new(msg.as_str()) {
            Ok(c_str) => c_str.into_raw(),
            Err(_) => std::ptr::null_mut(),
        },
        _ => std::ptr::null_mut(),
    }
}

/// Free string allocated by Rust
///
/// # Safety
/// `_string` must be a pointer previously returned by this library and must not
/// be used after this call.
#[no_mangle]
pub unsafe extern "C" fn rvpn_free_string(_string: *mut c_char) {
    if _string.is_null() {
        return;
    }
    let _ = CString::from_raw(_string);
}

/// Notify Rust of network connectivity change
/// - Parameter hasInternet: 1 if internet available, 0 otherwise
/// - Returns: 0 on success
#[no_mangle]
pub extern "C" fn rvpn_network_changed(has_internet: c_int) -> c_int {
    info!(
        "[IOS_TUN_FFI] rvpn_network_changed(has_internet={}) called",
        has_internet
    );

    // Trigger a gentle reconnect when internet is available. This breaks the
    // current WebSocket connection immediately (bypassing the 15s read timeout)
    // and lets the reconnect loop establish a fresh connection on the new
    // interface. A 5-second cooldown in request_reconnect() prevents storms.
    //
    // We only reconnect when has_internet == 1 because:
    // - If we lost internet, the connection will naturally timeout or fail;
    //   forcing reconnect while offline just wastes battery.
    // - When we regain internet (or switch interface), we want to use the
    //   new path immediately.
    // A network move makes the physical DNS list stale — on the new
    // network the same private address can be a different host.
    // iOS has no API to re-discover the physical DNS while the tunnel
    // is up, so per stale-list mode the list is marked STALE: bypass
    // lookups ride the tunnel (the user's custom resolvers) until the
    // app reports fresh servers via rvpn_tun_update_physical_dns.
    // macOS can re-discover (SCDynamicStore), so it fails closed until
    // the path monitor's update lands.
    #[cfg(feature = "ios-direct-tun")]
    crate::dns_server::mark_physical_dns_stale_runtime();
    #[cfg(feature = "macos-direct-tun")]
    crate::dns_server::clear_physical_dns_runtime();
    if has_internet == 1 {
        if let Some(client) = TUN_CLIENT.lock().unwrap().as_ref() {
            client.request_reconnect();
        }
    }

    SUCCESS
}

/// Check if the TUN client has an active WebSocket connection.
///
/// This is a non-destructive check — it does NOT modify state or trigger reconnects.
/// It returns 1 if the client exists and is in Connected state, 0 otherwise.
///
/// # Returns
/// 1 = connected, 0 = not connected or not initialized
#[no_mangle]
pub extern "C" fn rvpn_tun_check_connectivity() -> c_int {
    let client = match TUN_CLIENT.lock().unwrap().as_ref() {
        Some(c) => c.clone(),
        None => return 0,
    };

    match client.get_state() {
        crate::ios_tun::TunClientState::Connected => 1,
        _ => 0,
    }
}

// Static for tracking if tracing is initialized
static TRACING_INITIALIZED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

// ============================================================================
// OSLog Bridge - Route Rust tracing logs to iOS unified logging
// ============================================================================

/// Log level enum matching tracing levels
#[repr(C)]
#[derive(Clone, Copy)]
pub enum LogLevel {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
}

/// C callback type for log forwarding: fn(level, message)
pub type LogCallback = unsafe extern "C" fn(level: LogLevel, msg: *const c_char);

static LOG_CALLBACK: std::sync::Mutex<Option<LogCallback>> = std::sync::Mutex::new(None);

/// Set a callback to receive Rust log messages for forwarding to os_log
///
/// # Safety
/// The callback must be valid and thread-safe. It will be called from multiple threads.
#[no_mangle]
pub unsafe extern "C" fn rvpn_set_log_callback(callback: Option<LogCallback>) {
    let mut guard = LOG_CALLBACK.lock().unwrap();
    *guard = callback;
}

/// Write a log line to the file specified by RVPN_LOG_FILE env var (if set).
/// This bypasses macOS unified logging redaction so we can debug the tunnel.
///
/// The file is capped at LOG_FILE_MAX_BYTES: once past the cap it is rotated
/// to `<path>.old` (overwriting the previous rotation) and started fresh, so
/// the on-disk footprint is bounded at 2× the cap. Without this the macOS
/// extension's info-level logging grew the file past 190 MB in a few days.
fn write_log_to_file(level: &str, message: &str) {
    const LOG_FILE_MAX_BYTES: u64 = 8 * 1024 * 1024;
    // Bytes written so far, seeded from the on-disk size on first write.
    static LOG_BYTES: Mutex<Option<u64>> = Mutex::new(None);

    if let Ok(path) = std::env::var("RVPN_LOG_FILE") {
        use std::fs::OpenOptions;
        use std::io::Write;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let ts = format!("{:?}", now);
        let line = format!("[{} {}] {}\n", ts, level, message);

        let mut bytes_guard = LOG_BYTES.lock().unwrap();
        let mut written = match *bytes_guard {
            Some(n) => n,
            None => std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0),
        };
        if written >= LOG_FILE_MAX_BYTES {
            let _ = std::fs::rename(&path, format!("{}.old", path));
            written = 0;
        }
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) {
            let _ = file.write_all(line.as_bytes());
        }
        *bytes_guard = Some(written + line.len() as u64);
    }
}

/// Custom tracing layer that forwards log messages to the Swift callback
struct OsLogLayer;

impl<S> tracing_subscriber::Layer<S> for OsLogLayer
where
    S: tracing::Subscriber,
{
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let guard = LOG_CALLBACK.lock().unwrap();
        let cb = *guard;
        let Some(cb) = cb else { return };

        let level = match *event.metadata().level() {
            tracing::Level::TRACE => LogLevel::Trace,
            tracing::Level::DEBUG => LogLevel::Debug,
            tracing::Level::INFO => LogLevel::Info,
            tracing::Level::WARN => LogLevel::Warn,
            tracing::Level::ERROR => LogLevel::Error,
        };
        let level_str = event.metadata().level().as_str();

        // Format the message
        let mut visitor = LogVisitor(String::new());
        event.record(&mut visitor);

        // Write to file for debugging (bypasses macOS log redaction)
        write_log_to_file(level_str, &visitor.0);

        if let Ok(c_msg) = CString::new(visitor.0) {
            unsafe { cb(level, c_msg.as_ptr()) };
        }
    }
}

struct LogVisitor(String);

impl tracing::field::Visit for LogVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{:?}", value).trim_matches('"').to_string();
        } else {
            if !self.0.is_empty() {
                self.0.push(' ');
            }
            self.0.push_str(&format!("{}={:?}", field.name(), value));
        }
    }
}

// Note: tracing-subscriber's fmt::Visit also records other types; we only need Debug

// ============================================================================
// Legacy VPN Start/Stop (delegates to Direct TUN)
// ============================================================================

/// Mobile config from Swift JSON (legacy format)
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct MobileConfig {
    server_address: String,
    identity_key_path: String,
    prekey_bundle_path: String,
    #[serde(default)]
    server_fingerprint: Option<String>,
    #[serde(default)]
    trust_on_first_use: Option<bool>,
    #[serde(default)]
    dns_servers: Vec<String>,
    #[serde(default)]
    dns_mode: Option<String>,
    /// The physical network's own DNS servers (option B, #79), read by
    /// the app from the interface/DHCP (Android: the underlying
    /// network's link properties, never the VPN network's).
    #[serde(default)]
    physical_dns_servers: Vec<String>,
    #[serde(default)]
    socks5_listen: Option<String>,
    #[serde(default)]
    enable_dns_proxy: Option<bool>,
    #[serde(default = "default_dns_bind_addr")]
    dns_bind_addr: String,
    #[serde(default)]
    bypass_domains: Vec<String>,
    #[serde(default)]
    tunnel_domains: Vec<String>,
    #[serde(default)]
    split_tunnel_enabled: Option<bool>,
    #[serde(default)]
    builtin_bypass_countries: Vec<String>,
    #[serde(default)]
    block_ads: Option<bool>,
    #[serde(default)]
    country_ips_file: Option<String>,
}

fn default_dns_bind_addr() -> String {
    "127.0.0.1:53".to_string()
}

/// MobileConfig → TunConfig for the legacy rvpn_start shim.
///
/// The legacy MobileConfig had a single `server_fingerprint` slot that
/// this shim used to fill `TunConfig.tls_fingerprint` (the stealth
/// ClientHello selector). That silently parsed a TOFU pin as a browser
/// name — the pin was dropped and enforcement never happened. Route it
/// into `server_identity_pin` instead. Stealth mimicry stays at Chrome
/// by default; expose it via `stealth_fingerprint` in a future
/// MobileConfig field if a caller ever needs to change it here.
fn tun_config_from_mobile(mobile_config: MobileConfig) -> TunConfig {
    TunConfig {
        server_address: mobile_config.server_address,
        identity_key_path: mobile_config.identity_key_path,
        prekey_bundle_path: mobile_config.prekey_bundle_path,
        dns_servers: mobile_config.dns_servers,
        dns_mode: mobile_config.dns_mode,
        physical_dns_servers: mobile_config.physical_dns_servers,
        bypass_networks: vec![],
        mtu: 1420,
        split_tunnel_enabled: mobile_config.split_tunnel_enabled.unwrap_or(false),
        builtin_bypass_countries: mobile_config.builtin_bypass_countries,
        bypass_domains: mobile_config.bypass_domains,
        tunnel_domains: mobile_config.tunnel_domains,
        block_ads: mobile_config.block_ads.unwrap_or(false),
        dns_bind_addr: mobile_config.dns_bind_addr,
        enable_dns_proxy: mobile_config.enable_dns_proxy.unwrap_or(false),
        stealth_fingerprint: None,
        server_identity_pin: mobile_config.server_fingerprint,
        signed_x25519_seen: false,
        trust_on_first_use: mobile_config.trust_on_first_use.unwrap_or(true),
        country_ips_file: mobile_config.country_ips_file,
        // Legacy MobileConfig predates multi-server routing.
        extra_servers: vec![],
        routing: std::collections::HashMap::new(),
    }
}

/// Start VPN using Direct TUN mode
///
/// This is a legacy entry point that delegates to rvpn_tun_* functions.
/// It accepts the same JSON config format as the original implementation.
///
/// # Arguments
/// * `config_json` - JSON configuration string
///
/// # Returns
/// 0 on success, -1 on error
///
/// # Safety
/// The `config_json` pointer must be a valid null-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn rvpn_start(config_json: *const c_char) -> c_int {
    clear_last_error();
    info!("[IOS_TUN_FFI] rvpn_start() called");

    if config_json.is_null() {
        set_last_error("config_json is null");
        return ERROR_NULL_POINTER;
    }

    let json_str = match CStr::from_ptr(config_json).to_str() {
        Ok(s) => s,
        Err(_) => {
            set_last_error("Invalid config JSON encoding");
            return ERROR_INVALID_CONFIG;
        }
    };

    // Parse mobile config
    let mobile_config: MobileConfig = match serde_json::from_str(json_str) {
        Ok(c) => c,
        Err(e) => {
            set_last_error(&format!("Failed to parse config JSON: {}", e));
            return ERROR_INVALID_CONFIG;
        }
    };

    // Validate required fields
    if mobile_config.server_address.is_empty() {
        set_last_error("server_address is required");
        return ERROR_INVALID_CONFIG;
    }
    if mobile_config.identity_key_path.is_empty() {
        set_last_error("identity_key_path is required");
        return ERROR_INVALID_CONFIG;
    }
    if mobile_config.prekey_bundle_path.is_empty() {
        set_last_error("prekey_bundle_path is required");
        return ERROR_INVALID_CONFIG;
    }

    // Build TunConfig for rvpn_tun_create (extracted so the
    // dns_mode/dns_servers pass-through is testable — c3).
    let tun_config = tun_config_from_mobile(mobile_config);

    // Serialize to JSON
    let tun_json = match serde_json::to_string(&tun_config) {
        Ok(j) => j,
        Err(e) => {
            set_last_error(&format!("Failed to serialize TunConfig: {}", e));
            return ERROR_INVALID_CONFIG;
        }
    };

    // Call rvpn_tun_create
    let tun_cstring = match CString::new(tun_json) {
        Ok(s) => s,
        Err(_) => {
            set_last_error("Failed to create C string from config");
            return ERROR_INVALID_CONFIG;
        }
    };
    let create_result = rvpn_tun_create(tun_cstring.as_ptr());
    if create_result != 0 {
        set_last_error("Failed to create TUN client");
        return ERROR_INVALID_CONFIG;
    }

    // Note: state callback will be set by Swift via rvpn_tun_set_state_callback

    // Call rvpn_tun_start
    let start_result = rvpn_tun_start();
    if start_result != 0 {
        set_last_error("Failed to start TUN client");
        return ERROR_INVALID_CONFIG;
    }

    info!("[IOS_TUN_FFI] rvpn_start() - delegated to Direct TUN successfully");
    SUCCESS
}

/// Stop VPN (delegates to rvpn_tun_stop)
#[no_mangle]
pub extern "C" fn rvpn_stop() -> c_int {
    info!("[IOS_TUN_FFI] rvpn_stop() called");
    rvpn_tun_stop();
    rvpn_tun_destroy();
    info!("[IOS_TUN_FFI] rvpn_stop() - TUN client stopped");
    SUCCESS
}

/// Error codes
const SUCCESS: c_int = 0;
const ERROR_NULL_POINTER: c_int = -1;
const ERROR_NOT_INITIALIZED: c_int = -1;
#[allow(dead_code)]
const ERROR_ALREADY_RUNNING: c_int = -1;
const ERROR_INVALID_CONFIG: c_int = -1;
const ERROR_QUEUE_FULL: c_int = -2;
const ERROR_NO_DATA: c_int = -3;
/// TOFU pin mismatch. The last-error string is formatted as
/// `IDENTITY_MISMATCH expected=<ik:1:...> actual=<ik:1:...>` so the Swift
/// side can split on `expected=` / `actual=` and render both pins in the
/// mismatch dialog without re-parsing this signalling from a free-form
/// message.
const ERROR_IDENTITY_MISMATCH: c_int = -20;

// ============================================================================
// DNS Proxy for Direct TUN Mode
// ============================================================================

/// Create a new TUN client from JSON configuration
///
/// # Arguments
/// * `config_json` - JSON configuration string with server_address, identity_key_path, etc.
///
/// # Returns
/// 0 on success, -1 on error
///
/// # Safety
/// The `config_json` pointer must be a valid null-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn rvpn_tun_create(config_json: *const c_char) -> c_int {
    clear_last_error();
    // Initialize tracing if not already done (Swift may call rvpn_tun_create directly
    // without calling rvpn_initialize first)
    init_tracing();

    info!("[IOS_TUN_FFI] rvpn_tun_create() called");

    // Validate pointer
    if config_json.is_null() {
        error!("[IOS_TUN_FFI] config_json is null");
        return ERROR_NULL_POINTER;
    }

    // Convert C string to Rust string
    let json_str = match CStr::from_ptr(config_json).to_str() {
        Ok(s) => s,
        Err(_) => {
            error!("[IOS_TUN_FFI] Invalid config JSON encoding");
            return ERROR_INVALID_CONFIG;
        }
    };

    // Parse JSON config
    let config: TunConfig = match serde_json::from_str(json_str) {
        Ok(c) => c,
        Err(e) => {
            error!("[IOS_TUN_FFI] Failed to parse config JSON: {}", e);
            return ERROR_INVALID_CONFIG;
        }
    };

    // Validate required fields
    if config.server_address.is_empty() {
        error!("[IOS_TUN_FFI] server_address is required");
        return ERROR_INVALID_CONFIG;
    }
    if config.identity_key_path.is_empty() {
        error!("[IOS_TUN_FFI] identity_key_path is required");
        return ERROR_INVALID_CONFIG;
    }
    if config.prekey_bundle_path.is_empty() {
        error!("[IOS_TUN_FFI] prekey_bundle_path is required");
        return ERROR_INVALID_CONFIG;
    }

    // Fast path: check if already initialized
    {
        let guard = TUN_CLIENT.lock().unwrap();
        if let Some(client) = guard.as_ref() {
            if client.any_session_running() {
                warn!("[IOS_TUN_FFI] TUN client already created");
                return SUCCESS; // Already created, not an error
            }
            // Started-then-stopped: reused below, and the new start
            // must not keep the old network's report. A
            // created-but-never-started client keeps any report
            // delivered between create and start.
            if client.take_started_then_stopped() {
                crate::dns_server::reset_physical_dns_runtime();
                info!("[IOS_TUN_FFI] TUN client was started and stopped; reusing with a fresh runtime state");
            }
            return SUCCESS;
        }
    }

    // Claim creation lock to prevent duplicate clients during iOS double-startTunnel race.
    // iOS can call startTunnel() twice within microseconds. Without this guard,
    // both threads pass the fast-path check, create separate clients, and spawn
    // duplicate reconnect loops that fight each other.
    if TUN_CLIENT_CREATING
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        )
        .is_err()
    {
        warn!("[IOS_TUN_FFI] TUN client creation already in progress, ignoring duplicate call");
        return SUCCESS;
    }

    // A new session must not inherit the last session's runtime
    // physical-DNS report or tunnel context (the process statics
    // survive stop/start). Reset AFTER winning the creation CAS: the
    // loser of the double-startTunnel race must not wipe the winner's
    // session state, and a repeat create must not wipe the running
    // session. Done at CREATE so a path-monitor update arriving
    // before start survives to publish.
    crate::dns_server::reset_physical_dns_runtime();

    // Build the tokio runtime here (was previously inside IosTunClient::new).
    // Owning the Runtime in the FFI static — separate from IosTunClient —
    // prevents `Runtime::drop` from running on a tokio worker thread when
    // the last `Arc<IosTunClient>` ref drops.
    //
    // iOS: 2 workers + 48 KB stacks. Originally pinned to 1 worker to fit
    // the 50 MB NE memory limit, but with a page of ~30 concurrent flows
    // (google.com and similar) the single core serialized all crypto + I/O
    // and small flows stalled behind bulk traffic — pages rendered quickly
    // but took ~10 s to finish. The memory fixes restored ~45 MB of
    // headroom; a second worker + stack is a negligible slice of it.
    // macOS: 2 workers + default stack (no memory constraint).
    // current_thread does NOT run spawn() tasks — multi_thread with >=1
    // worker is required.
    let runtime = if cfg!(feature = "ios-direct-tun") {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_stack_size(48 * 1024)
            .enable_all()
            .thread_name("rvpn-tun")
            .build()
    } else {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("rvpn-tun")
            .build()
    };
    let runtime = match runtime {
        Ok(rt) => rt,
        Err(e) => {
            error!("[IOS_TUN_FFI] Failed to create tokio runtime: {}", e);
            TUN_CLIENT_CREATING.store(false, std::sync::atomic::Ordering::SeqCst);
            return ERROR_INVALID_CONFIG;
        }
    };
    let handle = runtime.handle().clone();

    // Create the IosTunClient with a Handle (Runtime stays in TUN_RUNTIME)
    let client = match IosTunClient::new(&config, handle) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            // Downcast to see if this is the pin-mismatch case. The
            // last-error string uses a stable, parseable prefix so the
            // Swift/Kotlin side can split on `expected=...` / `actual=...`
            // and render both pins in the mismatch dialog without pattern-
            // matching English error prose.
            if let Some(rvpn_core::Error::ServerIdentityMismatch { expected, actual }) =
                e.downcast_ref::<rvpn_core::Error>()
            {
                set_last_error(&format!(
                    "IDENTITY_MISMATCH expected={} actual={}",
                    expected, actual
                ));
                error!(
                    "[IOS_TUN_FFI] Server identity mismatch: expected {} got {}",
                    expected, actual
                );
                drop(runtime);
                TUN_CLIENT_CREATING.store(false, std::sync::atomic::Ordering::SeqCst);
                return ERROR_IDENTITY_MISMATCH;
            }
            error!("[IOS_TUN_FFI] Failed to create IosTunClient: {}", e);
            // Drop the Runtime we just built (FFI thread — safe).
            drop(runtime);
            TUN_CLIENT_CREATING.store(false, std::sync::atomic::Ordering::SeqCst);
            return ERROR_INVALID_CONFIG;
        }
    };

    // Store runtime + client. Order matters on shutdown (client first, then
    // runtime — see rvpn_tun_destroy). On startup, order is less critical
    // as long as both are visible before any FFI accessor sees the client.
    // The TUN_CLIENT_CREATING flag ensures only one thread reaches this point.
    {
        let mut client_guard = TUN_CLIENT.lock().unwrap();
        if client_guard.is_some() {
            warn!("[IOS_TUN_FFI] TUN client already exists (double-check after creation)");
            // Drop the runtime we built for this call — the existing client
            // already has its own via the previous TUN_RUNTIME.
            drop(runtime);
            TUN_CLIENT_CREATING.store(false, std::sync::atomic::Ordering::SeqCst);
            return SUCCESS;
        }
        *TUN_RUNTIME.lock().unwrap() = Some(runtime);
        *client_guard = Some(client);
    }

    TUN_CLIENT_CREATING.store(false, std::sync::atomic::Ordering::SeqCst);
    info!("[IOS_TUN_FFI] TUN client created successfully");
    SUCCESS
}

/// Start the TUN client (connects to server in background)
///
/// # Returns
/// 0 on success, -1 on error
#[no_mangle]
pub extern "C" fn rvpn_tun_start() -> c_int {
    clear_last_error();
    info!("[IOS_TUN_FFI] rvpn_tun_start() called");

    // Get the client
    let client = match TUN_CLIENT.lock().unwrap().as_ref() {
        Some(c) => c.clone(),
        None => {
            error!("[IOS_TUN_FFI] TUN client not created, call rvpn_tun_create() first");
            return ERROR_NOT_INITIALIZED;
        }
    };

    // Start the local DNS proxy if the config asks for it. Direct TUN
    // (macOS and iOS) intercepts DNS at the packet layer and forwards
    // queries to this proxy.
    #[cfg(feature = "dns")]
    {
        let already_running = DNS_PROXY_HANDLE.lock().unwrap().is_some();
        if !already_running && client.is_dns_proxy_enabled() {
            let dns_client = client.clone();
            let handle = client.runtime_handle().spawn(async move {
                info!("[IOS_TUN_FFI] Starting DNS proxy task...");
                if let Err(e) = start_dns_proxy_for_direct_tun(&dns_client).await {
                    error!("[IOS_TUN_FFI] DNS proxy error: {}", e);
                }
            });
            *DNS_PROXY_HANDLE.lock().unwrap() = Some(handle);
            info!("[IOS_TUN_FFI] DNS proxy task spawned");
        }
    }

    // Enable reconnection and start the client
    client.set_reconnect_enabled(true);
    client.start();

    info!("[IOS_TUN_FFI] TUN client start initiated (reconnection enabled)");
    SUCCESS
}

/// Start the local DNS proxy for Direct TUN mode (macOS and iOS).
///
/// Binds a UDP DNS server on `dns_bind_addr` (with fallback ports, see
/// `DnsServer::try_bind_with_fallback` — the primary 5353 collides with
/// mDNSResponder on macOS; iOS uses 127.0.0.1:15353) and resolves queries
/// through the tunnel via a DoH WebSocket to `<server_path>/dns`.
#[cfg(feature = "dns")]
async fn start_dns_proxy_for_direct_tun(client: &Arc<IosTunClient>) -> anyhow::Result<()> {
    info!(
        "[IOS_TUN_FFI] Starting DNS proxy on {} (enable_dns_proxy={})",
        client.get_dns_bind_addr(),
        client.is_dns_proxy_enabled()
    );

    if !client.is_dns_proxy_enabled() {
        info!("[IOS_TUN_FFI] DNS proxy disabled in config, skipping");
        return Ok(());
    }

    let server_host = client.server_host().to_string();
    let server_port = client.server_port();
    let base_path = client.server_path();

    let dns_path = format!(
        "{}/dns",
        base_path.trim_end_matches("/tun").trim_end_matches('/')
    );

    let flow_config = FlowConnectorConfig {
        server_host: server_host.clone(),
        server_port,
        server_path: dns_path.clone(),
        // macOS builds select the boring backend — Chrome mimicry, same as
        // the tunnel transport.
        tls_fingerprint: rvpn_tls::TlsFingerprint::Chrome,
        identity_key: Arc::new(client.identity_key().clone()),
        server_bundle: client.server_bundle().clone(),
        security: client.default_security(),
        // Share the default session's resumption store so /dns reconnects
        // resume from the tickets the tunnel connection earned.
        resumption: Some(client.resumption_store()),
    };

    // Resolve the DNS plan FIRST: the /dns legs start unless a
    // usable custom client was built. A custom profile that falls back
    // (empty list, all entries refused, client build error) must run
    // the server DoH legs — skipping them on the raw mode left DNS
    // dead while the fell-back read said "server DNS".
    let dns_plan = resolve_dns_plan(
        &client.dns_mode(),
        client.config_dns_servers(),
        client.primary_tunnel_ip(),
        client.dns_demux(),
        crate::tunnel_dns::session_uplink(client, client.runtime_handle()),
    );
    // #79: build the DoH client only when the plan starts a
    // default /dns leg. DohClient::new does a blocking system lookup of
    // the server hostname — a resolver path custom mode must not use.
    let doh_client = dns_plan
        .start_default_leg
        .then(|| Arc::new(DohClient::new(flow_config, dns_path)));
    if dns_plan.start_default_leg {
        // an active custom mode resolves everything through the
        // TunnelDnsClient and starts NO /dns legs (Android parity) — a
        // failing DoH leg must not kill custom DNS it never uses.
        let doh_client = doh_client.as_ref().expect("checked above");
        doh_client.clone().start_cleanup_task();
        doh_client.start().await?;
        info!(
            "[IOS_TUN_FFI] DoH client started, connecting to {}/dns",
            base_path
        );
    }

    // Multi-server: one extra DoH client per secondary exit, each with its
    // own persistent /dns WebSocket to that exit (same X3DH + ratchet
    // pattern, per-exit prekey bundle). A failed extra exit must not take
    // down the default proxy — log and continue without it (routed queries
    // for that exit will ServFail rather than silently use the default).
    let mut extra_doh_clients: std::collections::HashMap<String, Arc<DohClient>> =
        std::collections::HashMap::new();
    let extra_dns_info = client.extra_session_dns_info();
    // The exit servers' own hostnames must always bypass the tunnel in the
    // DNS layer — the reconnect path resolves them while the tunnel is down.
    let mut server_hostnames: Vec<String> = vec![client.server_host().to_string()];
    server_hostnames.extend(
        extra_dns_info
            .iter()
            .map(|(_, host, _, _, _, _, _)| host.clone()),
    );
    // an active custom mode starts no extra /dns legs either
    // (Android's doh_legs_for_plan shape) — routed names resolve
    // through the per-exit uplink hook instead.
    let extra_dns_info = if dns_plan.start_extra_legs {
        extra_dns_info
    } else {
        Vec::new()
    };
    for (name, host, port, base_path, bundle, security, resumption) in extra_dns_info {
        let dns_path = format!(
            "{}/dns",
            base_path.trim_end_matches("/tun").trim_end_matches('/')
        );
        let flow_config = FlowConnectorConfig {
            server_host: host,
            server_port: port,
            server_path: dns_path.clone(),
            tls_fingerprint: rvpn_tls::TlsFingerprint::Chrome,
            identity_key: Arc::new(client.identity_key().clone()),
            server_bundle: bundle,
            security,
            // This exit session's own store — shared with its tunnel session.
            resumption: Some(resumption),
        };
        let doh = Arc::new(DohClient::new(flow_config, dns_path));
        doh.clone().start_cleanup_task();
        match doh.start().await {
            Ok(()) => {
                info!("[IOS_TUN_FFI] DoH client for exit '{}' started", name);
                extra_doh_clients.insert(name, doh);
            }
            Err(e) => {
                error!(
                    "[IOS_TUN_FFI] DoH client for exit '{}' failed to start: {}",
                    name, e
                );
            }
        }
    }

    let split_tunnel_config = SplitTunnelConfig {
        enabled: true,
        builtin_bypass_countries: client.get_builtin_bypass_countries().to_vec(),
        bypass_networks: Vec::new(),
        block_ads: client.is_block_ads_enabled(),
        ..Default::default()
    };

    let dns_resolver = Arc::new(DnsResolver::new(true, 14400, 200, false, true, vec![]));
    dns_resolver.start_cleanup_task();
    let split_tunnel = SplitTunnel::new(split_tunnel_config, dns_resolver).await?;

    let mut dns_server = DnsServer::with_doh_option(
        split_tunnel,
        doh_client,
        client.get_dns_bind_addr().to_string(),
    );
    dns_server.set_server_hostnames(server_hostnames);
    // Option B (#79): the physical network's DNS servers, read by the
    // app from the interface/DHCP. In custom mode, bypass lookups go
    // to exactly these over the physical interface.
    dns_server.set_physical_dns(crate::dns_server::DnsServer::parse_physical_dns_servers(
        client.config_physical_dns_servers(),
    ));

    // Custom dns_mode (public #66, app side): the user's own resolvers do
    // the resolution via tunnel injection. The client was resolved before
    // the DoH legs (HIGH — a fell-back custom profile still gets its
    // legs). A list with no usable entries falls back to the server leg
    // and the app reads that as rvpn_tun_dns_custom_fell_back() = 1
    // (computed from the config).
    if let Some(custom) = dns_plan.custom_client {
        dns_server.set_custom_dns(custom);
        // routed names resolve through THEIR exit's
        // session uplink (Android parity): the hook lazily
        // starts the exit session and returns an uplink
        // bound to it. Without it every routed name
        // ServFails (dns_server.rs fails closed).
        let weak = Arc::downgrade(client);
        let exit_uplink: ExitUplinkHook = Arc::new(move |exit: &str| {
            let client = weak.upgrade()?;
            client.ensure_session_started(exit);
            Some(client.session_for_exit(exit)?.custom_exit_uplink())
        });
        dns_server.set_custom_exit_uplink(exit_uplink);
    }

    // Wire multi-server routing into the DNS layer. The pre-warm hook holds
    // a Weak<IosTunClient> so the DNS proxy task never keeps the client (or
    // transitively the runtime's tasks) alive after rvpn_tun_destroy.
    if let (Some(router), Some(route_map)) = (client.router(), client.route_map()) {
        let weak = Arc::downgrade(client);
        let prewarm: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(move |exit: &str| {
            if let Some(client) = weak.upgrade() {
                client.ensure_session_started(exit);
            }
        });
        dns_server.set_multi_exit(router, extra_doh_clients, route_map, prewarm);
        info!("[IOS_TUN_FFI] DNS proxy: multi-server exit routing enabled");
    }
    let dns_server = Arc::new(dns_server);

    info!(
        "[IOS_TUN_FFI] DNS server created, starting on {}",
        client.get_dns_bind_addr()
    );
    dns_server.run().await
}

/// Get current connection state
///
/// # Returns
/// 0 = Init
/// 1 = Connecting
/// 2 = IpAssigned
/// 3 = Connected
/// 4 = Error
/// -1 = Not initialized
#[no_mangle]
pub extern "C" fn rvpn_tun_get_state() -> c_int {
    match TUN_CLIENT.lock().unwrap().as_ref() {
        Some(client) => client.get_state() as c_int,
        None => ERROR_NOT_INITIALIZED,
    }
}

/// Get assigned tunnel IP address
///
/// # Returns
/// C string with IP address (e.g., "10.200.0.2") or null if not assigned
/// Caller must free with rvpn_free_string()
#[no_mangle]
pub extern "C" fn rvpn_tun_get_ip() -> *mut c_char {
    match TUN_CLIENT.lock().unwrap().as_ref() {
        Some(client) => match client.get_tunnel_ip() {
            Some(ip_str) => match CString::new(ip_str) {
                Ok(c_str) => c_str.into_raw(),
                Err(_) => std::ptr::null_mut(),
            },
            None => std::ptr::null_mut(),
        },
        None => std::ptr::null_mut(),
    }
}

/// Get assigned gateway IP address
///
/// # Returns
/// C string with IP address (e.g., "10.200.0.1") or null if not assigned
/// Caller must free with rvpn_free_string()
#[no_mangle]
pub extern "C" fn rvpn_tun_get_gateway_ip() -> *mut c_char {
    match TUN_CLIENT.lock().unwrap().as_ref() {
        Some(client) => match client.get_gateway_ip() {
            Some(ip_str) => match CString::new(ip_str) {
                Ok(c_str) => c_str.into_raw(),
                Err(_) => std::ptr::null_mut(),
            },
            None => std::ptr::null_mut(),
        },
        None => std::ptr::null_mut(),
    }
}

/// Get assigned MTU
///
/// # Returns
/// MTU value (e.g., 1420) or 0 if not assigned
#[no_mangle]
pub extern "C" fn rvpn_tun_get_mtu() -> c_int {
    match TUN_CLIENT.lock().unwrap().as_ref() {
        Some(client) => client.get_mtu() as c_int,
        None => 0,
    }
}

/// Get the pre-resolved VPN server IP address
///
/// This returns the IP that Rust resolved from the server hostname during client creation.
/// Use this in Swift to exclude the server IP from TUN routes, preventing
/// reconnect TCP SYN packets from being routed through the dead TUN interface.
///
/// # Returns
/// C string with IP address (e.g., "203.0.113.10"), or null if not initialized
/// or if startup resolution failed (connects then dial the hostname).
/// Caller must free with rvpn_free_string()
#[no_mangle]
pub extern "C" fn rvpn_tun_get_server_ip() -> *mut c_char {
    let client = match TUN_CLIENT.lock().unwrap().as_ref() {
        Some(c) => c.clone(),
        None => return std::ptr::null_mut(),
    };

    let ip_str = match client.server_ip() {
        Some(ip) => ip.to_string(),
        None => return std::ptr::null_mut(),
    };
    match CString::new(ip_str) {
        Ok(c_str) => c_str.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Return the canonical TOFU pin (`ik:1:<base32>`) of the server this
/// tunnel connected to. Read by Swift immediately after the tunnel
/// reaches `Connected` state on a profile with no pin stored yet — the
/// app persists the return value into `VpnProfile.serverFingerprint` so
/// subsequent connections enforce it.
///
/// # Returns
/// Non-empty C string on success. Null pointer if no client exists
/// (rvpn_tun_create was never called). Empty C string is returned in
/// the theoretical case where the client exists but has no pin — this
/// should not happen in practice; every constructed IosTunClient has a
/// pin computed at construction from its prekey bundle.
///
/// Caller must free the returned pointer with `rvpn_free_string`.
#[no_mangle]
pub extern "C" fn rvpn_tun_get_server_identity() -> *mut c_char {
    let client = match TUN_CLIENT.lock().unwrap().as_ref() {
        Some(c) => c.clone(),
        None => return std::ptr::null_mut(),
    };

    let pin = client.server_identity_pin().to_string();
    match CString::new(pin) {
        Ok(c_str) => c_str.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Return the canonical TOFU pin (`ik:1:<base32>`) of a NAMED exit server
/// (`"default"` or a name from `extraServers`). Lets apps implement per-exit
/// TOFU pinning for multi-server profiles: read each exit's pin after first
/// connect, persist it, and pass it back as that exit's `serverIdentityPin`.
///
/// # Returns
/// Non-empty C string on success. Null pointer if no client exists, the name
/// is null/invalid UTF-8, or no session exists under that name.
///
/// Caller must free the returned pointer with `rvpn_free_string`.
///
/// # Safety
/// `name` must be a valid null-terminated C string or null.
#[no_mangle]
pub unsafe extern "C" fn rvpn_tun_get_server_identity_for(name: *const c_char) -> *mut c_char {
    if name.is_null() {
        return std::ptr::null_mut();
    }
    let name = match CStr::from_ptr(name).to_str() {
        Ok(s) => s,
        Err(_) => return std::ptr::null_mut(),
    };
    let client = match TUN_CLIENT.lock().unwrap().as_ref() {
        Some(c) => c.clone(),
        None => return std::ptr::null_mut(),
    };

    match client.server_identity_pin_for(name) {
        Some(pin) => match CString::new(pin) {
            Ok(c_str) => c_str.into_raw(),
            Err(_) => std::ptr::null_mut(),
        },
        None => std::ptr::null_mut(),
    }
}

/// Return 1 when the named server has proved signed X25519 support, 0 otherwise.
///
/// # Safety
/// `name` must be a valid null-terminated C string or null.
#[no_mangle]
pub unsafe extern "C" fn rvpn_tun_signed_x25519_seen_for(name: *const c_char) -> c_int {
    if name.is_null() {
        return 0;
    }
    let name = match CStr::from_ptr(name).to_str() {
        Ok(name) => name,
        Err(_) => return 0,
    };
    let client = match TUN_CLIENT.lock().unwrap().as_ref() {
        Some(client) => client.clone(),
        None => return 0,
    };
    i32::from(client.signed_x25519_seen_for(name).unwrap_or(false))
}

/// Write packet to TUN (Swift → Rust → Server)
///
/// # Arguments
/// * `data` - Pointer to packet data (raw IP packet)
/// * `len` - Length of packet data
///
/// # Returns
/// 0 on success, -1 on error (not initialized), -2 if queue full
///
/// # Safety
/// The `data` pointer must be valid for `len` bytes.
///
/// # Thread Safety
/// This function uses try_send() to avoid block_on() deadlocks on the hot path.
/// It is safe to call from any thread (including Swift dispatch queues).
#[no_mangle]
pub unsafe extern "C" fn rvpn_tun_write_packet(data: *const u8, len: usize) -> c_int {
    // Validate pointer
    if data.is_null() {
        return ERROR_NULL_POINTER;
    }

    if len == 0 || len > 65535 {
        return ERROR_INVALID_CONFIG;
    }

    // Get the client - clone Arc so borrow doesn't outlive the lock
    let client = match TUN_CLIENT.lock().unwrap().as_ref().cloned() {
        Some(c) => c,
        None => return ERROR_NOT_INITIALIZED,
    };

    // Take a buffer from the pool instead of allocating a new Vec each time.
    let mut packet = {
        let pool_handle = client.packet_pool();
        let mut pool = pool_handle.blocking_lock();
        pool.take()
    };
    packet.extend_from_slice(std::slice::from_raw_parts(data, len));

    // Non-blocking send - avoids block_on() deadlock on the hot packet write path
    match client.try_send_packet(packet) {
        Ok(_) => SUCCESS,
        Err(e) => {
            warn!("[IOS_TUN_FFI] Packet queue full, packet dropped ({:?})", e);
            ERROR_QUEUE_FULL
        }
    }
}

/// Write a batch of packets to TUN (Swift → Rust → Server).
///
/// `data` contains multiple packets with u16-LE length prefixes:
///   [len0: u16 LE] [packet0 bytes] [len1: u16 LE] [packet1 bytes] ...
///
/// # Safety
/// `data` must point to `len` valid bytes.
#[no_mangle]
pub unsafe extern "C" fn rvpn_tun_write_packet_batch(data: *const u8, len: usize) -> c_int {
    if data.is_null() {
        return ERROR_NULL_POINTER;
    }
    if len < 2 {
        return ERROR_INVALID_CONFIG;
    }

    let buf = std::slice::from_raw_parts(data, len);
    let client = match TUN_CLIENT.lock().unwrap().as_ref().cloned() {
        Some(c) => c,
        None => return ERROR_NOT_INITIALIZED,
    };

    let mut offset = 0;
    let mut sent = 0;
    let mut total = 0;
    while offset + 2 <= buf.len() {
        let pkt_len = u16::from_le_bytes([buf[offset], buf[offset + 1]]) as usize;
        offset += 2;
        if offset + pkt_len > buf.len() || pkt_len == 0 || pkt_len > 65535 {
            break;
        }
        total += 1;
        // Take a buffer from the pool instead of allocating a new Vec each time.
        let mut packet = {
            let pool_handle = client.packet_pool();
            let mut pool = pool_handle.blocking_lock();
            pool.take()
        };
        packet.extend_from_slice(&buf[offset..offset + pkt_len]);
        offset += pkt_len;
        if client.try_send_packet(packet).is_ok() {
            sent += 1;
        }
    }

    // Report ANY drop to the caller. Previously a partial send still
    // returned SUCCESS, so overflowed packets vanished silently (the Swift
    // read loop logs the failure, which is how drops become visible).
    if total > 0 && sent == total {
        SUCCESS
    } else {
        ERROR_QUEUE_FULL
    }
}

/// Read packet from TUN (Server → Rust → Swift)
///
/// # Arguments
/// * `buffer` - Output buffer to store packet
/// * `buffer_len` - Size of output buffer
/// * `out_len` - Pointer to store actual packet length
///
/// # Returns
/// 0 on success, -1 on error, -3 if no data available
///
/// # Safety
/// The `buffer` pointer must be valid for `buffer_len` bytes.
/// The `out_len` pointer must be valid.
#[no_mangle]
pub unsafe extern "C" fn rvpn_tun_read_packet(
    buffer: *mut u8,
    buffer_len: usize,
    out_len: *mut usize,
) -> c_int {
    // Validate pointers
    if buffer.is_null() || out_len.is_null() {
        return ERROR_NULL_POINTER;
    }

    // Get the client
    let client = match TUN_CLIENT.lock().unwrap().as_ref() {
        Some(c) => c.clone(),
        None => return ERROR_NOT_INITIALIZED,
    };

    // Try to receive packet (non-blocking)
    match client.recv_packet_from_server() {
        Some(packet) => {
            let packet_len = packet.len();

            if packet_len > buffer_len {
                error!(
                    "[IOS_TUN_FFI] Packet too large for buffer: {} > {}",
                    packet_len, buffer_len
                );
                return ERROR_INVALID_CONFIG;
            }

            // Copy packet to buffer
            let buf = std::slice::from_raw_parts_mut(buffer, buffer_len);
            buf[..packet_len].copy_from_slice(&packet);
            *out_len = packet_len;

            SUCCESS
        }
        None => ERROR_NO_DATA,
    }
}

/// Wait for a packet to become available from the server.
///
/// # Arguments
/// * `timeout_ms` - Maximum time to wait in milliseconds
///
/// # Returns
/// 1 if a packet may be available, 0 if timed out, -1 if not initialized
#[no_mangle]
pub extern "C" fn rvpn_tun_wait_for_packet(timeout_ms: u64) -> c_int {
    let client = match TUN_CLIENT.lock().unwrap().as_ref() {
        Some(c) => c.clone(),
        None => return ERROR_NOT_INITIALIZED,
    };

    client.wait_for_packet(timeout_ms)
}

/// Get the current resident set size (RSS) in bytes.
///
/// Uses Mach task_info to query the actual physical memory used by the process.
/// Returns 0 on failure.
#[cfg(feature = "diagnostics")]
#[no_mangle]
pub extern "C" fn rvpn_tun_get_rss_bytes() -> u64 {
    crate::ios_tun::get_rss_bytes()
}

/// Non-diagnostics stub: Swift's `RustVPNCore.getRssBytes()` links to this
/// symbol unconditionally. Without the feature gated in, Rust doesn't emit
/// `get_rss_bytes` — so we expose an unconditional wrapper that reads the
/// same Mach `task_info` and returns 0 on failure. Costs a couple of
/// microseconds per call.
#[cfg(not(feature = "diagnostics"))]
#[no_mangle]
pub extern "C" fn rvpn_tun_get_rss_bytes() -> u64 {
    const MACH_TASK_BASIC_INFO: u32 = 20;
    const INFO_COUNT: u32 = 12;
    let mut buf = [0i32; 12];
    let mut count = INFO_COUNT;
    #[allow(deprecated)]
    let task = unsafe { libc::mach_task_self() };
    let kr = unsafe { libc::task_info(task, MACH_TASK_BASIC_INFO, buf.as_mut_ptr(), &mut count) };
    if kr != 0 {
        return 0;
    }
    let lo = buf[2] as u32 as u64;
    let hi = buf[3] as u32 as u64;
    (hi << 32) | lo
}

/// Get the last time any traffic was received from the server.
///
/// Returns the Unix timestamp (seconds) of the most recently received
/// WebSocket frame, including encrypted data and WS control frames.
/// Swift uses this to detect a suspended/dead connection without
/// mistakenly killing an idle but healthy tunnel.
#[no_mangle]
pub extern "C" fn rvpn_tun_get_last_rx_time() -> u64 {
    let client = match TUN_CLIENT.lock().unwrap().as_ref() {
        Some(c) => c.clone(),
        None => return 0,
    };

    client.last_rx_time()
}

/// Stop the TUN client
///
/// # Returns
/// 0 on success
#[no_mangle]
pub extern "C" fn rvpn_tun_stop() -> c_int {
    info!("[IOS_TUN_FFI] rvpn_tun_stop() called");

    match TUN_CLIENT.lock().unwrap().as_ref() {
        Some(client) => {
            client.set_reconnect_enabled(false);
            client.stop();
            info!("[IOS_TUN_FFI] TUN client stopped");
        }
        None => {
            warn!("[IOS_TUN_FFI] TUN client not running");
        }
    }

    // Abort the local DNS proxy task if running
    #[cfg(feature = "dns")]
    {
        let mut guard = DNS_PROXY_HANDLE.lock().unwrap();
        if let Some(handle) = guard.take() {
            handle.abort();
            info!("[IOS_TUN_FFI] DNS proxy task aborted");
        }
    }

    SUCCESS
}

/// Destroy the TUN client and free resources
///
/// Clears both the client and runtime Mutex guards, allowing proper
/// re-initialization. Called from Swift's stop thread — NOT from within the
/// tokio runtime — which is required for the Runtime drop to be safe (see
/// note on `TUN_RUNTIME`).
#[no_mangle]
pub extern "C" fn rvpn_tun_destroy() {
    info!("[IOS_TUN_FFI] rvpn_tun_destroy() called");

    // Stop the client first
    rvpn_tun_stop();

    // 1. Drop the client. Any last `Arc<IosTunClient>` refs held by
    //    in-flight tasks now drop the client (safe — it holds only a
    //    Handle, not the Runtime). Tasks that were in-flight are aborted
    //    when the Runtime drops below.
    {
        let mut guard = TUN_CLIENT.lock().unwrap();
        *guard = None;
    }

    // 2. Drop the Runtime on THIS thread (FFI/Swift stop thread).
    //    `Runtime::drop` -> `BlockingPool::shutdown` is safe here because
    //    we are not on a tokio worker — no async context to panic in.
    {
        let mut guard = TUN_RUNTIME.lock().unwrap();
        *guard = None;
    }

    info!("[IOS_TUN_FFI] TUN client destroyed (resources cleared)");
}

/// Set state change callback
///
/// # Arguments
/// * `callback` - Function pointer: fn(state: i32, ip: *const c_char, msg: *const c_char)
///
/// # Safety
/// The callback must be valid and thread-safe.
#[no_mangle]
pub unsafe extern "C" fn rvpn_tun_set_state_callback(
    callback: Option<extern "C" fn(state: c_int, ip: *const c_char, msg: *const c_char)>,
) {
    let client = match TUN_CLIENT.lock().unwrap().as_ref() {
        Some(c) => c.clone(),
        None => {
            warn!("[IOS_TUN_FFI] Cannot set callback - client not created");
            return;
        }
    };

    // Convert the C callback to our StateCallback type
    let state_callback: crate::ios_tun::StateCallback = callback.map(|cb| {
        std::mem::transmute::<
            extern "C" fn(c_int, *const c_char, *const c_char),
            unsafe extern "C" fn(i32, *const c_char, *const c_char),
        >(cb)
    });

    client.set_state_callback(state_callback);
    info!("[IOS_TUN_FFI] State callback set");
}

/// Get bypass IP CIDR ranges for a list of country codes
///
/// This function looks up built-in IP ranges for the specified countries
/// and returns them as a JSON array of CIDR strings.
///
/// # Arguments
/// * `country_codes_json` - JSON array of country codes, e.g., '["CN", "HK"]'
///
/// # Returns
/// JSON array of CIDR strings, e.g., '["1.0.1.0/24", "1.0.2.0/23", ...]'
/// Returns empty array "[]" on error or if no countries are found.
///
/// # Safety
/// Both pointers must be valid null-terminated C strings (or null).
#[no_mangle]
pub unsafe extern "C" fn rvpn_get_bypass_ips_for_countries(
    country_codes_json: *const c_char,
    country_ips_file: *const c_char,
) -> *mut c_char {
    info!("[IOS_TUN_FFI] rvpn_get_bypass_ips_for_countries() called");

    // Helper to return empty JSON array on error
    fn empty_json() -> *mut c_char {
        CString::new("[]".to_string())
            .expect("Failed to create empty JSON string")
            .into_raw()
    }

    // Validate pointer
    if country_codes_json.is_null() {
        error!("[IOS_TUN_FFI] country_codes_json is null");
        return empty_json();
    }

    // Parse country codes from JSON
    let json_str = match CStr::from_ptr(country_codes_json).to_str() {
        Ok(s) => s,
        Err(_) => {
            error!("[IOS_TUN_FFI] Invalid country_codes_json encoding");
            return empty_json();
        }
    };

    let country_codes: Vec<String> = match serde_json::from_str(json_str) {
        Ok(codes) => codes,
        Err(e) => {
            error!("[IOS_TUN_FFI] Failed to parse country codes JSON: {}", e);
            return empty_json();
        }
    };

    // Try loading from file first, fall back to compiled-in builtin IPs
    let mut all_cidrs: Vec<String> = Vec::new();
    let mut loaded_from_file = false;

    if !country_ips_file.is_null() {
        let path_str = match CStr::from_ptr(country_ips_file).to_str() {
            Ok(path) => path,
            Err(e) => {
                error!("[IOS_TUN_FFI] Invalid country IP file path: {}", e);
                return std::ptr::null_mut();
            }
        };
        if !path_str.is_empty() {
            let content = match std::fs::read_to_string(path_str) {
                Ok(content) => content,
                Err(e) => {
                    error!("[IOS_TUN_FFI] Failed to read {}: {}", path_str, e);
                    return std::ptr::null_mut();
                }
            };
            let map = match serde_json::from_str::<std::collections::HashMap<String, Vec<String>>>(
                &content,
            ) {
                Ok(map) => map,
                Err(e) => {
                    error!("[IOS_TUN_FFI] Failed to parse {}: {}", path_str, e);
                    return std::ptr::null_mut();
                }
            };
            for cc in &country_codes {
                if let Some(cidrs) = map.get(cc.as_str()) {
                    all_cidrs.extend(cidrs.iter().cloned());
                }
            }
            loaded_from_file = true;
            info!(
                "[IOS_TUN_FFI] Loaded {} IPs from {}",
                all_cidrs.len(),
                path_str
            );
        }
    }

    if !loaded_from_file {
        for country_code in &country_codes {
            if let Some(cidrs) = rvpn_split_tunnel::get_country_ips(country_code) {
                for cidr in cidrs {
                    all_cidrs.push(cidr.to_string());
                }
            }
        }
    }

    // Serialize to JSON
    let result_json = match serde_json::to_string(&all_cidrs) {
        Ok(json) => json,
        Err(_) => "[]".to_string(),
    };

    info!(
        "[IOS_TUN_FFI] Found {} bypass IPs for {} countries",
        all_cidrs.len(),
        country_codes.len()
    );

    // Convert to C string and return
    match CString::new(result_json) {
        Ok(c_str) => c_str.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Get bypass domains for a list of country codes
///
/// This function returns the built-in domain list for specified countries
/// (e.g., for CN: baidu.com, taobao.com, qq.com, etc.)
///
/// # Arguments
/// * `country_codes_json` - JSON array of country codes, e.g. '["CN", "HK"]'
///
/// # Returns
/// JSON array of domain strings, e.g. '["baidu.com", "taobao.com", ...]'
/// Returns empty array "[]" on error or if no countries are found.
///
/// # Safety
/// Both pointers must be valid null-terminated C strings (or null).
#[no_mangle]
pub unsafe extern "C" fn rvpn_get_bypass_domains_for_countries(
    country_codes_json: *const c_char,
    country_domains_file: *const c_char,
) -> *mut c_char {
    info!("[IOS_TUN_FFI] rvpn_get_bypass_domains_for_countries() called");

    // Helper to return empty JSON array on error
    fn empty_json() -> *mut c_char {
        CString::new("[]".to_string())
            .expect("Failed to create empty JSON string")
            .into_raw()
    }

    // Validate pointer
    if country_codes_json.is_null() {
        error!("[IOS_TUN_FFI] country_codes_json is null");
        return empty_json();
    }

    // Parse country codes from JSON
    let json_str = match CStr::from_ptr(country_codes_json).to_str() {
        Ok(s) => s,
        Err(_) => {
            error!("[IOS_TUN_FFI] Invalid country_codes_json encoding");
            return empty_json();
        }
    };

    let country_codes: Vec<String> = match serde_json::from_str(json_str) {
        Ok(codes) => codes,
        Err(e) => {
            error!("[IOS_TUN_FFI] Failed to parse country codes JSON: {}", e);
            return empty_json();
        }
    };

    // Try loading from file first, fall back to compiled-in builtin domains
    let mut all_domains: Vec<String> = Vec::new();
    let mut loaded_from_file = false;

    if !country_domains_file.is_null() {
        let path_str = match CStr::from_ptr(country_domains_file).to_str() {
            Ok(path) => path,
            Err(e) => {
                error!("[IOS_TUN_FFI] Invalid country domain file path: {}", e);
                return std::ptr::null_mut();
            }
        };
        if !path_str.is_empty() {
            let content = match std::fs::read_to_string(path_str) {
                Ok(content) => content,
                Err(e) => {
                    error!("[IOS_TUN_FFI] Failed to read {}: {}", path_str, e);
                    return std::ptr::null_mut();
                }
            };
            let map = match serde_json::from_str::<std::collections::HashMap<String, Vec<String>>>(
                &content,
            ) {
                Ok(map) => map,
                Err(e) => {
                    error!("[IOS_TUN_FFI] Failed to parse {}: {}", path_str, e);
                    return std::ptr::null_mut();
                }
            };
            for cc in &country_codes {
                if let Some(domains) = map.get(cc.as_str()) {
                    all_domains.extend(domains.iter().cloned());
                }
            }
            loaded_from_file = true;
            info!(
                "[IOS_TUN_FFI] Loaded {} domains from {}",
                all_domains.len(),
                path_str
            );
        }
    }

    if !loaded_from_file {
        for country_code in &country_codes {
            if let Some(domains) = rvpn_split_tunnel::get_country_domains(country_code) {
                for domain in domains {
                    all_domains.push(domain.to_string());
                }
            }
        }
    }

    // Serialize to JSON
    let result_json = match serde_json::to_string(&all_domains) {
        Ok(json) => json,
        Err(_) => "[]".to_string(),
    };

    info!(
        "[IOS_TUN_FFI] Found {} bypass domains for {} countries",
        all_domains.len(),
        country_codes.len()
    );

    // Convert to C string and return
    match CString::new(result_json) {
        Ok(c_str) => c_str.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

// ============================================================================
// Identity Management Functions
// ============================================================================

/// Generate a new Ed25519 identity key pair
///
/// # Returns
/// C string in format:
/// "R-VPN-IDENTITY-v1\ned25519: <base64_verifying_key>\nx25519: <base64_x25519_public_key>\n<base64_signing_key>\n"
/// or null on error. Must be freed with rvpn_free_string().
///
/// # Safety
/// This function has no pointer arguments. The returned pointer must be freed
/// with `rvpn_free_string()`.
#[no_mangle]
pub unsafe extern "C" fn rvpn_generate_identity() -> *mut c_char {
    info!("[IOS_TUN_FFI] rvpn_generate_identity() called");

    // Generate new identity key
    let identity = IdentityKey::generate();

    // Derive X25519 public key from Ed25519 verifying key bytes
    let ed25519_pubkey_bytes = identity.verifying_key.to_bytes();
    let x25519_pubkey = x25519_dalek::PublicKey::from(ed25519_pubkey_bytes);

    // Format as: R-VPN-IDENTITY-v1\ned25519: <b64>\nx25519: <b64>\n<b64>\n
    let content = format!(
        "R-VPN-IDENTITY-v1\ned25519: {}\nx25519: {}\n{}\n",
        base64::engine::general_purpose::STANDARD.encode(identity.verifying_key.to_bytes()),
        base64::engine::general_purpose::STANDARD.encode(x25519_pubkey.as_bytes()),
        base64::engine::general_purpose::STANDARD.encode(identity.signing_key.to_bytes())
    );

    // Convert to C string
    match CString::new(content) {
        Ok(c_str) => c_str.into_raw(),
        Err(e) => {
            set_last_error(&format!("Failed to create identity string: {}", e));
            std::ptr::null_mut()
        }
    }
}

/// Derive X25519 public key from Ed25519 public key
///
/// # Arguments
/// * `ed25519_pubkey_b64` - Base64-encoded Ed25519 public key (C string)
///
/// # Returns
/// Base64-encoded X25519 public key as C string, or null on error.
/// Must be freed with rvpn_free_string().
///
/// # Safety
/// The `ed25519_pubkey_b64` pointer must be a valid null-terminated C string.
/// The returned pointer must be freed with rvpn_free_string().
#[no_mangle]
pub unsafe extern "C" fn rvpn_derive_x25519_pubkey(
    ed25519_pubkey_b64: *const c_char,
) -> *mut c_char {
    if ed25519_pubkey_b64.is_null() {
        set_last_error("ed25519_pubkey_b64 is null");
        return std::ptr::null_mut();
    }

    let b64_str = match CStr::from_ptr(ed25519_pubkey_b64).to_str() {
        Ok(s) => s,
        Err(_) => {
            set_last_error("Invalid Ed25519 public key encoding");
            return std::ptr::null_mut();
        }
    };

    // Decode base64 Ed25519 public key
    let ed25519_pubkey_bytes = match base64::engine::general_purpose::STANDARD.decode(b64_str) {
        Ok(bytes) => bytes,
        Err(e) => {
            set_last_error(&format!("Failed to decode base64: {}", e));
            return std::ptr::null_mut();
        }
    };

    // Convert to X25519 public key - need exactly 32 bytes
    let key_bytes: [u8; 32] = if ed25519_pubkey_bytes.len() == 32 {
        ed25519_pubkey_bytes.try_into().unwrap()
    } else {
        set_last_error("Invalid Ed25519 public key length");
        return std::ptr::null_mut();
    };

    let x25519_pubkey = x25519_dalek::PublicKey::from(key_bytes);

    // Encode to base64
    let result = base64::engine::general_purpose::STANDARD.encode(x25519_pubkey.as_bytes());

    match CString::new(result) {
        Ok(c_str) => c_str.into_raw(),
        Err(_) => {
            set_last_error("Failed to create result string");
            std::ptr::null_mut()
        }
    }
}

/// Validate an identity content string
///
/// # Arguments
/// * `identity_content` - Identity string from rvpn_generate_identity
///
/// # Returns
/// 0 if valid, -1 if invalid
///
/// # Safety
/// The `identity_content` pointer must be a valid null-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn rvpn_validate_identity(identity_content: *const c_char) -> c_int {
    if identity_content.is_null() {
        set_last_error("identity_content is null");
        return -1;
    }

    let content = match CStr::from_ptr(identity_content).to_str() {
        Ok(s) => s,
        Err(_) => {
            set_last_error("Invalid identity content encoding");
            return -1;
        }
    };

    // Parse the identity format:
    // R-VPN-IDENTITY-v1\ned25519: <base64>\nx25519: <base64>\n<base64_signing_key>\n
    let lines: Vec<&str> = content.lines().collect();
    if lines.len() < 4 {
        set_last_error("Invalid identity format: expected at least 4 lines");
        return -1;
    }

    if lines[0] != "R-VPN-IDENTITY-v1" {
        set_last_error("Invalid identity format: wrong header");
        return -1;
    }

    // Validate ed25519 line has prefix
    if !lines[1].starts_with("ed25519:") {
        set_last_error("Invalid identity: missing ed25519 prefix");
        return -1;
    }
    let ed25519_key_b64 = &lines[1]["ed25519:".len()..].trim();
    if base64::engine::general_purpose::STANDARD
        .decode(ed25519_key_b64)
        .is_err()
    {
        set_last_error("Invalid identity: bad ed25519 key base64");
        return -1;
    }

    // Validate x25519 line has prefix
    if !lines[2].starts_with("x25519:") {
        set_last_error("Invalid identity: missing x25519 prefix");
        return -1;
    }
    let x25519_key_b64 = &lines[2]["x25519:".len()..].trim();
    if base64::engine::general_purpose::STANDARD
        .decode(x25519_key_b64)
        .is_err()
    {
        set_last_error("Invalid identity: bad x25519 key base64");
        return -1;
    }

    // Validate signing key
    if base64::engine::general_purpose::STANDARD
        .decode(lines[3])
        .is_err()
    {
        set_last_error("Invalid identity: bad signing key base64");
        return -1;
    }

    info!("[IOS_TUN_FFI] rvpn_validate_identity() - identity is valid");
    0
}

/// The internal (private-range) resolvers accepted from the server's
/// VirtualIp push (#74): resolvers in ranges opened via
/// `allowed_internal_ranges`. JSON array of address strings ("[]" until
/// the push lands or when the server advertised none). The app excludes
/// these from its local-network exclusion list so the exclusion can't
/// shadow internal routes through the tunnel.
/// Returns "[]" when no tunnel client exists (never started) or the
/// server advertised none; NULL only if the string can't be built.
/// Caller must free with rvpn_free_string().
#[no_mangle]
pub extern "C" fn rvpn_tun_internal_dns_servers() -> *mut c_char {
    let json = match TUN_CLIENT.lock().unwrap().as_ref() {
        Some(client) => {
            let names: Vec<String> = client
                .get_internal_dns_servers()
                .iter()
                .map(|ip| ip.to_string())
                .collect();
            serde_json::to_string(&names).unwrap_or_else(|_| "[]".to_string())
        }
        None => "[]".to_string(),
    };
    match CString::new(json) {
        Ok(c_str) => c_str.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[cfg(all(test, feature = "dns"))]
mod custom_dns_entry_tests {
    use crate::tunnel_dns::custom_dns_entry_error_v4;
    use std::net::Ipv4Addr;

    #[test]
    fn public_resolvers_are_accepted() {
        for ok in ["1.1.1.1", "8.8.8.8", "9.9.9.9", "208.67.222.222"] {
            let v4: Ipv4Addr = ok.parse().unwrap();
            assert!(custom_dns_entry_error_v4(&v4).is_none(), "{ok}");
        }
    }

    #[test]
    fn private_lan_reserved_are_refused() {
        let cases = [
            ("10.0.0.1", "a private/LAN address"),
            ("172.16.0.1", "a private/LAN address"),
            ("172.31.255.254", "a private/LAN address"),
            ("192.168.1.1", "a private/LAN address"),
            ("100.64.0.1", "a private/LAN address"),
            ("127.0.0.1", "a loopback address"),
            ("169.254.0.1", "a link-local address"),
            ("224.0.0.1", "a multicast address"),
            ("0.0.0.0", "an unspecified address"),
            ("255.255.255.255", "a reserved address"),
            ("240.0.0.1", "a reserved address"),
            ("192.0.0.1", "a reserved address"),
            ("198.18.0.1", "a reserved address"),
            ("198.19.255.255", "a reserved address"),
            ("192.0.2.1", "a reserved address"),
            ("198.51.100.1", "a reserved address"),
            ("203.0.113.1", "a reserved address"),
        ];
        for (raw, why) in cases {
            let v4: Ipv4Addr = raw.parse().unwrap();
            assert_eq!(custom_dns_entry_error_v4(&v4), Some(why), "{raw}");
        }
        // 172.15 is not private; 100.63/100.128 are not CGNAT.
        for ok in ["172.15.0.1", "100.63.0.1", "100.128.0.1"] {
            let v4: Ipv4Addr = ok.parse().unwrap();
            assert!(custom_dns_entry_error_v4(&v4).is_none(), "{ok}");
        }
    }
}

#[cfg(test)]
mod create_reset_tests {
    /// A create resets the runtime physical-DNS state even when the
    /// config then fails validation: seed a report, create with junk
    /// JSON, and the seeded report is gone.
    #[test]
    fn create_resets_runtime_state_before_config_validation() {
        let _hold = crate::dns_server::runtime_statics_mutex()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Assert under the same exclusion the create path honors: no client
        // may exist, or rvpn_tun_create's already-initialized fast path
        // returns SUCCESS and the missing key files are never validated.
        // Destroy first (the pattern second_cycle_create_keeps_the_report
        // and the gate_entry_clear tests use) so a client left by another
        // test — or a late create completion — cannot mask this run.
        // (CI flake 2026-12-13, rvpn-core #86 build job.)
        super::rvpn_tun_destroy();
        crate::dns_server::reset_physical_dns_runtime();
        crate::dns_server::set_physical_dns_latest_for_tests(vec!["192.0.2.53:53"
            .parse()
            .unwrap()]);
        let json = serde_json::json!({
            "serverAddress": "vpn.example.com",
            "identityKeyPath": "/nonexistent/ik",
            "prekeyBundlePath": "/nonexistent/pb",
        })
        .to_string();
        let c = std::ffi::CString::new(json).unwrap();
        let rc = unsafe { super::rvpn_tun_create(c.as_ptr()) };
        assert_ne!(rc, super::SUCCESS, "missing key files fail the create");
        assert!(
            crate::dns_server::physical_dns_latest_for_tests().is_none(),
            "the create reset the seeded report"
        );
        crate::dns_server::reset_physical_dns_runtime();
    }
}

#[cfg(test)]
mod create_second_cycle_tests {
    /// The started-then-stopped reset fires ONCE per cycle: stop →
    /// create resets and consumes the flag; a report delivered after
    /// that survives the next create (the rvpnStart re-entry).
    #[test]
    fn second_cycle_create_keeps_the_report() {
        let _hold = crate::dns_server::runtime_statics_mutex()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::dns_server::reset_physical_dns_runtime();
        super::rvpn_tun_destroy();

        let dir = tempfile::tempdir().unwrap();
        let ik_path = dir.path().join("identity.key");
        rvpn_core::crypto::IdentityKey::generate()
            .save(&ik_path)
            .unwrap();
        let bundle_path = dir.path().join("bundle.json");
        let bundle = rvpn_core::crypto::X3DHResponder::new().get_public_bundle();
        std::fs::write(&bundle_path, serde_json::to_string(&bundle).unwrap()).unwrap();
        let json = serde_json::json!({
            "serverAddress": "vpn.example.com",
            "identityKeyPath": ik_path.to_string_lossy(),
            "prekeyBundlePath": bundle_path.to_string_lossy(),
        })
        .to_string();
        let c = std::ffi::CString::new(json).unwrap();

        // First create: installs the client.
        let rc = unsafe { super::rvpn_tun_create(c.as_ptr()) };
        assert_eq!(rc, super::SUCCESS, "first create installs the client");
        // The client ran a session and stopped.
        {
            let guard = super::TUN_CLIENT.lock().unwrap();
            guard.as_ref().unwrap().test_mark_started_then_stopped();
        }
        // Stop → create: resets the seeded report and consumes the
        // started-then-stopped state.
        crate::dns_server::set_physical_dns_latest_for_tests(vec!["192.0.2.53:53"
            .parse()
            .unwrap()]);
        let rc = unsafe { super::rvpn_tun_create(c.as_ptr()) };
        assert_eq!(rc, super::SUCCESS);
        assert!(
            crate::dns_server::physical_dns_latest_for_tests().is_none(),
            "the stop→start cycle reset the old report"
        );
        // The platform reports the new network's DNS, then the app's
        // rvpnStart re-enters create: the report must SURVIVE.
        crate::dns_server::set_physical_dns_latest_for_tests(vec!["192.0.2.54:53"
            .parse()
            .unwrap()]);
        let rc = unsafe { super::rvpn_tun_create(c.as_ptr()) };
        assert_eq!(rc, super::SUCCESS);
        assert!(
            crate::dns_server::physical_dns_latest_for_tests().is_some(),
            "the second create of the cycle keeps the fresh report"
        );

        super::rvpn_tun_destroy();
        crate::dns_server::reset_physical_dns_runtime();
    }
}

#[cfg(test)]
mod mobile_config_dns_mode_tests {
    /// The MobileConfig → TunConfig plumbing: dns_mode survives the
    /// JSON parse AND the conversion rvpn_start hands to
    /// rvpn_tun_create (a dropped field silently forces "server" — the
    /// MobileConfig-drops-dns_mode and c3 mutants).
    #[test]
    fn dns_mode_survives_config_parse() {
        let json = serde_json::json!({
            "serverAddress": "vpn.example.com",
            "identityKeyPath": "/tmp/ik",
            "prekeyBundlePath": "/tmp/pb",
            "dnsMode": "CUSTOM",
            "dnsServers": ["9.9.9.9"],
        });
        let config: super::MobileConfig = serde_json::from_value(json).unwrap();
        assert_eq!(config.dns_mode.as_deref(), Some("CUSTOM"));
        assert_eq!(config.dns_servers, vec!["9.9.9.9".to_string()]);
        let tun = super::tun_config_from_mobile(config);
        assert_eq!(tun.dns_mode.as_deref(), Some("CUSTOM"));
        assert_eq!(tun.dns_servers, vec!["9.9.9.9".to_string()]);
        let absent: super::MobileConfig = serde_json::from_value(serde_json::json!({
            "serverAddress": "vpn.example.com",
            "identityKeyPath": "/tmp/ik",
            "prekeyBundlePath": "/tmp/pb",
        }))
        .unwrap();
        assert!(absent.dns_mode.is_none(), "missing dns_mode stays None");
        assert!(absent.dns_servers.is_empty());
    }
}

#[cfg(all(test, feature = "dns"))]
mod fallback_flag_tests {
    /// the fell-back answer is computed from the config on
    /// read — the mutants (flag never set, broken mode compare, missing
    /// mode becomes custom, trim/dedupe/cap/empty removed) all die here.
    use super::{custom_dns_fell_back, parse_custom_resolvers};

    #[test]
    fn parse_trims_refuses_dedupes_and_caps() {
        // Trim: the padded " 1.1.1.1 " parses only BECAUSE of the trim
        // (e1 — no unpadded twin hides a removed trim).
        // Refusal: private/LAN, loopback, link-local, multicast,
        // unspecified, reserved and non-IPv4 entries drop (warnings
        // only).
        // Dedupe: repeats collapse BEFORE the cap, so the cap still
        // admits four distinct resolvers from a longer list.
        let list = vec![
            " 1.1.1.1 ".to_string(),
            "9.9.9.9".to_string(),
            "192.168.0.53".to_string(),
            "127.0.0.1".to_string(),
            "169.254.0.1".to_string(),
            "224.0.0.1".to_string(),
            "0.0.0.0".to_string(),
            "240.0.0.1".to_string(),
            "not-an-ip".to_string(),
            "fd00::1".to_string(),
            "9.9.9.9".to_string(),
            "8.8.8.8".to_string(),
            "208.67.222.222".to_string(),
            "1.0.0.1".to_string(),
        ];
        let out = parse_custom_resolvers(&list);
        assert_eq!(
            out,
            vec![
                std::net::Ipv4Addr::new(1, 1, 1, 1),
                std::net::Ipv4Addr::new(9, 9, 9, 9),
                std::net::Ipv4Addr::new(8, 8, 8, 8),
                std::net::Ipv4Addr::new(208, 67, 222, 222),
            ],
            "trim, refusal classes, dedupe and the 4-cap all apply"
        );
    }

    #[test]
    fn fell_back_only_when_custom_and_empty() {
        let good = vec!["9.9.9.9".to_string()];
        let bad = vec!["192.168.0.53".to_string()];
        assert!(!custom_dns_fell_back("server", &bad));
        assert!(!custom_dns_fell_back("server", &good));
        assert!(!custom_dns_fell_back("custom", &good));
        assert!(custom_dns_fell_back("custom", &bad));
        assert!(custom_dns_fell_back("custom", &[]));
        // dns_mode() lowercases before this is called; a raw uppercase
        // mode here must NOT compare true (the caller's lowercase is
        // pinned by resolve_apple_dns_mode_cases).
        assert!(!custom_dns_fell_back("CUSTOM", &bad));
    }

    /// The plan drives every leg and wiring decision
    /// — server mode starts the legs with no client; usable custom
    /// starts none and builds the client; a fell-back custom profile
    /// (empty or refused-only list) keeps the legs.
    #[test]
    fn resolve_dns_plan_cases() {
        let demux = || std::sync::Arc::new(crate::tunnel_dns::DnsDemux::default());
        let uplink =
            || -> crate::tunnel_dns::Uplink { std::sync::Arc::new(|_| Box::pin(async { Ok(()) })) };
        let ip = || std::sync::Arc::new(std::sync::Mutex::new(None));
        let p =
            super::resolve_dns_plan("server", &["9.9.9.9".to_string()], ip(), demux(), uplink());
        assert!(p.start_default_leg && p.start_extra_legs && p.custom_client.is_none());
        let p =
            super::resolve_dns_plan("custom", &["9.9.9.9".to_string()], ip(), demux(), uplink());
        assert!(!p.start_default_leg && !p.start_extra_legs && p.custom_client.is_some());
        for list in [vec![], vec!["192.168.0.53".to_string()]] {
            let p = super::resolve_dns_plan("custom", &list, ip(), demux(), uplink());
            assert!(
                p.start_default_leg && p.start_extra_legs && p.custom_client.is_none(),
                "fell-back list {list:?} keeps the legs and has no client"
            );
        }
    }
}

#[cfg(all(test, feature = "dns"))]
mod apple_dns_wiring_tests {
    //! B2 / i3-i5: a REAL IosTunClient (temp identity key + prekey
    //! bundle) drives the session_for_exit mapping and the internal-DNS
    //! JSON getter through the TUN_CLIENT static, so the wiring mutants
    //! (getter returns dns_servers / a constant / null; the hook binds
    //! the default session for every exit) die here.
    use super::*;
    use crate::ffi::{MobileServerEntry, TunConfig};
    use std::sync::Arc;

    fn test_runtime_handle() -> tokio::runtime::Handle {
        static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
        RT.get_or_init(|| tokio::runtime::Runtime::new().unwrap())
            .handle()
            .clone()
    }

    fn build_client(with_extra: bool) -> Arc<IosTunClient> {
        build_client_tuned(with_extra, None, Vec::new())
    }

    fn build_client_tuned(
        with_extra: bool,
        dns_mode: Option<&str>,
        dns_servers: Vec<String>,
    ) -> Arc<IosTunClient> {
        let dir = tempfile::tempdir().unwrap();
        let ik_path = dir.path().join("identity.key");
        rvpn_core::crypto::IdentityKey::generate()
            .save(&ik_path)
            .unwrap();
        let bundle_path = dir.path().join("bundle.json");
        let bundle = rvpn_core::crypto::X3DHResponder::new().get_public_bundle();
        std::fs::write(&bundle_path, serde_json::to_string(&bundle).unwrap()).unwrap();
        let bundle_path = bundle_path.to_string_lossy().into_owned();
        let extra_servers = if with_extra {
            vec![MobileServerEntry {
                name: "sg".to_string(),
                address: "127.0.0.1:1443/ws".to_string(),
                prekey_bundle_path: bundle_path.clone(),
                server_identity_pin: None,
                signed_x25519_seen: false,
                sni_hostname: None,
            }]
        } else {
            vec![]
        };
        let config = TunConfig {
            server_address: "127.0.0.1:443/tun".to_string(),
            identity_key_path: ik_path.to_string_lossy().into_owned(),
            prekey_bundle_path: bundle_path,
            dns_servers,
            dns_mode: dns_mode.map(str::to_string),
            physical_dns_servers: vec![],
            bypass_networks: vec![],
            mtu: 1420,
            split_tunnel_enabled: false,
            builtin_bypass_countries: vec![],
            bypass_domains: vec![],
            tunnel_domains: vec![],
            block_ads: false,
            dns_bind_addr: "127.0.0.1:5353".to_string(),
            enable_dns_proxy: false,
            stealth_fingerprint: None,
            server_identity_pin: None,
            signed_x25519_seen: false,
            trust_on_first_use: true,
            country_ips_file: None,
            extra_servers,
            routing: std::collections::HashMap::new(),
        };
        Arc::new(IosTunClient::new(&config, test_runtime_handle()).unwrap())
    }

    #[test]
    fn session_for_exit_binds_the_named_session() {
        let client = build_client(true);
        let default = client
            .session_for_exit(rvpn_split_tunnel::DEFAULT_SERVER_NAME)
            .unwrap();
        let sg = client.session_for_exit("sg").unwrap();
        assert!(
            !Arc::ptr_eq(&default, &sg),
            "each exit binds its own session (m1b)"
        );
        assert!(Arc::ptr_eq(
            &default,
            &client
                .session_for_exit(rvpn_split_tunnel::DEFAULT_SERVER_NAME)
                .unwrap()
        ));
        assert!(client.session_for_exit("unknown").is_none());
    }

    /// One test for the whole getter surface: the cases swap the
    /// TUN_CLIENT static, and two tests doing that in parallel could
    /// see each other's client.
    #[test]
    fn internal_dns_getter_cases() {
        fn read_getter() -> String {
            let ptr = rvpn_tun_internal_dns_servers();
            assert!(!ptr.is_null(), "the getter returns a string, not null (i5)");
            let text = unsafe { std::ffi::CStr::from_ptr(ptr) }
                .to_str()
                .unwrap()
                .to_owned();
            unsafe { rvpn_free_string(ptr) };
            text
        }

        let prev = TUN_CLIENT.lock().unwrap().take();
        assert_eq!(
            read_getter(),
            "[]",
            "no client means an empty list, not null"
        );
        // A client that never saw a push also reads "[]".
        *TUN_CLIENT.lock().unwrap() = Some(build_client(false));
        assert_eq!(read_getter(), "[]", "no push yet means an empty list");
        // After a push the getter serializes the FILTERED internal list.
        let client = build_client(false);
        let lan = std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 53));
        let public = std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));
        client.test_apply_push(&rvpn_core::protocol::VirtualIp {
            ipv4: Some(std::net::Ipv4Addr::new(10, 200, 0, 2)),
            ipv6: None,
            gateway_ip: None,
            dns_servers: vec![public, lan],
            internal_dns_servers: vec![lan],
            mtu: 1500,
        });
        *TUN_CLIENT.lock().unwrap() = Some(client);
        assert_eq!(
            read_getter(),
            "[\"10.0.0.53\"]",
            "the getter serializes the FILTERED internal list — not dns_servers (i3), never a constant (i4)"
        );

        // The fell-back wrapper reads the same static: no
        // client reads 0; custom + no usable entries reads 1; usable
        // custom and server mode read 0.
        *TUN_CLIENT.lock().unwrap() = None;
        assert_eq!(rvpn_tun_dns_custom_fell_back(), 0, "no client reads 0 (f2)");
        *TUN_CLIENT.lock().unwrap() = Some(build_client_tuned(false, Some("custom"), vec![]));
        assert_eq!(
            rvpn_tun_dns_custom_fell_back(),
            1,
            "custom mode with an empty list fell back"
        );
        *TUN_CLIENT.lock().unwrap() = Some(build_client_tuned(
            false,
            Some("custom"),
            vec!["192.168.0.53".to_string()],
        ));
        assert_eq!(
            rvpn_tun_dns_custom_fell_back(),
            1,
            "custom mode with a refused-only list fell back"
        );
        *TUN_CLIENT.lock().unwrap() = Some(build_client_tuned(
            false,
            Some("custom"),
            vec!["9.9.9.9".to_string()],
        ));
        assert_eq!(
            rvpn_tun_dns_custom_fell_back(),
            0,
            "usable custom resolvers: no fallback"
        );
        *TUN_CLIENT.lock().unwrap() = Some(build_client_tuned(false, Some("server"), vec![]));
        assert_eq!(
            rvpn_tun_dns_custom_fell_back(),
            0,
            "server mode never fell back"
        );
        *TUN_CLIENT.lock().unwrap() = prev;
    }

    /// A restart with dead DNS dials the persisted last-good IP for the
    /// configured host; a working resolution wins over the file.
    #[test]
    fn ios_client_uses_persisted_server_ip_only_when_dns_is_dead() {
        let dir = tempfile::tempdir().unwrap();
        let ik_path = dir.path().join("identity.key");
        rvpn_core::crypto::IdentityKey::generate()
            .save(&ik_path)
            .unwrap();
        let bundle_path = dir.path().join("bundle.json");
        let bundle = rvpn_core::crypto::X3DHResponder::new().get_public_bundle();
        std::fs::write(&bundle_path, serde_json::to_string(&bundle).unwrap()).unwrap();
        let bundle_path = bundle_path.to_string_lossy().into_owned();
        let host = "dead-dns.invalid";
        let persisted = std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 4, 4));
        crate::ffi::store_last_server_ip(&ik_path, host, persisted);

        let mk = |server_address: &str| TunConfig {
            server_address: server_address.to_string(),
            identity_key_path: ik_path.to_string_lossy().into_owned(),
            prekey_bundle_path: bundle_path.clone(),
            dns_servers: vec![],
            dns_mode: None,
            physical_dns_servers: vec![],
            bypass_networks: vec![],
            mtu: 1420,
            split_tunnel_enabled: false,
            builtin_bypass_countries: vec![],
            bypass_domains: vec![],
            tunnel_domains: vec![],
            block_ads: false,
            dns_bind_addr: "127.0.0.1:5353".to_string(),
            enable_dns_proxy: false,
            stealth_fingerprint: None,
            server_identity_pin: None,
            signed_x25519_seen: false,
            trust_on_first_use: true,
            country_ips_file: None,
            extra_servers: vec![],
            routing: std::collections::HashMap::new(),
        };

        // Dead DNS: the .invalid name never resolves — the persisted IP
        // for THIS host is the dial target.
        let client =
            IosTunClient::new(&mk("dead-dns.invalid:443/tun"), test_runtime_handle()).unwrap();
        assert_eq!(client.server_ip(), Some(persisted));

        // A successful resolution wins over the file (and a stale entry
        // for a different host is never used).
        let client2 = IosTunClient::new(&mk("127.0.0.1:443/tun"), test_runtime_handle()).unwrap();
        assert_eq!(
            client2.server_ip(),
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        );
    }
}

#[cfg(test)]
mod gate_entry_clear_tests {
    // Gate verification for rvpn-core PR #84 — Maya's condition 2
    // ("clear at entry", posted 2026-12-12), executed 2026-12-13 by Lucy.
    //
    // Every attempt entry point clears LAST_ERROR at the top, so an attempt
    // that fails with an error that never sets text (Maya's example: no
    // network before the handshake) leaves the slot EMPTY — never the
    // previous attempt's mismatch. The no-client start failure is the
    // host-runnable instance of "fails before the handshake, writes no text":
    // rvpn_tun_start returns ERROR_NOT_INITIALIZED without touching LAST_ERROR.
    use super::*;

    const STALE_MISMATCH: &str = "IDENTITY_MISMATCH expected=ik:1:old actual=ik:1:new";

    fn slot() -> Option<String> {
        LAST_ERROR.lock().unwrap().clone()
    }

    #[test]
    fn start_entry_clears_and_no_text_failure_leaves_slot_empty() {
        let _hold = crate::dns_server::runtime_statics_mutex()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        super::rvpn_tun_destroy();

        // Attempt 1 leaves a terminal mismatch marker behind.
        set_last_error(STALE_MISMATCH);
        assert_eq!(slot().as_deref(), Some(STALE_MISMATCH));

        // Attempt 2: the entry point clears at the top, then fails (no
        // client installed) without writing any error text.
        let rc = unsafe { super::rvpn_tun_start() };
        assert_eq!(rc, super::ERROR_NOT_INITIALIZED);
        assert_eq!(
            slot(),
            None,
            "after a no-text failure the slot must be empty — never the stale mismatch"
        );

        // Retry re-entry: the guarantee holds every time the entry runs.
        set_last_error(STALE_MISMATCH);
        let rc = unsafe { super::rvpn_tun_start() };
        assert_eq!(rc, super::ERROR_NOT_INITIALIZED);
        assert_eq!(slot(), None);

        super::rvpn_tun_destroy();
        crate::dns_server::reset_physical_dns_runtime();
    }

    #[test]
    fn create_entry_clears_and_failed_create_reports_empty_or_new_reason() {
        let _hold = crate::dns_server::runtime_statics_mutex()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        super::rvpn_tun_destroy();

        set_last_error(STALE_MISMATCH);
        let json = serde_json::json!({
            "serverAddress": "vpn.example.com",
            "identityKeyPath": "/nonexistent/ik",
            "prekeyBundlePath": "/nonexistent/pb",
        })
        .to_string();
        let c = std::ffi::CString::new(json).unwrap();
        let rc = unsafe { super::rvpn_tun_create(c.as_ptr()) };
        assert_ne!(rc, super::SUCCESS, "missing key files fail the create");
        assert_ne!(
            slot().as_deref(),
            Some(STALE_MISMATCH),
            "the stale mismatch must be gone after the entry point ran"
        );

        super::rvpn_tun_destroy();
        crate::dns_server::reset_physical_dns_runtime();
    }
}
