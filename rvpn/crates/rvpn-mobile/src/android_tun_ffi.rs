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

// Android Direct TUN FFI - FFI bridge for AndroidTunClient
//
// Uses jni 0.21 crate for JNI string handling

use std::ffi::{c_char, c_int, CString};
use std::sync::Arc;

use parking_lot::Mutex;

// JNI types are only available on Android
#[cfg(target_os = "android")]
use jni::sys::{jclass, jobject, jstring};
#[cfg(target_os = "android")]
use jni::JNIEnv;
#[cfg(target_os = "android")]
use jni_sys::JNIEnv as RawJNIEnv;

/// Helper to create a JNIEnv wrapper from a raw JNI env pointer.
/// The JVM passes raw `*mut jni_sys::JNIEnv` pointers, not `&mut JNIEnv` references.
#[cfg(target_os = "android")]
unsafe fn make_env(env_ptr: *mut RawJNIEnv) -> JNIEnv<'static> {
    // Safety: The JVM guarantees the pointer is valid during the JNI call.
    // We use 'static lifetime because the env pointer is only valid for this call.
    JNIEnv::from_raw(env_ptr as *mut _)
        .expect("JNIEnv::from_raw failed - NULL or invalid env pointer")
}

// Raw Android log functions for debugging (works in release builds)
#[cfg(target_os = "android")]
extern "C" {
    fn __android_log_write(prio: i32, tag: *const c_char, msg: *const c_char) -> i32;
}

#[cfg(target_os = "android")]
fn android_log(tag: &str, msg: &str, prio: i32) {
    if let (Ok(tag_c), Ok(msg_c)) = (CString::new(tag), CString::new(msg)) {
        unsafe { __android_log_write(prio, tag_c.as_ptr(), msg_c.as_ptr()) };
    }
}

#[cfg(target_os = "android")]
macro_rules! logcat_info {
    ($($arg:tt)*) => {
        android_log("rvpn_mobile", &format!($($arg)*), 4); // ANDROID_LOG_INFO
    };
}

#[cfg(target_os = "android")]
macro_rules! logcat_error {
    ($($arg:tt)*) => {
        android_log("rvpn_mobile", &format!("ERROR: {}", format!($($arg)*)), 6); // ANDROID_LOG_ERROR
    };
}

// For non-Android builds, use opaque pointer types for compilation
#[cfg(not(target_os = "android"))]
type JNIEnv = ();
#[cfg(not(target_os = "android"))]
type JClass = *const u8;
#[cfg(not(target_os = "android"))]
type JString = *const u8;

use crate::android_tun::AndroidTunClient;
#[cfg(feature = "dns")]
use crate::dns_server::DnsServer;
#[cfg(feature = "dns")]
use crate::doh_client::DohClient;
use crate::ffi::TunConfig;
#[cfg(feature = "dns")]
use crate::flow_connector::FlowConnectorConfig;
use base64::Engine;
use rvpn_core::crypto::IdentityKey;
use rvpn_split_tunnel::DnsResolver;
use rvpn_split_tunnel::SplitTunnel;

// ============================================================================
// Global State
// ============================================================================

// Use Mutex<Option> instead of OnceCell so we can clear and recreate on reconnect.
/// Creation in progress: two concurrent creates must not both pass
/// the already-created check (each would reset the runtime state and
/// build its own client).
static TUN_CLIENT_CREATING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static TUN_CLIENT: parking_lot::Mutex<Option<Arc<AndroidTunClient>>> =
    parking_lot::Mutex::new(None);
// The tokio Runtime is owned HERE (the FFI/lifecycle boundary), never by the
// client or any session: tasks spawned on it capture Arc<AndroidServerSession>,
// and if the Runtime were transitively reachable from those Arcs, dropping the
// last ref on a worker thread would panic in BlockingPool::shutdown (the iOS
// crash of 2026-07-03 — see the runtime-ownership section in AGENTS.md).
// rvpnTunDestroy drops TUN_CLIENT first, then this, from the Kotlin calling
// thread (outside any tokio context), which is safe.
static TUN_RUNTIME: parking_lot::Mutex<Option<tokio::runtime::Runtime>> =
    parking_lot::Mutex::new(None);
static LAST_ERROR: Mutex<String> = Mutex::new(String::new());
static DNS_PROXY_PORT: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
static TRACING_INITIALIZED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

// ============================================================================
// Core Runtime Functions
// ============================================================================

#[no_mangle]
pub extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnInitialize() -> c_int {
    // Only initialize once. Do NOT call tracing_subscriber::init() here —
    // it calls set_global_default() which panics if a subscriber is already set.
    // On Android, MIUI/Xiaomi system components often initialize logging before
    // our app starts, causing a panic when we try to set our own subscriber.
    //
    // Instead, we use tracing-log to bridge tracing to the log crate,
    // which outputs to stderr → logcat System.err on Android.
    if TRACING_INITIALIZED
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        )
        .is_err()
    {
        return SUCCESS;
    }

    // Initialize tracing-log bridge (safe — doesn't call set_global_default)
    // This allows tracing macros to output via the log crate → stderr → logcat
    let _ = tracing_log::LogTracer::init();

    SUCCESS
}

pub(crate) fn set_last_error(msg: &str) {
    let mut guard = LAST_ERROR.lock();
    *guard = msg.to_string();
}

/// Get the last error message as a JNI String.
/// This is the public JNI entry point called from Kotlin's RustVPNCore.rvpnLastError().
#[cfg(target_os = "android")]
#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnLastError(
    env_ptr: *mut jni_sys::JNIEnv,
    _class: jclass,
) -> jobject {
    // Convert raw JNI env pointer to JNIEnv wrapper
    let env = make_env(env_ptr);

    // Clear any pending JNI exception before creating a new string
    let _ = env.exception_clear();

    let msg = LAST_ERROR.lock();
    let text = if msg.is_empty() { "" } else { &*msg };

    match env.new_string(text) {
        Ok(s) => s.into_raw(),
        Err(e) => {
            // If we can't create a JString, clear the exception and return null.
            // Kotlin will receive null and the caller should handle it gracefully.
            let _ = env.exception_clear();
            logcat_error!("rvpnLastError: new_string failed for '{}': {:?}", text, e);
            std::ptr::null_mut()
        }
    }
}

/// Write the last error string into a pre-allocated buffer.
/// This is an alternative buffer-based API.
///
/// # Safety
/// - `buffer` must point to a valid buffer of at least `buffer_len` bytes
/// - `out_len` must point to a valid c_int
#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnGetLastErrorString(
    buffer: *mut c_char,
    buffer_len: c_int,
    out_len: *mut c_int,
) -> c_int {
    if buffer.is_null() || out_len.is_null() || buffer_len <= 0 {
        return -1;
    }

    let msg = LAST_ERROR.lock();
    if msg.is_empty() {
        *out_len = 0;
        return 0;
    }

    let bytes = msg.as_bytes();
    let total_len = bytes.len() + 1; // +1 for null terminator

    if total_len > buffer_len as usize {
        *out_len = -1;
        return -1;
    }

    let buf = std::slice::from_raw_parts_mut(buffer as *mut u8, buffer_len as usize);
    buf[..bytes.len()].copy_from_slice(bytes);
    buf[bytes.len()] = 0; // null terminator
    *out_len = total_len as c_int;

    0 // success
}

#[no_mangle]
pub extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnNetworkChanged(
    _env: *mut jni_sys::JNIEnv,
    _class: jclass,
    has_internet: c_int,
) -> c_int {
    logcat_info!(
        "[Android_TUN_FFI] rvpnNetworkChanged(has_internet={}) called",
        has_internet
    );

    // Only request a reconnect when internet is available. On the loss
    // side, letting the read/keepalive timeouts fire naturally is fine —
    // request_reconnect() during a real outage would just waste attempts.
    // When we regain internet (or switch WiFi↔5G/roam networks) we want
    // the tunnel to drop its half-dead socket and start fresh.
    // Fail closed on a network move (option B): the
    // physical DNS list belongs to the OLD network — on the new one
    // the same private address can be a different host. Clear it;
    // Kotlin reports the new underlying network's DNS via
    // rvpnUpdatePhysicalDns from onLinkPropertiesChanged.
    crate::dns_server::clear_physical_dns_runtime();
    if has_internet == 1 {
        if let Some(client) = TUN_CLIENT.lock().clone() {
            client.request_reconnect();
        }
    }
    SUCCESS
}

#[no_mangle]
pub extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnPing() -> c_int {
    logcat_info!("[Android_TUN_FFI] rvpnPing() called - JNI working!");
    42
}

// Error codes
const SUCCESS: c_int = 0;
/// TOFU pin mismatch (see ios_tun_ffi.rs for the same code). The Kotlin
/// side splits `rvpnLastError()` on `expected=...` / `actual=...` to
/// populate the mismatch dialog.
const ERROR_IDENTITY_MISMATCH: c_int = -20;
#[allow(dead_code)]
const ERROR_NULL_POINTER: c_int = -1;
const ERROR_NOT_INITIALIZED: c_int = -1;
#[allow(dead_code)]
const ERROR_ALREADY_RUNNING: c_int = -1;
const ERROR_INVALID_CONFIG: c_int = -1;
const ERROR_QUEUE_FULL: c_int = -2;
const ERROR_NO_DATA: c_int = -3;

// ============================================================================
// Mobile Config (Legacy Format)
// ============================================================================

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
    /// Explicit DNS choice per profile (public #66 Android parity):
    /// "server" | "custom"; absent keeps the legacy behaviour (a
    /// non-empty dns_servers list implies custom).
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
    "127.0.0.1:5353".to_string()
}

// ============================================================================
// JNI String Conversion Helper
// ============================================================================

/// Safely convert a JNI string to a Rust String using raw JNI sys calls.
/// This avoids lifetime issues with JString wrappers.
#[cfg(target_os = "android")]
unsafe fn jstring_to_rust(env_ptr: *mut RawJNIEnv, jstr: jstring) -> Option<String> {
    if env_ptr.is_null() {
        logcat_error!("jstring_to_rust: null env pointer");
        return None;
    }
    if jstr.is_null() {
        logcat_error!("jstring_to_rust: null jstring");
        return None;
    }

    let iface = &**env_ptr;
    let get_string_utf_chars = iface.GetStringUTFChars.unwrap();
    let release_string_utf_chars = iface.ReleaseStringUTFChars.unwrap();

    let ptr = get_string_utf_chars(env_ptr, jstr, std::ptr::null_mut());
    if ptr.is_null() {
        logcat_error!("jstring_to_rust: GetStringUTFChars returned NULL");
        return None;
    }

    let cstr = std::ffi::CStr::from_ptr(ptr);
    let result = cstr.to_string_lossy().into_owned();
    release_string_utf_chars(env_ptr, jstr, ptr);
    Some(result)
}

/// Write a Rust string into a pre-allocated buffer from Kotlin.
/// Returns the number of bytes written (including null terminator), or -1 on error.
///
/// # Safety
/// - `buffer` must point to a valid buffer of at least `buffer_len` bytes
/// - `out_len` must point to a valid c_int
#[cfg(target_os = "android")]
#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnWriteStringToBuffer(
    env_ptr: *mut jni_sys::JNIEnv,
    _class: jclass,
    rust_string: jstring,
    buffer: *mut c_char,
    buffer_len: c_int,
    out_len: *mut c_int,
) -> c_int {
    if buffer.is_null() || out_len.is_null() || buffer_len <= 0 {
        return -1;
    }

    let rust_str = match jstring_to_rust(env_ptr, rust_string) {
        Some(s) => s,
        None => {
            logcat_error!(
                "[Android_TUN_FFI] rvpnWriteStringToBuffer: failed to get string from JNI"
            );
            return -1;
        }
    };

    let bytes = rust_str.as_bytes();
    let total_len = bytes.len() + 1; // +1 for null terminator

    if total_len > buffer_len as usize {
        logcat_error!(
            "[Android_TUN_FFI] rvpnWriteStringToBuffer: string too large ({} > {})",
            total_len,
            buffer_len
        );
        *out_len = -1;
        return -1;
    }

    let buf = std::slice::from_raw_parts_mut(buffer as *mut u8, buffer_len as usize);
    buf[..bytes.len()].copy_from_slice(bytes);
    buf[bytes.len()] = 0; // null terminator
    *out_len = total_len as c_int;

    0 // success
}

// ============================================================================
// VPN Start/Stop Functions
// ============================================================================

#[cfg(target_os = "android")]
/// Update the physical network's DNS servers while the tunnel runs
/// (option B, #79): Kotlin calls this from onLinkPropertiesChanged of
/// the UNDERLYING network (never the VPN network) with a JSON array of
/// IP literals, optional port.
/// Returns 0 on success (including "no DNS proxy running"), -1 on a
/// malformed argument.
#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnUpdatePhysicalDns(
    env_ptr: *mut jni_sys::JNIEnv,
    _class: jclass,
    servers_json: jstring,
) -> c_int {
    let json_str = match jstring_to_rust(env_ptr, servers_json) {
        Some(s) => s,
        None => {
            set_last_error("Invalid JNI string");
            return ERROR_INVALID_CONFIG;
        }
    };
    let raw: Vec<String> = match serde_json::from_str(&json_str) {
        Ok(v) => v,
        Err(e) => {
            set_last_error(&format!("servers_json is not a string array: {e}"));
            return ERROR_INVALID_CONFIG;
        }
    };
    // Panics must not cross the FFI boundary (same as the other entry
    // points).
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::dns_server::update_physical_dns_runtime(
            crate::dns_server::DnsServer::parse_physical_dns_servers(&raw),
        );
    }));
    if result.is_err() {
        set_last_error("panic in rvpnUpdatePhysicalDns");
        return ERROR_INVALID_CONFIG;
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnStart(
    env_ptr: *mut jni_sys::JNIEnv,
    _class: jclass,
    config_json: jstring,
) -> c_int {
    logcat_info!("[Android_TUN_FFI] rvpnStart() called");

    let json_str = match jstring_to_rust(env_ptr, config_json) {
        Some(s) => s,
        None => {
            logcat_error!("[Android_TUN_FFI] Failed to get string from JNI");
            set_last_error("Invalid JNI string");
            return ERROR_INVALID_CONFIG;
        }
    };

    let mobile_config: MobileConfig = match serde_json::from_str(&json_str) {
        Ok(c) => c,
        Err(e) => {
            set_last_error(&format!("Failed to parse config JSON: {}", e));
            return ERROR_INVALID_CONFIG;
        }
    };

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

    let tun_config = TunConfig {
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
        // See ios_tun_ffi.rs — legacy `server_fingerprint` now routes into
        // the TOFU pin slot, not the stealth ClientHello selector.
        stealth_fingerprint: None,
        server_identity_pin: mobile_config.server_fingerprint,
        signed_x25519_seen: false,
        trust_on_first_use: mobile_config.trust_on_first_use.unwrap_or(true),
        country_ips_file: mobile_config.country_ips_file,
        // The legacy MobileConfig format predates multi-server routing;
        // profiles with exit servers go through rvpnTunCreate (full TunConfig
        // JSON) instead.
        extra_servers: Vec::new(),
        routing: Default::default(),
    };

    let tun_json = match serde_json::to_string(&tun_config) {
        Ok(j) => j,
        Err(e) => {
            set_last_error(&format!("Failed to serialize TunConfig: {}", e));
            return ERROR_INVALID_CONFIG;
        }
    };

    let create_result = create_tun_client_impl(&tun_json);
    if create_result != 0 {
        set_last_error("Failed to create TUN client");
        return ERROR_INVALID_CONFIG;
    }

    let start_result = Java_com_rvpn_client_core_RustVPNCore_rvpnTunStart();
    if start_result != 0 {
        set_last_error("Failed to start TUN client");
        return ERROR_INVALID_CONFIG;
    }

    logcat_info!("[Android_TUN_FFI] rvpnStart() - delegated to Direct TUN successfully");
    SUCCESS
}

#[no_mangle]
pub extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnStop() -> c_int {
    logcat_info!("[Android_TUN_FFI] rvpnStop() called");
    Java_com_rvpn_client_core_RustVPNCore_rvpnTunStop();
    Java_com_rvpn_client_core_RustVPNCore_rvpnTunDestroy();
    logcat_info!("[Android_TUN_FFI] rvpnStop() - TUN client stopped");
    SUCCESS
}

// ============================================================================
// DNS Proxy for Direct TUN Mode
// ============================================================================

#[cfg(feature = "dns")]
async fn start_dns_proxy_for_direct_tun(client: &Arc<AndroidTunClient>) -> anyhow::Result<()> {
    use std::sync::Arc;

    logcat_info!(
        "[Android_TUN_FFI] Starting DNS proxy on {} (enable_dns_proxy={})",
        client.get_dns_bind_addr(),
        client.is_dns_proxy_enabled()
    );

    if !client.is_dns_proxy_enabled() {
        logcat_info!("[Android_TUN_FFI] DNS proxy disabled in config, skipping");
        return Ok(());
    }

    let server_host = client.server_host().to_string();
    let server_port = client.server_port();
    let base_path = client.server_path();

    let dns_path = format!(
        "{}/dns",
        base_path.trim_end_matches("/tun").trim_end_matches('/')
    );

    // The proxy plan comes from the client's effective_dns_servers
    // : legacy profiles, mixed case and whitespace behave
    // identically here, in the FFI getter and in the app notice.
    let plan = client.dns_proxy_plan();

    // Custom mode (public #66): Tunnel-decision queries go to the
    // user's own resolvers through the tunnel — the DoH /dns legs are
    // NOT started at all: the server must not see a live
    // /dns session that carries no queries). Mirrors the custom branch
    // of the Apple core's ios_tun_ffi.rs::start_dns_proxy_for_direct_tun.
    let custom_dns_client = match &plan {
        crate::android_tun::DnsProxyPlan::Custom(resolvers) => {
            match crate::tunnel_dns::TunnelDnsClient::new(
                resolvers.clone(),
                client.primary_tunnel_ip(),
                client.dns_demux(),
                crate::tunnel_dns::android_session_uplink(client, client.runtime_handle()),
            ) {
                Ok(client) => {
                    logcat_info!(
                        "[Android_TUN_FFI] DNS proxy: custom mode, user resolvers {resolvers:?}"
                    );
                    Some(Arc::new(client))
                }
                Err(e) => {
                    // effective_dns_servers already filtered the list;
                    // unreachable — treat like the fell-back case.
                    logcat_error!(
                        "[Android_TUN_FFI] custom resolver list refused by the client: {e}; using the server leg"
                    );
                    None
                }
            }
        }
        crate::android_tun::DnsProxyPlan::Server => None,
    };

    let flow_config = FlowConnectorConfig {
        server_host: server_host.clone(),
        server_port,
        server_path: dns_path.clone(),
        tls_fingerprint: client.tls_fingerprint(),
        identity_key: Arc::new(client.identity_key().clone()),
        server_bundle: client.server_bundle().clone(),
        security: client.default_security(),
    };

    // #79: build the DoH client only when server DoH legs are
    // actually used. DohClient::new does a blocking system lookup of
    // the server hostname — a resolver path custom mode must not use.
    let doh_client = custom_dns_client
        .is_none()
        .then(|| Arc::new(DohClient::new(flow_config, dns_path)));
    if let Some(doh_client) = &doh_client {
        doh_client.clone().start_cleanup_task();
        doh_client.start().await?;

        logcat_info!(
            "[Android_TUN_FFI] DoH client started, connecting to {}/dns",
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
    // the exit servers' own hostnames must always bypass the tunnel
    // in the DNS layer, in EVERY mode — the reconnect path resolves them
    // while the tunnel is down. Independent of the DoH-leg decision.
    let server_hostnames: Vec<String> = crate::android_tun::proxy_server_hostnames(
        client.server_host(),
        extra_dns_info
            .iter()
            .map(|(_, host, _, _, _, _)| host.clone())
            .collect(),
    );
    // custom mode starts no /dns legs at all, not even per-exit.
    let extra_dns_info = crate::android_tun::doh_legs_for_plan(&plan, extra_dns_info);
    for (name, host, port, base_path, bundle, security) in extra_dns_info {
        let dns_path = format!(
            "{}/dns",
            base_path.trim_end_matches("/tun").trim_end_matches('/')
        );
        let flow_config = FlowConnectorConfig {
            server_host: host,
            server_port: port,
            server_path: dns_path.clone(),
            tls_fingerprint: client.tls_fingerprint(),
            identity_key: Arc::new(client.identity_key().clone()),
            server_bundle: bundle,
            security,
        };
        let doh = Arc::new(DohClient::new(flow_config, dns_path));
        doh.clone().start_cleanup_task();
        match doh.start().await {
            Ok(()) => {
                logcat_info!("[Android_TUN_FFI] DoH client for exit '{}' started", name);
                extra_doh_clients.insert(name, doh);
            }
            Err(e) => {
                logcat_error!(
                    "[Android_TUN_FFI] DoH client for exit '{}' failed to start: {}",
                    name,
                    e
                );
            }
        }
    }

    let split_tunnel_config = rvpn_split_tunnel::SplitTunnelConfig {
        enabled: client.is_split_tunnel_enabled(),
        builtin_bypass_countries: client.get_builtin_bypass_countries().to_vec(),
        bypass_networks: client.get_bypass_networks().to_vec(),
        block_ads: client.is_block_ads_enabled(),
        ..Default::default()
    };

    logcat_info!(
        "[Android_TUN_FFI] Split tunnel config: countries={:?}, bypass_networks={}, block_ads={}",
        split_tunnel_config.builtin_bypass_countries,
        split_tunnel_config.bypass_networks.len(),
        split_tunnel_config.block_ads
    );

    let dns_resolver =
        std::sync::Arc::new(DnsResolver::new(true, 14400, 1000, false, true, vec![]));
    dns_resolver.start_cleanup_task();
    let split_tunnel = SplitTunnel::new(split_tunnel_config, dns_resolver).await?;

    let mut dns_server = DnsServer::with_doh_option(
        split_tunnel,
        doh_client,
        client.get_dns_bind_addr().to_string(),
    );
    dns_server.set_server_hostnames(server_hostnames);
    // Option B (#79): the physical network's DNS servers, read by the
    // app from the underlying network's link properties (never the VPN
    // network's). In custom mode, bypass lookups go to exactly these
    // over the physical interface.
    dns_server.set_physical_dns(crate::dns_server::DnsServer::parse_physical_dns_servers(
        client.config_physical_dns_servers(),
    ));

    // Custom mode wiring (the plan was computed above, the
    // user's own resolvers resolve via tunnel injection — queries never
    // reach the server's /dns. Routed names go through their exit's
    // session : the hook lazily starts the exit session and returns
    // an uplink bound to it.
    if let Some(custom_client) = custom_dns_client {
        let weak = Arc::downgrade(client);
        let exit_uplink: Arc<dyn Fn(&str) -> Option<crate::tunnel_dns::Uplink> + Send + Sync> =
            Arc::new(move |exit: &str| {
                let client = weak.upgrade()?;
                client.ensure_session_started(exit);
                let session = client.session_for_exit(exit)?;
                let uplink: crate::tunnel_dns::Uplink = Arc::new(move |packet: Vec<u8>| {
                    let session = Arc::clone(&session);
                    Box::pin(async move {
                        // F2 (gate): no tunnel IP yet — fail fast as
                        // NotReady (never marks the resolver) instead of
                        // stashing into pending_uplink, where the query
                        // would time out (demoting the resolver for
                        // EVERY exit) and then go out late as a stray.
                        if session.get_tunnel_ip().is_none() {
                            return Err(anyhow::Error::new(
                                crate::tunnel_dns::QueryFailure::NotReady,
                            ));
                        }
                        session
                            .enqueue_uplink(packet)
                            .map_err(|e| anyhow::anyhow!("exit uplink closed: {e}"))
                    })
                });
                Some(uplink)
            });
        dns_server.set_custom_dns(custom_client);
        dns_server.set_custom_exit_uplink(exit_uplink);
    }

    // Wire multi-server routing into the DNS layer. The pre-warm hook holds
    // a Weak<AndroidTunClient> so the DNS proxy task never keeps the client
    // (or transitively the runtime's tasks) alive after rvpnTunDestroy.
    if let (Some(router), Some(route_map)) = (client.router(), client.route_map()) {
        let weak = Arc::downgrade(client);
        let prewarm: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(move |exit: &str| {
            if let Some(client) = weak.upgrade() {
                client.ensure_session_started(exit);
            }
        });
        dns_server.set_multi_exit(router, extra_doh_clients, route_map, prewarm);
        logcat_info!("[Android_TUN_FFI] DNS proxy: multi-server exit routing enabled");
    }
    let dns_server = Arc::new(dns_server);

    logcat_info!(
        "[Android_TUN_FFI] DNS server created, starting on {}",
        client.get_dns_bind_addr()
    );

    dns_server
        .run_with_ready(|addr| {
            DNS_PROXY_PORT.store(i32::from(addr.port()), std::sync::atomic::Ordering::Release);
            logcat_info!("[Android_TUN_FFI] DNS proxy ready on {}", addr);
        })
        .await
}

#[cfg(not(feature = "dns"))]
async fn start_dns_proxy_for_direct_tun(_client: &Arc<AndroidTunClient>) -> anyhow::Result<()> {
    logcat_info!("[Android_TUN_FFI] DNS proxy not available (dns feature disabled)");
    Ok(())
}

// ============================================================================
// TUN Client Functions
// ============================================================================

#[cfg(target_os = "android")]
#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnTunCreate(
    env_ptr: *mut jni_sys::JNIEnv,
    _class: jclass,
    config_json: jstring,
) -> c_int {
    logcat_info!("rvpnTunCreate() called");

    let json_str = match jstring_to_rust(env_ptr, config_json) {
        Some(s) => {
            logcat_info!("Config JSON received ({} bytes)", s.len());
            s
        }
        None => {
            logcat_error!("Failed to get config string from JNI");
            set_last_error("Invalid config JSON - JNI string conversion failed");
            return ERROR_INVALID_CONFIG;
        }
    };

    // Use catch_unwind to prevent panics from crossing the FFI boundary
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        create_tun_client_impl(&json_str)
    }));

    match result {
        Ok(code) => {
            logcat_info!("rvpnTunCreate returning: {}", code);
            code
        }
        Err(panic_info) => {
            let msg = if let Some(s) = panic_info.downcast_ref::<&str>() {
                s.to_string()
            } else if let Some(s) = panic_info.downcast_ref::<String>() {
                s.clone()
            } else {
                "Unknown panic in rvpnTunCreate".to_string()
            };
            logcat_error!("Panic in rvpnTunCreate: {}", msg);
            set_last_error(&format!("Panic: {}", msg));
            ERROR_INVALID_CONFIG
        }
    }
}

fn create_tun_client_impl(json_str: &str) -> c_int {
    logcat_info!("create_tun_client_impl() called");

    let config: TunConfig = match serde_json::from_str::<TunConfig>(json_str) {
        Ok(c) => {
            logcat_info!(
                "Config parsed: server={}, identity={}, prekey={}",
                c.server_address,
                c.identity_key_path,
                c.prekey_bundle_path
            );
            c
        }
        Err(e) => {
            logcat_error!("Failed to parse config JSON: {}", e);
            set_last_error(&format!("Failed to parse config JSON: {}", e));
            return ERROR_INVALID_CONFIG;
        }
    };

    if config.server_address.is_empty() {
        logcat_error!("server_address is required");
        set_last_error("server_address is required");
        return ERROR_INVALID_CONFIG;
    }
    if config.identity_key_path.is_empty() {
        logcat_error!("identity_key_path is required");
        set_last_error("identity_key_path is required");
        return ERROR_INVALID_CONFIG;
    }
    if config.prekey_bundle_path.is_empty() {
        logcat_error!("prekey_bundle_path is required");
        set_last_error("prekey_bundle_path is required");
        return ERROR_INVALID_CONFIG;
    }

    logcat_info!("Validating file paths...");

    // Check if identity key file exists
    if !std::path::Path::new(&config.identity_key_path).exists() {
        logcat_error!("Identity key file not found: {}", config.identity_key_path);
        set_last_error(&format!(
            "Identity key file not found: {}",
            config.identity_key_path
        ));
        return ERROR_INVALID_CONFIG;
    }

    // Check if prekey bundle file exists
    if !std::path::Path::new(&config.prekey_bundle_path).exists() {
        logcat_error!(
            "Prekey bundle file not found: {}",
            config.prekey_bundle_path
        );
        set_last_error(&format!(
            "Prekey bundle file not found: {}",
            config.prekey_bundle_path
        ));
        return ERROR_INVALID_CONFIG;
    }

    logcat_info!("Files validated, creating AndroidTunClient...");

    {
        let existing = TUN_CLIENT.lock().clone();
        if let Some(client) = existing {
            if client.any_session_running() {
                logcat_info!("[WARN]  TUN client already created");
                return SUCCESS;
            }
            // A started-then-stopped client is reused, but the new
            // start must not keep the old network's report. A
            // created-but-never-started client keeps any report
            // delivered between create and start.
            if client.take_started_then_stopped() {
                crate::dns_server::reset_physical_dns_runtime();
                logcat_info!(
                    "[WARN]  TUN client was started and stopped; reusing with a fresh runtime state"
                );
            }
            return SUCCESS;
        }
    }

    // Claim creation: the already-created check above releases the
    // lock before the client is built, so two concurrent creates
    // could otherwise both pass it and both reset. The guard releases
    // the claim on every exit path, success or error.
    struct CreatingGuard;
    impl Drop for CreatingGuard {
        fn drop(&mut self) {
            TUN_CLIENT_CREATING.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
    if TUN_CLIENT_CREATING
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        )
        .is_err()
    {
        logcat_info!("[WARN]  TUN client creation already in progress");
        return SUCCESS;
    }
    let _creating = CreatingGuard;
    {
        let existing = TUN_CLIENT.lock().clone();
        if let Some(client) = existing {
            if client.any_session_running() {
                logcat_info!("[WARN]  TUN client already created");
                return SUCCESS;
            }
            // Started-then-stopped: reuse with a fresh runtime state
            // (see the first check above).
            if client.take_started_then_stopped() {
                crate::dns_server::reset_physical_dns_runtime();
            }
            return SUCCESS;
        }
    }

    // Only a client actually created below gets a fresh runtime state:
    // the reset and the proxy-port re-init run AFTER the
    // already-created check, so a repeat rvpnStart/rvpnTunCreate can
    // never wipe the running session's report, tunnel context or
    // proxy port.
    crate::dns_server::reset_physical_dns_runtime();
    DNS_PROXY_PORT.store(0, std::sync::atomic::Ordering::Release);

    // Use catch_unwind to prevent panics from crossing the FFI boundary
    logcat_info!("Calling AndroidTunClient::new...");

    // Create the tokio runtime HERE (FFI/lifecycle boundary) and hand the
    // client only a Handle — see the TUN_RUNTIME comment above.
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .thread_name("rvpn-android-tun")
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            logcat_error!("Failed to create Tokio runtime: {}", e);
            set_last_error(&format!("Failed to create Tokio runtime: {}", e));
            return ERROR_INVALID_CONFIG;
        }
    };
    let handle = runtime.handle().clone();

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        AndroidTunClient::new(&config, handle)
    }));

    let client = match result {
        Ok(Ok(c)) => {
            logcat_info!("AndroidTunClient::new succeeded");
            Arc::new(c)
        }
        Ok(Err(e)) => {
            // Detect TOFU pin mismatch so we can hand Kotlin the two pins
            // via a parseable last-error prefix instead of embedding them
            // in prose. See ios_tun_ffi.rs for the same shape.
            if let Some(rvpn_core::Error::ServerIdentityMismatch { expected, actual }) =
                e.downcast_ref::<rvpn_core::Error>()
            {
                logcat_error!(
                    "AndroidTunClient::new refused: server identity mismatch expected={} actual={}",
                    expected,
                    actual
                );
                set_last_error(&format!(
                    "IDENTITY_MISMATCH expected={} actual={}",
                    expected, actual
                ));
                return ERROR_IDENTITY_MISMATCH;
            }
            logcat_error!("AndroidTunClient::new failed: {}", e);
            set_last_error(&format!("Failed to create TUN client: {}", e));
            return ERROR_INVALID_CONFIG;
        }
        Err(panic_info) => {
            let msg = if let Some(s) = panic_info.downcast_ref::<&str>() {
                s.to_string()
            } else if let Some(s) = panic_info.downcast_ref::<String>() {
                s.clone()
            } else {
                "Unknown panic in AndroidTunClient::new".to_string()
            };
            logcat_error!("Panic in AndroidTunClient::new: {}", msg);
            set_last_error(&format!("Panic creating TUN client: {}", msg));
            return ERROR_INVALID_CONFIG;
        }
    };

    // Store the runtime at the FFI boundary (dropped by rvpnTunDestroy AFTER
    // the client, so no tokio worker ever transitively drops it).
    let _ = TUN_RUNTIME.lock().insert(runtime);
    logcat_info!("[Android_TUN_FFI] AndroidTunClient created");

    if TUN_CLIENT.lock().replace(client).is_some() {
        logcat_info!("[Android_TUN_FFI] TUN client replaced (was previously set)");
    } else {
        logcat_info!("[Android_TUN_FFI] TUN client created successfully");
    }

    SUCCESS
}

#[no_mangle]
pub extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnTunStart() -> c_int {
    logcat_info!("[Android_TUN_FFI] rvpnTunStart() called");

    let client = match TUN_CLIENT.lock().clone() {
        Some(c) => c.clone(),
        None => {
            logcat_error!("[Android_TUN_FFI] TUN client not created, call rvpnTunCreate() first");
            return ERROR_NOT_INITIALIZED;
        }
    };
    logcat_info!("[Android_TUN_FFI] rvpnTunStart() got client");

    if TUN_RUNTIME.lock().is_none() {
        logcat_error!("[Android_TUN_FFI] Runtime not initialized");
        return ERROR_NOT_INITIALIZED;
    }

    if client.is_dns_proxy_enabled() {
        let dns_client = client.clone();
        client.runtime_handle().spawn(async move {
            logcat_info!("[Android_TUN_FFI] Starting DNS proxy task...");
            if let Err(e) = start_dns_proxy_for_direct_tun(&dns_client).await {
                logcat_error!("[Android_TUN_FFI] DNS proxy error: {}", e);
            }
        });
        logcat_info!("[Android_TUN_FFI] DNS proxy task spawned");
    }

    // Enable the auto-reconnect loop and hand off to `client.start()`. The
    // loop spawns its own task and handles exponential backoff, so we don't
    // call `connect()` directly here — that would bypass the reconnect logic
    // and leave us stuck on the first WebSocket death.
    client.set_reconnect_enabled(true);
    client.start();
    logcat_info!("[Android_TUN_FFI] TUN client reconnect loop started");
    SUCCESS
}

#[no_mangle]
pub extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnTunGetState() -> c_int {
    match TUN_CLIENT.lock().clone() {
        Some(client) => client.get_state() as c_int,
        None => ERROR_NOT_INITIALIZED,
    }
}

/// Return the OS-assigned DNS proxy port, or zero until the proxy is ready.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnTunGetDnsProxyPort(
    _env: *mut jni_sys::JNIEnv,
    _class: jclass,
) -> c_int {
    DNS_PROXY_PORT.load(std::sync::atomic::Ordering::Acquire)
}

/// Get the effective DNS resolvers for the tunnel as a JSON array of
/// address strings (public #66 Android parity): the server push in
/// server mode, the profile's validated list in custom mode, built-in
/// defaults when the chosen source has nothing usable. Empty JSON
/// array until the client exists or the push has not arrived yet —
/// "not connected yet" is distinguishable from "server pushed nothing",
/// so the app never builds its resolver list from the built-in defaults
/// before the push.
///
/// # Safety
/// JNI entry point; `env_ptr` must be a valid JNIEnv pointer.
#[cfg(target_os = "android")]
#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnTunGetEffectiveDnsServers(
    env_ptr: *mut jni_sys::JNIEnv,
    _class: jclass,
) -> jobject {
    let env = make_env(env_ptr);
    let client = match TUN_CLIENT.lock().clone() {
        Some(c) => c.clone(),
        None => return env.new_string("[]").unwrap_or_default().as_raw(),
    };
    let (servers, _fell_back) = client.effective_dns_servers();
    let names: Vec<String> = servers.iter().map(|ip| ip.to_string()).collect();
    let json = serde_json::to_string(&names).unwrap_or_else(|_| "[]".to_string());
    env.new_string(&json).unwrap_or_default().as_raw()
}

/// Returns 1 when the profile's custom DNS choice fell back to the
/// built-in list (custom mode with no usable entries), else 0.
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnTunDnsCustomFellBack() -> c_int {
    match TUN_CLIENT.lock().clone() {
        Some(client) => {
            if client.dns_custom_fell_back() {
                1
            } else {
                0
            }
        }
        None => 0,
    }
}

/// Get the tunnel IP address, writing it into a pre-allocated buffer.
/// Returns 0 on success, -1 on error.
///
/// # Safety
/// Get the assigned tunnel IP address as a JNI String.
/// This is the public JNI entry point called from Kotlin's RustVPNCore.rvpnTunGetIp().
#[cfg(target_os = "android")]
#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnTunGetIp(
    env_ptr: *mut jni_sys::JNIEnv,
    _class: jclass,
) -> jobject {
    let env = make_env(env_ptr);

    let client = match TUN_CLIENT.lock().clone() {
        Some(c) => c.clone(),
        None => return env.new_string("").unwrap_or_default().as_raw(),
    };

    match client.get_tunnel_ip() {
        Some(ip_str) => env.new_string(&ip_str).unwrap_or_default().as_raw(),
        None => env.new_string("").unwrap_or_default().as_raw(),
    }
}

/// Return the canonical TOFU pin (`ik:1:<base32>`) of the server this
/// tunnel connected to. Read by Kotlin immediately after the tunnel
/// reaches `Connected` on a profile with no pin stored yet — the app
/// persists the return value into the profile so subsequent connects
/// enforce it.
///
/// Returns an empty JNI string when no client exists yet (mirrors
/// `rvpnTunGetIp`).
#[cfg(target_os = "android")]
#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnTunGetServerIdentity(
    env_ptr: *mut jni_sys::JNIEnv,
    _class: jclass,
) -> jobject {
    let env = make_env(env_ptr);
    let client = match TUN_CLIENT.lock().clone() {
        Some(c) => c.clone(),
        None => return env.new_string("").unwrap_or_default().as_raw(),
    };
    env.new_string(client.server_identity_pin())
        .unwrap_or_default()
        .as_raw()
}

/// Return the canonical TOFU pin (`ik:1:<base32>`) of a NAMED exit server
/// (`"default"` or a name from `extraServers`). Lets the app implement
/// per-exit TOFU pinning for multi-server profiles: read each exit's pin
/// after first connect, persist it, and pass it back as that exit's
/// `serverFingerprint`. Mirrors iOS `rvpn_tun_get_server_identity_for`.
///
/// Returns an empty JNI string when no client exists yet, the name is
/// invalid, or no session exists under that name.
#[cfg(target_os = "android")]
#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnTunGetServerIdentityFor(
    env_ptr: *mut jni_sys::JNIEnv,
    _class: jclass,
    name: jstring,
) -> jobject {
    let env = make_env(env_ptr);

    let name = match jstring_to_rust(env_ptr, name) {
        Some(s) => s,
        None => return env.new_string("").unwrap_or_default().as_raw(),
    };
    let client = match TUN_CLIENT.lock().clone() {
        Some(c) => c.clone(),
        None => return env.new_string("").unwrap_or_default().as_raw(),
    };

    let pin = client.server_identity_pin_for(&name).unwrap_or_default();
    env.new_string(&pin).unwrap_or_default().as_raw()
}

/// Return 1 when the named server has proved signed X25519 support, 0 otherwise.
#[cfg(target_os = "android")]
#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnTunSignedX25519SeenFor(
    env_ptr: *mut jni_sys::JNIEnv,
    _class: jclass,
    name: jstring,
) -> c_int {
    let name = match jstring_to_rust(env_ptr, name) {
        Some(name) => name,
        None => return 0,
    };
    let client = match TUN_CLIENT.lock().clone() {
        Some(client) => client.clone(),
        None => return 0,
    };
    i32::from(client.signed_x25519_seen_for(&name).unwrap_or(false))
}

/// Write the tunnel IP into a pre-allocated buffer (alternative buffer-based API).
///
/// # Safety
/// - `buffer` must point to a valid buffer of at least `buffer_len` bytes
/// - `out_len` must point to a valid c_int
#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnTunGetIpBuffer(
    buffer: *mut c_char,
    buffer_len: c_int,
    out_len: *mut c_int,
) -> c_int {
    if buffer.is_null() || out_len.is_null() || buffer_len <= 0 {
        return -1;
    }

    let client = match TUN_CLIENT.lock().clone() {
        Some(c) => c.clone(),
        None => return -1,
    };

    match client.get_tunnel_ip() {
        Some(ip_str) => {
            let bytes = ip_str.as_bytes();
            let total_len = bytes.len() + 1; // +1 for null terminator

            if total_len > buffer_len as usize {
                *out_len = -1;
                return -1;
            }

            let buf = std::slice::from_raw_parts_mut(buffer as *mut u8, buffer_len as usize);
            buf[..bytes.len()].copy_from_slice(bytes);
            buf[bytes.len()] = 0; // null terminator
            *out_len = total_len as c_int;
            0
        }
        None => {
            *out_len = 0;
            -1
        }
    }
}

#[no_mangle]
pub extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnTunGetMtu() -> c_int {
    let client = match TUN_CLIENT.lock().clone() {
        Some(c) => c.clone(),
        None => return 0,
    };

    client.get_mtu() as c_int
}

#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnTunWritePacket(
    env_ptr: *mut jni_sys::JNIEnv,
    _class: jclass,
    data: jni_sys::jbyteArray,
) -> jni_sys::jint {
    let env = jni::JNIEnv::from_raw(env_ptr).unwrap();
    let java_array = jni::objects::JByteArray::from_raw(data);
    let len = env.get_array_length(&java_array).unwrap_or(0) as usize;

    if len == 0 || len > 65535 {
        return ERROR_INVALID_CONFIG;
    }

    let mut packet = vec![0i8; len];
    let _ = env.get_byte_array_region(&java_array, 0, &mut packet);
    let packet: Vec<u8> = packet.iter().map(|b| *b as u8).collect();

    let client = match TUN_CLIENT.lock().clone() {
        Some(c) => c.clone(),
        None => return ERROR_NOT_INITIALIZED,
    };

    // Non-blocking send — avoids block_on() deadlock on the hot packet write path.
    // This mirrors iOS rvpn_tun_write_packet() which uses try_send_packet().
    match client.try_send_packet(packet) {
        Ok(_) => SUCCESS,
        Err(_) => ERROR_QUEUE_FULL,
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnTunReadPacket(
    env_ptr: *mut jni_sys::JNIEnv,
    _class: jclass,
    buffer: jni_sys::jbyteArray,
) -> jni_sys::jint {
    let client = match TUN_CLIENT.lock().clone() {
        Some(c) => c.clone(),
        None => return ERROR_NOT_INITIALIZED,
    };

    match client.recv_packet_from_server() {
        Some(packet) => {
            let packet_len = packet.len() as i32;

            // Copy packet data into the Java byte array using JNI functions
            let env = jni::JNIEnv::from_raw(env_ptr).unwrap();
            let java_array = jni::objects::JByteArray::from_raw(buffer);
            let len = env.get_array_length(&java_array).unwrap_or(0);
            if packet_len > len {
                logcat_error!(
                    "[Android_TUN_FFI] Packet too large for buffer: {} > {}",
                    packet_len,
                    len
                );
                return ERROR_INVALID_CONFIG;
            }
            let _ = env.set_byte_array_region(&java_array, 0, unsafe {
                std::slice::from_raw_parts(packet.as_ptr() as *const i8, packet_len as usize)
            });

            packet_len
        }
        None => ERROR_NO_DATA,
    }
}

#[no_mangle]
pub extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnTunStop() -> c_int {
    logcat_info!("[Android_TUN_FFI] rvpnTunStop() called");

    match TUN_CLIENT.lock().clone() {
        Some(client) => {
            client.stop();
            logcat_info!("[Android_TUN_FFI] TUN client stopped");
        }
        None => {
            logcat_info!("[Android_TUN_FFI] TUN client not running");
        }
    }

    SUCCESS
}

#[no_mangle]
pub extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnTunDestroy() {
    logcat_info!("[Android_TUN_FFI] rvpnTunDestroy() called");
    Java_com_rvpn_client_core_RustVPNCore_rvpnTunStop();
    // Clear the client and runtime so rvpnTunCreate() can create fresh ones.
    // Order matters: the client (and its sessions' Arcs) first, then the
    // Runtime — dropping the Runtime here, on the Kotlin calling thread,
    // runs BlockingPool::shutdown outside any tokio context, which is safe.
    *TUN_CLIENT.lock() = None;
    *TUN_RUNTIME.lock() = None;
    DNS_PROXY_PORT.store(0, std::sync::atomic::Ordering::Release);
    logcat_info!("[Android_TUN_FFI] TUN client and runtime cleared");
}

// ============================================================================
// Bypass IP/Domain Functions
// ============================================================================

/// Get bypass IPs for countries as a JNI String (JSON array).
/// This is the public JNI entry point called from Kotlin's RustVPNCore.rvpnGetBypassIpsForCountries().
#[cfg(target_os = "android")]
#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnGetBypassIpsForCountries(
    env_ptr: *mut jni_sys::JNIEnv,
    _class: jclass,
    country_codes_json: jstring,
) -> jobject {
    let env = make_env(env_ptr);

    let json_str = match jstring_to_rust(env_ptr, country_codes_json) {
        Some(s) => s,
        None => {
            logcat_error!("Failed to get string from JNI");
            return env.new_string("[]").unwrap_or_default().as_raw();
        }
    };

    let country_codes: Vec<String> = match serde_json::from_str(&json_str) {
        Ok(codes) => codes,
        Err(e) => {
            logcat_error!("Failed to parse country codes JSON: {}", e);
            return env.new_string("[]").unwrap_or_default().as_raw();
        }
    };

    let mut all_cidrs: Vec<String> = Vec::new();
    for country_code in &country_codes {
        if let Some(cidrs) = rvpn_split_tunnel::get_country_ips(country_code) {
            for cidr in cidrs {
                all_cidrs.push(cidr.to_string());
            }
        }
    }

    let result_json = serde_json::to_string(&all_cidrs).unwrap_or_else(|_| "[]".to_string());
    logcat_info!(
        "Found {} bypass IPs for {} countries",
        all_cidrs.len(),
        country_codes.len()
    );

    env.new_string(&result_json).unwrap_or_default().as_raw()
}

/// Buffer-based alternative for bypass IPs (used internally).
///
/// # Safety
/// - `buffer` must point to a valid buffer of at least `buffer_len` bytes
/// - `out_len` must point to a valid c_int
#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnGetBypassIpsForCountriesBuffer(
    env_ptr: *mut jni_sys::JNIEnv,
    _class: jclass,
    country_codes_json: jstring,
    buffer: *mut c_char,
    buffer_len: c_int,
    out_len: *mut c_int,
) -> c_int {
    if buffer.is_null() || out_len.is_null() || buffer_len <= 0 {
        return -1;
    }

    logcat_info!("[Android_TUN_FFI] rvpnGetBypassIpsForCountries() called");

    let json_str = match jstring_to_rust(env_ptr, country_codes_json) {
        Some(s) => s,
        None => {
            logcat_error!("[Android_TUN_FFI] Failed to get string from JNI");
            write_empty_json_to_buffer(buffer, buffer_len, out_len);
            return -1;
        }
    };

    let country_codes: Vec<String> = match serde_json::from_str(&json_str) {
        Ok(codes) => codes,
        Err(e) => {
            logcat_error!(
                "[Android_TUN_FFI] Failed to parse country codes JSON: {}",
                e
            );
            write_empty_json_to_buffer(buffer, buffer_len, out_len);
            return -1;
        }
    };

    let mut all_cidrs: Vec<String> = Vec::new();

    for country_code in &country_codes {
        if let Some(cidrs) = rvpn_split_tunnel::get_country_ips(country_code) {
            for cidr in cidrs {
                all_cidrs.push(cidr.to_string());
            }
        }
    }

    let result_json = match serde_json::to_string(&all_cidrs) {
        Ok(json) => json,
        Err(_) => "[]".to_string(),
    };

    logcat_info!(
        "[Android_TUN_FFI] Found {} bypass IPs for {} countries",
        all_cidrs.len(),
        country_codes.len()
    );

    write_string_to_buffer(buffer, buffer_len, &result_json, out_len)
}

/// Get bypass domains for countries as a JNI String (JSON array).
/// This is the public JNI entry point called from Kotlin's RustVPNCore.rvpnGetBypassDomainsForCountries().
#[cfg(target_os = "android")]
#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnGetBypassDomainsForCountries(
    env_ptr: *mut jni_sys::JNIEnv,
    _class: jclass,
    country_codes_json: jstring,
) -> jobject {
    let env = make_env(env_ptr);

    let json_str = match jstring_to_rust(env_ptr, country_codes_json) {
        Some(s) => s,
        None => {
            logcat_error!("Failed to get string from JNI");
            return env.new_string("[]").unwrap_or_default().as_raw();
        }
    };

    let country_codes: Vec<String> = match serde_json::from_str(&json_str) {
        Ok(codes) => codes,
        Err(e) => {
            logcat_error!("Failed to parse country codes JSON: {}", e);
            return env.new_string("[]").unwrap_or_default().as_raw();
        }
    };

    let mut all_domains: Vec<String> = Vec::new();
    for country_code in &country_codes {
        if let Some(domains) = rvpn_split_tunnel::get_country_domains(country_code) {
            for domain in domains {
                all_domains.push(domain.to_string());
            }
        }
    }

    let result_json = serde_json::to_string(&all_domains).unwrap_or_else(|_| "[]".to_string());
    logcat_info!(
        "Found {} bypass domains for {} countries",
        all_domains.len(),
        country_codes.len()
    );

    env.new_string(&result_json).unwrap_or_default().as_raw()
}

/// Buffer-based alternative for bypass domains.
///
/// # Safety
/// - `buffer` must point to a valid buffer of at least `buffer_len` bytes
/// - `out_len` must point to a valid c_int
#[cfg(target_os = "android")]
#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnGetBypassDomainsForCountriesBuffer(
    env_ptr: *mut jni_sys::JNIEnv,
    _class: jclass,
    country_codes_json: jstring,
    buffer: *mut c_char,
    buffer_len: c_int,
    out_len: *mut c_int,
) -> c_int {
    if buffer.is_null() || out_len.is_null() || buffer_len <= 0 {
        return -1;
    }

    logcat_info!("[Android_TUN_FFI] rvpnGetBypassDomainsForCountries() called");

    let json_str = match jstring_to_rust(env_ptr, country_codes_json) {
        Some(s) => s,
        None => {
            logcat_error!("[Android_TUN_FFI] Failed to get string from JNI");
            write_empty_json_to_buffer(buffer, buffer_len, out_len);
            return -1;
        }
    };

    let country_codes: Vec<String> = match serde_json::from_str(&json_str) {
        Ok(codes) => codes,
        Err(e) => {
            logcat_error!(
                "[Android_TUN_FFI] Failed to parse country codes JSON: {}",
                e
            );
            write_empty_json_to_buffer(buffer, buffer_len, out_len);
            return -1;
        }
    };

    let mut all_domains: Vec<String> = Vec::new();

    for country_code in &country_codes {
        if let Some(domains) = rvpn_split_tunnel::get_country_domains(country_code) {
            for domain in domains {
                all_domains.push(domain.to_string());
            }
        }
    }

    let result_json = match serde_json::to_string(&all_domains) {
        Ok(json) => json,
        Err(_) => "[]".to_string(),
    };

    logcat_info!(
        "[Android_TUN_FFI] Found {} bypass domains for {} countries",
        all_domains.len(),
        country_codes.len()
    );

    write_string_to_buffer(buffer, buffer_len, &result_json, out_len)
}

/// Helper: write an empty JSON array "[]" to the buffer
unsafe fn write_empty_json_to_buffer(buffer: *mut c_char, buffer_len: c_int, out_len: *mut c_int) {
    const EMPTY_JSON: &[u8] = b"[]";
    let total_len = EMPTY_JSON.len() + 1;

    if total_len <= buffer_len as usize {
        let buf = std::slice::from_raw_parts_mut(buffer as *mut u8, buffer_len as usize);
        buf[..EMPTY_JSON.len()].copy_from_slice(EMPTY_JSON);
        buf[EMPTY_JSON.len()] = 0;
        *out_len = total_len as c_int;
    } else {
        *out_len = -1;
    }
}

/// Helper: write a string to the buffer with null terminator
/// Returns 0 on success, -1 if buffer too small
unsafe fn write_string_to_buffer(
    buffer: *mut c_char,
    buffer_len: c_int,
    s: &str,
    out_len: *mut c_int,
) -> c_int {
    let bytes = s.as_bytes();
    let total_len = bytes.len() + 1;

    if total_len > buffer_len as usize {
        *out_len = -1;
        return -1;
    }

    let buf = std::slice::from_raw_parts_mut(buffer as *mut u8, buffer_len as usize);
    buf[..bytes.len()].copy_from_slice(bytes);
    buf[bytes.len()] = 0;
    *out_len = total_len as c_int;
    0
}

// ============================================================================
// Identity Management Functions
// ============================================================================

/// Generate a new identity key pair and write it into a pre-allocated buffer.
/// Returns 0 on success, -1 on error.
///
/// # Safety
/// - `buffer` must point to a valid buffer of at least `buffer_len` bytes
/// - `out_len` must point to a valid c_int
#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnGenerateIdentity(
    buffer: *mut c_char,
    buffer_len: c_int,
    out_len: *mut c_int,
) -> c_int {
    if buffer.is_null() || out_len.is_null() || buffer_len <= 0 {
        return -1;
    }

    logcat_info!("[Android_TUN_FFI] rvpnGenerateIdentity() called");

    let identity = IdentityKey::generate();

    let content = format!(
        "R-VPN-IDENTITY-v1\n{}\n{}\n",
        base64::engine::general_purpose::STANDARD.encode(identity.verifying_key.to_bytes()),
        base64::engine::general_purpose::STANDARD.encode(identity.signing_key.to_bytes())
    );

    let result = write_string_to_buffer(buffer, buffer_len, &content, out_len);
    if result != 0 {
        set_last_error("Buffer too small for identity string");
    }
    result
}

/// Derive an X25519 public key from an Ed25519 public key as a JNI String (base64).
/// This is the public JNI entry point called from Kotlin's RustVPNCore.rvpnDeriveX25519Pubkey().
#[cfg(target_os = "android")]
#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnDeriveX25519Pubkey(
    env_ptr: *mut jni_sys::JNIEnv,
    _class: jclass,
    ed25519_pubkey_b64: jstring,
) -> jobject {
    let env = make_env(env_ptr);

    let b64_str = match jstring_to_rust(env_ptr, ed25519_pubkey_b64) {
        Some(s) => s,
        None => {
            set_last_error("Failed to get string from JNI");
            return env.new_string("").unwrap_or_default().as_raw();
        }
    };

    let ed25519_pubkey_bytes = match base64::engine::general_purpose::STANDARD.decode(&b64_str) {
        Ok(bytes) => bytes,
        Err(e) => {
            set_last_error(&format!("Failed to decode base64: {}", e));
            return env.new_string("").unwrap_or_default().as_raw();
        }
    };

    let key_bytes: [u8; 32] = match ed25519_pubkey_bytes.try_into() {
        Ok(arr) => arr,
        Err(_) => {
            set_last_error("Invalid Ed25519 public key length");
            return env.new_string("").unwrap_or_default().as_raw();
        }
    };

    let x25519_pubkey = x25519_dalek::PublicKey::from(key_bytes);
    let result = base64::engine::general_purpose::STANDARD.encode(x25519_pubkey.as_bytes());
    env.new_string(&result).unwrap_or_default().as_raw()
}

/// Buffer-based alternative for X25519 pubkey derivation.
///
/// Returns 0 on success, -1 on error.
///
/// # Safety
/// - `buffer` must point to a valid buffer of at least `buffer_len` bytes
/// - `out_len` must point to a valid c_int
#[cfg(target_os = "android")]
#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnDeriveX25519PubkeyBuffer(
    env_ptr: *mut jni_sys::JNIEnv,
    _class: jclass,
    ed25519_pubkey_b64: jstring,
    buffer: *mut c_char,
    buffer_len: c_int,
    out_len: *mut c_int,
) -> c_int {
    if buffer.is_null() || out_len.is_null() || buffer_len <= 0 {
        return -1;
    }

    let b64_str = match jstring_to_rust(env_ptr, ed25519_pubkey_b64) {
        Some(s) => s,
        None => {
            set_last_error("Failed to get string from JNI");
            return -1;
        }
    };

    let ed25519_pubkey_bytes = match base64::engine::general_purpose::STANDARD.decode(&b64_str) {
        Ok(bytes) => bytes,
        Err(e) => {
            set_last_error(&format!("Failed to decode base64: {}", e));
            return -1;
        }
    };

    let key_bytes: [u8; 32] = match ed25519_pubkey_bytes.try_into() {
        Ok(arr) => arr,
        Err(_) => {
            set_last_error("Invalid Ed25519 public key length");
            return -1;
        }
    };

    let x25519_pubkey = x25519_dalek::PublicKey::from(key_bytes);
    let result = base64::engine::general_purpose::STANDARD.encode(x25519_pubkey.as_bytes());

    write_string_to_buffer(buffer, buffer_len, &result, out_len)
}

#[cfg(target_os = "android")]
#[no_mangle]
pub unsafe extern "C" fn Java_com_rvpn_client_core_RustVPNCore_rvpnValidateIdentity(
    env_ptr: *mut jni_sys::JNIEnv,
    _class: jclass,
    identity_content: jstring,
) -> c_int {
    let content = match jstring_to_rust(env_ptr, identity_content) {
        Some(s) => s,
        None => {
            set_last_error("Failed to get string from JNI");
            return -1;
        }
    };

    let lines: Vec<&str> = content.lines().collect();
    if lines.len() < 3 {
        set_last_error("Invalid identity format: expected at least 3 lines");
        return -1;
    }

    if lines[0] != "R-VPN-IDENTITY-v1" {
        set_last_error("Invalid identity format: wrong header");
        return -1;
    }

    if base64::engine::general_purpose::STANDARD
        .decode(lines[1])
        .is_err()
    {
        set_last_error("Invalid identity: bad public key base64");
        return -1;
    }

    if base64::engine::general_purpose::STANDARD
        .decode(lines[2])
        .is_err()
    {
        set_last_error("Invalid identity: bad private key base64");
        return -1;
    }

    logcat_info!("[Android_TUN_FFI] rvpnValidateIdentity() - identity is valid");
    0
}
