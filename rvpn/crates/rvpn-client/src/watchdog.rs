// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Nate (\@Nathan)
//
// Health watchdog (degradation detection + self-healing escalation).
//
// This is NOT the route watchdog (unix::routes::watchdog / windows routes
// watchdog), which re-verifies routing invariants every 2 s. This watchdog
// answers a different question: is the ESTABLISHED tunnel actually moving
// traffic well? It exists because of the appliance incident class where a
// tunnel stayed "connected" — keepalives flowed, no error was logged — while
// lookups through it degraded from ~80 ms to 200–800 ms and only a process
// restart cured it (a plain reconnect did not).
//
// Probe: the WebSocket ping task already pings every 8–14 s; when a
// PingRttSlot is attached, pings carry an 8-byte millisecond timestamp and
// the reader records the echo RTT into the slot. The watchdog evaluates one
// window (default 60 s) at a time:
//
//   - no fresh pong sample within the window      -> bad window (tunnel silent)
//   - latest pong RTT above the threshold         -> bad window
//
// `fail_windows` CONSECUTIVE bad windows escalate, in two steps:
//
//   1. Force a cold reconnect: set `force_cold_next` (main's connect call
//      then skips the TLS resumption store for the next attempt — the one
//      piece of in-process state a normal reconnect reuses) and return Err,
//      which routes through the same reconnect path as any tunnel error.
//   2. Still degraded `grace_windows` after step 1: run the capture script
//      (if configured and present) so the self-heal event arrives with an
//      evidence bundle, then — ONLY in `enforce` mode AND with
//      `guardian_expected = true` — exit the process cleanly. The appliance's
//      init-script keeper relaunches the client, applying the one cure the
//      incident evidence proves. Without a guardian this degrades to
//      log-only: an unattended exit would take the tunnel down permanently.
//
// Default mode is `off`; `log-only` evaluates and reports every step without
// touching the tunnel. Modes are parse-checked at load.
//
// All counters land on the dashboard stats and every escalation logs at
// WARN, so appliance syslog (logread) sees it.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::dashboard;

/// How the watchdog acts when it detects sustained degradation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WatchdogMode {
    /// No probing, no escalation (default).
    Off,
    /// Evaluate and log every verdict/escalation; never touches the tunnel.
    LogOnly,
    /// Full ladder: cold reconnect, then capture + clean process exit
    /// (exit only with `guardian_expected = true`).
    Enforce,
}

impl Default for WatchdogMode {
    fn default() -> Self {
        Self::Off
    }
}

/// `[watchdog]` section of the client config.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WatchdogConfig {
    /// off | log-only | enforce (default: off)
    pub enabled: WatchdogMode,
    /// Pong RTT above this counts the window bad (default 800 ms; the
    /// appliance baseline is ~12 ms underlay / ~90 ms tunneled lookups, and
    /// degradation episodes ran 200–800 ms+).
    pub rtt_threshold_ms: u64,
    /// Evaluation window length (default 60 s).
    pub window_secs: u64,
    /// Consecutive bad windows before escalation step 1 (default 5).
    pub fail_windows: u32,
    /// Windows to wait after step 1 before step 2 may fire (default 10).
    pub grace_windows: u32,
    /// Optional evidence-capture script run just before a step-2 exit
    /// (e.g. /userdata/rvpn/rvpn-capture.sh on the appliance). Best effort:
    /// missing/unexecutable/timeout only logs.
    pub capture_script: Option<String>,
    /// Set true when an init-script keeper relaunches the client on exit
    /// (S60rvpn on the appliance). Enforce mode exits only when this is
    /// true; otherwise step 2 degrades to log-only with a loud warning.
    pub guardian_expected: bool,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            enabled: WatchdogMode::Off,
            rtt_threshold_ms: 800,
            window_secs: 60,
            fail_windows: 5,
            grace_windows: 10,
            capture_script: None,
            guardian_expected: false,
        }
    }
}

/// Shared ping-RTT sample slot, one per WebSocket connection. Written by the
/// WS ping/reader tasks (websocket.rs), read by the watchdog. A fresh slot
/// per connection keeps stale samples from the previous session out of the
/// new one's windows.
#[derive(Debug, Default)]
pub struct PingRttSlot {
    /// Latest measured ping RTT in milliseconds (0 = no sample yet).
    pub rtt_ms: AtomicU64,
    /// Wall-clock unix millis when `rtt_ms` was last updated.
    pub updated_unix_ms: AtomicU64,
    /// Total pong samples recorded on this connection.
    pub samples: AtomicU64,
}

impl PingRttSlot {
    /// Record one pong echo. Called from the WS reader task.
    pub fn record(&self, rtt_ms: u64, now_unix_ms: u64) {
        self.rtt_ms.store(rtt_ms, Ordering::Relaxed);
        self.updated_unix_ms.store(now_unix_ms, Ordering::Relaxed);
        self.samples.fetch_add(1, Ordering::Relaxed);
    }
}

/// Current unix time in milliseconds (0 on clock failure — treated as
/// "very stale" by the staleness check, which is the safe direction).
fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// One window's verdict, factored out for tests.
#[derive(Debug, PartialEq, Eq)]
enum WindowVerdict {
    Good,
    /// No sample yet at all this connection, or the newest sample is older
    /// than the window: the ping/pong loop itself has gone silent.
    Silent,
    /// Latest RTT over threshold.
    Slow(u64),
}

fn evaluate_window(slot: &PingRttSlot, cfg: &WatchdogConfig, now_ms: u64) -> WindowVerdict {
    let updated = slot.updated_unix_ms.load(Ordering::Relaxed);
    if updated == 0 {
        return WindowVerdict::Silent;
    }
    // A sample older than one window means pings are not being answered
    // (or the ping task stopped) — the tunnel is not demonstrably alive.
    if now_ms.saturating_sub(updated) > cfg.window_secs * 1000 {
        return WindowVerdict::Silent;
    }
    let rtt = slot.rtt_ms.load(Ordering::Relaxed);
    if rtt > cfg.rtt_threshold_ms {
        return WindowVerdict::Slow(rtt);
    }
    WindowVerdict::Good
}

/// Escalation ladder position for the current flap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ladder {
    /// Nothing escalated yet for this flap.
    Ground,
    /// Step 1 (cold reconnect) fired; counting grace windows.
    ColdFired { since_window: u64 },
}

/// The health watchdog future. Spawned per established tunnel; returns
/// Err(()) when the run loop should tear the tunnel down and reconnect
/// (escalation step 1). Step 2 (capture + exit) never returns.
pub struct HealthWatchdog {
    cfg: WatchdogConfig,
    slot: Arc<PingRttSlot>,
    force_cold_next: Arc<AtomicBool>,
}

impl HealthWatchdog {
    pub fn new(
        cfg: WatchdogConfig,
        slot: Arc<PingRttSlot>,
        force_cold_next: Arc<AtomicBool>,
    ) -> Self {
        Self {
            cfg,
            slot,
            force_cold_next,
        }
    }

    pub async fn run(self) -> anyhow::Result<()> {
        let window = Duration::from_secs(self.cfg.window_secs.max(5));
        let mut interval = tokio::time::interval(window);
        interval.tick().await; // skip immediate tick
        let mut bad_windows: u32 = 0;
        let mut window_index: u64 = 0;
        let mut ladder = Ladder::Ground;
        let log_only = self.cfg.enabled == WatchdogMode::LogOnly;

        loop {
            interval.tick().await;
            window_index += 1;
            let now = now_unix_ms();
            match evaluate_window(&self.slot, &self.cfg, now) {
                WindowVerdict::Good => {
                    if bad_windows > 0 {
                        info!(
                            "Health watchdog: window good again after {} bad",
                            bad_windows
                        );
                    }
                    bad_windows = 0;
                    // A healthy window after a cold reconnect closes the flap:
                    // the ladder resets so a LATER flap escalates afresh.
                    if ladder != Ladder::Ground {
                        info!("Health watchdog: tunnel healthy, escalation ladder reset");
                        ladder = Ladder::Ground;
                    }
                }
                WindowVerdict::Silent => {
                    bad_windows += 1;
                    dashboard::record_watchdog_bad_window();
                    warn!(
                        "Health watchdog: bad window {}/{} — no fresh pong sample (tunnel silent)",
                        bad_windows, self.cfg.fail_windows
                    );
                }
                WindowVerdict::Slow(rtt) => {
                    bad_windows += 1;
                    dashboard::record_watchdog_bad_window();
                    warn!(
                        "Health watchdog: bad window {}/{} — pong RTT {} ms > {} ms threshold",
                        bad_windows, self.cfg.fail_windows, rtt, self.cfg.rtt_threshold_ms
                    );
                }
            }

            if bad_windows < self.cfg.fail_windows {
                continue;
            }

            match ladder {
                Ladder::Ground => {
                    // Step 1: cold reconnect. The next connect attempt skips
                    // the TLS resumption store — reconnects otherwise resume,
                    // and resumption is the one in-process state a normal
                    // reconnect carries over.
                    dashboard::record_watchdog_cold_reconnect();
                    warn!(
                        "Health watchdog: sustained degradation ({} consecutive bad windows) — \
                         forcing cold reconnect (no TLS resumption){}",
                        bad_windows,
                        if log_only {
                            " [log-only: tunnel untouched]"
                        } else {
                            ""
                        }
                    );
                    ladder = Ladder::ColdFired {
                        since_window: window_index,
                    };
                    bad_windows = 0;
                    if !log_only {
                        self.force_cold_next.store(true, Ordering::SeqCst);
                        return Err(anyhow::anyhow!(
                            "health watchdog: sustained degradation, forcing cold reconnect"
                        ));
                    }
                }
                Ladder::ColdFired { since_window }
                    if window_index.saturating_sub(since_window)
                        >= self.cfg.grace_windows as u64 =>
                {
                    // Step 2: capture evidence, then (enforce + guardian only)
                    // clean exit — the init-script keeper applies the proven
                    // cure (process restart) without a human being awake.
                    dashboard::record_watchdog_exit();
                    warn!(
                        "Health watchdog: still degraded {} windows after cold reconnect — \
                         running capture and escalating to process restart{}",
                        window_index - since_window,
                        if log_only || !self.cfg.guardian_expected {
                            " [log-only: NOT exiting]"
                        } else {
                            ""
                        }
                    );
                    run_capture_script(self.cfg.capture_script.as_deref()).await;
                    if !log_only && self.cfg.enabled == WatchdogMode::Enforce {
                        if self.cfg.guardian_expected {
                            warn!(
                                "Health watchdog: clean exit for guardian relaunch (guardian_expected=true)"
                            );
                            // Exit 70 (EX_SOFTWARE): distinct from panic and
                            // from signal deaths so the keeper/logs can tell
                            // a watchdog self-heal apart from a crash.
                            std::process::exit(70);
                        }
                        warn!(
                            "Health watchdog: enforce mode but guardian_expected=false — \
                             NOT exiting (an unattended exit would down the tunnel permanently). \
                             Treating this escalation as log-only."
                        );
                    }
                    // Reset the ladder so we don't re-fire every window.
                    ladder = Ladder::Ground;
                    bad_windows = 0;
                }
                _ => {}
            }
        }
    }
}

/// Best-effort evidence capture before a step-2 exit. Never fails the
/// watchdog: any problem only logs.
async fn run_capture_script(script: Option<&str>) {
    let Some(script) = script else { return };
    if !std::path::Path::new(script).exists() {
        warn!(
            "Health watchdog: capture script {} not found, skipping",
            script
        );
        return;
    }
    info!("Health watchdog: running capture script {}", script);
    let script = script.to_string();
    let result = tokio::time::timeout(Duration::from_secs(60), async move {
        tokio::process::Command::new("sh")
            .arg(&script)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .await
    })
    .await;
    match result {
        Ok(Ok(status)) if status.success() => {
            info!("Health watchdog: capture script completed")
        }
        Ok(Ok(status)) => warn!("Health watchdog: capture script exited with {}", status),
        Ok(Err(e)) => warn!("Health watchdog: capture script failed to run: {}", e),
        Err(_) => warn!("Health watchdog: capture script timed out after 60s"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> WatchdogConfig {
        WatchdogConfig {
            enabled: WatchdogMode::Enforce,
            rtt_threshold_ms: 800,
            window_secs: 60,
            fail_windows: 5,
            grace_windows: 10,
            capture_script: None,
            guardian_expected: true,
        }
    }

    #[test]
    fn no_sample_is_silent() {
        let slot = PingRttSlot::default();
        assert_eq!(
            evaluate_window(&slot, &cfg(), 100_000),
            WindowVerdict::Silent
        );
    }

    #[test]
    fn stale_sample_is_silent() {
        let slot = PingRttSlot::default();
        // Sample from 2 windows ago.
        slot.record(50, 100_000);
        assert_eq!(
            evaluate_window(&slot, &cfg(), 100_000 + 2 * 60_000 + 1),
            WindowVerdict::Silent
        );
    }

    #[test]
    fn fresh_fast_sample_is_good() {
        let slot = PingRttSlot::default();
        slot.record(80, 100_000);
        assert_eq!(
            evaluate_window(&slot, &cfg(), 100_000 + 30_000),
            WindowVerdict::Good
        );
    }

    #[test]
    fn fresh_slow_sample_is_bad() {
        let slot = PingRttSlot::default();
        slot.record(900, 100_000);
        assert_eq!(
            evaluate_window(&slot, &cfg(), 100_000 + 10_000),
            WindowVerdict::Slow(900)
        );
    }

    #[test]
    fn threshold_boundary_is_good() {
        let slot = PingRttSlot::default();
        slot.record(800, 100_000); // exactly at threshold: not "above"
        assert_eq!(
            evaluate_window(&slot, &cfg(), 100_000 + 10_000),
            WindowVerdict::Good
        );
    }

    #[test]
    fn mode_parse() {
        let c: WatchdogConfig = toml::from_str(r#"enabled = "log-only""#).unwrap();
        assert_eq!(c.enabled, WatchdogMode::LogOnly);
        let c: WatchdogConfig = toml::from_str(r#"enabled = "enforce""#).unwrap();
        assert_eq!(c.enabled, WatchdogMode::Enforce);
        let c: WatchdogConfig = toml::from_str("").unwrap();
        assert_eq!(c.enabled, WatchdogMode::Off);
    }
}
