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

//! Health watchdog (degradation detection + self-healing escalation).
//!
//! This is NOT the route watchdog (unix::routes::watchdog / windows routes
//! watchdog), which re-verifies routing invariants every 2 s. This watchdog
//! answers a different question: is the ESTABLISHED tunnel actually moving
//! traffic well? It exists because of the appliance incident class where a
//! tunnel stayed "connected" — keepalives flowed, no error was logged — while
//! lookups through it degraded from ~80 ms to 200–800 ms and only a process
//! restart cured it (a plain reconnect did not).
//!
//! Probe: the WebSocket ping task already pings every 8–14 s; when a
//! PingRttSlot is attached, pings carry an 8-byte millisecond timestamp and
//! the reader records the echo RTT into the slot. The watchdog evaluates one
//! window (default 60 s) at a time:
//!
//!   - no fresh pong sample within the window      -> bad window (tunnel silent)
//!   - latest pong RTT above the threshold         -> bad window
//!
//! `fail_windows` CONSECUTIVE bad windows escalate, in two steps:
//!
//!   1. Force a cold reconnect: set `force_cold_next` (main's connect call
//!      then skips the TLS resumption store for the next attempt — the one
//!      piece of in-process state a normal reconnect reuses) and return Err,
//!      which routes through the same reconnect path as any tunnel error.
//!   2. Still degraded `grace_windows` after step 1: run the capture script
//!      (if configured and present) so the self-heal event arrives with an
//!      evidence bundle, then — ONLY in `enforce` mode AND with
//!      `guardian_expected = true` — exit the process cleanly. The appliance's
//!      init-script keeper relaunches the client, applying the one cure the
//!      incident evidence proves. Without a guardian this degrades to
//!      log-only: an unattended exit would take the tunnel down permanently.
//!
//! Default mode is `off`; `log-only` evaluates and reports every step without
//! touching the tunnel. Modes are parse-checked at load.
//!
//! All counters land on the dashboard stats and every escalation logs at
//! WARN, so appliance syslog (logread) sees it.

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

/// Escalation state shared across the per-connection watchdog instances of
/// one process. THIS is what makes the ladder survive reconnects: main
/// creates it once, outside the reconnect loop, and each new tunnel's
/// HealthWatchdog gets a clone. Without it, step 1's reconnect would spawn a
/// fresh instance at Ground and step 2 could never fire in enforce mode —
/// the tunnel would flap through cold reconnects forever while the
/// unattended self-heal never happened (review finding).
///
/// All times are on a tokio monotonic clock so paused-time tests control
/// the grace period.
#[derive(Debug)]
pub struct WatchdogShared {
    /// Set by step 1; main's connect call consumes it to skip the TLS
    /// resumption store for the next attempt.
    pub force_cold_next: AtomicBool,
    epoch: tokio::time::Instant,
    /// Millis since `epoch` when step 1 fired for the current flap
    /// (u64::MAX = no cold reconnect fired / flap closed).
    cold_fired_ms: AtomicU64,
}

impl Default for WatchdogShared {
    fn default() -> Self {
        Self {
            force_cold_next: AtomicBool::new(false),
            epoch: tokio::time::Instant::now(),
            cold_fired_ms: AtomicU64::new(u64::MAX),
        }
    }
}

impl WatchdogShared {
    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    fn mark_cold_fired(&self) {
        self.cold_fired_ms.store(self.now_ms(), Ordering::SeqCst);
    }

    /// Millis since step 1 fired for this flap, if it has.
    fn cold_fired_age_ms(&self) -> Option<u64> {
        let t = self.cold_fired_ms.load(Ordering::SeqCst);
        (t != u64::MAX).then(|| self.now_ms().saturating_sub(t))
    }

    /// Close the flap: a healthy window (or a completed step 2) resets the
    /// ladder so a LATER flap escalates from step 1 again.
    fn reset_flap(&self) {
        self.cold_fired_ms.store(u64::MAX, Ordering::SeqCst);
    }
}

/// What step 2 does after the capture: defaults to a real process exit;
/// tests substitute a recorder (a genuine exit would kill the harness).
type ExitHook = std::sync::Arc<dyn Fn() + Send + Sync>;

fn process_exit_hook() -> ExitHook {
    std::sync::Arc::new(|| {
        // Exit 70 (EX_SOFTWARE): distinct from panic and from signal deaths
        // so the keeper/logs can tell a watchdog self-heal from a crash.
        std::process::exit(70);
    })
}

/// Shared ping-RTT sample slot, one per WebSocket connection. Written by the
/// WS ping/reader tasks (websocket.rs), read by the watchdog. A fresh slot
/// per connection keeps stale samples from the previous session out of the
/// new one's windows.
///
/// All times are milliseconds on a MONOTONIC clock anchored at slot
/// creation (a tokio `Instant`, so paused-time tests control it), never the
/// wall clock: a backwards NTP step must not
/// be able to turn a stale or slow sample into a fresh ~0 ms one and fake
/// health during exactly the degradation this watchdog exists to catch.
/// The stamp travels in the ping payload, so it is opaque millis on this
/// slot's own epoch — only `record_echo` interprets it, same process.
#[derive(Debug)]
pub struct PingRttSlot {
    epoch: tokio::time::Instant,
    /// Latest measured ping RTT in milliseconds (0 = no sample yet).
    rtt_ms: AtomicU64,
    /// Millis since `epoch` when `rtt_ms` was last updated
    /// (u64::MAX = no sample yet; 0 is a legal value — a sample can land in
    /// the slot's first millisecond).
    updated_ms: AtomicU64,
    /// Total pong samples recorded on this connection.
    samples: AtomicU64,
}

impl Default for PingRttSlot {
    fn default() -> Self {
        Self {
            epoch: tokio::time::Instant::now(),
            rtt_ms: AtomicU64::new(0),
            updated_ms: AtomicU64::new(u64::MAX),
            samples: AtomicU64::new(0),
        }
    }
}

impl PingRttSlot {
    fn elapsed_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// Stamp for the ping payload (millis on this slot's monotonic epoch).
    pub fn stamp(&self) -> u64 {
        self.elapsed_ms()
    }

    /// Record one pong echo carrying `stamp`. Called from the WS reader task.
    pub fn record_echo(&self, stamp: u64) {
        let now = self.elapsed_ms();
        self.rtt_ms
            .store(now.saturating_sub(stamp), Ordering::Relaxed);
        self.updated_ms.store(now, Ordering::Relaxed);
        self.samples.fetch_add(1, Ordering::Relaxed);
    }

    /// (has_sample, latest RTT ms, sample age ms) for one evaluation.
    fn snapshot(&self) -> (bool, u64, u64) {
        let updated = self.updated_ms.load(Ordering::Relaxed);
        if updated == u64::MAX {
            return (false, 0, 0);
        }
        (
            true,
            self.rtt_ms.load(Ordering::Relaxed),
            self.elapsed_ms().saturating_sub(updated),
        )
    }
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

/// Pure window evaluation: `has_sample`/`rtt_ms`/`sample_age_ms` come from
/// [`PingRttSlot::snapshot`]. A sample older than one window means pings are
/// not being answered (or the ping task stopped) — the tunnel is not
/// demonstrably alive.
fn evaluate_window(
    cfg: &WatchdogConfig,
    has_sample: bool,
    rtt_ms: u64,
    sample_age_ms: u64,
) -> WindowVerdict {
    if !has_sample {
        return WindowVerdict::Silent;
    }
    if sample_age_ms > cfg.window_secs * 1000 {
        return WindowVerdict::Silent;
    }
    if rtt_ms > cfg.rtt_threshold_ms {
        return WindowVerdict::Slow(rtt_ms);
    }
    WindowVerdict::Good
}

/// The health watchdog future. Spawned per established tunnel; returns
/// Err(()) when the run loop should tear the tunnel down and reconnect
/// (escalation step 1). Step 2 (capture + exit) never returns.
///
/// The ladder position lives in `shared` (WatchdogShared), NOT in this
/// struct: step 1 ends this instance (the Err routes through the normal
/// reconnect path) and main spawns a fresh instance for the next tunnel,
/// so per-instance state would reset the ladder on every reconnect and
/// step 2 could never fire.
pub struct HealthWatchdog {
    cfg: WatchdogConfig,
    slot: Arc<PingRttSlot>,
    shared: Arc<WatchdogShared>,
    exit: ExitHook,
}

impl HealthWatchdog {
    pub fn new(cfg: WatchdogConfig, slot: Arc<PingRttSlot>, shared: Arc<WatchdogShared>) -> Self {
        Self {
            cfg,
            slot,
            shared,
            exit: process_exit_hook(),
        }
    }

    /// Test hook: observe step-2 exits instead of terminating the process.
    #[cfg(test)]
    fn with_exit(mut self, exit: ExitHook) -> Self {
        self.exit = exit;
        self
    }

    pub async fn run(self) -> anyhow::Result<()> {
        let window = Duration::from_secs(self.cfg.window_secs.max(5));
        let mut interval = tokio::time::interval(window);
        interval.tick().await; // skip immediate tick
        let mut bad_windows: u32 = 0;
        let log_only = self.cfg.enabled == WatchdogMode::LogOnly;
        let grace_ms = self.cfg.grace_windows as u64 * self.cfg.window_secs * 1000;

        loop {
            interval.tick().await;
            let (has_sample, rtt_ms, age_ms) = self.slot.snapshot();
            match evaluate_window(&self.cfg, has_sample, rtt_ms, age_ms) {
                WindowVerdict::Good => {
                    if bad_windows > 0 {
                        info!(
                            "Health watchdog: window good again after {} bad",
                            bad_windows
                        );
                    }
                    bad_windows = 0;
                    // A healthy window closes the flap in the SHARED ladder:
                    // the next instance starts from Ground, so a later flap
                    // escalates from step 1 again.
                    if self.shared.cold_fired_age_ms().is_some() {
                        info!("Health watchdog: tunnel healthy, escalation ladder reset");
                        self.shared.reset_flap();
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

            match self.shared.cold_fired_age_ms() {
                // Step 1: cold reconnect. The next connect attempt skips the
                // TLS resumption store — reconnects otherwise resume, and
                // resumption is the one in-process state a normal reconnect
                // carries over. The Err ends THIS instance; the flap state
                // survives in `shared` for the next tunnel's instance.
                None => {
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
                    self.shared.mark_cold_fired();
                    bad_windows = 0;
                    if !log_only {
                        self.shared.force_cold_next.store(true, Ordering::SeqCst);
                        return Err(anyhow::anyhow!(
                            "health watchdog: sustained degradation, forcing cold reconnect"
                        ));
                    }
                }
                // Step 2: still degraded after the grace period — capture
                // evidence, then (enforce + guardian only) clean exit; the
                // init-script keeper applies the proven cure (process
                // restart) without a human being awake. Within the grace
                // period: keep counting, don't re-fire step 1.
                Some(age_ms) if age_ms >= grace_ms => {
                    dashboard::record_watchdog_exit();
                    warn!(
                        "Health watchdog: still degraded {}s after cold reconnect — \
                         running capture and escalating to process restart{}",
                        age_ms / 1000,
                        if log_only || !self.cfg.guardian_expected {
                            " [log-only: NOT exiting]"
                        } else {
                            ""
                        }
                    );
                    // Log-only never runs the capture either: the mode's
                    // contract is "report, don't touch".
                    if log_only {
                        info!(
                            "Health watchdog: [log-only] would run capture script {:?}",
                            self.cfg.capture_script
                        );
                    } else {
                        run_capture_script(self.cfg.capture_script.as_deref()).await;
                    }
                    if !log_only && self.cfg.enabled == WatchdogMode::Enforce {
                        if self.cfg.guardian_expected {
                            warn!(
                                "Health watchdog: clean exit for guardian relaunch (guardian_expected=true)"
                            );
                            (self.exit)();
                        }
                        warn!(
                            "Health watchdog: enforce mode but guardian_expected=false — \
                             NOT exiting (an unattended exit would down the tunnel permanently). \
                             Treating this escalation as log-only."
                        );
                    }
                    // Close the flap so a later flap escalates from step 1.
                    self.shared.reset_flap();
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
        assert_eq!(evaluate_window(&cfg(), false, 0, 0), WindowVerdict::Silent);
    }

    #[test]
    fn stale_sample_is_silent() {
        // Sample from 2 windows ago.
        assert_eq!(
            evaluate_window(&cfg(), true, 50, 2 * 60_000 + 1),
            WindowVerdict::Silent
        );
    }

    #[test]
    fn fresh_fast_sample_is_good() {
        assert_eq!(
            evaluate_window(&cfg(), true, 80, 30_000),
            WindowVerdict::Good
        );
    }

    #[test]
    fn fresh_slow_sample_is_bad() {
        assert_eq!(
            evaluate_window(&cfg(), true, 900, 10_000),
            WindowVerdict::Slow(900)
        );
    }

    #[test]
    fn threshold_boundary_is_good() {
        // Exactly at threshold: not "above".
        assert_eq!(
            evaluate_window(&cfg(), true, 800, 10_000),
            WindowVerdict::Good
        );
    }

    #[test]
    fn slot_stamp_echo_roundtrip_monotonic() {
        let slot = PingRttSlot::default();
        let stamp = slot.stamp();
        slot.record_echo(stamp);
        let (has, rtt, age) = slot.snapshot();
        assert!(has);
        assert!(rtt < 1000, "echo of own stamp should be ~0 ms, got {}", rtt);
        assert!(age < 1000, "fresh sample should be ~0 ms old, got {}", age);
        // A stamp from "the future" (corrupt/foreign payload) must not
        // underflow: saturating subtraction yields 0, and the sample reads
        // as fresh — never as a fake-old one.
        slot.record_echo(slot.stamp() + 60_000);
        let (has, rtt, age) = slot.snapshot();
        assert!(has);
        assert_eq!(rtt, 0);
        assert!(age < 1000);
    }

    /// Paused-time advance only fires timers; the woken watchdog task still
    /// needs polling. Yield a few times so each window's verdict lands
    /// before the next assertion.
    async fn settle() {
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
    }

    /// Small windows/grace so the paused-time ladder tests stay readable.
    /// window_secs floor in run() is 5, so 5 is the minimum meaningful here.
    fn ladder_cfg(fail_windows: u32, grace_windows: u32, mode: WatchdogMode) -> WatchdogConfig {
        WatchdogConfig {
            enabled: mode,
            rtt_threshold_ms: 800,
            window_secs: 5,
            fail_windows,
            grace_windows,
            capture_script: None,
            guardian_expected: true,
        }
    }

    /// The review-finding regression test: the ladder must survive the
    /// per-connection instance dying at step 1. Instance 1 fires step 1
    /// (Err + force_cold); instance 2 — a fresh watchdog on the SAME shared
    /// state, as main spawns after the reconnect — must reach step 2 once
    /// the grace period has passed and windows stay bad.
    #[tokio::test(start_paused = true)]
    async fn ladder_survives_reconnect_enforce_reaches_step2() {
        let cfg = ladder_cfg(2, 2, WatchdogMode::Enforce);
        let shared = Arc::new(WatchdogShared::default());
        let exits = Arc::new(AtomicU64::new(0));
        let exits_hook = Arc::clone(&exits);
        let hook: ExitHook = std::sync::Arc::new(move || {
            exits_hook.fetch_add(1, Ordering::SeqCst);
        });

        // Instance 1: no pong samples ever -> every window is Silent (bad).
        let wd1 = HealthWatchdog::new(
            cfg.clone(),
            Arc::new(PingRttSlot::default()),
            Arc::clone(&shared),
        )
        .with_exit(std::sync::Arc::clone(&hook));
        let h1 = tokio::spawn(wd1.run());
        // Two 5s windows -> step 1.
        tokio::time::advance(Duration::from_secs(11)).await;
        settle().await;
        let r1 = h1.await.expect("instance 1 task panicked");
        assert!(r1.is_err(), "step 1 must end instance 1 with Err");
        assert!(
            shared.force_cold_next.load(Ordering::SeqCst),
            "step 1 must arm the cold-handshake flag"
        );
        assert!(shared.cold_fired_age_ms().is_some());
        assert_eq!(exits.load(Ordering::SeqCst), 0, "no exit before step 2");

        // Simulate main: consume the flag, reconnect, spawn instance 2 with
        // a fresh slot (still silent — the reconnect did not cure it).
        shared.force_cold_next.store(false, Ordering::SeqCst);
        let wd2 = HealthWatchdog::new(
            cfg.clone(),
            Arc::new(PingRttSlot::default()),
            Arc::clone(&shared),
        )
        .with_exit(hook);
        let h2 = tokio::spawn(wd2.run());
        // Let instance 2 start before the clock moves (its first poll
        // builds the interval); then run out grace + two more windows.
        settle().await;
        tokio::time::advance(Duration::from_secs(20)).await;
        settle().await;
        assert_eq!(
            exits.load(Ordering::SeqCst),
            1,
            "step 2 (guardian exit) must fire in a LATER instance once grace passed"
        );
        // After step 2 the hook returns and the loop continues (in
        // production the process is gone): leftover burst windows may
        // legitimately re-fire step 1 and end the task with Err. Either
        // outcome is fine — abort whatever is left.
        h2.abort();
    }

    /// Step 2 must NOT fire inside the grace period, even when the fresh
    /// instance has already hit fail_windows.
    #[tokio::test(start_paused = true)]
    async fn step2_waits_for_grace() {
        let cfg = ladder_cfg(1, 3, WatchdogMode::Enforce); // grace = 15s
        let shared = Arc::new(WatchdogShared::default());
        let exits = Arc::new(AtomicU64::new(0));
        let exits_hook = Arc::clone(&exits);
        let hook: ExitHook = std::sync::Arc::new(move || {
            exits_hook.fetch_add(1, Ordering::SeqCst);
        });

        shared.mark_cold_fired(); // step 1 happened in a previous instance
        let wd = HealthWatchdog::new(
            cfg.clone(),
            Arc::new(PingRttSlot::default()),
            Arc::clone(&shared),
        )
        .with_exit(hook);
        let h = tokio::spawn(wd.run());
        // One bad window at t=5s: fail_windows reached but age 5s < 15s grace.
        tokio::time::advance(Duration::from_secs(6)).await;
        settle().await;
        assert_eq!(exits.load(Ordering::SeqCst), 0, "step 2 inside grace");
        // Next window at t=10s: age 10s still < 15s.
        tokio::time::advance(Duration::from_secs(5)).await;
        settle().await;
        assert_eq!(exits.load(Ordering::SeqCst), 0, "step 2 still inside grace");
        // Window at t=15s: age 15s >= grace -> fires.
        tokio::time::advance(Duration::from_secs(5)).await;
        settle().await;
        assert_eq!(exits.load(Ordering::SeqCst), 1, "step 2 after grace");
        h.abort();
    }

    /// A healthy window closes the flap in the shared ladder, so the next
    /// flap escalates from step 1 again (not straight to step 2).
    #[tokio::test(start_paused = true)]
    async fn good_window_resets_shared_flap() {
        let cfg = ladder_cfg(2, 2, WatchdogMode::Enforce);
        let shared = Arc::new(WatchdogShared::default());
        shared.mark_cold_fired();
        let slot = Arc::new(PingRttSlot::default());
        let wd = HealthWatchdog::new(cfg.clone(), Arc::clone(&slot), Arc::clone(&shared))
            .with_exit(std::sync::Arc::new(|| panic!("no exit on a healthy flap")));
        let h = tokio::spawn(wd.run());
        settle().await;
        // A fast sample 3s in: the next window (t=5s) sees age 2s -> Good.
        tokio::time::advance(Duration::from_secs(3)).await;
        slot.record_echo(slot.stamp());
        tokio::time::advance(Duration::from_secs(3)).await;
        settle().await;
        assert!(
            shared.cold_fired_age_ms().is_none(),
            "good window must reset the shared flap"
        );
        h.abort();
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
