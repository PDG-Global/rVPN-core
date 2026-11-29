//! Name Resolution Policy Table (NRPT) catch-all rule for TUN mode.
//!
//! A `.` NRPT rule tells the Windows system resolver to send ALL name
//! resolution to the tunnel DNS servers, closing the leak route policy
//! cannot fix: smart multi-homed resolution queries the physical adapter's
//! DNS servers on the physical interface regardless of routes. The rule is
//! the resolver-level steering; the WFP DNS block in `wfp.rs` is the
//! enforcement underneath it (apps that query DNS servers directly,
//! bypassing the system resolver).
//!
//! Mechanism: the only documented, supported way to manage NRPT rules is
//! the DnsClient PowerShell module (`Add-DnsClientNrptRule` /
//! `Remove-DnsClientNrptRule`) — the registry format it writes
//! (`HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DnsClient`) is not
//! documented, so we do not write it directly. Shelling out from the
//! elevated client is accepted for this prototype; note the dependency
//! here. `routes.rs` documents why an elevated child process is a hijack
//! risk (inherited PATH/SystemRoot/PSModulePath), so the spawn below is
//! hardened: powershell.exe is resolved from the Windows directory via
//! SHGetKnownFolderPath (never the user-controllable environment), the
//! child gets a minimal scrubbed environment, and profiles/module
//! auto-loading from user paths are disabled.
//!
//! Lifecycle: install and removal are driven by `routes.rs` like every
//! other system change — recorded in route_state.json BEFORE the rule is
//! applied, removed on clean teardown (RouteGuard drop) and on crash
//! recovery (restore_from_state_file), so a leftover rule can never break
//! DNS after the VPN is gone.

use std::net::IpAddr;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use tracing::debug;
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{FOLDERID_Windows, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
use windows::core::PWSTR;

/// NRPT operations behind a seam so lifecycle tests never spawn a process.
/// Production uses the PowerShell implementations; tests substitute
/// recording stubs (same style as routes.rs's CoveringRouteOps).
#[derive(Clone, Copy)]
pub struct NrptOps {
    /// Install the `.` catch-all rule pointing at the given nameservers.
    pub install: fn(&[IpAddr]) -> Result<()>,
    /// Remove every `.` rule (idempotent: Ok when none exist).
    pub remove: fn() -> Result<()>,
}

/// Production operations via the DnsClient PowerShell module.
pub const POWERSHELL_OPS: NrptOps = NrptOps {
    install: install_via_powershell,
    remove: remove_via_powershell,
};

fn install_via_powershell(servers: &[IpAddr]) -> Result<()> {
    run_powershell(&install_script(servers))
}

fn remove_via_powershell() -> Result<()> {
    run_powershell(REMOVE_SCRIPT)
}

/// Add-DnsClientNrptRule invocation for the `.` catch-all. The nameservers
/// are parsed IpAddrs from our own config, so they cannot inject into the
/// command line.
fn install_script(servers: &[IpAddr]) -> String {
    let joined = servers
        .iter()
        .map(|s| format!("'{s}'"))
        .collect::<Vec<_>>()
        .join(",");
    format!("Add-DnsClientNrptRule -Namespace '.' -NameServers @({joined})")
}

/// Remove exactly the rules we could have installed: namespace `.` only.
/// Get-DnsClientNrptRule has no -Namespace filter on all builds, so filter
/// in the pipeline.
const REMOVE_SCRIPT: &str = "Get-DnsClientNrptRule | Where-Object { $_.Namespace -eq '.' } \
     | Remove-DnsClientNrptRule -Force -Confirm:$false";

/// Run a PowerShell command with the DnsClient module and fail on non-zero
/// exit. See the module doc for why the spawn is hardened this way.
fn run_powershell(script: &str) -> Result<()> {
    let exe = powershell_path()?;
    let windows_dir = exe
        .ancestors()
        .nth(4) // ...\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
        .map(|p| p.to_path_buf())
        .context("could not derive Windows directory from powershell path")?;
    let system32 = windows_dir.join("System32");
    let ps_dir = system32.join("WindowsPowerShell\\v1.0");

    // Scrubbed environment: nothing inherited from the user session. Only
    // the variables PowerShell needs, all pointing at system locations.
    let path = format!("{};{}", system32.display(), ps_dir.display());
    let module_path = ps_dir.join("Modules");
    let output = std::process::Command::new(&exe)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        // A cleared environment defeats PATH/SystemRoot/PSModulePath
        // hijacking; only known-good values are added back.
        .env_clear()
        .env("SystemRoot", &windows_dir)
        .env("PATH", path)
        .env("PSModulePath", &module_path)
        .env("TEMP", windows_dir.join("Temp"))
        .env("TMP", windows_dir.join("Temp"))
        .output()
        .with_context(|| format!("failed to spawn {}", exe.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        bail!(
            "PowerShell exited with {}: {}{}",
            output.status,
            stderr.trim(),
            if stdout.trim().is_empty() {
                String::new()
            } else {
                format!(" (stdout: {})", stdout.trim())
            }
        );
    }
    debug!("PowerShell NRPT command succeeded: {}", script);
    Ok(())
}

/// Absolute path of the system powershell.exe, resolved through the known
/// folder API (like routes.rs resolves ProgramData) so the result never
/// depends on the user-controllable environment.
fn powershell_path() -> Result<PathBuf> {
    let raw = unsafe {
        SHGetKnownFolderPath(&FOLDERID_Windows, KF_FLAG_DEFAULT, None)
            .context("SHGetKnownFolderPath(FOLDERID_Windows) failed")?
    };
    // Frees the shell allocation on every exit path.
    struct ShellString(PWSTR);
    impl Drop for ShellString {
        fn drop(&mut self) {
            unsafe {
                CoTaskMemFree(Some(self.0.as_ptr() as *const core::ffi::c_void));
            }
        }
    }
    let guard = ShellString(raw);
    let windows_dir = unsafe { guard.0.to_string() }.context("invalid UTF-16 in Windows path")?;
    let exe = PathBuf::from(windows_dir)
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    if !exe.is_file() {
        bail!("{} not found", exe.display());
    }
    Ok(exe)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// The install script must target exactly the `.` namespace with every
    /// configured nameserver quoted as a literal — the rule the smoke test
    /// counts with Get-DnsClientNrptPolicy while connected.
    #[test]
    fn install_script_covers_dot_namespace_and_all_servers() {
        let servers = vec![
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
        ];
        let script = install_script(&servers);
        assert!(script.contains("Add-DnsClientNrptRule"));
        assert!(script.contains("-Namespace '.'"));
        assert!(script.contains("'1.1.1.1'"));
        assert!(script.contains("'1.0.0.1'"));
    }

    /// Removal must be scoped to the `.` namespace so unrelated NRPT rules
    /// (e.g. corporate split-DNS) survive our teardown.
    #[test]
    fn remove_script_is_scoped_to_dot() {
        assert!(REMOVE_SCRIPT.contains("Get-DnsClientNrptRule"));
        assert!(REMOVE_SCRIPT.contains("$_.Namespace -eq '.'"));
        assert!(REMOVE_SCRIPT.contains("Remove-DnsClientNrptRule"));
    }

    /// The powershell path is derived from the Windows directory, never
    /// from PATH or other user-controllable state.
    #[test]
    fn powershell_path_is_system_scoped() {
        let exe = powershell_path().expect("powershell.exe resolves");
        let text = exe.to_string_lossy().to_lowercase();
        assert!(text.contains("system32"));
        assert!(text.ends_with("powershell.exe"));
    }
}
