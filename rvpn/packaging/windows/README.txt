rVPN for Windows
================

WHAT'S IN THIS ZIP
------------------
  rvpn.exe            the command-line client
  rvpn-service.exe    the background service (owns the leak protection;
                      required in TUN mode)
  wintun.dll          the official signed WireGuard wintun driver library
  install.cmd         installer (run as Administrator)
  install.ps1         the same installer, for a PowerShell terminal
  uninstall.cmd       removes everything (run as Administrator)
  uninstall.ps1       the same uninstaller, for a PowerShell terminal
  README.txt          this file
  VERSION.txt         the exact build this zip was made from

INSTALL
-------
1. Unzip somewhere you can reach.
2. Right-click install.cmd and choose "Run as administrator"
   (or run install.ps1 from an elevated PowerShell).
   The installer copies rvpn.exe, rvpn-service.exe and wintun.dll into
   C:\Program Files\rvpn, registers rvpn-service with Windows and
   starts it.
3. Put your server's client.toml and prekey bundle somewhere you can
   reach, open a terminal as Administrator, and run:

       "C:\Program Files\rvpn\rvpn.exe" --config client.toml

   For the full tunnel, client.toml must contain [tun] with
   enabled = true; without it rVPN runs as a local SOCKS5 proxy
   instead. TUN mode needs rvpn-service running: the client installs
   no leak protection itself and refuses to connect without it. That
   is intentional. Check the service any time with:

       sc.exe query rvpn-service

   The state should be RUNNING.

   rvpn-service only needs installing once; the client finds it on
   every later run. Re-running install.cmd over an existing install
   upgrades it (it stops the service, replaces the files and starts
   the service again).

STUCK OFFLINE?
--------------
If the client was interrupted mid-connect and your networking stays
blocked, the leftover filters can be cleared from an elevated
terminal with:

    "C:\Program Files\rvpn\rvpn-service.exe" --reset-filters

(or, while the service is installed, "rvpn.exe --disconnect").

UNINSTALL
---------
Right-click uninstall.cmd and choose "Run as administrator". It stops
and deletes rvpn-service, clears every rVPN filter and removes
C:\Program Files\rvpn.
