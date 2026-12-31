# Changelog

All notable changes to rVPN are documented in this file.

## [Unreleased]

### Added

- **Operator-opened LAN ranges now work for DNS too.** When the server
  operator lists a range in `[network] allowed_internal_ranges`, the
  server's DNS proxy keeps answers inside that range (they are reachable
  through the tunnel) instead of dropping every private answer, and the
  server advertises which of its pushed resolvers live inside opened
  ranges so the client accepts them. A pushed LAN resolver is accepted
  only when the server validated and advertised it; loopback, link-local,
  multicast and unspecified addresses stay refused in every case, and the
  relay's own addresses are never reachable, even if a listed range
  contains them. Custom-mode LAN resolvers remain refused at startup.
  A resolver that sits inside a local network's own prefix (whose
  connected route beats the tunnel's) is refused at connect time with a
  message saying so, on every platform, and the Windows connection
  watchdog re-probes the configured resolver IPs while connected, so a
  LAN prefix that appears mid-session is reported instead of silently
  leaking queries to it. One behaviour changes even with no range
  opened: a `/dns` answer from a pool address now passes when
  client-to-client traffic is allowed (before this release pool
  answers were always dropped). With client-to-client off, nothing
  changes unless the operator opens a range.

### Fixed

- **Mobile: reject oversized WebSocket frames from the header.** A frame whose
  announced length exceeds the output buffer is now refused before any memory
  is reserved for it, instead of after its payload arrives.
- **Mobile: process buffered WebSocket frames without waiting for more data.**
  When one transport read delivers multiple frames, each complete frame can
  now reach the tunnel immediately.
- **macOS: first connect no longer drops ~0.5 s after coming up.** The
  blocking firewall rules used to load after the relay connection
  opened, and the packet filter's stateful pass rule had no entry for
  the already-established connection, so its next packet was rejected
  and the client burned a reconnect attempt. The blocking rules now load
  before the relay connection opens and gain the tunnel interface's pass
  rules when the tunnel comes up.


- **macOS: fail-open gap between first-connect attempts closed.** When the
  first connect failed partway (for example on a route probe error), the
  client removed its blocking firewall rules before retrying, leaving
  traffic unprotected in the gap. The block now stays in place through
  every retry and is removed only on stop, give-up or signal; on give-up
  the client exits with an error saying traffic is no longer protected.
- **macOS: the IPv6 leak probe now passes the address family.** macOS
  `route -n get` rejects a bare IPv6 address; the probe passes `-inet6`,
  so route setup no longer retries forever on Macs.
- **macOS/Linux: the IPv6 discard routes are cleaned up.** The
  no-IPv6-lease covering routes (`::/1` and `8000::/1` blackholes) are
  recorded in the recovery state and removed on stop, give-up and crash
  restore; a discard route the client did not install is left in place
  and never adopted.

- The client DNS source is now one explicit switch: [tun] dns_mode =
  "server" | "custom" (public #66). "server" uses the resolvers the
  server advertises in the VirtualIp assignment (built-in fallback when
  none arrive); "custom" uses [tun].dns_servers, which must be public
  IPv4 resolvers reached through the tunnel (LAN/loopback/reserved
  entries are refused at startup with a naming error; unparseable and
  IPv6 entries are dropped with a warning). A missing dns_mode
  with a non-empty
  dns_servers behaves as "custom" so existing setups keep working;
  otherwise the default is "server". Pushed
  resolvers must be usable IP literals and are deduped and capped at 4.
  Private, CGNAT and LAN addresses are always rejected: an in-subnet
  resolver could never work (no DNS listener on the tun_ip; the uplink
  filter denies the gateway and the pool). The legacy
  [server.network].dns_servers feeds the advertisement when
  [server.tun].dns_servers is unset (deprecated; a startup warning says
  so). Tunneled DNS queries to the server's /dns endpoint — and relay
  and CONNECT target hostnames — are now resolved through its
  configured dns_servers via hickory-resolver (random txids, source
  and question checks, TCP fallback on truncation, A+AAAA truly in
  parallel, dead resolvers demoted by query statistics; SERVFAIL and
  REFUSED are failures, never answers — only NXDOMAIN and NODATA are
  definitive; bare names are queried as-is with no search suffix; host
  resolver when
  unset; a configured resolver that fails never silently falls back to
  it). The server-side upstream is built from the raw operator config
  before the client-filtered advertisement replaces tun.dns_servers.
  Behavior change: a
  client with [tun].dns_servers unset now uses the server's advertised
  list (built-in default 8.8.8.8) instead of its own built-in default —
  which was 1.1.1.1 alone for a config file omitting the key, and
  1.1.1.1 + 8.8.8.8 with no config file.

### Changed

- **Relative paths written in a configuration file resolve beside that
  file.** A relative file path that the client or server configuration
  (TOML or JSON) sets explicitly is now resolved against the configuration
  file's directory instead of the working directory, so
  `rvpn -c /etc/rvpn/client.toml` finds `./identity.key` in `/etc/rvpn`
  wherever it is started from. This covers the client's `identity_key_file`,
  `prekey_bundle`, `data_dir`, `[server_identity] known_hosts_file`, the
  `[split_tunnel]` `*_file` lists and each `[[server]] prekey_bundle`, and
  the server's `tls_cert_file`, `tls_key_file`, `identity_key_file`,
  `prekey_bundle_file`, `decoy_root`, `[acme] cache_dir` and `[admission]`
  `allow_file`, `pending_file` and `audit_file`. Paths the file does not set
  keep their built-in defaults and still resolve against the working
  directory, so an existing install's `known_hosts.json` pin store,
  identity keys and certificates do not move. Absolute paths and relative
  command-line paths (`--identity`, `--output`) are unchanged. Upgrade
  note: if a configuration writes a relative path for existing state
  (identity keys, the known-hosts pin store, the data directory, TLS
  certificates, the ACME cache or the admission files) that is kept in the
  working directory rather than beside the configuration, the client or
  server now refuses to start and names both locations, instead of
  starting with empty state (for the pin store, that would mean silently
  re-pinning the server). Move the file beside the configuration or write
  its absolute path. (public #16)

## [1.4.0] — 2026-12-03

### Added

- **Windows command-line client (beta).** The first Windows build of the
  client: wintun TUN mode with the full encrypted tunnel, crash-safe route
  and DNS cleanup, an IPv6 block, and a service skeleton for the coming
  background-service split. (#40)
- **Windows leak protection held across reconnects and against inbound
  access.** The WFP block filters persist across reconnects instead of
  reopening between attempts, and inbound traffic is restricted to the
  local network while connected. (#47)
- **Per-packet transport-layer block for off-tunnel DNS on Windows.**
  During a reconnect, a DNS lookup already in progress can no longer leave
  the tunnel: UDP/TCP port 53 is blocked at the transport layer for the
  reconnect window. (#49)
- **Server-side client admission control.** A deny-by-default allow-list
  with a learn-then-enforce mode: the server can first observe which
  client identities connect, then enforce the list. (#37)
- **Ratchet v2 wire format.** Headers authenticate as additional
  authenticated data and the ratchet commits only after verification. The
  v2 format is negotiated per session: a current server keeps working
  with v1-only clients until the coded v1 sunset, while a current client
  refuses a v1-only server — upgrade servers before clients. (docs: #38)
- **The client verifies the server's signed identity-X25519 proof** from
  the ServerHello, binding the encryption key to the server identity.
  (#30)
- **The configuration file refuses unknown keys and sections** at startup
  instead of silently ignoring typos. (#43)

### Fixed

- **TLS on Windows uses the system root store** for certificate
  verification. (#42)
- **An identity mismatch never connects silently**: the strict-mode flags
  are renamed for clarity, and a failure to persist the trust-on-first-use
  pin fails the connection rather than continuing unpinned. (#34)
- **Mobile DNS replies are verified**: UDP-forward replies are checked for
  source, transaction ID and question before being accepted. (#33)
- **The DNS UDP listener survives peer errors** instead of exiting after
  the first malformed packet. (#15)

### Changed

- **The TLS stack is consolidated on rustls 0.23** and the rustls-acme
  fork is retired. (#31)
- **hickory-proto 0.24 → 0.26** (with the yanked spin 0.9.9 replaced).
  (#32)
- Dependency cleanup: the unused rustls-platform-verifier is removed.
  (#35)
- CI now gates Windows release builds: no `SSL_CERT_FILE` in the
  environment, the WFP code compiles and tests in release mode, and debug
  strings must not survive into the release binary. (#48)

## [1.3.9] — 2026-11-18

### Added

- **The installer ships in this repository** at `scripts/install.sh`, and
  install commands fetch it by release tag. The installer verifies the
  signed release manifest fail-closed against a compiled-in release key and
  refuses versions below its rollback floor (`RVPN_MIN_VERSION`). (#20)
- **Opt-in client-to-client traffic and internal-range exemptions for TUN
  mode** (register C24). The containment introduced in
  v1.3.7 also blocked clients on the same server from reaching each other
  (LAN games, file sharing, local services). Two new `[server.network]`
  settings restore that capability deliberately, default off:
  `allow_client_to_client = true` permits traffic within the server's own
  TUN pool only (never the whole of 10.0.0.0/8), and
  `allowed_internal_ranges = ["192.168.1.0/24", ...]` lists additional
  internal CIDRs clients may reach. Both apply to all three enforcement
  layers — the userspace uplink filter, the iptables `RVPN_FORWARD` chain
  and the pf anchor — with the exemptions inserted ahead of the special-use
  drops so they actually match. The server's own addresses stay denied
  ahead of every exemption (including the TUN gateway and addresses that
  appear after startup), relay paths never consult the exemptions, and
  dangerous allow-list entries (default routes, loopback, link-local/cloud
  metadata, IPv6 ULA, ranges containing a server address, ranges overlapping
  the TUN pool — which would re-open client-to-client with the flag off —
  and IPv6 entries until an IPv6 pool exists) refuse startup.
  With both settings at their defaults the containment is unchanged.
  Operators upgrading from v1.3.6 who relied on client-to-client traffic
  must set `allow_client_to_client = true`.

### Fixed

- **`rvpn-server` rejects unknown command-line arguments** instead of
  silently ignoring them, and `--version`/`--help` are handled before
  startup (so they work without a config file and certificates). (#18)
- **Installer usage text** no longer suggests piping a download straight
  into a shell, and points at the release-tag origin. (#20)

### Security

- **TUN uplink packets must carry the session's own assigned tunnel IP as
  their source.** Previously the server never checked the packet source
  against the session's lease, so a client could spoof another client's
  pool address — steering internet hosts' replies into that client's tunnel
  (all versions), or impersonating them once client-to-client is enabled.
  Packets with any other source (or sessions without an assigned lease) are
  now dropped before they reach the TUN device. The allowed-range firewall
  exemptions are bound to the pool as source (`-s <pool>` / `from $tun_net`)
  so a spoofed source can never reach an operator-listed LAN.
- **CI supply-chain pinning:** every GitHub Actions `uses:` in this
  repository's workflows is pinned to a full commit SHA verified against
  the upstream ref. (#19)

## [1.3.8] — 2026-11-18

### Fixed

- **Certificate issuance no longer dies at startup when the CA offers an
  ACME challenge type the client doesn't implement.** Let's Encrypt began
  offering `dns-persist-01`, and the bundled ACME client rejected the
  whole order on the unknown variant, refusing to serve. Unknown
  challenge types are now ignored during selection: issuance proceeds
  with `tls-alpn-01` and fails only when no supported challenge is
  offered. The same change tolerates challenge types that omit the
  `token` field, which RFC 8555 only requires for http-01/dns-01/
  tls-alpn-01. Shipped as a pinned backport of the upstream rustls-acme
  fixes; see the `[patch.crates-io]` note in `rvpn/Cargo.toml`. (#1)

### Security

- **Dependency security updates:** rustls 0.23.46, rustls-webpki 0.103.17 and
  webpki-roots 1.0.12 (semver-compatible), fixing the open RustSec advisories
  on those versions. The rustls 0.22 line used by the tunnel TLS stack still
  carries advisories with no fix on 0.22; the 0.23 migration is tracked. (#9)
- **CI now runs `cargo audit`** weekly and on lockfile changes, with a triaged,
  dated ignore list. (#8, #10)

### Documentation

- **README gains a "Why a new protocol instead of WireGuard?" section**
  and an accuracy pass against the shipped code: the decoy claim now
  describes what the server actually does (operator-supplied static
  files; hosted servers get a per-hostname rendered page from
  provisioning outside this repo), the release/padding/flow-control
  wording matches the implementation, and the README says plainly what
  the server operator can see. (#6, #12)

## [1.3.7] — 2026-11-17

This release replays seven weeks of development from the private
repository onto the public core: tunnel-pool, stats, reconnect and
ACME hardening across client and server, the egress/firewall modules,
and the mobile API surface. It also fixes crate metadata: the license
field now reads AGPL-3.0-or-later (the LICENSE file was always the text
that matters; the SPDX string was wrong), the repository link points at
this repo, and the minimum Rust version is 1.88 (the locked graph needs
it: time 0.3.47 via rustls-acme declares 1.88, base64ct 1.8.3 is
edition-2024).

**Fork owners: rebase onto this release** — it carries two
security-relevant fixes (below).

### Privacy

- **The server no longer logs client IP addresses, tunnel IPs,
  destinations or DNS names at the default `INFO` level.** Those appear
  only at `debug`/`trace` (`-v`/`-vv`). A build-time test fails if a
  default-level log line names a client identifier again. Operators on
  earlier versions should treat their logs as containing connection
  records.

### Security

- **Fixed skipped-key lookup in the Double Ratchet** so out-of-order
  messages decrypt instead of failing (previously could drop late
  packets).
- **Added an optional Ed25519 signature binding the server's identity
  X25519 key.** The mobile library verifies it when present; unsigned
  legacy bundles are still accepted. Note: servers do not yet produce the
  signature, and clients do not yet require it — this change ships the
  format and verification path only; enforcement follows in a later
  release. Until then the legacy path remains a downgrade route.

## [1.3.6] — 2026-09-25

Patch release: a built-in stats dashboard for the CLI client, and a round
of mobile memory and reconnect-stability fixes.

### Added

- **MRTG/RRD-style stats dashboard (client).** The CLI can now serve a
  self-contained HTML page with live graphs (throughput, connections) and
  a JSON endpoint at `/api/stats.json` from a small embedded HTTP
  listener. History is kept in memory for 24 hours. Enable with
  `--dashboard-listen 127.0.0.1:9800` or `[dashboard] enabled = true`.
- **Dashboard access control.** `allow_cidrs` restricts which client IPs
  may view the dashboard (localhost only by default), so it can be shared
  safely on a LAN.

### Fixed

- **Memory leak at the Rust/Swift packet boundary (mobile).** The tunnel
  write loop now wraps the entire iteration (packet drain, packet write
  and status write) in an autoreleasepool. Previously the periodic status
  write autoreleased several KB per call on a thread whose pool never
  drained, leaking ~600 KB/min into the default malloc zone.
- **Stack corruption in the mobile memory diagnostics.** A hand-declared
  `malloc_statistics_t` was 16 bytes short of the platform struct; the C
  write smashed the stack and segfaulted the process at the next session
  end. The declaration now matches the platform header.
- **Overnight extension kills (iOS).** `wake()` no longer tears down the
  Rust core on every maintenance wake, `sleep()` keeps it alive, and
  zombie keepalive tasks no longer send shutdowns into successor
  connections.
- **Reconnect resilience.** The keepalive probes before declaring a
  session dead after a doze, a background assertion is held across every
  reconnect, and the platform health check no longer races the client's
  own reconnect logic.

### Changed

- **Removed the dead Android JNI state-callback path.**

## [1.3.5] — 2026-09-13

Patch release: seamless mobile roaming, pooled multiplexing with TLS
session resumption, and per-instance decoy login pages.

### Added

- **Pooled multiplex mode (client).** Many flows now share a small set of
  long-lived WebSocket connections instead of one connection per flow, with
  credit-based per-flow flow control (256 KiB initial window) and strict
  wire ordering: every encrypt→send path on a shared ratchet is
  serialized, since the Double Ratchet drops reordered frames.
- **TLS 1.3 session resumption (client + mobile).** Reconnects offer the
  cached session ticket (1-RTT PSK), skipping the certificate flight.
- **Per-instance decoy login pages (server).** Non-VPN HTTPS requests are
  served a realistic, randomly chosen login page (webmail, NAS, photo
  sharing, and more) generated per server instance, so no two servers
  present the same face to a prober.
- **Multi-server Direct TUN routing (mobile).** Profiles can carry extra
  exit servers, each with its own route domains and route IPs. Each exit
  resolves names through its own in-tunnel DNS-over-HTTPS channel, and
  every answer teaches the router which exit owns those IPs. Shipped in the
  iOS / macOS / Android apps as v1.2.9.

### Fixed

- **Sticky TUN IP leases across reconnects (server).** Tunnel IPs are now
  leased by the client's X25519 identity key instead of its source IP and
  port. Roaming between Wi-Fi and cellular hands back the same tunnel
  address. Previously the new connection got a fresh IP while the OS kept
  routing to the old one, leaving the tunnel "connected" but passing no
  traffic until a manual reconnect.
- **Pooled-tunnel reliability (multiplex).** Flow-control, wire-order, and
  drain-handling fixes; pooled TCP connections are validated before reuse,
  and control frames travel on a priority channel so bulk data can't delay
  flow lifecycle or credit grants.
- **Ad-block false positive.** The blocklist no longer swallows
  graph.instagram.com.

## [1.3.4] — 2026-08-24

Patch release: DNS resilience and correctness, and a permanent fix for
long-running memory growth in the CLI client.

### Fixed

- **DNS resolver fallback chain (client).** When every configured
  nameserver drops queries (observed in the field on both major CN public
  resolvers, 223.6.6.6 and 114.114.114.114), the client now falls through
  to last-resort public resolvers (1.1.1.1, 8.8.8.8) instead of answering
  SERVFAIL. Fixes the recurring "everything stops resolving roughly once an
  hour" report. The system-resolver fallback also no longer loops back into
  the client's own DNS proxy when rvpn is the system resolver.
- **Non-A/AAAA queries answered properly (client + server).** NS, TXT, MX,
  HTTPS and PTR queries are now resolved locally via raw UDP forward.
  Previously the tunnel DNS protocol (A/AAAA only) returned empty NODATA for
  these, or A records that did not match the question type, so tools like
  `dig` got empty or bogus answers through the proxy.
- **Honest failure signalling (client).** A server-side resolution failure
  is now returned as SERVFAIL instead of a NOERROR with zero answers, which
  had wrongly told stub resolvers the name existed with no such record.
- **Query-type filtering (server).** The DNS handler now returns NODATA for
  qtypes other than A/AAAA instead of unfiltered address lists.
- **Memory growth (client).** The CLI now uses mimalloc as its global
  allocator. glibc's malloc arenas never returned memory under the client's
  allocation churn, growing a long-running gateway by ~5 MB/hour (850 MB
  after one week). The same workload now holds flat at ~25 MB RSS
  indefinitely, with no environment workarounds. Build with
  `--no-default-features` to use the system allocator for diagnostics.

## [1.3.3] — 2026-08

Patch release: server-side DNS relay robustness and a client memory-leak
fix in WebSocket backpressure handling.

### Fixed

- The server-side DNS relay resolved queries one at a time with no timeout;
  a single stalled lookup silently stopped all DNS answers on the tunnel
  until the client gave up and reconnected. Queries now resolve concurrently
  with a 5 s ceiling, a saturated server fails fast instead of silently
  dropping queries, and the client detects a blackholed DNS tunnel in ~10 s
  instead of 60 and reconnects in about a tenth of a second.
- AAAA lookups are answered locally (the tunnel has no IPv6 upstream),
  halving DNS tunnel traffic and keeping name resolution alive while the
  tunnel path is being interfered with.
- Server DNS response TTL raised from 300 s to 900 s, cutting tunnel
  round-trips and lengthening outage survival.
- A client memory leak in WebSocket backpressure handling that grew `rvpn`
  by hundreds of MB over a week.

For earlier releases, see the git history and release notes.
