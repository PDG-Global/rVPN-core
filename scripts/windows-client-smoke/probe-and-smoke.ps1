# One elevated session: WFP DNS-block probe, then the smoke test.
$work = "C:\Users\j\work\rvpn-test\client-smoke"
$env:RVPN_WINTUN_DLL = "C:\Users\j\work\rvpn-test\rvpn-core\rvpn\target\debug\wintun.dll"
# Test-only: trust the localhost WSL server's self-signed cert (debug builds
# honor SSL_CERT_FILE alongside the Windows root store after PR #42).
$env:SSL_CERT_FILE = "C:\Users\j\work\rvpn-test\server-smoke\cert.pem"

"=== WFP DNS BLOCK PROBE (run: $(Get-Date -Format o)) ===" | Out-File "$work\probe-dns-block.txt"
& "C:\Users\j\work\rvpn-test\rvpn-core\rvpn\target\debug\build\rvpn-client\934880e11ac401be\out\rvpn_client-934880e11ac401be.exe" wfp_dns_block_probe --ignored --nocapture | Out-File "$work\probe-dns-block.txt" -Append
"=== PROBE EXIT CODE: $LASTEXITCODE ===" | Out-File "$work\probe-dns-block.txt" -Append

& "C:\Users\j\work\rvpn-test\client-smoke\smoke.ps1"
