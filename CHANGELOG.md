# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-11-30

### Breaking Changes

- **Schema v2.0.0 (`schema_version: "2.0.0"`):** Restructured JSON report output across Windows (`scripts/audit_windows.ps1`), macOS/Linux (`scripts/audit_unix.sh`), and `scripts/format_report.py`.
- Unified adapter bus, driver, and power telemetry under `adapter_hardware`.
- Added new top-level sections: `egress_routing`, `obss_5ghz_80mhz`, `band_6ghz`, `system_and_filters`, and `mtu_probe`.
- Extended latency statistics with `jitter_ms` and `p95` RTT; `loss_pct` now reports `null` when `sent == 0` instead of `100`.

### Added

- **Egress Routing Sanity Check:** Detects when traffic silently escapes over Ethernet or a VPN (`egress_routing.matches_wifi_adapter == false`) instead of the Wi-Fi adapter under test.
- **Active RF & 80 MHz OBSS Analysis:** Enables active `WlanScan` by default (`-NoActiveScan` / `--no-active-scan`, `-FullScan` / `--full-scan`), 5 GHz 80 MHz OBSS block aggregation with QBSS `channel_utilization_pct`, stronger/equal competitor detection, blind RF scan warnings (`total_bssids <= 1`), and 6 GHz non-DFS/PSC classification.
- **OS, Driver & PCIe/M.2 Power Diagnostics (Windows):** Audits WLAN and System Event IDs (`8002`, `8003`, `11004`, `11006`, `5002`, `5005`, `5007`, `10400`) with 24h vs. 14d baseline comparison, XML `ReasonCode` / `RSSI=255` / `0x48005` parsing, `driver_installed_at` attribution, `PCIe ASPM`, `LpsEn`/`IpsEn`/`LpsWowEn` registry power keys, `RSC` offloads, USB Selective Suspend, and third-party NDIS filter inspection.
- **MTU Probe & Uncached DNS Benchmark:** Adds sequential `1400` / `1472 DF` MTU fragmentation checks and true uncached random-subdomain DNS latency benchmarks.
- **Configurable Bufferbloat Load Tests & Timeout Guards:** Adds `-LoadDurationSec` / `--load-duration`, `-DownloadUrl` / `--download-url`, `-UploadUrl` / `--upload-url`, `-Quiet` / `--quiet`, bounded `curl` timeouts (`--connect-timeout`, `--speed-time`, `--speed-limit`, `--max-time`), `stderr` progress logging for degraded links, and upload short-circuiting when download fails with 0 bytes.
- **Comparison Report Enhancements:** Adds `Recovered` status in `scripts/format_report.py compare` when metrics move from `N/A` to valid measurements.

### Changed

- Migrated Windows download and upload stress tests to native `curl.exe` instead of `.NET HttpClient`, aligning behavior with macOS/Linux and avoiding TLS/upload renegotiation failures.
- Updated `SKILL.md`, `README.md`, `prompts/web_analyzer_prompt.md`, `references/interpretation_rubric.md`, `references/router_optimization_guide.md`, and `examples/sample_before_after.md` to `v2.0.0`.

### Fixed

- **Windows Load Test Throughput with `curl.exe`:** Fixed throughput measurement/parsing during live Windows stress tests so sustained Download and Upload Mbps readings are reported accurately.
- **Native Microsoft & Hyper-V NDIS Filter Exclusion:** Excluded built-in Microsoft and Hyper-V NDIS filters from `ndis_third_party_filters` so only genuine third-party filters (such as `SeLow` or `Wintun`) are flagged.
- **Active VPN/Tunnel vs. Inactive Service Detection:** Distinguished active VPN/tunnel interfaces from installed or stopped VPN background services to prevent false-positive egress/VPN warnings.
- **Short-SSID Anonymization Guard:** Enforced `MIN_FREE_TEXT_SSID_LEN = 4` with boundary checks so short SSIDs never corrupt technical vendor strings (e.g., `Realtek`).
- **Signed Delta & Zero-Sample Latency Reporting:** Fixed signed delta formatting in Markdown comparisons and prevented `sent == 0` probes from reporting false `100%` packet loss.

### Upgrade Notes

- Re-capture both `before.json` and `after.json` using `v2.0.0` scripts before running `scripts/format_report.py compare`; `v1.0.0` JSON files are not schema-compatible with `v2.0.0`.
- On Windows PowerShell 5.1, always pass `-OutFile <path>` (writes clean UTF-8 without BOM) instead of using `>` output redirection.

## [1.0.0] - 2026-11-23

### Added

- Initial public release of the cross-platform, read-only **Wi-Fi Network Audit** Agent Skill for Google Antigravity/Gemini CLI, Anthropic Claude Code, OpenAI Codex CLI, and web AI chats.
- Sequential diagnostic scripts for Windows (`scripts/audit_windows.ps1` with multi-interface parsing) and macOS/Linux (`scripts/audit_unix.sh`).
- Python report utility (`scripts/format_report.py`) supporting anonymization, Markdown rendering, and Before vs. After comparison tables.
- Diagnostic rubric (`references/interpretation_rubric.md`), guided router optimization reference (`references/router_optimization_guide.md`), web analyzer prompt (`prompts/web_analyzer_prompt.md`), and anonymized sample output (`examples/sample_before_after.md`).
- Public repository hygiene: MIT `LICENSE`, `.gitattributes` (LF for `.sh`, CRLF for `.ps1`), Zero-PII integrity tests (`tests/test_repo_integrity.py`), and GitHub Actions CI matrix (Linux + Windows).

[2.0.0]: https://github.com/joselito404/wifi-network-audit/compare/v1.0.0...v2.0.0
[1.0.0]: https://github.com/joselito404/wifi-network-audit/releases/tag/v1.0.0
