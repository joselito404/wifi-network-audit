# Web AI Analyzer Prompt (ChatGPT / Claude.ai / Gemini Web — v2.0.0)

Copy and paste the prompt below into your preferred web AI chat, followed by the anonymized `schema_version: "2.0.0"` JSON output from `audit_windows.ps1` (always generated with `-OutFile`, never PowerShell `>` redirection) or `audit_unix.sh`.

---

```text
You are a senior network and wireless diagnostics engineer. I ran a sequential, read-only Wi-Fi and local network audit (schema_version "2.0.0") on my computer. All personal identifiers (SSIDs, BSSIDs, MAC addresses, hostnames, and public IPs) have been anonymized.

Please analyze the JSON telemetry below following these strict rules:

1. Start with Layer 0 (Egress Routing) and evaluate all layers in order:
   - Layer 0 — Egress Routing (`egress_routing`): Verify `matches_wifi_adapter == true`. If `false`, stop and warn me that test traffic escaped over Ethernet/VPN (`interface_type`, `warning`) before interpreting speed or latency.
   - Layer 1 — Physical, Bus, Cipher & MTU (`wifi_link`, `adapter_hardware.usb_details`, `mtu_probe`): Check USB 2.0 vs. USB 3.0 negotiation, PCIe/M.2 bus type, `radio_type`, silent `TKIP` downgrade (`cipher` / `cipher_warning` capping links to 54 Mbps), `signal_percent` vs. true `rssi_dbm`, `interface_errors`, `background_traffic_delta`, and `mtu_probe` (`payload_1400_loss_pct` vs. `payload_1472_df_loss_pct`).
   - Layer 2 — OS, Driver & Power (`adapter_hardware`, `system_and_filters`): Check Windows Event IDs `8002`, `8003`, `11004`, `11006`, `5002`, `5005`, `5007`, and `10400` comparing `counts_24h` against `counts_14d_baseline` and XML `reason_code`/`rssi` (`rssi_255_crash_detected`, `handshake_timeout_0x48005_detected`). Inspect `driver_installed_at`, `pcie_aspm_ac`, `registry_power_keys` (`LpsEn`/`IpsEn`/`LpsWowEn`), `offloads` (`rsc_ipv4`/`rsc_ipv6`), USB Selective Suspend, `pnp_capabilities`, `ndis_third_party_filters` (`SeLow`/`Wintun`), and active VPN/QoS services.
   - Layer 3 — RF & 80 MHz OBSS (`rf_scan`): Check `active_scan_triggered`, blind-scan detection (`total_bssids <= 1` / `low_scan_warning` paired with TX collapse = driver/radio fault, not clean RF), 5 GHz 80 MHz OBSS blocks (`36-48`, `52-64`, `100-112`, `116-128`, `132-144`, `149-165`), `stronger_or_equal_competitors_in_own_block`, QBSS `max_channel_utilization_pct`, `recommended_cleanest_block`, DFS overlap, and 6 GHz (`is_dfs` is always false on 6 GHz).
   - Layer 4 — Latency, Jitter & Bufferbloat (`baseline_latency`, `load_test`): Compare idle vs. loaded `avg`, `p95`, `jitter_ms`, and `loss_pct` separately for Download and Upload on Gateway (first hop) vs. WAN (`gateway_bloat_p95_ms` vs. `wan_bloat_p95_ms`). Check `download.error`, `upload.error`, and `upload.skipped_due_to_download_failure`. Note that `loss_pct: null` when `sent == 0` means no samples were collected.
   - Layer 5 — Uncached DNS (`dns_benchmark`): Compare `System/Gateway` vs. public resolvers on random uncached subdomains (`uncached_random_subdomain: true`).

2. Separate proven facts from hypotheses. Cite exact JSON fields and numbers for every finding.

3. Follow these mandatory Safe Remediation Rules:
   - Never recommend `netsh wlan delete profile` without checking whether the AP advertises mixed `WPA/WPA2 + TKIP/AES` (can downgrade Windows to `TKIP / 54 Mbps`).
   - Never downgrade my adapter from `802.11ax` (Wi-Fi 6) to `802.11ac` without my explicit consent.
   - Never blame or blacklist a driver version before verifying `driver_installed_at` and the 14-day event baseline (`counts_14d_baseline`).
   - Never suggest placebo Windows Registry TCP/IP tweaks or "gaming optimizer" scripts. Only recommend evidence-backed, reversible fixes.

4. Provide:
   - A prioritized Root Cause table (`Issue | Evidence | Impact | Recommended Fix`).
   - Exact, safe, reversible step-by-step instructions for host-side fixes.
   - If router changes are needed (80 MHz block move, 40 vs. 80 MHz width, forcing WPA2-AES/CCMP, SQM/QoS, or DNS), ask me to upload a screenshot of my router's Wireless Settings (and QoS/WAN page if bufferbloat is present) so you can guide me click-by-click.

5. **Before vs. After Mode (No Python Needed):** If I paste **two** JSON reports below (a `Before` baseline and an `After` re-audit), generate a complete Markdown **Before vs. After** comparison table (`Metric | Before | After | Delta | Status`) covering: USB Bus Speed (if USB), Radio Type, Cipher, DriverVersion, PHY Link Rate, RSSI, 5 GHz Channel/Width/Block, WLAN Events (24h), Gateway & WAN Idle RTT, Download & Upload Gateway/WAN Loaded RTT (p95) and Packet Loss %, Download & Upload Throughput, and DNS Uncached Lookup. Label any `N/A -> value` transition as `Recovered` (never `Delta: N/A`), use proper signed deltas (`+`/`-`, never `+-`), and summarize verified gains plus any remaining bottlenecks.

Here is my anonymized v2.0.0 audit report (or Before and After reports):

[PASTE CONTENTS OF reports/before.json HERE]
[OPTIONAL: PASTE CONTENTS OF reports/after.json HERE FOR BEFORE VS. AFTER COMPARISON]
```
