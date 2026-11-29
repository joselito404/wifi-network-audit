---
name: wifi-network-audit
description: Audits Wi-Fi and local network performance sequentially across Windows, macOS, and Linux (v2.0.0) to isolate egress routing, hardware/PCIe/USB, cipher, driver, 80 MHz OBSS RF, MTU, DNS, and bufferbloat bottlenecks. Use when the user asks to diagnose slow Wi-Fi, upload collapse, high ping, packet loss, lag spikes, adapter drops, or optimize router settings with a Before vs. After report.
---

# Wi-Fi & Local Network Audit (v2.0.0)

## Core Rules

1. **Read-Only by Default:** Never modify power plans, PCIe ASPM, USB selective suspend, adapter advanced properties, Windows Registry keys, WLAN profiles, DNS settings, or router configuration without explicit user confirmation.
2. **Strict Sequential Execution:** Never run idle ping, MTU probe, DNS benchmark, download throughput, upload throughput, or loaded latency tests in parallel. Concurrent traffic contaminates RTT, jitter, and bufferbloat measurements.
3. **Privacy First:** Keep all outputs anonymized by default (hashed or masked SSIDs, BSSIDs, MAC addresses, hostnames, and public IPs). Never paste raw credentials or unredacted network identifiers into reports.
4. **No Placebo Tweaks:** Reject unverified registry hacks (e.g., disabling Nagle globally, random TCP autotuning overrides, or "gaming optimizer" scripts). Recommend only evidence-backed, reversible fixes tied to observed metrics.

---

## Safe Remediation Rules

Follow these mandatory safety guardrails before proposing any host-side or WLAN profile fix:

1. **Protect Against Silent TKIP Downgrades:** Never recommend `netsh wlan delete profile` without first checking whether the AP advertises mixed `WPA/WPA2 + TKIP/AES` (can cause Windows to silently downgrade the re-created profile to `TKIP / 54 Mbps` legacy `802.11a/g` mode).
2. **Preserve Wi-Fi 6 (`802.11ax`) Mode:** Never downgrade a user's adapter from `802.11ax` (Wi-Fi 6) to `802.11ac` without explicit user consent and documented evidence of an AP/driver interoperability fault.
3. **Verify Driver Attribution Before Blaming a Version:** Never blame or blacklist a driver version before verifying its actual install date (`adapter_hardware.driver_installed_at`) and comparing `system_and_filters.wlan_events.counts_24h` against `counts_14d_baseline`.

---

## Step 1: Collect Baseline Telemetry (Before)

> **Path Resolution:** All `scripts/` and `references/` paths in this skill (`scripts/audit_windows.ps1`, `scripts/audit_unix.sh`, `scripts/format_report.py`, and `references/*.md`) are relative to the **skill's own directory** (where `SKILL.md` resides) — **not** the user's current workspace. When installed globally (e.g., `~/.gemini/antigravity/skills/wifi-network-audit/`, `~/.claude/skills/wifi-network-audit/`, or `~/.codex/skills/wifi-network-audit/`), resolve those paths from the skill directory while saving output reports (`reports/before.json`, `reports/after.json`, `reports/comparison.md`) in the user's working directory (or a writable `reports/` folder).

> **Windows Output Encoding Rule:** Always pass `-OutFile <path>` to `audit_windows.ps1` (writes clean **UTF-8 without BOM**). **Never** use `>` redirection in Windows PowerShell 5.1, which writes UTF-16LE files that corrupt JSON parsing.

Detect the host OS and run the corresponding read-only audit script sequentially (`schema_version: "2.0.0"`), saving the JSON report under `reports/before.json` (replace `<SKILL_DIR>` with the directory containing this `SKILL.md` when running from another workspace):

- **Windows (PowerShell):**
  ```powershell
  powershell -ExecutionPolicy Bypass -File "<SKILL_DIR>/scripts/audit_windows.ps1" -Format Json -OutFile reports/before.json
  ```
- **macOS / Linux (Bash):**
  ```bash
  bash "<SKILL_DIR>/scripts/audit_unix.sh" --format json --out reports/before.json
  ```

**Optional v2.0.0 Flags (when needed):**
- `-NoActiveScan` / `--no-active-scan`: Skip active `WlanScan` refresh (active scan is ON by default).
- `-FullScan` / `--full-scan`: Dump all discovered BSSIDs instead of Top-20 + same-block cap.
- `-LoadDurationSec <4..30>` / `--load-duration <4..30>`: Target minimum duration for DL/UL bufferbloat tests (default `8`).
- `-DownloadUrl <url>` / `--download-url <url>` and `-UploadUrl <url>` / `--upload-url <url>`: Override default Cloudflare test endpoints.
- `-SkipLoadTest` / `--skip-load`, `-PingCount <1..200>` / `--ping-count <1..200>`, `-Quiet` / `--quiet`.

Wait for the script to finish completely before reading `reports/before.json`.

---

## Step 2: Diagnose Bottlenecks

Read `references/interpretation_rubric.md` and evaluate the baseline `v2.0.0` JSON across all layers in order:

0. **Egress Routing Sanity Check:** Verify `egress_routing.matches_wifi_adapter == true`. If `false`, traffic is escaping over Ethernet or a VPN (`egress_routing.interface_type` / `warning`) — flag the false reading before interpreting latency or throughput.
1. **Physical, Bus, Cipher & MTU Layer:** Check USB 2.0 (`480 Mbps`) vs. USB 3.0 (`5 Gbps`) negotiation (`usb_details`), PCIe/M.2 bus type, `radio_type`, silent `TKIP` downgrade (`cipher` / `cipher_warning`), `signal_percent` vs. true `rssi_dbm`, `interface_errors`, `background_traffic_delta`, and `mtu_probe` (`1400` vs. `1472 DF`).
2. **OS, Driver & Power Layer:** Check `system_and_filters.wlan_events` across **Event IDs `8002`, `8003`, `11004`, `11006`, `5002`, `5005`, `5007`, and `10400`**, comparing `counts_24h` vs. `counts_14d_baseline` and XML `reason_code` / `rssi` (`rssi_255_crash_detected`, `handshake_timeout_0x48005_detected`). Inspect `driver_installed_at`, `pcie_aspm_ac`, `registry_power_keys` (`LpsEn`/`IpsEn`/`LpsWowEn`), `offloads` (`rsc_ipv4`/`rsc_ipv6`), USB Selective Suspend, `pnp_capabilities`, `ndis_third_party_filters` (`SeLow`/`Wintun`), and active VPN/QoS services.
3. **RF & 80 MHz OBSS Layer:** Check `rf_scan.active_scan_triggered`, blind-scan detection (`total_bssids <= 1` / `low_scan_warning`), band (2.4 / 5 / 6 GHz), DFS overlap (`is_dfs`, never `true` on 6 GHz), and `obss_5ghz_80mhz` (`own_block`, `stronger_or_equal_competitors_in_own_block`, QBSS `max_channel_utilization_pct`, and `recommended_cleanest_block`).
4. **Latency, Jitter & Bufferbloat Layer:** Compare idle vs. loaded `avg`, `p95`, `jitter_ms`, and `loss_pct` for both **Download** and **Upload** against **gateway (first hop)** vs. **WAN (`1.1.1.1`)**. Check `download.error`, `upload.error`, and `upload.skipped_due_to_download_failure`. Note that `loss_pct: null` when `sent == 0` means no samples were collected.
5. **DNS Layer:** Check `dns_benchmark` (`uncached_random_subdomain: true`) comparing System/Gateway against public resolvers.

Present a concise, prioritized findings table to the user: **Root Cause**, **Evidence (exact metric & JSON path)**, **Impact**, and **Recommended Fix**.

---

## Step 3: Guided Router & Host Optimization

If the diagnosis points to router settings (80 MHz block selection, 40 vs. 80 MHz width, WPA2-AES/CCMP vs. mixed TKIP, band steering, QoS/SQM, transmit power, or DNS):

1. Ask the user for a screenshot of their router's **Wireless Settings** (and **QoS / WAN** page if bufferbloat was detected) — remind them to blur passwords or WAN IPs.
2. Consult `references/router_optimization_guide.md` and guide the user **click-by-click** using the exact labels visible in their screenshot.
3. For host-side fixes (e.g., moving a USB adapter to a rear motherboard USB 3.0 port, disabling USB Selective Suspend or PCIe ASPM, disabling RSC offload, or updating a driver after checking `driver_installed_at` and 14d baseline), provide exact reversible commands or UI steps adhering to **Safe Remediation Rules** and wait for user confirmation before running anything that mutates system state.

---

## Step 4: Re-Audit & Generate Before vs. After Report

After the user applies the approved changes:

1. Run the exact same audit script sequentially (resolved from `<SKILL_DIR>`, where `SKILL.md` resides) to capture `reports/after.json`:
   - **Windows (always `-OutFile`, never `>`):**
     ```powershell
     powershell -ExecutionPolicy Bypass -File "<SKILL_DIR>/scripts/audit_windows.ps1" -Format Json -OutFile reports/after.json
     ```
   - **macOS / Linux:**
     ```bash
     bash "<SKILL_DIR>/scripts/audit_unix.sh" --format json --out reports/after.json
     ```
2. Generate the formatted comparison report:
   ```bash
   python "<SKILL_DIR>/scripts/format_report.py" compare reports/before.json reports/after.json --out reports/comparison.md
   ```
3. Present the Before vs. After Markdown table (`Metric | Before | After | Delta | Status`), highlight verified gains (including `Recovered` metrics that moved from `N/A` to valid readings), and note any remaining bottlenecks or external ISP limits that cannot be solved locally.
