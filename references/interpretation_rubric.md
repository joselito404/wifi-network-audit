# Wi-Fi & Network Audit Interpretation Rubric (v2.0.0)

Use this rubric to isolate the true bottleneck layer from sequential `schema_version: "2.0.0"` audit telemetry. Always start with **Layer 0 (Egress Routing)** and evaluate upward from **Layer 1 (Physical)** to **Layer 5 (DNS)**.

---

## 0. Egress Routing Sanity Check (`egress_routing`)

Before interpreting any latency, packet loss, or throughput number, verify that test traffic actually exited through the Wi-Fi adapter:

- **`egress_routing.matches_wifi_adapter == false`:** **False reading.** Traffic is escaping over Ethernet, a VPN tunnel, or another higher-priority interface (`egress_routing.interface_type`, `egress_routing.active_interface`, `egress_routing.warning`).
- **Action:** Do not diagnose Wi-Fi bufferbloat or speed from off-Wi-Fi traffic. Instruct the user to disconnect Ethernet or pause the VPN/tunnel and re-run the audit on Wi-Fi.

---

## 1. Physical, Bus, Cipher & MTU Layer (`wifi_link`, `adapter_hardware.usb_details`, `mtu_probe`)

| Metric | Healthy | Warning | Critical / Bottleneck |
| :--- | :--- | :--- | :--- |
| **USB Bus Speed** (`usb_details`) | SuperSpeed (`5 Gbps` / USB 3.0+) | — | High-Speed (`480 Mbps` / USB 2.0, `bottleneck_detected: true`) on a Wi-Fi 5/6/6E adapter |
| **RSSI (`rssi_dbm`)** | `-30` to `-65 dBm` | `-66` to `-74 dBm` | `<= -75 dBm` (high retries, MCS rate drops) |
| **PHY Link Rate (5 GHz 80 MHz)** | `>= 600 Mbps` | `300–599 Mbps` | `< 300 Mbps` (2.4 GHz fallback, 20/40 MHz, TKIP cap, or poor SNR) |
| **Cipher (`wifi_link.cipher`)** | `CCMP` / `GCMP` (AES) | — | `TKIP` (`cipher_warning` set — forces legacy `802.11a/g`, hard `54 Mbps` cap) |
| **MTU Probe (`mtu_probe`)** | `0%` loss on `1400` and `1472 DF` | `1472 DF` loss only | Loss on both `1400` and `1472 DF` (`fragmentation_or_phy_issue: true`) |

**Diagnostic Notes:**
- **USB 2.0 Fallback:** A USB 3.0 adapter plugged into a front-panel header, unpowered hub, or worn port frequently falls back to USB 2.0 (`480 Mbps` half-duplex ceiling, ~250–300 Mbps real throughput) and causes micro-stutters. Move it directly to a rear motherboard USB 3.0/3.2 port.
- **Silent TKIP Downgrade (`802.11a/g`, 54 Mbps Cap):** If `wifi_link.cipher` is `TKIP` (or `cipher_warning` is non-null), the Wi-Fi 5/6/6E radio is forced down to legacy `802.11a/g` (`54 Mbps` PHY ceiling). This commonly happens when an AP advertises mixed `WPA/WPA2 + TKIP/AES` and Windows re-creates a profile (e.g., after `netsh wlan delete profile`). Fix on the router by forcing `WPA2-Personal (AES/CCMP)` or `WPA2/WPA3-SAE` before touching client profiles.
- **`Signal %` vs. `RSSI dBm` Discrepancy:** Windows `signal_percent` uses a coarse linear mapping (`0% = -100 dBm`, `100% = -50 dBm`). A link reporting `80–85%` can still sit at `-66` to `-68 dBm` with degraded SNR or asymmetric TX retries. Always evaluate `rssi_dbm`, `receive_rate_mbps`, `transmit_rate_mbps`, and `interface_errors` together rather than trusting `signal_percent` alone.
- **MTU Probe (`1400` vs. `1472 DF`):**
  - `payload_1400_loss_pct == 0` AND `payload_1472_df_loss_pct > 0`: Path MTU is below 1500 bytes (common on PPPoE, VLANs, or VPN tunnels). Check router WAN MTU / MSS clamping.
  - Both `payload_1400_loss_pct > 0` AND `payload_1472_df_loss_pct > 0`: Large-frame physical/RF drop or adapter/driver instability, not simply MTU clamping.
- **Background Traffic Contamination:** Check `wifi_link.background_traffic_delta` (`rx_kbps` / `tx_kbps` during the 3-second idle sample). High background downloads/uploads (e.g., cloud sync, game updates) invalidate idle latency baselines.

---

## 2. OS, Driver, Power & PCIe/M.2 Layer (`adapter_hardware`, `system_and_filters`)

### Windows WLAN & System Event IDs (`wlan_events`)

Always compare **`counts_24h`** against **`counts_14d_baseline`** and inspect `recent_samples` (`reason_code` and `rssi` extracted from event XML):

| Event ID | Log / Bucket | Meaning & Diagnostic Signal |
| :--- | :--- | :--- |
| **`8002`** | `WLAN-AutoConfig` | Connection failed. If **`RSSI=255`** (`rssi_255_crash_detected: true`), this is a **radio/firmware crash or invalid RF state**, not weak signal. |
| **`8003`** | `WLAN-AutoConfig` | Network disconnected. Classic signature of USB Selective Suspend, aggressive power saving, or AP kick/roam failure. |
| **`11004`** | `WLAN-AutoConfig` | Wireless security stopped / authentication session dropped mid-connection. |
| **`11006`** | `WLAN-AutoConfig` | Wireless security handshake failure. **`ReasonCode 0x48005`** (`handshake_timeout_0x48005_detected: true`) indicates a **4-way handshake timeout** (cipher mismatch, heavy OBSS interference, or driver/firmware stall). |
| **`5002`, `5005`, `5007`** | `System` (`system_driver_resets`) | Miniport malfunction, internal firmware hang, or hardware reset. |
| **`10400`** | `System` (`system_driver_resets`) | NDIS detected a non-responsive network interface and triggered a reset. |

**Driver Attribution Rule (Mandatory):**
- Never blame or blacklist a driver version before checking **`adapter_hardware.driver_installed_at`** alongside **`counts_14d_baseline`**.
- If a driver was installed months ago with `0` events over the prior 13 days and a sudden burst in the last 24h, the trigger is almost certainly external (new neighbor RF collision, router update, Windows update, or power/thermal event) rather than a newly broken driver version.

### PCIe / M.2 Power, Offloads & Third-Party Filters

- **PCIe ASPM (`power_management.pcie_aspm_ac`):** Active State Power Management (`L0s`/`L1`) on desktop AC power frequently triggers Realtek/MediaTek/Intel M.2 Wi-Fi micro-stutters, TX hangs, or Event `5002`/`10400` resets. Set PCIe Link State Power Management to `Off` on desktop AC.
- **Vendor Registry Power Keys (`registry_power_keys`):** Realtek/MediaTek drivers expose keys such as `LpsEn`, `IpsEn`, `LpsWowEn`, and `L1Support`. Enabled low-power states (`"1"`) can stall TX/RX bursts under load.
- **USB Selective Suspend & PnP Power (`usb_selective_suspend_ac`, `pnp_capabilities`):** For USB adapters, disable USB Selective Suspend and uncheck *"Allow the computer to turn off this device to save power"* (`PnPCapabilities = 24`).
- **Offloads (`offloads.rsc_ipv4` / `rsc_ipv6`):** Receive Segment Coalescing (`RSC`) driver bugs on some Wi-Fi 6 NICs cause severe throughput collapse or TCP latency spikes on an otherwise healthy link. Disabling RSC (`Disable-NetAdapterRsc`) is a targeted, reversible diagnostic step when loaded latency/throughput breaks despite clean RF.
- **Third-Party NDIS Filters & VPN/QoS Services (`ndis_third_party_filters`, `vpn_and_tunnel`):** Filter drivers such as `SeLow` (SoftEther), `Wintun` (WireGuard), packet-capture drivers, or OEM "gaming" QoS utilities can inject jitter, cap upload throughput, or break offloads even when idle.

---

## 3. RF, 80 MHz OBSS & Production Failure Patterns (`rf_scan`)

### Production Pattern A — Healthy Idle + Upload/TX Collapse + OBSS 80 MHz Collision
- **Signature:** Idle gateway ping is healthy (`1–4 ms`, `0%` loss), and download may look acceptable, yet **upload throughput collapses** (or times out with `upload.error`) and **loaded gateway RTT/loss spikes**.
- **Confirmation in JSON:** Check `rf_scan.obss_5ghz_80mhz`:
  - `stronger_or_equal_competitors_in_own_block` is **non-empty** (a neighbor on the same 80 MHz block has signal `>=` your own AP), **and/or**
  - `blocks[own_block].max_channel_utilization_pct` (QBSS load) is elevated (`> 40–50%`).
- **Why it happens:** Your client radio transmits at lower power than a nearby neighbor's AP. Under CSMA/CA, heavy neighbor airtime on the same 80 MHz block starves your client's TX opportunities (upload collapse) while idle single-packet pings slip through.
- **Fix:** Move the router to `obss_5ghz_80mhz.recommended_cleanest_block` (a **different** 80 MHz block — changing ch. 36 to ch. 48 stays in the same `36-48` block!). If every 80 MHz block is crowded, narrow 5 GHz to `40 MHz`.

### Production Pattern B — Healthy Idle + TX Collapse + Blind RF Scan (`total_bssids <= 1`)
- **Signature:** Idle gateway ping looks normal, yet **upload/TX collapses or drops** AND `rf_scan.active_scan_triggered == true`, but **`rf_scan.total_bssids <= 1`** (`low_scan_warning` is set) in a residential/office area where neighboring SSIDs normally exist.
- **Why it happens:** The adapter's receiver/radio state is degraded (driver regression, firmware hang, broken/detached M.2 antenna pigtail, or failed `WlanScan` state). Because the NIC cannot hear neighboring beacons, it transmits blindly or fails clear-channel assessment.
- **Fix:** Do **not** assume "zero interference". Inspect `driver_installed_at`, `wlan_events` (`8002` with `RSSI=255`, `5002`/`5005`/`10400`), power-cycle/cold-boot (disable Fast Startup if `fast_startup_enabled: true`), verify antenna connections, and test a verified driver version.

### Band, DFS & 6 GHz Rules
- **Band:** Desktops and low-latency workloads should stay on **5 GHz** or **6 GHz**, never 2.4 GHz (unless walls make 5 GHz unusable `<= -78 dBm`).
- **5 GHz 80 MHz Blocks:** `36-48` (Non-DFS), `52-64` (DFS), `100-112` (DFS), `116-128` (DFS), `132-144` (DFS), `149-165` (Non-DFS, region-dependent).
- **DFS Channels (`52–144`):** Radar detection forces 10–60s channel vacates or silent fallback to 20 MHz / congested channels. Prefer non-DFS blocks (`36-48` or `149-165`) unless they are heavily saturated by OBSS neighbors and DFS blocks are clean in your area.
- **Wi-Fi 6E / 6 GHz:**
  - `6 GHz` channels are **never DFS** (`is_dfs: false`) and are counted in `rf_scan.band_6ghz`.
  - **PSC (Preferred Scanning Channels):** `5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213` ensure fast discovery without fallback to 5 GHz.
  - **Width & Security:** `160 MHz` is clean and practical on 6 GHz (`320 MHz` for short-range Wi-Fi 7); **WPA3-SAE** is mandatory.

---

## 4. Latency, Jitter & Bufferbloat Layer (`baseline_latency`, `load_test`)

Evaluate **Idle vs. Loaded** latency using **`p95_ms`**, **`jitter_ms`**, **`loss_pct`**, and bloat deltas (`gateway_bloat_p95_ms` vs. `wan_bloat_p95_ms`) separately for **Download** and **Upload**:

| Pattern | Gateway Idle → Loaded (`p95`) | WAN Idle → Loaded (`p95`) | Jitter / Loss Signal | Root Cause |
| :--- | :--- | :--- | :--- | :--- |
| **Healthy** | `1–4 ms → < 15 ms` | `10–25 ms → < 45 ms` | Loaded GW jitter `< 5 ms`, `0%` loss | No significant bottleneck |
| **Local Wi-Fi Contention** | `2 ms → > 35–40 ms` (or `> 100 ms` spikes) | Mirrors gateway spike | High GW jitter (`> 10–15 ms`) or GW loss `> 0.5%` | OBSS 80 MHz collision, weak RSSI, USB 2.0 bus, RSC/power bug, or TKIP |
| **ISP / Router WAN Bufferbloat** | `2 ms → < 12 ms` (stays low) | `15 ms → > 80–300 ms` | High `wan_bloat_p95_ms` while `gateway_bloat_p95_ms` stays low | Router/ISP WAN queue bloat under load; needs SQM (CAKE / FQ-CoDel) |
| **Asymmetric Upload Collapse** | DL healthy; UL GW spikes/drops or `upload.error` | UL WAN spikes/drops | High UL loss or `upload.throughput_mbps` collapses | Check Pattern A (OBSS 80 MHz), Pattern B (blind scan), RSC, or ISP upstream saturation |

**Measurement Invariants to Respect:**
- **`sent == 0` → `loss_pct: null`:** No ping samples were recorded during that phase (never treat `null` as `0%` or `100%` loss).
- **Error Visibility:** Always inspect `load_test.download.error`, `load_test.upload.error`, and `load_test.upload.skipped_due_to_download_failure`. A failed or short transfer cannot be interpreted as "low bufferbloat".
- **Why `p95` and `jitter_ms` Matter:** Averages hide micro-stutters. A gateway `avg` of `8 ms` with a `p95` of `95 ms` and `jitter_ms` of `18 ms` will cause noticeable rubber-banding in games and robotic audio on calls.

---

## 5. DNS Layer (`dns_benchmark`)

`v2.0.0` queries random uncached subdomains (`uncached_random_subdomain: true`) so local OS/router caches do not mask slow upstream resolvers:

| Metric | Healthy | Warning | Critical |
| :--- | :--- | :--- | :--- |
| **Uncached Lookup (`avg_ms`)** | `< 35 ms` | `35–80 ms` | `> 80 ms` (sluggish page loads despite fast bandwidth) |
| **Failures (`failures`)** | `0` | `1` | `>= 2` (packet loss, blocked UDP/53, or unstable resolver) |

**Action:** If `System/Gateway` DNS is consistently slower than public resolvers (`1.1.1.1`, `9.9.9.9`, `8.8.8.8`), update the router's LAN/DHCP DNS settings and re-measure.

---

## Placebo Tweaks & Unsafe Actions to Avoid

Do **not** recommend:
- Global Windows Registry TCP/IP hacks (`TcpAckFrequency`, `TCPNoDelay`, `NetworkThrottlingIndex`).
- Disabling Windows Receive Window Auto-Tuning (`netsh int tcp set global autotuninglevel=disabled`) — usually **reduces** throughput on high-speed links.
- Third-party "ping booster" or "registry optimizer" utilities.
- Blindly running `netsh wlan delete profile` against mixed `WPA/WPA2 + TKIP/AES` APs, downgrading `802.11ax` to `802.11ac` without consent, or blaming a driver without checking `driver_installed_at` and `counts_14d_baseline`.
