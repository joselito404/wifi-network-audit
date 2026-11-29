# Router Optimization Guide (Click-by-Click Protocol — v2.0.0)

Use this guide after identifying RF/OBSS, cipher, channel width, or WAN bufferbloat issues in the baseline `v2.0.0` audit. Always ask the user for a screenshot of their router's **Wireless Settings** (and **QoS / SQM** page if applicable) so you can reference the exact menu labels on their firmware.

---

## 1. Security Mode & Cipher (Critical — Avoid Mixed `TKIP/AES`)

- **Why it matters:** Many ISP routers ship with mixed `WPA/WPA2` or `TKIP+AES` (`Auto`) enabled for legacy compatibility. Windows clients (especially after deleting/re-creating a WLAN profile) can silently negotiate **`TKIP`**, which forces the Wi-Fi 5/6/6E radio into legacy **`802.11a/g` mode (hard `54 Mbps` cap)**.
- **Recommended setting:**
  - **5 GHz / 2.4 GHz:** Force **`WPA2-Personal (AES / CCMP only)`** or **`WPA2/WPA3-Transition (AES / SAE)`**.
  - **6 GHz (Wi-Fi 6E / 7):** **`WPA3-SAE`** is mandatory by specification — never disable WPA3 on the 6 GHz SSID.
  - **Never** leave `TKIP` or `WPA1/WPA2 Mixed` enabled on your primary 5 GHz SSID.

---

## 2. Band & SSID Separation

- **When to change:** The client keeps roaming down to 2.4 GHz or bouncing between bands (Band Steering / Smart Connect).
- **Recommended setting:** Either split 5 GHz into its own SSID (e.g., `HomeNet_5G`) for desktops/gaming rigs, or disable aggressive Band Steering if the client is stationary with good 5 GHz signal (`rssi_dbm >= -68 dBm`).

---

## 3. Channel Selection Using 5 GHz 80 MHz Blocks (`rf_scan.obss_5ghz_80mhz`)

At `80 MHz` width, 5 GHz is divided into **six non-overlapping 80 MHz blocks**. Changing only the primary channel within the same block (e.g., from `ch. 36` to `ch. 48`) keeps you on the **exact same 80 MHz spectrum** and will **not** escape a co-channel neighbor.

| 80 MHz Block | Channels Included | Type | Notes |
| :--- | :--- | :--- | :--- |
| **`36–48`** | 36, 40, 44, 48 | Non-DFS (UNII-1) | Most reliable default when clean; often crowded in apartments. |
| **`52–64`** | 52, 56, 60, 64 | DFS (UNII-2A) | Good escape block when `36–48` is saturated and radar events are absent. |
| **`100–112`** | 100, 104, 108, 112 | DFS (UNII-2C) | Frequently empty in residential buildings; verify radar stability after switching. |
| **`116–128`** | 116, 120, 124, 128 | DFS (UNII-2C) | Weather-radar band in many regions (longer CAC wait or radar vacates). |
| **`132–144`** | 132, 136, 140, 144 | DFS (UNII-2C) | Region- and firmware-dependent availability. |
| **`149–165`** | 149, 153, 157, 161 *(+165 at 20 MHz)* | Non-DFS (UNII-3) | Strong non-DFS option in Americas/most regions; often restricted or unavailable in EU/ETSI. |

**Selection Protocol:**
1. **Avoid "Auto"** if it parks on a block where `obss_5ghz_80mhz.stronger_or_equal_competitors_in_own_block` is non-empty or `max_channel_utilization_pct` (QBSS load) is high (`> 40–50%`).
2. Start with **`rf_scan.obss_5ghz_80mhz.recommended_cleanest_block`**.
3. Prefer non-DFS blocks (`36–48` or `149–165`) if they are free of stronger/equal neighbors. If non-DFS blocks are heavily congested (causing upload/TX collapse and loaded gateway jitter), move to a clean DFS block (`52–64` or `100–112`) and monitor for radar vacates over 24–48 hours.
4. **2.4 GHz (for IoT/legacy only):** Use only channels **`1`, `6`, or `11`** at **`20 MHz`** width to avoid adjacent-channel interference.

---

## 4. Channel Width: When to Use `40 MHz` vs. `80 MHz` (and `6 GHz`)

- **5 GHz — `80 MHz` (Recommended default):** Best balance of throughput (`866–1201 Mbps` 2×2 PHY) and airtime efficiency whenever at least one 80 MHz block is free of stronger/equal neighbors and QBSS utilization is low/moderate.
- **5 GHz — `40 MHz` (Dense Environments):** Switch down to **`40 MHz`** in dense apartment buildings / MDUs where **every** usable 80 MHz block has loud competitors (`>=` your own AP signal) or high QBSS load (`> 45–50%`), causing persistent upload collapse, loaded gateway jitter, or packet loss. Sacrificing peak PHY speed for half the collision surface often eliminates lag spikes and doubles real-world upload stability.
- **5 GHz — `160 MHz`:** Avoid unless you have an exceptionally clean RF environment and Wi-Fi 6/6E clients; it spans two 80 MHz blocks and forces DFS overlap in most regions.
- **Wi-Fi 6E / 6 GHz (if supported by router and client):**
  - **Channels:** Always pick a **PSC (Preferred Scanning Channel)** such as `37`, `53`, `69`, or `85` so clients discover the 6 GHz band reliably without falling back to 5 GHz.
  - **Width:** `160 MHz` is the standard sweet spot on 6 GHz (no DFS radar vacates); `320 MHz` (Wi-Fi 7) is optional for short-range line-of-sight setups.
  - **Security:** Keep **WPA3-SAE** enabled.

---

## 5. Bufferbloat Mitigation (SQM / QoS)

- **When to enable:** Gateway loaded RTT stays low (`< 12 ms` p95), but external WAN loaded RTT spikes (`wan_bloat_p95_ms > +50 ms` to `+300 ms`) during download or upload.
- **Best option (OpenWrt, Asuswrt-Merlin, UniFi, Firewalla, etc.):** Enable **SQM** with **CAKE** or **FQ-CoDel**, setting bandwidth limits to **85–90%** of measured stable download and upload speeds.
- **ISP / consumer routers without SQM:** Look for **Smart Queue**, **Adaptive QoS**, or **Bandwidth Control**. Avoid legacy static priority rules that disable hardware NAT without fixing queue depth.

---

## 6. DNS, Transmit Power & Verification

- **DNS:** If `dns_benchmark` shows slow `System/Gateway` uncached lookups (`> 35 ms`), set primary/secondary DNS on the router's LAN/DHCP settings (e.g., `1.1.1.1` / `1.0.0.1` or `9.9.9.9`) so all devices benefit.
- **Transmit Power:** Keep at `High` or `100%` for single-router homes; only lower it in multi-AP setups to fix sticky roaming.
- **Apply & Verify:** Remind the user that changing wireless settings drops Wi-Fi for 15–60 seconds (up to 60 seconds when entering a DFS block for Channel Availability Check). Wait for reconnection, then run the **After** audit.
