# Wi-Fi Network Audit — Before vs. After (Sample Report, v2.0.0)

> **Note:** This is a 100% fictional, anonymized example generated to illustrate the `schema_version: "2.0.0"` output format of `scripts/format_report.py compare`.

## Environment Summary

- **Host:** `[REDACTED_HOST]` (Windows 11)
- **Adapter:** `USB Wi-Fi 6 AX1800 Adapter` (`bus_type: USB`)
- **Network:** `[REDACTED_SSID]` (`5 GHz`, BSSID `xx:xx:xx:xx:xx:a0`)
- **Changes Applied:**
  1. Moved USB Wi-Fi adapter from front-panel USB 2.0 header (`480 Mbps`) to rear motherboard USB 3.2 port (`5000 Mbps`).
  2. Disabled Windows USB Selective Suspend and updated driver after confirming 14-day baseline resets (resolved Event ID `8003` / `5002` drops).
  3. Forced router security from mixed `WPA/WPA2 (TKIP+AES)` to **`WPA2-Personal (AES/CCMP)`**, lifting the silent `TKIP / 54 Mbps` cap and restoring `802.11ax`.
  4. Moved 5 GHz router from congested OBSS block `36–48` (`ch. 36`, 80 MHz, loud neighbor at `100%` / `57%` QBSS load) to clean block `100–112` (`ch. 100`, 80 MHz).
  5. Changed router DHCP DNS from ISP default to `1.1.1.1`.

---

## Before vs. After Comparison

| Metric | Before | After | Delta | Status |
| :--- | :---: | :---: | :---: | :---: |
| **USB Bus Speed** | `480 Mbps` (USB 2.0) | `5000 Mbps` (USB 3.0) | `+4520 Mbps` | Fixed |
| **Radio Type** | `802.11a` | `802.11ax` | `802.11a -> 802.11ax` | Fixed |
| **Cipher** | `TKIP` | `CCMP` | `TKIP -> CCMP` | Fixed |
| **DriverVersion** | `6001.15.150.0` | `6001.15.161.0` | `Updated` | Changed |
| **PHY Link Rate (RX / TX)** | `54 / 54 Mbps` | `1201 / 1201 Mbps` | `+1147 Mbps` | Fixed |
| **RSSI / Signal** | `-64 dBm` (`72%`) | `-58 dBm` (`84%`) | `+6 dBm` | Improved |
| **5 GHz Channel / Width** | `ch. 36 (36-48, 80 MHz)` | `ch. 100 (100-112, 80 MHz)` | `Clean OBSS` | Stabilized |
| **WLAN Events (24h)** | `7` | `0` | `-7` | Fixed |
| **Gateway Idle RTT (avg / p95)** | `3.8 / 7.2 ms` | `1.4 / 2.6 ms` | `-2.4 ms` | Improved |
| **WAN Idle RTT (avg / p95)** | `18.2 / 24.0 ms` | `14.5 / 17.8 ms` | `-3.7 ms` | Improved |
| **Download Gateway Loaded RTT (p95)** | `68.4 ms` | `6.2 ms` | `-62.2 ms` | Fixed |
| **Download Gateway Packet Loss %** | `1.2%` | `0.0%` | `-1.2%` | Fixed |
| **Download WAN Loaded RTT (p95)** | `112.0 ms` | `31.4 ms` | `-80.6 ms` | Improved |
| **Download WAN Packet Loss %** | `1.2%` | `0.0%` | `-1.2%` | Fixed |
| **Download Throughput** | `38.4 Mbps` | `584.2 Mbps` | `+545.8 Mbps` | Fixed |
| **Upload Gateway Loaded RTT (p95)** | `N/A` | `8.9 ms` | `Recovered` | Recovered |
| **Upload Gateway Packet Loss %** | `4.5%` | `0.0%` | `-4.5%` | Fixed |
| **Upload WAN Loaded RTT (p95)** | `N/A` | `34.1 ms` | `Recovered` | Recovered |
| **Upload WAN Packet Loss %** | `4.5%` | `0.0%` | `-4.5%` | Fixed |
| **Upload Throughput** | `N/A` | `312.4 Mbps` | `Recovered` | Recovered |
| **DNS Uncached Lookup** | `94.0 ms` | `16.0 ms` | `-78.0 ms` | Fixed |

---

## Remaining Notes

- Local Wi-Fi contention, silent `TKIP` throttling, OBSS `36–48` upload collapse, and USB 2.0 bus saturation are eliminated.
- Both Download (`31.4 ms` p95) and Upload (`34.1 ms` p95) WAN loaded RTT are within healthy limits with `0.0%` packet loss; no additional router SQM tuning is required at this time.
- Monitor the DFS `100–112` block for 24–48 hours to confirm zero radar-triggered channel vacates in your area.
