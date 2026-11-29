# Wi-Fi Network Audit (Agent Skill — v2.0.0)

[![CI](https://github.com/joselito404/wifi-network-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/joselito404/wifi-network-audit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/joselito404/wifi-network-audit?label=Release)](https://github.com/joselito404/wifi-network-audit/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Standard: Agent Skills](https://img.shields.io/badge/Standard-Agent%20Skills-green.svg)](SKILL.md)
[![Platforms: Windows | macOS | Linux](https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey.svg)](#installation--usage)

A cross-platform, read-only **Agent Skill** and sequential diagnostic toolkit (`schema_version: "2.0.0"`) for isolating Wi-Fi, USB/PCIe adapter, cipher, driver, 80 MHz OBSS RF, MTU, DNS, and bufferbloat bottlenecks — complete with guided router optimization and automated **Before vs. After** comparison reports.

> **Credit:** Inspired by the sequential Wi-Fi diagnostic methodology originally shared by [`@brunovolpato`](https://x.com/brunovolpato).

### Example Output (Before vs. After)

| Metric | Before | After | Delta | Status |
| :--- | :---: | :---: | :---: | :---: |
| **USB Bus Speed** | `480 Mbps` (USB 2.0) | `5000 Mbps` (USB 3.0) | `+4520 Mbps` | Fixed |
| **Radio Type** | `802.11a` | `802.11ax` | Upgraded | Fixed |
| **Cipher** | `TKIP` | `CCMP` | AES/CCMP | Fixed |
| **DriverVersion** | `6001.15.150.0` | `6001.15.161.0` | Updated | Changed |
| **5 GHz Channel / Block** | `ch. 36 (36-48, 80 MHz)` | `ch. 100 (100-112, 80 MHz)` | Clean OBSS | Stabilized |
| **WLAN Events (24h)** | `7` | `0` | `-7` | Fixed |
| **Download Gateway Loaded RTT (p95)** | `68.4 ms` | `6.2 ms` | `-62.2 ms` | Fixed |
| **Upload Gateway Packet Loss %** | `4.5%` | `0.0%` | `-4.5%` | Fixed |
| **Upload Throughput** | `N/A` | `312.4 Mbps` | `Recovered` | Recovered |
| **DNS Uncached Lookup** | `94.0 ms` | `16.0 ms` | `-78.0 ms` | Fixed |

*Full fictional anonymized report in [`examples/sample_before_after.md`](examples/sample_before_after.md).*

---

## Requirements

- **Windows:** PowerShell `5.1+` or PowerShell `7+` (`pwsh`), `curl.exe` (built into Windows 10/11). No Administrator privileges required (all checks are read-only best-effort).
- **macOS / Linux:** `bash 3.2+`, `curl`
- **Optional:** `python3` (`3.11+` recommended) for local anonymization, rendering, and Markdown comparison tables with `scripts/format_report.py` (web AI users can skip Python and paste both JSON reports directly into the web prompt).

> **Windows Encoding Warning:** Always pass `-OutFile <path>` to `audit_windows.ps1` (which writes clean **UTF-8 without BOM**). **Never** use PowerShell `>` output redirection in Windows PowerShell 5.1 — it writes UTF-16LE files that corrupt JSON and break downstream parsers.

---

## What It Detects (v2.0.0)

| Category | Specific Issues Caught |
| :--- | :--- |
| **Egress Routing** | Traffic silently escaping over Ethernet or VPN (`egress_routing.matches_wifi_adapter == false`) instead of the Wi-Fi adapter under test. |
| **Physical, Bus, Cipher & MTU** | USB 3.0 adapters negotiating at **USB 2.0** (`480 Mbps`), silent **TKIP** downgrade capping links to `54 Mbps`, `Signal %` vs. true `RSSI dBm` discrepancies, NIC error counters, and `1400` / `1472 DF` MTU fragmentation or PHY frame drops. |
| **OS, Driver & PCIe/M.2 Power** | Windows WLAN/System Event IDs (`8002`, `8003`, `11004`, `11006`, `5002`, `5005`, `5007`, `10400`) with **24h vs. 14d baseline** comparison and XML `ReasonCode` / `RSSI=255` / `0x48005` parsing; `driver_installed_at` attribution; `PCIe ASPM`, `LpsEn`/`IpsEn` power keys, `RSC` offloads, USB Selective Suspend, and third-party NDIS filters (`SeLow`, `Wintun`). |
| **RF & 80 MHz OBSS Congestion** | Active `WlanScan` by default, 5 GHz **80 MHz OBSS block** aggregation (`36-48`, `52-64`, `100-112`, `116-128`, `132-144`, `149-165`), QBSS `channel_utilization_pct`, stronger/equal competitors in your own block, blind RF scan detection (`total_bssids <= 1`), DFS overlap, and 6 GHz non-DFS/PSC classification. |
| **Latency, Jitter & Bufferbloat** | Separate **Download** and **Upload** sustained-duration load tests comparing idle vs. loaded `avg`/`p95` RTT, `jitter_ms`, and packet loss on **first-hop gateway** vs. **external WAN**, with explicit error surfacing if download/upload fails. |
| **Uncached DNS Performance** | True uncached random-subdomain DNS lookups across System/Gateway and public resolvers. |

---

## Multi-AI Compatibility

| AI Tool / Platform | Support | Integration Method |
| :--- | :---: | :--- |
| **Google Antigravity / Gemini CLI** | Native | Agent Skill (`.agents/skills/` or `~/.gemini/antigravity/skills/`) |
| **Anthropic Claude Code** | Native | Agent Skill (`.claude/skills/` or `~/.claude/skills/`) |
| **OpenAI Codex CLI** | Native | Agent Skill (`.codex/skills/` or `~/.codex/skills/`) |
| **ChatGPT / Claude.ai / Gemini Web** | Manual | Run script locally + paste anonymized output with `prompts/web_analyzer_prompt.md` |

---

## Installation & Usage

### 1. Google Antigravity / Gemini CLI

**Workspace-level:**
```bash
git clone https://github.com/joselito404/wifi-network-audit.git .agents/skills/wifi-network-audit
```

**Global (user-level):**
```bash
git clone https://github.com/joselito404/wifi-network-audit.git ~/.gemini/antigravity/skills/wifi-network-audit
```

Then ask your agent: *"Audit my Wi-Fi connection and find why my ping spikes."*

---

### 2. Anthropic Claude Code

**Project-level:**
```bash
git clone https://github.com/joselito404/wifi-network-audit.git .claude/skills/wifi-network-audit
```

**Global (user-level):**
```bash
git clone https://github.com/joselito404/wifi-network-audit.git ~/.claude/skills/wifi-network-audit
```

Then ask Claude Code: *"Run a Wi-Fi network audit and help me optimize my router."*

---

### 3. OpenAI Codex CLI

**Project-level:**
```bash
git clone https://github.com/joselito404/wifi-network-audit.git .codex/skills/wifi-network-audit
```

**Global (user-level):**
```bash
git clone https://github.com/joselito404/wifi-network-audit.git ~/.codex/skills/wifi-network-audit
```

Then ask Codex: *"Use the wifi-network-audit skill to diagnose my slow Wi-Fi."*

---

### 4. ChatGPT / Claude.ai / Gemini Web (No Terminal Agent)

**Option A — Without `git` (direct download):**
Download the latest [Release ZIP](https://github.com/joselito404/wifi-network-audit/releases/latest) or fetch only the script for your OS:
- **Windows (PowerShell — always use `-OutFile`, never `>`):**
  ```powershell
  Invoke-WebRequest -Uri "https://raw.githubusercontent.com/joselito404/wifi-network-audit/main/scripts/audit_windows.ps1" -OutFile "audit_windows.ps1"
  powershell -ExecutionPolicy Bypass -File .\audit_windows.ps1 -Format Json -OutFile before.json
  ```
- **macOS / Linux (Bash):**
  ```bash
  curl -fsSL "https://raw.githubusercontent.com/joselito404/wifi-network-audit/main/scripts/audit_unix.sh" -o audit_unix.sh
  bash audit_unix.sh --format json --out before.json
  ```

**Option B — From a cloned repository:**
1. Run the read-only audit script locally (output is anonymized by default):
   - **Windows (PowerShell):**
     ```powershell
     powershell -ExecutionPolicy Bypass -File scripts/audit_windows.ps1 -Format Json -OutFile reports/before.json
     ```
   - **macOS / Linux (Bash):**
     ```bash
     bash scripts/audit_unix.sh --format json --out reports/before.json
     ```

**Then analyze in your browser:**
1. Copy the contents of [`prompts/web_analyzer_prompt.md`](prompts/web_analyzer_prompt.md) into ChatGPT, Claude.ai, or Gemini Web.
2. Paste the contents of `before.json` (or both `before.json` and `after.json` for an automatic Before vs. After table without Python) at the bottom of the prompt.

---

## CLI Reference (v2.0.0)

### Windows (`scripts/audit_windows.ps1`)

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-Format <Markdown\|Json>` | `Markdown` | Output format (`schema_version: "2.0.0"` for JSON). |
| `-OutFile <path>` | *(stdout)* | Writes **UTF-8 without BOM** directly to disk. Always use this instead of `>` in PowerShell 5.1. |
| `-Anonymize <bool>` | `$true` | Masks SSIDs, BSSIDs, MACs, hostnames, and public IPs. |
| `-SkipLoadTest` | `false` | Skips download/upload bufferbloat stress tests. |
| `-PingCount <1..200>` | `20` | Number of idle ICMP pings per target (gateway and WAN). |
| `-NoActiveScan` | `false` | Disables active `WlanScan` refresh (active scan is **ON** by default). |
| `-FullScan` | `false` | Includes all discovered BSSIDs instead of capping to Top-20 + same-block neighbors. |
| `-LoadDurationSec <4..30>` | `8` | Minimum target duration (seconds) for download/upload bufferbloat tests. |
| `-DownloadUrl <string>` | Cloudflare 100 MB | Custom download stress-test URL (`https://speed.cloudflare.com/__down?bytes=100000000`). |
| `-UploadUrl <string>` | Cloudflare upload | Custom upload stress-test URL (`https://speed.cloudflare.com/__up`). |
| `-Quiet` | `false` | Suppresses progress messages on stderr/console. |

### macOS / Linux (`scripts/audit_unix.sh`)

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--format markdown\|json` | `markdown` | Output format (`schema_version: "2.0.0"` for JSON). |
| `-o, --out FILE` | *(stdout)* | Writes report to `FILE`. |
| `--anonymize` / `--no-anonymize` | `--anonymize` | Enables or disables identifier anonymization. |
| `--skip-load` | `false` | Skips download/upload bufferbloat stress tests. |
| `--ping-count <1..200>` | `20` | Number of idle ICMP pings per target. |
| `--no-active-scan` | `false` | Skips active Wi-Fi rescan before reading neighbor BSSIDs. |
| `--full-scan` | `false` | Includes all discovered BSSIDs instead of capping to Top-20 + same-block neighbors. |
| `--load-duration <4..30>` | `8` | Minimum target duration (seconds) for download/upload bufferbloat tests. |
| `--download-url URL` | Cloudflare 100 MB | Custom download stress-test URL. |
| `--upload-url URL` | Cloudflare upload | Custom upload stress-test URL. |
| `-q, --quiet` / `-h, --help` | `false` | Suppresses progress logs / prints usage help. |

### Report Formatter (`scripts/format_report.py`)

```bash
python scripts/format_report.py anonymize [input|-] [-o|--output|--out PATH] [--text]
python scripts/format_report.py render    [input|-] [-o|--output|--out PATH] [--anonymize]
python scripts/format_report.py compare   <before.json> <after.json> [-o|--output|--out PATH]
```

---

## Comparing Before vs. After

After applying your hardware, OS, or router fixes, run a second audit to `reports/after.json` and generate a Markdown comparison table:

```bash
python scripts/format_report.py compare reports/before.json reports/after.json --out reports/comparison.md
```

See [`examples/sample_before_after.md`](examples/sample_before_after.md) for a fictional v2.0.0 example output.

---

## Privacy & Safety

- **Read-Only by Default:** Audit scripts never change registry keys, power plans, drivers, WLAN profiles, or router settings, and require no Administrator elevation.
- **Safe Anonymization by Default:** SSIDs, BSSIDs, MAC addresses, hostnames, and public IPs are masked/hashed before writing reports, with length/boundary guards so short SSIDs never corrupt technical strings (e.g., vendor names like `Realtek`).
- **Sequential Testing:** Idle latency, MTU probe, DNS benchmark, download, and upload tests run strictly one after another to prevent self-inflicted measurement noise.

---

## Changelog

See [`CHANGELOG.md`](CHANGELOG.md) for the full release history, `v2.0.0` breaking changes, and upgrade notes.

---

## License

Released under the [MIT License](LICENSE).
