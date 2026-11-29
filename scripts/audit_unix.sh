#!/usr/bin/env bash
# ============================================================================
# wifi-network-audit v2.0.0: Read-only Wi-Fi & Network Diagnostic (macOS/Linux)
# License: MIT
# ============================================================================
# Strictly read-only: makes no modifications to OS settings, network adapters,
# or system configuration. Baseline checks run strictly sequentially; parallel
# ICMP probing runs ONLY during active Download/Upload load phases with a 2s
# drain pause between phases.
# Bash 3.2+ compatible (macOS default bash), zero new external dependencies.
# ============================================================================

set -euo pipefail

SCRIPT_VERSION="2.0.0"
SCHEMA_VERSION="2.0.0"

FORMAT="markdown"
ANONYMIZE=1
SKIP_LOAD=0
PING_COUNT=20
OUT_FILE=""
QUIET=0
ACTIVE_SCAN=1
FULL_SCAN=0
LOAD_DURATION=8
DOWNLOAD_URL="https://speed.cloudflare.com/__down?bytes=100000000"
UPLOAD_URL="https://speed.cloudflare.com/__up"

WAN_TARGET="1.1.1.1"
DNS_BASE_DOMAIN="cloudflare.com"
UA="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
REFERER="https://speed.cloudflare.com/"

log_progress() {
    if [[ "$QUIET" -eq 0 ]]; then
        printf '[wifi-audit] %s\n' "$1" >&2
    fi
}

usage() {
    cat <<'EOF'
Usage: audit_unix.sh [OPTIONS]

Options:
  --format markdown|json   Output format (default: markdown)
  -o, --out FILE           Write report output to FILE instead of stdout
  --anonymize              Mask MACs/BSSIDs, SSIDs, hostname, and public IPs (default)
  --no-anonymize           Disable anonymization
  --skip-load              Skip Download/Upload load and bufferbloat tests
  --ping-count N           Number of sequential idle pings per target, 1..200 (default: 20)
  --no-active-scan         Skip triggering an active RF rescan (use cached scan results)
  --full-scan              Include all scanned BSSIDs instead of Top-20 + same-block cap
  --load-duration N        Target duration in seconds for DL/UL load phases, 4..30 (default: 8)
  --download-url URL       Custom download test URL
  --upload-url URL         Custom upload test URL
  -q, --quiet              Suppress stderr progress messages
  -h, --help               Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --format)
            FORMAT="$(printf '%s' "${2:-}" | tr '[:upper:]' '[:lower:]')"
            if [[ "$FORMAT" != "markdown" && "$FORMAT" != "json" ]]; then
                echo "Error: --format must be 'markdown' or 'json'." >&2
                exit 2
            fi
            shift 2
            ;;
        -o|--out)
            if [[ -z "${2:-}" ]]; then
                echo "Error: --out requires a file path." >&2
                exit 2
            fi
            OUT_FILE="$2"
            shift 2
            ;;
        --anonymize)
            ANONYMIZE=1
            shift
            ;;
        --no-anonymize)
            ANONYMIZE=0
            shift
            ;;
        --skip-load)
            SKIP_LOAD=1
            shift
            ;;
        --ping-count)
            PING_COUNT="${2:-20}"
            if ! [[ "$PING_COUNT" =~ ^[0-9]+$ ]] || (( PING_COUNT < 1 || PING_COUNT > 200 )); then
                echo "Error: --ping-count must be an integer between 1 and 200." >&2
                exit 2
            fi
            shift 2
            ;;
        --no-active-scan)
            ACTIVE_SCAN=0
            shift
            ;;
        --full-scan)
            FULL_SCAN=1
            shift
            ;;
        --load-duration)
            LOAD_DURATION="${2:-8}"
            if ! [[ "$LOAD_DURATION" =~ ^[0-9]+$ ]] || (( LOAD_DURATION < 4 || LOAD_DURATION > 30 )); then
                echo "Error: --load-duration must be an integer between 4 and 30." >&2
                exit 2
            fi
            shift 2
            ;;
        --download-url)
            if [[ -z "${2:-}" ]]; then
                echo "Error: --download-url requires a URL." >&2
                exit 2
            fi
            DOWNLOAD_URL="$2"
            shift 2
            ;;
        --upload-url)
            if [[ -z "${2:-}" ]]; then
                echo "Error: --upload-url requires a URL." >&2
                exit 2
            fi
            UPLOAD_URL="$2"
            shift 2
            ;;
        -q|--quiet)
            QUIET=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: Unknown option '$1'." >&2
            usage >&2
            exit 2
            ;;
    esac
done

OS_NAME="$(uname -s)"
case "$OS_NAME" in
    Darwin)
        PLATFORM="macos"
        PLATFORM_OS="macOS"
        OS_VER="$(sw_vers -productVersion 2>/dev/null || uname -r)"
        OS_BUILD="$(sw_vers -buildVersion 2>/dev/null || true)"
        [[ -n "$OS_BUILD" ]] && OS_VER="${OS_VER} (${OS_BUILD})"
        ;;
    Linux)
        PLATFORM="linux"
        PLATFORM_OS="Linux"
        if [[ -r /etc/os-release ]]; then
            OS_VER="$(awk -F= '/^PRETTY_NAME=/{gsub(/^"|"$/,"",$2); print $2; exit}' /etc/os-release 2>/dev/null || true)"
        fi
        [[ -z "${OS_VER:-}" ]] && OS_VER="$(uname -sr)"
        ;;
    *)
        echo "Error: Unsupported OS '$OS_NAME'. Use audit_windows.ps1 on Windows." >&2
        exit 1
        ;;
esac

RAW_HOSTNAME="$(hostname 2>/dev/null || uname -n 2>/dev/null || echo unknown)"
if [[ "$ANONYMIZE" -eq 1 ]]; then
    REPORT_HOSTNAME="[REDACTED_HOST]"
else
    REPORT_HOSTNAME="$RAW_HOSTNAME"
fi

TIMESTAMP_UTC="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/wifi-audit.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

# ============================================================================
# Anonymization, Formatting & JSON Helpers (Bash 3.2+ compatible)
# ============================================================================

MAC_MAP_FILE="$TMP_DIR/mac_map.txt"
IP_MAP_FILE="$TMP_DIR/ip_map.txt"
SSID_MAP_FILE="$TMP_DIR/ssid_map.txt"
: > "$MAC_MAP_FILE"
: > "$IP_MAP_FILE"
: > "$SSID_MAP_FILE"

json_escape() {
    local s="${1:-}"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    s="${s//$'\r'/}"
    s="${s//$'\t'/\\t}"
    printf '%s' "$s"
}

json_str_or_null() {
    local v="${1:-}"
    if [[ -z "$v" || "$v" == "null" ]]; then
        printf 'null'
    else
        printf '"%s"' "$(json_escape "$v")"
    fi
}

json_num_or_null() {
    local v="${1:-}"
    if [[ -z "$v" || "$v" == "null" ]] || ! [[ "$v" =~ ^-?[0-9]+(\.[0-9]+)?$ ]]; then
        printf 'null'
    else
        printf '%s' "$v"
    fi
}

json_bool_or_null() {
    local v="${1:-}"
    if [[ "$v" == "true" || "$v" == "false" ]]; then
        printf '%s' "$v"
    else
        printf 'null'
    fi
}

fmt_signed_ms() {
    local v="${1:-}"
    if [[ -z "$v" || "$v" == "null" ]] || ! [[ "$v" =~ ^-?[0-9]+(\.[0-9]+)?$ ]]; then
        printf 'N/A'
        return
    fi
    awk -v x="$v" 'BEGIN {
        if (x >= 0) printf "+%.2f ms", x
        else printf "%.2f ms", x
    }'
}

fmt_num_or_na() {
    local v="${1:-}"
    local suffix="${2:-}"
    if [[ -z "$v" || "$v" == "null" ]]; then
        printf 'N/A'
    else
        printf '%s%s' "$v" "$suffix"
    fi
}

is_preserved_ip() {
    local ip="${1:-}"
    local ip_lc
    ip_lc="$(printf '%s' "$ip" | tr '[:upper:]' '[:lower:]')"
    ip_lc="${ip_lc%%%*}"
    case "$ip_lc" in
        1.1.1.1|1.0.0.1|8.8.8.8|8.8.4.4|9.9.9.9|149.112.112.112|208.67.222.222|208.67.220.220)
            return 0 ;;
        10.*|192.168.*|127.*|169.254.*|0.*)
            return 0 ;;
        172.1[6-9].*|172.2[0-9].*|172.3[0-1].*)
            return 0 ;;
        100.6[4-9].*|100.[7-9][0-9].*|100.1[0-1][0-9].*|100.12[0-7].*)
            return 0 ;;
        ::|::1|0:0:0:0:0:0:0:1|0000:0000:0000:0000:0000:0000:0000:0001)
            return 0 ;;
        fe[89ab][0-9a-f]:*|fc[0-9a-f][0-9a-f]:*|fd[0-9a-f][0-9a-f]:*)
            return 0 ;;
    esac
    return 1
}

protect_mac() {
    local raw="${1:-}"
    if [[ -z "$raw" || "$ANONYMIZE" -eq 0 ]]; then
        printf '%s' "$raw"
        return
    fi
    local norm
    norm="$(printf '%s' "$raw" | tr '[:upper:]-' '[:lower:]:')"
    local existing
    existing="$(awk -F'\t' -v k="$norm" '$1==k {print $2; exit}' "$MAC_MAP_FILE")"
    if [[ -n "$existing" ]]; then
        printf '%s' "$existing"
        return
    fi
    local count
    count="$(wc -l < "$MAC_MAP_FILE" | tr -d ' ')"
    count=$((count + 1))
    local masked
    masked="$(printf 'xx:xx:xx:xx:xx:%02x' $((count % 256)))"
    printf '%s\t%s\n' "$norm" "$masked" >> "$MAC_MAP_FILE"
    printf '%s' "$masked"
}

protect_ip() {
    local raw="${1:-}"
    if [[ -z "$raw" || "$ANONYMIZE" -eq 0 ]]; then
        printf '%s' "$raw"
        return
    fi
    if is_preserved_ip "$raw"; then
        printf '%s' "$raw"
        return
    fi
    local existing
    existing="$(awk -F'\t' -v k="$raw" '$1==k {print $2; exit}' "$IP_MAP_FILE")"
    if [[ -n "$existing" ]]; then
        printf '%s' "$existing"
        return
    fi
    local count
    count="$(wc -l < "$IP_MAP_FILE" | tr -d ' ')"
    count=$((count + 1))
    local masked
    masked="$(printf '[PUBLIC_IP_%02d]' "$count")"
    printf '%s\t%s\n' "$raw" "$masked" >> "$IP_MAP_FILE"
    printf '%s' "$masked"
}

# Field-scoped SSID anonymizer (never performs global free-text substitution of short SSIDs)
protect_ssid() {
    local raw="${1:-}"
    local is_own="${2:-0}"
    if [[ -z "$raw" ]]; then
        printf ''
        return
    fi
    if [[ "$ANONYMIZE" -eq 0 ]]; then
        printf '%s' "$raw"
        return
    fi
    if [[ "$is_own" -eq 1 ]]; then
        printf '[REDACTED_SSID]'
        return
    fi
    local existing
    existing="$(awk -F'\t' -v k="$raw" '$1==k {print $2; exit}' "$SSID_MAP_FILE")"
    if [[ -n "$existing" ]]; then
        printf '%s' "$existing"
        return
    fi
    local count
    count="$(wc -l < "$SSID_MAP_FILE" | tr -d ' ')"
    count=$((count + 1))
    local masked
    masked="$(printf 'Neighbor_%d' "$count")"
    printf '%s\t%s\n' "$raw" "$masked" >> "$SSID_MAP_FILE"
    printf '%s' "$masked"
}

# Safe free-text redaction helper: skips SSIDs shorter than 4 chars to avoid corrupting words like "Realtek"
redact_free_text() {
    local txt="${1:-}"
    if [[ -z "$txt" || "$ANONYMIZE" -eq 0 ]]; then
        printf '%s' "$txt"
        return
    fi
    if [[ -n "${WIFI_RAW_SSID:-}" && "${#WIFI_RAW_SSID}" -ge 4 ]]; then
        txt="${txt//"$WIFI_RAW_SSID"/[REDACTED_SSID]}"
    fi
    if [[ -n "${RAW_HOSTNAME:-}" && "${#RAW_HOSTNAME}" -ge 4 ]]; then
        txt="${txt//"$RAW_HOSTNAME"/[REDACTED_HOST]}"
    fi
    printf '%s' "$txt"
}

normalize_wifi_state() {
    local s
    s="$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]' | tr -d '\r')"
    case "$s" in
        connected|associated|running|up|active)
            printf 'connected' ;;
        disconnected|disassociated|off|down|inactive|not\ connected|unavailable)
            printf 'disconnected' ;;
        *)
            printf 'unknown' ;;
    esac
}

band_from_freq_or_channel() {
    local freq="${1:-0}"
    local ch="${2:-0}"
    if [[ "$freq" =~ ^[0-9]+$ ]] && (( freq > 0 )); then
        if (( freq >= 5955 && freq <= 7115 )); then
            printf '6 GHz'
            return
        elif (( freq >= 5150 && freq <= 5895 )); then
            printf '5 GHz'
            return
        elif (( freq >= 2400 && freq <= 2500 )); then
            printf '2.4 GHz'
            return
        fi
    fi
    if [[ "$ch" =~ ^[0-9]+$ ]] && (( ch > 0 )); then
        if (( ch >= 1 && ch <= 14 )); then
            printf '2.4 GHz'
            return
        elif (( ch >= 32 && ch <= 177 )); then
            printf '5 GHz'
            return
        fi
    fi
    printf 'unknown'
}

is_dfs_channel() {
    local band="${1:-unknown}"
    local ch="${2:-0}"
    # 6 GHz channels are NEVER DFS
    if [[ "$band" != "5 GHz" ]]; then
        printf 'false'
        return
    fi
    if [[ "$ch" =~ ^[0-9]+$ ]] && (( ch >= 52 && ch <= 144 )); then
        printf 'true'
    else
        printf 'false'
    fi
}

obss_block_for_channel() {
    local band="${1:-unknown}"
    local ch="${2:-0}"
    if [[ "$band" != "5 GHz" ]] || ! [[ "$ch" =~ ^[0-9]+$ ]]; then
        printf ''
        return
    fi
    if (( ch >= 36 && ch <= 48 )); then printf '36-48'
    elif (( ch >= 52 && ch <= 64 )); then printf '52-64'
    elif (( ch >= 100 && ch <= 112 )); then printf '100-112'
    elif (( ch >= 116 && ch <= 128 )); then printf '116-128'
    elif (( ch >= 132 && ch <= 144 )); then printf '132-144'
    elif (( ch >= 149 && ch <= 165 )); then printf '149-165'
    else printf ''
    fi
}

rssi_to_signal_pct() {
    local rssi="${1:-}"
    if ! [[ "$rssi" =~ ^-?[0-9]+$ ]]; then
        printf ''
        return
    fi
    awk -v r="$rssi" 'BEGIN { p = int((r + 90) * 100 / 60); if (p < 0) p = 0; if (p > 100) p = 100; print p }'
}

signal_pct_to_rssi() {
    local pct="${1:-}"
    if ! [[ "$pct" =~ ^[0-9]+$ ]]; then
        printf ''
        return
    fi
    awk -v p="$pct" 'BEGIN { print int((p * 60 / 100) - 90) }'
}

# ============================================================================
# Statistics Helper (awk-based min/avg/p95/max/jitter/loss)
# Invariant: when sent == 0, loss_pct MUST be null (never 100).
# ============================================================================

compute_ping_stats_json() {
    local samples_file="$1"
    local sent_count="$2"
    local target_str="${3:-__NO_TARGET__}"
    local include_tcp_fb="${4:-0}"

    awk -v sent="$sent_count" -v tgt="$target_str" -v tcpfb="$include_tcp_fb" '
    BEGIN { n = 0; sum = 0; min = 1e9; max = 0; jsum = 0 }
    /^[0-9]+(\.[0-9]+)?$/ {
        val = $1 + 0
        if (n > 0) {
            diff = val - prev
            if (diff < 0) diff = -diff
            jsum += diff
        }
        prev = val
        vals[n++] = val
        sum += val
        if (val < min) min = val
        if (val > max) max = val
    }
    END {
        prefix = ""
        if (tgt != "__NO_TARGET__") {
            if (tgt == "" || tgt == "null") prefix = "\"target\":null,"
            else prefix = sprintf("\"target\":\"%s\",", tgt)
        }
        suffix = (tcpfb == 1) ? ",\"tcp_fallback_ms\":null" : ""

        if (sent <= 0) {
            printf "{%s\"sent\":0,\"received\":0,\"loss_pct\":null,\"min_ms\":null,\"avg_ms\":null,\"p95_ms\":null,\"max_ms\":null,\"jitter_ms\":null%s}", prefix, suffix
            exit
        }
        loss = ((sent - n) / sent) * 100.0
        if (loss < 0) loss = 0.0
        if (n == 0) {
            printf "{%s\"sent\":%d,\"received\":0,\"loss_pct\":%.2f,\"min_ms\":null,\"avg_ms\":null,\"p95_ms\":null,\"max_ms\":null,\"jitter_ms\":null%s}", prefix, sent, loss, suffix
            exit
        }
        jitter = (n > 1) ? (jsum / (n - 1)) : 0.0
        # Insertion sort for p95
        for (i = 1; i < n; i++) {
            key = vals[i]; j = i - 1
            while (j >= 0 && vals[j] > key) { vals[j+1] = vals[j]; j-- }
            vals[j+1] = key
        }
        rank = 0.95 * (n - 1)
        lo = int(rank)
        hi = (rank > lo) ? lo + 1 : lo
        if (hi >= n) hi = n - 1
        p95 = vals[lo] + (vals[hi] - vals[lo]) * (rank - lo)
        avg = sum / n
        printf "{%s\"sent\":%d,\"received\":%d,\"loss_pct\":%.2f,\"min_ms\":%.2f,\"avg_ms\":%.2f,\"p95_ms\":%.2f,\"max_ms\":%.2f,\"jitter_ms\":%.2f%s}", prefix, sent, n, loss, min, avg, p95, max, jitter, suffix
    }' "$samples_file"
}

run_sequential_ping() {
    local target="$1"
    local count="$2"
    local masked_target="$3"
    local include_tcp_fb="${4:-0}"
    local out_file="$TMP_DIR/ping_samples.txt"
    : > "$out_file"

    if [[ -z "$target" ]]; then
        compute_ping_stats_json "$out_file" 0 "null" "$include_tcp_fb"
        return
    fi

    local raw_out
    local deadline=$(( count + 5 ))
    (( deadline < 15 )) && deadline=15
    if [[ "$PLATFORM" == "macos" ]]; then
        raw_out="$(ping -n -c "$count" -i 0.2 -W 1000 "$target" 2>/dev/null || true)"
    else
        raw_out="$(ping -n -c "$count" -i 0.2 -W 1 -w "$deadline" "$target" 2>/dev/null || true)"
    fi

    printf '%s\n' "$raw_out" | sed -nE 's/.*time=([0-9]+(\.[0-9]+)?).*/\1/p' > "$out_file"
    compute_ping_stats_json "$out_file" "$count" "$(json_escape "$masked_target")" "$include_tcp_fb"
}

extract_json_field() {
    local json="$1"
    local key="$2"
    printf '%s' "$json" | sed -nE "s/.*\"${key}\":(-?[0-9]+(\.[0-9]+)?).*/\1/p"
}

# ============================================================================
# Platform-Specific State Variables
# ============================================================================

# Egress routing
EGRESS_IFACE=""
EGRESS_TYPE="unknown"
EGRESS_LOCAL_IP=""
GATEWAY_IP=""
EGRESS_LINK_SPEED=""
EGRESS_MATCHES_WIFI="false"
EGRESS_WARNING=""

# Wi-Fi Link
WIFI_IFACE=""
WIFI_DESC=""
WIFI_STATE="unknown"
WIFI_RAW_SSID=""
WIFI_RAW_BSSID=""
WIFI_BAND="unknown"
WIFI_CHANNEL=""
WIFI_CHAN_WIDTH=""
WIFI_FREQ=""
WIFI_IS_DFS="false"
WIFI_RADIO=""
WIFI_AUTH=""
WIFI_CIPHER=""
WIFI_CIPHER_WARN=""
WIFI_SIGNAL=""
WIFI_RSSI=""
WIFI_RX_RATE=""
WIFI_TX_RATE=""
ERR_RX="null"
ERR_RX_DISC="null"
ERR_TX="null"
ERR_TX_DISC="null"
BG_SAMPLE_SEC=3
BG_RX_KBPS="null"
BG_TX_KBPS="null"

# RF Scan raw records file (TSV):
# ssid \t bssid \t band \t channel \t sig_pct \t rssi_dbm \t radio \t auth \t cipher \t util_pct \t is_own
RF_RAW_FILE="$TMP_DIR/rf_networks_raw.tsv"
: > "$RF_RAW_FILE"
RF_ACTIVE_SCAN="false"

# Adapter Hardware
HW_BUS_TYPE="Unknown"
HW_DRIVER_VER=""
HW_DRIVER_DATE=""
HW_DRIVER_PROV=""
HW_DRIVER_INST=""
HW_ID=""
PM_WIFI_AC="Unknown"
PM_WIFI_DC="Unknown"
PM_PCIE_ASPM="Unknown"
PM_USB_SUSP_AC="Unknown"
PM_USB_SUSP_DC="Unknown"
OFFLOAD_LSO_V4="null"
BT_PRESENT="false"
BT_NAME=""
USB_APPLICABLE="false"
USB_BUS_SPEED="N/A"
USB_IS_USB3_HUB="null"
USB_BOTTLENECK="false"

# System & Filters
VPN_DETECTED="false"
VPN_IFACES_JSON="[]"
VPN_SERVICES_JSON="[]"

# DNS
DNS_SERVERS=()

# ============================================================================
# Background Traffic Delta Helper (2-3s byte counter sample)
# ============================================================================

read_iface_bytes() {
    local iface="$1"
    if [[ -z "$iface" ]]; then
        printf ''
        return
    fi
    if [[ "$PLATFORM" == "linux" ]]; then
        local rx_f="/sys/class/net/$iface/statistics/rx_bytes"
        local tx_f="/sys/class/net/$iface/statistics/tx_bytes"
        if [[ -r "$rx_f" && -r "$tx_f" ]]; then
            printf '%s %s' "$(cat "$rx_f" 2>/dev/null || echo 0)" "$(cat "$tx_f" 2>/dev/null || echo 0)"
        fi
    else
        if command -v netstat >/dev/null 2>&1; then
            netstat -I "$iface" -b 2>/dev/null | awk 'NR==2 && NF>=10 {print $7, $10; exit}' || true
        fi
    fi
}

measure_background_traffic() {
    local iface="$1"
    local sec="${2:-3}"
    [[ -z "$iface" ]] && return
    local b1 b2
    b1="$(read_iface_bytes "$iface")"
    [[ -z "$b1" ]] && return
    sleep "$sec"
    b2="$(read_iface_bytes "$iface")"
    [[ -z "$b2" ]] && return
    local rx1 tx1 rx2 tx2
    rx1="$(printf '%s' "$b1" | awk '{print $1}')"
    tx1="$(printf '%s' "$b1" | awk '{print $2}')"
    rx2="$(printf '%s' "$b2" | awk '{print $1}')"
    tx2="$(printf '%s' "$b2" | awk '{print $2}')"
    if [[ "$rx1" =~ ^[0-9]+$ && "$rx2" =~ ^[0-9]+$ && "$tx1" =~ ^[0-9]+$ && "$tx2" =~ ^[0-9]+$ ]]; then
        BG_RX_KBPS="$(awk -v a="$rx1" -v b="$rx2" -v s="$sec" 'BEGIN { d=b-a; if (d<0) d=0; printf "%.2f", (d*8.0)/(s*1000.0) }')"
        BG_TX_KBPS="$(awk -v a="$tx1" -v b="$tx2" -v s="$sec" 'BEGIN { d=b-a; if (d<0) d=0; printf "%.2f", (d*8.0)/(s*1000.0) }')"
    fi
}

# ============================================================================
# Platform-Specific Collectors: macOS & Linux
# ============================================================================

log_progress "Phase 1/6: Collecting egress routing, Wi-Fi link, RF scan & hardware metadata..."

collect_macos() {
    WIFI_IFACE="$(networksetup -listallhardwareports 2>/dev/null | awk '/Wi-Fi|AirPort/{getline; print $2; exit}' || true)"
    [[ -z "$WIFI_IFACE" ]] && WIFI_IFACE="en0"
    WIFI_DESC="macOS Wi-Fi ($WIFI_IFACE)"

    # Egress routing via route -n get 1.1.1.1
    local rt_out=""
    rt_out="$(route -n get "$WAN_TARGET" 2>/dev/null || route -n get default 2>/dev/null || true)"
    if [[ -n "$rt_out" ]]; then
        EGRESS_IFACE="$(printf '%s\n' "$rt_out" | awk '/interface:/{print $2; exit}')"
        GATEWAY_IP="$(printf '%s\n' "$rt_out" | awk '/gateway:/{print $2; exit}')"
    fi
    if [[ -n "$EGRESS_IFACE" ]] && command -v ipconfig >/dev/null 2>&1; then
        EGRESS_LOCAL_IP="$(ipconfig getifaddr "$EGRESS_IFACE" 2>/dev/null || true)"
    fi
    if [[ -z "$EGRESS_LOCAL_IP" && -n "$EGRESS_IFACE" ]] && command -v ifconfig >/dev/null 2>&1; then
        EGRESS_LOCAL_IP="$(ifconfig "$EGRESS_IFACE" 2>/dev/null | awk '/inet /{print $2; exit}' || true)"
    fi

    if [[ -n "$EGRESS_IFACE" ]]; then
        if [[ "$EGRESS_IFACE" == "$WIFI_IFACE" ]]; then
            EGRESS_TYPE="wifi"
            EGRESS_MATCHES_WIFI="true"
        elif printf '%s' "$EGRESS_IFACE" | grep -qiE '^(utun|tun|tap|ppp|ipsec|wg)'; then
            EGRESS_TYPE="vpn"
            EGRESS_MATCHES_WIFI="false"
        elif printf '%s' "$EGRESS_IFACE" | grep -qiE '^en[0-9]+'; then
            EGRESS_TYPE="ethernet"
            EGRESS_MATCHES_WIFI="false"
        else
            EGRESS_TYPE="other"
            EGRESS_MATCHES_WIFI="false"
        fi
    fi

    local ap_out=""
    if command -v system_profiler >/dev/null 2>&1; then
        ap_out="$(system_profiler SPAirPortDataType 2>/dev/null || true)"
    fi

    if [[ -n "$ap_out" ]]; then
        local raw_state
        raw_state="$(printf '%s\n' "$ap_out" | awk -F': ' '/Status:/{print $2; exit}' | tr -d '\r')"
        WIFI_STATE="$(normalize_wifi_state "$raw_state")"
        WIFI_RAW_SSID="$(printf '%s\n' "$ap_out" | awk '/Current Network Information:/{getline; gsub(/^[ \t]+|:$/,""); print; exit}')"
        WIFI_RADIO="$(printf '%s\n' "$ap_out" | awk -F': ' '/PHY Mode:/{print $2; exit}' | tr -d '\r')"
        local ch_line
        ch_line="$(printf '%s\n' "$ap_out" | awk '/Current Network Information:/{f=1} f && /Channel:/{sub(/.*Channel:[ \t]*/,""); print; exit}' | tr -d '\r')"
        WIFI_CHANNEL="$(printf '%s' "$ch_line" | grep -oE '^[0-9]+' || true)"
        WIFI_CHAN_WIDTH="$(printf '%s' "$ch_line" | sed -nE 's/.*([0-9]+)[[:space:]]*MHz.*/\1/p' || true)"
        if printf '%s' "$ch_line" | grep -qi '6GHz'; then
            WIFI_BAND="6 GHz"
        elif printf '%s' "$ch_line" | grep -qi '5GHz'; then
            WIFI_BAND="5 GHz"
        elif printf '%s' "$ch_line" | grep -qi '2GHz'; then
            WIFI_BAND="2.4 GHz"
        fi
        WIFI_TX_RATE="$(printf '%s\n' "$ap_out" | awk -F': ' '/Transmit Rate:/{print $2; exit}' | grep -oE '[0-9]+(\.[0-9]+)?' || true)"
        WIFI_AUTH="$(printf '%s\n' "$ap_out" | awk '/Current Network Information:/{f=1} f && /Security:/{sub(/.*Security:[ \t]*/,""); print; exit}' | tr -d '\r')"
        if [[ -n "$WIFI_AUTH" ]]; then
            if printf '%s' "$WIFI_AUTH" | grep -qi 'TKIP'; then
                WIFI_CIPHER="TKIP"
            elif printf '%s' "$WIFI_AUTH" | grep -qiE 'WPA3|SAE'; then
                WIFI_CIPHER="GCMP/CCMP"
            elif printf '%s' "$WIFI_AUTH" | grep -qiE 'WPA2|AES|CCMP'; then
                WIFI_CIPHER="CCMP"
            fi
        fi
        WIFI_RSSI="$(printf '%s\n' "$ap_out" | awk -F': ' '/Signal \/ Noise:/{print $2; exit}' | grep -oE '^-?[0-9]+' || true)"
        if [[ -n "$WIFI_RSSI" ]]; then
            WIFI_SIGNAL="$(rssi_to_signal_pct "$WIFI_RSSI")"
        fi

        # Hardware details from SPAirPortDataType
        local card_type fw_ver
        card_type="$(printf '%s\n' "$ap_out" | awk -F': ' '/Card Type:/{print $2; exit}' | tr -d '\r')"
        fw_ver="$(printf '%s\n' "$ap_out" | awk -F': ' '/Firmware Version:/{print $2; exit}' | tr -d '\r')"
        [[ -n "$card_type" ]] && WIFI_DESC="$card_type" && HW_ID="$card_type"
        [[ -n "$fw_ver" ]] && HW_DRIVER_VER="$fw_ver"
        HW_BUS_TYPE="PCIe"
        HW_DRIVER_PROV="Apple"

        # Parse Other Local Wi-Fi Networks into RF_RAW_FILE
        [[ "$ACTIVE_SCAN" -eq 1 ]] && RF_ACTIVE_SCAN="true"
        printf '%s\n' "$ap_out" | awk '
        function flush_rec() {
            if (ssid != "" && ch != "") {
                printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t0\n", ssid, bssid, band, ch, sig_pct, rssi, phy, sec, cipher, ""
            }
            ssid=""; bssid=""; band="unknown"; ch=""; sig_pct=""; rssi=""; phy=""; sec=""; cipher=""
        }
        /Other Local Wi-Fi Networks:/ { in_other=1; next }
        in_other {
            if (/^        [^ ]/ && /:$/ && !/Channel:/ && !/PHY Mode:/ && !/Security:/ && !/Signal/ && !/Network Type:/) {
                flush_rec()
                line=$0; gsub(/^[ \t]+|:$/,"",line); ssid=line
                next
            }
            if (/PHY Mode:/) { sub(/.*PHY Mode:[ \t]*/,""); gsub(/\r/,""); phy=$0 }
            else if (/Channel:/) {
                sub(/.*Channel:[ \t]*/,""); gsub(/\r/,"")
                c=$0; sub(/[^0-9].*/,"",c); ch=c
                if ($0 ~ /6GHz/) band="6 GHz"
                else if ($0 ~ /5GHz/) band="5 GHz"
                else if ($0 ~ /2GHz/) band="2.4 GHz"
            }
            else if (/Security:/) {
                sub(/.*Security:[ \t]*/,""); gsub(/\r/,""); sec=$0
                if (sec ~ /TKIP/i) cipher="TKIP"
                else if (sec ~ /WPA3|SAE/i) cipher="GCMP/CCMP"
                else if (sec ~ /WPA2|AES|CCMP/i) cipher="CCMP"
            }
            else if (/Signal \/ Noise:/) {
                sub(/.*Signal \/ Noise:[ \t]*/,""); gsub(/\r/,"")
                r=$0; sub(/[ \t].*/,"",r)
                if (r ~ /^-?[0-9]+$/) {
                    rssi=r
                    p=int((r+90)*100/60); if (p<0) p=0; if (p>100) p=100
                    sig_pct=p
                }
            }
        }
        END { flush_rec() }
        ' >> "$RF_RAW_FILE"
    fi

    # Optional wdutil fallback for BSSID if permitted without sudo
    if command -v wdutil >/dev/null 2>&1; then
        local wd_out
        wd_out="$(wdutil info 2>/dev/null || true)"
        if [[ -n "$wd_out" ]]; then
            local b
            b="$(printf '%s\n' "$wd_out" | awk -F': ' '/BSSID/{print $2; exit}' | tr -d ' \r')"
            [[ -n "$b" && "$b" != "<redacted>" ]] && WIFI_RAW_BSSID="$b"
        fi
    fi

    [[ "$WIFI_BAND" == "unknown" ]] && WIFI_BAND="$(band_from_freq_or_channel "0" "${WIFI_CHANNEL:-0}")"
    WIFI_IS_DFS="$(is_dfs_channel "$WIFI_BAND" "${WIFI_CHANNEL:-0}")"

    # Append own connected network to RF_RAW_FILE if connected
    if [[ "$WIFI_STATE" == "connected" && -n "$WIFI_CHANNEL" ]]; then
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t1\n' \
            "$WIFI_RAW_SSID" "$WIFI_RAW_BSSID" "$WIFI_BAND" "$WIFI_CHANNEL" \
            "$WIFI_SIGNAL" "$WIFI_RSSI" "$WIFI_RADIO" "$WIFI_AUTH" "$WIFI_CIPHER" "" >> "$RF_RAW_FILE"
    fi

    [[ "$EGRESS_MATCHES_WIFI" == "true" && -n "$WIFI_TX_RATE" ]] && EGRESS_LINK_SPEED="$WIFI_TX_RATE"

    # Interface errors via netstat -I
    if command -v netstat >/dev/null 2>&1; then
        local ns_line
        ns_line="$(netstat -I "$WIFI_IFACE" -b 2>/dev/null | awk 'NR==2{print $6, $9}')"
        if [[ -n "$ns_line" ]]; then
            ERR_RX="$(printf '%s' "$ns_line" | awk '{print $1}')"
            ERR_TX="$(printf '%s' "$ns_line" | awk '{print $2}')"
        fi
    fi

    # Bluetooth best-effort
    if command -v system_profiler >/dev/null 2>&1; then
        local bt_out
        bt_out="$(system_profiler SPBluetoothDataType 2>/dev/null | head -n 30 || true)"
        if printf '%s' "$bt_out" | grep -qiE 'Address:|Chipset:|Firmware Version:'; then
            BT_PRESENT="true"
            BT_NAME="$(printf '%s\n' "$bt_out" | awk -F': ' '/Chipset:/{print $2; exit}' | tr -d '\r')"
            [[ -z "$BT_NAME" ]] && BT_NAME="Apple Bluetooth"
        fi
    fi

    # VPN / Tunnel detection
    local vpn_arr=()
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        vpn_arr+=("\"$(json_escape "$(redact_free_text "$line")")\"")
    done < <(scutil --nc list 2>/dev/null | awk '/Connected/{print $0}' || true)
    if [[ ${#vpn_arr[@]} -gt 0 ]]; then
        VPN_DETECTED="true"
        VPN_IFACES_JSON="[$(IFS=,; printf '%s' "${vpn_arr[*]}")]"
    fi

    # DNS servers via scutil --dns
    while IFS= read -r ns; do
        [[ -z "$ns" ]] && continue
        DNS_SERVERS+=("$ns")
    done < <(scutil --dns 2>/dev/null | awk '/nameserver\[[0-9]+\]/{print $3}' | awk '!seen[$0]++' | head -n 4 || true)
}

collect_linux() {
    # Locate active wireless interface
    local wifi_candidates=()
    local cand=""
    if command -v iw >/dev/null 2>&1; then
        while IFS= read -r cand; do
            [[ -n "$cand" ]] && wifi_candidates+=("$cand")
        done < <(iw dev 2>/dev/null | awk '$1=="Interface"{print $2}' || true)
    fi
    if [[ "${#wifi_candidates[@]}" -eq 0 && -d /sys/class/net ]]; then
        for d in /sys/class/net/*; do
            if [[ -d "$d/wireless" ]]; then
                wifi_candidates+=("$(basename "$d")")
            fi
        done
    fi

    if [[ "${#wifi_candidates[@]}" -gt 0 ]]; then
        if command -v iw >/dev/null 2>&1; then
            for cand in "${wifi_candidates[@]}"; do
                if iw dev "$cand" link 2>/dev/null | grep -q '^Connected to'; then
                    WIFI_IFACE="$cand"
                    break
                fi
            done
        fi
        if [[ -z "$WIFI_IFACE" ]] && command -v nmcli >/dev/null 2>&1; then
            local nm_iface
            nm_iface="$(nmcli -t -f DEVICE,TYPE,STATE dev status 2>/dev/null | awk -F: '$2=="wifi" && $3=="connected"{print $1; exit}' || true)"
            [[ -n "$nm_iface" ]] && WIFI_IFACE="$nm_iface"
        fi
        if [[ -z "$WIFI_IFACE" ]]; then
            for cand in "${wifi_candidates[@]}"; do
                if [[ -r "/sys/class/net/$cand/operstate" && "$(cat "/sys/class/net/$cand/operstate" 2>/dev/null || true)" == "up" ]]; then
                    WIFI_IFACE="$cand"
                    break
                fi
            done
        fi
        [[ -z "$WIFI_IFACE" ]] && WIFI_IFACE="${wifi_candidates[0]}"
    fi
    WIFI_DESC="Linux Wi-Fi (${WIFI_IFACE:-none})"

    # Egress routing via ip route get 1.1.1.1
    if command -v ip >/dev/null 2>&1; then
        local rt_line=""
        rt_line="$(ip -4 route get "$WAN_TARGET" 2>/dev/null | head -n 1 || true)"
        if [[ -n "$rt_line" ]]; then
            GATEWAY_IP="$(printf '%s\n' "$rt_line" | awk '{for(i=1;i<=NF;i++) if($i=="via") {print $(i+1); exit}}')"
            EGRESS_IFACE="$(printf '%s\n' "$rt_line" | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
            EGRESS_LOCAL_IP="$(printf '%s\n' "$rt_line" | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}')"
        fi
        if [[ -z "$GATEWAY_IP" ]]; then
            GATEWAY_IP="$(ip route show default 2>/dev/null | awk '/default/{print $3; exit}' || true)"
        fi
        if [[ -z "$EGRESS_IFACE" ]]; then
            EGRESS_IFACE="$(ip route show default 2>/dev/null | awk '/default/{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}' || true)"
        fi
    fi

    if [[ -n "$EGRESS_IFACE" ]]; then
        if [[ -n "$WIFI_IFACE" && "$EGRESS_IFACE" == "$WIFI_IFACE" ]]; then
            EGRESS_TYPE="wifi"
            EGRESS_MATCHES_WIFI="true"
        elif printf '%s' "$EGRESS_IFACE" | grep -qiE '^(wg|tun|tap|warp|tailscale|zt|ppp|nordlynx|mullvad)'; then
            EGRESS_TYPE="vpn"
            EGRESS_MATCHES_WIFI="false"
        elif [[ -d "/sys/class/net/$EGRESS_IFACE/wireless" ]]; then
            EGRESS_TYPE="wifi"
            EGRESS_MATCHES_WIFI="false"
        elif [[ -r "/sys/class/net/$EGRESS_IFACE/type" && "$(cat "/sys/class/net/$EGRESS_IFACE/type" 2>/dev/null || true)" == "1" ]]; then
            EGRESS_TYPE="ethernet"
            EGRESS_MATCHES_WIFI="false"
            if [[ -r "/sys/class/net/$EGRESS_IFACE/speed" ]]; then
                local spd
                spd="$(cat "/sys/class/net/$EGRESS_IFACE/speed" 2>/dev/null || true)"
                [[ "$spd" =~ ^[0-9]+$ ]] && (( spd > 0 )) && EGRESS_LINK_SPEED="$spd"
            fi
        else
            EGRESS_TYPE="other"
            EGRESS_MATCHES_WIFI="false"
        fi
    fi

    if [[ -n "$WIFI_IFACE" ]]; then
        # Interface link stats via iw
        if command -v iw >/dev/null 2>&1; then
            local link_out info_out
            link_out="$(iw dev "$WIFI_IFACE" link 2>/dev/null || true)"
            info_out="$(iw dev "$WIFI_IFACE" info 2>/dev/null || true)"
            if [[ -n "$info_out" ]]; then
                WIFI_CHAN_WIDTH="$(printf '%s\n' "$info_out" | sed -nE 's/.*width:[[:space:]]*([0-9]+)[[:space:]]*MHz.*/\1/p' | head -n 1 || true)"
            fi
            if printf '%s\n' "$link_out" | grep -q '^Connected to'; then
                WIFI_STATE="connected"
                WIFI_RAW_BSSID="$(printf '%s\n' "$link_out" | awk '/^Connected to/{print $3; exit}')"
                WIFI_RAW_SSID="$(printf '%s\n' "$link_out" | sed -nE 's/^[[:space:]]*SSID:[[:space:]]*(.*)$/\1/p' | head -n 1)"
                WIFI_FREQ="$(printf '%s\n' "$link_out" | awk '/freq:/{print int($2); exit}')"
                if [[ -n "$WIFI_FREQ" && "$WIFI_FREQ" =~ ^[0-9]+$ ]]; then
                    WIFI_BAND="$(band_from_freq_or_channel "$WIFI_FREQ" "0")"
                    if (( WIFI_FREQ >= 2412 && WIFI_FREQ <= 2484 )); then
                        WIFI_CHANNEL=$(( (WIFI_FREQ - 2407) / 5 ))
                        [[ "$WIFI_FREQ" -eq 2484 ]] && WIFI_CHANNEL=14
                    elif (( WIFI_FREQ >= 5180 && WIFI_FREQ <= 5885 )); then
                        WIFI_CHANNEL=$(( (WIFI_FREQ - 5000) / 5 ))
                    elif (( WIFI_FREQ >= 5955 && WIFI_FREQ <= 7115 )); then
                        WIFI_CHANNEL=$(( (WIFI_FREQ - 5950) / 5 ))
                    fi
                fi
                WIFI_RSSI="$(printf '%s\n' "$link_out" | awk '/signal:/{print int($2); exit}')"
                if [[ -n "$WIFI_RSSI" ]]; then
                    WIFI_SIGNAL="$(rssi_to_signal_pct "$WIFI_RSSI")"
                fi
                WIFI_RX_RATE="$(printf '%s\n' "$link_out" | awk '/rx bitrate:/{print $3; exit}')"
                WIFI_TX_RATE="$(printf '%s\n' "$link_out" | awk '/tx bitrate:/{print $3; exit}')"
                if printf '%s\n' "$link_out" | grep -q 'EHT-MCS'; then WIFI_RADIO="802.11be"
                elif printf '%s\n' "$link_out" | grep -q 'HE-MCS'; then WIFI_RADIO="802.11ax"
                elif printf '%s\n' "$link_out" | grep -q 'VHT-MCS'; then WIFI_RADIO="802.11ac"
                elif printf '%s\n' "$link_out" | grep -q 'MCS'; then WIFI_RADIO="802.11n"
                fi
                if [[ -z "$WIFI_CHAN_WIDTH" ]]; then
                    WIFI_CHAN_WIDTH="$(printf '%s\n' "$link_out" | sed -nE 's/.*[[:space:]]([0-9]+)MHz.*/\1/p' | head -n 1 || true)"
                fi
            else
                WIFI_STATE="disconnected"
            fi

            local ps_out
            ps_out="$(iw dev "$WIFI_IFACE" get power_save 2>/dev/null || true)"
            if printf '%s' "$ps_out" | grep -qi 'Power save: on'; then
                PM_WIFI_AC="On"
            elif printf '%s' "$ps_out" | grep -qi 'Power save: off'; then
                PM_WIFI_AC="Off"
            fi
        fi

        [[ "$EGRESS_MATCHES_WIFI" == "true" && -n "$WIFI_TX_RATE" ]] && EGRESS_LINK_SPEED="$WIFI_TX_RATE"

        # sysfs error counters
        local stat_dir="/sys/class/net/$WIFI_IFACE/statistics"
        if [[ -d "$stat_dir" ]]; then
            ERR_RX="$(cat "$stat_dir/rx_errors" 2>/dev/null || echo null)"
            ERR_RX_DISC="$(cat "$stat_dir/rx_dropped" 2>/dev/null || echo null)"
            ERR_TX="$(cat "$stat_dir/tx_errors" 2>/dev/null || echo null)"
            ERR_TX_DISC="$(cat "$stat_dir/tx_dropped" 2>/dev/null || echo null)"
        fi

        # RF scan via nmcli (non-root friendly)
        if command -v nmcli >/dev/null 2>&1; then
            local nm_out=""
            if [[ "$ACTIVE_SCAN" -eq 1 ]]; then
                nm_out="$(nmcli -t -f IN-USE,SSID,BSSID,FREQ,CHAN,SIGNAL,SECURITY dev wifi list --rescan yes 2>/dev/null || nmcli -t -f IN-USE,SSID,BSSID,FREQ,CHAN,SIGNAL,SECURITY dev wifi list 2>/dev/null || true)"
                [[ -n "$nm_out" ]] && RF_ACTIVE_SCAN="true"
            else
                nm_out="$(nmcli -t -f IN-USE,SSID,BSSID,FREQ,CHAN,SIGNAL,SECURITY dev wifi list --rescan no 2>/dev/null || true)"
                RF_ACTIVE_SCAN="false"
            fi
            if [[ -n "$nm_out" ]]; then
                # Parse nmcli escaped-colon lines safely with awk
                printf '%s\n' "$nm_out" | awk -v own_bssid="$(printf '%s' "$WIFI_RAW_BSSID" | tr '[:upper:]' '[:lower:]')" '
                {
                    # Replace escaped colons with placeholder \037
                    line = $0
                    gsub(/\\:/, "\037", line)
                    n = split(line, f, ":")
                    if (n < 7) next
                    in_use = f[1]
                    ssid = f[2]; gsub(/\037/, ":", ssid)
                    bssid = f[3]; gsub(/\037/, ":", bssid)
                    freq_s = f[4]; sub(/[^0-9].*/, "", freq_s); freq = freq_s + 0
                    chan = f[5] + 0
                    sig = f[6] + 0
                    sec = f[7]; for (k = 8; k <= n; k++) sec = sec ":" f[k]; gsub(/\037/, ":", sec)
                    if (chan <= 0 && freq <= 0) next
                    band = "unknown"
                    if (freq >= 5955 && freq <= 7115) band = "6 GHz"
                    else if (freq >= 5150 && freq <= 5895) band = "5 GHz"
                    else if (freq >= 2400 && freq <= 2500) band = "2.4 GHz"
                    else if (chan >= 1 && chan <= 14) band = "2.4 GHz"
                    else if (chan >= 32 && chan <= 177) band = "5 GHz"

                    rssi = int((sig * 60 / 100) - 90)
                    cipher = ""
                    if (sec ~ /TKIP/i) cipher = "TKIP"
                    else if (sec ~ /WPA3|SAE/i) cipher = "GCMP/CCMP"
                    else if (sec ~ /WPA2/i) cipher = "CCMP"

                    is_own = 0
                    if (in_use == "*" || (own_bssid != "" && tolower(bssid) == own_bssid)) is_own = 1
                    printf "%s\t%s\t%s\t%d\t%d\t%d\t%s\t%s\t%s\t%s\t%d\n", ssid, bssid, band, chan, sig, rssi, "", sec, cipher, "", is_own
                }' >> "$RF_RAW_FILE"

                # Populate own authentication/cipher from the active nmcli row if missing
                local own_row
                own_row="$(awk -F'\t' '$11=="1"{print; exit}' "$RF_RAW_FILE" || true)"
                if [[ -n "$own_row" ]]; then
                    local nm_auth nm_ciph
                    nm_auth="$(printf '%s' "$own_row" | awk -F'\t' '{print $8}')"
                    nm_ciph="$(printf '%s' "$own_row" | awk -F'\t' '{print $9}')"
                    [[ -z "$WIFI_AUTH" && -n "$nm_auth" ]] && WIFI_AUTH="$nm_auth"
                    [[ -z "$WIFI_CIPHER" && -n "$nm_ciph" ]] && WIFI_CIPHER="$nm_ciph"
                fi
            fi
        fi

        # Adapter hardware metadata via sysfs / ethtool / lspci
        local dev_path
        dev_path="$(readlink -f "/sys/class/net/$WIFI_IFACE/device" 2>/dev/null || true)"
        if [[ "$dev_path" == *"/usb"* ]]; then
            HW_BUS_TYPE="USB"
            USB_APPLICABLE="true"
        elif [[ "$dev_path" == *"/pci"* ]]; then
            HW_BUS_TYPE="PCIe"
        elif [[ "$dev_path" == *"/sdio"* || "$dev_path" == *"/platform"* ]]; then
            HW_BUS_TYPE="Integrated"
        fi

        if command -v ethtool >/dev/null 2>&1; then
            local et_i et_k
            et_i="$(ethtool -i "$WIFI_IFACE" 2>/dev/null || true)"
            if [[ -n "$et_i" ]]; then
                HW_DRIVER_PROV="$(printf '%s\n' "$et_i" | awk -F': ' '/^driver:/{print $2; exit}')"
                HW_DRIVER_VER="$(printf '%s\n' "$et_i" | awk -F': ' '/^version:/{print $2; exit}')"
                local fw_v
                fw_v="$(printf '%s\n' "$et_i" | awk -F': ' '/^firmware-version:/{print $2; exit}')"
                [[ -z "$HW_DRIVER_VER" && -n "$fw_v" ]] && HW_DRIVER_VER="$fw_v"
            fi
            et_k="$(ethtool -k "$WIFI_IFACE" 2>/dev/null || true)"
            if [[ -n "$et_k" ]]; then
                if printf '%s\n' "$et_k" | grep -qE '^tcp-segmentation-offload:[[:space:]]*on'; then
                    OFFLOAD_LSO_V4="true"
                elif printf '%s\n' "$et_k" | grep -qE '^tcp-segmentation-offload:[[:space:]]*off'; then
                    OFFLOAD_LSO_V4="false"
                fi
            fi
        fi
        if [[ -z "$HW_DRIVER_PROV" && -L "/sys/class/net/$WIFI_IFACE/device/driver" ]]; then
            HW_DRIVER_PROV="$(basename "$(readlink -f "/sys/class/net/$WIFI_IFACE/device/driver" 2>/dev/null || echo "")")"
        fi

        # Hardware ID & PCIe/USB details
        if [[ "$HW_BUS_TYPE" == "PCIe" && -d "$dev_path" ]]; then
            local ven dev
            ven="$(cat "$dev_path/vendor" 2>/dev/null | sed 's/^0x//' || true)"
            dev="$(cat "$dev_path/device" 2>/dev/null | sed 's/^0x//' || true)"
            [[ -n "$ven" && -n "$dev" ]] && HW_ID="PCI:${ven}:${dev}"
            if command -v lspci >/dev/null 2>&1; then
                local pci_slot pci_desc
                pci_slot="$(basename "$dev_path")"
                pci_desc="$(lspci -s "$pci_slot" 2>/dev/null | sed 's/^[^ ]* [^:]*: //' || true)"
                [[ -n "$pci_desc" ]] && WIFI_DESC="$pci_desc"
            fi
            if [[ -r /sys/module/pcie_aspm/parameters/policy ]]; then
                PM_PCIE_ASPM="$(sed -nE 's/.*\[([^]]+)\].*/\1/p' /sys/module/pcie_aspm/parameters/policy 2>/dev/null || echo Unknown)"
            fi
        elif [[ "$HW_BUS_TYPE" == "USB" && -d "$dev_path" ]]; then
            # Walk up to parent USB device directory containing speed & busnum
            local usb_dir="$dev_path"
            while [[ "$usb_dir" != "/" && ! -f "$usb_dir/speed" ]]; do
                usb_dir="$(dirname "$usb_dir")"
            done
            if [[ -f "$usb_dir/idVendor" && -f "$usb_dir/idProduct" ]]; then
                HW_ID="USB:$(cat "$usb_dir/idVendor" 2>/dev/null):$(cat "$usb_dir/idProduct" 2>/dev/null)"
            fi
            if [[ -r "$usb_dir/power/control" ]]; then
                local pctrl
                pctrl="$(cat "$usb_dir/power/control" 2>/dev/null || true)"
                [[ "$pctrl" == "auto" ]] && PM_USB_SUSP_AC="Enabled"
                [[ "$pctrl" == "on" ]] && PM_USB_SUSP_AC="Disabled"
            fi
            # Exact bus-scoped xHCI / USB3 check (fixes global lsusb -t false positive)
            local usb_speed_num="" usb_busnum=""
            [[ -r "$usb_dir/speed" ]] && usb_speed_num="$(cat "$usb_dir/speed" 2>/dev/null | tr -d ' \n' || true)"
            [[ -r "$usb_dir/busnum" ]] && usb_busnum="$(cat "$usb_dir/busnum" 2>/dev/null | tr -d ' \n' || true)"

            if [[ -n "$usb_busnum" && "$usb_busnum" =~ ^[0-9]+$ ]]; then
                local root_hub="/sys/bus/usb/devices/usb${usb_busnum}"
                local root_speed="" root_drv=""
                [[ -r "$root_hub/speed" ]] && root_speed="$(cat "$root_hub/speed" 2>/dev/null | tr -d ' \n' || true)"
                [[ -L "$root_hub/driver" ]] && root_drv="$(basename "$(readlink -f "$root_hub/driver" 2>/dev/null || echo "")")"
                if [[ "$root_speed" =~ ^[0-9]+$ ]] && (( root_speed >= 5000 )); then
                    USB_IS_USB3_HUB="true"
                elif [[ -n "$root_drv" && "$root_drv" == *"xhci"* ]]; then
                    # Check if this specific bus in lsusb -t is >= 5000M or has xhci_hcd root
                    USB_IS_USB3_HUB="true"
                elif command -v lsusb >/dev/null 2>&1; then
                    local bus_hdr
                    bus_hdr="$(lsusb -t 2>/dev/null | awk -v b="$usb_busnum" '$0 ~ ("Bus 0*" b "\\."){print; exit}' || true)"
                    if printf '%s' "$bus_hdr" | grep -qiE 'xhci_hcd|5000M|10000M'; then
                        USB_IS_USB3_HUB="true"
                    elif [[ -n "$bus_hdr" ]]; then
                        USB_IS_USB3_HUB="false"
                    fi
                fi
            fi

            if [[ "$usb_speed_num" =~ ^[0-9]+$ ]]; then
                if (( usb_speed_num >= 5000 )); then
                    USB_BUS_SPEED="SuperSpeed (USB 3.0+, ${usb_speed_num} Mbps)"
                    USB_BOTTLENECK="false"
                elif (( usb_speed_num == 480 )); then
                    USB_BUS_SPEED="HighSpeed (USB 2.0, 480 Mbps)"
                    [[ "$USB_IS_USB3_HUB" == "true" ]] && USB_BOTTLENECK="true"
                else
                    USB_BUS_SPEED="FullSpeed/LowSpeed (${usb_speed_num} Mbps)"
                    [[ "$USB_IS_USB3_HUB" == "true" ]] && USB_BOTTLENECK="true"
                fi
            else
                USB_BUS_SPEED="Unknown"
            fi
        fi
    fi

    [[ "$WIFI_BAND" == "unknown" ]] && WIFI_BAND="$(band_from_freq_or_channel "${WIFI_FREQ:-0}" "${WIFI_CHANNEL:-0}")"
    WIFI_IS_DFS="$(is_dfs_channel "$WIFI_BAND" "${WIFI_CHANNEL:-0}")"

    # Bluetooth best-effort
    if [[ -d /sys/class/bluetooth/hci0 ]]; then
        BT_PRESENT="true"
        BT_NAME="hci0"
    fi

    # VPN / Tunnel interfaces
    if command -v ip >/dev/null 2>&1; then
        local vpn_arr=()
        while IFS= read -r iface; do
            [[ -z "$iface" ]] && continue
            vpn_arr+=("\"$(json_escape "$iface")\"")
        done < <(ip -o link show up 2>/dev/null | awk -F': ' '{print $2}' | grep -iE '^(wg|tun|tap|warp|tailscale|zt|ppp|nordlynx|mullvad)' || true)
        if [[ ${#vpn_arr[@]} -gt 0 ]]; then
            VPN_DETECTED="true"
            VPN_IFACES_JSON="[$(IFS=,; printf '%s' "${vpn_arr[*]}")]"
        fi
    fi

    # Running VPN / QoS services best-effort
    local svc_arr=()
    local svc=""
    for svc in tailscaled warp-svc openvpn nordvpnd mullvad-daemon wireguard; do
        if command -v pgrep >/dev/null 2>&1 && pgrep -x "$svc" >/dev/null 2>&1; then
            svc_arr+=("\"$svc\"")
        fi
    done
    if [[ ${#svc_arr[@]} -gt 0 ]]; then
        VPN_SERVICES_JSON="[$(IFS=,; printf '%s' "${svc_arr[*]}")]"
    fi

    # DNS servers via resolvectl or /etc/resolv.conf
    if command -v resolvectl >/dev/null 2>&1; then
        while IFS= read -r ns; do
            [[ -z "$ns" ]] && continue
            DNS_SERVERS+=("$ns")
        done < <(resolvectl dns 2>/dev/null | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | awk '!seen[$0]++' | head -n 4 || true)
    fi
    if [[ ${#DNS_SERVERS[@]} -eq 0 && -r /etc/resolv.conf ]]; then
        while IFS= read -r ns; do
            [[ -z "$ns" ]] && continue
            DNS_SERVERS+=("$ns")
        done < <(awk '/^nameserver[ \t]+/{print $2}' /etc/resolv.conf | head -n 4 || true)
    fi
}

if [[ "$PLATFORM" == "macos" ]]; then
    collect_macos
else
    collect_linux
fi

# Egress warning check
if [[ -n "$EGRESS_IFACE" && "$EGRESS_MATCHES_WIFI" == "false" ]]; then
    EGRESS_WARNING="Active egress route uses '${EGRESS_IFACE}' (${EGRESS_TYPE}), which does not match Wi-Fi adapter '${WIFI_IFACE:-none}'."
fi

# Cipher warning check (TKIP)
if printf '%s %s' "$WIFI_CIPHER" "$WIFI_AUTH" | grep -qi 'TKIP'; then
    WIFI_CIPHER_WARN="Legacy TKIP cipher detected; caps throughput to 54 Mbps (802.11g) and is cryptographically weak. Switch AP to WPA2-AES (CCMP) or WPA3."
fi

# Background traffic delta (3-second sample on Wi-Fi interface)
if [[ -n "$WIFI_IFACE" ]]; then
    measure_background_traffic "$WIFI_IFACE" "$BG_SAMPLE_SEC"
fi

# ============================================================================
# Process RF Scan: Band counts, 6 GHz, OBSS 5 GHz 80 MHz, Top-20 Truncation
# ============================================================================

RF_TOTAL=0
RF_COMPETITORS=0
RF_TRUNCATED="false"
RF_LOW_SCAN_WARN=""
RF_24_CH1=0; RF_24_CH6=0; RF_24_CH11=0; RF_24_OTHER=0; RF_24_TOTAL=0
RF_5_NONDFS=0; RF_5_DFS=0; RF_5_UPPER=0; RF_5_TOTAL=0
RF_6_TOTAL=0

OBSS_OWN_BLOCK="$(obss_block_for_channel "$WIFI_BAND" "${WIFI_CHANNEL:-0}")"

# Sort RF_RAW_FILE by signal_percent descending into RF_SORTED_FILE
RF_SORTED_FILE="$TMP_DIR/rf_sorted.tsv"
if [[ -s "$RF_RAW_FILE" ]]; then
    sort -t$'\t' -k5,5nr "$RF_RAW_FILE" > "$RF_SORTED_FILE"
else
    : > "$RF_SORTED_FILE"
fi

# Per-block counters (Bash 3.2 safe: explicit variables instead of associative arrays)
B36_CNT=0; B36_MAX_SIG=""; B52_CNT=0; B52_MAX_SIG=""
B100_CNT=0; B100_MAX_SIG=""; B116_CNT=0; B116_MAX_SIG=""
B132_CNT=0; B132_MAX_SIG=""; B149_CNT=0; B149_MAX_SIG=""

OBSS_STRONGER_ARR=()
RF_NETS_JSON_ARR=()
RF_KEPT_COUNT=0

# Pre-mask own SSID/BSSID so mapping is consistent
MASKED_SSID="$(protect_ssid "$WIFI_RAW_SSID" 1)"
MASKED_BSSID="$(protect_mac "$WIFI_RAW_BSSID")"

while IFS=$'\t' read -r r_ssid r_bssid r_band r_ch r_sig r_rssi r_radio r_auth r_ciph r_util r_own; do
    [[ -z "$r_ch" && -z "$r_band" ]] && continue
    RF_TOTAL=$((RF_TOTAL + 1))

    local_is_own="false"
    [[ "$r_own" == "1" ]] && local_is_own="true"

    m_ssid="$(protect_ssid "$r_ssid" "${r_own:-0}")"
    m_bssid="$(protect_mac "$r_bssid")"

    if [[ "$local_is_own" == "false" ]]; then
        RF_COMPETITORS=$((RF_COMPETITORS + 1))
        if [[ "$r_band" == "2.4 GHz" ]]; then
            case "$r_ch" in
                1) RF_24_CH1=$((RF_24_CH1 + 1)) ;;
                6) RF_24_CH6=$((RF_24_CH6 + 1)) ;;
                11) RF_24_CH11=$((RF_24_CH11 + 1)) ;;
                *) RF_24_OTHER=$((RF_24_OTHER + 1)) ;;
            esac
        elif [[ "$r_band" == "5 GHz" ]]; then
            if [[ "$r_ch" =~ ^[0-9]+$ ]]; then
                if (( r_ch >= 36 && r_ch <= 48 )); then RF_5_NONDFS=$((RF_5_NONDFS + 1))
                elif (( r_ch >= 52 && r_ch <= 144 )); then RF_5_DFS=$((RF_5_DFS + 1))
                elif (( r_ch >= 149 )); then RF_5_UPPER=$((RF_5_UPPER + 1))
                fi
            fi
            blk="$(obss_block_for_channel "5 GHz" "${r_ch:-0}")"
            case "$blk" in
                36-48)
                    B36_CNT=$((B36_CNT + 1))
                    if [[ "$r_sig" =~ ^[0-9]+$ ]] && [[ -z "$B36_MAX_SIG" || "$r_sig" -gt "$B36_MAX_SIG" ]]; then B36_MAX_SIG="$r_sig"; fi
                    ;;
                52-64)
                    B52_CNT=$((B52_CNT + 1))
                    if [[ "$r_sig" =~ ^[0-9]+$ ]] && [[ -z "$B52_MAX_SIG" || "$r_sig" -gt "$B52_MAX_SIG" ]]; then B52_MAX_SIG="$r_sig"; fi
                    ;;
                100-112)
                    B100_CNT=$((B100_CNT + 1))
                    if [[ "$r_sig" =~ ^[0-9]+$ ]] && [[ -z "$B100_MAX_SIG" || "$r_sig" -gt "$B100_MAX_SIG" ]]; then B100_MAX_SIG="$r_sig"; fi
                    ;;
                116-128)
                    B116_CNT=$((B116_CNT + 1))
                    if [[ "$r_sig" =~ ^[0-9]+$ ]] && [[ -z "$B116_MAX_SIG" || "$r_sig" -gt "$B116_MAX_SIG" ]]; then B116_MAX_SIG="$r_sig"; fi
                    ;;
                132-144)
                    B132_CNT=$((B132_CNT + 1))
                    if [[ "$r_sig" =~ ^[0-9]+$ ]] && [[ -z "$B132_MAX_SIG" || "$r_sig" -gt "$B132_MAX_SIG" ]]; then B132_MAX_SIG="$r_sig"; fi
                    ;;
                149-165)
                    B149_CNT=$((B149_CNT + 1))
                    if [[ "$r_sig" =~ ^[0-9]+$ ]] && [[ -z "$B149_MAX_SIG" || "$r_sig" -gt "$B149_MAX_SIG" ]]; then B149_MAX_SIG="$r_sig"; fi
                    ;;
            esac
            if [[ -n "$OBSS_OWN_BLOCK" && "$blk" == "$OBSS_OWN_BLOCK" && "$r_sig" =~ ^[0-9]+$ && "${WIFI_SIGNAL:-}" =~ ^[0-9]+$ ]]; then
                if (( r_sig >= WIFI_SIGNAL )); then
                    OBSS_STRONGER_ARR+=("{\"ssid\":$(json_str_or_null "$m_ssid"),\"bssid\":$(json_str_or_null "$m_bssid"),\"channel\":$(json_num_or_null "$r_ch"),\"signal_percent\":$(json_num_or_null "$r_sig"),\"rssi_dbm\":$(json_num_or_null "$r_rssi")}")
                fi
            fi
        elif [[ "$r_band" == "6 GHz" ]]; then
            RF_6_TOTAL=$((RF_6_TOTAL + 1))
        fi
    fi

    # Truncation rule: keep all if --full-scan, else keep own + own_block + Top-20 overall
    keep_net=0
    if [[ "$FULL_SCAN" -eq 1 ]]; then
        keep_net=1
    elif [[ "$local_is_own" == "true" ]]; then
        keep_net=1
    elif [[ -n "$OBSS_OWN_BLOCK" && "$(obss_block_for_channel "$r_band" "${r_ch:-0}")" == "$OBSS_OWN_BLOCK" ]]; then
        keep_net=1
    elif (( RF_KEPT_COUNT < 20 )); then
        keep_net=1
    fi

    if [[ "$keep_net" -eq 1 ]]; then
        RF_KEPT_COUNT=$((RF_KEPT_COUNT + 1))
        RF_NETS_JSON_ARR+=("{\"ssid\":$(json_str_or_null "$m_ssid"),\"bssid\":$(json_str_or_null "$m_bssid"),\"band\":$(json_str_or_null "$r_band"),\"channel\":$(json_num_or_null "$r_ch"),\"signal_percent\":$(json_num_or_null "$r_sig"),\"rssi_dbm\":$(json_num_or_null "$r_rssi"),\"radio_type\":$(json_str_or_null "$r_radio"),\"authentication\":$(json_str_or_null "$r_auth"),\"cipher\":$(json_str_or_null "$r_ciph"),\"channel_utilization_pct\":$(json_num_or_null "$r_util"),\"is_own\":${local_is_own}}")
    else
        RF_TRUNCATED="true"
    fi
done < "$RF_SORTED_FILE"

RF_24_TOTAL=$((RF_24_CH1 + RF_24_CH6 + RF_24_CH11 + RF_24_OTHER))
RF_5_TOTAL=$((RF_5_NONDFS + RF_5_DFS + RF_5_UPPER))

if (( RF_TOTAL <= 1 )); then
    RF_LOW_SCAN_WARN="Only ${RF_TOTAL} BSSID(s) visible in scan; RF congestion metrics may be incomplete (cached scan, OS privacy restriction, or isolated environment)."
fi

# Determine cleanest 5 GHz 80 MHz block (lowest count, tie-break by lowest max_signal)
OBSS_CLEANEST=""
best_cnt=999999
best_sig=999999
for pair in "36-48:${B36_CNT}:${B36_MAX_SIG:-0}" "149-165:${B149_CNT}:${B149_MAX_SIG:-0}" "52-64:${B52_CNT}:${B52_MAX_SIG:-0}" "100-112:${B100_CNT}:${B100_MAX_SIG:-0}" "116-128:${B116_CNT}:${B116_MAX_SIG:-0}" "132-144:${B132_CNT}:${B132_MAX_SIG:-0}"; do
    b_name="$(printf '%s' "$pair" | cut -d: -f1)"
    b_cnt="$(printf '%s' "$pair" | cut -d: -f2)"
    b_sig="$(printf '%s' "$pair" | cut -d: -f3)"
    if (( b_cnt < best_cnt )) || { (( b_cnt == best_cnt )) && (( b_sig < best_sig )); }; then
        best_cnt="$b_cnt"
        best_sig="$b_sig"
        OBSS_CLEANEST="$b_name"
    fi
done

OBSS_OWN_CNT=0
case "$OBSS_OWN_BLOCK" in
    36-48) OBSS_OWN_CNT="$B36_CNT" ;;
    52-64) OBSS_OWN_CNT="$B52_CNT" ;;
    100-112) OBSS_OWN_CNT="$B100_CNT" ;;
    116-128) OBSS_OWN_CNT="$B116_CNT" ;;
    132-144) OBSS_OWN_CNT="$B132_CNT" ;;
    149-165) OBSS_OWN_CNT="$B149_CNT" ;;
esac

OBSS_WARNING=""
if [[ -n "$OBSS_OWN_BLOCK" ]]; then
    if [[ ${#OBSS_STRONGER_ARR[@]} -gt 0 ]]; then
        OBSS_WARNING="OBSS contention in 5 GHz block ${OBSS_OWN_BLOCK}: ${#OBSS_STRONGER_ARR[@]} competitor(s) with equal or stronger signal (${OBSS_OWN_CNT} total competitors). Cleanest block: ${OBSS_CLEANEST}."
    elif (( OBSS_OWN_CNT >= 3 && best_cnt < OBSS_OWN_CNT )); then
        OBSS_WARNING="5 GHz block ${OBSS_OWN_BLOCK} has ${OBSS_OWN_CNT} competing BSSIDs; cleaner block available: ${OBSS_CLEANEST} (${best_cnt} BSSIDs)."
    fi
fi

OBSS_STRONGER_JSON="[]"
if [[ ${#OBSS_STRONGER_ARR[@]} -gt 0 ]]; then
    OBSS_STRONGER_JSON="[$(IFS=,; printf '%s' "${OBSS_STRONGER_ARR[*]}")]"
fi
RF_NETS_JSON="[]"
if [[ ${#RF_NETS_JSON_ARR[@]} -gt 0 ]]; then
    RF_NETS_JSON="[$(IFS=,; printf '%s' "${RF_NETS_JSON_ARR[*]}")]"
fi

# ============================================================================
# Phase 2/6: Strictly Sequential Idle Baseline Latency & MTU Probe
# ============================================================================

MASKED_GW="$(protect_ip "$GATEWAY_IP")"
MASKED_LOCAL_IP="$(protect_ip "$EGRESS_LOCAL_IP")"

log_progress "Phase 2/6: Running idle baseline pings ($PING_COUNT probes per target) & MTU probe..."
GW_BASELINE_JSON="$(run_sequential_ping "$GATEWAY_IP" "$PING_COUNT" "$MASKED_GW" 1)"
WAN_BASELINE_JSON="$(run_sequential_ping "$WAN_TARGET" "$PING_COUNT" "$WAN_TARGET" 0)"

WAN_ICMP_UNREACHABLE=0
if printf '%s' "$WAN_BASELINE_JSON" | grep -q '"received":0' && ! printf '%s' "$WAN_BASELINE_JSON" | grep -q '"sent":0'; then
    WAN_ICMP_UNREACHABLE=1
fi

# MTU Probe (1400 vs 1472 DF to gateway)
MTU_1400_LOSS="null"
MTU_1472_LOSS="null"
MTU_ISSUE="false"

run_mtu_ping_loss() {
    local target="$1"
    local size="$2"
    local df_flag="$3"
    local count=4
    local raw=""
    if [[ "$PLATFORM" == "macos" ]]; then
        if [[ "$df_flag" -eq 1 ]]; then
            raw="$(ping -n -c "$count" -i 0.2 -W 1000 -D -s "$size" "$target" 2>/dev/null || true)"
        else
            raw="$(ping -n -c "$count" -i 0.2 -W 1000 -s "$size" "$target" 2>/dev/null || true)"
        fi
    else
        if [[ "$df_flag" -eq 1 ]]; then
            raw="$(ping -n -c "$count" -i 0.2 -W 1 -w 8 -M do -s "$size" "$target" 2>/dev/null || true)"
        else
            raw="$(ping -n -c "$count" -i 0.2 -W 1 -w 8 -s "$size" "$target" 2>/dev/null || true)"
        fi
    fi
    local rec
    rec="$(printf '%s\n' "$raw" | sed -nE 's/.*time=([0-9]+(\.[0-9]+)?).*/\1/p' | wc -l | tr -d ' ')"
    awk -v s="$count" -v r="$rec" 'BEGIN { l=((s-r)/s)*100.0; if (l<0) l=0.0; printf "%.2f", l }'
}

if [[ -n "$GATEWAY_IP" ]]; then
    MTU_1400_LOSS="$(run_mtu_ping_loss "$GATEWAY_IP" 1400 0)"
    MTU_1472_LOSS="$(run_mtu_ping_loss "$GATEWAY_IP" 1472 1)"
    MTU_ISSUE="$(awk -v l1="$MTU_1400_LOSS" -v l2="$MTU_1472_LOSS" 'BEGIN {
        if ((l2 + 0) > 20.0 || (l1 + 0) > 20.0) print "true"; else print "false"
    }')"
fi

# ============================================================================
# Phase 3/6: Uncached DNS Benchmark (Random Nonce Subdomain)
# ============================================================================

DNS_MD_ROWS_FILE="$TMP_DIR/dns_md_rows.tsv"
: > "$DNS_MD_ROWS_FILE"

measure_dns_resolver_json() {
    local name="$1"
    local server="$2"
    local max_queries="${3:-3}"
    local masked_server
    masked_server="$(protect_ip "$server")"

    if ! command -v dig >/dev/null 2>&1; then
        printf '%s\t%s\tN/A\tN/A\tN/A\t%d\n' "$name" "$masked_server" "$max_queries" >> "$DNS_MD_ROWS_FILE"
        printf '{"name":"%s","ip":"%s","avg_ms":null,"min_ms":null,"max_ms":null,"failures":%d}' \
            "$(json_escape "$name")" "$(json_escape "$masked_server")" "$max_queries"
        return
    fi

    local times_file="$TMP_DIR/dns_times.txt"
    : > "$times_file"
    local q=0
    local ok_count=0
    local fail_count=0
    local consecutive_errors=0
    local ts_nonce
    ts_nonce="$(date +%s)"

    while (( q < max_queries )); do
        q=$((q + 1))
        local rand_domain="wfa-${ts_nonce}-${RANDOM}-${q}.${DNS_BASE_DOMAIN}"
        local qt
        qt="$(dig +time=2 +tries=1 +stats "@$server" "$rand_domain" A 2>/dev/null | awk '/Query time:/{print $4; exit}' || true)"
        if [[ "$qt" =~ ^[0-9]+$ ]]; then
            printf '%s\n' "$qt" >> "$times_file"
            ok_count=$((ok_count + 1))
            consecutive_errors=0
        else
            fail_count=$((fail_count + 1))
            consecutive_errors=$((consecutive_errors + 1))
            if (( ok_count == 0 && consecutive_errors >= 2 )); then
                fail_count=$((max_queries - ok_count))
                break
            fi
        fi
        if (( q < max_queries )); then
            sleep 0.1
        fi
    done

    local stats_line
    stats_line="$(awk -v fails="$fail_count" '
    BEGIN { n = 0; sum = 0; min = 1e9; max = 0 }
    /^[0-9]+$/ {
        v = $1 + 0; sum += v; n++
        if (v < min) min = v
        if (v > max) max = v
    }
    END {
        if (n == 0) {
            printf "null\tnull\tnull\t%d", fails
        } else {
            printf "%.2f\t%.2f\t%.2f\t%d", sum/n, min, max, fails
        }
    }' "$times_file")"

    local d_avg d_min d_max d_fail
    d_avg="$(printf '%s' "$stats_line" | cut -f1)"
    d_min="$(printf '%s' "$stats_line" | cut -f2)"
    d_max="$(printf '%s' "$stats_line" | cut -f3)"
    d_fail="$(printf '%s' "$stats_line" | cut -f4)"

    printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$name" "$masked_server" "$(fmt_num_or_na "$d_avg" " ms")" \
        "$(fmt_num_or_na "$d_min" " ms")" "$(fmt_num_or_na "$d_max" " ms")" "$d_fail" >> "$DNS_MD_ROWS_FILE"

    printf '{"name":"%s","ip":"%s","avg_ms":%s,"min_ms":%s,"max_ms":%s,"failures":%s}' \
        "$(json_escape "$name")" "$(json_escape "$masked_server")" "$d_avg" "$d_min" "$d_max" "$d_fail"
}

log_progress "Phase 3/6: Measuring uncached DNS latency (random nonce subdomains)..."
DNS_QUERIES_PER_SERVER=3
[[ "$WAN_ICMP_UNREACHABLE" -eq 1 ]] && DNS_QUERIES_PER_SERVER=1

DNS_RESULTS_ARR=()
PRIMARY_DNS=""
if [[ ${#DNS_SERVERS[@]} -gt 0 ]]; then
    PRIMARY_DNS="${DNS_SERVERS[0]}"
    if [[ -n "$GATEWAY_IP" && "$PRIMARY_DNS" == "$GATEWAY_IP" ]]; then
        DNS_RESULTS_ARR+=("$(measure_dns_resolver_json "System/Gateway" "$PRIMARY_DNS" "$DNS_QUERIES_PER_SERVER")")
    else
        DNS_RESULTS_ARR+=("$(measure_dns_resolver_json "System DNS" "$PRIMARY_DNS" "$DNS_QUERIES_PER_SERVER")")
    fi
fi
if [[ -n "$GATEWAY_IP" && "$GATEWAY_IP" != "$PRIMARY_DNS" ]]; then
    DNS_RESULTS_ARR+=("$(measure_dns_resolver_json "Gateway" "$GATEWAY_IP" "$DNS_QUERIES_PER_SERVER")")
fi
DNS_RESULTS_ARR+=("$(measure_dns_resolver_json "Cloudflare" "1.1.1.1" "$DNS_QUERIES_PER_SERVER")")
DNS_RESULTS_ARR+=("$(measure_dns_resolver_json "Google" "8.8.8.8" "$DNS_QUERIES_PER_SERVER")")

DNS_RESULTS_JSON="[$(IFS=,; printf '%s' "${DNS_RESULTS_ARR[*]}")]"
ANY_DNS_OK=0
if printf '%s' "$DNS_RESULTS_JSON" | grep -qE '"avg_ms":[0-9]'; then
    ANY_DNS_OK=1
fi

# ============================================================================
# Phase 4-5/6: Duration-Bounded Load Test & Bufferbloat (DL -> 2s Drain -> UL)
# ============================================================================

calc_delta_json() {
    local loaded="$1"
    local idle="$2"
    if [[ -n "$loaded" && -n "$idle" && "$loaded" != "null" && "$idle" != "null" ]]; then
        awk -v a="$loaded" -v b="$idle" 'BEGIN { printf "%.2f", a - b }'
    else
        printf 'null'
    fi
}

run_bg_ping() {
    local target="$1"
    local out_file="$2"
    : > "$out_file"
    if [[ -z "$target" ]]; then
        echo ""
        return
    fi
    ping -n -i 0.2 "$target" > "$out_file" 2>/dev/null &
    echo $!
}

stop_bg_ping_stats() {
    local pid="$1"
    local raw_file="$2"
    if [[ -n "$pid" ]]; then
        kill -INT "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    local samples_file="$TMP_DIR/bg_samples.txt"
    sed -nE 's/.*time=([0-9]+(\.[0-9]+)?).*/\1/p' "$raw_file" > "$samples_file" 2>/dev/null || true
    local sent
    sent="$(grep -cE 'icmp_seq=|seq=' "$raw_file" 2>/dev/null || true)"
    local rec
    rec="$(wc -l < "$samples_file" | tr -d ' ')"
    (( sent < rec )) && sent="$rec"
    compute_ping_stats_json "$samples_file" "$sent" "__NO_TARGET__" 0
}

EMPTY_PING_STATS='{"sent":0,"received":0,"loss_pct":null,"min_ms":null,"avg_ms":null,"p95_ms":null,"max_ms":null,"jitter_ms":null}'

LOAD_SKIPPED="true"
LOAD_SKIP_REASON=""
DL_TOOL="curl"
DL_BYTES=0; DL_SEC="0"; DL_MBPS="null"; DL_ERROR=""
DL_GW_STATS="$EMPTY_PING_STATS"; DL_WAN_STATS="$EMPTY_PING_STATS"
DL_GW_BLOAT_AVG="null"; DL_GW_BLOAT_P95="null"
DL_WAN_BLOAT_AVG="null"; DL_WAN_BLOAT_P95="null"

UL_TOOL="curl"
UL_SKIPPED_DL_FAIL="false"
UL_BYTES=0; UL_SEC="0"; UL_MBPS="null"; UL_ERROR=""
UL_GW_STATS="$EMPTY_PING_STATS"; UL_WAN_STATS="$EMPTY_PING_STATS"
UL_GW_BLOAT_AVG="null"; UL_GW_BLOAT_P95="null"
UL_WAN_BLOAT_AVG="null"; UL_WAN_BLOAT_P95="null"

if [[ "$SKIP_LOAD" -eq 1 ]]; then
    LOAD_SKIP_REASON="Skipped (--skip-load)"
    log_progress "Phase 4-5/6: Skipping load test (--skip-load)."
elif [[ "$WAN_ICMP_UNREACHABLE" -eq 1 && "$ANY_DNS_OK" -eq 0 ]]; then
    LOAD_SKIP_REASON="WAN unreachable during baseline (100% ICMP loss to ${WAN_TARGET} and 0 DNS responses)"
    log_progress "Phase 4-5/6: Skipping load test ($LOAD_SKIP_REASON)."
elif ! command -v curl >/dev/null 2>&1; then
    LOAD_SKIP_REASON="curl not installed"
    log_progress "Phase 4-5/6: Skipping load test (curl not installed)."
else
    LOAD_SKIPPED="false"
    BASE_GW_AVG="$(extract_json_field "$GW_BASELINE_JSON" "avg_ms")"
    BASE_GW_P95="$(extract_json_field "$GW_BASELINE_JSON" "p95_ms")"
    BASE_WAN_AVG="$(extract_json_field "$WAN_BASELINE_JSON" "avg_ms")"
    BASE_WAN_P95="$(extract_json_field "$WAN_BASELINE_JSON" "p95_ms")"

    # ---- Phase 4: Duration-Bounded Download ----
    log_progress "Phase 4/6: Running Download load test (${LOAD_DURATION}s target) & bufferbloat probe..."
    DL_GW_RAW="$TMP_DIR/dl_gw.txt"
    DL_WAN_RAW="$TMP_DIR/dl_wan.txt"
    PID_GW="$(run_bg_ping "$GATEWAY_IP" "$DL_GW_RAW")"
    PID_WAN="$(run_bg_ping "$WAN_TARGET" "$DL_WAN_RAW")"

    dl_start_epoch="$(date +%s)"
    dl_total_bytes=0
    dl_total_sec="0"
    dl_err_file="$TMP_DIR/curl_dl_err.txt"
    dl_iter=0

    while true; do
        dl_iter=$((dl_iter + 1))
        now_epoch="$(date +%s)"
        elapsed=$((now_epoch - dl_start_epoch))
        if (( dl_iter > 1 && elapsed >= LOAD_DURATION )); then
            break
        fi
        rem=$((LOAD_DURATION - elapsed))
        (( rem < 4 )) && rem=4
        max_t=$((rem + 6))

        : > "$dl_err_file"
        set +e
        curl_out="$(curl -sS -L -o /dev/null -A "$UA" -H "Referer: $REFERER" \
            --connect-timeout 8 --speed-time 8 --speed-limit 1024 --max-time "$max_t" \
            -w '%{size_download}|%{time_total}|%{http_code}' "$DOWNLOAD_URL" 2>"$dl_err_file")"
        curl_rc=$?
        set -e

        c_bytes="$(printf '%s' "$curl_out" | cut -d'|' -f1)"
        c_sec="$(printf '%s' "$curl_out" | cut -d'|' -f2)"
        c_http="$(printf '%s' "$curl_out" | cut -d'|' -f3)"

        if [[ "$c_bytes" =~ ^[0-9]+$ ]] && (( c_bytes > 0 )); then
            dl_total_bytes=$((dl_total_bytes + c_bytes))
            if [[ "$c_sec" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
                dl_total_sec="$(awk -v a="$dl_total_sec" -v b="$c_sec" 'BEGIN { printf "%.3f", a + b }')"
            fi
        fi

        # Exit code 28 (operation timed out at max-time) is normal when capping duration if bytes > 0
        if [[ "$curl_rc" -ne 0 && "$curl_rc" -ne 28 ]]; then
            err_msg="$(tr '\n\r\t' '   ' < "$dl_err_file" | tr -s ' ' | cut -c1-200)"
            [[ -z "$err_msg" ]] && err_msg="curl exited with code ${curl_rc} (HTTP ${c_http:-000})"
            DL_ERROR="$err_msg"
            break
        fi
        if [[ "$c_http" =~ ^[0-9]+$ ]] && (( c_http >= 400 )); then
            DL_ERROR="HTTP ${c_http} from download endpoint"
            break
        fi
        if [[ "$dl_total_bytes" -eq 0 ]]; then
            err_msg="$(tr '\n\r\t' '   ' < "$dl_err_file" | tr -s ' ' | cut -c1-200)"
            DL_ERROR="${err_msg:-Download transferred 0 bytes (HTTP ${c_http:-000})}"
            break
        fi
        now_epoch="$(date +%s)"
        (( now_epoch - dl_start_epoch >= LOAD_DURATION )) && break
    done

    DL_BYTES="$dl_total_bytes"
    DL_SEC="$dl_total_sec"
    if (( DL_BYTES > 0 )); then
        DL_MBPS="$(awk -v b="$DL_BYTES" -v s="$DL_SEC" 'BEGIN { if (s > 0) printf "%.2f", (b * 8.0 / s) / 1000000.0; else print "null" }')"
        # Clear transient error if substantial throughput succeeded
        [[ "$DL_MBPS" != "null" ]] && DL_ERROR=""
    fi

    DL_GW_STATS="$(stop_bg_ping_stats "$PID_GW" "$DL_GW_RAW")"
    DL_WAN_STATS="$(stop_bg_ping_stats "$PID_WAN" "$DL_WAN_RAW")"
    DL_GW_BLOAT_AVG="$(calc_delta_json "$(extract_json_field "$DL_GW_STATS" "avg_ms")" "$BASE_GW_AVG")"
    DL_GW_BLOAT_P95="$(calc_delta_json "$(extract_json_field "$DL_GW_STATS" "p95_ms")" "$BASE_GW_P95")"
    DL_WAN_BLOAT_AVG="$(calc_delta_json "$(extract_json_field "$DL_WAN_STATS" "avg_ms")" "$BASE_WAN_AVG")"
    DL_WAN_BLOAT_P95="$(calc_delta_json "$(extract_json_field "$DL_WAN_STATS" "p95_ms")" "$BASE_WAN_P95")"

    # ---- Phase 5: Duration-Bounded Upload ----
    if [[ "$DL_MBPS" == "null" || "$DL_BYTES" -eq 0 ]]; then
        log_progress "Phase 5/6: Skipping Upload test because Download failed."
        UL_SKIPPED_DL_FAIL="true"
        UL_ERROR="Skipped due to download failure"
    else
        # 2-second drain pause between Download and Upload phases
        sleep 2

        log_progress "Phase 5/6: Running Upload load test (${LOAD_DURATION}s target) & bufferbloat probe..."
        UL_GW_RAW="$TMP_DIR/ul_gw.txt"
        UL_WAN_RAW="$TMP_DIR/ul_wan.txt"
        PID_GW="$(run_bg_ping "$GATEWAY_IP" "$UL_GW_RAW")"
        PID_WAN="$(run_bg_ping "$WAN_TARGET" "$UL_WAN_RAW")"

        ul_start_epoch="$(date +%s)"
        ul_total_bytes=0
        ul_total_sec="0"
        ul_err_file="$TMP_DIR/curl_ul_err.txt"
        ul_iter=0

        while true; do
            ul_iter=$((ul_iter + 1))
            now_epoch="$(date +%s)"
            elapsed=$((now_epoch - ul_start_epoch))
            if (( ul_iter > 1 && elapsed >= LOAD_DURATION )); then
                break
            fi
            rem=$((LOAD_DURATION - elapsed))
            (( rem < 4 )) && rem=4
            max_t=$((rem + 6))

            : > "$ul_err_file"
            set +e
            curl_out="$(dd if=/dev/zero bs=1048576 count=10 2>/dev/null | curl -sS -X POST -o /dev/null \
                -A "$UA" -H "Referer: $REFERER" -H "Content-Type: application/octet-stream" \
                -H "Expect:" -H "Transfer-Encoding: chunked" \
                --data-binary @- --connect-timeout 8 --speed-time 8 --speed-limit 1024 --max-time "$max_t" \
                -w '%{size_upload}|%{time_total}|%{http_code}' "$UPLOAD_URL" 2>"$ul_err_file")"
            curl_rc=$?
            set -e

            c_bytes="$(printf '%s' "$curl_out" | cut -d'|' -f1)"
            c_sec="$(printf '%s' "$curl_out" | cut -d'|' -f2)"
            c_http="$(printf '%s' "$curl_out" | cut -d'|' -f3)"

            if [[ "$c_bytes" =~ ^[0-9]+$ ]] && (( c_bytes > 0 )); then
                ul_total_bytes=$((ul_total_bytes + c_bytes))
                if [[ "$c_sec" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
                    ul_total_sec="$(awk -v a="$ul_total_sec" -v b="$c_sec" 'BEGIN { printf "%.3f", a + b }')"
                fi
            fi

            if [[ "$curl_rc" -ne 0 && "$curl_rc" -ne 28 ]]; then
                err_msg="$(tr '\n\r\t' '   ' < "$ul_err_file" | tr -s ' ' | cut -c1-200)"
                [[ -z "$err_msg" ]] && err_msg="curl exited with code ${curl_rc} (HTTP ${c_http:-000})"
                UL_ERROR="$err_msg"
                break
            fi
            if [[ "$c_http" =~ ^[0-9]+$ ]] && (( c_http >= 400 )); then
                UL_ERROR="HTTP ${c_http} from upload endpoint"
                break
            fi
            if [[ "$ul_total_bytes" -eq 0 ]]; then
                err_msg="$(tr '\n\r\t' '   ' < "$ul_err_file" | tr -s ' ' | cut -c1-200)"
                UL_ERROR="${err_msg:-Upload transferred 0 bytes (HTTP ${c_http:-000})}"
                break
            fi
            now_epoch="$(date +%s)"
            (( now_epoch - ul_start_epoch >= LOAD_DURATION )) && break
        done

        UL_BYTES="$ul_total_bytes"
        UL_SEC="$ul_total_sec"
        if (( UL_BYTES > 0 )); then
            UL_MBPS="$(awk -v b="$UL_BYTES" -v s="$UL_SEC" 'BEGIN { if (s > 0) printf "%.2f", (b * 8.0 / s) / 1000000.0; else print "null" }')"
            [[ "$UL_MBPS" != "null" ]] && UL_ERROR=""
        fi

        UL_GW_STATS="$(stop_bg_ping_stats "$PID_GW" "$UL_GW_RAW")"
        UL_WAN_STATS="$(stop_bg_ping_stats "$PID_WAN" "$UL_WAN_RAW")"
        UL_GW_BLOAT_AVG="$(calc_delta_json "$(extract_json_field "$UL_GW_STATS" "avg_ms")" "$BASE_GW_AVG")"
        UL_GW_BLOAT_P95="$(calc_delta_json "$(extract_json_field "$UL_GW_STATS" "p95_ms")" "$BASE_GW_P95")"
        UL_WAN_BLOAT_AVG="$(calc_delta_json "$(extract_json_field "$UL_WAN_STATS" "avg_ms")" "$BASE_WAN_AVG")"
        UL_WAN_BLOAT_P95="$(calc_delta_json "$(extract_json_field "$UL_WAN_STATS" "p95_ms")" "$BASE_WAN_P95")"
    fi
fi

if [[ "$LOAD_SKIPPED" == "true" ]]; then
    LOAD_TEST_JSON="$(cat <<EOF
{
    "skipped": true,
    "target_duration_sec": $LOAD_DURATION,
    "download": null,
    "upload": null
  }
EOF
)"
else
    LOAD_TEST_JSON="$(cat <<EOF
{
    "skipped": false,
    "target_duration_sec": $LOAD_DURATION,
    "download": {
      "tool": "$(json_escape "$DL_TOOL")",
      "bytes": $(json_num_or_null "$DL_BYTES"),
      "duration_sec": $(json_num_or_null "$DL_SEC"),
      "throughput_mbps": $(json_num_or_null "$DL_MBPS"),
      "error": $(json_str_or_null "$DL_ERROR"),
      "gateway_ping": $DL_GW_STATS,
      "wan_ping": $DL_WAN_STATS,
      "gateway_bloat_avg_ms": $(json_num_or_null "$DL_GW_BLOAT_AVG"),
      "gateway_bloat_p95_ms": $(json_num_or_null "$DL_GW_BLOAT_P95"),
      "wan_bloat_avg_ms": $(json_num_or_null "$DL_WAN_BLOAT_AVG"),
      "wan_bloat_p95_ms": $(json_num_or_null "$DL_WAN_BLOAT_P95")
    },
    "upload": {
      "tool": "$(json_escape "$UL_TOOL")",
      "skipped_due_to_download_failure": $UL_SKIPPED_DL_FAIL,
      "bytes": $(json_num_or_null "$UL_BYTES"),
      "duration_sec": $(json_num_or_null "$UL_SEC"),
      "throughput_mbps": $(json_num_or_null "$UL_MBPS"),
      "error": $(json_str_or_null "$UL_ERROR"),
      "gateway_ping": $UL_GW_STATS,
      "wan_ping": $UL_WAN_STATS,
      "gateway_bloat_avg_ms": $(json_num_or_null "$UL_GW_BLOAT_AVG"),
      "gateway_bloat_p95_ms": $(json_num_or_null "$UL_GW_BLOAT_P95"),
      "wan_bloat_avg_ms": $(json_num_or_null "$UL_WAN_BLOAT_AVG"),
      "wan_bloat_p95_ms": $(json_num_or_null "$UL_WAN_BLOAT_P95")
    }
  }
EOF
)"
fi

log_progress "Phase 6/6: Rendering report..."

# ============================================================================
# Assemble Canonical Schema v2.0.0 JSON
# ============================================================================

ANON_BOOL="$( [[ "$ANONYMIZE" -eq 1 ]] && echo true || echo false )"

REPORT_JSON="$(cat <<EOF
{
  "schema_version": "$SCHEMA_VERSION",
  "generated_at_utc": "$TIMESTAMP_UTC",
  "anonymized": $ANON_BOOL,
  "platform": {
    "os": "$PLATFORM_OS",
    "os_version": $(json_str_or_null "$OS_VER"),
    "hostname": $(json_str_or_null "$REPORT_HOSTNAME"),
    "script_version": "$SCRIPT_VERSION"
  },
  "egress_routing": {
    "active_interface": $(json_str_or_null "$EGRESS_IFACE"),
    "interface_type": "$EGRESS_TYPE",
    "local_ip": $(json_str_or_null "$MASKED_LOCAL_IP"),
    "gateway_ip": $(json_str_or_null "$MASKED_GW"),
    "link_speed_mbps": $(json_num_or_null "$EGRESS_LINK_SPEED"),
    "matches_wifi_adapter": $EGRESS_MATCHES_WIFI,
    "warning": $(json_str_or_null "$EGRESS_WARNING")
  },
  "wifi_link": {
    "interface_name": $(json_str_or_null "$WIFI_IFACE"),
    "description": $(json_str_or_null "$WIFI_DESC"),
    "state": "$WIFI_STATE",
    "ssid": $(json_str_or_null "$MASKED_SSID"),
    "bssid": $(json_str_or_null "$MASKED_BSSID"),
    "band": "$WIFI_BAND",
    "channel": $(json_num_or_null "$WIFI_CHANNEL"),
    "channel_width_mhz": $(json_num_or_null "$WIFI_CHAN_WIDTH"),
    "is_dfs": $WIFI_IS_DFS,
    "radio_type": $(json_str_or_null "$WIFI_RADIO"),
    "authentication": $(json_str_or_null "$WIFI_AUTH"),
    "cipher": $(json_str_or_null "$WIFI_CIPHER"),
    "cipher_warning": $(json_str_or_null "$WIFI_CIPHER_WARN"),
    "signal_percent": $(json_num_or_null "$WIFI_SIGNAL"),
    "rssi_dbm": $(json_num_or_null "$WIFI_RSSI"),
    "receive_rate_mbps": $(json_num_or_null "$WIFI_RX_RATE"),
    "transmit_rate_mbps": $(json_num_or_null "$WIFI_TX_RATE"),
    "interface_errors": {
      "rx_errors": $(json_num_or_null "$ERR_RX"),
      "tx_errors": $(json_num_or_null "$ERR_TX"),
      "rx_discards": $(json_num_or_null "$ERR_RX_DISC"),
      "tx_discards": $(json_num_or_null "$ERR_TX_DISC")
    },
    "background_traffic_delta": {
      "sample_sec": $BG_SAMPLE_SEC,
      "rx_kbps": $(json_num_or_null "$BG_RX_KBPS"),
      "tx_kbps": $(json_num_or_null "$BG_TX_KBPS")
    }
  },
  "rf_scan": {
    "active_scan_triggered": $RF_ACTIVE_SCAN,
    "total_bssids": $RF_TOTAL,
    "competitor_bssids": $RF_COMPETITORS,
    "networks_truncated": $RF_TRUNCATED,
    "low_scan_warning": $(json_str_or_null "$RF_LOW_SCAN_WARN"),
    "band_2_4ghz": {
      "ch1": $RF_24_CH1,
      "ch6": $RF_24_CH6,
      "ch11": $RF_24_CH11,
      "other": $RF_24_OTHER,
      "total": $RF_24_TOTAL
    },
    "band_5ghz": {
      "non_dfs_36_48": $RF_5_NONDFS,
      "dfs_52_144": $RF_5_DFS,
      "upper_149_plus": $RF_5_UPPER,
      "total": $RF_5_TOTAL
    },
    "band_6ghz": {
      "total": $RF_6_TOTAL
    },
    "obss_5ghz_80mhz": {
      "own_block": $(json_str_or_null "$OBSS_OWN_BLOCK"),
      "blocks": {
        "36-48": { "bssid_count": $B36_CNT, "max_signal_percent": $(json_num_or_null "$B36_MAX_SIG"), "max_channel_utilization_pct": null },
        "52-64": { "bssid_count": $B52_CNT, "max_signal_percent": $(json_num_or_null "$B52_MAX_SIG"), "max_channel_utilization_pct": null },
        "100-112": { "bssid_count": $B100_CNT, "max_signal_percent": $(json_num_or_null "$B100_MAX_SIG"), "max_channel_utilization_pct": null },
        "116-128": { "bssid_count": $B116_CNT, "max_signal_percent": $(json_num_or_null "$B116_MAX_SIG"), "max_channel_utilization_pct": null },
        "132-144": { "bssid_count": $B132_CNT, "max_signal_percent": $(json_num_or_null "$B132_MAX_SIG"), "max_channel_utilization_pct": null },
        "149-165": { "bssid_count": $B149_CNT, "max_signal_percent": $(json_num_or_null "$B149_MAX_SIG"), "max_channel_utilization_pct": null }
      },
      "stronger_or_equal_competitors_in_own_block": $OBSS_STRONGER_JSON,
      "recommended_cleanest_block": $(json_str_or_null "$OBSS_CLEANEST"),
      "obss_warning": $(json_str_or_null "$OBSS_WARNING")
    },
    "networks": $RF_NETS_JSON
  },
  "adapter_hardware": {
    "bus_type": "$HW_BUS_TYPE",
    "driver_version": $(json_str_or_null "$HW_DRIVER_VER"),
    "driver_date": $(json_str_or_null "$HW_DRIVER_DATE"),
    "driver_provider": $(json_str_or_null "$HW_DRIVER_PROV"),
    "driver_installed_at": $(json_str_or_null "$HW_DRIVER_INST"),
    "hardware_id": $(json_str_or_null "$HW_ID"),
    "power_management": {
      "wireless_power_saving_ac": "$PM_WIFI_AC",
      "wireless_power_saving_dc": "$PM_WIFI_DC",
      "pcie_aspm_ac": "$PM_PCIE_ASPM",
      "usb_selective_suspend_ac": "$PM_USB_SUSP_AC",
      "usb_selective_suspend_dc": "$PM_USB_SUSP_DC",
      "pnp_capabilities": null,
      "fast_startup_enabled": null,
      "registry_power_keys": { "LpsEn": null, "IpsEn": null, "LpsWowEn": null, "L1Support": null }
    },
    "advanced_properties": {},
    "offloads": {
      "rsc_ipv4": null,
      "rsc_ipv6": null,
      "lso_v2_ipv4": $(json_bool_or_null "$OFFLOAD_LSO_V4")
    },
    "combo_bluetooth": {
      "present": $BT_PRESENT,
      "name": $(json_str_or_null "$BT_NAME"),
      "driver_version": null,
      "driver_date": null
    },
    "usb_details": {
      "applicable": $USB_APPLICABLE,
      "bus_speed": $(json_str_or_null "$USB_BUS_SPEED"),
      "is_usb3_capable_hub": $(json_bool_or_null "$USB_IS_USB3_HUB"),
      "bottleneck_detected": $USB_BOTTLENECK
    }
  },
  "system_and_filters": {
    "ndis_third_party_filters": [],
    "vpn_and_tunnel": {
      "active_vpn_detected": $VPN_DETECTED,
      "active_interfaces": $VPN_IFACES_JSON,
      "running_vpn_or_qos_services": $VPN_SERVICES_JSON
    },
    "wlan_events": {
      "window_recent_hours": 24,
      "window_baseline_days": 14,
      "counts_24h": { "8002": 0, "8003": 0, "11004": 0, "11006": 0, "system_driver_resets": 0 },
      "counts_14d_baseline": { "8002": 0, "8003": 0, "11004": 0, "11006": 0, "system_driver_resets": 0 },
      "rssi_255_crash_detected": false,
      "handshake_timeout_0x48005_detected": false,
      "recent_samples": []
    }
  },
  "baseline_latency": {
    "ping_count": $PING_COUNT,
    "gateway": $GW_BASELINE_JSON,
    "wan": $WAN_BASELINE_JSON
  },
  "mtu_probe": {
    "target": $(json_str_or_null "$MASKED_GW"),
    "payload_1400_loss_pct": $(json_num_or_null "$MTU_1400_LOSS"),
    "payload_1472_df_loss_pct": $(json_num_or_null "$MTU_1472_LOSS"),
    "fragmentation_or_phy_issue": $MTU_ISSUE
  },
  "dns_benchmark": {
    "uncached_random_subdomain": true,
    "resolvers": $DNS_RESULTS_JSON
  },
  "load_test": $LOAD_TEST_JSON
}
EOF
)"

# ============================================================================
# Markdown Table Helpers (Zero Raw JSON Dumps)
# ============================================================================

render_ping_row() {
    local label="$1"
    local target="$2"
    local pjson="$3"
    local p_sent p_rec p_loss p_min p_avg p_p95 p_max p_jit
    p_sent="$(extract_json_field "$pjson" "sent")"
    p_rec="$(extract_json_field "$pjson" "received")"
    p_loss="$(extract_json_field "$pjson" "loss_pct")"
    p_min="$(extract_json_field "$pjson" "min_ms")"
    p_avg="$(extract_json_field "$pjson" "avg_ms")"
    p_p95="$(extract_json_field "$pjson" "p95_ms")"
    p_max="$(extract_json_field "$pjson" "max_ms")"
    p_jit="$(extract_json_field "$pjson" "jitter_ms")"
    printf '| %s | `%s` | %s/%s | %s | %s | %s | %s | %s | %s |\n' \
        "$label" "${target:-N/A}" "${p_rec:-0}" "${p_sent:-0}" \
        "$(fmt_num_or_na "$p_loss" "%")" \
        "$(fmt_num_or_na "$p_min" " ms")" \
        "$(fmt_num_or_na "$p_avg" " ms")" \
        "$(fmt_num_or_na "$p_p95" " ms")" \
        "$(fmt_num_or_na "$p_max" " ms")" \
        "$(fmt_num_or_na "$p_jit" " ms")"
}

emit_report() {
if [[ "$FORMAT" == "json" ]]; then
    printf '%s\n' "$REPORT_JSON"
else
    cat <<EOF
# Wi-Fi & Network Audit Report ($PLATFORM_OS)

- **Schema / Script Version:** $SCHEMA_VERSION / $SCRIPT_VERSION
- **Generated (UTC):** $TIMESTAMP_UTC
- **OS:** ${OS_VER:-$PLATFORM_OS}
- **Hostname:** $REPORT_HOSTNAME
- **Anonymized:** $ANON_BOOL

## 1. Egress Routing & Active Wi-Fi Link

| Metric | Value |
| :--- | :--- |
| Active Egress Interface | ${EGRESS_IFACE:-N/A} (${EGRESS_TYPE}) |
| Local IP / Gateway | \`${MASKED_LOCAL_IP:-N/A}\` / \`${MASKED_GW:-N/A}\` |
| Egress Matches Wi-Fi Adapter | $EGRESS_MATCHES_WIFI |
| Wi-Fi Interface / Adapter | ${WIFI_IFACE:-N/A} — ${WIFI_DESC:-N/A} |
| State | $WIFI_STATE |
| SSID / BSSID | ${MASKED_SSID:-N/A} / \`${MASKED_BSSID:-N/A}\` |
| Band / Channel / Width | ${WIFI_BAND} / Ch ${WIFI_CHANNEL:-N/A} / $(fmt_num_or_na "$WIFI_CHAN_WIDTH" " MHz") (DFS: ${WIFI_IS_DFS}) |
| Radio / Auth / Cipher | ${WIFI_RADIO:-N/A} / ${WIFI_AUTH:-N/A} / ${WIFI_CIPHER:-N/A} |
| Signal / RSSI | $(fmt_num_or_na "$WIFI_SIGNAL" "%") / $(fmt_num_or_na "$WIFI_RSSI" " dBm") |
| Link Rate (RX / TX) | $(fmt_num_or_na "$WIFI_RX_RATE" " Mbps") / $(fmt_num_or_na "$WIFI_TX_RATE" " Mbps") |
| Interface Errors (RX / TX / Discards) | ${ERR_RX} / ${ERR_TX} / ${ERR_RX_DISC} rx, ${ERR_TX_DISC} tx |
| Background Traffic (${BG_SAMPLE_SEC}s sample) | RX $(fmt_num_or_na "$BG_RX_KBPS" " kbps") / TX $(fmt_num_or_na "$BG_TX_KBPS" " kbps") |
EOF
    if [[ -n "$EGRESS_WARNING" ]]; then
        printf '\n> **Warning (Egress):** %s\n' "$EGRESS_WARNING"
    fi
    if [[ -n "$WIFI_CIPHER_WARN" ]]; then
        printf '\n> **Warning (Cipher):** %s\n' "$WIFI_CIPHER_WARN"
    fi

    cat <<EOF

## 2. RF Spectrum, OBSS (5 GHz 80 MHz) & Neighbor Congestion

- **Active Scan Triggered:** $RF_ACTIVE_SCAN
- **Total BSSIDs / Competitors:** $RF_TOTAL / $RF_COMPETITORS (Truncated: $RF_TRUNCATED)
- **2.4 GHz competing APs:** Ch1=$RF_24_CH1, Ch6=$RF_24_CH6, Ch11=$RF_24_CH11, Other=$RF_24_OTHER (Total: $RF_24_TOTAL)
- **5 GHz competing APs:** Non-DFS 36-48=$RF_5_NONDFS, DFS 52-144=$RF_5_DFS, Upper 149+=$RF_5_UPPER (Total: $RF_5_TOTAL)
- **6 GHz competing APs:** Total=$RF_6_TOTAL
- **5 GHz 80 MHz Own Block / Cleanest Block:** ${OBSS_OWN_BLOCK:-N/A} / ${OBSS_CLEANEST:-N/A}

| 5 GHz 80 MHz Block | Competing BSSIDs | Max Signal |
| :--- | :---: | :---: |
| 36-48 (Non-DFS) | $B36_CNT | $(fmt_num_or_na "$B36_MAX_SIG" "%") |
| 52-64 (DFS) | $B52_CNT | $(fmt_num_or_na "$B52_MAX_SIG" "%") |
| 100-112 (DFS) | $B100_CNT | $(fmt_num_or_na "$B100_MAX_SIG" "%") |
| 116-128 (DFS) | $B116_CNT | $(fmt_num_or_na "$B116_MAX_SIG" "%") |
| 132-144 (DFS) | $B132_CNT | $(fmt_num_or_na "$B132_MAX_SIG" "%") |
| 149-165 (Upper) | $B149_CNT | $(fmt_num_or_na "$B149_MAX_SIG" "%") |
EOF
    if [[ -n "$RF_LOW_SCAN_WARN" ]]; then
        printf '\n> **Warning (Low Scan):** %s\n' "$RF_LOW_SCAN_WARN"
    fi
    if [[ -n "$OBSS_WARNING" ]]; then
        printf '\n> **Warning (OBSS):** %s\n' "$OBSS_WARNING"
    fi

    cat <<EOF

## 3. Adapter Hardware & USB Audit

| Metric | Value |
| :--- | :--- |
| Bus Type | $HW_BUS_TYPE |
| Driver / Version | ${HW_DRIVER_PROV:-N/A} / ${HW_DRIVER_VER:-N/A} |
| Hardware ID | \`${HW_ID:-N/A}\` |
| Wi-Fi Power Save / PCIe ASPM | $PM_WIFI_AC / $PM_PCIE_ASPM |
| LSO v2 IPv4 Offload | $OFFLOAD_LSO_V4 |
| Combo Bluetooth | $BT_PRESENT (${BT_NAME:-N/A}) |
| USB Applicable / Bus Speed | $USB_APPLICABLE / $USB_BUS_SPEED |
| USB 3.0 Hub / USB 2.0 Bottleneck | $USB_IS_USB3_HUB / $USB_BOTTLENECK |

## 4. VPN / Tunnels, Idle Baseline Latency & MTU Probe

- **Active VPN / Tunnel Detected:** $VPN_DETECTED

| Target | Host | Recv/Sent | Loss % | Min | Avg | p95 | Max | Jitter |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
EOF
    render_ping_row "Gateway (Idle)" "${MASKED_GW:-N/A}" "$GW_BASELINE_JSON"
    render_ping_row "WAN (Idle)" "$WAN_TARGET" "$WAN_BASELINE_JSON"

    cat <<EOF

| MTU Probe Target | 1400 B Loss % | 1472 B DF Loss % | Fragmentation / PHY Issue |
| :--- | :---: | :---: | :---: |
| \`${MASKED_GW:-N/A}\` | $(fmt_num_or_na "$MTU_1400_LOSS" "%") | $(fmt_num_or_na "$MTU_1472_LOSS" "%") | $MTU_ISSUE |

## 5. Uncached DNS Benchmark (Random Nonce Subdomain)

| Resolver | IP | Avg | Min | Max | Failures |
| :--- | :--- | :---: | :---: | :---: | :---: |
EOF
    while IFS=$'\t' read -r d_n d_ip d_a d_mi d_ma d_f; do
        [[ -z "$d_n" ]] && continue
        printf '| %s | `%s` | %s | %s | %s | %s |\n' "$d_n" "$d_ip" "$d_a" "$d_mi" "$d_ma" "$d_f"
    done < "$DNS_MD_ROWS_FILE"

    cat <<EOF

## 6. Load Test & Bufferbloat (Sequential DL -> 2s Drain -> UL)

EOF
    if [[ "$LOAD_SKIPPED" == "true" ]]; then
        echo "_Skipped (${LOAD_SKIP_REASON:-disabled})._"
    else
        local dl_gw_loss dl_wan_loss ul_gw_loss ul_wan_loss
        dl_gw_loss="$(extract_json_field "$DL_GW_STATS" "loss_pct")"
        dl_wan_loss="$(extract_json_field "$DL_WAN_STATS" "loss_pct")"
        ul_gw_loss="$(extract_json_field "$UL_GW_STATS" "loss_pct")"
        ul_wan_loss="$(extract_json_field "$UL_WAN_STATS" "loss_pct")"
        cat <<EOF
- **Target Duration:** ${LOAD_DURATION}s per phase

| Phase | Tool | Throughput | Duration | GW Bloat (Avg / p95) | WAN Bloat (Avg / p95) | Loss (GW / WAN) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| Download | $DL_TOOL | $(fmt_num_or_na "$DL_MBPS" " Mbps") | $(fmt_num_or_na "$DL_SEC" " s") | $(fmt_signed_ms "$DL_GW_BLOAT_AVG") / $(fmt_signed_ms "$DL_GW_BLOAT_P95") | $(fmt_signed_ms "$DL_WAN_BLOAT_AVG") / $(fmt_signed_ms "$DL_WAN_BLOAT_P95") | $(fmt_num_or_na "$dl_gw_loss" "%") / $(fmt_num_or_na "$dl_wan_loss" "%") |
| Upload | $UL_TOOL | $(fmt_num_or_na "$UL_MBPS" " Mbps") | $(fmt_num_or_na "$UL_SEC" " s") | $(fmt_signed_ms "$UL_GW_BLOAT_AVG") / $(fmt_signed_ms "$UL_GW_BLOAT_P95") | $(fmt_signed_ms "$UL_WAN_BLOAT_AVG") / $(fmt_signed_ms "$UL_WAN_BLOAT_P95") | $(fmt_num_or_na "$ul_gw_loss" "%") / $(fmt_num_or_na "$ul_wan_loss" "%") |
EOF
        if [[ -n "$DL_ERROR" ]]; then
            printf '\n- **Download Error:** Error: %s\n' "$DL_ERROR"
        fi
        if [[ -n "$UL_ERROR" ]]; then
            printf '\n- **Upload Error:** Error: %s\n' "$UL_ERROR"
        fi
    fi
fi
}

if [[ -n "$OUT_FILE" ]]; then
    mkdir -p "$(dirname "$OUT_FILE")"
    emit_report > "$OUT_FILE"
else
    emit_report
fi
