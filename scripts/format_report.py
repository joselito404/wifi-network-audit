#!/usr/bin/env python3
"""
wifi-network-audit: Report Anonymizer, Markdown Renderer & Before/After Comparator.

Supports canonical schema v2.0.0 (with graceful fallback for v1.0.0 inputs).
Uses Python 3 standard library only (no third-party dependencies).
Strictly read-only with respect to OS configuration.

License: MIT
"""

from __future__ import annotations

import argparse
import copy
import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCHEMA_VERSION = "2.0.0"

PRESERVED_PUBLIC_IPS = frozenset({
    "1.1.1.1", "1.0.0.1",
    "8.8.8.8", "8.8.4.4",
    "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220",
})

MAC_REGEX = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")
IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_REGEX = re.compile(
    r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}(?![0-9a-fA-F:])"
)
SSID_FIELD_REGEX = re.compile(
    r"(?i)((?:Nombre de perfil|Nombre de red|SSID de red|Network SSID|Profile Name|Network Name|SSID)\s*:\s*)([^\r\n,;]+)"
)

MIN_FREE_TEXT_SSID_LEN = 4

_PLACEHOLDER_SSIDS = frozenset({"<hidden>", "Own_WiFi", "[REDACTED_SSID]"})

_PRESERVED_IPV4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("0.0.0.0/8"),
)

_PRESERVED_IPV6_NETS = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_preserved_ip(ip_str: str) -> bool:
    """Return True for RFC1918 private, loopback, link-local, CGNAT, or well-known public DNS IPs."""
    if ip_str in PRESERVED_PUBLIC_IPS:
        return True
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True

    if isinstance(ip_obj, ipaddress.IPv4Address):
        return any(ip_obj in net for net in _PRESERVED_IPV4_NETS)

    return any(ip_obj in net for net in _PRESERVED_IPV6_NETS)


def _is_placeholder_ssid(ssid: str) -> bool:
    return not ssid or ssid in _PLACEHOLDER_SSIDS or bool(re.match(r"^Neighbor_\d+$", ssid))


def compute_loss_pct(sent: int, received: int) -> Optional[float]:
    """Compute packet loss percentage. Returns None whenever sent <= 0 (never 100%)."""
    if sent <= 0:
        return None
    lost = max(0, sent - received)
    return round((lost / sent) * 100.0, 2)


def normalize_ping_stats(ping_obj: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Return a shallow-normalized copy of a ping stats dict enforcing sent == 0 -> loss_pct is None."""
    if not isinstance(ping_obj, dict):
        return {}
    out = dict(ping_obj)
    sent = out.get("sent")
    if isinstance(sent, (int, float)) and not isinstance(sent, bool) and sent <= 0:
        out["loss_pct"] = None
    return out


def _effective_loss_pct(ping_obj: Optional[Dict[str, Any]]) -> Optional[float]:
    """Return effective loss_pct from a ping stats dict, enforcing sent == 0 -> None."""
    if not isinstance(ping_obj, dict):
        return None
    sent = ping_obj.get("sent")
    if isinstance(sent, (int, float)) and not isinstance(sent, bool) and sent <= 0:
        return None
    loss = ping_obj.get("loss_pct")
    if isinstance(loss, (int, float)) and not isinstance(loss, bool):
        return float(loss)
    return None


class _AnonymizerState:
    """Deterministic per-run mapping so identical MACs/IPs/SSIDs map consistently."""

    def __init__(self) -> None:
        self.mac_map: Dict[str, str] = {}
        self.ip_map: Dict[str, str] = {}
        self.ssid_map: Dict[str, str] = {}

    def mask_mac(self, mac: str) -> str:
        norm = mac.strip().lower().replace("-", ":")
        if not norm or norm.startswith("xx:xx:xx:"):
            return mac
        if norm not in self.mac_map:
            idx = len(self.mac_map) + 1
            self.mac_map[norm] = f"xx:xx:xx:xx:xx:{idx % 256:02x}"
        return self.mac_map[norm]

    def mask_ip(self, ip_str: str) -> str:
        cleaned = ip_str.strip()
        if not cleaned or cleaned.startswith("[PUBLIC_IP_"):
            return ip_str
        if _is_preserved_ip(cleaned):
            return cleaned
        if cleaned not in self.ip_map:
            idx = len(self.ip_map) + 1
            self.ip_map[cleaned] = f"[PUBLIC_IP_{idx:02d}]"
        return self.ip_map[cleaned]

    def mask_ssid(self, ssid: str, is_own: bool = False) -> str:
        if _is_placeholder_ssid(ssid):
            return ssid
        if is_own:
            return "Own_WiFi"
        if ssid not in self.ssid_map:
            idx = len(self.ssid_map) + 1
            self.ssid_map[ssid] = f"Neighbor_{idx:02d}"
        return self.ssid_map[ssid]

    def mask_text(self, text: str) -> str:
        if not text:
            return text
        out = MAC_REGEX.sub(lambda m: self.mask_mac(m.group(0)), text)
        out = IPV4_REGEX.sub(lambda m: self.mask_ip(m.group(0)), out)
        out = IPV6_REGEX.sub(lambda m: self.mask_ip(m.group(0)), out)
        return out

    def mask_free_text(
        self,
        text: str,
        own_ssid_raw: Optional[str] = None,
    ) -> str:
        """Mask MACs, public IPs, explicit SSID fields, and safe-length SSIDs in free text.

        Invariant: Never globally replace SSIDs shorter than 4 characters in free text
        (e.g. a 1-char SSID like 'k' must never corrupt 'Realtek' into 'RealteNeighbor_01').
        """
        if not text:
            return text
        masked = self.mask_text(text)

        def _replace_explicit_ssid(match: re.Match[str]) -> str:
            prefix, val = match.group(1), match.group(2).strip()
            if _is_placeholder_ssid(val):
                return f"{prefix}{val}"
            return f"{prefix}[REDACTED_SSID]"

        masked = SSID_FIELD_REGEX.sub(_replace_explicit_ssid, masked)

        # Build safe free-text SSID replacements (length >= 4 only, longest first, strict boundaries)
        candidates: List[Tuple[str, str]] = []
        if own_ssid_raw and not _is_placeholder_ssid(own_ssid_raw) and len(own_ssid_raw.strip()) >= MIN_FREE_TEXT_SSID_LEN:
            candidates.append((own_ssid_raw, "Own_WiFi"))
        for raw_ssid, replacement in self.ssid_map.items():
            if not _is_placeholder_ssid(raw_ssid) and len(raw_ssid.strip()) >= MIN_FREE_TEXT_SSID_LEN:
                candidates.append((raw_ssid, replacement))

        candidates.sort(key=lambda item: len(item[0]), reverse=True)
        for raw_ssid, replacement in candidates:
            pattern = re.compile(
                rf"(?<![A-Za-z0-9_]){re.escape(raw_ssid)}(?![A-Za-z0-9_])",
                flags=re.IGNORECASE,
            )
            masked = pattern.sub(replacement, masked)

        return masked


def anonymize_text(text: str) -> str:
    """Mask MAC addresses and public IPs in raw text while preserving private/well-known DNS IPs."""
    state = _AnonymizerState()
    return state.mask_text(text)


def anonymize_report(data: Dict[str, Any]) -> Dict[str, Any]:
    """Return a deep-copied, deterministically anonymized audit report dictionary."""
    report = copy.deepcopy(data)
    state = _AnonymizerState()

    platform = report.get("platform")
    if isinstance(platform, dict):
        hostname = platform.get("hostname")
        if isinstance(hostname, str) and hostname and hostname != "[REDACTED_HOST]":
            platform["hostname"] = "[REDACTED_HOST]"

    wifi = report.get("wifi_link")
    own_ssid_raw: Optional[str] = None
    if isinstance(wifi, dict):
        if isinstance(wifi.get("ssid"), str):
            own_ssid_raw = wifi["ssid"]
            wifi["ssid"] = state.mask_ssid(wifi["ssid"], is_own=True)
        if isinstance(wifi.get("bssid"), str):
            wifi["bssid"] = state.mask_mac(wifi["bssid"])

    rf = report.get("rf_scan")
    if isinstance(rf, dict):
        if isinstance(rf.get("networks"), list):
            for net in rf["networks"]:
                if not isinstance(net, dict):
                    continue
                is_own = bool(net.get("is_own")) or (
                    own_ssid_raw is not None and net.get("ssid") == own_ssid_raw
                )
                if isinstance(net.get("ssid"), str):
                    net["ssid"] = state.mask_ssid(net["ssid"], is_own=is_own)
                if isinstance(net.get("bssid"), str):
                    net["bssid"] = state.mask_mac(net["bssid"])

        obss = rf.get("obss_5ghz_80mhz")
        if isinstance(obss, dict):
            comps = obss.get("stronger_or_equal_competitors_in_own_block")
            if isinstance(comps, list):
                masked_comps: List[Any] = []
                for item in comps:
                    if isinstance(item, dict):
                        item_copy = dict(item)
                        if isinstance(item_copy.get("ssid"), str):
                            is_own = bool(item_copy.get("is_own")) or (
                                own_ssid_raw is not None and item_copy.get("ssid") == own_ssid_raw
                            )
                            item_copy["ssid"] = state.mask_ssid(item_copy["ssid"], is_own=is_own)
                        if isinstance(item_copy.get("bssid"), str):
                            item_copy["bssid"] = state.mask_mac(item_copy["bssid"])
                        masked_comps.append(item_copy)
                    elif isinstance(item, str):
                        masked_comps.append(state.mask_free_text(item, own_ssid_raw))
                    else:
                        masked_comps.append(item)
                obss["stronger_or_equal_competitors_in_own_block"] = masked_comps
            if isinstance(obss.get("obss_warning"), str):
                obss["obss_warning"] = state.mask_free_text(obss["obss_warning"], own_ssid_raw)

        if isinstance(rf.get("low_scan_warning"), str):
            rf["low_scan_warning"] = state.mask_free_text(rf["low_scan_warning"], own_ssid_raw)

    # Free-text fields in wifi_link (e.g., description, cipher_warning)
    if isinstance(wifi, dict):
        if isinstance(wifi.get("description"), str):
            wifi["description"] = state.mask_free_text(wifi["description"], own_ssid_raw)
        if isinstance(wifi.get("cipher_warning"), str):
            wifi["cipher_warning"] = state.mask_free_text(wifi["cipher_warning"], own_ssid_raw)

    # Egress routing (v2.0.0)
    egress = report.get("egress_routing")
    if isinstance(egress, dict):
        if isinstance(egress.get("local_ip"), str):
            egress["local_ip"] = state.mask_ip(egress["local_ip"])
        if isinstance(egress.get("gateway_ip"), str):
            egress["gateway_ip"] = state.mask_ip(egress["gateway_ip"])
        if isinstance(egress.get("warning"), str):
            egress["warning"] = state.mask_free_text(egress["warning"], own_ssid_raw)

    # System & filters / WLAN events (v2.0.0)
    sys_filters = report.get("system_and_filters")
    if isinstance(sys_filters, dict):
        wlan_ev = sys_filters.get("wlan_events")
        if isinstance(wlan_ev, dict) and isinstance(wlan_ev.get("recent_samples"), list):
            for ev in wlan_ev["recent_samples"]:
                if isinstance(ev, dict) and isinstance(ev.get("message"), str):
                    ev["message"] = state.mask_free_text(ev["message"], own_ssid_raw)

    # Legacy v1.0.0 usb_audit
    usb = report.get("usb_audit")
    if isinstance(usb, dict):
        if isinstance(usb.get("note"), str):
            usb["note"] = state.mask_free_text(usb["note"], own_ssid_raw)
        if isinstance(usb.get("wlan_events_recent"), list):
            for ev in usb["wlan_events_recent"]:
                if isinstance(ev, dict) and isinstance(ev.get("message"), str):
                    ev["message"] = state.mask_free_text(ev["message"], own_ssid_raw)

    # Baseline latency (v2.0.0 + v1.0.0)
    baseline = report.get("baseline_latency")
    if isinstance(baseline, dict):
        if isinstance(baseline.get("gateway_ip"), str):
            baseline["gateway_ip"] = state.mask_ip(baseline["gateway_ip"])
        if isinstance(baseline.get("wan_target"), str):
            baseline["wan_target"] = state.mask_ip(baseline["wan_target"])
        for key in ("gateway", "wan"):
            sub = baseline.get(key)
            if isinstance(sub, dict) and isinstance(sub.get("target"), str):
                sub["target"] = state.mask_ip(sub["target"])

    # MTU probe (v2.0.0)
    mtu = report.get("mtu_probe")
    if isinstance(mtu, dict) and isinstance(mtu.get("target"), str):
        mtu["target"] = state.mask_ip(mtu["target"])

    # DNS benchmark (v2.0.0)
    dns_bench = report.get("dns_benchmark")
    if isinstance(dns_bench, dict) and isinstance(dns_bench.get("resolvers"), list):
        for row in dns_bench["resolvers"]:
            if isinstance(row, dict) and isinstance(row.get("ip"), str):
                row["ip"] = state.mask_ip(row["ip"])

    # Legacy v1.0.0 dns_latency
    dns = report.get("dns_latency")
    if isinstance(dns, dict):
        if isinstance(dns.get("configured_servers"), list):
            dns["configured_servers"] = [
                state.mask_ip(s) if isinstance(s, str) else s
                for s in dns["configured_servers"]
            ]
        if isinstance(dns.get("results"), list):
            for row in dns["results"]:
                if isinstance(row, dict) and isinstance(row.get("server"), str):
                    row["server"] = state.mask_ip(row["server"])

    report["anonymized"] = True
    return report


def _fmt(val: Any, suffix: str = "") -> str:
    if val is None or val == "":
        return "N/A"
    return f"{val}{suffix}"


def _fmt_delta(val: Any, suffix: str = " ms") -> str:
    """Format a signed numeric delta without ever producing '+-' or '-0.00'."""
    if val is None:
        return "N/A"
    try:
        num = float(val)
    except (TypeError, ValueError):
        return str(val)
    if abs(num) < 1e-9:
        return f"0.00{suffix}"
    if num > 0:
        return f"+{num:.2f}{suffix}"
    return f"{num:.2f}{suffix}"


def _get_nested(data: Dict[str, Any], path: Tuple[str, ...]) -> Any:
    curr: Any = data
    for key in path:
        if not isinstance(curr, dict):
            return None
        curr = curr.get(key)
    return curr


def _get_timestamp(data: Dict[str, Any]) -> Any:
    return data.get("generated_at_utc") or data.get("timestamp_utc")


def _get_platform_label(data: Dict[str, Any]) -> str:
    plat = data.get("platform")
    if isinstance(plat, dict):
        os_name = plat.get("os") or "unknown"
        os_ver = plat.get("os_version")
        return f"{os_name} {os_ver}".strip() if os_ver else str(os_name)
    if isinstance(plat, str) and plat:
        return plat
    return "unknown"


def _get_wlan_events_24h_total(data: Dict[str, Any]) -> Optional[int]:
    counts = _get_nested(data, ("system_and_filters", "wlan_events", "counts_24h"))
    if isinstance(counts, dict) and counts:
        total = 0
        has_num = False
        for v in counts.values():
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                total += int(v)
                has_num = True
        return total if has_num else None
    legacy_events = _get_nested(data, ("usb_audit", "wlan_events_recent"))
    if isinstance(legacy_events, list):
        return len(legacy_events)
    return None


def _get_load_ping(phase_obj: Optional[Dict[str, Any]], target: str) -> Dict[str, Any]:
    """Return normalized ping dict for 'gateway' or 'wan' supporting v2 (*_ping) and v1 (*_latency)."""
    if not isinstance(phase_obj, dict):
        return {}
    raw = phase_obj.get(f"{target}_ping")
    if not isinstance(raw, dict):
        raw = phase_obj.get(f"{target}_latency")
    return normalize_ping_stats(raw)


def _get_bloat(phase_obj: Optional[Dict[str, Any]], target: str, stat: str = "avg") -> Any:
    if not isinstance(phase_obj, dict):
        return None
    v2_key = f"{target}_bloat_{stat}_ms"
    if v2_key in phase_obj:
        return phase_obj.get(v2_key)
    if stat == "avg":
        return phase_obj.get(f"{target}_bloat_ms")
    return None


def _extract_findings(data: Dict[str, Any]) -> List[str]:
    """Generate concise automated diagnostic flags from structured report metrics."""
    flags: List[str] = []
    egress = data.get("egress_routing") or {}
    wifi = data.get("wifi_link") or {}
    rf = data.get("rf_scan") or {}
    hw = data.get("adapter_hardware") or {}
    sys_f = data.get("system_and_filters") or {}
    usb_legacy = data.get("usb_audit") or {}
    vpn_legacy = data.get("vpn_and_tunnel") or {}
    base = data.get("baseline_latency") or {}
    mtu = data.get("mtu_probe") or {}
    load = data.get("load_test") or {}

    # Egress routing mismatch
    if egress.get("matches_wifi_adapter") is False:
        iface = _fmt(egress.get("active_interface"))
        itype = _fmt(egress.get("interface_type"))
        extra = f" {egress['warning']}" if egress.get("warning") else ""
        flags.append(
            f"**WARNING — Egress Routing Mismatch:** Active route uses `{iface}` ({itype}) instead of the Wi-Fi adapter.{extra}"
        )
    elif egress.get("warning"):
        flags.append(f"**Egress Routing Warning:** {egress['warning']}")

    # Wi-Fi link
    cipher = str(wifi.get("cipher") or "")
    if wifi.get("cipher_warning") or "TKIP" in cipher.upper():
        detail = wifi.get("cipher_warning") or "TKIP caps throughput to legacy 802.11a/g rates and is insecure. Switch AP to WPA2-AES (CCMP) or WPA3-SAE."
        flags.append(f"**Insecure / Legacy Cipher (TKIP):** {detail}")

    if wifi.get("is_dfs") and wifi.get("band") != "6 GHz":
        flags.append(
            f"**DFS Channel Active (Ch {wifi.get('channel')}):** Potential radar-induced channel switches or brief disconnects."
        )
    if wifi.get("band") == "2.4 GHz":
        flags.append(
            "**Connected on 2.4 GHz:** Higher interference and lower throughput than 5 GHz / 6 GHz."
        )
    sig = wifi.get("signal_percent")
    if isinstance(sig, (int, float)) and not isinstance(sig, bool) and sig < 60:
        flags.append(f"**Weak Wi-Fi Signal ({sig}%):** Consider repositioning AP/antennas or reducing obstacles.")

    # RF Scan warnings
    if rf.get("low_scan_warning"):
        flags.append(f"**Low RF Scan Visibility:** {rf['low_scan_warning']}")

    obss = rf.get("obss_5ghz_80mhz") or {}
    if isinstance(obss, dict):
        if obss.get("obss_warning"):
            flags.append(f"**5 GHz 80 MHz OBSS Congestion:** {obss['obss_warning']}")
        else:
            comps = obss.get("stronger_or_equal_competitors_in_own_block") or []
            if len(comps) > 0:
                flags.append(
                    f"**5 GHz 80 MHz OBSS Congestion:** {len(comps)} stronger/equal competitor(s) in own block "
                    f"({_fmt(obss.get('own_block'))}); recommended cleanest block: {_fmt(obss.get('recommended_cleanest_block'))}."
                )

    # Adapter hardware / USB / Power
    usb_details = hw.get("usb_details") or {}
    pm = hw.get("power_management") or {}
    if usb_details.get("bottleneck_detected") or usb_legacy.get("usb2_bottleneck_on_usb3_hub"):
        flags.append(
            "**USB 2.0 Bottleneck on USB 3.0 Root Hub:** Dongle negotiated 480 Mbps on a USB 3.0 port (check cable/port seating or chipset limits)."
        )
    usb_applicable = bool(usb_details.get("applicable") or usb_legacy.get("applicable"))
    sel_susp_ac = pm.get("usb_selective_suspend_ac") or usb_legacy.get("selective_suspend_ac")
    if usb_applicable and sel_susp_ac == "Enabled":
        flags.append(
            "**USB Selective Suspend Enabled (AC):** Can cause periodic Wi-Fi USB adapter stalls or disconnects."
        )
    if pm.get("fast_startup_enabled") is True:
        flags.append(
            "**Windows Fast Startup Enabled:** Can preserve stale NIC/driver power states across reboots."
        )

    # System filters, VPN & WLAN events
    ndis = sys_f.get("ndis_third_party_filters") or []
    if len(ndis) > 0:
        flags.append(f"**Third-Party NDIS Filters Active ({len(ndis)}):** {', '.join(str(x) for x in ndis[:5])}.")

    vpn_v2 = sys_f.get("vpn_and_tunnel") or {}
    if vpn_v2.get("active_vpn_detected") or vpn_legacy.get("detected"):
        flags.append(
            "**Active VPN/Tunnel Detected:** Latency and throughput reflect encrypted tunnel overhead."
        )

    wlan_ev = sys_f.get("wlan_events") or {}
    if isinstance(wlan_ev, dict) and wlan_ev:
        if wlan_ev.get("rssi_255_crash_detected"):
            flags.append("**WLAN Driver Crash Signature (RSSI=255):** Detected in WLAN-AutoConfig logs.")
        if wlan_ev.get("handshake_timeout_0x48005_detected"):
            flags.append("**WPA Handshake Timeout (0x48005):** Detected in WLAN-AutoConfig logs.")
        ev_24h = _get_wlan_events_24h_total(data)
        if isinstance(ev_24h, int) and ev_24h > 0:
            flags.append(f"**Recent WLAN / Driver Events (24h):** {ev_24h} event(s) logged.")
    else:
        events = usb_legacy.get("wlan_events_recent") or []
        if len(events) > 0:
            flags.append(
                f"**Recent WLAN AutoConfig Events (8003/11004):** {len(events)} disconnect/roam event(s) logged."
            )

    # Baseline latency
    gw_loss = _effective_loss_pct(base.get("gateway"))
    if gw_loss is not None and gw_loss > 0:
        flags.append(
            f"**Idle Packet Loss to Gateway ({gw_loss}%):** Indicates local Wi-Fi link instability."
        )

    # MTU probe
    if mtu.get("fragmentation_or_phy_issue") is True:
        flags.append(
            "**MTU / Fragmentation Issue Detected:** 1472-byte DF probe experienced packet loss."
        )

    # Load test
    if not load.get("skipped"):
        for phase in ("download", "upload"):
            ph = load.get(phase) or {}
            if not isinstance(ph, dict):
                continue
            if ph.get("error"):
                flags.append(f"**{phase.title()} Load Test Failed:** Error: {ph['error']}")
            gw_b = _get_bloat(ph, "gateway", "avg")
            wan_b = _get_bloat(ph, "wan", "avg")
            if isinstance(gw_b, (int, float)) and gw_b >= 30:
                flags.append(
                    f"**First-Hop ({phase.title()}) Bufferbloat ({_fmt_delta(gw_b)} to gateway):** Local Wi-Fi/router queuing under load."
                )
            elif isinstance(wan_b, (int, float)) and wan_b >= 50:
                flags.append(
                    f"**WAN ({phase.title()}) Bufferbloat ({_fmt_delta(wan_b)} to WAN):** ISP/router WAN queue buildup (SQM candidate)."
                )
            dl_gw_loss = _effective_loss_pct(_get_load_ping(ph, "gateway"))
            if dl_gw_loss is not None and dl_gw_loss > 0:
                flags.append(
                    f"**{phase.title()} Loaded Gateway Packet Loss ({dl_gw_loss}%):** Local link drops packets under saturation."
                )

    return flags


def render_markdown(data: Dict[str, Any]) -> str:
    """Render a canonical v2.0.0 (or v1.0.0) audit report dictionary as clean Markdown."""
    lines: List[str] = []
    platform_label = _get_platform_label(data)
    plat_dict = data.get("platform") if isinstance(data.get("platform"), dict) else {}

    lines.append(f"# Wi-Fi & Network Audit Report ({platform_label})")
    lines.append("")
    lines.append(f"- **Generated (UTC):** {_fmt(_get_timestamp(data))}")
    lines.append(f"- **Schema Version:** {_fmt(data.get('schema_version'))}")
    if plat_dict.get("script_version"):
        lines.append(f"- **Script Version:** {_fmt(plat_dict.get('script_version'))}")
    if plat_dict.get("hostname"):
        lines.append(f"- **Hostname:** {_fmt(plat_dict.get('hostname'))}")
    lines.append(f"- **Anonymized:** {bool(data.get('anonymized'))}")
    lines.append("")

    # Automated Findings
    findings = _extract_findings(data)
    if findings:
        lines.append("## Key Findings")
        lines.append("")
        for f in findings:
            lines.append(f"- {f}")
        lines.append("")

    # 1. Egress Routing
    egress = data.get("egress_routing") or {}
    lines.append("## 1. Egress Routing")
    lines.append("")
    if egress.get("matches_wifi_adapter") is False:
        warn_msg = egress.get("warning") or "Default route does not traverse the Wi-Fi adapter; latency and throughput measurements may reflect Ethernet or VPN."
        lines.append(f"> **WARNING:** Egress interface `{_fmt(egress.get('active_interface'))}` ({_fmt(egress.get('interface_type'))}) does NOT match the Wi-Fi adapter. {warn_msg}")
        lines.append("")
    elif egress.get("warning"):
        lines.append(f"> **WARNING:** {egress['warning']}")
        lines.append("")
    lines.append("| Metric | Value |")
    lines.append("| :--- | :--- |")
    lines.append(f"| Active Interface | {_fmt(egress.get('active_interface'))} |")
    lines.append(f"| Interface Type | {_fmt(egress.get('interface_type'))} |")
    lines.append(f"| Local IP | `{_fmt(egress.get('local_ip'))}` |")
    lines.append(f"| Gateway IP | `{_fmt(egress.get('gateway_ip'))}` |")
    lines.append(f"| Link Speed | {_fmt(egress.get('link_speed_mbps'), ' Mbps')} |")
    lines.append(f"| Matches Wi-Fi Adapter | {_fmt(egress.get('matches_wifi_adapter'))} |")
    lines.append("")

    # 2. Active Wi-Fi Link
    w = data.get("wifi_link") or {}
    err = w.get("interface_errors") or {}
    bg = w.get("background_traffic_delta") or {}
    lines.append("## 2. Active Wi-Fi Link")
    lines.append("")
    cipher_str = str(w.get("cipher") or "")
    if w.get("cipher_warning") or "TKIP" in cipher_str.upper():
        c_warn = w.get("cipher_warning") or "TKIP detected — legacy cipher caps Wi-Fi speeds and is insecure. Switch to CCMP (WPA2-AES) or GCMP (WPA3)."
        lines.append(f"> **WARNING (TKIP / Cipher):** {c_warn}")
        lines.append("")
    lines.append("| Metric | Value |")
    lines.append("| :--- | :--- |")
    lines.append(f"| Interface | {_fmt(w.get('interface_name'))} |")
    lines.append(f"| Adapter | {_fmt(w.get('description'))} |")
    lines.append(f"| State | {_fmt(w.get('state'))} |")
    lines.append(f"| SSID / BSSID | {_fmt(w.get('ssid'))} / `{_fmt(w.get('bssid'))}` |")
    width_str = f", {w['channel_width_mhz']} MHz" if w.get("channel_width_mhz") is not None else ""
    lines.append(
        f"| Band / Channel | {_fmt(w.get('band'))} / Ch {_fmt(w.get('channel'))}{width_str} (DFS: {bool(w.get('is_dfs'))}) |"
    )
    lines.append(f"| Radio / PHY | {_fmt(w.get('radio_type'))} |")
    lines.append(f"| Authentication / Cipher | {_fmt(w.get('authentication'))} / {_fmt(w.get('cipher'))} |")
    rssi_val = w.get("rssi_dbm")
    rssi_part = f" ({rssi_val} dBm)" if rssi_val is not None else ""
    lines.append(f"| Signal / RSSI | {_fmt(w.get('signal_percent'), '%')}{rssi_part} |")
    lines.append(
        f"| Link Rate (RX / TX) | {_fmt(w.get('receive_rate_mbps'), ' Mbps')} / {_fmt(w.get('transmit_rate_mbps'), ' Mbps')} |"
    )
    rx_err = err.get("rx_errors") if "rx_errors" in err else err.get("packets_received_errors")
    tx_err = err.get("tx_errors") if "tx_errors" in err else err.get("packets_outbound_errors")
    rx_disc = err.get("rx_discards") if "rx_discards" in err else err.get("packets_received_discarded")
    tx_disc = err.get("tx_discards") if "tx_discards" in err else err.get("packets_outbound_discarded")
    lines.append(
        f"| Interface Errors (RX / TX) | {_fmt(rx_err)} / {_fmt(tx_err)} "
        f"(Discards: {_fmt(rx_disc)}/{_fmt(tx_disc)}) |"
    )
    if bg:
        lines.append(
            f"| Background Traffic Delta ({_fmt(bg.get('sample_sec'), 's')}) | "
            f"RX {_fmt(bg.get('rx_kbps'), ' kbps')} / TX {_fmt(bg.get('tx_kbps'), ' kbps')} |"
        )
    lines.append("")

    # 3. RF Spectrum & Neighbor Congestion
    rf = data.get("rf_scan") or {}
    b24 = rf.get("band_2_4ghz") or {}
    b5 = rf.get("band_5ghz") or {}
    b6 = rf.get("band_6ghz") or {}
    lines.append("## 3. RF Spectrum & Neighbor Congestion")
    lines.append("")
    if rf.get("low_scan_warning"):
        lines.append(f"> **WARNING:** {rf['low_scan_warning']}")
        lines.append("")
    lines.append(f"- **Active Scan Triggered:** {_fmt(rf.get('active_scan_triggered'))}")
    lines.append(
        f"- **BSSIDs Scanned:** {_fmt(rf.get('total_bssids'))} total "
        f"(Competitors: {_fmt(rf.get('competitor_bssids'))}, Truncated: {_fmt(rf.get('networks_truncated'))})"
    )
    lines.append(
        f"- **2.4 GHz competing APs:** Ch1={_fmt(b24.get('ch1'))}, Ch6={_fmt(b24.get('ch6'))}, "
        f"Ch11={_fmt(b24.get('ch11'))}, Other={_fmt(b24.get('other'))} (Total: {_fmt(b24.get('total'))})"
    )
    lines.append(
        f"- **5 GHz competing APs:** Non-DFS 36-48={_fmt(b5.get('non_dfs_36_48'))}, "
        f"DFS 52-144={_fmt(b5.get('dfs_52_144'))}, Upper 149+={_fmt(b5.get('upper_149_plus'))} (Total: {_fmt(b5.get('total'))})"
    )
    lines.append(f"- **6 GHz competing APs:** Total={_fmt(b6.get('total'))}")

    obss = rf.get("obss_5ghz_80mhz") or {}
    if isinstance(obss, dict) and obss:
        lines.append("")
        lines.append("### 5 GHz 80 MHz OBSS Analysis")
        lines.append("")
        if obss.get("obss_warning"):
            lines.append(f"> **WARNING:** {obss['obss_warning']}")
            lines.append("")
        lines.append(f"- **Own 80 MHz Block:** {_fmt(obss.get('own_block'))}")
        lines.append(f"- **Recommended Cleanest Block:** {_fmt(obss.get('recommended_cleanest_block'))}")
        comps = obss.get("stronger_or_equal_competitors_in_own_block") or []
        lines.append(f"- **Stronger/Equal Competitors in Own Block:** {len(comps)}")
        blocks = obss.get("blocks") or {}
        if isinstance(blocks, dict) and blocks:
            lines.append("")
            lines.append("| 80 MHz Block | BSSIDs | Max Signal % | Max Channel Util % |")
            lines.append("| :--- | :---: | :---: | :---: |")
            for blk_name, blk_info in blocks.items():
                if not isinstance(blk_info, dict):
                    continue
                lines.append(
                    f"| {blk_name} | {_fmt(blk_info.get('bssid_count'))} | "
                    f"{_fmt(blk_info.get('max_signal_percent'), '%')} | "
                    f"{_fmt(blk_info.get('max_channel_utilization_pct'), '%')} |"
                )
    lines.append("")

    # 4. Adapter Hardware, Power & Offloads
    hw = data.get("adapter_hardware") or {}
    pm = hw.get("power_management") or {}
    offloads = hw.get("offloads") or {}
    bt = hw.get("combo_bluetooth") or {}
    usb_d = hw.get("usb_details") or {}
    usb_legacy = data.get("usb_audit") or {}

    lines.append("## 4. Adapter Hardware, Power & Offloads")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("| :--- | :--- |")
    lines.append(f"| Bus Type | {_fmt(hw.get('bus_type'))} |")
    lines.append(f"| Driver Provider | {_fmt(hw.get('driver_provider'))} |")
    lines.append(
        f"| Driver Version / Date | {_fmt(hw.get('driver_version'))} / {_fmt(hw.get('driver_date'))} |"
    )
    lines.append(f"| Driver Installed At | {_fmt(hw.get('driver_installed_at'))} |")
    lines.append(f"| Hardware ID | `{_fmt(hw.get('hardware_id'))}` |")
    lines.append(
        f"| Wireless Power Saving (AC / DC) | {_fmt(pm.get('wireless_power_saving_ac'))} / {_fmt(pm.get('wireless_power_saving_dc'))} |"
    )
    lines.append(f"| PCIe ASPM (AC) | {_fmt(pm.get('pcie_aspm_ac'))} |")
    sel_ac = pm.get("usb_selective_suspend_ac") if pm else usb_legacy.get("selective_suspend_ac")
    sel_dc = pm.get("usb_selective_suspend_dc") if pm else usb_legacy.get("selective_suspend_dc")
    lines.append(f"| USB Selective Suspend (AC / DC) | {_fmt(sel_ac)} / {_fmt(sel_dc)} |")
    lines.append(f"| PnP Capabilities | {_fmt(pm.get('pnp_capabilities'))} |")
    lines.append(f"| Fast Startup Enabled | {_fmt(pm.get('fast_startup_enabled'))} |")
    reg_keys = pm.get("registry_power_keys")
    if isinstance(reg_keys, dict) and reg_keys:
        rk_str = ", ".join(f"{k}={_fmt(v)}" for k, v in reg_keys.items())
        lines.append(f"| Registry Power Keys | `{rk_str}` |")
    if offloads:
        lines.append(
            f"| Offloads (RSC IPv4 / RSC IPv6 / LSO v2 IPv4) | "
            f"{_fmt(offloads.get('rsc_ipv4'))} / {_fmt(offloads.get('rsc_ipv6'))} / {_fmt(offloads.get('lso_v2_ipv4'))} |"
        )
    if bt:
        bt_summary = (
            f"Present ({_fmt(bt.get('name'))}, v{_fmt(bt.get('driver_version'))}, {_fmt(bt.get('driver_date'))})"
            if bt.get("present")
            else "Not present"
        )
        lines.append(f"| Combo Bluetooth | {bt_summary} |")
    usb_app = usb_d.get("applicable") if "applicable" in usb_d else usb_legacy.get("applicable")
    usb_speed = usb_d.get("bus_speed") if "bus_speed" in usb_d else usb_legacy.get("negotiated_speed_label")
    usb_bn = usb_d.get("bottleneck_detected") if "bottleneck_detected" in usb_d else usb_legacy.get("usb2_bottleneck_on_usb3_hub")
    lines.append(
        f"| USB Details | Applicable: {_fmt(usb_app)}, Bus Speed: {_fmt(usb_speed)}, "
        f"USB 3.0 Hub: {_fmt(usb_d.get('is_usb3_capable_hub'))}, Bottleneck: {_fmt(usb_bn)} |"
    )
    lines.append("")

    # 5. System Filters, VPN & WLAN Events
    sys_f = data.get("system_and_filters") or {}
    vpn_v2 = sys_f.get("vpn_and_tunnel") or {}
    vpn_legacy = data.get("vpn_and_tunnel") or {}
    wlan_ev = sys_f.get("wlan_events") or {}

    lines.append("## 5. System Filters, VPN & WLAN Events")
    lines.append("")
    ndis = sys_f.get("ndis_third_party_filters") or []
    lines.append(f"- **Third-Party NDIS Filters:** {', '.join(str(x) for x in ndis) if ndis else 'None'}")
    vpn_active = vpn_v2.get("active_vpn_detected") if "active_vpn_detected" in vpn_v2 else bool(vpn_legacy.get("detected"))
    lines.append(f"- **Active VPN / Tunnel Detected:** {bool(vpn_active)}")
    vpn_ifaces = vpn_v2.get("active_interfaces") or []
    if vpn_ifaces:
        lines.append(f"- **Active VPN Interfaces:** {', '.join(str(x) for x in vpn_ifaces)}")
    vpn_svcs = vpn_v2.get("running_vpn_or_qos_services") or []
    lines.append(f"- **Running VPN / QoS Services:** {', '.join(str(x) for x in vpn_svcs) if vpn_svcs else 'None'}")

    if isinstance(wlan_ev, dict) and wlan_ev:
        lines.append(f"- **RSSI=255 Crash Signature Detected:** {bool(wlan_ev.get('rssi_255_crash_detected'))}")
        lines.append(
            f"- **Handshake Timeout (0x48005) Detected:** {bool(wlan_ev.get('handshake_timeout_0x48005_detected'))}"
        )
        c24 = wlan_ev.get("counts_24h") or {}
        c14 = wlan_ev.get("counts_14d_baseline") or {}
        event_keys = list(dict.fromkeys(list(c24.keys()) + list(c14.keys())))
        if event_keys:
            lines.append("")
            lines.append(
                f"| Event Category | Last {_fmt(wlan_ev.get('window_recent_hours', 24))}h | "
                f"{_fmt(wlan_ev.get('window_baseline_days', 14))}d Baseline |"
            )
            lines.append("| :--- | :---: | :---: |")
            for k in event_keys:
                lines.append(f"| {k} | {_fmt(c24.get(k))} | {_fmt(c14.get(k))} |")
        samples = wlan_ev.get("recent_samples") or []
        if samples:
            lines.append("")
            lines.append("| Time (UTC) | Log | ID | Reason | RSSI | Message |")
            lines.append("| :--- | :--- | :---: | :---: | :---: | :--- |")
            for ev in samples[:10]:
                if not isinstance(ev, dict):
                    continue
                msg = str(ev.get("message") or "").replace("\r", " ").replace("\n", " ").replace("|", "\\|")
                lines.append(
                    f"| {_fmt(ev.get('time_created'))} | {_fmt(ev.get('log'))} | {_fmt(ev.get('id'))} | "
                    f"{_fmt(ev.get('reason_code'))} | {_fmt(ev.get('rssi'))} | {msg or 'N/A'} |"
                )
    lines.append("")

    # 6. Idle Baseline Latency & MTU Probe
    b = data.get("baseline_latency") or {}
    gw = normalize_ping_stats(b.get("gateway"))
    wan = normalize_ping_stats(b.get("wan"))
    gw_target = gw.get("target") or b.get("gateway_ip")
    wan_target = wan.get("target") or b.get("wan_target")

    lines.append("## 6. Idle Baseline Latency & MTU Probe")
    lines.append("")
    if b.get("ping_count") is not None:
        lines.append(f"- **Ping Count:** {b['ping_count']}")
        lines.append("")
    lines.append("| Target | Sent / Recv | Loss % | Min (ms) | Avg (ms) | P95 (ms) | Max (ms) | Jitter (ms) |")
    lines.append("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
    lines.append(
        f"| Gateway (`{_fmt(gw_target)}`) | {_fmt(gw.get('sent'))}/{_fmt(gw.get('received'))} | "
        f"{_fmt(_effective_loss_pct(gw), '%')} | {_fmt(gw.get('min_ms'))} | {_fmt(gw.get('avg_ms'))} | "
        f"{_fmt(gw.get('p95_ms'))} | {_fmt(gw.get('max_ms'))} | {_fmt(gw.get('jitter_ms'))} |"
    )
    lines.append(
        f"| WAN (`{_fmt(wan_target)}`) | {_fmt(wan.get('sent'))}/{_fmt(wan.get('received'))} | "
        f"{_fmt(_effective_loss_pct(wan), '%')} | {_fmt(wan.get('min_ms'))} | {_fmt(wan.get('avg_ms'))} | "
        f"{_fmt(wan.get('p95_ms'))} | {_fmt(wan.get('max_ms'))} | {_fmt(wan.get('jitter_ms'))} |"
    )
    if gw.get("tcp_fallback_ms") is not None:
        lines.append(f"- **Gateway TCP Fallback RTT:** {gw['tcp_fallback_ms']} ms")

    mtu = data.get("mtu_probe") or {}
    if isinstance(mtu, dict) and mtu:
        lines.append("")
        lines.append("### MTU / Path Probe")
        lines.append("")
        lines.append(
            f"- **Target:** `{_fmt(mtu.get('target'))}` | "
            f"**1400 B Loss:** {_fmt(mtu.get('payload_1400_loss_pct'), '%')} | "
            f"**1472 B (DF) Loss:** {_fmt(mtu.get('payload_1472_df_loss_pct'), '%')} | "
            f"**Fragmentation / PHY Issue:** {bool(mtu.get('fragmentation_or_phy_issue'))}"
        )
    lines.append("")

    # 7. Uncached DNS Benchmark
    dns_bench = data.get("dns_benchmark") or {}
    dns_legacy = data.get("dns_latency") or {}
    lines.append("## 7. Uncached DNS Benchmark")
    lines.append("")
    if isinstance(dns_bench, dict) and dns_bench.get("resolvers") is not None:
        lines.append(f"- **Uncached Random Subdomain:** {bool(dns_bench.get('uncached_random_subdomain'))}")
        lines.append("")
        lines.append("| Resolver | IP | Min (ms) | Avg (ms) | Max (ms) | Failures |")
        lines.append("| :--- | :--- | :---: | :---: | :---: | :---: |")
        for r in dns_bench.get("resolvers") or []:
            if not isinstance(r, dict):
                continue
            lines.append(
                f"| {_fmt(r.get('name'))} | `{_fmt(r.get('ip'))}` | {_fmt(r.get('min_ms'))} | "
                f"{_fmt(r.get('avg_ms'))} | {_fmt(r.get('max_ms'))} | {_fmt(r.get('failures'))} |"
            )
    else:
        lines.append("| Resolver | Server | Min (ms) | Avg (ms) | Max (ms) | Status |")
        lines.append("| :--- | :--- | :---: | :---: | :---: | :---: |")
        for r in dns_legacy.get("results") or []:
            if not isinstance(r, dict):
                continue
            lines.append(
                f"| {_fmt(r.get('label'))} | `{_fmt(r.get('server'))}` | {_fmt(r.get('min_ms'))} | "
                f"{_fmt(r.get('avg_ms'))} | {_fmt(r.get('max_ms'))} | {_fmt(r.get('status'))} |"
            )
    lines.append("")

    # 8. Load Test & Bufferbloat
    lt = data.get("load_test") or {}
    lines.append("## 8. Load Test & Bufferbloat (Sequential DL -> Drain -> UL)")
    lines.append("")
    if lt.get("skipped"):
        lines.append("_Skipped._")
    else:
        if lt.get("target_duration_sec") is not None:
            lines.append(f"- **Target Duration per Phase:** {lt['target_duration_sec']}s")
            lines.append("")
        dl = lt.get("download") or {}
        ul = lt.get("upload") or {}
        dl_gw = _get_load_ping(dl, "gateway")
        dl_wan = _get_load_ping(dl, "wan")
        ul_gw = _get_load_ping(ul, "gateway")
        ul_wan = _get_load_ping(ul, "wan")

        lines.append(
            "| Phase | Tool | Throughput | Gateway Avg / P95 (Bloat Avg / P95) | "
            "WAN Avg / P95 (Bloat Avg / P95) | Gateway Loss | WAN Loss |"
        )
        lines.append("| :--- | :---: | :---: | :---: | :---: | :---: | :---: |")
        for phase_label, ph, ph_gw, ph_wan in (
            ("Download", dl, dl_gw, dl_wan),
            ("Upload", ul, ul_gw, ul_wan),
        ):
            tool_name = ph.get("tool") or lt.get("tool")
            gw_b_avg = _fmt_delta(_get_bloat(ph, "gateway", "avg"))
            gw_b_p95 = _fmt_delta(_get_bloat(ph, "gateway", "p95"))
            wan_b_avg = _fmt_delta(_get_bloat(ph, "wan", "avg"))
            wan_b_p95 = _fmt_delta(_get_bloat(ph, "wan", "p95"))
            lines.append(
                f"| {phase_label} | {_fmt(tool_name)} | {_fmt(ph.get('throughput_mbps'), ' Mbps')} | "
                f"{_fmt(ph_gw.get('avg_ms'), ' ms')} / {_fmt(ph_gw.get('p95_ms'), ' ms')} ({gw_b_avg} / {gw_b_p95}) | "
                f"{_fmt(ph_wan.get('avg_ms'), ' ms')} / {_fmt(ph_wan.get('p95_ms'), ' ms')} ({wan_b_avg} / {wan_b_p95}) | "
                f"{_fmt(_effective_loss_pct(ph_gw), '%')} | {_fmt(_effective_loss_pct(ph_wan), '%')} |"
            )

        # Invariant #6: Explicitly render download/upload errors whenever non-null
        if dl.get("error"):
            lines.append("")
            lines.append(f"- **Download:** Error: {dl['error']}")
        if ul.get("skipped_due_to_download_failure"):
            lines.append("- **Upload:** Skipped due to download failure.")
        if ul.get("error"):
            lines.append(f"- **Upload:** Error: {ul['error']}")
    lines.append("")
    return "\n".join(lines)


def _dns_primary_avg(data: Dict[str, Any]) -> Optional[float]:
    resolvers = _get_nested(data, ("dns_benchmark", "resolvers")) or []
    if isinstance(resolvers, list) and resolvers:
        for row in resolvers:
            if isinstance(row, dict) and str(row.get("name") or "").lower() in ("system/gateway", "current dns", "system"):
                val = row.get("avg_ms")
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    return float(val)
        first = resolvers[0]
        if isinstance(first, dict):
            val = first.get("avg_ms")
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                return float(val)

    # Legacy v1.0.0 fallback
    results = _get_nested(data, ("dns_latency", "results")) or []
    for row in results:
        if isinstance(row, dict) and row.get("label") == "Current DNS":
            val = row.get("avg_ms")
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                return float(val)
    return None


def _is_usb_applicable(data: Dict[str, Any]) -> bool:
    if _get_nested(data, ("adapter_hardware", "usb_details", "applicable")) is True:
        return True
    if _get_nested(data, ("adapter_hardware", "bus_type")) == "USB":
        return True
    if _get_nested(data, ("usb_audit", "applicable")) is True:
        return True
    return False


def _get_usb_bus_speed(data: Dict[str, Any]) -> Any:
    val = _get_nested(data, ("adapter_hardware", "usb_details", "bus_speed"))
    if val is not None and val != "N/A":
        return val
    return _get_nested(data, ("usb_audit", "negotiated_speed_label"))


def _get_usb_bottleneck(data: Dict[str, Any]) -> Any:
    val = _get_nested(data, ("adapter_hardware", "usb_details", "bottleneck_detected"))
    if val is not None:
        return val
    return _get_nested(data, ("usb_audit", "usb2_bottleneck_on_usb3_hub"))


def _band_channel_str(data: Dict[str, Any]) -> Optional[str]:
    band = _get_nested(data, ("wifi_link", "band"))
    ch = _get_nested(data, ("wifi_link", "channel"))
    if band is None and ch is None:
        return None
    return f"{_fmt(band)} / Ch {_fmt(ch)}"


def _format_diff_and_status(
    before_val: Any,
    after_val: Any,
    unit: str,
    higher_is_better: Optional[bool],
) -> Tuple[str, str]:
    """Return (delta_str, status_str) for a Before/After metric comparison.

    Status values: Improved, Regressed, Recovered, Unchanged, Changed, N/A.
    """
    if before_val is None and after_val is None:
        return ("N/A", "N/A")
    if before_val is None and after_val is not None:
        return ("Recovered", "Recovered")
    if before_val is not None and after_val is None:
        return ("Lost", "Regressed")

    if (
        isinstance(before_val, (int, float))
        and isinstance(after_val, (int, float))
        and not isinstance(before_val, bool)
        and not isinstance(after_val, bool)
    ):
        delta = float(after_val) - float(before_val)
        if abs(delta) < 1e-6:
            return (f"0{unit}", "Unchanged")
        delta_str = _fmt_delta(delta, unit)
        if higher_is_better is True:
            status = "Improved" if delta > 0 else "Regressed"
        elif higher_is_better is False:
            status = "Improved" if delta < 0 else "Regressed"
        else:
            status = "Changed"
        return (delta_str, status)

    if before_val == after_val:
        return ("Unchanged", "Unchanged")

    if isinstance(before_val, bool) and isinstance(after_val, bool) and higher_is_better is not None:
        if higher_is_better is False:
            status = "Improved" if (before_val is True and after_val is False) else "Regressed"
        else:
            status = "Improved" if (before_val is False and after_val is True) else "Regressed"
        return ("Changed", status)

    # Special case: Cipher upgrade/downgrade involving TKIP
    if isinstance(before_val, str) and isinstance(after_val, str):
        b_tkip = "TKIP" in before_val.upper()
        a_tkip = "TKIP" in after_val.upper()
        if b_tkip and not a_tkip:
            return ("Changed", "Improved")
        if not b_tkip and a_tkip:
            return ("Changed", "Regressed")

    return ("Changed", "Changed")


def compare_reports(before: Dict[str, Any], after: Dict[str, Any]) -> str:
    """Generate an enriched Before vs After Markdown comparison table with Status column."""
    b_dl = _get_nested(before, ("load_test", "download")) or {}
    a_dl = _get_nested(after, ("load_test", "download")) or {}
    b_ul = _get_nested(before, ("load_test", "upload")) or {}
    a_ul = _get_nested(after, ("load_test", "upload")) or {}

    b_dl_gw = _get_load_ping(b_dl, "gateway")
    a_dl_gw = _get_load_ping(a_dl, "gateway")
    b_dl_wan = _get_load_ping(b_dl, "wan")
    a_dl_wan = _get_load_ping(a_dl, "wan")

    b_ul_gw = _get_load_ping(b_ul, "gateway")
    a_ul_gw = _get_load_ping(a_ul, "gateway")
    b_ul_wan = _get_load_ping(b_ul, "wan")
    a_ul_wan = _get_load_ping(a_ul, "wan")

    rows: List[Tuple[str, Any, Any, str, Optional[bool]]] = [
        ("Wi-Fi Band / Channel", _band_channel_str(before), _band_channel_str(after), "", None),
        ("DFS Channel", _get_nested(before, ("wifi_link", "is_dfs")), _get_nested(after, ("wifi_link", "is_dfs")), "", False),
        ("Radio Type", _get_nested(before, ("wifi_link", "radio_type")), _get_nested(after, ("wifi_link", "radio_type")), "", None),
        ("Cipher", _get_nested(before, ("wifi_link", "cipher")), _get_nested(after, ("wifi_link", "cipher")), "", None),
        ("DriverVersion", _get_nested(before, ("adapter_hardware", "driver_version")), _get_nested(after, ("adapter_hardware", "driver_version")), "", None),
        ("Wi-Fi Signal", _get_nested(before, ("wifi_link", "signal_percent")), _get_nested(after, ("wifi_link", "signal_percent")), "%", True),
        ("Wi-Fi RSSI", _get_nested(before, ("wifi_link", "rssi_dbm")), _get_nested(after, ("wifi_link", "rssi_dbm")), " dBm", True),
        ("Link Rate RX", _get_nested(before, ("wifi_link", "receive_rate_mbps")), _get_nested(after, ("wifi_link", "receive_rate_mbps")), " Mbps", True),
        ("Link Rate TX", _get_nested(before, ("wifi_link", "transmit_rate_mbps")), _get_nested(after, ("wifi_link", "transmit_rate_mbps")), " Mbps", True),
    ]

    if _is_usb_applicable(before) or _is_usb_applicable(after):
        rows.append(("USB Bus Speed", _get_usb_bus_speed(before), _get_usb_bus_speed(after), "", None))
        rows.append(("USB 2.0 Bottleneck", _get_usb_bottleneck(before), _get_usb_bottleneck(after), "", False))

    rows.extend([
        ("WLAN Events (24h)", _get_wlan_events_24h_total(before), _get_wlan_events_24h_total(after), "", False),
        ("Idle Gateway Avg Latency", _get_nested(before, ("baseline_latency", "gateway", "avg_ms")), _get_nested(after, ("baseline_latency", "gateway", "avg_ms")), " ms", False),
        ("Idle Gateway P95 Latency", _get_nested(before, ("baseline_latency", "gateway", "p95_ms")), _get_nested(after, ("baseline_latency", "gateway", "p95_ms")), " ms", False),
        ("Idle Gateway Jitter", _get_nested(before, ("baseline_latency", "gateway", "jitter_ms")), _get_nested(after, ("baseline_latency", "gateway", "jitter_ms")), " ms", False),
        ("Idle Gateway Packet Loss", _effective_loss_pct(_get_nested(before, ("baseline_latency", "gateway"))), _effective_loss_pct(_get_nested(after, ("baseline_latency", "gateway"))), "%", False),
        ("Idle WAN Avg Latency", _get_nested(before, ("baseline_latency", "wan", "avg_ms")), _get_nested(after, ("baseline_latency", "wan", "avg_ms")), " ms", False),
        ("Idle WAN P95 Latency", _get_nested(before, ("baseline_latency", "wan", "p95_ms")), _get_nested(after, ("baseline_latency", "wan", "p95_ms")), " ms", False),
        ("Idle WAN Jitter", _get_nested(before, ("baseline_latency", "wan", "jitter_ms")), _get_nested(after, ("baseline_latency", "wan", "jitter_ms")), " ms", False),
        ("Idle WAN Packet Loss", _effective_loss_pct(_get_nested(before, ("baseline_latency", "wan"))), _effective_loss_pct(_get_nested(after, ("baseline_latency", "wan"))), "%", False),
        ("Primary DNS Avg Latency", _dns_primary_avg(before), _dns_primary_avg(after), " ms", False),
        ("Download Throughput", _get_nested(before, ("load_test", "download", "throughput_mbps")), _get_nested(after, ("load_test", "download", "throughput_mbps")), " Mbps", True),
        ("Download Gateway Bloat (Avg)", _get_bloat(b_dl, "gateway", "avg"), _get_bloat(a_dl, "gateway", "avg"), " ms", False),
        ("Download Gateway Loaded RTT P95", b_dl_gw.get("p95_ms"), a_dl_gw.get("p95_ms"), " ms", False),
        ("Download Gateway Packet Loss", _effective_loss_pct(b_dl_gw), _effective_loss_pct(a_dl_gw), "%", False),
        ("Download WAN Bloat (Avg)", _get_bloat(b_dl, "wan", "avg"), _get_bloat(a_dl, "wan", "avg"), " ms", False),
        ("Download WAN Loaded RTT P95", b_dl_wan.get("p95_ms"), a_dl_wan.get("p95_ms"), " ms", False),
        ("Download WAN Packet Loss", _effective_loss_pct(b_dl_wan), _effective_loss_pct(a_dl_wan), "%", False),
        ("Upload Throughput", _get_nested(before, ("load_test", "upload", "throughput_mbps")), _get_nested(after, ("load_test", "upload", "throughput_mbps")), " Mbps", True),
        ("Upload Gateway Bloat (Avg)", _get_bloat(b_ul, "gateway", "avg"), _get_bloat(a_ul, "gateway", "avg"), " ms", False),
        ("Upload Gateway Loaded RTT P95", b_ul_gw.get("p95_ms"), a_ul_gw.get("p95_ms"), " ms", False),
        ("Upload Gateway Packet Loss", _effective_loss_pct(b_ul_gw), _effective_loss_pct(a_ul_gw), "%", False),
        ("Upload WAN Bloat (Avg)", _get_bloat(b_ul, "wan", "avg"), _get_bloat(a_ul, "wan", "avg"), " ms", False),
        ("Upload WAN Loaded RTT P95", b_ul_wan.get("p95_ms"), a_ul_wan.get("p95_ms"), " ms", False),
        ("Upload WAN Packet Loss", _effective_loss_pct(b_ul_wan), _effective_loss_pct(a_ul_wan), "%", False),
    ])

    lines = [
        "# Wi-Fi & Network Audit Comparison (Before vs After)",
        "",
        f"- **Before (UTC):** {_fmt(_get_timestamp(before))}",
        f"- **After (UTC):** {_fmt(_get_timestamp(after))}",
        "",
        "| Metric | Before | After | Delta | Status |",
        "| :--- | :---: | :---: | :---: | :---: |",
    ]

    for label, b_val, a_val, unit, hib in rows:
        b_is_num = isinstance(b_val, (int, float)) and not isinstance(b_val, bool)
        a_is_num = isinstance(a_val, (int, float)) and not isinstance(a_val, bool)
        b_str = _fmt(b_val, unit if b_is_num else "")
        a_str = _fmt(a_val, unit if a_is_num else "")
        d_str, status_str = _format_diff_and_status(b_val, a_val, unit, hib)
        lines.append(f"| {label} | {b_str} | {a_str} | {d_str} | {status_str} |")

    lines.append("")
    return "\n".join(lines)


def _read_text(path: Optional[str]) -> str:
    if path and path != "-":
        return Path(path).read_text(encoding="utf-8-sig")
    return sys.stdin.read()


def _write_text(content: str, output_path: Optional[str]) -> None:
    if output_path and output_path != "-":
        out_file = Path(output_path)
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(content, encoding="utf-8")
    else:
        sys.stdout.write(content)
        if not content.endswith("\n"):
            sys.stdout.write("\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="format_report.py",
        description="Anonymize, render, or compare wifi-network-audit JSON reports.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_anon = sub.add_parser("anonymize", help="Anonymize a JSON report or raw text.")
    p_anon.add_argument("input", nargs="?", default="-", help="Input file path (default: stdin).")
    p_anon.add_argument("-o", "--output", "--out", dest="output", default="-", help="Output file path (default: stdout).")
    p_anon.add_argument(
        "--text",
        action="store_true",
        help="Treat input as raw text instead of structured JSON.",
    )

    p_render = sub.add_parser("render", help="Render a JSON report to Markdown.")
    p_render.add_argument("input", nargs="?", default="-", help="Input JSON path (default: stdin).")
    p_render.add_argument("-o", "--output", "--out", dest="output", default="-", help="Output Markdown path (default: stdout).")
    p_render.add_argument(
        "--anonymize",
        action="store_true",
        help="Anonymize the report before rendering Markdown.",
    )

    p_cmp = sub.add_parser("compare", help="Generate a Before vs After Markdown comparison table.")
    p_cmp.add_argument("before", help="Path to before.json report.")
    p_cmp.add_argument("after", help="Path to after.json report.")
    p_cmp.add_argument("-o", "--output", "--out", dest="output", default="-", help="Output Markdown path (default: stdout).")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "anonymize":
        raw = _read_text(args.input)
        if args.text:
            _write_text(anonymize_text(raw), args.output)
        else:
            data = json.loads(raw)
            out = json.dumps(anonymize_report(data), indent=2, ensure_ascii=False)
            _write_text(out, args.output)
        return 0

    if args.command == "render":
        data = json.loads(_read_text(args.input))
        if args.anonymize:
            data = anonymize_report(data)
        _write_text(render_markdown(data), args.output)
        return 0

    if args.command == "compare":
        before = json.loads(_read_text(args.before))
        after = json.loads(_read_text(args.after))
        _write_text(compare_reports(before, after), args.output)
        return 0

    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
