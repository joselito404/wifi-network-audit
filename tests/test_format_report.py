"""Unit and CLI tests for scripts/format_report.py (Python stdlib unittest only)."""

from __future__ import annotations

import copy
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Dict, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import format_report  # noqa: E402


def _sample_report(
    *,
    matches_wifi_adapter: bool = True,
    egress_iface: str = "Wi-Fi",
    egress_type: str = "wifi",
    egress_warning: Optional[str] = None,
    band: str = "5 GHz",
    channel: int = 48,
    channel_width_mhz: int = 80,
    is_dfs: bool = False,
    radio_type: str = "802.11ax",
    authentication: str = "WPA2-Personal",
    cipher: str = "CCMP",
    cipher_warning: Optional[str] = None,
    signal: int = 85,
    rssi_dbm: int = -66,
    rx_mbps: float = 1201.0,
    tx_mbps: float = 1201.0,
    low_scan_warning: Optional[str] = None,
    obss_warning: Optional[str] = None,
    bus_type: str = "PCIe",
    driver_version: str = "6001.15.161.0",
    usb_applicable: bool = False,
    usb_bus_speed: str = "N/A",
    usb_bottleneck: bool = False,
    selective_suspend: str = "Disabled",
    vpn_detected: bool = False,
    wlan_events_24h_8003: int = 0,
    rssi_255_crash: bool = False,
    handshake_0x48005: bool = False,
    gw_avg: float = 1.8,
    gw_p95: float = 3.0,
    gw_jitter: float = 0.5,
    gw_loss: Optional[float] = 0.0,
    gw_sent: int = 20,
    wan_avg: float = 12.5,
    wan_p95: float = 15.0,
    wan_jitter: float = 1.1,
    wan_loss: Optional[float] = 0.0,
    dns_avg: float = 12.0,
    mtu_issue: bool = False,
    skip_load: bool = False,
    dl_mbps: Optional[float] = 97.56,
    dl_error: Optional[str] = None,
    dl_gw_avg: float = 10.2,
    dl_gw_p95: float = 22.0,
    dl_gw_loss: Optional[float] = 0.0,
    dl_wan_avg: float = 24.0,
    dl_wan_p95: float = 40.0,
    dl_wan_loss: Optional[float] = 0.0,
    dl_gw_bloat_avg: float = 8.4,
    dl_gw_bloat_p95: float = 19.0,
    dl_wan_bloat_avg: float = 11.5,
    dl_wan_bloat_p95: float = 25.0,
    ul_mbps: Optional[float] = 51.78,
    ul_error: Optional[str] = None,
    ul_gw_avg: float = 8.0,
    ul_gw_p95: float = 18.0,
    ul_gw_loss: Optional[float] = 0.0,
    ul_wan_avg: float = 20.0,
    ul_wan_p95: float = 32.0,
    ul_wan_loss: Optional[float] = 0.0,
    ul_gw_bloat_avg: float = 6.2,
    ul_gw_bloat_p95: float = 15.0,
    ul_wan_bloat_avg: float = 7.5,
    ul_wan_bloat_p95: float = 17.0,
    generated_at_utc: str = "2026-11-29T20:00:00Z",
) -> Dict[str, Any]:
    load_test: Dict[str, Any]
    if skip_load:
        load_test = {
            "skipped": True,
            "target_duration_sec": 8,
            "download": None,
            "upload": None,
        }
    else:
        load_test = {
            "skipped": False,
            "target_duration_sec": 8,
            "download": {
                "tool": "curl.exe",
                "bytes": 100000000,
                "duration_sec": 8.2,
                "throughput_mbps": dl_mbps,
                "error": dl_error,
                "gateway_ping": {
                    "sent": 35,
                    "received": 35,
                    "loss_pct": dl_gw_loss,
                    "min_ms": 1.5,
                    "avg_ms": dl_gw_avg,
                    "p95_ms": dl_gw_p95,
                    "max_ms": 30.0,
                    "jitter_ms": 4.2,
                },
                "wan_ping": {
                    "sent": 35,
                    "received": 35,
                    "loss_pct": dl_wan_loss,
                    "min_ms": 12.0,
                    "avg_ms": dl_wan_avg,
                    "p95_ms": dl_wan_p95,
                    "max_ms": 55.0,
                    "jitter_ms": 5.8,
                },
                "gateway_bloat_avg_ms": dl_gw_bloat_avg,
                "gateway_bloat_p95_ms": dl_gw_bloat_p95,
                "wan_bloat_avg_ms": dl_wan_bloat_avg,
                "wan_bloat_p95_ms": dl_wan_bloat_p95,
            },
            "upload": {
                "tool": "curl.exe",
                "skipped_due_to_download_failure": False,
                "bytes": 52428800,
                "duration_sec": 8.1,
                "throughput_mbps": ul_mbps,
                "error": ul_error,
                "gateway_ping": {
                    "sent": 35,
                    "received": 35,
                    "loss_pct": ul_gw_loss,
                    "min_ms": 1.5,
                    "avg_ms": ul_gw_avg,
                    "p95_ms": ul_gw_p95,
                    "max_ms": 25.0,
                    "jitter_ms": 3.1,
                },
                "wan_ping": {
                    "sent": 35,
                    "received": 35,
                    "loss_pct": ul_wan_loss,
                    "min_ms": 12.0,
                    "avg_ms": ul_wan_avg,
                    "p95_ms": ul_wan_p95,
                    "max_ms": 44.0,
                    "jitter_ms": 4.0,
                },
                "gateway_bloat_avg_ms": ul_gw_bloat_avg,
                "gateway_bloat_p95_ms": ul_gw_bloat_p95,
                "wan_bloat_avg_ms": ul_wan_bloat_avg,
                "wan_bloat_p95_ms": ul_wan_bloat_p95,
            },
        }

    return {
        "schema_version": "2.0.0",
        "generated_at_utc": generated_at_utc,
        "anonymized": False,
        "platform": {
            "os": "Windows",
            "os_version": "10.0.26100",
            "hostname": "WORKSTATION-PRIVATE",
            "script_version": "2.0.0",
        },
        "egress_routing": {
            "active_interface": egress_iface,
            "interface_type": egress_type,
            "local_ip": "192.168.1.42",
            "gateway_ip": "192.168.1.1",
            "link_speed_mbps": 1201,
            "matches_wifi_adapter": matches_wifi_adapter,
            "warning": egress_warning,
        },
        "wifi_link": {
            "interface_name": "Wi-Fi",
            "description": "Realtek 8852BE Wireless LAN WiFi 6 PCI-E NIC",
            "state": "connected",
            "ssid": "MyHomeSSID_5G",
            "bssid": "AA:BB:CC:11:22:33",
            "band": band,
            "channel": channel,
            "channel_width_mhz": channel_width_mhz,
            "is_dfs": is_dfs,
            "radio_type": radio_type,
            "authentication": authentication,
            "cipher": cipher,
            "cipher_warning": cipher_warning,
            "signal_percent": signal,
            "rssi_dbm": rssi_dbm,
            "receive_rate_mbps": rx_mbps,
            "transmit_rate_mbps": tx_mbps,
            "interface_errors": {
                "rx_errors": 0,
                "tx_errors": 0,
                "rx_discards": 1,
                "tx_discards": 0,
            },
            "background_traffic_delta": {
                "sample_sec": 3,
                "rx_kbps": 12.4,
                "tx_kbps": 3.1,
            },
        },
        "rf_scan": {
            "active_scan_triggered": True,
            "total_bssids": 12,
            "competitor_bssids": 11,
            "networks_truncated": False,
            "low_scan_warning": low_scan_warning,
            "band_2_4ghz": {"ch1": 2, "ch6": 3, "ch11": 2, "other": 0, "total": 7},
            "band_5ghz": {"non_dfs_36_48": 3, "dfs_52_144": 1, "upper_149_plus": 0, "total": 4},
            "band_6ghz": {"total": 1},
            "obss_5ghz_80mhz": {
                "own_block": "36-48",
                "blocks": {
                    "36-48": {"bssid_count": 3, "max_signal_percent": 95, "max_channel_utilization_pct": 57},
                    "52-64": {"bssid_count": 1, "max_signal_percent": 40, "max_channel_utilization_pct": None},
                    "100-112": {"bssid_count": 0, "max_signal_percent": None, "max_channel_utilization_pct": None},
                    "116-128": {"bssid_count": 0, "max_signal_percent": None, "max_channel_utilization_pct": None},
                    "132-144": {"bssid_count": 0, "max_signal_percent": None, "max_channel_utilization_pct": None},
                    "149-165": {"bssid_count": 0, "max_signal_percent": None, "max_channel_utilization_pct": None},
                },
                "stronger_or_equal_competitors_in_own_block": [],
                "recommended_cleanest_block": "100-112",
                "obss_warning": obss_warning,
            },
            "networks": [
                {
                    "ssid": "MyHomeSSID_5G",
                    "bssid": "aa-bb-cc-11-22-33",
                    "band": "5 GHz",
                    "channel": 48,
                    "signal_percent": 85,
                    "rssi_dbm": -66,
                    "radio_type": "802.11ax",
                    "authentication": "WPA2-Personal",
                    "cipher": "CCMP",
                    "channel_utilization_pct": 22,
                    "is_own": True,
                },
                {
                    "ssid": "NeighborAlpha",
                    "bssid": "11:22:33:44:55:66",
                    "band": "5 GHz",
                    "channel": 36,
                    "signal_percent": 95,
                    "rssi_dbm": -52,
                    "radio_type": "802.11ax",
                    "authentication": "WPA2-Personal",
                    "cipher": "CCMP",
                    "channel_utilization_pct": 57,
                    "is_own": False,
                },
                {
                    "ssid": "<hidden>",
                    "bssid": "33:44:55:66:77:88",
                    "band": "2.4 GHz",
                    "channel": 6,
                    "signal_percent": 60,
                    "rssi_dbm": -75,
                    "radio_type": "802.11n",
                    "authentication": "WPA2-Personal",
                    "cipher": "CCMP",
                    "channel_utilization_pct": None,
                    "is_own": False,
                },
            ],
        },
        "adapter_hardware": {
            "bus_type": bus_type,
            "driver_version": driver_version,
            "driver_date": "2024-07-15",
            "driver_provider": "Realtek Semiconductor Corp.",
            "driver_installed_at": "2026-02-23",
            "hardware_id": "PCI\\VEN_10EC&DEV_B852",
            "power_management": {
                "wireless_power_saving_ac": "Maximum Performance",
                "wireless_power_saving_dc": "Unknown",
                "pcie_aspm_ac": "Off",
                "usb_selective_suspend_ac": selective_suspend,
                "usb_selective_suspend_dc": "Unknown",
                "pnp_capabilities": 24,
                "fast_startup_enabled": False,
                "registry_power_keys": {"LpsEn": "0", "IpsEn": "0", "LpsWowEn": "0", "L1Support": None},
            },
            "advanced_properties": {},
            "offloads": {"rsc_ipv4": False, "rsc_ipv6": False, "lso_v2_ipv4": True},
            "combo_bluetooth": {
                "present": True,
                "name": "Realtek Bluetooth Adapter",
                "driver_version": "1.10.1060.3001",
                "driver_date": "2024-06-10",
            },
            "usb_details": {
                "applicable": usb_applicable,
                "bus_speed": usb_bus_speed,
                "is_usb3_capable_hub": True if usb_applicable else None,
                "bottleneck_detected": usb_bottleneck,
            },
        },
        "system_and_filters": {
            "ndis_third_party_filters": [],
            "vpn_and_tunnel": {
                "active_vpn_detected": vpn_detected,
                "active_interfaces": ["WireGuard"] if vpn_detected else [],
                "running_vpn_or_qos_services": ["WireGuardTunnel"] if vpn_detected else [],
            },
            "wlan_events": {
                "window_recent_hours": 24,
                "window_baseline_days": 14,
                "counts_24h": {
                    "8002": 0,
                    "8003": wlan_events_24h_8003,
                    "11004": 0,
                    "11006": 0,
                    "system_driver_resets": 0,
                },
                "counts_14d_baseline": {
                    "8002": 1,
                    "8003": 2,
                    "11004": 0,
                    "11006": 0,
                    "system_driver_resets": 0,
                },
                "rssi_255_crash_detected": rssi_255_crash,
                "handshake_timeout_0x48005_detected": handshake_0x48005,
                "recent_samples": [
                    {
                        "time_created": "2026-11-29T18:00:00Z",
                        "log": "WLAN-AutoConfig",
                        "id": 8003,
                        "reason_code": "0x0",
                        "rssi": None,
                        "message": "Disconnected from aa:bb:cc:11:22:33 via ISP 203.0.113.45\nNetwork SSID: PastPrivateNet_5G",
                    }
                ],
            },
        },
        "baseline_latency": {
            "ping_count": 20,
            "gateway": {
                "target": "192.168.1.1",
                "sent": gw_sent,
                "received": gw_sent if gw_loss == 0.0 else max(0, gw_sent - 1),
                "loss_pct": gw_loss,
                "min_ms": 1.0,
                "avg_ms": gw_avg,
                "p95_ms": gw_p95,
                "max_ms": 4.0,
                "jitter_ms": gw_jitter,
                "tcp_fallback_ms": None,
            },
            "wan": {
                "target": "1.1.1.1",
                "sent": 20,
                "received": 20,
                "loss_pct": wan_loss,
                "min_ms": 11.0,
                "avg_ms": wan_avg,
                "p95_ms": wan_p95,
                "max_ms": 18.0,
                "jitter_ms": wan_jitter,
            },
        },
        "mtu_probe": {
            "target": "192.168.1.1",
            "payload_1400_loss_pct": 0.0,
            "payload_1472_df_loss_pct": 25.0 if mtu_issue else 0.0,
            "fragmentation_or_phy_issue": mtu_issue,
        },
        "dns_benchmark": {
            "uncached_random_subdomain": True,
            "resolvers": [
                {"name": "System/Gateway", "ip": "203.0.113.53", "avg_ms": dns_avg, "min_ms": 10.0, "max_ms": 15.0, "failures": 0},
                {"name": "Cloudflare", "ip": "1.1.1.1", "avg_ms": 11.0, "min_ms": 9.0, "max_ms": 14.0, "failures": 0},
            ],
        },
        "load_test": load_test,
    }


class TestAnonymizeText(unittest.TestCase):
    def test_masks_macs_deterministically_and_case_insensitively(self) -> None:
        raw = "AP1 AA:BB:CC:DD:EE:FF, AP2 11-22-33-44-55-66, again aa-bb-cc-dd-ee-ff"
        out = format_report.anonymize_text(raw)
        self.assertNotIn("AA:BB:CC:DD:EE:FF", out)
        self.assertNotIn("11-22-33-44-55-66", out)
        self.assertIn("AP1 xx:xx:xx:xx:xx:01", out)
        self.assertIn("AP2 xx:xx:xx:xx:xx:02", out)
        self.assertIn("again xx:xx:xx:xx:xx:01", out)

    def test_masks_public_ips_and_preserves_private_and_well_known_dns(self) -> None:
        raw = (
            "GW 192.168.1.1, LAN 10.0.0.5, CORP 172.16.0.9, LOOP 127.0.0.1, "
            "LL 169.254.10.20, CGNAT 100.64.1.2, CF 1.1.1.1, G 8.8.8.8, Q9 9.9.9.9, "
            "ISP1 203.0.113.10, ISP2 198.51.100.20, ISP1_AGAIN 203.0.113.10"
        )
        out = format_report.anonymize_text(raw)
        for preserved in (
            "192.168.1.1",
            "10.0.0.5",
            "172.16.0.9",
            "127.0.0.1",
            "169.254.10.20",
            "100.64.1.2",
            "1.1.1.1",
            "8.8.8.8",
            "9.9.9.9",
        ):
            self.assertIn(preserved, out)
        self.assertNotIn("203.0.113.10", out)
        self.assertNotIn("198.51.100.20", out)
        self.assertIn("ISP1 [PUBLIC_IP_01]", out)
        self.assertIn("ISP2 [PUBLIC_IP_02]", out)
        self.assertIn("ISP1_AGAIN [PUBLIC_IP_01]", out)

    def test_masks_public_ipv6_and_preserves_local_ipv6(self) -> None:
        raw = "local fe80::1 ula fd12:3456:789a::1 pub 2001:db8:85a3:0:0:8a2e:370:7334"
        out = format_report.anonymize_text(raw)
        self.assertIn("fe80::1", out)
        self.assertIn("fd12:3456:789a::1", out)
        self.assertNotIn("2001:db8:85a3", out)
        self.assertIn("[PUBLIC_IP_01]", out)

    def test_idempotent_and_empty_input(self) -> None:
        self.assertEqual(format_report.anonymize_text(""), "")
        already = "MAC xx:xx:xx:xx:xx:01 IP [PUBLIC_IP_01]"
        self.assertEqual(format_report.anonymize_text(already), already)


class TestAnonymizeReport(unittest.TestCase):
    def test_anonymize_report_v2_deep_copies_and_masks_sensitive_fields(self) -> None:
        original = _sample_report()
        snapshot = copy.deepcopy(original)

        masked = format_report.anonymize_report(original)

        # Original must not be mutated
        self.assertEqual(original, snapshot)
        self.assertTrue(masked["anonymized"])

        # Hostname redacted
        self.assertEqual(masked["platform"]["hostname"], "[REDACTED_HOST]")

        # Own Wi-Fi link
        self.assertEqual(masked["wifi_link"]["ssid"], "Own_WiFi")
        self.assertEqual(masked["wifi_link"]["bssid"], "xx:xx:xx:xx:xx:01")
        self.assertEqual(masked["wifi_link"]["description"], "Realtek 8852BE Wireless LAN WiFi 6 PCI-E NIC")

        # RF scan networks
        nets = masked["rf_scan"]["networks"]
        self.assertEqual(nets[0]["ssid"], "Own_WiFi")
        self.assertEqual(nets[0]["bssid"], "xx:xx:xx:xx:xx:01")
        self.assertEqual(nets[1]["ssid"], "Neighbor_01")
        self.assertEqual(nets[1]["bssid"], "xx:xx:xx:xx:xx:02")
        self.assertEqual(nets[2]["ssid"], "<hidden>")

        # WLAN events recent_samples
        ev_msg = masked["system_and_filters"]["wlan_events"]["recent_samples"][0]["message"]
        self.assertIn("xx:xx:xx:xx:xx:01", ev_msg)
        self.assertNotIn("203.0.113.45", ev_msg)
        self.assertIn("[PUBLIC_IP_01]", ev_msg)
        self.assertNotIn("PastPrivateNet_5G", ev_msg)
        self.assertIn("Network SSID: [REDACTED_SSID]", ev_msg)

        # DNS benchmark public IP masked, Cloudflare preserved
        self.assertEqual(masked["dns_benchmark"]["resolvers"][0]["ip"], "[PUBLIC_IP_02]")
        self.assertEqual(masked["dns_benchmark"]["resolvers"][1]["ip"], "1.1.1.1")

        # Idempotency
        masked_twice = format_report.anonymize_report(masked)
        self.assertEqual(masked_twice, masked)

    def test_short_ssid_one_char_never_corrupts_realtek_in_free_text(self) -> None:
        """Invariant #3: 1-char SSID 'k' must NEVER turn 'Realtek' into 'RealteNeighbor_XX'."""
        rep = _sample_report()
        rep["wifi_link"]["ssid"] = "k"
        rep["wifi_link"]["description"] = "Realtek 8852BE Wireless LAN WiFi 6 PCI-E NIC"
        rep["rf_scan"]["networks"].append(
            {
                "ssid": "k",
                "bssid": "44:55:66:77:88:99",
                "band": "2.4 GHz",
                "channel": 1,
                "signal_percent": 40,
                "rssi_dbm": -80,
                "radio_type": "802.11n",
                "authentication": "WPA2-Personal",
                "cipher": "CCMP",
                "channel_utilization_pct": None,
                "is_own": False,
            }
        )
        rep["rf_scan"]["networks"].append(
            {
                "ssid": "e",
                "bssid": "55:66:77:88:99:aa",
                "band": "2.4 GHz",
                "channel": 11,
                "signal_percent": 35,
                "rssi_dbm": -82,
                "radio_type": "802.11n",
                "authentication": "WPA2-Personal",
                "cipher": "CCMP",
                "channel_utilization_pct": None,
                "is_own": False,
            }
        )
        rep["system_and_filters"]["wlan_events"]["recent_samples"][0]["message"] = (
            "Realtek 8852BE link reset on network\nSSID: k"
        )

        masked = format_report.anonymize_report(rep)

        # Structured SSID fields are masked
        self.assertEqual(masked["wifi_link"]["ssid"], "Own_WiFi")
        # Free-text 'Realtek' is completely intact!
        self.assertEqual(masked["wifi_link"]["description"], "Realtek 8852BE Wireless LAN WiFi 6 PCI-E NIC")
        ev_msg = masked["system_and_filters"]["wlan_events"]["recent_samples"][0]["message"]
        self.assertIn("Realtek 8852BE", ev_msg)
        self.assertNotIn("RealteNeighbor", ev_msg)
        self.assertNotIn("RealteOwn_WiFi", ev_msg)
        # Explicit SSID: field is still redacted
        self.assertIn("SSID: [REDACTED_SSID]", ev_msg)


class TestPingAndDeltaInvariants(unittest.TestCase):
    def test_sent_zero_forces_loss_pct_none(self) -> None:
        """Invariant #1: sent == 0 -> loss_pct is None (never 100%)."""
        self.assertIsNone(format_report.compute_loss_pct(0, 0))
        self.assertEqual(format_report.compute_loss_pct(20, 19), 5.0)

        norm = format_report.normalize_ping_stats({"sent": 0, "received": 0, "loss_pct": 100.0})
        self.assertIsNone(norm["loss_pct"])

        rep = _sample_report(gw_sent=0, gw_loss=100.0)
        md = format_report.render_markdown(rep)
        self.assertNotIn("Idle Packet Loss to Gateway (100", md)
        self.assertIn("| Gateway (`192.168.1.1`) | 0/0 | N/A |", md)

    def test_negative_delta_never_contains_plus_minus(self) -> None:
        """Invariant #2: never produce '+-X.XX ms'."""
        self.assertEqual(format_report._fmt_delta(-73.55, " ms"), "-73.55 ms")
        self.assertEqual(format_report._fmt_delta(12.5, " ms"), "+12.50 ms")
        self.assertEqual(format_report._fmt_delta(-0.0, " ms"), "0.00 ms")

        rep = _sample_report(
            dl_gw_bloat_avg=-4.25,
            dl_gw_bloat_p95=-12.5,
            ul_wan_bloat_avg=-73.55,
            ul_wan_bloat_p95=-10.0,
        )
        md = format_report.render_markdown(rep)
        self.assertNotIn("+-", md)
        self.assertIn("-73.55 ms", md)
        self.assertIn("-4.25 ms", md)


class TestRenderMarkdown(unittest.TestCase):
    def test_render_v2_alerts_egress_tkip_obss_low_scan_and_upload_error(self) -> None:
        rep = _sample_report(
            matches_wifi_adapter=False,
            egress_iface="Ethernet",
            egress_type="ethernet",
            egress_warning="Default route is via Ethernet, not Wi-Fi.",
            cipher="TKIP",
            cipher_warning="Legacy TKIP cipher limits throughput to 54 Mbps.",
            low_scan_warning="Only 1 BSSID visible; Windows Location Services may be disabled.",
            obss_warning="Stronger neighbor on block 36-48; switch AP to 100-112.",
            rssi_255_crash=True,
            handshake_0x48005=True,
            wlan_events_24h_8003=3,
            mtu_issue=True,
            ul_mbps=None,
            ul_error="curl: (28) Operation timed out after 30001 ms",
        )
        md = format_report.render_markdown(format_report.anonymize_report(rep))

        # Header & v2 sections
        self.assertIn("# Wi-Fi & Network Audit Report (Windows 10.0.26100)", md)
        self.assertIn("## 1. Egress Routing", md)
        self.assertIn("## 2. Active Wi-Fi Link", md)
        self.assertIn("## 3. RF Spectrum & Neighbor Congestion", md)
        self.assertIn("### 5 GHz 80 MHz OBSS Analysis", md)
        self.assertIn("## 4. Adapter Hardware, Power & Offloads", md)
        self.assertIn("## 5. System Filters, VPN & WLAN Events", md)
        self.assertIn("## 6. Idle Baseline Latency & MTU Probe", md)
        self.assertIn("## 7. Uncached DNS Benchmark", md)
        self.assertIn("## 8. Load Test & Bufferbloat", md)

        # Prominent alerts
        self.assertIn("Egress Routing Mismatch", md)
        self.assertIn("> **WARNING:** Egress interface `Ethernet` (ethernet) does NOT match the Wi-Fi adapter.", md)
        self.assertIn("TKIP", md)
        self.assertIn("Legacy TKIP cipher limits throughput", md)
        self.assertIn("Only 1 BSSID visible", md)
        self.assertIn("Stronger neighbor on block 36-48", md)
        self.assertIn("100-112", md)
        self.assertIn("RSSI=255 Crash Signature Detected:** True", md)
        self.assertIn("Handshake Timeout (0x48005) Detected:** True", md)
        self.assertIn("6 GHz competing APs:** Total=1", md)
        self.assertIn("-66 dBm", md)
        self.assertIn("RX 12.4 kbps / TX 3.1 kbps", md)
        self.assertIn("Error: curl: (28) Operation timed out after 30001 ms", md)
        self.assertNotIn("+-", md)

    def test_render_skipped_load_and_minimal_report(self) -> None:
        skipped = format_report.anonymize_report(_sample_report(skip_load=True))
        md_skipped = format_report.render_markdown(skipped)
        self.assertIn("_Skipped._", md_skipped)

        md_empty = format_report.render_markdown({})
        self.assertIn("# Wi-Fi & Network Audit Report (unknown)", md_empty)
        self.assertIn("N/A", md_empty)


class TestCompareReports(unittest.TestCase):
    def test_compare_v2_status_recovered_packet_loss_and_metadata(self) -> None:
        before = format_report.anonymize_report(
            _sample_report(
                channel=52,
                is_dfs=True,
                radio_type="802.11ac",
                cipher="TKIP",
                driver_version="6001.15.120.0",
                signal=55,
                rssi_dbm=-78,
                rx_mbps=300.0,
                tx_mbps=240.0,
                bus_type="USB",
                usb_applicable=True,
                usb_bus_speed="High-Speed (480 Mbps)",
                usb_bottleneck=True,
                wlan_events_24h_8003=4,
                gw_avg=12.5,
                gw_p95=28.0,
                gw_jitter=3.5,
                gw_loss=2.0,
                wan_avg=25.0,
                wan_p95=42.0,
                wan_jitter=4.0,
                dns_avg=38.0,
                dl_mbps=180.0,
                dl_gw_p95=65.0,
                dl_gw_loss=5.0,
                dl_wan_p95=90.0,
                dl_wan_loss=2.5,
                dl_gw_bloat_avg=45.0,
                dl_wan_bloat_avg=60.0,
                ul_mbps=None,
                ul_error="curl: (28) timeout",
                ul_gw_loss=None,
                generated_at_utc="2026-11-29T18:00:00Z",
            )
        )
        after = format_report.anonymize_report(
            _sample_report(
                channel=36,
                is_dfs=False,
                radio_type="802.11ax",
                cipher="CCMP",
                driver_version="6001.15.161.0",
                signal=82,
                rssi_dbm=-62,
                rx_mbps=1201.0,
                tx_mbps=1201.0,
                bus_type="USB",
                usb_applicable=True,
                usb_bus_speed="SuperSpeed (5 Gbps)",
                usb_bottleneck=False,
                wlan_events_24h_8003=0,
                gw_avg=3.0,
                gw_p95=6.0,
                gw_jitter=0.4,
                gw_loss=0.0,
                wan_avg=25.0,
                wan_p95=30.0,
                wan_jitter=1.0,
                dns_avg=14.0,
                dl_mbps=520.0,
                dl_gw_p95=14.0,
                dl_gw_loss=0.0,
                dl_wan_p95=35.0,
                dl_wan_loss=0.0,
                dl_gw_bloat_avg=8.0,
                dl_wan_bloat_avg=12.0,
                ul_mbps=300.0,
                ul_gw_loss=0.0,
                generated_at_utc="2026-11-29T19:00:00Z",
            )
        )

        md = format_report.compare_reports(before, after)
        self.assertIn("| Metric | Before | After | Delta | Status |", md)
        self.assertIn("| Radio Type | 802.11ac | 802.11ax | Changed | Changed |", md)
        self.assertIn("| Cipher | TKIP | CCMP | Changed | Improved |", md)
        self.assertIn("| DriverVersion | 6001.15.120.0 | 6001.15.161.0 | Changed | Changed |", md)
        self.assertIn("| USB Bus Speed | High-Speed (480 Mbps) | SuperSpeed (5 Gbps) | Changed | Changed |", md)
        self.assertIn("| WLAN Events (24h) | 4 | 0 | -4.00 | Improved |", md)
        self.assertIn("| Idle Gateway Jitter | 3.5 ms | 0.4 ms | -3.10 ms | Improved |", md)
        self.assertIn("| Idle WAN Avg Latency | 25.0 ms | 25.0 ms | 0 ms | Unchanged |", md)
        self.assertIn("| Download Gateway Loaded RTT P95 | 65.0 ms | 14.0 ms | -51.00 ms | Improved |", md)
        self.assertIn("| Download Gateway Packet Loss | 5.0% | 0.0% | -5.00% | Improved |", md)
        self.assertIn("| Download WAN Packet Loss | 2.5% | 0.0% | -2.50% | Improved |", md)
        # N/A -> value MUST be labeled Recovered
        self.assertIn("| Upload Throughput | N/A | 300.0 Mbps | Recovered | Recovered |", md)
        self.assertIn("| Upload Gateway Packet Loss | N/A | 0.0% | Recovered | Recovered |", md)
        self.assertNotIn("+-", md)

    def test_compare_reports_regressed_and_missing_values(self) -> None:
        before = {"wifi_link": {"signal_percent": 80}, "baseline_latency": {"gateway": {"avg_ms": 5.0}}}
        after = {"wifi_link": {"signal_percent": 60}, "baseline_latency": {"gateway": {"avg_ms": 15.0}}}
        md = format_report.compare_reports(before, after)
        self.assertIn("| Wi-Fi Signal | 80% | 60% | -20.00% | Regressed |", md)
        self.assertIn("| Idle Gateway Avg Latency | 5.0 ms | 15.0 ms | +10.00 ms | Regressed |", md)
        self.assertIn("| Download Throughput | N/A | N/A | N/A | N/A |", md)
        self.assertNotIn("USB Bus Speed", md)


class TestFormatReportCLI(unittest.TestCase):
    def test_cli_anonymize_render_compare_with_out_flag_and_auto_mkdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            before_raw = tmp_path / "before_raw.json"
            after_raw = tmp_path / "after_raw.json"
            before_raw.write_text(json.dumps(_sample_report(signal=55)), encoding="utf-8")
            after_raw.write_text(json.dumps(_sample_report(signal=85, channel=36, is_dfs=False)), encoding="utf-8")

            # 1. anonymize JSON -> nested --out path
            anon_out = tmp_path / "nested" / "before_anon.json"
            rc = format_report.main(["anonymize", str(before_raw), "--out", str(anon_out)])
            self.assertEqual(rc, 0)
            anon_data = json.loads(anon_out.read_text(encoding="utf-8"))
            self.assertTrue(anon_data["anonymized"])
            self.assertEqual(anon_data["wifi_link"]["ssid"], "Own_WiFi")

            # 2. anonymize --text
            raw_txt = tmp_path / "raw.txt"
            raw_txt.write_text("MAC AA:BB:CC:11:22:33 IP 203.0.113.77", encoding="utf-8")
            txt_out = tmp_path / "clean.txt"
            rc = format_report.main(["anonymize", "--text", str(raw_txt), "-o", str(txt_out)])
            self.assertEqual(rc, 0)
            cleaned = txt_out.read_text(encoding="utf-8")
            self.assertIn("xx:xx:xx:xx:xx:01", cleaned)
            self.assertIn("[PUBLIC_IP_01]", cleaned)

            # 3. render --anonymize
            md_out = tmp_path / "rendered" / "report.md"
            rc = format_report.main(["render", "--anonymize", str(before_raw), "--output", str(md_out)])
            self.assertEqual(rc, 0)
            rendered = md_out.read_text(encoding="utf-8")
            self.assertIn("Own_WiFi", rendered)
            self.assertNotIn("MyHomeSSID_5G", rendered)

            # 4. compare via subprocess using --out
            cmp_out = tmp_path / "reports" / "comparison.md"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SCRIPTS_DIR / "format_report.py"),
                    "compare",
                    str(before_raw),
                    str(after_raw),
                    "--out",
                    str(cmp_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            cmp_text = cmp_out.read_text(encoding="utf-8")
            self.assertIn("| Wi-Fi Signal | 55% | 85% | +30.00% | Improved |", cmp_text)

    def test_cli_stdout_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw_txt = Path(tmp) / "in.txt"
            raw_txt.write_text("Host 198.51.100.5", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = format_report.main(["anonymize", "--text", str(raw_txt)])
            self.assertEqual(rc, 0)
            self.assertIn("[PUBLIC_IP_01]", buf.getvalue())


class TestLiveBugRegressions(unittest.TestCase):
    def test_idle_vpn_services_do_not_trigger_active_vpn_alert(self) -> None:
        report = _sample_report(vpn_detected=False)
        report["system_and_filters"]["vpn_and_tunnel"]["running_vpn_or_qos_services"] = [
            "CloudflareWARP (Cloudflare One Client)",
            "SEVPNCLIENT (SoftEther VPN Client)",
        ]
        md = format_report.render_markdown(report)
        self.assertNotIn("**Active VPN/Tunnel Detected:**", md)
        self.assertIn("- **Active VPN / Tunnel Detected:** False", md)
        self.assertIn(
            "- **Running VPN / QoS Services:** CloudflareWARP (Cloudflare One Client), SEVPNCLIENT (SoftEther VPN Client)",
            md,
        )

    def test_ndis_filters_none_vs_third_party_rendering(self) -> None:
        clean_report = _sample_report()
        clean_report["system_and_filters"]["ndis_third_party_filters"] = []
        md_clean = format_report.render_markdown(clean_report)
        self.assertNotIn("**Third-Party NDIS Filters Active", md_clean)
        self.assertIn("- **Third-Party NDIS Filters:** None", md_clean)

        dirty_report = _sample_report()
        dirty_report["system_and_filters"]["ndis_third_party_filters"] = [
            "cfos_ndis (cFosSpeed Driver)",
            "npcap (Npcap Packet Driver)",
        ]
        md_dirty = format_report.render_markdown(dirty_report)
        self.assertIn("**Third-Party NDIS Filters Active (2):** cfos_ndis (cFosSpeed Driver), npcap (Npcap Packet Driver).", md_dirty)
        self.assertIn("- **Third-Party NDIS Filters:** cfos_ndis (cFosSpeed Driver), npcap (Npcap Packet Driver)", md_dirty)

    def test_windows_ndis_and_vpn_filtering_logic(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows-only PowerShell behavior check")

        ps_exe = shutil.which("powershell") or shutil.which("pwsh")
        if not ps_exe:
            self.skipTest("PowerShell not available")

        script_path = SCRIPTS_DIR / "audit_windows.ps1"
        ps_harness = f"""
$ErrorActionPreference = 'Stop'
$src = Get-Content -LiteralPath '{script_path}' -Raw
$marker = '# ============================================================================' + "`n" + '# Main Execution'
$idx = $src.IndexOf($marker)
if ($idx -lt 0) {{ $idx = $src.IndexOf('# Main Execution') }}
if ($idx -lt 0) {{ throw 'Main Execution marker not found' }}
$defs = $src.Substring(0, $idx)
$defs = [regex]::Replace($defs, '(?ms)^\\[CmdletBinding\\(\\)\\]\\s*param\\(.*?^\\)\\s*', '')
. ([ScriptBlock]::Create($defs))

function Get-WinEvent {{ return @() }}
function Get-NetAdapterBinding {{
    return @(
        [pscustomobject]@{{ Enabled = $true; ComponentID = 'ms_l2bridge'; DisplayName = 'Bridge Driver' }},
        [pscustomobject]@{{ Enabled = $true; ComponentID = 'ms_l1vhlwf'; DisplayName = 'Nested Network Virtualization' }},
        [pscustomobject]@{{ Enabled = $true; ComponentID = 'vms_pp'; DisplayName = 'Hyper-V Extensible Virtual Switch' }},
        [pscustomobject]@{{ Enabled = $true; ComponentID = 'cfos_ndis'; DisplayName = 'cFosSpeed Filter' }}
    )
}}
function Get-Service {{
    return @(
        [pscustomobject]@{{ Name = 'CloudflareWARP'; DisplayName = 'Cloudflare One Client'; Status = 'Running' }},
        [pscustomobject]@{{ Name = 'SEVPNCLIENT'; DisplayName = 'SoftEther VPN Client'; Status = 'Running' }}
    )
}}

# Case 1: Direct Wi-Fi egress, idle VPN services, no routed VPN adapter
function Get-NetAdapter {{
    return @([pscustomobject]@{{ Name = 'Wi-Fi'; InterfaceDescription = 'Test WiFi 6 NIC'; ifIndex = 10; Status = 'Up' }})
}}
function Get-NetRoute {{
    return @([pscustomobject]@{{ InterfaceIndex = 10; DestinationPrefix = '0.0.0.0/0'; NextHop = '192.168.1.1' }})
}}
function Get-NetIPAddress {{
    return @([pscustomobject]@{{ InterfaceIndex = 10; IPAddress = '192.168.1.10' }})
}}
$resIdle = Get-SystemAndFiltersAudit -InterfaceName 'Wi-Fi' -EgressInterfaceName 'Wi-Fi' -EgressInterfaceType 'wifi'

# Case 2: Active WireGuard tunnel routing default traffic
function Get-NetAdapter {{
    return @(
        [pscustomobject]@{{ Name = 'Wi-Fi'; InterfaceDescription = 'Test WiFi 6 NIC'; ifIndex = 10; Status = 'Up' }},
        [pscustomobject]@{{ Name = 'wg0'; InterfaceDescription = 'WireGuard Tunnel'; ifIndex = 22; Status = 'Up' }}
    )
}}
function Get-NetRoute {{
    return @(
        [pscustomobject]@{{ InterfaceIndex = 10; DestinationPrefix = '0.0.0.0/0'; NextHop = '192.168.1.1' }},
        [pscustomobject]@{{ InterfaceIndex = 22; DestinationPrefix = '0.0.0.0/0'; NextHop = '0.0.0.0' }}
    )
}}
function Get-NetIPAddress {{
    return @(
        [pscustomobject]@{{ InterfaceIndex = 10; IPAddress = '192.168.1.10' }},
        [pscustomobject]@{{ InterfaceIndex = 22; IPAddress = '10.66.66.2' }}
    )
}}
$resActive = Get-SystemAndFiltersAudit -InterfaceName 'Wi-Fi' -EgressInterfaceName 'wg0' -EgressInterfaceType 'vpn_or_tunnel'

[ordered]@{{
    idle_ndis   = @($resIdle.ndis_third_party_filters)
    idle_vpn    = $resIdle.vpn_and_tunnel.active_vpn_detected
    idle_svcs   = @($resIdle.vpn_and_tunnel.running_vpn_or_qos_services)
    active_vpn  = $resActive.vpn_and_tunnel.active_vpn_detected
    active_if   = @($resActive.vpn_and_tunnel.active_interfaces)
}} | ConvertTo-Json -Depth 5 -Compress
"""
        proc = subprocess.run(
            [ps_exe, "-NoProfile", "-Command", ps_harness],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"PowerShell harness failed:\n{proc.stderr}\n{proc.stdout}")
        data = json.loads(proc.stdout.strip())
        self.assertEqual(data["idle_ndis"], ["cfos_ndis (cFosSpeed Filter)"])
        self.assertFalse(data["idle_vpn"])
        self.assertEqual(len(data["idle_svcs"]), 2)
        self.assertTrue(data["active_vpn"])
        self.assertEqual(data["active_if"], ["wg0 (WireGuard Tunnel)"])


if __name__ == "__main__":
    unittest.main()
