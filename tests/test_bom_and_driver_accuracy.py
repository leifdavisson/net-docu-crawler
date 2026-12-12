# Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Regression tests for BOM port-capacity accuracy, HP YA PoE parsing, Junos chassis capacity, and vendor hints."""

import csv
import json
from unittest.mock import MagicMock, patch

import oui_lookup
import report_generator
from net_docu_crawler import crawler
from net_docu_crawler.drivers.detector import _match_vendor_from_oui
from net_docu_crawler.drivers.hpprocurve import HPProCurveDriver
from net_docu_crawler.drivers.juniper import (
    JuniperDriver,
    _parse_junos_chassis_port_capacity_json,
    _parse_junos_chassis_port_capacity_text,
)


def test_hpprocurve_ya_poe_parses_total_used_power_and_falls_back_to_port_sum():
    """HP 2530 YA.* firmware prints `Total Used Power : 13 W +/- 6W` in `show power-over-ethernet`."""
    brief_out = """
 Status and Counters - Port Power Status

  PoE   | Power  Power    Alloc Alloc Actual Configured  Detection   Power Pre-std
  Port  | Enable Priority By    Power Power  Type        Status      Class Detect
  ----- + ------ -------- ----- ----- ------ ----------- ----------- ----- ------
  1     | Yes    low      usage 17 W  0.0 W              Searching   0     off
  3     | Yes    low      usage 17 W  3.2 W              Delivering  3     off
  4     | Yes    low      usage 17 W  5.0 W              Delivering  3     off
  5     | Yes    low      usage 17 W  4.3 W              Delivering  3     off
"""
    sys_poe_with_used = """
 Status and Counters - System Power Status

 Chassis power-over-ethernet:

  Total Available Power  :   67 W
  Total Used Power       :   13 W +/- 6W
  Total Remaining Power  :   54 W
"""
    conn = MagicMock()
    conn.send_command.side_effect = [brief_out, sys_poe_with_used]

    drv = HPProCurveDriver(ip="192.0.2.41", username="admin", password="pw")
    poe = drv.get_poe(conn)
    assert poe["total_power_watts"] == 67.0
    assert poe["used_power_watts"] == 13.0
    assert poe["available_power_watts"] == 54.0
    assert poe["poe_delivering_ports"] == 3

    # Fallback: if `show power-over-ethernet` omits Used Power, sum per-port actual draw (never 0.0)
    sys_poe_budget_only = """
 Chassis power-over-ethernet:
  Total Available Power  :  382 W
"""
    conn2 = MagicMock()
    conn2.send_command.side_effect = [brief_out, sys_poe_budget_only]
    poe2 = drv.get_poe(conn2)
    assert poe2["total_power_watts"] == 382.0
    assert poe2["used_power_watts"] == 12.5
    assert poe2["available_power_watts"] == 369.5


def test_juniper_chassis_hardware_port_capacity_json_and_text():
    """Parse exact physical port counts and Virtual Chassis member counts from `show chassis hardware`."""
    ex4600_chassis = {
        "chassis-module": [
            {
                "name": [{"data": "FPC 0"}],
                "description": [{"data": "EX4600-40F"}],
                "chassis-sub-module": [
                    {"name": [{"data": "CPU"}], "description": [{"data": "FPC CPU"}]},
                    {"name": [{"data": "PIC 0"}], "description": [{"data": "24x10G-4x40G"}]},
                ],
            }
        ]
    }
    assert _parse_junos_chassis_port_capacity_json(ex4600_chassis) == (28, 1)

    ex4100_stack_chassis = {
        "chassis-module": [
            {
                "name": [{"data": f"FPC {idx}"}],
                "description": [{"data": "EX4100-48MP-CHAS"}],
                "chassis-sub-module": [
                    {"name": [{"data": "PIC 0"}], "description": [{"data": "16x100M/1G/2.5G, 32x10M/100M/1G Base-T"}]},
                    {"name": [{"data": "PIC 1"}], "description": [{"data": "4x1G/10G/25G SFP/SFP+/SFP28"}]},
                    {"name": [{"data": "PIC 2"}], "description": [{"data": "4x1G/10G SFP/SFP+"}]},
                ],
            }
            for idx in (0, 1)
        ]
    }
    assert _parse_junos_chassis_port_capacity_json(ex4100_stack_chassis) == (112, 2)

    ex3400_text = """
Hardware inventory:
Item             Version  Part number  Serial number     Description
Chassis                                EX0000000001      EX3400-48P
FPC 0            REV 08   650-059883   EX0000000001      EX3400-48P
  CPU                     BUILTIN      BUILTIN           FPC CPU
  PIC 0                   BUILTIN      BUILTIN           48x10/100/1000 Base-T
  PIC 1          REV 08   650-059883   EX0000000001      2x40G QSFP
  PIC 2          REV 08   650-059883   EX0000000001      4x10G SFP/SFP+
"""
    assert _parse_junos_chassis_port_capacity_text(ex3400_text) == (54, 1)

    # End-to-end JuniperDriver.get_version populates chassis_physical_ports & stack_members
    ver_json = json.dumps(
        {
            "software-information": [
                {
                    "host-name": [{"data": "CORE-EX4600-EXAMPLE"}],
                    "product-model": [{"data": "ex4600-40f"}],
                    "junos-version": [{"data": "17.3R3-S4.2"}],
                }
            ]
        }
    )
    hw_json = json.dumps(
        {
            "chassis-inventory": [
                {
                    "chassis": [
                        {
                            "serial-number": [{"data": "EX4600EXAMPLE1"}],
                            "description": [{"data": "EX4600-40F"}],
                            **ex4600_chassis,
                        }
                    ]
                }
            ]
        }
    )
    conn = MagicMock()
    conn.send_command.side_effect = [ver_json, hw_json, "Public base address 00:53:00:01:02:03"]
    drv = JuniperDriver(ip="198.51.100.2", username="admin", password="pw")
    info = drv.get_version(conn)
    assert info["chassis_physical_ports"] == 28
    assert info["stack_members"] == 1


def test_bom_and_utilization_exclude_non_data_ports_and_use_junos_chassis_capacity(tmp_path):
    """Verify BOM excludes me0/irb/ae0, resolves Junos empty SFP cages, and sizes stacks/modular cores accurately."""
    ex4600_ints = {f"ge-0/0/{i}": {"status": "up"} for i in range(11)}
    ex4600_ints.update({f"xe-0/0/{i}": {"status": "up"} for i in (1, 2, 22)})
    ex4600_ints["irb"] = {"status": "up"}  # logical L3 pseudo-interface must be excluded

    ex3400_ints = {f"ge-0/0/{i}": {"status": "up" if i < 20 else "down"} for i in range(48)}
    ex3400_ints["ge-0/2/0"] = {"status": "up"}
    ex3400_ints["me0"] = {"status": "down"}  # OOB mgmt port must be excluded
    ex3400_ints["ae0"] = {"status": "up"}  # logical LAG must be excluded

    stack_ints = {f"ge-0/0/{i}": {"status": "up" if i < 24 else "down"} for i in range(48)}
    stack_ints.update({f"ge-1/0/{i}": {"status": "up" if i < 24 else "down"} for i in range(48)})
    stack_ints["xe-1/2/0"] = {"status": "up"}
    stack_ints["me0"] = {"status": "down"}

    chassis_ints = {f"A{i}": {"status": "up" if i <= 3 else "down"} for i in range(1, 5)}
    chassis_ints.update({f"C{i}": {"status": "up"} for i in range(1, 5)})
    for slot in ("B", "D", "E", "F", "G", "H"):
        for p in range(1, 25):
            chassis_ints[f"{slot}{p}"] = {"status": "up" if p <= 15 else "down"}

    devices = {
        "198.51.100.2": {
            "hostname": "SITE-CORE-1",
            "vendor": "Juniper Networks",
            "model": "ex4600-40f",
            "device_type": "switch",
            "status": "success",
            "interfaces_detail": ex4600_ints,
            "optics": [{"port": f"ge-0/0/{i}", "type": "SFP-SX"} for i in range(14)],
            "poe": {"total_power_watts": 0.0, "used_power_watts": 0.0, "poe_delivering_ports": 0},
        },
        "198.51.100.11": {
            "hostname": "SITE-ACC-1",
            "vendor": "Juniper Networks",
            "model": "ex3400-48p",
            "device_type": "switch",
            "status": "success",
            "interfaces_detail": ex3400_ints,
            "optics": [{"port": "ge-0/2/0", "type": "SFP-SX"}],
            "poe": {"total_power_watts": 740.0, "used_power_watts": 72.0, "poe_delivering_ports": 19},
        },
        "198.51.100.20": {
            "hostname": "SITE-STACK-1",
            "vendor": "Juniper Networks",
            "model": "ex4100-48mp",
            "device_type": "switch",
            "status": "success",
            "interfaces_detail": stack_ints,
            "optics": [{"port": "xe-1/2/0", "type": "SFP+-10G-LR"}],
            "poe": {"total_power_watts": 3240.0, "used_power_watts": 100.0, "poe_delivering_ports": 40},
        },
        "192.0.2.1": {
            "hostname": "HQ-CORE-5412",
            "vendor": "HP ProCurve / ArubaOS-S",
            "model": "HP 5412zl",
            "device_type": "switch",
            "status": "success",
            "interfaces_detail": chassis_ints,
            "optics": [{"port": f"A{i}", "type": "10GbE-SR"} for i in range(1, 8)],
            "poe": {"total_power_watts": 900.0, "used_power_watts": 135.0, "poe_delivering_ports": 44},
        },
    }

    bom_csv = tmp_path / "bom.csv"
    report_generator.generate_bom_hardware_sizing(devices, str(bom_csv), target_vendor="juniper")
    with open(bom_csv, encoding="utf-8") as f:
        rows = {r["Hostname"]: r for r in csv.DictReader(f)}

    assert rows["SITE-CORE-1"]["Total Ports"] == "28"
    assert rows["SITE-CORE-1"]["Active Ports"] == "14"
    assert rows["SITE-CORE-1"]["Recommended SKU"] == "EX4600-40F"

    assert rows["SITE-ACC-1"]["Total Ports"] == "54"
    assert rows["SITE-ACC-1"]["Active Ports"] == "21"  # 20 copper + 1 SFP (me0 and ae0 excluded)
    assert rows["SITE-ACC-1"]["Recommended SKU"] == "EX3400-48P"

    assert rows["SITE-STACK-1"]["Total Ports"] == "112"
    assert rows["SITE-STACK-1"]["Active Ports"] == "49"
    assert rows["SITE-STACK-1"]["Recommended SKU"] == "2x EX4100-48MP"

    assert rows["HQ-CORE-5412"]["Total Ports"] == "152"
    assert rows["HQ-CORE-5412"]["Active Ports"] == "97"
    assert rows["HQ-CORE-5412"]["Recommended SKU"] == "1x EX4400-24X + 3x EX4100-48MP"

    util_lines = "\n".join(report_generator._render_port_utilization_section(devices))
    assert "| SITE-CORE-1 | 14 | 28 | 50.0% |" in util_lines
    assert "| SITE-ACC-1 | 21 | 54 | 38.9% |" in util_lines


def test_juniper_oui_and_lldp_neighbor_vendor_hints_resolve_without_blind_spray():
    """Verify EX3400/EX4100/EX4600 OUIs and LLDP neighbor hints resolve Juniper before blind driver spraying."""
    for mac in ("20:d8:0b:00:00:01", "c0:03:80:00:00:02", "38:6d:ed:00:00:03"):
        vendor_oui = oui_lookup.lookup_oui(mac)
        assert vendor_oui == "Juniper Networks"
        assert _match_vendor_from_oui(vendor_oui) == "juniper"

    # HPE ProCurve OUIs stay Hewlett Packard Enterprise so Tier 2 banner differentiates ProCurve vs iLO/CX
    assert oui_lookup.lookup_oui("f0:92:1c:00:00:01") == "Hewlett Packard Enterprise"
    assert _match_vendor_from_oui("Hewlett Packard Enterprise") == "unknown"

    crawled = [
        {
            "status": "success",
            "neighbors": [
                {
                    "remote_ip": "198.51.100.81",
                    "remote_port": "ge-0/2/0",
                    "platform": "JunOS-Discovered",
                    "device_type": "switch",
                },
                {
                    "remote_ip": "198.51.100.90",
                    "remote_port": "50",
                    "platform": "Hewlett Packard Enterprise",
                    "device_type": "switch",
                },
            ],
        }
    ]
    hints = crawler.extract_neighbor_vendor_hints(crawled)
    assert hints["198.51.100.81"] == "juniper"
    assert hints["198.51.100.90"] == "hpprocurve"

    # _identify_port_vendor applies neighbor_vendor_hint when OUI/banner are unknown, never overriding explicit hint
    with (
        patch.object(crawler, "detect_vendor_range", return_value=("unknown", "SSH-2.0-OpenSSH_7.5")),
        patch.object(crawler, "probe_http_fingerprint", return_value=None),
        patch.object(crawler, "probe_appliance_ports", return_value=[]),
        patch.object(crawler, "classify_non_network_appliance", return_value=None),
    ):
        cand, _banner, _app, _probed, _fp = crawler._identify_port_vendor(
            "198.51.100.81",
            22,
            "ssh",
            "00:53:00:00:00:81",
            "",
            "unknown",
            5,
            False,
            True,
            None,
            "",
            neighbor_vendor_hint="juniper",
        )
        assert cand == "juniper"


def test_tls_x509_org_and_issuer_identify_juniper_when_cn_is_bare_serial():
    """Verify X.509 Subject O/OU and Issuer identify vendor even when CN is only a serial number."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import Encoding
    from cryptography.x509.oid import NameOID

    from net_docu_crawler.drivers.detector import infer_vendor_from_http, probe_http_fingerprint

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Juniper Networks"),
            x509.NameAttribute(NameOID.COMMON_NAME, "EX3400EXAMPLE01"),
        ]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    der_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(priv, hashes.SHA256())
        .public_bytes(Encoding.DER)
    )

    mock_raw_sock = MagicMock()
    mock_tls_sock = MagicMock()
    mock_tls_sock.getpeercert.return_value = der_cert
    mock_tls_sock.recv.side_effect = [b"HTTP/1.0 200 OK\r\n\r\n", b""]
    mock_ctx = MagicMock()
    mock_ctx.wrap_socket.return_value = mock_tls_sock

    with (
        patch("net_docu_crawler.drivers.detector.probe_tcp_port", side_effect=lambda ip, p, timeout=0.7: p == 443),
        patch("net_docu_crawler.drivers.detector.socket.socket", return_value=mock_raw_sock),
        patch("net_docu_crawler.drivers.detector._build_unverified_probe_tls_context", return_value=mock_ctx),
    ):
        fp = probe_http_fingerprint("198.51.100.81")
        assert fp is not None
        assert fp["cert_cn"] == "EX3400EXAMPLE01"
        assert fp["cert_org"] == "Juniper Networks"
        assert "Juniper Networks" in fp["cert_issuer"]
        assert infer_vendor_from_http(fp) == "juniper"


def test_sanity_check_edge_cases_lldp_hints_ex4100_24_pic_spacing_and_oui_paths():
    """Verify edge cases caught by vibe-code-sanity-check: Aruba CX vs HPE, eos boundary, EX4100-24, PIC spacing."""
    import os

    from net_docu_crawler.drivers.juniper import _sum_junos_pic_ports

    # 1. Space-separated Junos PIC specs (`4x SFP+`, `24x 10G`)
    assert _sum_junos_pic_ports("24x 10G SFP+, 4x SFP+") == 28

    # 2. LLDP neighbor hints: Aruba CX must not be stolen by HP ProCurve; HPE ProLiant/phones/videos must not match
    crawled = [
        {
            "status": "success",
            "neighbors": [
                {
                    "remote_ip": "198.51.100.31",
                    "remote_port": "1/1/1",
                    "platform": "Aruba, a Hewlett Packard Enterprise Company",
                    "device_type": "switch",
                },
                {
                    "remote_ip": "198.51.100.32",
                    "remote_port": "eth0",
                    "platform": "Hewlett Packard Enterprise ProLiant Server",
                    "device_type": "switch",
                },
                {
                    "remote_ip": "198.51.100.33",
                    "remote_port": "eth0",
                    "platform": "HD Videos Encoder Appliance",
                    "device_type": "switch",
                },
                {
                    "remote_ip": "198.51.100.34",
                    "remote_port": "eth0",
                    "platform": "Cisco IP Phone 8841",
                    "device_type": "phone",
                },
            ],
        }
    ]
    hints = crawler.extract_neighbor_vendor_hints(crawled)
    assert hints.get("198.51.100.31") == "aruba"
    assert "198.51.100.32" not in hints
    assert "198.51.100.33" not in hints
    assert "198.51.100.34" not in hints

    # 3. EX4100-24MP stays 24-port instead of upsizing to 48-port
    dev_24 = {
        "hostname": "SITE-IDF-24",
        "vendor": "Juniper Networks",
        "model": "ex4100-24mp",
        "device_type": "switch",
        "status": "success",
        "interfaces_detail": {f"ge-0/0/{i}": {"status": "up" if i < 10 else "down"} for i in range(24)},
        "poe": {"total_power_watts": 740.0, "used_power_watts": 45.0, "poe_delivering_ports": 5},
    }
    tot, up, _det, members = report_generator._resolve_physical_port_counts(dev_24)
    assert (tot, up, members) == (32, 10, 1)
    assert (
        report_generator._recommend_replacement_sku(
            dev_24, tot, 740.0, target_vendor="juniper", active_ports=up, stack_members=members
        )
        == "EX4100-24MP"
    )

    # 4. Executive Summary footprint matches physical port counts (not raw len(interfaces_detail))
    metrics = report_generator._collect_discovery_readiness_metrics({"198.51.100.40": dev_24})
    assert metrics["total_ports"] == 32
    assert metrics["up_ports"] == 10

    # 5. Default OUI paths are absolute (safe from any CWD)
    assert os.path.isabs(oui_lookup._MODULE_DIR)


