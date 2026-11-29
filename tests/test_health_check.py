# Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Unit tests for the vendor-agnostic network health-check engine (`health_check.py`)."""

from net_docu_crawler.health_check import evaluate_health_checks, render_health_check_markdown
from net_docu_crawler.quality_gates import evaluate_quality_gates


def _rule_ids(audit: dict) -> set[str]:
    return {f["rule_id"] for f in audit["findings"]}


def test_optics_and_interface_counter_rules():
    dev = {
        "hostname": "CORE-1",
        "ip": "10.0.0.1",
        "status": "success",
        "record_class": "crawled_infra",
        "device_persona": "router",
        "optics": [
            {
                "port": "Te0/0/0/0",
                "rx_power_dbm": -25.4,
                "tx_power_dbm": -12.1,
                "bias_ma": 92.0,
                "temperature_c": 78.5,
                "voltage_v": 3.05,
            }
        ],
        "interfaces_detail": {
            "Te0/0/0/0": {"status": "up", "crc_errors": 14, "in_drops": 250},
        },
        "routes": [{"subnet": "0.0.0.0/0", "protocol": "static", "next_hop": "10.0.0.254", "interface": "Te0/0/0/0"}],
    }
    audit = evaluate_health_checks([dev])
    ids = _rule_ids(audit)
    assert {"OPT-001", "OPT-002", "OPT-003", "OPT-004", "OPT-005", "OPT-007", "OPT-008"} <= ids


def test_stp_mac_and_lag_rules():
    sw_a = {
        "hostname": "SW-A",
        "ip": "10.0.0.10",
        "status": "success",
        "record_class": "crawled_infra",
        "device_persona": "switch",
        "stp": {
            "enabled": True,
            "vlans": {"10": {"root_bridge": "0011.2233.4455", "ports": {"Gi1/0/1": {"state": "BKN*PVID_Inc"}}}},
        },
        "neighbors": [
            {"local_port": "Gi1/0/2", "remote_device": "SW-B", "remote_port": "Gi1/0/2", "device_type": "switch"},
            {"local_port": "Gi1/0/3", "remote_device": "SW-B", "remote_port": "Gi1/0/3", "device_type": "switch"},
        ],
        "ports": {
            "Gi1/0/2": {
                "oper_state": "up",
                "stp_state": "BLK",
                "stp_role": "Altn",
                "mtu": 9000,
                "speed_operational": "10Gb/s",
                "duplex": "Full",
            },
            "Gi1/0/3": {"oper_state": "up", "lag_id": "Po1", "lacp_mode": "passive"},
            "Gi1/0/4": {"oper_state": "up", "lag_id": "Po1", "lacp_mode": "passive"},
        },
        "mac_table": [
            {"vlan": "10", "mac": "aa:bb:cc:dd:ee:01", "interface": "Gi1/0/10"},
            {"vlan": "10", "mac": "aa:bb:cc:dd:ee:01", "interface": "Gi1/0/11"},
        ],
    }
    sw_b = {
        "hostname": "SW-B",
        "ip": "10.0.0.11",
        "status": "success",
        "record_class": "crawled_infra",
        "device_persona": "switch",
        "stp": {"enabled": True, "vlans": {"10": {"root_bridge": "aabb.ccdd.eeff", "ports": {}}}},
        "neighbors": [
            {"local_port": "Gi1/0/2", "remote_device": "SW-A", "remote_port": "Gi1/0/2", "device_type": "switch"},
            {"local_port": "Gi1/0/3", "remote_device": "SW-A", "remote_port": "Gi1/0/3", "device_type": "switch"},
        ],
        "ports": {
            "Gi1/0/2": {"oper_state": "up", "mtu": 1500, "speed_operational": "1Gb/s", "duplex": "Half"},
            "Gi1/0/3": {"oper_state": "up", "lag_id": "Po1", "lacp_mode": "passive"},
        },
    }
    audit = evaluate_health_checks([sw_a, sw_b])
    ids = _rule_ids(audit)
    assert {"STP-001", "STP-002", "STP-003", "MAC-001", "LAG-001", "LAG-002", "MTU-001", "SPD-001"} <= ids


def test_bgp_routing_security_fhrp_and_hygiene_rules():
    r1 = {
        "hostname": "RTR-1",
        "ip": "10.0.0.1",
        "status": "success",
        "record_class": "crawled_infra",
        "device_persona": "router",
        "mgmt_method": "Telnet",
        "l3_interfaces": [{"interface": "Gi0/0", "ip_address": "10.0.0.1/30"}],
        "raw_config": (
            "router bgp 65001\n"
            "username admin privilege 15 secret 0 pass\n"
            "snmp-server community public RO\n"
            "crypto isakmp policy 10\n"
            "crypto ipsec transform-set TS esp-3des esp-md5-hmac\n"
            "line vty 0 4\n"
            " transport input telnet\n"
        ),
        "services": {"tacacs_servers": [], "radius_servers": []},
        "routing_peers": [
            {
                "protocol": "bgp",
                "neighbor_ip": "10.0.0.2",
                "remote_as": "65999",
                "state": "Idle",
                "prefixes_received": 0,
            },
        ],
        "vrfs": [{"name": "CORP", "import_rts": ["65001:100"], "export_rts": ["65001:100"]}],
        "routes": [
            {"subnet": "10.10.0.0/24", "protocol": "connected", "vrf": "default"},
            {"subnet": "10.10.0.0/24", "protocol": "bgp", "vrf": "CORP"},
        ],
        "fhrp": [{"protocol": "HSRP", "interface": "Gi0/1", "group": "10", "state": "Active", "vip": "10.10.10.1"}],
        "neighbors": [
            {"local_port": "Gi0/0", "remote_device": "RTR-2", "remote_port": "Gi0/0", "device_type": "router"}
        ],
        "ports": {
            "Gi0/0": {"oper_state": "up", "description": ""},
            "Gi0/2": {"oper_state": "down", "description": ""},
        },
    }
    r2 = {
        "hostname": "RTR-2",
        "ip": "10.0.0.2",
        "status": "success",
        "record_class": "crawled_infra",
        "device_persona": "router",
        "l3_interfaces": [{"interface": "Gi0/0", "ip_address": "10.0.0.2/30"}],
        "raw_config": "router bgp 65002\n",
        "routing_peers": [
            {
                "protocol": "bgp",
                "neighbor_ip": "10.0.0.1",
                "remote_as": "65001",
                "state": "Established",
                "prefixes_received": 0,
            },
        ],
        "vrfs": [{"name": "CORP", "import_rts": ["65002:999"], "export_rts": ["65002:999"]}],
        "routes": [{"subnet": "0.0.0.0/0", "protocol": "static"}],
        "fhrp": [{"protocol": "HSRP", "interface": "Gi0/1", "group": "10", "state": "Active", "vip": "10.10.10.1"}],
    }
    audit = evaluate_health_checks([r1, r2])
    ids = _rule_ids(audit)
    assert {
        "BGP-001",
        "BGP-002",
        "BGP-003",
        "BGP-004",
        "RT-001",
        "RT-002",
        "RT-003",
        "SEC-001",
        "SEC-002",
        "SEC-004",
        "SEC-005",
        "HSRP-001",
        "CFG-002",
        "CFG-003",
    } <= ids

    md = render_health_check_markdown(audit)
    assert "# Vendor-Agnostic Network Health Check Report" in md
    assert "`BGP-001`" in md
    assert "`HSRP-001`" in md

    qg = evaluate_quality_gates([r1, r2])
    assert "health_check_summary" in qg
    hc_gate = [g for g in qg["gates"] if g["gate"] == "GATE_HEALTH_CHECK_AUDIT"]
    assert len(hc_gate) == 1 and hc_gate[0]["status"] == "WARN"


def test_p1_p3_system_health_coherent_fec_golden_intent_and_verify_cmds():
    xr_dev = {
        "hostname": "CORE-XR-1",
        "ip": "10.255.0.1",
        "vendor": "Cisco IOS-XR",
        "os_type": "cisco_xr",
        "status": "success",
        "record_class": "crawled_infra",
        "device_persona": "router",
        "optics": [{"port": "0/0/0/0", "pre_fec_ber": 2.5e-2, "post_fec_ber": 1e-9, "q_margin_db": 0.2}],
        "system_health": {
            "cpu_5m_pct": 85.0,
            "memory_used_pct": 91.5,
            "ntp_synced": False,
            "fib_used": 900000,
            "fib_max": 1000000,
            "mac_used": 9000,
            "mac_max": 10000,
            "tcam_used_pct": 88.0,
            "rsp_states": [{"slot": "0/RSP0/CPU0", "state": "online"}, {"slot": "0/RSP1/CPU0", "state": "offline"}],
            "power_supplies": [{"name": "PS0", "status": "ok"}, {"name": "PS1", "status": "fault"}],
            "fans": [{"name": "FanTray0", "status": "absent"}],
        },
        "services": {"ntp_servers": ["10.0.0.10"], "dns_servers": []},
        "routes": [{"subnet": "0.0.0.0/0", "protocol": "static"}],
    }
    golden = {"ntp_servers": ["10.0.0.10", "10.0.0.11"], "dns_servers": ["10.0.0.53"]}
    audit = evaluate_health_checks([xr_dev], golden_policy=golden)
    ids = _rule_ids(audit)
    assert {
        "OPT-006",
        "SEC-003",
        "RES-001",
        "RES-002",
        "RES-003",
        "RES-004",
        "RES-005",
        "HA-001",
        "HA-002",
        "CFG-001",
    } <= ids

    opt6 = next(f for f in audit["findings"] if f["rule_id"] == "OPT-006")
    assert opt6["device_ip"] == "10.255.0.1"
    assert opt6["vendor"] == "Cisco IOS-XR"
    assert opt6["verify_cmd"] == "show controllers optics 0/0/0/0"
    assert opt6["impact"]

    md = render_health_check_markdown(audit)
    assert "## Actionable Verification Playbook (CRITICAL & HIGH)" in md
    assert "show controllers optics 0/0/0/0" in md


def test_no_false_positives_for_none_lag_junos_l2_mtu_and_virtual_absent_psu():
    """Verify real-world test-bed regressions stay clean (lag_id='none', Junos 1514 vs 1500, virtual C9KV absent PSU)."""
    junos = {
        "hostname": "desktop-switch",
        "ip": "192.168.1.3",
        "vendor": "Juniper Networks",
        "model": "ex2300-c-12p",
        "status": "success",
        "record_class": "crawled_infra",
        "device_persona": "switch",
        "neighbors": [
            {"local_port": "ge-0/0/0", "remote_device": "opnsense", "remote_port": "vtnet0", "device_type": "firewall"}
        ],
        "ports": {"ge-0/0/0": {"oper_state": "up", "mtu": 1514, "lag_id": "none", "description": "Uplink"}},
    }
    opnsense = {
        "hostname": "opnsense",
        "ip": "192.168.1.1",
        "vendor": "OPNsense",
        "model": "OPNsense VM",
        "status": "success",
        "record_class": "crawled_infra",
        "device_persona": "firewall",
        "neighbors": [
            {
                "local_port": "vtnet0",
                "remote_device": "desktop-switch",
                "remote_port": "ge-0/0/0",
                "device_type": "switch",
            }
        ],
        "ports": {"vtnet0": {"oper_state": "up", "mtu": 1500, "lag_id": "none", "description": "LAN"}},
        "routes": [{"subnet": "0.0.0.0/0", "protocol": "static"}],
    }
    c9kv = {
        "hostname": "CAT9k_AO",
        "ip": "198.51.100.162",
        "vendor": "Cisco Systems",
        "model": "C9KV-UADP-8P",
        "status": "success",
        "record_class": "crawled_infra",
        "device_persona": "switch",
        "system_health": {"power_supplies": [{"name": "PS1", "status": "absent"}, {"name": "PS2", "status": "absent"}]},
    }
    audit = evaluate_health_checks([junos, opnsense, c9kv])
    ids = _rule_ids(audit)
    assert "LAG-001" not in ids
    assert "LAG-002" not in ids
    assert "MTU-001" not in ids
    assert "HA-002" not in ids


def test_discovery_coverage_rules_disc001_and_disc002():
    """Verify DISC-001 (uncrawled infra neighbor) and DISC-002 (unauthenticated target) link to failed_hosts.json."""
    crawled_sw = {
        "hostname": "MikroTik",
        "ip": "192.168.1.251",
        "vendor": "MikroTik",
        "status": "success",
        "record_class": "crawled_infra",
        "device_persona": "router",
        "neighbors": [
            {
                "local_port": "ether1",
                "remote_device": "Cisco-Test-Router",
                "remote_port": "FastEthernet0",
                "remote_ip": "192.168.1.250",
                "remote_mac": "78:da:6e:a2:4f:df",
                "device_type": "router",
                "platform": "Cisco 891",
            },
            {
                "local_port": "ether3",
                "remote_device": "Desk-Phone-1",
                "remote_ip": "192.168.1.50",
                "device_type": "phone",
                "platform": "Polycom",
            },
        ],
        "routes": [{"subnet": "0.0.0.0/0", "protocol": "static"}],
    }
    unauth_sw = {
        "hostname": "SW-2920-24G",
        "ip": "10.10.10.1",
        "vendor": "HP ProCurve",
        "mac_address": "38:63:bb:57:ca:40",
        "status": "unauthenticated",
        "record_class": "unauthenticated_infra",
    }
    audit = evaluate_health_checks([crawled_sw, unauth_sw])
    ids = _rule_ids(audit)
    assert "DISC-001" in ids
    assert "DISC-002" in ids
    disc1 = [f for f in audit["findings"] if f["rule_id"] == "DISC-001"]
    assert len(disc1) == 1
    assert disc1[0]["device"] == "Cisco-Test-Router"
    assert disc1[0]["device_ip"] == "192.168.1.250"

    md = render_health_check_markdown(audit)
    assert "[failed_hosts.json](./failed_hosts.json)" in md
    assert "[manual_followup_report.md](./manual_followup_report.md)" in md


def test_extended_routing_isolation_and_storage_fabrics_rt004_rt005():
    sw = {
        "hostname": "SAN-SW-01",
        "ip": "192.168.1.10",
        "vendor": "Cisco",
        "device_type": "switch",
        "status": "success",
        "vlans": {
            "10": {"name": "Users_Routed", "status": "active"},
            "100": {"name": "FCoE_Fabric_A", "status": "active"},
            "101": {"name": "iSCSI_SAN_B", "status": "active"},
            "200": {"name": "Mystery_VLAN", "status": "active"},
        },
        "l3_interfaces": [
            {"interface": "Vlan10", "ip_address": "10.10.10.1/24", "status": "up", "protocol": "up"},
            {
                "interface": "Vlan50",
                "ip_address": "10.50.0.1/24",
                "status": "up",
                "protocol": "up",
                "description": "iSCSI Storage",
            },
            {
                "interface": "Vlan60",
                "ip_address": "10.60.0.1/24",
                "status": "up",
                "protocol": "up",
                "description": "Lab Segment",
            },
        ],
        # No default route -> Vlan50 (iSCSI -> INFO) and Vlan60 (generic -> LOW) are isolated
        "routes": [{"subnet": "10.50.0.0/24", "protocol": "connected"}],
    }
    audit = evaluate_health_checks([sw])
    rt004 = {f["interface"]: f for f in audit["findings"] if f["rule_id"] == "RT-004"}
    assert "VLAN 10" not in rt004  # Routed via Vlan10 SVI
    assert rt004["VLAN 100"]["severity"] == "INFO"
    assert "Fibre Channel / Storage Fabric" in rt004["VLAN 100"]["title"]
    assert rt004["VLAN 101"]["severity"] == "INFO"
    assert "IP Storage / SAN" in rt004["VLAN 101"]["title"]
    assert rt004["VLAN 200"]["severity"] == "LOW"

    rt005 = {f["interface"]: f for f in audit["findings"] if f["rule_id"] == "RT-005"}
    assert rt005["Vlan50"]["severity"] == "INFO"
    assert rt005["Vlan60"]["severity"] == "LOW"
    assert audit["summary"]["info_count"] >= 3

    md = render_health_check_markdown(audit)
    assert "**INFO (Advisory)**" in md


def test_extended_routing_loops_static_return_igp_and_l3_conflicts_rt006_to_rt010():
    fw = {
        "hostname": "EDGE-FW",
        "ip": "192.168.1.1",
        "vendor": "OPNsense",
        "device_type": "firewall",
        "status": "success",
        "l3_interfaces": [
            {"interface": "igb0", "ip_address": "192.168.1.1/24", "status": "up", "protocol": "up"},
            {"interface": "igb1", "ip_address": "10.99.0.1/24", "status": "up", "protocol": "up"},
            {"interface": "igb2", "ip_address": "10.77.0.1/24", "status": "down", "protocol": "down"},
        ],
        "routes": [
            {"subnet": "0.0.0.0/0", "protocol": "static", "next_hop": "203.0.113.1"},
            # Circular loop with CORE-RTR on 10.88.0.0/24
            {"subnet": "10.88.0.0/24", "protocol": "static", "next_hop": "192.168.1.2"},
            # Static route with unreachable next-hop
            {"subnet": "10.200.0.0/24", "protocol": "static", "next_hop": "172.31.99.99"},
            # Static route pointing out down interface
            {"subnet": "10.201.0.0/24", "protocol": "static", "interface": "igb2"},
            # Intentional null/blackhole route must NOT trigger RT-007
            {"subnet": "10.254.0.0/24", "protocol": "static", "interface": "Null0"},
        ],
        "routing_peers": [
            {"protocol": "ospf", "neighbor_ip": "192.168.1.2", "state": "EXSTART/BDR"},
            {"protocol": "ospf", "neighbor_ip": "192.168.1.3", "state": "2WAY/DROTHER"},
            {"protocol": "ospf", "neighbor_ip": "192.168.1.4", "state": "FULL/DR"},
        ],
    }
    core = {
        "hostname": "CORE-RTR",
        "ip": "192.168.1.2",
        "vendor": "Cisco",
        "device_type": "router",
        "status": "success",
        "l3_interfaces": [
            # Unequal mask (/25 vs /24 on EDGE-FW) -> RT-010 mask mismatch
            {"interface": "GigabitEthernet0/0", "ip_address": "192.168.1.2/25", "status": "up", "protocol": "up"},
            # Duplicate host IP with EDGE-FW igb1 -> RT-010 duplicate IP
            {"interface": "GigabitEthernet0/1", "ip_address": "10.99.0.1/24", "status": "up", "protocol": "up"},
            # Downstream subnet with no return route on EDGE-FW -> RT-008
            {"interface": "Vlan30", "ip_address": "10.30.0.1/24", "status": "up", "protocol": "up"},
        ],
        "routes": [
            {"subnet": "0.0.0.0/0", "protocol": "static", "next_hop": "192.168.1.1"},
            # Circular loop back to EDGE-FW on 10.88.0.0/24
            {"subnet": "10.88.0.0/24", "protocol": "static", "next_hop": "192.168.1.1"},
        ],
    }

    audit = evaluate_health_checks([fw, core])
    ids = _rule_ids(audit)
    assert "RT-006" in ids
    assert "RT-007" in ids
    assert "RT-008" in ids
    assert "RT-009" in ids
    assert "RT-010" in ids

    rt007_ifaces = [f["interface"] for f in audit["findings"] if f["rule_id"] == "RT-007"]
    assert "10.200.0.0/24" in rt007_ifaces
    assert "igb2" in rt007_ifaces
    assert "10.254.0.0/24" not in rt007_ifaces  # Null0 ignored

    rt009 = [f for f in audit["findings"] if f["rule_id"] == "RT-009"]
    assert len(rt009) == 1
    assert rt009[0]["interface"] == "192.168.1.2"  # Only EXSTART flagged, not 2WAY/DROTHER or FULL

    rt010_sevs = {f["severity"] for f in audit["findings"] if f["rule_id"] == "RT-010"}
    assert {"CRITICAL", "HIGH"}.issubset(rt010_sevs)
