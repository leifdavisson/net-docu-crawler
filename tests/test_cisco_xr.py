# Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

from unittest.mock import MagicMock, patch

from net_docu_crawler.drivers import (
    DRIVER_REGISTRY,
    DRIVER_VENDOR_MAP,
    CiscoDriver,
    CiscoXRDriver,
    resolve_driver_for_vendor,
)


def _xr_mock_conn():
    conn = MagicMock()
    conn.find_prompt.return_value = "RP/0/0/CPU0:core-xr-01#"

    responses = {
        "show version": (
            "Cisco IOS XR Software, Version 7.9.2\n"
            "Copyright (c) 2013-2023 by Cisco Systems, Inc.\n"
            "cisco ASR9K () processor\n"
            "System uptime is 4 weeks, 2 days\n"
        ),
        "show inventory": (
            'NAME: "Rack 0-Chassis", DESCR: "ASR 9006 4-slot Chassis"\n'
            "PID: ASR-9006-AC, VID: V02, SN: FOX1901ABCD\n\n"
            'NAME: "TenGigE0/0/0/0", DESCR: "Cisco SFP+ 10GBASE-LR"\n'
            "PID: SFP-10G-LR, VID: V01, SN: OPM22011234\n"
        ),
        "show ipv4 interface brief": (
            "Interface                      IP-Address      Status          Protocol Vrf-Name\n"
            "Loopback0                      10.255.0.1      Up              Up       default\n"
            "Bundle-Ether1                  10.10.0.1       Up              Up       default\n"
            "TenGigE0/0/0/0                 unassigned      Up              Up       default\n"
        ),
        "show interfaces": (
            "Loopback0 is up, line protocol is up\n"
            "  Internet address is 10.255.0.1/32\n"
            "Bundle-Ether1 is up, line protocol is up\n"
            "  Hardware is Aggregated Ethernet interface(s), address is 0011.2233.4400\n"
            "  Internet address is 10.10.0.1/30\n"
            "  MTU 9216 bytes, BW 20000000 Kbit\n"
            "TenGigE0/0/0/0 is up, line protocol is up\n"
            "  Hardware is TenGigE, address is 0011.2233.4401\n"
            "  MTU 9216 bytes, BW 10000000 Kbit\n"
        ),
        "show lldp neighbors detail": (
            "Local Interface: TenGigE0/0/0/0\n"
            "Chassis id: 00aa.bbcc.dd01\n"
            "Port id: xe-0/0/0\n"
            "System Name: dist-mx-01\n"
            "System Description: Juniper Networks MX204\n"
            "Management Address: 10.255.0.2\n"
        ),
        "show cdp neighbors detail": "% CDP is not enabled\n",
        "show route": (
            "C    10.10.0.0/30 is directly connected, 4w2d, Bundle-Ether1\n"
            "L    10.10.0.1/32 is directly connected, 4w2d, Bundle-Ether1\n"
            "B    10.255.0.2/32 [200/0] via 10.10.0.2, 2w1d\n"
        ),
        "show arp": (
            "-------------------------------------------------------------------------------\n"
            "0/0/CPU0\n"
            "-------------------------------------------------------------------------------\n"
            "Address         Age        Hardware Addr   State      Type  Interface\n"
            "10.10.0.2       00:05:12   00aa.bbcc.dd02  Dynamic    ARPA  Bundle-Ether1\n"
        ),
        "show hsrp summary": (
            "Interface   Grp  Prio P State   Active addr     Standby addr    Group addr\n"
            "Bundle-Ether1 10 110  P Active  local           10.10.0.3       10.10.0.254\n"
        ),
        "show vrrp summary": "% Invalid input detected at '^' marker.\n",
        "show bundle": (
            "Bundle-Ether1\n"
            "  Status: Up\n"
            "  Local links <active/standby/configured>: 1 / 0 / 1\n"
            "    Port                  State           Port ID         B/W, kbps\n"
            "    TenGigE0/0/0/0        Active          0x8000, 0x0001  10000000\n"
        ),
        "show bgp all all summary": (
            "VRF: default\n"
            "Address Family: IPv4 Unicast\n"
            "Neighbor        Spk    AS MsgRcvd MsgSent   TblVer  InQ OutQ  Up/Down  St/PfxRcd\n"
            "10.255.0.2        0 65001   12345   12340      100    0    0     2w1d        420\n"
            "VRF: CORP_MPLS\n"
            "Address Family: VPNv4 Unicast\n"
            "Neighbor        Spk    AS MsgRcvd MsgSent   TblVer  InQ OutQ  Up/Down  St/PfxRcd\n"
            "10.20.0.2         0 65100     500     502       20    0    0     1d04h        18\n"
        ),
        "show ospf neighbor": "10.255.0.2   1   FULL/  -   00:00:35   10.10.0.2   Bundle-Ether1\n",
        "show isis neighbors": "",
        "show vrf all detail": (
            "VRF CORP_MPLS; RD 65001:100; VPN ID not set\n"
            "  Interfaces:\n"
            "    Bundle-Ether1.100\n"
            "  Address family IPV4 Unicast\n"
            "    Import VPN route-target communities:\n"
            "      RT:65001:100\n"
            "    Export VPN route-target communities:\n"
            "      RT:65001:100\n"
        ),
        "show mpls ldp neighbor brief": (
            "Peer ID          GR  NSR Up Time     Discovery   Addresses  Labels\n"
            "10.255.0.2:0     N   N   2w1d        1           4          128\n"
        ),
        "show mpls ldp interface": "Bundle-Ether1                 Enabled      default\n",
        "show mpls forwarding-table": (
            "Local  Outgoing    Prefix             Outgoing     Next Hop        Bytes\n"
            "24001  Pop         10.255.0.2/32      BE1          10.10.0.2       987654\n"
        ),
        "show running-config": (
            "hostname core-xr-01\n"
            "lldp\n"
            "vrf CORP_MPLS\n"
            " address-family ipv4 unicast\n"
            "  import route-target\n"
            "   65001:100\n"
            "!\n"
        ),
    }
    conn.send_command.side_effect = lambda cmd, **_kw: responses.get(cmd, "")
    return conn


def test_cisco_xr_driver_registered():
    assert DRIVER_REGISTRY["cisco_xr"] is CiscoXRDriver
    assert DRIVER_REGISTRY["iosxr"] is CiscoXRDriver
    assert DRIVER_VENDOR_MAP[CiscoXRDriver] == "cisco_xr"
    assert resolve_driver_for_vendor("cisco_xr") is CiscoXRDriver


def test_cisco_driver_delegates_to_cisco_xr_driver():
    conn = _xr_mock_conn()
    drv = CiscoDriver(ip="10.255.0.1", username="admin", password="pw")
    data = drv.crawl(conn)

    assert data["os_type"] == "cisco_xr"
    assert data["device_persona"] == "router"
    assert data["model"] == "ASR-9006-AC"
    assert data["serial"] == "FOX1901ABCD"
    assert data["hostname"] == "core-xr-01"


def test_cisco_xr_full_telemetry_crawl():
    conn = _xr_mock_conn()
    drv = CiscoXRDriver(ip="10.255.0.1", username="admin", password="pw")
    data = drv.crawl(conn)

    # L3 interfaces with CIDR backfill
    ips = {e["interface"]: e["ip_address"] for e in data["l3_interfaces"]}
    assert ips["Loopback0"] == "10.255.0.1/32"
    assert ips["Bundle-Ether1"] == "10.10.0.1/30"

    # ARP & Neighbors
    assert len(data["arp_table"]) == 1
    assert data["arp_table"][0]["mac_address"] == "00:aa:bb:cc:dd:02"
    assert data["neighbors"][0]["remote_device"] == "dist-mx-01"
    assert data["discovery_protocols"]["lldp"] == "enabled"
    assert data["discovery_protocols"]["cdp"] == "disabled"

    # FHRP & Bundle-Ether L2 operational
    assert data["fhrp"][0]["protocol"] == "HSRP"
    assert data["fhrp"][0]["vip"] == "10.10.0.254"
    assert data["port_profiles"]["TenGigE0/0/0/0"]["lag_id"] == "Bundle-Ether1"

    # Optics
    assert len(data["optics"]) == 1
    assert data["optics"][0]["part_number"] == "SFP-10G-LR"

    # BGP/OSPF peers, VRFs, and MPLS/LDP
    bgp_peers = [p for p in data["routing_peers"] if p["protocol"] == "bgp"]
    assert len(bgp_peers) == 2
    assert bgp_peers[0]["prefixes_received"] == 420
    assert bgp_peers[1]["vrf"] == "CORP_MPLS"

    assert len(data["vrfs"]) == 1
    assert data["vrfs"][0]["name"] == "CORP_MPLS"
    assert data["vrfs"][0]["rd"] == "65001:100"
    assert "Bundle-Ether1.100" in data["vrfs"][0]["interfaces"]

    assert len(data["mpls"]["ldp_neighbors"]) == 1
    assert data["mpls"]["ldp_neighbors"][0]["peer_id"] == "10.255.0.2:0"
    assert data["mpls"]["ldp_interfaces"][0]["status"] == "enabled"
    assert data["mpls"]["forwarding"][0]["local_label"] == "24001"


def test_cisco_xr_netconf_and_gnmi_graceful_fallback():
    drv = CiscoXRDriver(ip="10.255.0.1", username="admin", password="pw", use_netconf=True, use_gnmi=True)
    with patch.dict("sys.modules", {"ncclient": None, "pygnmi": None, "pygnmi.client": None}):
        assert drv.fetch_netconf_operational() == ""
        assert drv.fetch_gnmi_operational() == {}


def test_cisco_xr_xrd_25_3_show_version_and_invalid_inventory_cached():
    """Verify real Cisco XRd 25.3.1 LNT `show version` parsing and `% Invalid input` inventory caching."""
    conn = MagicMock()
    conn.find_prompt.return_value = "RP/0/RP0/CPU0:R1#"
    inv_calls = 0

    def _send(cmd, **_kw):
        nonlocal inv_calls
        if cmd == "show version":
            return (
                "Cisco IOS XR Software, Version 25.3.1 LNT\n"
                "Copyright (c) 2013-2025 by Cisco Systems, Inc.\n\n"
                "cisco XRd Control Plane\n"
                "cisco XRd-CP-C-01 processor with 24GB of memory\n"
                "R1 uptime is 4 weeks, 1 day, 1 hour, 42 minutes\n"
            )
        if cmd == "show inventory":
            inv_calls += 1
            return "% Invalid input detected at '^' marker.\n"
        if cmd == "show ipv4 interface brief":
            return (
                "Interface                      IP-Address      Status          Protocol Vrf-Name\n"
                "Loopback0                      1.1.1.1         Up              Up       default\n"
                "MgmtEth0/RP0/CPU0/0            10.10.20.101    Up              Up       default\n"
                "GigabitEthernet0/0/0/0         192.168.10.1    Up              Down     VRF-A\n"
            )
        if cmd == "show running-config":
            return "hostname R1\n"
        return ""

    conn.send_command.side_effect = _send
    drv = CiscoXRDriver(ip="10.10.20.101", username="cisco", password="pw")
    data = drv.crawl(conn)

    assert data["hostname"] == "R1"
    assert data["firmware"] == "25.3.1"
    assert data["model"] == "XRd-CP-C-01"
    assert data["serial"] == "Unknown"
    assert data["os_type"] == "cisco_xr"
    assert inv_calls == 1
    ips = {e["interface"]: e["ip_address"] for e in data["l3_interfaces"]}
    assert ips == {
        "Loopback0": "1.1.1.1",
        "MgmtEth0/RP0/CPU0/0": "10.10.20.101",
        "GigabitEthernet0/0/0/0": "192.168.10.1",
    }


def test_cisco_xr_qinq_dot1q_second_dot1q_and_l2transport_dot1ad():
    """Verify IOS-XR L3 `second-dot1q` and L2transport `dot1ad` QinQ subinterfaces synthesize qinq_tunnel=True."""
    from net_docu_crawler.migration_parsers import extract_port_profiles
    from net_docu_crawler.trunk_audit import _synthesize_subinterface_profiles

    xr_cfg = (
        "hostname R1\n"
        "interface GigabitEthernet0/0/0/0\n"
        " no shutdown\n"
        "!\n"
        "interface GigabitEthernet0/0/0/0.100\n"
        " encapsulation dot1q 100 second-dot1q 200\n"
        " ipv4 address 10.100.200.1 255.255.255.0\n"
        "!\n"
        "interface GigabitEthernet0/0/0/1.300 l2transport\n"
        " encapsulation dot1ad 300 dot1q 400\n"
        "!\n"
    )
    profs = extract_port_profiles(xr_cfg, vendor="cisco_xr")
    assert profs["GigabitEthernet0/0/0/0"]["qinq_tunnel"] is True
    assert profs["GigabitEthernet0/0/0/0"]["admin_mode"] == "dot1q_tunnel"
    assert profs["GigabitEthernet0/0/0/0"]["is_subinterface_bundle"] is True
    assert profs["GigabitEthernet0/0/0/0"]["trunk_allowed_vlans"] == "100"

    assert profs["GigabitEthernet0/0/0/1"]["qinq_tunnel"] is True
    assert profs["GigabitEthernet0/0/0/1"]["encapsulation"] == "dot1ad"
    assert profs["GigabitEthernet0/0/0/1"]["trunk_allowed_vlans"] == "300"
    assert "GigabitEthernet0/0/0/1.300 l2transport" not in profs

    synth = _synthesize_subinterface_profiles({}, xr_cfg)
    assert synth["GigabitEthernet0/0/0/0"]["qinq_tunnel"] is True
    assert synth["GigabitEthernet0/0/0/1"]["qinq_tunnel"] is True
    assert synth["GigabitEthernet0/0/0/1"]["encapsulation"] == "dot1ad"


def test_cisco_xr_sanitize_whitespace_completion_timestamp_and_missing_newline():
    """Verify `_sanitize_xr_output` strips exec timestamps, whitespace-completion echoes, and missing-newline prompts."""
    from net_docu_crawler.drivers.cisco_xr import _sanitize_xr_output

    noisy = (
        "Sat Nov 28 19:25:00.123 UTC\n"
        "RP/0/RSP0/CPU0:CORE-R1#show \n"
        "RP/0/RSP0/CPU0:CORE-R1#show ipv4 interface brief\n"
        "Loopback0                      1.1.1.1         Up              Up       default\n"
        "MgmtEth0/RP0/CPU0/0            10.10.20.101    Up              Up       defaultRP/0/RSP0/CPU0:CORE-R1#"
    )
    cleaned = _sanitize_xr_output(noisy)
    assert "Sat Nov 28" not in cleaned
    assert "RP/0/RSP0/CPU0:CORE-R1#" not in cleaned
    assert "Loopback0" in cleaned
    assert cleaned.endswith("default")


def test_cisco_xr_cmd_verify_fallback_multi_vrf_rib_arp_and_admin_chassis_serial():
    """Verify cmd_verify=False retry under whitespace completion, multi-VRF RIB/ARP, and 64-bit eXR admin serial fallback."""
    calls: list[tuple[str, dict]] = []

    class _FakeXRConn:
        def find_prompt(self):
            return "RP/0/RP0/CPU0:NCS-PE-01#"

        def send_command(self, cmd, cmd_verify=True):
            calls.append((cmd, {"cmd_verify": cmd_verify}))
            # Simulate `cli whitespace completion` causing ReadTimeout on first cmd_verify=True call
            if cmd == "show version" and cmd_verify:
                raise TimeoutError("Pattern not detected: 'show version' in output")
            responses = {
                "show version": (
                    "Sat Nov 28 19:25:00.123 UTC\n"
                    "Cisco IOS XR Software, Version 7.11.1\n"
                    "cisco NCS-5500 () processor\n"
                    "NCS-PE-01 uptime is 2 weeks, 3 days"
                ),
                "show inventory": "",
                "admin show inventory chassis": (
                    'NAME: "Rack 0", DESCR: "NCS 5508 Chassis"\nPID: NCS-5508, VID: V02, SN: FOC2401EXR9\n'
                ),
                "show route vrf all ipv4": (
                    "VRF: default\n"
                    "C    10.0.0.0/30 is directly connected, 2w3d, Bundle-Ether1\n"
                    "VRF: CUST_A\n"
                    "B    172.16.50.0/24 [200/0] via 10.255.0.9, 1d02h\n"
                ),
                "show arp vrf all": (
                    "VRF: default\n"
                    "0/0/CPU0\n"
                    "10.0.0.2        00:01:02   00aa.bbcc.dd01  Dynamic    ARPA  Bundle-Ether1\n"
                    "VRF: CUST_A\n"
                    "192.168.50.2    00:00:45   00aa.bbcc.dd99  Dynamic    ARPA  Bundle-Ether1.50\n"
                ),
                "show running-config": "hostname NCS-PE-01\n",
            }
            return responses.get(cmd, "")

    drv = CiscoXRDriver(ip="10.255.0.10", username="admin", password="pw")
    drv._delegated_from_cisco = True
    data = drv.crawl(_FakeXRConn())

    # Delegation issued terminal prep commands
    sent_cmds = [c for c, _ in calls]
    assert "terminal width 511" in sent_cmds
    assert "terminal length 0" in sent_cmds
    assert "terminal exec prompt no-timestamp" in sent_cmds

    # Whitespace completion fallback latched cmd_verify=False after show version timeout
    assert drv._use_no_cmd_verify is True
    assert ("show version", {"cmd_verify": False}) in calls

    # 64-bit eXR one-shot `admin show inventory chassis` recovered serial without interactive `admin`
    assert data["serial"] == "FOC2401EXR9"
    assert "admin" not in sent_cmds

    # Multi-VRF RIB & ARP
    routes_by_sub = {r["subnet"]: r for r in data["routes"]}
    assert routes_by_sub["10.0.0.0/30"]["vrf"] == "default"
    assert routes_by_sub["172.16.50.0/24"]["vrf"] == "CUST_A"
    arp_by_ip = {a["ip"]: a for a in data["arp_table"]}
    assert arp_by_ip["10.0.0.2"]["vrf"] == "default"
    assert arp_by_ip["192.168.50.2"]["vrf"] == "CUST_A"


def test_cisco_xr_preconfigure_strip_and_transient_banner_reset_guard():
    """Verify `interface preconfigure` strips prefix and transient pre-auth banner resets are recognized (never auth)."""
    from net_docu_crawler.migration_parsers import extract_port_profiles
    from net_docu_crawler.ssh_compat import _is_transient_banner_reset

    profs = extract_port_profiles("interface preconfigure GigabitEthernet0/0/0/2\n shutdown\n!\n", vendor="cisco_xr")
    assert "GigabitEthernet0/0/0/2" in profs
    assert "preconfigure GigabitEthernet0/0/0/2" not in profs

    assert _is_transient_banner_reset(
        RuntimeError("Error reading SSH protocol banner[Errno 104] Connection reset by peer")
    )
    assert not _is_transient_banner_reset(RuntimeError("Authentication to device failed."))


def test_cisco_xr_prompt_detection_across_rp_rsp_and_lc_nodes():
    """Verify Tier 3 prompt detection recognizes RP, RSP, and LC IOS-XR prompts."""
    from net_docu_crawler.drivers.detector import inspect_prompt_os

    for prompt in (
        "RP/0/0/CPU0:core-xr-01#",
        "RP/0/RSP0/CPU0:asr9k-edge#",
        "RP/0/RP0/CPU0:ncs5500-pe1#",
        "LC/0/0/CPU0:xrv9k-lab#",
    ):
        assert inspect_prompt_os(prompt) == "cisco_xr"


def test_cisco_xr_native_vlan_main_interface_subinterface_and_l2transport_efp():
    """Verify IOS-XR Native VLAN (`dot1q native vlan`, `encapsulation dot1q ... native`, `encapsulation untagged`), EFP ranges, and `bundle id`."""
    from net_docu_crawler.migration_parsers import extract_port_profiles
    from net_docu_crawler.trunk_audit import _synthesize_subinterface_profiles

    xr_cfg = (
        "hostname XR-EDGE-01\n"
        "interface Bundle-Ether1\n"
        " dot1q native vlan 99\n"
        "!\n"
        "interface Bundle-Ether1.10\n"
        " encapsulation dot1q 10\n"
        " ipv4 address 10.10.10.1 255.255.255.0\n"
        "!\n"
        "interface Bundle-Ether1.20\n"
        " encapsulation dot1q 20\n"
        " ipv4 address 10.10.20.1 255.255.255.0\n"
        "!\n"
        "interface TenGigE0/0/0/0\n"
        " bundle id 1 mode active\n"
        "!\n"
        "interface GigabitEthernet0/0/0/1\n"
        " no shutdown\n"
        "!\n"
        "interface GigabitEthernet0/0/0/1.10\n"
        " encapsulation dot1q 10\n"
        "!\n"
        "interface GigabitEthernet0/0/0/1.99\n"
        " encapsulation dot1q 99 native\n"
        "!\n"
        "interface GigabitEthernet0/0/0/2 l2transport\n"
        " no shutdown\n"
        "!\n"
        "interface GigabitEthernet0/0/0/2.1 l2transport\n"
        " encapsulation untagged\n"
        "!\n"
        "interface GigabitEthernet0/0/0/2.10 l2transport\n"
        " encapsulation dot1q 10-12,20\n"
        "!\n"
        "interface GigabitEthernet0/0/0/3.50\n"
        " encapsulation dot1q 50\n"
        "!\n"
    )
    profs = extract_port_profiles(xr_cfg, vendor="cisco_xr")

    # 1. Main-interface `dot1q native vlan 99` merged with subinterfaces
    be1 = profs["Bundle-Ether1"]
    assert be1["mode"] == "trunk"
    assert be1["is_subinterface_bundle"] is True
    assert be1["native_vlan"] == "99"
    assert be1["native_vlan_tagged"] is False
    assert be1["trunk_allowed_vlans"] == "10,20,99"

    # 2. Bundle member `bundle id 1 mode active`
    te0 = profs["TenGigE0/0/0/0"]
    assert te0["lag_group"] == "Bundle-Ether1"
    assert te0["lacp_mode"] == "active"

    # 3. Subinterface `encapsulation dot1q 99 native`
    gi1 = profs["GigabitEthernet0/0/0/1"]
    assert gi1["native_vlan"] == "99"
    assert gi1["native_vlan_tagged"] is False
    assert gi1["trunk_allowed_vlans"] == "10,99"

    # 4. L2transport `encapsulation untagged` + EFP VLAN range/list `10-12,20` + stripped main `l2transport`
    assert "GigabitEthernet0/0/0/2 l2transport" not in profs
    gi2 = profs["GigabitEthernet0/0/0/2"]
    assert gi2["native_vlan"] == "1"
    assert gi2["native_vlan_tagged"] is False
    assert gi2["trunk_allowed_vlans"] == "10,11,12,20"

    # 5. Tagged-only subinterface bundle (no native, no main IP)
    gi3 = profs["GigabitEthernet0/0/0/3"]
    assert gi3["native_vlan"] == "none"
    assert gi3["native_vlan_tagged"] is True
    assert gi3["trunk_allowed_vlans"] == "50"

    # 6. trunk_audit._synthesize_subinterface_profiles parity
    synth = _synthesize_subinterface_profiles({}, xr_cfg)
    assert synth["Bundle-Ether1"]["native_vlan"] == "99"
    assert synth["Bundle-Ether1"]["native_vlan_tagged"] is False
    assert synth["GigabitEthernet0/0/0/2"]["native_vlan"] == "1"
    assert synth["GigabitEthernet0/0/0/2"]["trunk_allowed_vlans"] == "10-12,20"


def test_cisco_xr_trunk_audit_native_vlan_match_and_mismatch():
    """Verify end-to-end trunk_audit detects Native VLAN symmetry (clean) and mismatch (TRK-001) on IOS-XR."""
    from net_docu_crawler.migration_parsers import extract_port_profiles
    from net_docu_crawler.trunk_audit import evaluate_trunk_mismatches

    xr_cfg = (
        "hostname XR-PE-01\n"
        "interface GigabitEthernet0/0/0/0\n"
        " dot1q native vlan 99\n"
        "!\n"
        "interface GigabitEthernet0/0/0/0.10\n"
        " encapsulation dot1q 10\n"
        "!\n"
        "interface GigabitEthernet0/0/0/0.20\n"
        " encapsulation dot1q 20\n"
        "!\n"
    )
    sw_mismatch_cfg = (
        "hostname SW-DIST-01\n"
        "interface GigabitEthernet1/0/1\n"
        " switchport mode trunk\n"
        " switchport trunk native vlan 1\n"
        " switchport trunk allowed vlan 1,10,20,99\n"
        "!\n"
    )
    sw_clean_cfg = (
        "hostname SW-DIST-01\n"
        "interface GigabitEthernet1/0/1\n"
        " switchport mode trunk\n"
        " switchport trunk native vlan 99\n"
        " switchport trunk allowed vlan 10,20,99\n"
        "!\n"
    )

    def _build_pair(sw_cfg: str) -> list[dict]:
        return [
            {
                "hostname": "XR-PE-01",
                "ip": "10.0.0.1",
                "vendor": "Cisco Systems",
                "os_type": "cisco_xr",
                "device_type": "router",
                "raw_config": xr_cfg,
                "interfaces_detail": {"GigabitEthernet0/0/0/0": {"status": "up"}},
                "port_profiles": extract_port_profiles(xr_cfg, vendor="cisco_xr"),
                "neighbors": [
                    {
                        "local_port": "GigabitEthernet0/0/0/0",
                        "remote_device": "SW-DIST-01",
                        "remote_port": "GigabitEthernet1/0/1",
                        "remote_ip": "10.0.0.2",
                    }
                ],
            },
            {
                "hostname": "SW-DIST-01",
                "ip": "10.0.0.2",
                "vendor": "Cisco Systems",
                "os_type": "cisco_ios",
                "device_type": "switch",
                "raw_config": sw_cfg,
                "interfaces_detail": {"GigabitEthernet1/0/1": {"status": "up"}},
                "port_profiles": extract_port_profiles(sw_cfg, vendor="Cisco Systems"),
                "neighbors": [
                    {
                        "local_port": "GigabitEthernet1/0/1",
                        "remote_device": "XR-PE-01",
                        "remote_port": "GigabitEthernet0/0/0/0",
                        "remote_ip": "10.0.0.1",
                    }
                ],
            },
        ]

    mismatch_res = evaluate_trunk_mismatches(_build_pair(sw_mismatch_cfg))
    rule_ids = {f["rule_id"] for f in mismatch_res["findings"]}
    assert "TRK-002" in rule_ids

    clean_res = evaluate_trunk_mismatches(_build_pair(sw_clean_cfg))
    clean_rule_ids = {f["rule_id"] for f in clean_res["findings"]}
    assert "TRK-002" not in clean_rule_ids
    assert clean_res["summary"]["clean_edges"] == 1

    # Tagged-only IOS-XR subinterfaces vs untagged peer switch triggers TRK-003 (Native tagging mismatch)
    xr_tagged_cfg = (
        "hostname XR-PE-01\n"
        "interface GigabitEthernet0/0/0/0.10\n"
        " encapsulation dot1q 10\n"
        "!\n"
        "interface GigabitEthernet0/0/0/0.20\n"
        " encapsulation dot1q 20\n"
        "!\n"
    )
    tagged_pair = _build_pair(sw_clean_cfg)
    tagged_pair[0]["raw_config"] = xr_tagged_cfg
    tagged_pair[0]["port_profiles"] = extract_port_profiles(xr_tagged_cfg, vendor="cisco_xr")
    tagged_res = evaluate_trunk_mismatches(tagged_pair)
    assert "TRK-003" in {f["rule_id"] for f in tagged_res["findings"]}


def test_cisco_xr_services_acls_vrf_config_fallback_and_secret_redaction():
    """Verify IOS-XR services (`domain name-server`, hierarchical `ntp`, `helper-address vrf`), `ipv4/ipv6 access-group ingress|egress`, and secret redaction."""
    from net_docu_crawler.drivers.base import extract_services_from_config, sanitize_raw_config
    from net_docu_crawler.migration_parsers import extract_vrfs_and_acls

    xr_cfg = (
        "hostname XR-CORE-02\n"
        "username admin\n"
        " group root-lr\n"
        " secret 10 $6$hashedsecretvaluehere\n"
        "!\n"
        "domain name-server 8.8.8.8\n"
        "domain name-server vrf MGMT 1.1.1.1\n"
        "ntp\n"
        " server 10.0.0.10\n"
        " server vrf MGMT 10.0.0.11\n"
        "!\n"
        "logging 10.0.0.50 vrf MGMT\n"
        "radius-server host 10.0.0.20 auth-port 1812\n"
        "tacacs-server host 10.0.0.21 port 49\n"
        "snmp-server community SuperSecretRO RO\n"
        "snmp-server host 10.0.0.30 traps version 2c SuperSecretRO\n"
        "dhcp ipv4\n"
        " profile RELAY1 relay\n"
        "  helper-address vrf default 10.0.0.40\n"
        "!\n"
        "vrf EDGE_VPN\n"
        " rd 65001:200\n"
        "!\n"
        "interface TenGigE0/0/0/1\n"
        " vrf EDGE_VPN\n"
        " ipv4 access-group INGRESS_EDGE ingress\n"
        " ipv6 access-group EGRESS_V6 egress\n"
        "!\n"
    )
    svcs = extract_services_from_config(xr_cfg)
    assert svcs["dns_servers"] == ["8.8.8.8", "1.1.1.1"]
    assert svcs["ntp_servers"] == ["10.0.0.10", "10.0.0.11"]
    assert svcs["syslog_servers"] == ["10.0.0.50"]
    assert svcs["radius_servers"] == ["10.0.0.20"]
    assert svcs["tacacs_servers"] == ["10.0.0.21"]
    assert svcs["snmp_servers"] == ["10.0.0.30"]
    assert svcs["dhcp_relays"] == ["10.0.0.40"]

    vrfs, acls = extract_vrfs_and_acls(xr_cfg, vendor="cisco_xr")
    assert len(vrfs) == 1
    assert vrfs[0]["name"] == "EDGE_VPN"
    assert vrfs[0]["rd"] == "65001:200"
    assert "TenGigE0/0/0/1" in vrfs[0]["interfaces"]
    assert acls["TenGigE0/0/0/1"] == {"acl_in": "INGRESS_EDGE", "acl_out": "EGRESS_V6"}

    sanitized = sanitize_raw_config(xr_cfg)
    assert "$6$hashedsecretvaluehere" not in sanitized
    assert "SuperSecretRO" not in sanitized


def test_cisco_xr_wrapped_ipv6_bgp_and_cdp_lldp_dedup_and_timestamp_stripping():
    """Verify wrapped IPv6 BGP peer lines, CDP+LLDP deduplication, and exec timestamp stripping across all XR methods."""
    from net_docu_crawler.drivers.cisco_xr import _parse_xr_bgp_summary

    wrapped_bgp = (
        "VRF: default\n"
        "Address Family: IPv6 Unicast\n"
        "Neighbor        Spk    AS MsgRcvd MsgSent   TblVer  InQ OutQ  Up/Down  St/PfxRcd\n"
        "2001:db8:abcd:1234::1\n"
        "                  0 65101    5000    4990       88    0    0     3d12h        150\n"
    )
    peers = _parse_xr_bgp_summary(wrapped_bgp)
    assert len(peers) == 1
    assert peers[0]["neighbor_ip"] == "2001:db8:abcd:1234::1"
    assert peers[0]["remote_as"] == "65101"
    assert peers[0]["prefixes_received"] == 150

    # Verify timestamps are stripped even in get_neighbors, get_vrfs, and get_running_config
    conn = MagicMock()
    conn.find_prompt.return_value = "RP/0/RP0/CPU0:XR-TS#"
    responses = {
        "show lldp neighbors detail": (
            "Sat Nov 28 19:25:00.123 UTC\n"
            "Local Interface: TenGigE0/0/0/0\n"
            "Chassis id: 00aa.bbcc.dd01\n"
            "Port id: Ethernet1/1\n"
            "System Name: leaf-01\n"
            "System Description: Arista EOS\n"
            "Management Address: 10.255.0.5\n"
        ),
        "show cdp neighbors detail": (
            "Sat Nov 28 19:25:01.000 UTC\n"
            "Device ID: leaf-01\n"
            "Interface: TenGigE0/0/0/0, Port ID (outgoing port): Ethernet1/1\n"
            "Platform: Arista EOS\n"
            "Entry address(es):\n"
            "  IPv4 address: 10.255.0.5\n"
        ),
        "show running-config": "Sat Nov 28 19:25:02.000 UTC\nhostname XR-TS\nlldp\ncdp\n",
    }
    conn.send_command.side_effect = lambda cmd, **_kw: responses.get(cmd, "")
    drv = CiscoXRDriver(ip="10.255.0.20")
    nbrs = drv.get_neighbors(conn)
    assert len(nbrs) == 1  # Deduplicated across LLDP + CDP
    assert nbrs[0]["remote_device"] == "leaf-01"
    cfg = drv.get_running_config(conn)
    assert "Sat Nov 28" not in cfg
    assert "hostname XR-TS" in cfg
    proto = drv.get_discovery_protocols(conn, raw_config=cfg, neighbors=nbrs)
    assert proto["lldp"] == "enabled"
    assert proto["cdp"] == "enabled"


def test_cisco_xr_route_default_fallback_and_schema_v2_telemetry():
    """Verify `show route` default-VRF fallback when `show route vrf all ipv4` omits default, plus Schema v2.1 telemetry."""
    conn = MagicMock()
    conn.find_prompt.return_value = "RP/0/0/CPU0:XR-RIB#"
    responses = {
        "show version": "Cisco IOS XR Software, Version 7.10.2\ncisco ASR9K () processor\nXR-RIB uptime is 1 day\n",
        "show route vrf all ipv4": ("VRF: TENANT_A\nB    10.50.0.0/16 [200/0] via 10.255.0.9, 1d00h\n"),
        "show route": (
            "S*   0.0.0.0/0 [1/0] via 10.0.0.254, 1d00h\n"
            "C    10.0.0.0/24 is directly connected, 1d00h, GigabitEthernet0/0/0/0\n"
        ),
        "show running-config": "% Authorization failed\n",
    }
    conn.send_command.side_effect = lambda cmd, **_kw: responses.get(cmd, "")
    drv = CiscoXRDriver(ip="10.0.0.1")
    data = drv.crawl(conn)

    by_sub = {r["subnet"]: r for r in data["routes"]}
    assert "0.0.0.0/0" in by_sub
    assert by_sub["0.0.0.0/0"]["vrf"] == "default"
    assert by_sub["10.50.0.0/16"]["vrf"] == "TENANT_A"
    assert data["collection_status"]["running_config"] == "command_failed"
    assert data["collection_status"]["stp"] == "not_applicable"
    assert data["collection_status"]["poe"] == "not_applicable"
    assert data["schema_version"] == "2.1"


def test_cisco_xr_optics_dom_ipv6_l2vpn_evpn_and_segment_routing():
    """Verify live optical DOM (`show controllers optics *`), IPv6 L3 interfaces, L2VPN/EVPN MACs & BDs, and Segment Routing SIDs."""
    conn = MagicMock()
    conn.find_prompt.return_value = "RP/0/RP0/CPU0:XR-SPINE-01#"
    responses = {
        "show version": (
            "Cisco IOS XR Software, Version 7.11.2\ncisco NCS-5500 () processor\nXR-SPINE-01 uptime is 3 weeks, 1 day\n"
        ),
        "show inventory": (
            'NAME: "TenGigE0/0/0/0", DESCR: "Cisco SFP+ 10GBASE-LR"\nPID: SFP-10G-LR, VID: V01, SN: OPM22011234\n'
        ),
        "show controllers optics *": (
            "Optics0/0/0/0\n"
            "  Controller State: Up\n"
            "  Transceiver Vendor Details\n"
            "    Form Factor : SFP+\n"
            "    Vendor Name : CISCO-FINISAR\n"
            "    Vendor Part Number : FTLX1471D3BCL-C2\n"
            "    Vendor Serial Number : OPM22011234\n"
            "  DOM Data:\n"
            "    Temperature = 36.25 C\n"
            "    Voltage = 3.29 V\n"
            "    TX Power = -2.15 dBm\n"
            "    RX Power = -4.10 dBm\n"
            "Optics0/0/0/1\n"
            "  Controller State: Up\n"
            "  Transceiver Vendor Details\n"
            "    Form Factor : QSFP28\n"
            "    Vendor Name : CISCO-INNOLIGHT\n"
            "    Vendor Part Number : TR-FC85S-NCI\n"
            "    Vendor Serial Number : INL23049999\n"
            "  DOM Data:\n"
            "    Temperature = 41.00 C\n"
            "    Voltage = 3.32 V\n"
            "    Transmit Power = -1.05 dBm\n"
            "    Receive Power = -2.80 dBm\n"
        ),
        "show ipv4 interface brief": (
            "Interface                      IP-Address      Status          Protocol Vrf-Name\n"
            "Loopback0                      10.255.0.1      Up              Up       default\n"
        ),
        "show ipv6 interface brief": (
            "Loopback0                      [Up/Up]\n"
            "    2001:db8:255::1\n"
            "TenGigE0/0/0/0                 [Up/Up]\n"
            "    fe80::211:22ff:fe33:4401\n"
            "    2001:db8:10::1\n"
            "TenGigE0/0/0/1                 [Shutdown/Down]\n"
            "    unassigned\n"
        ),
        "show interfaces": (
            "Loopback0 is up, line protocol is up\n"
            "  Internet address is 10.255.0.1/32\n"
            "TenGigE0/0/0/0 is up, line protocol is up\n"
            "  Hardware is TenGigE, address is 0011.2233.4401\n"
        ),
        "show l2vpn forwarding bridge-domain mac-address": (
            "Bridge group: BG1, bridge-domain: BD100, id: 100\n"
            "Mac Address     Type     Learned from/Filtered on    LC learned  Resync Age/Mapped MAC   Next Hop(s)\n"
            "0011.2233.aa01  dynamic  Te0/0/0/0.100               0/0/CPU0    0d 0h 5m 12s            N/A\n"
            "0011.2233.bb02  EVPN     BD id: 100                  N/A         N/A                     10.255.0.2\n"
        ),
        "show evpn evi mac": (
            "VPN-ID  Encap  MAC address     IP address  Nexthop          Label\n"
            "200     MPLS   0011.2233.cc03  10.20.0.5   10.255.0.3       24050\n"
        ),
        "show l2vpn bridge-domain brief": (
            "Bridge Domain   ID    State   ACs (Up/Tot)  PWs (Up/Tot)  EVIs\n"
            "BG1:BD100       100   up      2/2           1/1           1\n"
        ),
        "show segment-routing mapping-server prefix-sid-map ipv4": (
            "Prefix               SID Index  Range  Flags\n10.255.0.1/32        16001      1      -\n"
        ),
        "show isis segment-routing label table": ("Label    Prefix\n16001    10.255.0.1/32\n16002    10.255.0.2/32\n"),
        "show running-config": "hostname XR-SPINE-01\n",
    }
    conn.send_command.side_effect = lambda cmd, **_kw: responses.get(cmd, "")

    drv = CiscoXRDriver(ip="10.255.0.1")
    data = drv.crawl(conn)

    # 1. Optical DOM merged into inventory port + standalone Optics0/0/0/1 added
    optics_by_port = {o["port"]: o for o in data["optics"]}
    assert "TenGigE0/0/0/0" in optics_by_port
    assert optics_by_port["TenGigE0/0/0/0"]["tx_power_dbm"] == -2.15
    assert optics_by_port["TenGigE0/0/0/0"]["rx_power_dbm"] == -4.10
    assert optics_by_port["TenGigE0/0/0/0"]["temperature_c"] == 36.25
    assert optics_by_port["TenGigE0/0/0/0"]["voltage_v"] == 3.29
    assert "Optics0/0/0/1" in optics_by_port
    assert optics_by_port["Optics0/0/0/1"]["type"] == "QSFP28"
    assert optics_by_port["Optics0/0/0/1"]["tx_power_dbm"] == -1.05
    assert optics_by_port["Optics0/0/0/1"]["rx_power_dbm"] == -2.80

    # 2. IPv6 L3 interfaces (global unicast included; fe80:: and unassigned excluded)
    l3_addrs = {(e["interface"], e["ip_address"]) for e in data["l3_interfaces"]}
    assert ("Loopback0", "10.255.0.1/32") in l3_addrs
    assert ("Loopback0", "2001:db8:255::1") in l3_addrs
    assert ("TenGigE0/0/0/0", "2001:db8:10::1") in l3_addrs
    assert not any("fe80:" in ip for _, ip in l3_addrs)

    # 3. L2VPN & EVPN MAC table entries
    macs_by_addr = {m["mac"]: m for m in data["mac_table"]}
    assert macs_by_addr["00:11:22:33:aa:01"]["vlan"] == "BD100"
    assert macs_by_addr["00:11:22:33:aa:01"]["interface"] == "Te0/0/0/0.100"
    assert macs_by_addr["00:11:22:33:bb:02"]["type"] == "evpn"
    assert macs_by_addr["00:11:22:33:cc:03"]["vlan"] == "200"

    # 4. Segment Routing SIDs (deduplicated) & L2VPN Bridge-Domains
    sr_by_prefix = {s["prefix"]: s for s in data["mpls"]["segment_routing"]}
    assert sr_by_prefix["10.255.0.1/32"]["sid"] == "16001"
    assert sr_by_prefix["10.255.0.2/32"]["sid"] == "16002"
    assert len(data["mpls"]["segment_routing"]) == 2
    assert len(data["mpls"]["l2vpn_bridge_domains"]) == 1
    assert data["mpls"]["l2vpn_bridge_domains"][0]["name"] == "BG1:BD100"


def test_cisco_xr_live_25_3_regressions_vrf_rd_not_set_route_nexthop_and_pseudo_filtering():
    """Regression test from live Cisco XRd 25.3.1 crawl: `RD not set;` + multi-line RTs, route next_hop, unassigned/Null0/srte_c_ filtering, CDP disabled."""
    import parser as legacy_parser
    from net_docu_crawler.drivers.cisco_xr import _parse_xr_vrf_detail

    # 1. `VRF <NAME>; RD not set;` + multi-line Import/Export RTs
    vrf_raw = (
        "VRF BLUE; RD not set; VPN ID not set\n"
        "VRF mode: Regular\n"
        "Description not set\n"
        "Address family IPV4 Unicast\n"
        "  Import VPN route-target communities:\n"
        "    RT:100:100\n"
        "  Export VPN route-target communities:\n"
        "    RT:100:200\n"
    )
    vrfs = _parse_xr_vrf_detail(vrf_raw)
    assert len(vrfs) == 1
    assert vrfs[0]["name"] == "BLUE"
    assert vrfs[0]["rd"] == ""
    assert vrfs[0]["import_rts"] == ["100:100"]
    assert vrfs[0]["export_rts"] == ["100:200"]

    # 2. TextFSM `show route` next_hop preserved (not overwritten with "Directly Connected")
    routes = legacy_parser.parse_show_ip_route(
        "S*   0.0.0.0/0 [1/0] via 10.10.20.254, 4w1d, MgmtEth0/RP0/CPU0/0\n",
        "cisco_xr",
    )
    assert routes[0]["subnet"] == "0.0.0.0/0"
    assert routes[0]["next_hop"] == "10.10.20.254"

    # 3. unassigned / Null0 / srte_c_* filtered; live CDP disabled not clobbered by config
    conn = MagicMock()
    conn.find_prompt.return_value = "RP/0/RP0/CPU0:R1#"
    responses = {
        "show version": "Cisco IOS XR Software, Version 25.3.1 LNT\ncisco XRd-CP-C-01 processor\nR1 uptime is 1 day\n",
        "show ipv4 interface brief": (
            "Interface                      IP-Address      Status          Protocol Vrf-Name\n"
            "srte_c_333_ep_3.0.3.6          1.1.1.1         Down            Down     default\n"
            "Loopback101                    unassigned      Up              Up       default\n"
            "MgmtEth0/RP0/CPU0/0            10.10.20.101    Up              Up       default\n"
        ),
        "show interfaces": (
            "Null0 is up, line protocol is up\n"
            "srte_c_333_ep_3.0.3.6 is down, line protocol is down\n"
            "MgmtEth0/RP0/CPU0/0 is up, line protocol is up\n"
            "  Internet address is 10.10.20.101/24\n"
        ),
        "show lldp neighbors detail": "Capability codes:\nTotal entries displayed: 0\n",
        "show cdp neighbors detail": "% CDP is not enabled\n",
        "show running-config": "hostname R1\ninterface GigabitEthernet0/0/0/0\n cdp\n!\n",
    }
    conn.send_command.side_effect = lambda cmd, **_kw: responses.get(cmd, "")
    drv = CiscoXRDriver(ip="10.10.20.101")
    data = drv.crawl(conn)

    l3_ifaces = [e["interface"] for e in data["l3_interfaces"]]
    assert l3_ifaces == ["MgmtEth0/RP0/CPU0/0"]
    assert "Null0" not in data["interfaces_detail"]
    assert "srte_c_333_ep_3.0.3.6" not in data["interfaces_detail"]
    assert data["discovery_protocols"]["lldp"] == "enabled"
    assert data["discovery_protocols"]["cdp"] == "disabled"


def test_cisco_xr_trunk_audit_vendor_normalization_and_ipv6_routes():
    """Verify trunk_audit preserves `cisco_xr` vendor identity and `show route ipv6` parses IPv6 RIB entries."""
    from net_docu_crawler.drivers.cisco_xr import _parse_xr_ipv6_routes
    from net_docu_crawler.trunk_audit import normalize_vendor_name

    assert normalize_vendor_name(vendor="Cisco Systems", os_type="cisco_xr") == "cisco_xr"
    assert normalize_vendor_name(vendor="Cisco IOS-XR", os_type="") == "cisco_xr"

    raw_v6 = (
        "S*   ::/0\n"
        "      [1/0] via 2001:db8:10::254, GigabitEthernet0/0/0/0\n"
        "C    2001:db8:10::/64 is directly connected,\n"
        "      1d02h, GigabitEthernet0/0/0/0\n"
        "L    2001:db8:255::1/128 is directly connected, 1d02h, Loopback0\n"
        "B    2001:db8:99::/48\n"
        "      [200/0] via 2001:db8:255::2\n"
    )
    v6_routes = _parse_xr_ipv6_routes(raw_v6)
    by_sub = {r["subnet"]: r for r in v6_routes}
    assert by_sub["::/0"]["protocol"] == "Static"
    assert by_sub["::/0"]["next_hop"] == "2001:db8:10::254"
    assert by_sub["2001:db8:10::/64"]["interface"] == "GigabitEthernet0/0/0/0"
    assert by_sub["2001:db8:255::1/128"]["protocol"] == "Local"
    assert by_sub["2001:db8:255::1/128"]["interface"] == "Loopback0"
    assert by_sub["2001:db8:99::/48"]["protocol"] == "BGP"
    assert by_sub["2001:db8:99::/48"]["next_hop"] == "2001:db8:255::2"


def test_optics_dom_standalone_report_csv_and_network_analysis_links(tmp_path):
    """Verify 02_normalized/optics.csv, 05_reports/optics_dom_report.md, DOM health alerts, and Network_Analysis.md links."""
    import csv

    import report_generator
    from net_docu_crawler.topology_resolver import DeviceRegistry

    devs = {
        "10.255.0.1": {
            "hostname": "XR-SPINE-01",
            "ip": "10.255.0.1",
            "vendor": "Cisco Systems",
            "os_type": "cisco_xr",
            "device_type": "router",
            "status": "success",
            "record_class": "crawled_infra",
            "optics": [
                {
                    "port": "TenGigE0/0/0/0",
                    "part_number": "SFP-10G-LR",
                    "serial": "OPM22011234",
                    "type": "SFP+",
                    "vendor": "CISCO-FINISAR",
                    "tx_power_dbm": -2.15,
                    "rx_power_dbm": -18.50,
                    "temperature_c": 36.2,
                    "voltage_v": 3.29,
                },
                {
                    "port": "Optics0/0/0/1",
                    "part_number": "TR-FC85S-NCI",
                    "serial": "INL23049999",
                    "type": "QSFP28",
                    "vendor": "CISCO-INNOLIGHT",
                    "tx_power_dbm": -1.05,
                    "rx_power_dbm": -3.10,
                    "temperature_c": 41.0,
                    "voltage_v": 3.32,
                },
            ],
        }
    }

    reg = DeviceRegistry()
    report_generator.export_layered_csvs(list(devs.values()), reg, str(tmp_path))

    csv_path = tmp_path / "02_normalized" / "optics.csv"
    assert csv_path.is_file()
    with open(csv_path, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 2
    by_port = {r["port"]: r for r in rows}
    assert by_port["TenGigE0/0/0/0"]["rx_power_dbm"] == "-18.50"
    assert "High Attenuation" in by_port["TenGigE0/0/0/0"]["health_status"]
    assert "Optimal Optical Link" in by_port["Optics0/0/0/1"]["health_status"]

    rep_md = tmp_path / "05_reports" / "optics_dom_report.md"
    assert rep_md.is_file()
    md_text = rep_md.read_text(encoding="utf-8")
    assert "High Attenuation" in md_text
    assert "SFP-10G-LR" in md_text
    assert "02_normalized/optics.csv" in md_text

    # Verify Network_Analysis.md links to both optics_dom_report.md and 02_normalized/optics.csv
    na_path = tmp_path / "Network_Analysis.md"
    report_generator.generate_master_network_analysis_migration_blueprint(devs, output_path=str(na_path))
    na_text = na_path.read_text(encoding="utf-8")
    assert "[optics_dom_report.md](./optics_dom_report.md)" in na_text
    assert "[02_normalized/optics.csv](./02_normalized/optics.csv)" in na_text
