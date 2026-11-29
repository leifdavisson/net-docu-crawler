# Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Unit tests for P0 multi-vendor parity hooks (get_routing_peers, get_vrfs, get_fhrp, XR get_stp)."""

import json

from net_docu_crawler.drivers.arista import AristaDriver
from net_docu_crawler.drivers.aruba import ArubaDriver
from net_docu_crawler.drivers.cisco import CiscoDriver
from net_docu_crawler.drivers.cisco_xr import CiscoXRDriver
from net_docu_crawler.drivers.fortinet import FortinetDriver
from net_docu_crawler.drivers.juniper import JuniperDriver
from net_docu_crawler.drivers.mikrotik import MikroTikDriver
from net_docu_crawler.drivers.paloalto import PaloAltoDriver


class _FakeConn:
    def __init__(self, responses: dict[str, str]):
        self.responses = responses

    def send_command(self, cmd: str, **_kwargs) -> str:
        return self.responses.get(cmd, "")


def test_cisco_p0_routing_vrf_fhrp():
    conn = _FakeConn(
        {
            "show bgp all summary": (
                "For address family: IPv4 Unicast\n"
                "Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd\n"
                "10.0.0.2        4        65002     120     118       10    0    0 3d12h          42\n"
                "10.0.0.3        4        65003       0       5        1    0    0 never    Idle\n"
            ),
            "show ip ospf neighbor": (
                "Neighbor ID     Pri   State           Dead Time   Address         Interface\n"
                "10.255.0.2        1   FULL/DR         00:00:34    10.1.1.2        GigabitEthernet0/1\n"
            ),
            "show vrf detail": (
                "VRF CORP (VRF Id = 1); default RD 65001:100; default VPNID <not set>\n"
                "  Interfaces:\n"
                "    Gi0/1                    Lo100\n"
                "  Export VPN route-target communities\n"
                "    RT:65001:100\n"
                "  Import VPN route-target communities\n"
                "    RT:65001:100 RT:65001:200\n"
            ),
            "show standby brief": (
                "Interface   Grp  Pri P State   Active          Standby         Virtual IP\n"
                "Vl10        10   110 P Active  local           10.10.10.3      10.10.10.1\n"
            ),
        }
    )
    drv = CiscoDriver("10.0.0.1")
    peers = drv.get_routing_peers(conn)
    bgp = [p for p in peers if p["protocol"] == "bgp"]
    ospf = [p for p in peers if p["protocol"] == "ospf"]
    assert len(bgp) == 2
    assert bgp[0]["state"] == "Established" and bgp[0]["prefixes_received"] == 42
    assert bgp[1]["state"] == "Idle" and bgp[1]["prefixes_received"] == 0
    assert len(ospf) == 1 and ospf[0]["neighbor_id"] == "10.255.0.2"

    vrfs = drv.get_vrfs(conn)
    assert len(vrfs) == 1
    assert vrfs[0]["name"] == "CORP"
    assert vrfs[0]["rd"] == "65001:100"
    assert vrfs[0]["export_rts"] == ["65001:100"]
    assert vrfs[0]["import_rts"] == ["65001:100", "65001:200"]
    assert "Gi0/1" in vrfs[0]["interfaces"]

    fhrp = drv.get_fhrp(conn)
    assert len(fhrp) == 1
    assert fhrp[0]["protocol"] == "HSRP"
    assert fhrp[0]["vip"] == "10.10.10.1"
    assert fhrp[0]["state"] == "Active"


def test_juniper_p0_routing_vrf_fhrp():
    bgp_json = json.dumps(
        {
            "bgp-information": [
                {
                    "bgp-peer": [
                        {
                            "peer-address": [{"data": "10.0.0.2"}],
                            "peer-as": [{"data": "65002"}],
                            "peer-state": [{"data": "Established"}],
                            "elapsed-time": [{"data": "1d 02:03:04"}],
                            "bgp-rib": [{"received-prefix-count": [{"data": "15"}]}],
                        }
                    ]
                }
            ]
        }
    )
    ospf_json = json.dumps(
        {
            "ospf-neighbor-information": [
                {
                    "ospf-neighbor": [
                        {
                            "neighbor-address": [{"data": "10.1.1.2"}],
                            "neighbor-id": [{"data": "10.255.0.2"}],
                            "interface-name": [{"data": "xe-0/0/0.0"}],
                            "ospf-neighbor-state": [{"data": "Full"}],
                        }
                    ]
                }
            ]
        }
    )
    ri_json = json.dumps(
        {
            "instance-information": [
                {
                    "instance-core": [
                        {"instance-name": [{"data": "master"}], "instance-type": [{"data": "forwarding"}]},
                        {
                            "instance-name": [{"data": "CUST-A"}],
                            "instance-type": [{"data": "vrf"}],
                            "route-distinguisher": [{"data": "65001:10"}],
                            "vrf-import-target": [{"data": "target:65001:10"}],
                            "vrf-export-target": [{"data": "target:65001:10"}],
                            "instance-interface": [{"interface-name": [{"data": "ge-0/0/1.0"}]}],
                        },
                    ]
                }
            ]
        }
    )
    vrrp_json = json.dumps(
        {
            "vrrp-information": [
                {
                    "vrrp-interface": [
                        {
                            "interface": [{"data": "irb.10"}],
                            "vrrp-state": [{"data": "master"}],
                            "group": [{"data": "10"}],
                            "virtual-ip-address": [{"data": "10.10.10.1"}],
                        }
                    ]
                }
            ]
        }
    )
    conn = _FakeConn(
        {
            "show bgp summary | display json": bgp_json,
            "show ospf neighbor | display json": ospf_json,
            "show route instance detail | display json": ri_json,
            "show vrrp summary | display json": vrrp_json,
        }
    )
    drv = JuniperDriver("10.0.0.1")
    peers = drv.get_routing_peers(conn)
    assert len(peers) == 2
    assert peers[0]["protocol"] == "bgp" and peers[0]["prefixes_received"] == 15
    assert peers[1]["protocol"] == "ospf" and peers[1]["interface"] == "xe-0/0/0"

    vrfs = drv.get_vrfs(conn)
    assert len(vrfs) == 1
    assert vrfs[0]["name"] == "CUST-A" and vrfs[0]["import_rts"] == ["65001:10"]

    fhrp = drv.get_fhrp(conn)
    assert len(fhrp) == 1 and fhrp[0]["vip"] == "10.10.10.1"


def test_arista_p0_routing_vrf_fhrp():
    conn = _FakeConn(
        {
            "show ip bgp summary vrf all | json": json.dumps(
                {
                    "vrfs": {
                        "default": {
                            "peers": {"10.0.0.2": {"asn": 65002, "peerState": "Established", "prefixReceived": 8}}
                        }
                    }
                }
            ),
            "show ip ospf neighbor | json": json.dumps(
                {
                    "vrfs": {
                        "default": {
                            "instList": {
                                "1": {
                                    "ospfNeighborEntries": [
                                        {
                                            "routerId": "10.255.0.2",
                                            "interfaceAddress": "10.1.1.2",
                                            "adjacencyState": "full",
                                            "interfaceName": "Ethernet1",
                                        }
                                    ]
                                }
                            }
                        }
                    }
                }
            ),
            "show vrf | json": json.dumps(
                {"vrfs": {"default": {}, "PROD": {"routeDistinguisher": "65001:20", "interfaces": ["Vlan20"]}}}
            ),
            "show vrrp brief | json": json.dumps(
                {
                    "virtualRouters": [
                        {
                            "interface": "Vlan20",
                            "groupId": 20,
                            "priority": 120,
                            "state": "master",
                            "virtualIp": "10.20.20.1",
                        }
                    ]
                }
            ),
        }
    )
    drv = AristaDriver("10.0.0.1")
    peers = drv.get_routing_peers(conn)
    assert len(peers) == 2
    assert drv.get_vrfs(conn)[0]["name"] == "PROD"
    assert drv.get_fhrp(conn)[0]["vip"] == "10.20.20.1"


def test_aruba_fortios_panos_mikrotik_xr_p0():
    # Aruba AOS-CX
    aruba_conn = _FakeConn(
        {
            "show bgp all-vrf all summary": ("VRF : CORP\n10.0.0.2  65002  100  100  01d:02h:03m  Established  Up\n"),
            "show vrf": "VRF Name : CORP\nRD : 65001:50\nvlan50\n",
            "show vrrp brief": "vlan50   50   IPv4   110   Master   10.50.50.1\n",
        }
    )
    aruba_drv = ArubaDriver("10.0.0.1")
    aruba_drv._is_aoscx = True
    assert aruba_drv.get_routing_peers(aruba_conn)[0]["vrf"] == "CORP"
    assert aruba_drv.get_vrfs(aruba_conn)[0]["rd"] == "65001:50"
    assert aruba_drv.get_fhrp(aruba_conn)[0]["vip"] == "10.50.50.1"

    # Aruba IAP no-op
    iap_drv = ArubaDriver("10.0.0.2")
    iap_drv._is_aoscx = False
    assert iap_drv.get_routing_peers(aruba_conn) == []
    assert iap_drv.get_vrfs(aruba_conn) == []
    assert iap_drv.get_fhrp(aruba_conn) == []

    # FortiOS
    fg_conn = _FakeConn(
        {
            "get router info bgp summary": (
                "10.0.0.2        4      65002     50     50        1    0    0 01:02:03        7\n"
            ),
            "diagnose sys vd list": "name=root/0 index=0\nname=DMZ/1 index=1\n",
            "get system ha status": "Mode: Active-Passive\nGroup: 1\nPrimary: FG-1\n",
        }
    )
    fg_drv = FortinetDriver("10.0.0.3")
    assert fg_drv.get_routing_peers(fg_conn)[0]["prefixes_received"] == 7
    assert fg_drv.get_vrfs(fg_conn)[0]["name"] == "DMZ"
    assert fg_drv.get_fhrp(fg_conn)[0]["state"] == "Active"

    # PAN-OS
    pan_conn = _FakeConn(
        {
            "show routing protocol bgp summary": (
                "virtual router: VR-CORP\nISP-A: AS 65002, Established, 198.51.100.1\n"
            ),
            "show routing summary": "virtual router: default\nvirtual router: VR-CORP\n",
        }
    )
    pan_drv = PaloAltoDriver("10.0.0.4")
    assert pan_drv.get_routing_peers(pan_conn)[0]["vrf"] == "VR-CORP"
    assert pan_drv.get_vrfs(pan_conn)[0]["name"] == "VR-CORP"

    # MikroTik
    mt_conn = _FakeConn(
        {
            "/routing bgp session print detail": (
                '0 E name="isp1" remote.address=198.51.100.2 remote.as=65002 prefix-count=12\n'
            ),
            "/ip vrf print detail": '0 name="MGMT" interfaces=ether2,ether3\n',
            "/interface vrrp print detail": '0 RM name="vrrp1" interface=ether1 vrid=10 priority=150\n',
        }
    )
    mt_drv = MikroTikDriver("10.0.0.5")
    assert mt_drv.get_routing_peers(mt_conn)[0]["prefixes_received"] == 12
    assert mt_drv.get_vrfs(mt_conn)[0]["name"] == "MGMT"
    assert mt_drv.get_fhrp(mt_conn)[0]["state"] == "Master"

    # Cisco IOS-XR MST STP
    xr_conn = _FakeConn(
        {
            "show spanning-tree mst": (
                "MST0 vlans mapped: 1-4094\n"
                "Root ID Priority 4096 Address 0011.2233.4455\n"
                "This bridge is the root\n"
                "TenGigE0/0/0/0  Desg  FWD  2000\n"
            )
        }
    )
    xr_drv = CiscoXRDriver("10.0.0.6")
    stp = xr_drv.get_stp(xr_conn)
    assert stp["enabled"] is True
    assert stp["is_root"] is True
    assert stp["root_bridge"] == "0011.2233.4455"
    assert stp["vlans"]["MST0"]["ports"]["TenGigE0/0/0/0"]["state"] == "FWD"


def test_p1_p3_hooks_across_drivers():
    # Cisco IOS-XE P1-P3
    c_conn = _FakeConn(
        {
            "show ipv6 route": "S   ::/0 [1/0]\n",
            "show interfaces counters errors": "Port Align-Err FCS-Err Xmit-Err Rcv-Err UnderSize OutDiscards\nGi1/0/1 0 5 0 2 0 120\n",
            "show processes cpu": "CPU utilization for five seconds: 12%/1%; one minute: 15%; five minutes: 74%\n",
            "show processes memory": "Processor Pool Total: 1000000 Used: 850000 Free: 150000\n",
            "show ntp associations": "address ref clock st when poll reach delay offset disp\n*~10.0.0.10 127.127.1.0 2 10 64 377 1.0 0.1 0.2\n",
            "show environment all": "FAN 1 is FAULTY\nPS1 Good\n",
            "show interfaces tunnel": "Tunnel0 is up, line protocol is up\n  Tunnel source 10.0.0.1, destination 10.0.0.2\n  Tunnel protocol/transport GRE/IP\n",
        }
    )
    cdrv = CiscoDriver("10.0.0.1")
    assert cdrv.get_ipv6_routes(c_conn)[0]["subnet"] == "::/0"
    assert cdrv.get_interface_counters(c_conn)["Gi1/0/1"]["crc_errors"] == 5
    ch = cdrv.get_system_health(c_conn)
    assert ch["cpu_5m_pct"] == 74.0 and ch["memory_used_pct"] == 85.0 and ch["ntp_synced"] is True
    assert ch["fans"][0]["status"] == "fault"
    assert cdrv.get_tunnels(c_conn)[0]["destination"] == "10.0.0.2"

    # Cisco IOS-XR P1-P3
    xr_conn = _FakeConn(
        {
            "show route ipv6": "B   2001:db8::/32 [20/0]\n",
            "show processes cpu": "CPU utilization for five minutes: 42%\n",
            "show platform": "0/RSP0/CPU0   A9K-RSP440   IOS XR RUN   NSHUT\n0/RSP1/CPU0   A9K-RSP440   IN-RESET   NSHUT\n",
            "show configuration commit list": "1  1000000042  admin  vty  CLI  Sat Nov 28 18:00:00 2026\n",
        }
    )
    xrdrv = CiscoXRDriver("10.0.0.6")
    assert xrdrv.get_ipv6_routes(xr_conn)[0]["subnet"] == "2001:db8::/32"
    xrh = xrdrv.get_system_health(xr_conn)
    assert xrh["cpu_5m_pct"] == 42.0 and len(xrh["rsp_states"]) == 2
    assert xrdrv.get_commit_history(xr_conn)[0]["id"] == "1000000042"

    # FortiOS + MikroTik system health
    fg_conn = _FakeConn(
        {
            "get system performance status": "CPU states: 20% user 10% system 0% nice 70% idle\nMemory: 4096M total, 65% used\n",
            "diagnose sys ntp status": "synchronized: no, ntpsync: enabled, stratum: 16\n",
        }
    )
    fgh = FortinetDriver("10.0.0.3").get_system_health(fg_conn)
    assert fgh["cpu_5m_pct"] == 30.0 and fgh["memory_used_pct"] == 65.0 and fgh["ntp_synced"] is False

    mt_conn = _FakeConn(
        {
            "/system resource print": "cpu-load: 15%\nfree-memory: 256.0MiB\ntotal-memory: 1024.0MiB\n",
            "/system ntp client print": "enabled: yes\nstatus: synchronized\n",
        }
    )
    mth = MikroTikDriver("10.0.0.5").get_system_health(mt_conn)
    assert mth["cpu_5m_pct"] == 15.0 and mth["memory_used_pct"] == 75.0 and mth["ntp_synced"] is True
