# Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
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

"""
Vendor-Agnostic Network Health-Check Engine.

Evaluates normalized `device_data` telemetry across all supported vendors against
a unified catalog of Physical/Optics (`OPT-*`), Layer 2 (`TRK-*`, `STP-*`, `MAC-*`,
`LAG-*`), Layer 3 (`BGP-*`, `RT-*`, `MTU-*`, `SPD-*`), Security Posture (`SEC-*`),
Redundancy/HA (`HSRP-*`), and Config Hygiene (`CFG-*`) rules.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass

from net_docu_crawler.schema import APPLIANCE_TYPES, INFRA_PERSONAS
from net_docu_crawler.topology_resolver import normalize_hostname
from net_docu_crawler.trunk_audit import evaluate_trunk_mismatches

_SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}

# Sensible vendor-neutral DOM thresholds when transceiver-specific thresholds are absent
DEFAULT_RX_LOW_WARN_DBM = -20.0
DEFAULT_RX_HIGH_WARN_DBM = 2.0
DEFAULT_TX_LOW_WARN_DBM = -10.0
DEFAULT_TX_HIGH_WARN_DBM = 5.0
DEFAULT_BIAS_HIGH_WARN_MA = 85.0
DEFAULT_TEMP_WARN_C = 70.0
DEFAULT_TEMP_ALARM_C = 75.0
DEFAULT_VOLT_LOW_V = 3.13
DEFAULT_VOLT_HIGH_V = 3.46
DEFAULT_DROP_THRESHOLD = 100
DEFAULT_CPU_WARN_PCT = 70.0
DEFAULT_MEM_WARN_PCT = 80.0
DEFAULT_TABLE_WARN_PCT = 80.0

EVALUATED_RULE_IDS: tuple[str, ...] = (
    "OPT-001",
    "OPT-002",
    "OPT-003",
    "OPT-004",
    "OPT-005",
    "OPT-006",
    "OPT-007",
    "OPT-008",
    "TRK-001",
    "TRK-002",
    "TRK-003",
    "TRK-004",
    "TRK-005",
    "TRK-006",
    "TRK-007",
    "STP-001",
    "STP-002",
    "STP-003",
    "MAC-001",
    "LAG-001",
    "LAG-002",
    "BGP-001",
    "BGP-002",
    "BGP-003",
    "BGP-004",
    "RT-001",
    "RT-002",
    "RT-003",
    "RT-004",
    "RT-005",
    "RT-006",
    "RT-007",
    "RT-008",
    "RT-009",
    "RT-010",
    "MTU-001",
    "SPD-001",
    "SEC-001",
    "SEC-002",
    "SEC-003",
    "SEC-004",
    "SEC-005",
    "RES-001",
    "RES-002",
    "RES-003",
    "RES-004",
    "RES-005",
    "HA-001",
    "HA-002",
    "HSRP-001",
    "CFG-001",
    "CFG-002",
    "CFG-003",
    "DISC-001",
    "DISC-002",
)

# Vendor-native read-only verification commands keyed by rule prefix + vendor family
_VERIFY_CMD_MATRIX: dict[str, dict[str, str]] = {
    "OPT": {
        "cisco_xr": "show controllers optics {intf}",
        "cisco": "show interfaces {intf} transceiver detail",
        "juniper": "show interfaces diagnostics optics {intf}",
        "arista": "show interfaces {intf} transceiver detail",
        "aruba": "show interface {intf} transceiver detail",
        "fortinet": "get system interface transceiver",
        "mikrotik": "/interface ethernet monitor {intf} once",
    },
    "OPT_ERR": {
        "cisco_xr": "show interfaces {intf}",
        "cisco": "show interfaces {intf} counters errors",
        "juniper": "show interfaces {intf} extensive",
        "arista": "show interfaces {intf} counters errors",
        "frr": "ip -s link show dev {intf}",
    },
    "TRK": {
        "cisco_xr": "show running-config interface {intf}",
        "cisco": "show interfaces {intf} switchport && show interfaces trunk",
        "juniper": "show ethernet-switching interface {intf}",
        "arista": "show interfaces {intf} switchport && show interfaces trunk",
        "aruba": "show interface {intf} && show interface trunk",
    },
    "STP": {
        "cisco_xr": "show spanning-tree mst",
        "cisco": "show spanning-tree detail",
        "juniper": "show spanning-tree interface",
        "arista": "show spanning-tree detail",
        "aruba": "show spanning-tree",
    },
    "MAC": {
        "cisco_xr": "show l2vpn forwarding bridge-domain mac-address",
        "cisco": "show mac address-table",
        "juniper": "show ethernet-switching table",
        "arista": "show mac address-table",
        "aruba": "show mac-address-table",
    },
    "LAG": {
        "cisco_xr": "show bundle",
        "cisco": "show etherchannel summary",
        "juniper": "show lacp interfaces",
        "arista": "show port-channel detailed",
        "aruba": "show lacp interfaces",
    },
    "BGP": {
        "cisco_xr": "show bgp neighbors {intf}",
        "cisco": "show bgp all neighbors {intf}",
        "juniper": "show bgp neighbor {intf}",
        "arista": "show ip bgp neighbors {intf}",
        "aruba": "show bgp all-vrf all summary",
        "fortinet": "get router info bgp neighbors {intf}",
        "paloalto": "show routing protocol bgp peer",
        "frr": "vtysh -c 'show bgp neighbors {intf}'",
        "mikrotik": "/routing bgp session print detail",
    },
    "RT": {
        "cisco_xr": "show route vrf all && show vrf all detail",
        "cisco": "show ip route && show vrf detail",
        "juniper": "show route && show route instance detail",
        "arista": "show ip route vrf all && show vrf",
        "frr": "vtysh -c 'show ip route vrf all'",
    },
    "MTU": {
        "cisco_xr": "show interfaces {intf}",
        "cisco": "show interfaces {intf}",
        "juniper": "show interfaces {intf}",
        "arista": "show interfaces {intf}",
        "frr": "ip link show dev {intf}",
        "opnsense": "ifconfig {intf}",
    },
    "SEC": {
        "cisco_xr": "show running-config",
        "cisco": "show running-config",
        "juniper": "show configuration system | display set",
        "arista": "show running-config",
        "aruba": "show running-config",
        "fortinet": "show full-configuration system",
        "paloalto": "show config running",
        "mikrotik": "/export compact",
        "frr": "vtysh -c 'show running-config'",
        "opnsense": "cat /conf/config.xml",
    },
    "CFG": {
        "cisco_xr": "show running-config interface {intf}",
        "cisco": "show running-config interface {intf}",
        "juniper": "show configuration interfaces {intf} | display set",
        "arista": "show running-config interfaces {intf}",
        "aruba": "show running-config interface {intf}",
        "fortinet": "show system interface {intf}",
        "paloalto": "show interface {intf}",
        "mikrotik": "/interface print detail",
        "frr": "ip -d link show dev {intf}",
        "opnsense": "ifconfig {intf}",
    },
    "SEC_NTP": {
        "cisco_xr": "show ntp associations",
        "cisco": "show ntp associations",
        "juniper": "show ntp associations",
        "arista": "show ntp associations",
        "aruba": "show ntp associations",
        "fortinet": "diagnose sys ntp status",
        "paloalto": "show ntp",
        "frr": "chronyc tracking",
        "mikrotik": "/system ntp client print",
        "opnsense": "ntpq -pn",
    },
    "RES": {
        "cisco_xr": "show processes cpu && show memory summary",
        "cisco": "show processes cpu && show processes memory",
        "juniper": "show chassis routing-engine",
        "arista": "show processes top once",
        "fortinet": "get system performance status",
        "paloalto": "show system resources",
        "frr": "free -m && uptime",
        "mikrotik": "/system resource print",
        "opnsense": "sysctl vm.loadavg hw.physmem",
    },
    "HA": {
        "cisco_xr": "show platform && show environment",
        "cisco": "show environment all",
        "juniper": "show chassis environment && show chassis routing-engine",
        "arista": "show system environment all",
        "aruba": "show environment power-supply",
        "fortinet": "get system ha status",
        "paloalto": "show high-availability state",
    },
    "HSRP": {
        "cisco_xr": "show hsrp brief && show vrrp brief",
        "cisco": "show standby brief && show vrrp brief",
        "juniper": "show vrrp summary",
        "arista": "show vrrp brief",
        "aruba": "show vrrp brief",
        "mikrotik": "/interface vrrp print detail",
    },
}

_RULE_IMPACT: dict[str, str] = {
    "OPT-001": "Degraded optical Rx margin risks CRC errors, packet loss, and sudden link drops.",
    "OPT-002": "Out-of-spec Tx power indicates failing laser or incorrect optic attenuation.",
    "OPT-003": "Elevated laser bias current is a leading indicator of imminent optic failure.",
    "OPT-006": "Coherent FEC/Q-margin degradation causes silent bit errors and optical link flaps.",
    "OPT-007": "Physical layer CRC/error counters cause TCP retransmissions and application latency.",
    "TRK-001": "Access/trunk mode mismatch drops tagged VLAN traffic across the inter-switch link.",
    "TRK-002": "Native VLAN mismatch causes silent cross-VLAN traffic leakage and STP PVID blocks.",
    "TRK-004": "Allowed VLAN asymmetry blackholes traffic for VLANs missing on one side of the trunk.",
    "STP-001": "STP inconsistency places the port into broken/blocking state, halting forwarding.",
    "STP-002": "Split STP root domains create suboptimal paths and L2 loop risk during reconvergence.",
    "MAC-001": "MAC flapping indicates an active L2 bridging loop or misconfigured teaming.",
    "BGP-001": "Down BGP session removes redundant or primary L3 reachability.",
    "BGP-003": "Mismatched remote-AS prevents BGP session establishment.",
    "RT-004": "L2-only VLAN has no routed gateway; expected for Fibre Channel/FCoE/iSCSI/HA fabrics, otherwise hosts cannot route off-subnet.",
    "RT-005": "Isolated L3 subnet lacks default/upstream reachability; expected for SAN/iSCSI/OOB/air-gapped segments, otherwise indicates a routing gap.",
    "RT-006": "Circular next-hop routing loop causes instant TTL-expiry packet blackholing.",
    "RT-007": "Static route pointing to an unreachable next-hop or down interface silently fails to forward traffic.",
    "RT-008": "Missing return route on upstream firewall/gateway causes asymmetric routing and stateful session drops.",
    "RT-009": "Stuck IGP adjacency (OSPF/EIGRP/IS-IS) prevents dynamic route exchange and failover.",
    "RT-010": "Subnet mask mismatch or duplicate host IP causes partial subnet reachability failures and ARP conflicts.",
    "HSRP-001": "FHRP split-brain or Init state breaks default-gateway failover for hosts.",
    "SEC-001": "Cleartext Telnet exposes credentials and device sessions on the network.",
    "SEC-002": "Default SNMP communities allow unauthorized network enumeration or modification.",
    "SEC-003": "Unsynchronized NTP breaks log correlation, certificates, and Kerberos/AAA tokens.",
    "RES-001": "Sustained high CPU threatens control-plane protocol keepalives (BGP/OSPF/STP).",
    "RES-002": "High memory utilization risks process OOM kills and routing table instability.",
    "HA-001": "Single-RSP/RE operation removes control-plane hardware redundancy.",
    "HA-002": "Faulted power supply or fan reduces chassis thermal/power redundancy.",
    "DISC-001": "Uncrawled network infrastructure creates blind spots in L2/L3 topology, trunk audits, and health coverage.",
    "DISC-002": "Unauthenticated infrastructure hosts are excluded from config backup, VLAN symmetry, and security audits.",
}


def _vendor_family(vendor: str, os_type: str = "") -> str:
    combined = f"{vendor} {os_type}".lower()
    if "ios-xr" in combined or "cisco_xr" in combined or "ios xr" in combined:
        return "cisco_xr"
    if "cisco" in combined:
        return "cisco"
    if "juniper" in combined or "junos" in combined:
        return "juniper"
    if "arista" in combined or "eos" in combined:
        return "arista"
    if "aruba" in combined or "procurve" in combined:
        return "aruba"
    if "forti" in combined:
        return "fortinet"
    if "palo" in combined or "pan-os" in combined:
        return "paloalto"
    if "mikrotik" in combined or "routeros" in combined:
        return "mikrotik"
    if "frr" in combined or "linux" in combined:
        return "frr"
    if "opnsense" in combined or "pfsense" in combined or "freebsd" in combined:
        return "opnsense"
    return "cisco"


def _resolve_verify_cmd(rule_id: str, vendor: str, os_type: str = "", interface: str = "") -> str:
    fam = _vendor_family(vendor, os_type)
    intf = interface.strip() if interface and " " not in interface.strip() else "<interface>"
    if rule_id in ("OPT-007", "OPT-008"):
        key = "OPT_ERR"
    elif rule_id == "SEC-003":
        key = "SEC_NTP"
    elif rule_id in ("MTU-001", "SPD-001"):
        key = "MTU"
    else:
        key = rule_id.split("-")[0]
    tmpl = (_VERIFY_CMD_MATRIX.get(key) or {}).get(fam) or (_VERIFY_CMD_MATRIX.get(key) or {}).get("cisco", "")
    return tmpl.format(intf=intf) if tmpl else ""


@dataclass(frozen=True)
class HealthFinding:
    """Single vendor-agnostic, engineer-actionable health-check finding."""

    rule_id: str
    category: str
    severity: str
    device: str
    interface: str
    title: str
    detail: str
    remediation: str
    peer_device: str = ""
    peer_interface: str = ""
    device_ip: str = ""
    vendor: str = ""
    evidence: str = ""
    verify_cmd: str = ""
    impact: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _is_crawled_infra(dev: dict) -> bool:
    if not isinstance(dev, dict):
        return False
    rc = str(dev.get("record_class") or "").strip().lower()
    if rc:
        return rc == "crawled_infra"
    if str(dev.get("status") or "success").strip().lower() != "success":
        return False
    dtype = str(dev.get("device_type") or dev.get("device_persona") or "").strip().lower()
    return dtype not in APPLIANCE_TYPES


def _dev_name(dev: dict) -> str:
    return str(dev.get("hostname") or dev.get("ip") or "unknown").strip()


def _safe_float(val: object) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        return float(val)
    try:
        return float(str(val).strip())
    except (TypeError, ValueError):
        return None


def _safe_int(val: object) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    try:
        return int(str(val).strip())
    except (TypeError, ValueError):
        return None


def _norm_speed_mbps(raw_speed: object) -> int | None:
    """Convert normalized speed strings ('10Gb/s', '1000Mb/s', '1000', '10G') into integer Mbps."""
    if raw_speed is None:
        return None
    s = str(raw_speed).strip().lower()
    if not s or s in ("n/a", "unknown", "auto", "none", "-"):
        return None
    m = re.match(r"^(\d+(?:\.\d+)?)\s*(t|g|m|k)?(?:b/s|bps)?$", s)
    if not m:
        return None
    val = float(m.group(1))
    unit = m.group(2) or ""
    if unit == "t":
        return int(round(val * 1_000_000))
    if unit == "g":
        return int(round(val * 1000))
    if unit == "k":
        return max(1, int(round(val / 1000)))
    return int(round(val))


def _norm_duplex(raw_duplex: object) -> str:
    s = str(raw_duplex or "").strip().lower()
    if "full" in s:
        return "full"
    if "half" in s:
        return "half"
    return ""


def _norm_port_key(port: str) -> str:
    p = (port or "").strip().lower()
    p = re.sub(r"^tengigabitethernet", "te", p)
    p = re.sub(r"^gigabitethernet", "gi", p)
    p = re.sub(r"^fastethernet", "fa", p)
    p = re.sub(r"^twentyfivegige", "twe", p)
    p = re.sub(r"^hundredgige", "hu", p)
    p = re.sub(r"^fortygigabitethernet", "fo", p)
    p = re.sub(r"^ethernet", "eth", p)
    p = re.sub(r"^port-channel", "po", p)
    return p


def _lookup_port_info(dev: dict, port_name: str) -> dict:
    """Resolve port metadata from `ports` or `interfaces_detail` using exact or normalized key."""
    ports = dev.get("ports") or {}
    idetail = dev.get("interfaces_detail") or {}
    merged: dict = {}

    def _find(mapping: dict) -> dict:
        if port_name in mapping and isinstance(mapping[port_name], dict):
            return mapping[port_name]
        nk = _norm_port_key(port_name)
        for k, v in mapping.items():
            if isinstance(v, dict) and _norm_port_key(str(k)) == nk:
                return v
        return {}

    merged.update(_find(idetail))
    merged.update(_find(ports))
    return merged


def _check_optics_and_counters(dev: dict, findings: list[HealthFinding]) -> None:
    """Evaluate OPT-001..OPT-005 (transceiver DOM) and OPT-007..OPT-008 (interface errors/drops)."""
    host = _dev_name(dev)
    for opt in dev.get("optics") or []:
        if not isinstance(opt, dict):
            continue
        port = str(opt.get("port") or opt.get("interface") or "")
        pinfo = _lookup_port_info(dev, port) if port else {}
        oper_st = str(pinfo.get("oper_state") or pinfo.get("status") or "").lower()
        is_down = oper_st in ("down", "admin_down", "administratively down")

        rx = _safe_float(opt.get("rx_power_dbm"))
        rx_lo = _safe_float(opt.get("rx_low_warn_dbm")) or DEFAULT_RX_LOW_WARN_DBM
        rx_hi = _safe_float(opt.get("rx_high_warn_dbm")) or DEFAULT_RX_HIGH_WARN_DBM
        if rx is not None and not is_down:
            if rx < rx_lo or rx > rx_hi:
                findings.append(
                    HealthFinding(
                        rule_id="OPT-001",
                        category="Physical / Optics",
                        severity="HIGH",
                        device=host,
                        interface=port,
                        title="Optical Rx power out of range",
                        detail=f"Rx power {rx:.2f} dBm outside [{rx_lo:.1f}, {rx_hi:.1f}] dBm threshold.",
                        remediation="Inspect fiber patch cleanliness, attenuation, and remote Tx optic.",
                    )
                )

        tx = _safe_float(opt.get("tx_power_dbm"))
        tx_lo = _safe_float(opt.get("tx_low_warn_dbm")) or DEFAULT_TX_LOW_WARN_DBM
        tx_hi = _safe_float(opt.get("tx_high_warn_dbm")) or DEFAULT_TX_HIGH_WARN_DBM
        if tx is not None and not is_down:
            if tx < tx_lo or tx > tx_hi:
                findings.append(
                    HealthFinding(
                        rule_id="OPT-002",
                        category="Physical / Optics",
                        severity="HIGH",
                        device=host,
                        interface=port,
                        title="Optical Tx power out of range",
                        detail=f"Tx power {tx:.2f} dBm outside [{tx_lo:.1f}, {tx_hi:.1f}] dBm threshold.",
                        remediation="Schedule transceiver replacement; verify SFP/QSFP seating and laser health.",
                    )
                )

        bias = _safe_float(opt.get("bias_ma") if "bias_ma" in opt else opt.get("laser_bias_ma"))
        bias_hi = _safe_float(opt.get("bias_high_warn_ma")) or DEFAULT_BIAS_HIGH_WARN_MA
        if bias is not None and bias > bias_hi:
            findings.append(
                HealthFinding(
                    rule_id="OPT-003",
                    category="Physical / Optics",
                    severity="HIGH",
                    device=host,
                    interface=port,
                    title="Transceiver laser bias current high",
                    detail=f"Laser bias {bias:.2f} mA exceeds {bias_hi:.1f} mA warning threshold.",
                    remediation="Proactively replace aging optical transceiver before laser failure.",
                )
            )

        temp = _safe_float(opt.get("temperature_c"))
        if temp is not None and temp > DEFAULT_TEMP_WARN_C:
            sev = "HIGH" if temp > DEFAULT_TEMP_ALARM_C else "MEDIUM"
            findings.append(
                HealthFinding(
                    rule_id="OPT-004",
                    category="Physical / Optics",
                    severity=sev,
                    device=host,
                    interface=port,
                    title="Transceiver temperature elevated",
                    detail=f"Transceiver temperature {temp:.1f} C exceeds {DEFAULT_TEMP_WARN_C:.0f} C threshold.",
                    remediation="Check chassis airflow, fan tray health, and rack ambient temperature.",
                )
            )

        volt = _safe_float(opt.get("voltage_v"))
        if volt is not None and (volt < DEFAULT_VOLT_LOW_V or volt > DEFAULT_VOLT_HIGH_V):
            findings.append(
                HealthFinding(
                    rule_id="OPT-005",
                    category="Physical / Optics",
                    severity="MEDIUM",
                    device=host,
                    interface=port,
                    title="Transceiver supply voltage out of range",
                    detail=f"Supply voltage {volt:.2f} V outside [{DEFAULT_VOLT_LOW_V:.2f}, {DEFAULT_VOLT_HIGH_V:.2f}] V.",
                    remediation="Inspect line-card power rail and replace suspect optical module.",
                )
            )

        pre_fec = _safe_float(opt.get("pre_fec_ber"))
        post_fec = _safe_float(opt.get("post_fec_ber"))
        q_margin = _safe_float(opt.get("q_margin_db"))
        if (
            (pre_fec is not None and pre_fec > 1.5e-2)
            or (post_fec is not None and post_fec > 0.0)
            or (q_margin is not None and q_margin < 0.5)
        ):
            findings.append(
                HealthFinding(
                    rule_id="OPT-006",
                    category="Physical / Optics",
                    severity="CRITICAL",
                    device=host,
                    interface=port,
                    title="Coherent optical FEC / Q-Margin degradation",
                    detail=f"Coherent optics threshold breached (pre_fec_ber={pre_fec}, post_fec_ber={post_fec}, q_margin_db={q_margin}).",
                    remediation="Inspect DWDM optical path, OSNR, chromatic dispersion, and coherent transponder.",
                )
            )

    for pname, pinfo in (dev.get("interfaces_detail") or {}).items():
        if not isinstance(pinfo, dict):
            continue
        err_parts: list[str] = []
        for field in ("crc_errors", "input_errors", "output_errors", "giants", "runts"):
            cnt = _safe_int(pinfo.get(field))
            if cnt and cnt > 0:
                err_parts.append(f"{field}={cnt}")
        if err_parts:
            findings.append(
                HealthFinding(
                    rule_id="OPT-007",
                    category="Physical / Optics",
                    severity="HIGH",
                    device=host,
                    interface=str(pname),
                    title="Non-zero interface CRC / error counters",
                    detail=f"Interface error counters detected: {', '.join(err_parts)}.",
                    remediation="Inspect cabling, duplex settings, and optical signal margins.",
                )
            )

        drop_parts: list[str] = []
        for field in ("in_drops", "out_drops", "input_drops", "output_drops"):
            cnt = _safe_int(pinfo.get(field))
            if cnt and cnt > DEFAULT_DROP_THRESHOLD:
                drop_parts.append(f"{field}={cnt}")
        if drop_parts:
            findings.append(
                HealthFinding(
                    rule_id="OPT-008",
                    category="Physical / Optics",
                    severity="MEDIUM",
                    device=host,
                    interface=str(pname),
                    title="Sustained interface packet drops",
                    detail=f"Interface drops exceed threshold ({DEFAULT_DROP_THRESHOLD}): {', '.join(drop_parts)}.",
                    remediation="Review QoS queueing, link saturation, and buffer allocation on the port.",
                )
            )


def _check_stp_mac(infra: list[dict], findings: list[HealthFinding]) -> None:
    """Evaluate STP-001 (PVID/TYPE-INC), STP-002 (root disagreement), STP-003 (uplink blocking), MAC-001 (flapping)."""
    # Track root bridges per VLAN/instance across all crawled switches
    roots_by_vlan: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    crawled_infra_hosts = {normalize_hostname(_dev_name(d)) for d in infra}

    for dev in infra:
        host = _dev_name(dev)
        stp = dev.get("stp") or {}
        if isinstance(stp, dict) and stp.get("enabled"):
            vlans = stp.get("vlans") or {}
            if isinstance(vlans, dict):
                for vid, vinfo in vlans.items():
                    if not isinstance(vinfo, dict):
                        continue
                    rb = str(vinfo.get("root_bridge") or "").strip().lower()
                    if rb:
                        roots_by_vlan[str(vid)][rb].append(host)
                    for pname, pstate in (vinfo.get("ports") or {}).items():
                        st_str = str(pstate.get("state") if isinstance(pstate, dict) else pstate).upper()
                        if any(tok in st_str for tok in ("PVID", "TYPE-INC", "TYPE_INC", "BKN")):
                            findings.append(
                                HealthFinding(
                                    rule_id="STP-001",
                                    category="L2 / Trunk / VLAN",
                                    severity="CRITICAL",
                                    device=host,
                                    interface=str(pname),
                                    title="STP PVID / Type inconsistency",
                                    detail=f"Instance {vid} port {pname} in inconsistent STP state '{st_str}'.",
                                    remediation="Align native VLAN IDs and trunk encapsulation on both link peers.",
                                )
                            )

        # Also check normalized per-port stp_state & uplink blocking (STP-001 / STP-003)
        uplink_ports: dict[str, str] = {}
        for nbr in dev.get("neighbors") or []:
            if not isinstance(nbr, dict):
                continue
            lp = str(nbr.get("local_port") or "")
            rd = str(nbr.get("remote_device") or "")
            rd_type = str(nbr.get("device_type") or "").lower()
            if lp and (normalize_hostname(rd) in crawled_infra_hosts or rd_type in ("switch", "router", "firewall")):
                uplink_ports[_norm_port_key(lp)] = rd

        for pname, prec in (dev.get("ports") or {}).items():
            if not isinstance(prec, dict):
                continue
            st_u = str(prec.get("stp_state") or "").upper()
            role_u = str(prec.get("stp_role") or "").upper()
            if any(tok in st_u for tok in ("PVID", "TYPE-INC", "TYPE_INC", "BKN")):
                findings.append(
                    HealthFinding(
                        rule_id="STP-001",
                        category="L2 / Trunk / VLAN",
                        severity="CRITICAL",
                        device=host,
                        interface=str(pname),
                        title="STP PVID / Type inconsistency",
                        detail=f"Port {pname} reports STP state '{st_u}'.",
                        remediation="Align native VLAN and trunk encapsulation across the inter-switch link.",
                    )
                )
            elif (
                _norm_port_key(str(pname)) in uplink_ports
                and (st_u in ("BLK", "BLOCKING", "DISCARDING") or role_u in ("ALTN", "ALTERNATE", "BACKUP"))
                and str(prec.get("oper_state") or "").lower() == "up"
            ):
                peer_h = uplink_ports[_norm_port_key(str(pname))]
                findings.append(
                    HealthFinding(
                        rule_id="STP-003",
                        category="L2 / Trunk / VLAN",
                        severity="HIGH",
                        device=host,
                        interface=str(pname),
                        peer_device=peer_h,
                        title="STP blocking on inter-switch uplink",
                        detail=f"Uplink {pname} facing {peer_h} is in STP role={role_u or 'unknown'} state={st_u or 'unknown'}.",
                        remediation="Verify intended L2 loop-free topology or migrate redundant uplinks to LACP/MC-LAG.",
                    )
                )

        # MAC-001: MAC flapping across distinct non-LAG ports on the same switch & VLAN
        mac_ports: dict[tuple[str, str], set[str]] = defaultdict(set)
        port_to_lag: dict[str, str] = {}
        for pname, prec in (dev.get("ports") or {}).items():
            if isinstance(prec, dict):
                lg = str(prec.get("lag_id") or prec.get("lag_group") or "").strip().lower()
                if lg and lg != "unknown":
                    port_to_lag[_norm_port_key(str(pname))] = lg
        for entry in dev.get("mac_table") or []:
            if not isinstance(entry, dict):
                continue
            mac = str(entry.get("mac") or "").strip().lower()
            vlan = str(entry.get("vlan") or "default").strip()
            intf = str(entry.get("interface") or entry.get("port") or "").strip()
            if not mac or not intf or mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
                continue
            # Ignore multicast/broadcast MACs (LSB of first octet == 1)
            try:
                if int(mac.split(":")[0], 16) & 1:
                    continue
            except ValueError:
                pass
            if intf.lower() in ("cpu", "sup-eth1", "router", "switch", "self"):
                continue
            canonical_intf = port_to_lag.get(_norm_port_key(intf), intf)
            mac_ports[(vlan, mac)].add(canonical_intf)

        for (vlan, mac), pset in sorted(mac_ports.items()):
            if len(pset) >= 2:
                ports_str = ", ".join(sorted(pset))
                findings.append(
                    HealthFinding(
                        rule_id="MAC-001",
                        category="L2 / Trunk / VLAN",
                        severity="CRITICAL",
                        device=host,
                        interface=ports_str,
                        title="MAC address flapping / multi-port appearance",
                        detail=f"MAC {mac} in VLAN {vlan} seen on multiple ports: {ports_str}.",
                        remediation="Investigate L2 bridging loops, misconfigured NIC teaming, or rogue switches.",
                    )
                )

    # STP-002: Multiple distinct roots for the same VLAN/instance
    for vid, rb_map in sorted(roots_by_vlan.items()):
        if len(rb_map) > 1:
            desc = "; ".join(f"{rb} ({', '.join(sorted(hosts))})" for rb, hosts in sorted(rb_map.items()))
            findings.append(
                HealthFinding(
                    rule_id="STP-002",
                    category="L2 / Trunk / VLAN",
                    severity="HIGH",
                    device="Topology-Wide",
                    interface=f"VLAN/Instance {vid}",
                    title="STP root bridge disagreement",
                    detail=f"Multiple STP root bridges observed for {vid}: {desc}.",
                    remediation="Check for split-brain L2 domains, BPDU filtering, or inconsistent STP modes.",
                )
            )


def _check_bgp_and_routing(infra: list[dict], findings: list[HealthFinding]) -> None:
    """Evaluate BGP-001..004 and RT-001..003 across crawled devices."""
    # Map known device IPs -> (hostname, inferred local AS)
    ip_to_host: dict[str, str] = {}
    host_local_as: dict[str, str] = {}
    vrf_rts: dict[str, list[tuple[str, set[str], set[str]]]] = defaultdict(list)

    for dev in infra:
        host = _dev_name(dev)
        if dev.get("ip"):
            ip_to_host[str(dev["ip"]).strip()] = host
        for l3 in dev.get("l3_interfaces") or []:
            if isinstance(l3, dict) and l3.get("ip_address"):
                ip_only = str(l3["ip_address"]).split("/")[0].split()[0].strip()
                if ip_only:
                    ip_to_host[ip_only] = host
        raw_cfg = str(dev.get("raw_config") or "")
        m_as = re.search(r"(?im)^\s*router\s+bgp\s+(\d+)\b", raw_cfg)
        if not m_as:
            m_as = re.search(r"(?im)\bautonomous-system\s+(\d+)\b", raw_cfg)
        if m_as:
            host_local_as[host] = m_as.group(1)

    for dev in infra:
        host = _dev_name(dev)
        persona = str(dev.get("device_persona") or dev.get("device_type") or "").lower()
        peers = [p for p in (dev.get("routing_peers") or []) if isinstance(p, dict)]
        bgp_peers = [p for p in peers if str(p.get("protocol") or "").lower() == "bgp"]

        for bp in bgp_peers:
            nbr_ip = str(bp.get("neighbor_ip") or "")
            remote_as = str(bp.get("remote_as") or "")
            state = str(bp.get("state") or "Unknown").strip()
            st_low = state.lower()
            pfx = bp.get("prefixes_received")

            if st_low not in ("established", "up", "unknown", ""):
                sev = "MEDIUM" if "admin" in st_low or "shut" in st_low else "CRITICAL"
                findings.append(
                    HealthFinding(
                        rule_id="BGP-001",
                        category="L3 / Routing",
                        severity=sev,
                        device=host,
                        interface=nbr_ip,
                        title="BGP peer session down",
                        detail=f"BGP peer {nbr_ip} (AS {remote_as or 'unknown'}) is in state '{state}'.",
                        remediation="Verify underlay reachability, TCP/179 ACLs, authentication, and peer AS config.",
                    )
                )
            elif st_low == "established" and isinstance(pfx, int) and pfx == 0:
                findings.append(
                    HealthFinding(
                        rule_id="BGP-002",
                        category="L3 / Routing",
                        severity="HIGH",
                        device=host,
                        interface=nbr_ip,
                        title="BGP peer advertising 0 prefixes",
                        detail=f"BGP peer {nbr_ip} (AS {remote_as or 'unknown'}) is Established but received 0 prefixes.",
                        remediation="Check inbound/outbound route-maps, prefix-lists, and address-family activation.",
                    )
                )

            peer_host = ip_to_host.get(nbr_ip)
            if peer_host and remote_as and peer_host in host_local_as and host_local_as[peer_host] != remote_as:
                findings.append(
                    HealthFinding(
                        rule_id="BGP-003",
                        category="L3 / Routing",
                        severity="CRITICAL",
                        device=host,
                        interface=nbr_ip,
                        peer_device=peer_host,
                        title="BGP remote-AS mismatch",
                        detail=(
                            f"Peer {nbr_ip} ({peer_host}) configured with remote-AS {remote_as}, "
                            f"but {peer_host} runs local AS {host_local_as[peer_host]}."
                        ),
                        remediation="Correct the configured neighbor remote-as on the peering router.",
                    )
                )

        if len(bgp_peers) == 1:
            findings.append(
                HealthFinding(
                    rule_id="BGP-004",
                    category="L3 / Routing",
                    severity="MEDIUM",
                    device=host,
                    interface=str(bgp_peers[0].get("neighbor_ip") or ""),
                    title="Single BGP peering session (no redundancy)",
                    detail=f"Device has only 1 BGP peer ({bgp_peers[0].get('neighbor_ip')}); no redundant BGP path.",
                    remediation="Evaluate adding a secondary BGP peer for control-plane and transit redundancy.",
                )
            )

        # RT-002: Missing default route on router / firewall
        routes = [r for r in (dev.get("routes") or []) if isinstance(r, dict)]
        if persona in ("router", "firewall") and routes:
            has_default = any(str(r.get("subnet") or "").strip() in ("0.0.0.0/0", "::/0", "default") for r in routes)
            if not has_default:
                findings.append(
                    HealthFinding(
                        rule_id="RT-002",
                        category="L3 / Routing",
                        severity="HIGH",
                        device=host,
                        interface="global",
                        title="Missing default route",
                        detail=f"{persona.capitalize()} has {len(routes)} routes but no 0.0.0.0/0 or ::/0 default route.",
                        remediation="Verify whether a default route is expected (ignore for DFZ/full-table BGP cores).",
                    )
                )

        # RT-003: Route appearing in both default VRF and a named VRF on the same device
        default_prefixes: set[str] = set()
        vrf_prefixes: dict[str, set[str]] = defaultdict(set)
        for r in routes:
            sub = str(r.get("subnet") or "").strip()
            vrf = str(r.get("vrf") or "default").strip()
            if not sub or sub in ("0.0.0.0/0", "::/0"):
                continue
            if vrf.lower() in ("default", "global", ""):
                default_prefixes.add(sub)
            else:
                vrf_prefixes[vrf].add(sub)
        for vrf_name, pset in sorted(vrf_prefixes.items()):
            leaked = sorted(pset & default_prefixes)
            if leaked:
                findings.append(
                    HealthFinding(
                        rule_id="RT-003",
                        category="L3 / Routing",
                        severity="HIGH",
                        device=host,
                        interface=vrf_name,
                        title="Potential VRF-to-default route leak",
                        detail=f"Prefix(es) {', '.join(leaked[:5])} appear in both VRF '{vrf_name}' and default table.",
                        remediation="Audit VRF import/export route-targets and inter-VRF redistribution policies.",
                    )
                )

        # Collect VRF RTs for cross-device RT-001
        for v in dev.get("vrfs") or []:
            if not isinstance(v, dict):
                continue
            vname = str(v.get("name") or "").strip()
            imp = {str(x).strip() for x in (v.get("import_rts") or []) if str(x).strip()}
            exp = {str(x).strip() for x in (v.get("export_rts") or []) if str(x).strip()}
            if vname and (imp or exp):
                vrf_rts[vname].append((host, imp, exp))

    # RT-001: Cross-device VRF RT import/export mismatch
    for vname, entries in sorted(vrf_rts.items()):
        if len(entries) < 2:
            continue
        for i in range(len(entries)):
            h_a, imp_a, exp_a = entries[i]
            for j in range(i + 1, len(entries)):
                h_b, imp_b, exp_b = entries[j]
                if (exp_a and imp_b and not (exp_a & imp_b)) or (exp_b and imp_a and not (exp_b & imp_a)):
                    findings.append(
                        HealthFinding(
                            rule_id="RT-001",
                            category="L3 / Routing",
                            severity="HIGH",
                            device=h_a,
                            interface=vname,
                            peer_device=h_b,
                            title="VRF Route-Target import/export mismatch",
                            detail=(
                                f"VRF '{vname}' RTs do not overlap between {h_a} "
                                f"(imp={sorted(imp_a)}, exp={sorted(exp_a)}) and {h_b} "
                                f"(imp={sorted(imp_b)}, exp={sorted(exp_b)})."
                            ),
                            remediation="Align VRF import/export route-targets across peering PE devices.",
                        )
                    )


_ISOLATED_SEGMENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "Fibre Channel / Storage Fabric",
        re.compile(r"\b(fc|fcoe|vsan|fabric(\s+[ab])?|mds|brocade|nvme(\s+of)?|nvmeof|roce)\b", re.IGNORECASE),
    ),
    (
        "IP Storage / SAN",
        re.compile(r"\b(iscsi|san(\s+[ab])?|nfs|storage|ceph)\b", re.IGNORECASE),
    ),
    (
        "Cluster / HA Heartbeat",
        re.compile(
            r"\b(vmotion|corosync|heartbeat|pfsync|ha\s+sync|cluster\s+sync|replication|backup)\b", re.IGNORECASE
        ),
    ),
    (
        "OOB / Air-Gapped",
        re.compile(r"\b(oob|out\s+of\s+band|ipmi|idrac|ilo|bmc|airgap|air\s+gap|ot|scada)\b", re.IGNORECASE),
    ),
)

_VLAN_ID_FROM_INTF_RE = re.compile(
    r"(?:^vlan[\s._-]*(\d+)$|^irb\.(\d+)$|^bvi(\d+)$|^br-vlan(\d+)$|^[\w/-]+\.(\d+)$)",
    re.IGNORECASE,
)


def _classify_isolated_segment(label: str) -> str | None:
    """Return an intentional isolation role if *label* matches Fibre Channel/iSCSI/HA/OOB naming."""
    text = re.sub(r"[_/.-]+", " ", str(label or "")).strip()
    if not text:
        return None
    for role, pattern in _ISOLATED_SEGMENT_PATTERNS:
        if pattern.search(text):
            return role
    return None


def _parse_l3_ipv4_interface(ip_str: str) -> tuple[ipaddress.IPv4Address, ipaddress.IPv4Network] | None:
    """Parse an IPv4 interface address with CIDR or dotted mask, excluding loopback/link-local/fabric."""
    raw = str(ip_str or "").strip()
    if not raw or raw.lower() in ("n/a", "unassigned", "dhcp", "none"):
        return None
    try:
        if "/" in raw:
            iface = ipaddress.IPv4Interface(raw.split()[0])
        else:
            parts = raw.split()
            if len(parts) >= 2:
                iface = ipaddress.IPv4Interface(f"{parts[0]}/{parts[1]}")
            else:
                return None
    except ValueError:
        return None
    addr = iface.ip
    if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast:
        return None
    # Exclude Junos internal switch fabric 128.0.0.0/16
    if str(addr).startswith("128.0."):
        return None
    return addr, iface.network


def _parse_ipv4_network_safe(prefix_str: str) -> ipaddress.IPv4Network | None:
    """Parse an IPv4 CIDR prefix safely, returning None on invalid/default/non-IPv4 strings."""
    raw = str(prefix_str or "").strip()
    if not raw or raw in ("0.0.0.0/0", "::/0", "default"):
        return None
    try:
        net = ipaddress.IPv4Network(raw, strict=False)
    except ValueError:
        return None
    if net.is_loopback or net.is_link_local or net.is_multicast:
        return None
    return net


def _extract_vlan_id_from_intf(intf_name: str) -> int | None:
    """Extract an integer VLAN ID from SVI/IRB/subinterface names like Vlan10, irb.20, eth0.30."""
    m = _VLAN_ID_FROM_INTF_RE.match(str(intf_name or "").strip())
    if not m:
        return None
    for grp in m.groups():
        if grp is not None:
            vid = int(grp)
            if 1 <= vid <= 4094:
                return vid
    return None


def _is_interface_explicitly_down(status: object, protocol: object = "") -> bool:
    s = f"{status or ''} {protocol or ''}".lower()
    return any(tok in s for tok in ("down", "disabled", "shutdown", "inactive", "err-disabled"))


def _check_extended_routing(infra: list[dict], findings: list[HealthFinding]) -> None:
    """Evaluate RT-004..RT-010 (unrouted VLANs, isolated subnets, loops, static next-hops, return routes, IGP, L3 conflicts)."""
    # 1. Build fleet-wide maps of routed VLANs, device IPs, FHRP VIPs, connected L3 nets, and routes
    routed_vlan_ids: set[int] = set()
    ip_to_host: dict[str, str] = {}
    fhrp_vips: set[str] = set()
    host_has_default: dict[str, bool] = {}
    host_routes: dict[str, list[dict]] = {}
    host_up_nets: dict[str, list[tuple[str, ipaddress.IPv4Address, ipaddress.IPv4Network, str]]] = defaultdict(list)
    host_down_intfs: dict[str, set[str]] = defaultdict(set)
    # route_nh_map[(host, prefix)] -> set of next_hop_hosts
    route_nh_map: dict[tuple[str, str], set[str]] = defaultdict(set)
    # All known non-default IPv4 networks per router/firewall (connected + dynamic/static routes)
    router_known_nets: dict[str, list[ipaddress.IPv4Network]] = defaultdict(list)
    upstream_gateways: list[tuple[str, str]] = []

    for dev in infra:
        host = _dev_name(dev)
        persona = str(dev.get("device_persona") or dev.get("device_type") or "").lower()
        if dev.get("ip"):
            ip_to_host[str(dev["ip"]).strip()] = host
        for rec in dev.get("fhrp") or []:
            if isinstance(rec, dict) and rec.get("virtual_ip"):
                fhrp_vips.add(str(rec["virtual_ip"]).strip())

        intf_detail = dev.get("interfaces_detail") or {}
        for pname, pinfo in intf_detail.items():
            if isinstance(pinfo, dict) and _is_interface_explicitly_down(pinfo.get("status")):
                host_down_intfs[host].add(_norm_port_key(pname))

        routes = [r for r in (dev.get("routes") or []) if isinstance(r, dict)]
        host_routes[host] = routes
        has_def = any(str(r.get("subnet") or "").strip() in ("0.0.0.0/0", "::/0", "default") for r in routes)
        host_has_default[host] = has_def

        if persona in ("firewall", "router") and has_def:
            upstream_gateways.append((host, persona))

        for l3 in dev.get("l3_interfaces") or []:
            if not isinstance(l3, dict):
                continue
            iname = str(l3.get("interface") or "").strip()
            is_down = _is_interface_explicitly_down(l3.get("status"), l3.get("protocol"))
            if is_down and iname:
                host_down_intfs[host].add(_norm_port_key(iname))
            vid = _extract_vlan_id_from_intf(iname)
            if vid is not None and not is_down:
                routed_vlan_ids.add(vid)
            parsed = _parse_l3_ipv4_interface(str(l3.get("ip_address") or ""))
            if parsed:
                addr, net = parsed
                ip_to_host[str(addr)] = host
                if not is_down:
                    pinfo = _lookup_port_info(dev, iname)
                    desc = str(pinfo.get("description") or l3.get("description") or "").strip()
                    host_up_nets[host].append((iname, addr, net, desc))
                    if persona in ("firewall", "router") or routes:
                        router_known_nets[host].append(net)

        for r in routes:
            pnet = _parse_ipv4_network_safe(str(r.get("subnet") or ""))
            if pnet is not None and (persona in ("firewall", "router") or routes):
                router_known_nets[host].append(pnet)

    # Populate circular route map now that ip_to_host is complete
    for dev in infra:
        host = _dev_name(dev)
        for r in host_routes.get(host, []):
            sub = str(r.get("subnet") or "").strip()
            if sub == "default":
                sub = "0.0.0.0/0"
            nh = str(r.get("next_hop") or "").strip()
            if not sub or not nh:
                continue
            nh_host = ip_to_host.get(nh)
            if nh_host and nh_host != host:
                route_nh_map[(host, sub)].add(nh_host)

    # RT-004: Unrouted (L2-only) VLANs across switches (deduplicated per VLAN ID)
    unrouted_vlans: dict[int, tuple[str, str, list[str]]] = {}
    for dev in infra:
        host = _dev_name(dev)
        raw_vlans = dev.get("vlans")
        vlan_items: list[tuple[int, str, str]] = []
        if isinstance(raw_vlans, dict):
            for k, v in raw_vlans.items():
                if not str(k).isdigit():
                    continue
                vid = int(k)
                if isinstance(v, dict):
                    vname = str(v.get("name") or f"VLAN{vid}")
                    vstatus = str(v.get("status") or "active")
                else:
                    vname = str(v or f"VLAN{vid}")
                    vstatus = "active"
                vlan_items.append((vid, vname, vstatus))
        elif isinstance(raw_vlans, list):
            for v in raw_vlans:
                if not isinstance(v, dict):
                    continue
                raw_id = v.get("id") or v.get("vlan_id")
                if raw_id is None or not str(raw_id).isdigit():
                    continue
                vid = int(raw_id)
                vname = str(v.get("name") or f"VLAN{vid}")
                vstatus = str(v.get("status") or "active")
                vlan_items.append((vid, vname, vstatus))

        for vid, vname, vstatus in vlan_items:
            if vid == 1 or 1002 <= vid <= 1005:
                continue
            if any(tok in vstatus.lower() for tok in ("suspend", "shut", "inactive")):
                continue
            if vid in routed_vlan_ids:
                continue
            if vid not in unrouted_vlans:
                unrouted_vlans[vid] = (host, vname, [host])
            else:
                if host not in unrouted_vlans[vid][2]:
                    unrouted_vlans[vid][2].append(host)

    for vid, (primary_host, vname, hosts) in sorted(unrouted_vlans.items()):
        role = _classify_isolated_segment(vname)
        if role:
            findings.append(
                HealthFinding(
                    rule_id="RT-004",
                    category="L3 / Routing",
                    severity="INFO",
                    device=primary_host,
                    interface=f"VLAN {vid}",
                    title=f"Unrouted L2-only VLAN ({role})",
                    detail=(
                        f"VLAN {vid} ('{vname}') is active on {len(hosts)} device(s) ({', '.join(hosts[:4])}) "
                        f"with no L3 SVI/gateway detected. Naming matches intentional {role}."
                    ),
                    remediation="No action needed if intentionally air-gapped (e.g., Fibre Channel/FCoE, iSCSI, vMotion, HA).",
                )
            )
        else:
            findings.append(
                HealthFinding(
                    rule_id="RT-004",
                    category="L3 / Routing",
                    severity="LOW",
                    device=primary_host,
                    interface=f"VLAN {vid}",
                    title="Unrouted (L2-only) VLAN — no L3 gateway detected",
                    detail=(
                        f"VLAN {vid} ('{vname}') is active on {len(hosts)} device(s) ({', '.join(hosts[:4])}) "
                        "but has no routed SVI/subinterface on any crawled L3 device."
                    ),
                    remediation="Verify whether this VLAN is intentionally L2-only (SAN/iSCSI/FCoE/HA/transit) or missing an SVI gateway.",
                )
            )

    # RT-005: Isolated / Non-Internet-Routed L3 Subnets
    for dev in infra:
        host = _dev_name(dev)
        routes = host_routes.get(host, [])
        if not routes or host_has_default.get(host, False):
            continue
        for iname, _addr, net, desc in host_up_nets.get(host, []):
            if net.prefixlen >= 30:
                continue
            known_elsewhere = any(
                any(other_net == net or net.subnet_of(other_net) for other_net in nets)
                for other_host, nets in router_known_nets.items()
                if other_host != host
            )
            if known_elsewhere:
                continue
            role = _classify_isolated_segment(f"{iname} {desc}")
            if role:
                findings.append(
                    HealthFinding(
                        rule_id="RT-005",
                        category="L3 / Routing",
                        severity="INFO",
                        device=host,
                        interface=iname,
                        title=f"Isolated / non-internet-routed subnet ({role})",
                        detail=(
                            f"Subnet {net} on {iname} has no default route on {host} and is not routed by "
                            f"other crawled L3 devices. Naming matches intentional {role}."
                        ),
                        remediation="No action needed if intentionally isolated (Fibre Channel/SAN/iSCSI/OOB/HA).",
                    )
                )
            else:
                findings.append(
                    HealthFinding(
                        rule_id="RT-005",
                        category="L3 / Routing",
                        severity="LOW",
                        device=host,
                        interface=iname,
                        title="Isolated / non-internet-routed subnet — verify intent",
                        detail=(
                            f"Subnet {net} on {iname} has no default route on {host} and is not known by "
                            "any other crawled router/firewall."
                        ),
                        remediation="Confirm if intentionally air-gapped (SAN/iSCSI/lab/OOB) or missing upstream routing/redistribution.",
                    )
                )

    # RT-006: Circular Next-Hop / Routing Loop
    seen_loops: set[tuple[str, str, str]] = set()
    for (host_a, prefix), nh_hosts in sorted(route_nh_map.items()):
        for host_b in sorted(nh_hosts):
            if host_a in route_nh_map.get((host_b, prefix), set()):
                pair = (min(host_a, host_b), max(host_a, host_b), prefix)
                if pair in seen_loops:
                    continue
                seen_loops.add(pair)
                findings.append(
                    HealthFinding(
                        rule_id="RT-006",
                        category="L3 / Routing",
                        severity="CRITICAL",
                        device=pair[0],
                        peer_device=pair[1],
                        interface=prefix,
                        title="Circular next-hop routing loop",
                        detail=f"{pair[0]} and {pair[1]} point prefix {prefix} directly back at each other.",
                        remediation="Break the routing loop by correcting the static next-hop or dynamic route preference on one peer.",
                    )
                )

    # RT-007: Stale / Unreachable Static Next-Hop or Down Egress Interface
    for dev in infra:
        host = _dev_name(dev)
        up_nets = [net for _, _, net, _ in host_up_nets.get(host, [])]
        down_intfs = host_down_intfs.get(host, set())
        non_default_route_nets = [
            pnet
            for r in host_routes.get(host, [])
            if (pnet := _parse_ipv4_network_safe(str(r.get("subnet") or ""))) is not None
        ]
        for r in host_routes.get(host, []):
            proto = str(r.get("protocol") or "").strip().lower()
            if proto not in ("static", "s", "s*"):
                continue
            sub = str(r.get("subnet") or "").strip()
            nh = str(r.get("next_hop") or "").strip()
            egress = str(r.get("interface") or "").strip()
            if any(tok in f"{nh} {egress}".lower() for tok in ("null", "blackhole", "discard", "reject")):
                continue
            if egress and _norm_port_key(egress) in down_intfs:
                findings.append(
                    HealthFinding(
                        rule_id="RT-007",
                        category="L3 / Routing",
                        severity="HIGH",
                        device=host,
                        interface=egress,
                        title="Static route references down egress interface",
                        detail=f"Static route {sub} via {nh or egress} points out interface '{egress}', which is down.",
                        remediation="Restore the egress interface or remove the stale static route.",
                    )
                )
                continue
            if nh and up_nets:
                try:
                    nh_ip = ipaddress.IPv4Address(nh)
                except ValueError:
                    continue
                if nh_ip.is_unspecified or nh_ip.is_loopback:
                    continue
                in_connected = any(nh_ip in net for net in up_nets)
                in_recursive = any(nh_ip in net for net in non_default_route_nets)
                if not in_connected and not in_recursive:
                    findings.append(
                        HealthFinding(
                            rule_id="RT-007",
                            category="L3 / Routing",
                            severity="HIGH",
                            device=host,
                            interface=sub or "static",
                            title="Static route next-hop unreachable",
                            detail=(
                                f"Static route {sub} has next-hop {nh}, which does not fall within any active "
                                f"connected subnet or recursive route on {host}."
                            ),
                            remediation="Verify the next-hop IP address or prune the orphaned static route.",
                        )
                    )

    # RT-008: Asymmetric Routing / Missing Return Route on Upstream Gateway
    if upstream_gateways:
        for gw_host, _gw_persona in upstream_gateways:
            gw_nets = router_known_nets.get(gw_host, [])
            for dev in infra:
                host = _dev_name(dev)
                if host == gw_host:
                    continue
                for iname, _addr, net, desc in host_up_nets.get(host, []):
                    if net.prefixlen >= 30 or not net.is_private:
                        continue
                    if _classify_isolated_segment(f"{iname} {desc}"):
                        continue
                    if not host_has_default.get(host, False):
                        continue
                    has_return = any(net == gnet or net.subnet_of(gnet) for gnet in gw_nets)
                    if not has_return:
                        findings.append(
                            HealthFinding(
                                rule_id="RT-008",
                                category="L3 / Routing",
                                severity="MEDIUM",
                                device=gw_host,
                                peer_device=host,
                                interface=str(net),
                                title="Missing return route on upstream gateway",
                                detail=(
                                    f"Upstream gateway {gw_host} has no route covering downstream subnet {net} "
                                    f"(connected on {host} {iname}); return traffic will fall back to default egress."
                                ),
                                remediation=f"Add a static or dynamic return route for {net} toward {host} on {gw_host}.",
                            )
                        )

    # RT-009: IGP (OSPF / EIGRP / IS-IS) Non-Full Adjacency
    for dev in infra:
        host = _dev_name(dev)
        for peer in dev.get("routing_peers") or []:
            if not isinstance(peer, dict):
                continue
            proto = str(peer.get("protocol") or "").strip().lower()
            if proto not in ("ospf", "ospfv3", "eigrp", "isis", "is-is"):
                continue
            state = str(peer.get("state") or "").strip()
            st_low = state.lower()
            if (
                not st_low
                or st_low in ("full", "up", "established", "unknown")
                or st_low.startswith("full/")
                or "2way/drother" in st_low
            ):
                continue
            nbr_ip = str(peer.get("neighbor_ip") or peer.get("neighbor") or "unknown")
            findings.append(
                HealthFinding(
                    rule_id="RT-009",
                    category="L3 / Routing",
                    severity="HIGH",
                    device=host,
                    interface=nbr_ip,
                    title=f"{proto.upper()} neighbor adjacency not Full",
                    detail=f"{proto.upper()} neighbor {nbr_ip} on {host} is in state '{state}'.",
                    remediation="Check interface MTU, area/AS ID, authentication keys, and hello/dead timers on both peers.",
                )
            )

    # RT-010: L3 Subnet Mask Mismatch or Duplicate Host IP (excluding FHRP VIPs)
    l3_entries: list[tuple[str, str, ipaddress.IPv4Address, ipaddress.IPv4Network]] = []
    for host, items in sorted(host_up_nets.items()):
        for iname, addr, net, _desc in items:
            if str(addr) in fhrp_vips:
                continue
            l3_entries.append((host, iname, addr, net))

    seen_dup_ips: set[tuple[str, str, str]] = set()
    seen_mask_mismatches: set[tuple[str, str, str, str]] = set()
    for i in range(len(l3_entries)):
        h_a, i_a, ip_a, net_a = l3_entries[i]
        for j in range(i + 1, len(l3_entries)):
            h_b, i_b, ip_b, net_b = l3_entries[j]
            if h_a == h_b:
                continue
            if ip_a == ip_b:
                key = (min(h_a, h_b), max(h_a, h_b), str(ip_a))
                if key not in seen_dup_ips:
                    seen_dup_ips.add(key)
                    findings.append(
                        HealthFinding(
                            rule_id="RT-010",
                            category="L3 / Routing",
                            severity="CRITICAL",
                            device=h_a,
                            peer_device=h_b,
                            interface=i_a,
                            peer_interface=i_b,
                            title="Duplicate IPv4 address across devices",
                            detail=f"IP {ip_a} is configured on both {h_a} ({i_a}) and {h_b} ({i_b}) without FHRP VIP.",
                            remediation="Re-address one of the conflicting interfaces to eliminate ARP/L3 instability.",
                        )
                    )
            elif net_a.prefixlen != net_b.prefixlen and (ip_a in net_b and ip_b in net_a):
                mkey = (min(h_a, h_b), max(h_a, h_b), str(net_a), str(net_b))
                if mkey not in seen_mask_mismatches:
                    seen_mask_mismatches.add(mkey)
                    findings.append(
                        HealthFinding(
                            rule_id="RT-010",
                            category="L3 / Routing",
                            severity="HIGH",
                            device=h_a,
                            peer_device=h_b,
                            interface=i_a,
                            peer_interface=i_b,
                            title="L3 subnet mask mismatch across peers",
                            detail=(
                                f"{h_a} ({i_a}: {ip_a}/{net_a.prefixlen}) and "
                                f"{h_b} ({i_b}: {ip_b}/{net_b.prefixlen}) share a segment with unequal subnet masks."
                            ),
                            remediation="Standardize the CIDR prefix length on both L3 interfaces.",
                        )
                    )


def _check_link_symmetry(infra: list[dict], findings: list[HealthFinding]) -> None:
    """Evaluate MTU-001, SPD-001, LAG-001, LAG-002 across correlated neighbor pairs."""
    by_host: dict[str, dict] = {normalize_hostname(_dev_name(d)): d for d in infra}
    seen_pairs: set[tuple[str, str, str, str]] = set()
    seen_lag_pairs: set[tuple[str, str, str, str]] = set()

    for dev_a in infra:
        host_a = _dev_name(dev_a)
        norm_a = normalize_hostname(host_a)
        for nbr in dev_a.get("neighbors") or []:
            if not isinstance(nbr, dict):
                continue
            port_a = str(nbr.get("local_port") or "").strip()
            host_b_raw = str(nbr.get("remote_device") or "").strip()
            port_b = str(nbr.get("remote_port") or "").strip()
            if not port_a or not host_b_raw or not port_b:
                continue
            norm_b = normalize_hostname(host_b_raw)
            dev_b = by_host.get(norm_b)
            if dev_b is None or norm_b == norm_a:
                continue
            host_b = _dev_name(dev_b)
            pair_key = tuple(sorted([(norm_a, _norm_port_key(port_a)), (norm_b, _norm_port_key(port_b))]))
            flat_key = (pair_key[0][0], pair_key[0][1], pair_key[1][0], pair_key[1][1])
            if flat_key in seen_pairs:
                continue
            seen_pairs.add(flat_key)

            info_a = _lookup_port_info(dev_a, port_a)
            info_b = _lookup_port_info(dev_b, port_b)

            # MTU-001 (normalize Ethernet L2 media MTU 1514/1518/1522 -> 1500 IP MTU for cross-vendor parity)
            mtu_a = _safe_int(info_a.get("mtu"))
            mtu_b = _safe_int(info_b.get("mtu"))
            norm_mtu_a = 1500 if mtu_a in (1514, 1518, 1522) else mtu_a
            norm_mtu_b = 1500 if mtu_b in (1514, 1518, 1522) else mtu_b
            if norm_mtu_a and norm_mtu_b and norm_mtu_a != norm_mtu_b:
                findings.append(
                    HealthFinding(
                        rule_id="MTU-001",
                        category="L3 / Routing",
                        severity="MEDIUM",
                        device=host_a,
                        interface=port_a,
                        peer_device=host_b,
                        peer_interface=port_b,
                        title="Interface MTU mismatch",
                        detail=f"{host_a}:{port_a} MTU={mtu_a} differs from {host_b}:{port_b} MTU={mtu_b}.",
                        remediation="Configure matching L2/L3 MTU on both ends to prevent fragmentation or OSPF ExStart hangs.",
                    )
                )

            # SPD-001
            spd_a = _norm_speed_mbps(info_a.get("speed_operational") or info_a.get("speed"))
            spd_b = _norm_speed_mbps(info_b.get("speed_operational") or info_b.get("speed"))
            dup_a = _norm_duplex(info_a.get("duplex"))
            dup_b = _norm_duplex(info_b.get("duplex"))
            if (spd_a and spd_b and spd_a != spd_b) or (dup_a and dup_b and dup_a != dup_b):
                findings.append(
                    HealthFinding(
                        rule_id="SPD-001",
                        category="L3 / Routing",
                        severity="HIGH",
                        device=host_a,
                        interface=port_a,
                        peer_device=host_b,
                        peer_interface=port_b,
                        title="Speed / duplex mismatch on link",
                        detail=(
                            f"{host_a}:{port_a} ({spd_a or '?'}Mb/{dup_a or '?'}) vs "
                            f"{host_b}:{port_b} ({spd_b or '?'}Mb/{dup_b or '?'})."
                        ),
                        remediation="Align speed and duplex auto-negotiation or hardcoded settings on both peers.",
                    )
                )

            # LAG-001 & LAG-002 (ignore sentinel 'none'/'unknown' values on non-LAG ports)
            _no_lag = {"", "unknown", "none", "n/a", "-"}
            lag_a = str(info_a.get("lag_id") or info_a.get("lag_group") or "").strip()
            lag_b = str(info_b.get("lag_id") or info_b.get("lag_group") or "").strip()
            if lag_a.lower() in _no_lag:
                lag_a = ""
            if lag_b.lower() in _no_lag:
                lag_b = ""
            if lag_a or lag_b:
                lkey = tuple(sorted([(norm_a, lag_a.lower()), (norm_b, lag_b.lower())]))
                lflat = (lkey[0][0], lkey[0][1], lkey[1][0], lkey[1][1])
                if lflat in seen_lag_pairs:
                    continue
                seen_lag_pairs.add(lflat)

                if bool(lag_a) != bool(lag_b):
                    findings.append(
                        HealthFinding(
                            rule_id="LAG-002",
                            category="L2 / Trunk / VLAN",
                            severity="HIGH",
                            device=host_a,
                            interface=port_a,
                            peer_device=host_b,
                            peer_interface=port_b,
                            title="Asymmetric LAG / Port-Channel configuration",
                            detail=(
                                f"{host_a}:{port_a} is in LAG '{lag_a or 'none'}' while "
                                f"{host_b}:{port_b} is in LAG '{lag_b or 'none'}'."
                            ),
                            remediation="Configure matching LACP port-channel membership on both link peers.",
                        )
                    )
                elif lag_a and lag_b:
                    mem_a = sum(
                        1
                        for p in (dev_a.get("ports") or {}).values()
                        if isinstance(p, dict)
                        and str(p.get("lag_id") or p.get("lag_group") or "").strip().lower() == lag_a.lower()
                    )
                    mem_b = sum(
                        1
                        for p in (dev_b.get("ports") or {}).values()
                        if isinstance(p, dict)
                        and str(p.get("lag_id") or p.get("lag_group") or "").strip().lower() == lag_b.lower()
                    )
                    if mem_a and mem_b and mem_a != mem_b:
                        findings.append(
                            HealthFinding(
                                rule_id="LAG-001",
                                category="L2 / Trunk / VLAN",
                                severity="HIGH",
                                device=host_a,
                                interface=lag_a,
                                peer_device=host_b,
                                peer_interface=lag_b,
                                title="LACP member count mismatch",
                                detail=f"{host_a}:{lag_a} has {mem_a} member(s) vs {host_b}:{lag_b} with {mem_b} member(s).",
                                remediation="Verify all physical bundle links are cabled, up, and assigned to the LAG.",
                            )
                        )
                    mode_a = str(info_a.get("lacp_mode") or "").strip().lower()
                    mode_b = str(info_b.get("lacp_mode") or "").strip().lower()
                    if mode_a and mode_b and mode_a != "unknown" and mode_b != "unknown":
                        if (mode_a == "passive" and mode_b == "passive") or (
                            ("on" in (mode_a, mode_b)) and mode_a != mode_b
                        ):
                            findings.append(
                                HealthFinding(
                                    rule_id="LAG-002",
                                    category="L2 / Trunk / VLAN",
                                    severity="HIGH",
                                    device=host_a,
                                    interface=lag_a,
                                    peer_device=host_b,
                                    peer_interface=lag_b,
                                    title="LACP negotiation mode mismatch",
                                    detail=f"{host_a}:{lag_a} LACP mode='{mode_a}' vs {host_b}:{lag_b} mode='{mode_b}'.",
                                    remediation="Configure LACP active/active on both sides of the port-channel.",
                                )
                            )


def _check_security_posture(dev: dict, findings: list[HealthFinding]) -> None:
    """Evaluate SEC-001, SEC-002, SEC-004, SEC-005 using normalized multi-vendor security_posture."""
    from net_docu_crawler.drivers.base import extract_security_posture

    host = _dev_name(dev)
    posture = dev.get("security_posture")
    if not isinstance(posture, dict) or not posture:
        posture = extract_security_posture(
            str(dev.get("raw_config") or ""),
            vendor=str(dev.get("vendor") or ""),
            services=dev.get("services") if isinstance(dev.get("services"), dict) else {},
            mgmt_method=str(dev.get("mgmt_method") or ""),
        )

    if posture.get("telnet_enabled"):
        ev = str(posture.get("telnet_evidence") or "Telnet enabled in config/transport")
        findings.append(
            HealthFinding(
                rule_id="SEC-001",
                category="Security / Posture",
                severity="HIGH",
                device=host,
                interface="vty/mgmt",
                title="Cleartext Telnet management enabled",
                detail="Telnet management access detected in configuration or active crawl transport.",
                evidence=ev,
                remediation="Restrict management access to SSHv2 and disable Telnet service.",
            )
        )

    default_comms = posture.get("snmp_default_communities") or []
    if default_comms:
        findings.append(
            HealthFinding(
                rule_id="SEC-002",
                category="Security / Posture",
                severity="HIGH",
                device=host,
                interface="snmp",
                title="Default SNMP v1/v2c community string configured",
                detail=f"Default SNMP community string(s) configured: {', '.join(default_comms)}.",
                evidence=f"communities={default_comms}",
                remediation="Migrate to SNMPv3 with authPriv (SHA-256/AES-128+) and remove default communities.",
            )
        )

    weak_crypto = posture.get("weak_crypto") or []
    if weak_crypto:
        algos = sorted(
            {str(w.get("algorithm") or "") for w in weak_crypto if isinstance(w, dict) and w.get("algorithm")}
        )
        sample_line = str(weak_crypto[0].get("line") or "") if isinstance(weak_crypto[0], dict) else ""
        findings.append(
            HealthFinding(
                rule_id="SEC-004",
                category="Security / Posture",
                severity="MEDIUM",
                device=host,
                interface="crypto",
                title="Weak cryptographic cipher or hash configured",
                detail=f"Deprecated algorithm(s) detected in crypto/VPN/SSH config: {', '.join(algos)}.",
                evidence=sample_line,
                remediation="Upgrade cipher suites to AES-GCM/AES-256, SHA-256+, and TLS 1.2+.",
            )
        )

    local_users = posture.get("local_users") or []
    if local_users and not posture.get("aaa_configured"):
        findings.append(
            HealthFinding(
                rule_id="SEC-005",
                category="Security / Posture",
                severity="LOW",
                device=host,
                interface="aaa",
                title="Local-only accounts without TACACS+/RADIUS AAA",
                detail=f"{len(local_users)} local user account(s) configured with no centralized TACACS+ or RADIUS servers.",
                evidence=f"local_users={', '.join(local_users[:5])}",
                remediation="Integrate device authentication and accounting with centralized TACACS+/RADIUS.",
            )
        )


def _check_system_health(dev: dict, findings: list[HealthFinding]) -> None:
    """Evaluate SEC-003 (NTP sync), RES-001..005 (CPU/mem/FIB/MAC/TCAM), and HA-001..002 (RSP/PSU/fans)."""
    host = _dev_name(dev)
    sh = dev.get("system_health") or {}
    if not isinstance(sh, dict) or not sh:
        return

    if sh.get("ntp_synced") is False:
        findings.append(
            HealthFinding(
                rule_id="SEC-003",
                category="Security / Posture",
                severity="MEDIUM",
                device=host,
                interface="ntp",
                title="NTP clock not synchronized",
                detail="Device has no active synchronized NTP peer (missing stratum/refid lock).",
                evidence=f"ntp_synced=False, stratum={sh.get('ntp_stratum')}",
                remediation="Verify NTP server reachability (UDP/123), source-interface, and VRF routing.",
            )
        )

    cpu = _safe_float(sh.get("cpu_5m_pct"))
    if cpu is not None and cpu > DEFAULT_CPU_WARN_PCT:
        findings.append(
            HealthFinding(
                rule_id="RES-001",
                category="Resource / Capacity",
                severity="HIGH",
                device=host,
                interface="cpu",
                title="High sustained CPU utilization",
                detail=f"5-minute CPU utilization is {cpu:.1f}% (threshold > {DEFAULT_CPU_WARN_PCT:.0f}%).",
                evidence=f"cpu_5m_pct={cpu:.1f}%",
                remediation="Inspect top CPU processes, control-plane policing (CoPP), and routing churn.",
            )
        )

    mem = _safe_float(sh.get("memory_used_pct"))
    if mem is not None and mem > DEFAULT_MEM_WARN_PCT:
        findings.append(
            HealthFinding(
                rule_id="RES-002",
                category="Resource / Capacity",
                severity="HIGH",
                device=host,
                interface="memory",
                title="High memory utilization",
                detail=f"Memory utilization is {mem:.1f}% (threshold > {DEFAULT_MEM_WARN_PCT:.0f}%).",
                evidence=f"memory_used_pct={mem:.1f}%",
                remediation="Check BGP/RIB table growth, memory leaks, and process memory allocations.",
            )
        )

    fib_u, fib_m = _safe_int(sh.get("fib_used")), _safe_int(sh.get("fib_max"))
    if fib_u is not None and fib_m and fib_m > 0 and (fib_u / fib_m * 100.0) > DEFAULT_TABLE_WARN_PCT:
        pct = fib_u / fib_m * 100.0
        findings.append(
            HealthFinding(
                rule_id="RES-003",
                category="Resource / Capacity",
                severity="MEDIUM",
                device=host,
                interface="fib",
                title="FIB table utilization high",
                detail=f"FIB utilization is {pct:.1f}% ({fib_u}/{fib_m} entries).",
                remediation="Summarize prefixes or upgrade hardware forwarding scale.",
            )
        )

    mac_u, mac_m = _safe_int(sh.get("mac_used")), _safe_int(sh.get("mac_max"))
    if mac_u is not None and mac_m and mac_m > 0 and (mac_u / mac_m * 100.0) > DEFAULT_TABLE_WARN_PCT:
        pct = mac_u / mac_m * 100.0
        findings.append(
            HealthFinding(
                rule_id="RES-004",
                category="Resource / Capacity",
                severity="MEDIUM",
                device=host,
                interface="mac-table",
                title="MAC address table utilization high",
                detail=f"MAC table utilization is {pct:.1f}% ({mac_u}/{mac_m} entries).",
                remediation="Segment large L2 broadcast domains or audit for MAC flooding.",
            )
        )

    tcam = _safe_float(sh.get("tcam_used_pct"))
    if tcam is not None and tcam > DEFAULT_TABLE_WARN_PCT:
        findings.append(
            HealthFinding(
                rule_id="RES-005",
                category="Resource / Capacity",
                severity="MEDIUM",
                device=host,
                interface="tcam",
                title="TCAM utilization approaching hardware limit",
                detail=f"TCAM utilization is {tcam:.1f}% (threshold > {DEFAULT_TABLE_WARN_PCT:.0f}%).",
                remediation="Consolidate ACLs/QoS policies or adjust SDM/TCAM carving templates.",
            )
        )

    rsps = [r for r in (sh.get("rsp_states") or []) if isinstance(r, dict)]
    if len(rsps) >= 2:
        offline = [
            r
            for r in rsps
            if str(r.get("state") or "").lower() not in ("online", "ok", "active", "standby", "ios xr run")
        ]
        if offline:
            slots = ", ".join(f"{r.get('slot')}={r.get('state')}" for r in offline)
            findings.append(
                HealthFinding(
                    rule_id="HA-001",
                    category="Redundancy / HA",
                    severity="CRITICAL",
                    device=host,
                    interface="rsp/re",
                    title="Control-plane RSP/RE redundancy degraded",
                    detail=f"Supervisor/RSP slot(s) not online: {slots}.",
                    evidence=slots,
                    remediation="Investigate offline RSP/RE module immediately to restore control-plane redundancy.",
                )
            )

    model_low = str(dev.get("model") or "").lower()
    is_virtual_hw = any(
        tok in model_low
        for tok in ("c9kv", "veos", "vm64", "chr", "qemu", "kvm", "csr1000v", "c8000v", "pa-vm", "virtual")
    )
    ps_list = [ps for ps in (sh.get("power_supplies") or []) if isinstance(ps, dict)]
    all_ps_absent_virtual = (
        is_virtual_hw and bool(ps_list) and all(str(ps.get("status") or "").lower() == "absent" for ps in ps_list)
    )
    if not all_ps_absent_virtual:
        for ps in ps_list:
            if str(ps.get("status") or "").lower() in ("fault", "fail", "absent", "down"):
                findings.append(
                    HealthFinding(
                        rule_id="HA-002",
                        category="Redundancy / HA",
                        severity="HIGH",
                        device=host,
                        interface=str(ps.get("name") or "PSU"),
                        title="Power supply redundancy fault",
                        detail=f"Power supply {ps.get('name')} reports state '{ps.get('status')}'.",
                        evidence=f"{ps.get('name')}={ps.get('status')}",
                        remediation="Check PDU power feed, breaker, and replace failed power supply module.",
                    )
                )

    for fan in sh.get("fans") or []:
        if isinstance(fan, dict) and str(fan.get("status") or "").lower() in ("fault", "fail", "absent", "down"):
            findings.append(
                HealthFinding(
                    rule_id="HA-002",
                    category="Redundancy / HA",
                    severity="HIGH",
                    device=host,
                    interface=str(fan.get("name") or "Fan"),
                    title="Cooling fan redundancy fault",
                    detail=f"Fan module {fan.get('name')} reports state '{fan.get('status')}'.",
                    evidence=f"{fan.get('name')}={fan.get('status')}",
                    remediation="Inspect fan tray seating and replace failed cooling module.",
                )
            )


def _check_golden_intent(dev: dict, golden_policy: dict | None, findings: list[HealthFinding]) -> None:
    """Evaluate CFG-001: vendor-neutral golden-intent drift against an optional golden_policy dict."""
    if not isinstance(golden_policy, dict) or not golden_policy:
        return
    host = _dev_name(dev)
    services = dev.get("services") or {}
    drifts: list[str] = []
    for svc_key in ("ntp_servers", "dns_servers", "tacacs_servers", "radius_servers", "syslog_servers"):
        expected = golden_policy.get(svc_key)
        if isinstance(expected, (list, set, tuple)) and expected:
            actual = set(services.get(svc_key) or [])
            missing = sorted(set(expected) - actual)
            if missing:
                drifts.append(f"missing {svc_key}: {', '.join(missing)}")
    if drifts:
        findings.append(
            HealthFinding(
                rule_id="CFG-001",
                category="Config Hygiene",
                severity="MEDIUM",
                device=host,
                interface="global",
                title="Configuration intent drift from golden baseline",
                detail="; ".join(drifts),
                evidence="; ".join(drifts),
                remediation="Reconcile device baseline infrastructure services with the golden intent policy.",
            )
        )


def _check_fhrp(infra: list[dict], findings: list[HealthFinding]) -> None:
    """Evaluate HSRP-001 across all FHRP/HSRP/VRRP/CARP/HA groups."""
    groups_by_vip: dict[tuple[str, str], list[tuple[str, str, str]]] = defaultdict(list)

    for dev in infra:
        host = _dev_name(dev)
        for rec in dev.get("fhrp") or []:
            if not isinstance(rec, dict):
                continue
            proto = str(rec.get("protocol") or "FHRP").upper()
            grp = str(rec.get("group") or "")
            vip = str(rec.get("vip") or "")
            intf = str(rec.get("interface") or "")
            state = str(rec.get("state") or "unknown").strip()
            st_low = state.lower()

            if st_low in ("init", "down", "fault"):
                findings.append(
                    HealthFinding(
                        rule_id="HSRP-001",
                        category="Redundancy / HA",
                        severity="HIGH",
                        device=host,
                        interface=intf or f"{proto} grp {grp}",
                        title=f"{proto} group in {state} state",
                        detail=f"{proto} group {grp} (VIP {vip or 'N/A'}) on {intf} is in '{state}' state.",
                        remediation="Check interface link status, VLAN trunking, and FHRP hello timers.",
                    )
                )
            if vip:
                groups_by_vip[(proto, vip)].append((host, intf, st_low))

    for (proto, vip), members in sorted(groups_by_vip.items()):
        actives = [m for m in members if m[2] in ("active", "master")]
        if len(actives) > 1:
            hosts_str = ", ".join(f"{h}:{i}" for h, i, _ in actives)
            findings.append(
                HealthFinding(
                    rule_id="HSRP-001",
                    category="Redundancy / HA",
                    severity="HIGH",
                    device=actives[0][0],
                    interface=vip,
                    peer_device=actives[1][0],
                    title=f"{proto} split-brain (multiple Active/Master)",
                    detail=f"Multiple Active/Master peers detected for {proto} VIP {vip}: {hosts_str}.",
                    remediation="Verify L2 connectivity between FHRP peers and ensure multicast hellos are not filtered.",
                )
            )


def _check_config_hygiene(dev: dict, infra_hosts: set[str], findings: list[HealthFinding]) -> None:
    """Evaluate CFG-002 (unused interfaces) and CFG-003 (uplink missing description)."""
    host = _dev_name(dev)
    ports = dev.get("ports") or {}
    idetail = dev.get("interfaces_detail") or {}
    l3_intfs = {
        _norm_port_key(str(i.get("interface") or "")) for i in (dev.get("l3_interfaces") or []) if isinstance(i, dict)
    }

    nbr_by_port: dict[str, dict] = {}
    for n in dev.get("neighbors") or []:
        if isinstance(n, dict) and n.get("local_port"):
            nbr_by_port[_norm_port_key(str(n["local_port"]))] = n

    # CFG-003: Uplink missing description
    for nbr in nbr_by_port.values():
        rd = str(nbr.get("remote_device") or "")
        rd_type = str(nbr.get("device_type") or "").lower()
        if normalize_hostname(rd) not in infra_hosts and rd_type not in INFRA_PERSONAS:
            continue
        lp = str(nbr.get("local_port") or "")
        pinfo = _lookup_port_info(dev, lp)
        if not str(pinfo.get("description") or "").strip():
            findings.append(
                HealthFinding(
                    rule_id="CFG-003",
                    category="Config Hygiene",
                    severity="LOW",
                    device=host,
                    interface=lp,
                    peer_device=rd,
                    title="Uplink interface missing description",
                    detail=f"Uplink {lp} connected to {rd} ({nbr.get('remote_port') or 'unknown'}) has no description.",
                    remediation=f"Add an interface description referencing peer {rd} and remote port.",
                )
            )

    # CFG-002: Unused interfaces (down, no description, no IP, no VLAN, no neighbor)
    unused_ports: list[str] = []
    source_map = ports if ports else idetail
    for pname, pinfo in source_map.items():
        if not isinstance(pinfo, dict):
            continue
        nk = _norm_port_key(str(pname))
        oper = str(pinfo.get("oper_state") or pinfo.get("status") or "").lower()
        if oper not in ("down", "notconnect", "disabled"):
            continue
        if str(pinfo.get("description") or "").strip():
            continue
        if nk in l3_intfs or nk in nbr_by_port:
            continue
        if pinfo.get("access_vlan") or pinfo.get("allowed_vlans"):
            continue
        unused_ports.append(str(pname))

    if unused_ports:
        sample = ", ".join(sorted(unused_ports)[:6])
        extra = f" (+{len(unused_ports) - 6} more)" if len(unused_ports) > 6 else ""
        findings.append(
            HealthFinding(
                rule_id="CFG-002",
                category="Config Hygiene",
                severity="LOW",
                device=host,
                interface=f"{len(unused_ports)} port(s)",
                title="Unused unconfigured interfaces detected",
                detail=f"{len(unused_ports)} down interface(s) have no IP, VLAN, description, or neighbor: {sample}{extra}.",
                remediation="Administratively shut down unused ports and assign them to a parking/blackhole VLAN.",
            )
        )


def _check_discovery_coverage(
    raw_devices: list[dict],
    infra: list[dict],
    findings: list[HealthFinding],
) -> None:
    """
    Evaluate DISC-001 (uncrawled infrastructure neighbors seen via LLDP/CDP/MNDP)
    and DISC-002 (unauthenticated/failed infrastructure hosts recorded in failed_hosts.json).
    """
    crawled_hosts = {normalize_hostname(_dev_name(d)) for d in infra}
    crawled_ips = {str(d.get("ip") or "").strip() for d in infra if d.get("ip")}
    for d in infra:
        for l3 in d.get("l3_interfaces") or []:
            if isinstance(l3, dict) and l3.get("ip_address"):
                crawled_ips.add(str(l3["ip_address"]).split("/")[0].split()[0].strip())

    # DISC-002: Unauthenticated / failed infrastructure targets
    for d in raw_devices or []:
        if not isinstance(d, dict):
            continue
        st = str(d.get("status") or "").strip().lower()
        rc = str(d.get("record_class") or "").strip().lower()
        if st == "unauthenticated" or rc == "unauthenticated_infra":
            ip = str(d.get("ip") or "")
            host = _dev_name(d)
            vendor = str(d.get("vendor") or "Unknown")
            mac = str(d.get("mac_address") or "")
            findings.append(
                HealthFinding(
                    rule_id="DISC-002",
                    category="Discovery / Coverage",
                    severity="HIGH",
                    device=host,
                    interface=ip or "mgmt",
                    device_ip=ip,
                    vendor=vendor,
                    title="Unauthenticated network infrastructure target",
                    detail=f"Reachable infrastructure host {host} ({ip}) failed authentication (MAC={mac or 'unknown'}). See failed_hosts.json.",
                    evidence=f"status={st}, ip={ip}, mac={mac}",
                    remediation="Add valid read-only credentials and re-run with `--retry-failed failed_hosts.json` (see manual_followup_report.md).",
                )
            )

    # DISC-001: Deduplicated uncrawled possible switches/routers/firewalls/APs seen via LLDP/CDP/MNDP
    uncrawled: dict[str, dict] = {}
    for d in infra:
        src_host = _dev_name(d)
        for n in d.get("neighbors") or []:
            if not isinstance(n, dict):
                continue
            rd = str(n.get("remote_device") or "").strip()
            rip = str(n.get("remote_ip") or "").strip()
            rmac = str(n.get("remote_mac") or "").strip()
            rtype = str(n.get("device_type") or "").strip().lower()
            plat = str(n.get("platform") or "").strip()
            lp = str(n.get("local_port") or "").strip()
            if not rd:
                continue
            norm_rd = normalize_hostname(rd)
            if norm_rd in crawled_hosts or (rip and rip in crawled_ips):
                continue
            if rtype and rtype not in INFRA_PERSONAS:
                continue
            bucket = uncrawled.setdefault(
                norm_rd,
                {
                    "name": rd,
                    "ip": rip,
                    "mac": rmac,
                    "type": rtype or "switch",
                    "platform": plat,
                    "seen_on": [],
                },
            )
            if rip and not bucket["ip"]:
                bucket["ip"] = rip
            if rmac and not bucket["mac"]:
                bucket["mac"] = rmac
            if plat and not bucket["platform"]:
                bucket["platform"] = plat
            seen_ref = f"{src_host}:{lp}" if lp else src_host
            if seen_ref not in bucket["seen_on"]:
                bucket["seen_on"].append(seen_ref)

    for info in sorted(uncrawled.values(), key=lambda x: x["name"].lower()):
        seen_str = ", ".join(info["seen_on"][:4])
        if len(info["seen_on"]) > 4:
            seen_str += f" (+{len(info['seen_on']) - 4} more)"
        ip_part = f"IP={info['ip']}" if info["ip"] else "IP=unknown"
        plat_part = f" ({info['platform']})" if info["platform"] else ""
        findings.append(
            HealthFinding(
                rule_id="DISC-001",
                category="Discovery / Coverage",
                severity="MEDIUM",
                device=info["name"],
                interface=info["ip"] or "uncrawled",
                device_ip=info["ip"],
                vendor=info["platform"] or info["type"],
                title=f"Uncrawled {info['type']} neighbor discovered",
                detail=f"Neighbor '{info['name']}'{plat_part} [{ip_part}] seen on {seen_str} was not crawled. Check failed_hosts.json / manual_followup_report.md.",
                evidence=f"type={info['type']}, {ip_part}, mac={info['mac'] or 'unknown'}, seen_on={seen_str}",
                remediation=(
                    f"Add {info['ip'] or info['name']} to crawl targets/credentials "
                    "or verify unmanaged/external peer in failed_hosts.json and manual_followup_report.md."
                ),
            )
        )


def evaluate_health_checks(
    raw_devices: list[dict],
    trunk_audit: dict | None = None,
    golden_policy: dict | None = None,
) -> dict:
    """
    Run the vendor-agnostic health-check engine across all crawled infrastructure devices.
    Merges `TRK-001`..`TRK-007` from `trunk_audit.py` with Optics, STP, MAC, LAG, BGP,
    Routing, MTU/Speed, Security Posture, System Health/Capacity, FHRP, and Config Hygiene checks,
    and enriches every finding with management IP, vendor, operational impact, and vendor-native
    read-only verification commands.
    """
    infra = [d for d in (raw_devices or []) if _is_crawled_infra(d)]
    infra_hosts = {normalize_hostname(_dev_name(d)) for d in infra}
    dev_meta_by_host: dict[str, dict] = {
        normalize_hostname(_dev_name(d)): {
            "ip": str(d.get("ip") or ""),
            "vendor": str(d.get("vendor") or ""),
            "os_type": str(d.get("os_type") or ""),
        }
        for d in infra
    }
    findings: list[HealthFinding] = []

    # 1. Merge trunk audit findings (TRK-001..TRK-007)
    if trunk_audit is None:
        trunk_audit = evaluate_trunk_mismatches(raw_devices or [])
    for tf in (trunk_audit or {}).get("findings") or []:
        if not isinstance(tf, dict):
            continue
        tf_detail = str(tf.get("detail") or tf.get("summary") or "").strip()
        if not tf_detail:
            tf_detail = str(tf.get("title") or tf.get("remediation_hint") or tf.get("rule_id") or "")
        findings.append(
            HealthFinding(
                rule_id=str(tf.get("rule_id") or "TRK-000"),
                category="L2 / Trunk / VLAN",
                severity=str(tf.get("severity") or "MEDIUM").upper(),
                device=str(tf.get("side_a_host") or ""),
                interface=str(tf.get("side_a_port") or ""),
                peer_device=str(tf.get("side_b_host") or ""),
                peer_interface=str(tf.get("side_b_port") or ""),
                title=str(tf.get("title") or tf.get("rule_id") or "Trunk mismatch"),
                detail=tf_detail,
                remediation=str(tf.get("remediation_hint") or tf.get("remediation") or ""),
            )
        )

    # 2. Per-device checks
    for dev in infra:
        _check_optics_and_counters(dev, findings)
        _check_security_posture(dev, findings)
        _check_system_health(dev, findings)
        _check_config_hygiene(dev, infra_hosts, findings)
        _check_golden_intent(dev, golden_policy, findings)

    # 3. Cross-device / topology-wide checks
    _check_stp_mac(infra, findings)
    _check_bgp_and_routing(infra, findings)
    _check_extended_routing(infra, findings)
    _check_link_symmetry(infra, findings)
    _check_fhrp(infra, findings)
    _check_discovery_coverage(raw_devices or [], infra, findings)

    # 4. Enrich every finding with device_ip, vendor, verify_cmd, and impact for engineer actionability
    enriched: list[HealthFinding] = []
    for f in findings:
        meta = dev_meta_by_host.get(normalize_hostname(f.device), {})
        ip = f.device_ip or meta.get("ip", "")
        vendor = f.vendor or meta.get("vendor", "")
        os_type = meta.get("os_type", "")
        vcmd = f.verify_cmd or _resolve_verify_cmd(f.rule_id, vendor, os_type, f.interface)
        imp = f.impact or _RULE_IMPACT.get(f.rule_id, "")
        enriched.append(
            HealthFinding(
                rule_id=f.rule_id,
                category=f.category,
                severity=f.severity,
                device=f.device,
                interface=f.interface,
                title=f.title,
                detail=f.detail,
                remediation=f.remediation,
                peer_device=f.peer_device,
                peer_interface=f.peer_interface,
                device_ip=ip,
                vendor=vendor,
                evidence=f.evidence,
                verify_cmd=vcmd,
                impact=imp,
            )
        )

    # Sort deterministically by severity, rule_id, device, interface
    enriched.sort(
        key=lambda f: (
            _SEVERITY_ORDER.get(f.severity, 9),
            f.rule_id,
            f.device,
            f.interface,
        )
    )

    sev_counts = Counter(f.severity for f in enriched)
    cat_counts = Counter(f.category for f in enriched)
    rule_counts = Counter(f.rule_id for f in enriched)

    return {
        "summary": {
            "total_findings": len(enriched),
            "critical_count": sev_counts.get("CRITICAL", 0),
            "high_count": sev_counts.get("HIGH", 0),
            "medium_count": sev_counts.get("MEDIUM", 0),
            "low_count": sev_counts.get("LOW", 0),
            "info_count": sev_counts.get("INFO", 0),
            "by_category": dict(sorted(cat_counts.items())),
            "by_rule": dict(sorted(rule_counts.items())),
            "devices_evaluated": len(infra),
            "rules_evaluated": list(EVALUATED_RULE_IDS),
        },
        "findings": [f.to_dict() for f in enriched],
    }


def render_health_check_markdown(audit: dict) -> str:
    """Render a vendor-agnostic, engineer-actionable `health_check_report.md` Markdown deliverable."""
    summary = (audit or {}).get("summary") or {}
    findings = (audit or {}).get("findings") or []

    lines: list[str] = [
        "# Vendor-Agnostic Network Health Check Report",
        "",
        "Automated multi-layer audit evaluated across normalized telemetry from all crawled network infrastructure.",
        "",
        "## Executive Summary",
        "",
        "| Metric | Count |",
        "| :--- | ---: |",
        f"| **Devices Evaluated** | `{summary.get('devices_evaluated', 0)}` |",
        f"| **Total Findings** | `{summary.get('total_findings', len(findings))}` |",
        f"| **CRITICAL** | `{summary.get('critical_count', 0)}` |",
        f"| **HIGH** | `{summary.get('high_count', 0)}` |",
        f"| **MEDIUM** | `{summary.get('medium_count', 0)}` |",
        f"| **LOW** | `{summary.get('low_count', 0)}` |",
        f"| **INFO (Advisory)** | `{summary.get('info_count', 0)}` |",
        "",
    ]

    by_cat = summary.get("by_category") or {}
    if by_cat:
        lines.extend(["## Findings by Category", "", "| Category | Findings |", "| :--- | ---: |"])
        for cat, cnt in by_cat.items():
            lines.append(f"| {cat} | `{cnt}` |")
        lines.append("")

    has_disc = any(f.get("rule_id") in ("DISC-001", "DISC-002", "ERR_UNCRAWLED_NEIGHBOR") for f in findings)
    if has_disc:
        lines.extend(
            [
                "> **Discovery Coverage Follow-Up**: Uncrawled or unauthenticated infrastructure targets were detected. "
                "Review [failed_hosts.json](./failed_hosts.json) (for `--retry-failed failed_hosts.json`) and "
                "[manual_followup_report.md](./manual_followup_report.md) for field verification details.",
                "",
            ]
        )

    if not findings:
        lines.extend(
            [
                "## Detailed Findings",
                "",
                "No health-check violations detected across evaluated devices.",
                "",
            ]
        )
        return "\n".join(lines)

    lines.extend(
        [
            "## Detailed Findings",
            "",
            "| Rule | Severity | Device (IP / Vendor) | Interface / Scope | Detail | Verify Command | Remediation |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for f in findings:
        peer = f" <-> {f['peer_device']}" if f.get("peer_device") else ""
        scope = f"{f.get('interface', '')}{peer}".strip() or "-"
        dev_meta = " / ".join(x for x in (f.get("device_ip", ""), f.get("vendor", "")) if x)
        dev_col = f"`{f.get('device', '')}`" + (f" ({dev_meta})" if dev_meta else "")
        detail = str(f.get("detail") or "").replace("|", "\\|")
        vcmd = f"`{str(f.get('verify_cmd') or '').replace('|', '/')}`" if f.get("verify_cmd") else "-"
        rem = str(f.get("remediation") or "").replace("|", "\\|")
        lines.append(
            f"| `{f.get('rule_id', '')}` | **{f.get('severity', '')}** | {dev_col} | "
            f"`{scope}` | {detail} | {vcmd} | {rem} |"
        )
    lines.append("")

    # Dedicated Action Playbook for CRITICAL & HIGH findings
    urgent = [f for f in findings if f.get("severity") in ("CRITICAL", "HIGH")]
    if urgent:
        lines.extend(["## Actionable Verification Playbook (CRITICAL & HIGH)", ""])
        for idx, f in enumerate(urgent, start=1):
            dev_ip = f.get("device_ip") or "unknown IP"
            vendor = f.get("vendor") or "Unknown"
            lines.append(
                f"### {idx}. [{f.get('severity')}] `{f.get('rule_id')}` — {f.get('title')} (`{f.get('device')}` / `{dev_ip}`)"
            )
            lines.append(f"- **Platform**: {vendor} | **Scope**: `{f.get('interface') or 'global'}`")
            lines.append(f"- **Finding**: {f.get('detail')}")
            if f.get("evidence"):
                lines.append(f"- **Evidence**: `{f.get('evidence')}`")
            if f.get("impact"):
                lines.append(f"- **Operational Impact**: {f.get('impact')}")
            if f.get("verify_cmd"):
                lines.append(f"- **Live Verify (Read-Only)**: `{f.get('verify_cmd')}`")
            lines.append(f"- **Recommended Action**: {f.get('remediation')}")
            lines.append("")

    return "\n".join(lines)
