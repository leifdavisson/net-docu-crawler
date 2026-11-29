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
Cisco IOS-XR Driver: ASR 9000, NCS 5000/5500, CRS, XRv9000, and 8000 series.
Supports read-only IOS-XR CLI telemetry (interfaces, BGP/OSPF/IS-IS, VRF, MPLS/LDP,
HSRP/VRRP, Bundle-Ether LACP/L2VPN, optics/DOM) plus optional NETCONF/gNMI enrichment.
Official Documentation: https://www.cisco.com/c/en/us/support/ios-nx-os-software/ios-xr-software/tsd-products-support-series-home.html
"""

import inspect
import logging
import os
import re

import oui_lookup
import parser
from net_docu_crawler.drivers.base import BaseDriver

logger = logging.getLogger(__name__)

_STRICT_HOST_KEY_ENV_VAR = "NDC_STRICT_HOST_KEYS"
_CLI_ERROR_RE = re.compile(
    r"(?:%\s*invalid\s+input|%\s*incomplete\s+command|%\s*ambiguous\s+command|%\s*unknown\s+command|"
    r"%\s*authorization\s+failed|syntax\s+error)",
    re.IGNORECASE,
)
_XR_PROMPT_LINE_RE = re.compile(r"^\s*(?:RP|LC)/\d+/(?:(?:RSP|RP|LC)?\d+)/CPU\d+:[^\r\n#>]+[#>].*$")
_XR_TRAILING_PROMPT_RE = re.compile(r"(?:RP|LC)/\d+/(?:(?:RSP|RP|LC)?\d+)/CPU\d+:[A-Za-z0-9_.-]+(?:\([^)]*\))?[#>]\s*$")
_XR_EXEC_TIMESTAMP_RE = re.compile(
    r"^\s*(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+\S+\s*$"
)
_XR_IFACE_PREFIX = (
    r"(?:Gi|Te|Tw|Twe|Fi|Fo|Hu|FH|BE|Bundle-Ether|GigabitEthernet|TenGigE|"
    r"TwentyFiveGigE|FortyGigE|FiftyGigE|HundredGigE|TwoHundredGigE|FourHundredGigE)"
)


def _is_cli_error(raw: str) -> bool:
    return bool(raw and _CLI_ERROR_RE.search(raw))


def _sanitize_xr_output(raw: str) -> str:
    """
    Strip IOS-XR session artifacts that break CLI parsers:
    1. Leading `terminal exec prompt timestamp` lines (`Sat Nov 28 19:25:00.123 UTC`).
    2. Echoed `cli whitespace completion` prompt lines (`RP/0/RSP0/CPU0:R1#show ...`).
    3. Trailing node-prefixed prompt concatenated onto the last line when trailing newline is missing.
    """
    if not isinstance(raw, str) or not raw:
        return ""
    cleaned_lines: list[str] = []
    seen_content = False
    for line in raw.splitlines():
        if not seen_content and _XR_EXEC_TIMESTAMP_RE.match(line):
            continue
        if _XR_PROMPT_LINE_RE.match(line):
            continue
        stripped_line = _XR_TRAILING_PROMPT_RE.sub("", line)
        if stripped_line.strip():
            seen_content = True
        cleaned_lines.append(stripped_line)
    return "\n".join(cleaned_lines)


def _is_bgp_peer_addr(token: str) -> bool:
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", token):
        return True
    return ":" in token and bool(re.match(r"^[0-9a-fA-F:]+$", token))


def _parse_xr_arp_line(line: str) -> dict | None:
    """Parse a single Cisco IOS-XR `show arp` table row."""
    # Example: 10.0.0.1        00:00:01   0011.2233.4455  Dynamic    ARPA  GigabitEthernet0/0/0/0
    m = re.match(
        r"^\s*(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+([0-9a-fA-F.:-]{12,17})\s+(\S+)\s+\S+\s+(\S+)\s*$",
        line,
    )
    if not m:
        return None
    ip_addr, age, raw_mac, state, intf = m.groups()
    mac = oui_lookup.normalize_mac(raw_mac).lower()
    return {
        "ip": ip_addr,
        "mac": mac,
        "ip_address": ip_addr,
        "mac_address": mac,
        "interface": intf,
        "age": age,
        "type": state.lower(),
        "vendor": oui_lookup.lookup_oui(mac),
    }


def _parse_xr_bgp_summary(raw: str) -> list[dict]:
    """Parse Cisco IOS-XR `show bgp all all summary` / `show bgp vrf all summary` output."""
    peers: list[dict] = []
    cur_vrf = "default"
    cur_afi = "IPv4 Unicast"
    in_table = False
    pending_neighbor: str | None = None

    for line in (raw or "").splitlines():
        s = line.strip()
        if not s:
            continue
        m_vrf = re.match(r"^VRF:\s*(\S+)", s, re.IGNORECASE)
        if m_vrf:
            cur_vrf = m_vrf.group(1)
            in_table = False
            pending_neighbor = None
            continue
        m_afi = re.match(r"^Address Family:\s*(.+)$", s, re.IGNORECASE)
        if m_afi:
            cur_afi = m_afi.group(1).strip()
            in_table = False
            pending_neighbor = None
            continue
        if s.startswith("Neighbor") and "AS" in s:
            in_table = True
            pending_neighbor = None
            continue
        if not in_table:
            continue

        # Neighbor        Spk    AS MsgRcvd MsgSent   TblVer  InQ OutQ  Up/Down  St/PfxRcd
        parts = s.split()
        if len(parts) == 1 and _is_bgp_peer_addr(parts[0]):
            pending_neighbor = parts[0]
            continue
        if pending_neighbor and len(parts) >= 9 and parts[0].isdigit():
            parts = [pending_neighbor, *parts]
            pending_neighbor = None
        else:
            pending_neighbor = None

        if len(parts) >= 10 and _is_bgp_peer_addr(parts[0]):
            uptime = parts[8]
            state_tok = " ".join(parts[9:])
            is_up = state_tok.isdigit()
            peers.append(
                {
                    "protocol": "bgp",
                    "vrf": cur_vrf,
                    "afi": cur_afi,
                    "neighbor_ip": parts[0],
                    "remote_as": parts[2],
                    "asn": parts[2],
                    "uptime": uptime,
                    "state": "Established" if is_up else state_tok,
                    "prefixes_received": int(state_tok) if is_up else 0,
                }
            )
    return peers


def _parse_xr_vrf_detail(raw: str) -> list[dict]:
    """Parse Cisco IOS-XR `show vrf all detail` output (handles `RD not set;` and multi-line RT lists)."""
    vrfs: list[dict] = []
    current: dict | None = None
    in_interfaces = False
    rt_section: str | None = None

    for line in (raw or "").splitlines():
        s = line.strip()
        if not s:
            continue
        m_hdr = re.match(r"^VRF\s+(\S+);\s*RD\s+([^;]+);", s, re.IGNORECASE)
        if m_hdr:
            if current:
                vrfs.append(current)
            raw_rd = m_hdr.group(2).strip()
            current = {
                "name": m_hdr.group(1),
                "rd": "" if raw_rd.lower() == "not set" else raw_rd,
                "import_rts": [],
                "export_rts": [],
                "interfaces": [],
            }
            in_interfaces = False
            rt_section = None
            continue
        if current is None:
            continue

        s_low = s.lower()
        if s_low.startswith("interfaces:"):
            in_interfaces = True
            rt_section = None
            tail = s.split(":", 1)[1].strip()
            if tail:
                current["interfaces"].extend(tok.strip(",") for tok in tail.split() if tok.strip(","))
            continue

        if in_interfaces:
            if any(
                s_low.startswith(k)
                for k in ("address family", "vrf ", "import ", "export ", "description", "no import", "no export")
            ):
                in_interfaces = False
            else:
                current["interfaces"].extend(tok.strip(",") for tok in s.split() if tok.strip(","))
                continue

        if s_low.startswith("import ") and "route-target" in s_low:
            rt_section = "import"
        elif s_low.startswith("export ") and "route-target" in s_low:
            rt_section = "export"
        elif s_low.startswith(("no import", "no export", "address family", "vrf mode", "description")):
            rt_section = None

        m_rt = re.findall(r"RT:(\S+)", s)
        if m_rt:
            if "import" in s_low or rt_section == "import":
                current["import_rts"].extend(m_rt)
            elif "export" in s_low or rt_section == "export":
                current["export_rts"].extend(m_rt)

    if current:
        vrfs.append(current)
    return vrfs


def _parse_xr_ldp_neighbors(raw: str) -> list[dict]:
    """Parse Cisco IOS-XR `show mpls ldp neighbor brief` output."""
    neighbors: list[dict] = []
    for line in (raw or "").splitlines():
        # Peer ID          GR  NSR Up Time     Discovery   Addresses  Labels
        # 10.255.0.2:0     N   N   1d02h       1           3          12
        m = re.match(
            r"^\s*(\d+\.\d+\.\d+\.\d+:\d+)\s+\S+\s+\S+\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$",
            line,
        )
        if m:
            neighbors.append(
                {
                    "peer_id": m.group(1),
                    "uptime": m.group(2),
                    "discovery_sources": int(m.group(3)),
                    "addresses": int(m.group(4)),
                    "labels": int(m.group(5)),
                }
            )
    return neighbors


def _parse_xr_ldp_interfaces(raw: str) -> list[dict]:
    """Parse Cisco IOS-XR `show mpls ldp interface` output."""
    interfaces: list[dict] = []
    for line in (raw or "").splitlines():
        m = re.match(
            rf"^\s*({_XR_IFACE_PREFIX}\S+)\s+(Enabled|Disabled)\s+(.*)$",
            line,
            re.IGNORECASE,
        )
        if m:
            interfaces.append(
                {
                    "interface": m.group(1),
                    "status": m.group(2).lower(),
                    "detail": m.group(3).strip(),
                }
            )
    return interfaces


def _parse_xr_mpls_forwarding(raw: str) -> list[dict]:
    """Parse Cisco IOS-XR `show mpls forwarding-table` summary rows."""
    entries: list[dict] = []
    for line in (raw or "").splitlines():
        # Local  Outgoing    Prefix             Outgoing     Next Hop        Bytes
        # 24001  Pop         10.255.0.2/32      Te0/0/0/0    10.1.1.2        12345
        m = re.match(
            r"^\s*(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+|point2point)\s+(\d+)",
            line,
        )
        if m:
            entries.append(
                {
                    "local_label": m.group(1),
                    "outgoing_label": m.group(2),
                    "prefix": m.group(3),
                    "outgoing_interface": m.group(4),
                    "next_hop": m.group(5),
                    "bytes_switched": int(m.group(6)),
                }
            )
    return entries


def _parse_xr_ipv6_interface_brief(raw: str) -> list[dict]:
    """Parse Cisco IOS-XR `show ipv6 interface brief` output, excluding unassigned and fe80:: link-local addresses."""
    entries: list[dict] = []
    cur_intf: str | None = None
    cur_status = "down"
    cur_proto = "down"

    for line in (raw or "").splitlines():
        if not line.strip():
            continue
        m_hdr = re.match(r"^([A-Za-z][A-Za-z0-9/._-]+)\s+\[([^/\]]+)/([^\]]+)\]\s*$", line.strip())
        if m_hdr:
            cur_intf = m_hdr.group(1).strip()
            raw_st = m_hdr.group(2).strip().lower()
            raw_pr = m_hdr.group(3).strip().lower()
            cur_status = "administratively down" if "shut" in raw_st or "admin" in raw_st else raw_st
            cur_proto = raw_pr
            continue
        if cur_intf is None:
            continue
        tok = line.strip().split()[0]
        tok_low = tok.lower()
        if tok_low in ("unassigned", "::", "::1") or tok_low.startswith("fe80:"):
            continue
        if ":" in tok and re.match(r"^[0-9a-fA-F:]+(?:/\d{1,3})?$", tok):
            entries.append(
                {
                    "interface": cur_intf,
                    "ip_address": tok,
                    "status": cur_status,
                    "protocol": cur_proto,
                    "address_family": "ipv6",
                }
            )
    return entries


def _parse_xr_optics_dom(raw: str) -> list[dict]:
    """Parse Cisco IOS-XR `show controllers optics *` DOM telemetry (TX/RX power, temperature, voltage, vendor/PN/SN)."""
    optics: list[dict] = []
    current: dict | None = None

    def _safe_float(val: str) -> float | None:
        try:
            return float(val)
        except (TypeError, ValueError):
            return None

    for line in (raw or "").splitlines():
        s = line.strip()
        if not s:
            continue
        m_hdr = re.match(r"^(?:Controller:\s*)?(Optics\s*\d+/\d+/\d+/\d+(?:/\d+)?)\b", s, re.IGNORECASE)
        if m_hdr:
            if current is not None:
                optics.append(current)
            port_clean = re.sub(r"\s+", "", m_hdr.group(1))
            current = {
                "port": port_clean,
                "type": "Optics",
                "vendor": "Cisco",
                "part_number": "",
                "serial": "",
                "description": "",
                "tx_power_dbm": None,
                "rx_power_dbm": None,
                "temperature_c": None,
                "voltage_v": None,
            }
            continue
        if current is None:
            continue

        if m_ff := re.match(r"^Form\s+Factor\s*:\s*(.+)$", s, re.IGNORECASE):
            current["type"] = m_ff.group(1).strip()
        elif m_vn := re.match(r"^Vendor\s+Name\s*:\s*(.+)$", s, re.IGNORECASE):
            current["vendor"] = m_vn.group(1).strip()
        elif m_pn := re.match(r"^Vendor\s+Part\s+Number\s*:\s*(\S+)", s, re.IGNORECASE):
            current["part_number"] = m_pn.group(1).strip()
        elif m_sn := re.match(r"^Vendor\s+Serial\s+Number\s*:\s*(\S+)", s, re.IGNORECASE):
            current["serial"] = m_sn.group(1).strip()
        elif m_temp := re.search(r"\bTemperature\s*[=:]\s*(-?\d+(?:\.\d+)?)\s*C?\b", s, re.IGNORECASE):
            current["temperature_c"] = _safe_float(m_temp.group(1))
        elif m_volt := re.search(r"\bVoltage\s*[=:]\s*(\d+(?:\.\d+)?)\s*V?\b", s, re.IGNORECASE):
            current["voltage_v"] = _safe_float(m_volt.group(1))
        if m_tx := re.search(r"\b(?:TX|Transmit)\s+Power\s*[=:]\s*(-?\d+(?:\.\d+)?)\s*dBm\b", s, re.IGNORECASE):
            if current["tx_power_dbm"] is None:
                current["tx_power_dbm"] = _safe_float(m_tx.group(1))
        if m_rx := re.search(r"\b(?:RX|Receive)\s+Power\s*[=:]\s*(-?\d+(?:\.\d+)?)\s*dBm\b", s, re.IGNORECASE):
            if current["rx_power_dbm"] is None:
                current["rx_power_dbm"] = _safe_float(m_rx.group(1))

    if current is not None:
        optics.append(current)
    return optics


def _parse_xr_l2vpn_mac_table(raw: str) -> list[dict]:
    """Parse Cisco IOS-XR `show l2vpn forwarding bridge-domain mac-address` and `show evpn evi mac` rows."""
    entries: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    cur_bd = ""

    for line in (raw or "").splitlines():
        s = line.strip()
        if not s:
            continue
        m_bd = re.match(r"^Bridge\s+group:\s*\S+,\s*bridge-domain:\s*(\S+)", s, re.IGNORECASE)
        if m_bd:
            cur_bd = m_bd.group(1).rstrip(",")
            continue

        # `show evpn evi mac`: VPN-ID  Encap  MAC address  IP address  Nexthop  Label
        m_evpn = re.match(
            r"^\s*(\d+)\s+(?:MPLS|VXLAN|SRv6)\s+([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}|[0-9a-fA-F:]{17})\s+\S+\s+(\S+)",
            line,
            re.IGNORECASE,
        )
        if m_evpn:
            vlan_id = m_evpn.group(1)
            mac = oui_lookup.normalize_mac(m_evpn.group(2)).lower()
            intf = m_evpn.group(3)
            key = (vlan_id, mac, intf)
            if key not in seen:
                seen.add(key)
                entries.append(
                    {
                        "vlan": vlan_id,
                        "mac": mac,
                        "type": "evpn",
                        "interface": intf,
                        "vendor": oui_lookup.lookup_oui(mac),
                    }
                )
            continue

        # `show l2vpn forwarding bridge-domain mac-address`
        m_l2 = re.match(
            r"^\s*([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}|[0-9a-fA-F:]{17})\s+(dynamic|static|evpn|routed|pbb)\s+(\S+(?:\s+id:\s*\S+)?)",
            line,
            re.IGNORECASE,
        )
        if m_l2:
            mac = oui_lookup.normalize_mac(m_l2.group(1)).lower()
            mtype = m_l2.group(2).lower()
            src = m_l2.group(3).strip()
            vlan_id = cur_bd
            if src.lower().startswith("bd id:"):
                vlan_id = src.split(":", 1)[1].strip()
                src = "EVPN"
            key = (vlan_id, mac, src)
            if key not in seen:
                seen.add(key)
                entries.append(
                    {
                        "vlan": vlan_id,
                        "mac": mac,
                        "type": mtype,
                        "interface": src,
                        "vendor": oui_lookup.lookup_oui(mac),
                    }
                )
    return entries


def _parse_xr_l2vpn_bridge_domains(raw: str) -> list[dict]:
    """Parse Cisco IOS-XR `show l2vpn bridge-domain brief` / `show l2vpn bridge-domain summary` rows."""
    bds: list[dict] = []
    for line in (raw or "").splitlines():
        # Bridge Domain   ID    State   ACs (Up/Tot)  PWs (Up/Tot)  EVIs
        # BG1:BD100       100   up      2/2           1/1           1
        m = re.match(
            r"^\s*([A-Za-z0-9_.:-]+)\s+(\d+)\s+(up|down|admin\s+down)\s+(\d+/\d+)\s+(\d+/\d+)(?:\s+(\d+))?",
            line,
            re.IGNORECASE,
        )
        if m:
            bds.append(
                {
                    "name": m.group(1),
                    "id": m.group(2),
                    "state": m.group(3).lower(),
                    "acs": m.group(4),
                    "pws": m.group(5),
                    "evis": int(m.group(6)) if m.group(6) else 0,
                }
            )
    return bds


def _parse_xr_ipv6_routes(raw: str) -> list[dict]:
    """Parse Cisco IOS-XR `show route ipv6` entries (Connected, Local, Static, BGP, OSPF, IS-IS)."""
    proto_map = {
        "C": "Connected",
        "L": "Local",
        "S": "Static",
        "S*": "Static",
        "B": "BGP",
        "O": "OSPF",
        "IA": "OSPF",
        "E1": "OSPF",
        "E2": "OSPF",
        "i": "IS-IS",
        "L1": "IS-IS",
        "L2": "IS-IS",
    }
    routes: list[dict] = []
    cur_proto = ""
    cur_prefix = ""
    for line in (raw or "").splitlines():
        s = line.strip()
        if not s:
            continue
        m_pfx = re.match(r"^([A-Za-z0-9*]+)\s+([0-9a-fA-F:]+/\d{1,3})\s*(.*)$", s)
        if m_pfx and m_pfx.group(1) in proto_map:
            cur_proto = proto_map[m_pfx.group(1)]
            cur_prefix = m_pfx.group(2)
            tail = m_pfx.group(3)
            if "directly connected" in tail.lower():
                intf = tail.split(",")[-1].strip() if "," in tail else ""
                routes.append(
                    {
                        "subnet": cur_prefix,
                        "protocol": cur_proto,
                        "next_hop": "Directly Connected",
                        "interface": intf,
                        "address_family": "ipv6",
                    }
                )
            continue
        if (
            routes
            and routes[-1]["subnet"] == cur_prefix
            and routes[-1]["next_hop"] == "Directly Connected"
            and not routes[-1]["interface"]
        ):
            m_cont_if = re.search(r",\s*([A-Za-z][A-Za-z0-9/._:-]*)\s*$", s)
            if m_cont_if:
                routes[-1]["interface"] = m_cont_if.group(1)
                continue
        if cur_prefix and "via " in s.lower():
            m_via = re.search(r"\bvia\s+([0-9a-fA-F:]+)(?:,\s*([A-Za-z][A-Za-z0-9/._:-]*))?", s, re.IGNORECASE)
            if m_via:
                routes.append(
                    {
                        "subnet": cur_prefix,
                        "protocol": cur_proto,
                        "next_hop": m_via.group(1),
                        "interface": m_via.group(2) or "",
                        "address_family": "ipv6",
                    }
                )
    return routes


def _parse_xr_segment_routing(raw: str) -> list[dict]:
    """Parse Cisco IOS-XR `show segment-routing mapping-server prefix-sid-map ipv4` and `show isis segment-routing label table`."""
    sids: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for line in (raw or "").splitlines():
        # Prefix-SID map: 10.255.0.1/32  16001  1  -
        m_map = re.match(r"^\s*(\d+\.\d+\.\d+\.\d+/\d+)\s+(\d+)\s+(\d+)\b", line)
        if m_map:
            prefix, sid, rng = m_map.group(1), m_map.group(2), int(m_map.group(3))
            if (prefix, sid) not in seen:
                seen.add((prefix, sid))
                sids.append({"prefix": prefix, "sid": sid, "range": rng, "source": "srms"})
            continue
        # IS-IS SR label table: 16002  10.255.0.2/32  (or `16002  Prefix-SID  10.255.0.2/32`)
        m_isis = re.match(r"^\s*(\d+)\s+(?:\S+\s+)?(\d+\.\d+\.\d+\.\d+/\d+)\b", line)
        if m_isis:
            label, prefix = m_isis.group(1), m_isis.group(2)
            if (prefix, label) not in seen:
                seen.add((prefix, label))
                sids.append({"prefix": prefix, "sid": label, "range": 1, "source": "isis-sr"})
    return sids


class CiscoXRDriver(BaseDriver):
    """Driver for Cisco IOS-XR core and edge routing platforms."""

    vendor_name = "Cisco Systems"
    device_persona = "router"
    default_device_type = "router"
    paging_cmd = "terminal length 0"

    def __init__(
        self,
        *args,
        use_netconf: bool = False,
        netconf_port: int = 830,
        use_gnmi: bool = False,
        gnmi_port: int = 57400,
        gnmi_insecure: bool = False,
        strict_host_key_checking: bool = False,
        **kwargs,
    ):
        super().__init__(*args, **kwargs)
        self.use_netconf = use_netconf
        self.netconf_port = netconf_port
        self.use_gnmi = use_gnmi
        self.gnmi_port = gnmi_port
        self.gnmi_insecure = gnmi_insecure
        self.strict_host_key_checking = strict_host_key_checking
        self._cached_show_inventory: str | None = None
        self._use_no_cmd_verify: bool = False
        self._delegated_from_cisco: bool = False

    def _xr_send_command(self, conn, cmd: str) -> str:
        """
        Execute a read-only IOS-XR CLI command with resilience against `cli whitespace completion`
        (retrying once with `cmd_verify=False` on read/echo timeout) and prompt/timestamp sanitization.
        """
        fn = conn.send_command
        supports_cmd_verify = False
        try:
            sig = inspect.signature(fn)
            supports_cmd_verify = "cmd_verify" in sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            )
        except (TypeError, ValueError):
            supports_cmd_verify = False

        if self._use_no_cmd_verify and supports_cmd_verify:
            raw = fn(cmd, cmd_verify=False)
            return _sanitize_xr_output(raw if isinstance(raw, str) else "")

        try:
            raw = fn(cmd)
        except Exception as exc:
            err_l = str(exc).lower()
            is_echo_timeout = any(k in err_l for k in ("pattern not detected", "readtimeout", "timed out", "timeout"))
            if supports_cmd_verify and is_echo_timeout:
                logger.debug(
                    "[%s] IOS-XR '%s' hit echo/read timeout; retrying with cmd_verify=False (whitespace completion guard)",
                    self.ip,
                    cmd,
                )
                raw = fn(cmd, cmd_verify=False)
                self._use_no_cmd_verify = True
            else:
                raise
        return _sanitize_xr_output(raw if isinstance(raw, str) else "")

    def _prepare_xr_session(self, conn, *, include_width_length: bool = False) -> None:
        """Apply strictly read-only session terminal settings (never config mode)."""
        cmds = ["terminal width 511", "terminal length 0"] if include_width_length else []
        cmds.append("terminal exec prompt no-timestamp")
        for cmd in cmds:
            try:
                self._xr_send_command(conn, cmd)
            except Exception as exc:
                logger.debug("[%s] IOS-XR session prep '%s' skipped: %s", self.ip, cmd, exc)

    def connect(self):
        device = self._build_netmiko_params(
            "cisco_xr",
            secret=self.secret,
            global_delay_factor=2,
            include_auth_timeout=True,
        )
        conn = self.connect_netmiko(device)
        if self.secret:
            self._safe_enable(conn)
        self._prepare_xr_session(conn, include_width_length=False)
        return conn

    def crawl(self, conn) -> dict:
        if getattr(self, "_delegated_from_cisco", False):
            self._prepare_xr_session(conn, include_width_length=True)
        return super().crawl(conn)

    def _fetch_inventory(self, conn) -> str:
        """Fetch and cache `show inventory` output across version and optics collection."""
        if self._cached_show_inventory is not None:
            return self._cached_show_inventory
        try:
            raw = self._xr_send_command(conn, "show inventory")
            if _is_cli_error(raw):
                logger.warning("[%s] IOS-XR show inventory returned CLI error: %s", self.ip, raw.strip()[:160])
                self._cached_show_inventory = ""
                return ""
            self._cached_show_inventory = raw or ""
            return self._cached_show_inventory
        except Exception as exc:
            logger.warning("[%s] IOS-XR show inventory failed: %s", self.ip, exc)
            return ""

    def get_version(self, conn) -> dict:
        sh_ver = getattr(self, "_prefetched_sh_ver", None)
        if sh_ver is not None:
            self._prefetched_sh_ver = None
            sh_ver = _sanitize_xr_output(sh_ver)
        else:
            try:
                sh_ver = self._xr_send_command(conn, "show version")
            except Exception as exc:
                logger.warning("[%s] IOS-XR show version failed: %s", self.ip, exc)
                sh_ver = ""

        ver = parser.parse_show_version(sh_ver or "", "cisco_xr")
        ver["os_type"] = "cisco_xr"
        ver["device_type"] = "router"
        ver["device_persona"] = "router"

        if not ver.get("hostname"):
            prompt = self._safe_find_prompt(conn)
            m_host = re.search(r":([^#>]+)[#>]", prompt or "")
            if m_host:
                ver["hostname"] = m_host.group(1).strip()

        sh_inv = self._fetch_inventory(conn)
        if sh_inv:
            for item in parser.parse_show_inventory(sh_inv):
                if "chassis" in item.get("name", "").lower() or "chassis" in item.get("descr", "").lower():
                    if item.get("pid"):
                        ver["model"] = item["pid"]
                    if item.get("sn") and item["sn"] != "N/A":
                        ver["serial"] = item["sn"]
                    break

        # 64-bit eXR (NCS/ASR9k) fallback: one-shot `admin show inventory chassis` (never interactive `admin` mode)
        if not ver.get("serial") or ver.get("serial") == "Unknown":
            try:
                admin_inv = self._xr_send_command(conn, "admin show inventory chassis")
                if admin_inv and not _is_cli_error(admin_inv):
                    for item in parser.parse_show_inventory(admin_inv):
                        if item.get("sn") and item["sn"] != "N/A":
                            ver["serial"] = item["sn"]
                            if not ver.get("model") and item.get("pid"):
                                ver["model"] = item["pid"]
                            break
            except Exception as exc:
                logger.debug("[%s] IOS-XR one-shot admin show inventory chassis unavailable: %s", self.ip, exc)

        if not ver.get("serial"):
            ver["serial"] = "Unknown"
        return ver

    def get_interfaces(self, conn) -> tuple[list, dict]:
        sh_ip_int = ""
        try:
            sh_ip_int = self._xr_send_command(conn, "show ipv4 interface brief")
            if _is_cli_error(sh_ip_int):
                logger.warning("[%s] IOS-XR show ipv4 interface brief returned CLI error", self.ip)
                sh_ip_int = ""
        except Exception as exc:
            logger.warning("[%s] IOS-XR show ipv4 interface brief failed: %s", self.ip, exc)
        l3_ints = [
            e
            for e in (parser.parse_ip_interface_brief(sh_ip_int, "cisco_xr") if sh_ip_int else [])
            if str(e.get("ip_address") or "").strip().lower() not in ("", "unassigned")
            and not str(e.get("interface") or "").lower().startswith(("null", "srte_c_"))
        ]

        sh_ints = ""
        try:
            sh_ints = self._xr_send_command(conn, "show interfaces")
            if _is_cli_error(sh_ints):
                logger.warning("[%s] IOS-XR show interfaces returned CLI error", self.ip)
                sh_ints = ""
        except Exception as exc:
            logger.warning("[%s] IOS-XR show interfaces failed: %s", self.ip, exc)
        raw_detail = parser.parse_show_interfaces(sh_ints, "cisco_xr") if sh_ints else {}
        ints_detail = {k: v for k, v in raw_detail.items() if not str(k).lower().startswith(("null", "srte_c_"))}
        for stats in ints_detail.values():
            if stats.get("mac_address"):
                stats["mac_address"] = oui_lookup.normalize_mac(stats["mac_address"]).lower()

        cidr_by_intf: dict[str, str] = {}
        cur_intf: str | None = None
        for line in (sh_ints or "").splitlines():
            m_hdr = re.match(r"^([A-Za-z0-9/._-]+)\s+is\s+(?:up|down|administratively)", line.strip())
            if m_hdr:
                cur_intf = m_hdr.group(1)
            elif cur_intf:
                m_addr = re.search(r"Internet address is\s+(\d+\.\d+\.\d+\.\d+/\d+)", line)
                if m_addr:
                    cidr_by_intf[cur_intf] = m_addr.group(1)

        for entry in l3_ints:
            ip_val = str(entry.get("ip_address") or "").strip()
            intf_name = str(entry.get("interface") or "").strip()
            if ip_val and "/" not in ip_val and " " not in ip_val and intf_name in cidr_by_intf:
                if cidr_by_intf[intf_name].startswith(ip_val + "/"):
                    entry["ip_address"] = cidr_by_intf[intf_name]

        # Optional IPv6 L3 interface telemetry (`show ipv6 interface brief`)
        try:
            sh_ipv6_int = self._xr_send_command(conn, "show ipv6 interface brief")
            if sh_ipv6_int and sh_ipv6_int.strip() and not _is_cli_error(sh_ipv6_int):
                l3_ints.extend(_parse_xr_ipv6_interface_brief(sh_ipv6_int))
        except Exception as exc:
            logger.debug("[%s] IOS-XR show ipv6 interface brief unavailable: %s", self.ip, exc)

        return l3_ints, ints_detail

    def get_neighbors(self, conn) -> list[dict]:
        neighbors: list[dict] = []
        seen: set[tuple[str, str]] = set()
        lldp_status = "unknown"
        cdp_status = "unknown"

        try:
            sh_lldp = self._xr_send_command(conn, "show lldp neighbors detail")
            low = (sh_lldp or "").lower()
            if "not enabled" in low or "lldp is not running" in low:
                lldp_status = "disabled"
            elif _is_cli_error(sh_lldp):
                lldp_status = "unsupported"
                logger.warning("[%s] IOS-XR show lldp neighbors detail unsupported/error", self.ip)
            else:
                lldp_status = "enabled"
                if "total entries displayed: 0" not in low:
                    for n in parser.parse_lldp_neighbors_detail(sh_lldp, os_type="cisco_xr"):
                        n["remote_platform"] = n.get("platform", "")
                        key = (n.get("local_port", ""), n.get("remote_device", "").lower())
                        if key not in seen and n.get("local_port"):
                            seen.add(key)
                            neighbors.append(n)
        except Exception as exc:
            logger.warning("[%s] IOS-XR show lldp neighbors detail failed: %s", self.ip, exc)

        try:
            sh_cdp = self._xr_send_command(conn, "show cdp neighbors detail")
            low = (sh_cdp or "").lower()
            if "cdp is not enabled" in low:
                cdp_status = "disabled"
            elif _is_cli_error(sh_cdp):
                cdp_status = "unsupported"
                logger.warning("[%s] IOS-XR show cdp neighbors detail unsupported/error", self.ip)
            else:
                cdp_status = "enabled"
                if "total entries displayed: 0" not in low:
                    for n in parser.parse_cdp_neighbors_detail(sh_cdp):
                        n["remote_platform"] = n.get("platform", "")
                        key = (n.get("local_port", ""), n.get("remote_device", "").lower())
                        if key not in seen:
                            seen.add(key)
                            neighbors.append(n)
        except Exception as exc:
            logger.warning("[%s] IOS-XR show cdp neighbors detail failed: %s", self.ip, exc)

        self._discovery_protocols = {
            "lldp": lldp_status,
            "cdp": cdp_status,
            "mndp": "unsupported",
            "notes": "",
        }
        return neighbors

    def get_discovery_protocols(
        self, conn, raw_config: str = "", neighbors: list[dict] | None = None
    ) -> dict[str, str]:
        status = super().get_discovery_protocols(conn, raw_config=raw_config, neighbors=neighbors)
        cfg_low = (raw_config or "").lower()
        if status.get("lldp") == "unknown" and re.search(r"^\s*lldp\s*$", cfg_low, re.MULTILINE):
            status["lldp"] = "enabled"
        if status.get("cdp") == "unknown" and re.search(r"^\s*cdp\s*$", cfg_low, re.MULTILINE):
            status["cdp"] = "enabled"
        return status

    def get_routing_table(self, conn) -> list[dict]:
        """Collect IPv4 RIB from default VRF (`show route`) plus non-default VRFs (`show route vrf all ipv4`)."""
        all_routes: list[dict] = []
        seen: set[tuple[str, str, str, str, str]] = set()

        def _add_route(rt: dict, vrf_name: str | None = None) -> None:
            if vrf_name is not None:
                rt["vrf"] = vrf_name
            key = (
                str(rt.get("vrf") or "default"),
                str(rt.get("subnet") or ""),
                str(rt.get("protocol") or ""),
                str(rt.get("next_hop") or ""),
                str(rt.get("interface") or ""),
            )
            if key not in seen:
                seen.add(key)
                all_routes.append(rt)

        try:
            sh_all = self._xr_send_command(conn, "show route vrf all ipv4")
            if sh_all and sh_all.strip() and not _is_cli_error(sh_all):
                vrf_sections = re.split(r"(?im)^VRF:\s*(\S+)\s*$", sh_all)
                if len(vrf_sections) >= 3:
                    for i in range(1, len(vrf_sections) - 1, 2):
                        vrf_name = vrf_sections[i].strip()
                        if vrf_name.startswith("**"):
                            continue
                        vrf_body = vrf_sections[i + 1]
                        for rt in parser.parse_show_ip_route(vrf_body, "cisco_xr"):
                            _add_route(rt, vrf_name=vrf_name)
                else:
                    for rt in parser.parse_show_ip_route(sh_all, "cisco_xr"):
                        _add_route(rt)
        except Exception as exc:
            logger.warning("[%s] IOS-XR show route vrf all ipv4 failed: %s", self.ip, exc)

        # On IOS-XR, `show route vrf all ipv4` omits the `default` VRF on many releases -> always collect default RIB
        has_default = any(r.get("vrf", "default") == "default" for r in all_routes)
        if not has_default:
            try:
                sh_route = self._xr_send_command(conn, "show route")
                if _is_cli_error(sh_route):
                    logger.warning("[%s] IOS-XR show route returned CLI error", self.ip)
                elif sh_route:
                    for rt in parser.parse_show_ip_route(sh_route, "cisco_xr"):
                        _add_route(rt, vrf_name="default" if all_routes else None)
            except Exception as exc:
                logger.warning("[%s] IOS-XR show route failed: %s", self.ip, exc)

        # Optional IPv6 RIB (`show route ipv6`)
        try:
            sh_v6 = self._xr_send_command(conn, "show route ipv6")
            if sh_v6 and sh_v6.strip() and not _is_cli_error(sh_v6):
                for rt in _parse_xr_ipv6_routes(sh_v6):
                    _add_route(rt, vrf_name="default")
        except Exception as exc:
            logger.debug("[%s] IOS-XR show route ipv6 unavailable: %s", self.ip, exc)
        return all_routes

    def get_arp_table(self, conn) -> list[dict]:
        """Collect ARP entries across all VRFs (`show arp vrf all`) with fallback to `show arp`."""
        entries: list[dict] = []
        raw = ""
        try:
            raw_all = self._xr_send_command(conn, "show arp vrf all")
            if raw_all and raw_all.strip() and not _is_cli_error(raw_all):
                raw = raw_all
        except Exception as exc:
            logger.warning("[%s] IOS-XR show arp vrf all failed: %s", self.ip, exc)

        if not raw:
            try:
                raw = self._xr_send_command(conn, "show arp")
                if _is_cli_error(raw):
                    logger.warning("[%s] IOS-XR show arp returned CLI error", self.ip)
                    return entries
            except Exception as exc:
                logger.warning("[%s] IOS-XR show arp failed: %s", self.ip, exc)
                return entries

        cur_vrf: str | None = None
        for line in (raw or "").splitlines():
            m_vrf = re.match(r"^\s*VRF:\s*(\S+)", line, re.IGNORECASE)
            if m_vrf:
                cur_vrf = m_vrf.group(1).strip()
                continue
            parsed = _parse_xr_arp_line(line)
            if parsed:
                if cur_vrf is not None:
                    parsed["vrf"] = cur_vrf
                entries.append(parsed)
        return entries

    def get_fhrp(self, conn) -> list[dict]:
        fhrp: list[dict] = []
        for proto, cmds in (
            ("HSRP", ("show hsrp brief", "show hsrp summary")),
            ("VRRP", ("show vrrp brief", "show vrrp summary")),
        ):
            proto_entries: list[dict] = []
            for cmd in cmds:
                try:
                    raw = self._xr_send_command(conn, cmd)
                    if not raw or _is_cli_error(raw):
                        continue
                    for line in raw.splitlines():
                        m = re.match(
                            r"^\s*(\S+)\s+(\d+)\s+(\d+)\s+([P\-])?\s*(Active|Standby|Master|Backup|Init|Listen)\b(.*)$",
                            line,
                            re.IGNORECASE,
                        )
                        if m:
                            ips = re.findall(r"\d+\.\d+\.\d+\.\d+", m.group(6))
                            vip = ips[-1] if ips else ""
                            if vip:
                                proto_entries.append(
                                    {
                                        "protocol": proto,
                                        "interface": m.group(1),
                                        "group": m.group(2),
                                        "priority": int(m.group(3)),
                                        "preempt": (m.group(4) or "").strip().upper() == "P",
                                        "state": m.group(5),
                                        "vip": vip,
                                    }
                                )
                    if proto_entries:
                        break
                except Exception as exc:
                    logger.warning("[%s] IOS-XR %s failed: %s", self.ip, cmd, exc)
            fhrp.extend(proto_entries)
        return fhrp

    def get_l2_operational(self, conn) -> dict[str, dict]:
        ops: dict[str, dict] = {}
        try:
            raw_bundle = self._xr_send_command(conn, "show bundle")
            if _is_cli_error(raw_bundle):
                logger.warning("[%s] IOS-XR show bundle returned CLI error", self.ip)
                return ops
            cur_bundle = ""
            for line in (raw_bundle or "").splitlines():
                m_b = re.match(r"^(Bundle-Ether\d+)\s*$", line.strip(), re.IGNORECASE)
                if m_b:
                    cur_bundle = m_b.group(1)
                    ops.setdefault(cur_bundle, {"mode": "trunk", "oper_mode": "trunk", "lag_role": "bundle"})
                    continue
                m_mem = re.match(
                    rf"^\s*({_XR_IFACE_PREFIX}\S+)\s+(Active|Standby|Configured)\b",
                    line,
                    re.IGNORECASE,
                )
                if m_mem and cur_bundle:
                    mem = m_mem.group(1)
                    ops[mem] = {
                        "lag_group": cur_bundle,
                        "lag_id": cur_bundle,
                        "lacp_mode": "active" if "active" in m_mem.group(2).lower() else "passive",
                    }
        except Exception as exc:
            logger.warning("[%s] IOS-XR show bundle failed: %s", self.ip, exc)
        return ops

    def get_mac_table(self, conn) -> list[dict]:
        """Collect carrier L2VPN bridge-domain and EVPN MAC forwarding entries when present."""
        entries: list[dict] = []
        seen: set[tuple[str, str, str]] = set()
        for cmd in ("show l2vpn forwarding bridge-domain mac-address", "show evpn evi mac"):
            try:
                raw = self._xr_send_command(conn, cmd)
                if raw and raw.strip() and not _is_cli_error(raw):
                    for item in _parse_xr_l2vpn_mac_table(raw):
                        key = (item.get("vlan", ""), item.get("mac", ""), item.get("interface", ""))
                        if key not in seen:
                            seen.add(key)
                            entries.append(item)
            except Exception as exc:
                logger.debug("[%s] IOS-XR %s unavailable: %s", self.ip, cmd, exc)
        return entries

    def get_optics(self, conn) -> list[dict]:
        optics: list[dict] = []
        inv_raw = self._fetch_inventory(conn)
        if inv_raw:
            for item in parser.parse_show_inventory(inv_raw):
                name = item.get("name", "")
                descr = item.get("descr", "")
                pid = item.get("pid", "")
                if any(k in descr.lower() or k in pid.lower() for k in ("sfp", "qsfp", "xfp", "cfp", "optic")):
                    optics.append(
                        {
                            "port": name,
                            "type": descr or "SFP",
                            "vendor": "Cisco",
                            "part_number": pid,
                            "serial": item.get("sn", ""),
                            "description": descr,
                            "tx_power_dbm": None,
                            "rx_power_dbm": None,
                            "temperature_c": None,
                            "voltage_v": None,
                        }
                    )

        # Live DOM enrichment via read-only `show controllers optics *`
        try:
            dom_raw = self._xr_send_command(conn, "show controllers optics *")
            if dom_raw and dom_raw.strip() and not _is_cli_error(dom_raw):
                dom_entries = _parse_xr_optics_dom(dom_raw)
                by_coord: dict[str, dict] = {}
                for opt in optics:
                    m_c = re.search(r"(\d+/\d+/\d+/\d+(?:/\d+)?)", opt.get("port", ""))
                    if m_c:
                        by_coord[m_c.group(1)] = opt
                for dom in dom_entries:
                    m_c = re.search(r"(\d+/\d+/\d+/\d+(?:/\d+)?)", dom.get("port", ""))
                    target = by_coord.get(m_c.group(1)) if m_c else None
                    if target is not None:
                        for k in ("tx_power_dbm", "rx_power_dbm", "temperature_c", "voltage_v"):
                            if dom.get(k) is not None:
                                target[k] = dom[k]
                        for k in ("vendor", "part_number", "serial"):
                            if not target.get(k) and dom.get(k):
                                target[k] = dom[k]
                    else:
                        optics.append(dom)
        except Exception as exc:
            logger.debug("[%s] IOS-XR show controllers optics * unavailable: %s", self.ip, exc)

        return optics

    def get_routing_peers(self, conn) -> list[dict]:
        peers: list[dict] = []
        for cmd in ("show bgp all all summary", "show bgp vrf all summary"):
            try:
                raw = self._xr_send_command(conn, cmd)
                if raw and not _is_cli_error(raw):
                    peers.extend(_parse_xr_bgp_summary(raw))
                    if peers:
                        break
            except Exception as exc:
                logger.warning("[%s] IOS-XR %s failed: %s", self.ip, cmd, exc)

        try:
            raw_ospf = self._xr_send_command(conn, "show ospf neighbor")
            if raw_ospf and not _is_cli_error(raw_ospf):
                for line in raw_ospf.splitlines():
                    m_ospf = re.match(
                        r"^\s*(\d+\.\d+\.\d+\.\d+)\s+\d+\s+([A-Za-z0-9_-]+(?:/\s*[A-Za-z0-9_-]+)?)\s+\S+\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)",
                        line,
                    )
                    if m_ospf:
                        state_val = re.sub(r"\s*/\s*", "/", m_ospf.group(2).strip())
                        peers.append(
                            {
                                "protocol": "ospf",
                                "neighbor_id": m_ospf.group(1),
                                "neighbor_ip": m_ospf.group(3),
                                "state": state_val,
                                "interface": m_ospf.group(4),
                            }
                        )
        except Exception as exc:
            logger.warning("[%s] IOS-XR show ospf neighbor failed: %s", self.ip, exc)

        try:
            raw_isis = self._xr_send_command(conn, "show isis neighbors")
            if raw_isis and not _is_cli_error(raw_isis):
                for line in raw_isis.splitlines():
                    if line.strip().lower().startswith(("system id", "is-is", "total")):
                        continue
                    m_isis = re.match(
                        r"^\s*(\S+)\s+(\S+)\s+(\S+)\s+(Up|Init|Down|Failed)\s+\d+",
                        line,
                        re.IGNORECASE,
                    )
                    if m_isis:
                        peers.append(
                            {
                                "protocol": "isis",
                                "neighbor_ip": m_isis.group(1),
                                "system_id": m_isis.group(1),
                                "interface": m_isis.group(2),
                                "snpa": m_isis.group(3),
                                "state": m_isis.group(4),
                            }
                        )
        except Exception as exc:
            logger.warning("[%s] IOS-XR show isis neighbors failed: %s", self.ip, exc)
        return peers

    def get_vrfs(self, conn) -> list[dict]:
        try:
            raw = self._xr_send_command(conn, "show vrf all detail")
            if raw and not _is_cli_error(raw):
                return _parse_xr_vrf_detail(raw)
        except Exception as exc:
            logger.warning("[%s] IOS-XR show vrf all detail failed: %s", self.ip, exc)
        return []

    def get_mpls_ldp(self, conn) -> dict:
        mpls = {"ldp_neighbors": [], "ldp_interfaces": [], "forwarding": []}
        try:
            raw_nbr = self._xr_send_command(conn, "show mpls ldp neighbor brief")
            if raw_nbr and not _is_cli_error(raw_nbr):
                mpls["ldp_neighbors"] = _parse_xr_ldp_neighbors(raw_nbr)
        except Exception as exc:
            logger.warning("[%s] IOS-XR show mpls ldp neighbor brief failed: %s", self.ip, exc)

        try:
            raw_if = self._xr_send_command(conn, "show mpls ldp interface")
            if raw_if and not _is_cli_error(raw_if):
                mpls["ldp_interfaces"] = _parse_xr_ldp_interfaces(raw_if)
        except Exception as exc:
            logger.warning("[%s] IOS-XR show mpls ldp interface failed: %s", self.ip, exc)

        try:
            raw_fwd = self._xr_send_command(conn, "show mpls forwarding-table")
            if raw_fwd and not _is_cli_error(raw_fwd):
                mpls["forwarding"] = _parse_xr_mpls_forwarding(raw_fwd)
        except Exception as exc:
            logger.warning("[%s] IOS-XR show mpls forwarding-table failed: %s", self.ip, exc)

        # Optional Segment Routing SIDs (`show segment-routing ...` / `show isis segment-routing label table`)
        sr_entries: list[dict] = []
        sr_seen: set[tuple[str, str]] = set()
        for cmd in (
            "show segment-routing mapping-server prefix-sid-map ipv4",
            "show isis segment-routing label table",
        ):
            try:
                raw_sr = self._xr_send_command(conn, cmd)
                if raw_sr and raw_sr.strip() and not _is_cli_error(raw_sr):
                    for sid in _parse_xr_segment_routing(raw_sr):
                        key = (sid["prefix"], sid["sid"])
                        if key not in sr_seen:
                            sr_seen.add(key)
                            sr_entries.append(sid)
            except Exception as exc:
                logger.debug("[%s] IOS-XR %s unavailable: %s", self.ip, cmd, exc)
        if sr_entries:
            mpls["segment_routing"] = sr_entries

        # Optional L2VPN Bridge-Domain inventory (`show l2vpn bridge-domain brief`)
        try:
            raw_bd = self._xr_send_command(conn, "show l2vpn bridge-domain brief")
            if raw_bd and raw_bd.strip() and not _is_cli_error(raw_bd):
                bds = _parse_xr_l2vpn_bridge_domains(raw_bd)
                if bds:
                    mpls["l2vpn_bridge_domains"] = bds
        except Exception as exc:
            logger.debug("[%s] IOS-XR show l2vpn bridge-domain brief unavailable: %s", self.ip, exc)

        return mpls

    def get_running_config(self, conn) -> str:
        try:
            return self._xr_send_command(conn, "show running-config")
        except Exception as exc:
            self._log_cmd_failure("show running-config", exc)
            return ""

    def get_stp(self, conn) -> dict:
        """Collect read-only MST Spanning Tree state on IOS-XR when configured."""
        stp: dict = {"enabled": False, "is_root": False, "root_bridge": "", "vlans": {}}
        try:
            raw = self._xr_send_command(conn, "show spanning-tree mst")
            if not raw or not raw.strip() or _is_cli_error(raw) or "no mst" in raw.lower():
                self._set_collection_status("stp", "not_applicable")
                return stp
            cur_inst = ""
            for line in raw.splitlines():
                s = line.strip()
                m_inst = re.match(r"^MST(\d+)\s+vlans\s+mapped:\s*(.+)$", s, re.I)
                if m_inst:
                    cur_inst = f"MST{m_inst.group(1)}"
                    stp["enabled"] = True
                    stp["vlans"][cur_inst] = {"root_bridge": "", "is_root": False, "ports": {}}
                    continue
                if cur_inst:
                    m_rb = re.search(r"Root\s+ID\s+.*?Address\s+([0-9a-fA-F.:]+)", s, re.I)
                    if m_rb:
                        stp["vlans"][cur_inst]["root_bridge"] = m_rb.group(1)
                        if not stp["root_bridge"]:
                            stp["root_bridge"] = m_rb.group(1)
                    if "this bridge is the root" in s.lower():
                        stp["vlans"][cur_inst]["is_root"] = True
                        stp["is_root"] = True
                    m_port = re.match(
                        r"^(\S+)\s+(Root|Desg|Altn|Back|Mstr)\s+(FWD|BLK|LRN|LIS|BKN\*?\S*)\s+(\d+)",
                        s,
                        re.I,
                    )
                    if m_port:
                        stp["vlans"][cur_inst]["ports"][m_port.group(1)] = {
                            "role": m_port.group(2),
                            "state": m_port.group(3),
                            "cost": int(m_port.group(4)),
                        }
        except Exception as exc:
            logger.debug("[%s] IOS-XR show spanning-tree mst unavailable: %s", self.ip, exc)
        return stp

    def get_ipv6_routes(self, conn) -> list[dict]:
        """Collect read-only IPv6 routing table entries on Cisco IOS-XR."""
        routes: list[dict] = []
        try:
            raw = self._xr_send_command(conn, "show route ipv6")
            if raw and raw.strip() and not _is_cli_error(raw):
                for line in raw.splitlines():
                    m = re.match(r"^\s*([A-Z][A-Z0-9* ]{0,4})\s+([0-9a-fA-F:]+/\d+)\s+\[\d+/\d+\]", line)
                    if m:
                        routes.append(
                            {
                                "subnet": m.group(2),
                                "protocol": m.group(1).strip(),
                                "next_hop": "",
                                "interface": "",
                            }
                        )
        except Exception as exc:
            logger.debug("[%s] IOS-XR show route ipv6 failed: %s", self.ip, exc)
        return routes

    def get_interface_counters(self, conn) -> dict[str, dict]:
        """Collect per-interface CRC, error, and drop counters on Cisco IOS-XR (`show interfaces`)."""
        counters: dict[str, dict] = {}
        try:
            raw = self._xr_send_command(conn, "show interfaces")
            if raw and raw.strip() and not _is_cli_error(raw):
                cur_if = ""
                for line in raw.splitlines():
                    m_hdr = re.match(r"^(\S+)\s+is\s+(?:up|down|administratively\s+down)", line, re.I)
                    if m_hdr:
                        cur_if = m_hdr.group(1)
                        continue
                    if not cur_if:
                        continue
                    m_in = re.search(
                        r"(\d+)\s+input\s+errors,\s+(\d+)\s+CRC,\s+\d+\s+frame,\s+\d+\s+overrun",
                        line,
                        re.I,
                    )
                    if m_in:
                        rec = counters.setdefault(cur_if, {})
                        rec["input_errors"] = int(m_in.group(1))
                        rec["crc_errors"] = int(m_in.group(2))
                    m_out = re.search(r"(\d+)\s+output\s+errors", line, re.I)
                    if m_out:
                        counters.setdefault(cur_if, {})["output_errors"] = int(m_out.group(1))
                    m_drop = re.search(r"(\d+)\s+total\s+input\s+drops", line, re.I)
                    if m_drop:
                        counters.setdefault(cur_if, {})["in_drops"] = int(m_drop.group(1))
                    m_odrop = re.search(r"(\d+)\s+total\s+output\s+drops", line, re.I)
                    if m_odrop:
                        counters.setdefault(cur_if, {})["out_drops"] = int(m_odrop.group(1))
        except Exception as exc:
            logger.debug("[%s] IOS-XR show interfaces counters failed: %s", self.ip, exc)
        return counters

    def get_system_health(self, conn) -> dict:
        """Collect read-only CPU, memory, NTP sync, RSP/node platform state, and PSU/fan health on IOS-XR."""
        health: dict = {"power_supplies": [], "fans": [], "rsp_states": []}
        try:
            raw_cpu = self._xr_send_command(conn, "show processes cpu")
            if raw_cpu and not _is_cli_error(raw_cpu):
                m_cpu = re.search(r"five\s+minutes:\s*(\d+)%", raw_cpu, re.I)
                if m_cpu:
                    health["cpu_5m_pct"] = float(m_cpu.group(1))
        except Exception as exc:
            logger.debug("[%s] IOS-XR show processes cpu failed: %s", self.ip, exc)

        try:
            raw_mem = self._xr_send_command(conn, "show memory summary")
            if raw_mem and not _is_cli_error(raw_mem):
                m_tot = re.search(r"Physical\s+Memory:\s*(\d+(?:\.\d+)?)\s*([MG])", raw_mem, re.I)
                m_av = re.search(r"Application\s+Memory\s*:.*?(\d+(?:\.\d+)?)\s*([MG])\s+available", raw_mem, re.I)
                if m_tot and m_av:
                    tot = float(m_tot.group(1)) * (1024 if m_tot.group(2).upper() == "G" else 1)
                    avail = float(m_av.group(1)) * (1024 if m_av.group(2).upper() == "G" else 1)
                    if tot > 0:
                        health["memory_used_pct"] = round((tot - avail) / tot * 100.0, 1)
        except Exception as exc:
            logger.debug("[%s] IOS-XR show memory summary failed: %s", self.ip, exc)

        try:
            raw_ntp = self._xr_send_command(conn, "show ntp associations")
            if raw_ntp and raw_ntp.strip() and not _is_cli_error(raw_ntp):
                synced = False
                for line in raw_ntp.splitlines():
                    m_n = re.match(r"^\s*\*[~#+\-]?\s*(\S+)\s+(\S+)\s+(\d+)\b", line)
                    if m_n:
                        synced = True
                        health["ntp_synced"] = True
                        health["ntp_refid"] = m_n.group(2)
                        health["ntp_stratum"] = int(m_n.group(3))
                        break
                if not synced and ("address" in raw_ntp.lower() or "stratum" in raw_ntp.lower()):
                    health["ntp_synced"] = False
        except Exception as exc:
            logger.debug("[%s] IOS-XR show ntp associations failed: %s", self.ip, exc)

        try:
            raw_plat = self._xr_send_command(conn, "show platform")
            if raw_plat and raw_plat.strip() and not _is_cli_error(raw_plat):
                for line in raw_plat.splitlines():
                    m_rsp = re.match(r"^\s*(0/(?:RSP|RP)\d+/CPU\d+)\s+(\S+)\s+(.+?)\s{2,}", line, re.I)
                    if m_rsp:
                        st = m_rsp.group(3).strip()
                        health["rsp_states"].append(
                            {
                                "slot": m_rsp.group(1),
                                "type": m_rsp.group(2),
                                "state": "online" if "run" in st.lower() or "ok" in st.lower() else st.lower(),
                            }
                        )
        except Exception as exc:
            logger.debug("[%s] IOS-XR show platform failed: %s", self.ip, exc)

        return health

    def get_tunnels(self, conn) -> list[dict]:
        """Collect read-only GRE / SR-TE tunnel policies on IOS-XR."""
        tunnels: list[dict] = []
        try:
            raw = self._xr_send_command(conn, "show segment-routing traffic-eng policy")
            if raw and raw.strip() and not _is_cli_error(raw):
                cur: dict | None = None
                for line in raw.splitlines():
                    m_n = re.match(r"^\s*Name:\s*(\S+)", line, re.I)
                    if m_n:
                        cur = {
                            "name": m_n.group(1),
                            "type": "sr-te",
                            "status": "unknown",
                            "source": "",
                            "destination": "",
                        }
                        tunnels.append(cur)
                        continue
                    if cur is not None:
                        m_ep = re.search(r"End-point:\s*(\S+)", line, re.I)
                        if m_ep:
                            cur["destination"] = m_ep.group(1)
                        m_st = re.search(r"Operational:\s*(\S+)", line, re.I)
                        if m_st:
                            cur["status"] = m_st.group(1).lower()
        except Exception as exc:
            logger.debug("[%s] IOS-XR SR-TE policy query failed: %s", self.ip, exc)
        return tunnels

    def get_commit_history(self, conn) -> list[dict]:
        """Collect read-only IOS-XR configuration commit history (`show configuration commit list`)."""
        commits: list[dict] = []
        try:
            raw = self._xr_send_command(conn, "show configuration commit list")
            if raw and raw.strip() and not _is_cli_error(raw):
                for line in raw.splitlines():
                    m = re.match(r"^\s*\d+\s+(\d+)\s+(\S+)\s+\S+\s+\S+\s+(.+?)\s*$", line)
                    if m:
                        commits.append(
                            {
                                "id": m.group(1),
                                "user": m.group(2),
                                "timestamp": m.group(3).strip(),
                                "label": "",
                            }
                        )
        except Exception as exc:
            logger.debug("[%s] IOS-XR show configuration commit list failed: %s", self.ip, exc)
        return commits[:20]

    def fetch_netconf_operational(self, xpath_filter: str = "/interfaces") -> str:
        """Optional read-only NETCONF <get> query (requires `ncclient`)."""
        if not self.use_netconf:
            return ""
        try:
            from ncclient import manager  # type: ignore[import-not-found]
        except ImportError:
            logger.warning("[%s] --netconf requested, but 'ncclient' is not installed (pip install '.[xr]').", self.ip)
            return ""

        strict_host_keys = self.strict_host_key_checking or os.environ.get(
            _STRICT_HOST_KEY_ENV_VAR, ""
        ).strip().lower() in (
            "1",
            "true",
            "yes",
            "on",
        )
        if not strict_host_keys:
            logger.warning(
                "[%s] NETCONF hostkey_verify=False (set %s=1 or strict_host_key_checking=True to enforce SSH host-key verification).",
                self.ip,
                _STRICT_HOST_KEY_ENV_VAR,
            )

        try:
            with manager.connect(
                host=self.ip,
                port=self.netconf_port,
                username=self.username,
                password=self.password,
                hostkey_verify=strict_host_keys,
                allow_agent=False,
                look_for_keys=False,
                timeout=self.timeout,
            ) as m:
                reply = m.get(filter=("xpath", xpath_filter))
                return getattr(reply, "xml", str(reply))
        except Exception as exc:
            logger.warning("[%s] NETCONF read-only get failed; falling back to CLI: %s", self.ip, exc)
            return ""

    def fetch_gnmi_operational(self, paths: list[str] | None = None) -> dict:
        """Optional read-only gNMI Get() query (requires `pygnmi`)."""
        if not self.use_gnmi:
            return {}
        try:
            from pygnmi.client import gNMIclient  # type: ignore[import-not-found]
        except ImportError:
            logger.warning("[%s] --gnmi requested, but 'pygnmi' is not installed (pip install '.[xr]').", self.ip)
            return {}

        if self.gnmi_insecure:
            logger.warning("[%s] gNMI insecure=True enabled (unverified/plaintext channel).", self.ip)

        target_paths = paths or ["/interfaces/interface/state", "/network-instances/network-instance/bgp"]
        init_kwargs: dict = {
            "target": (self.ip, self.gnmi_port),
            "username": self.username,
            "password": self.password,
            "insecure": self.gnmi_insecure,
        }
        try:
            sig = inspect.signature(gNMIclient)
            params = sig.parameters
            has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
            if "gnmi_timeout" in params or has_varkw:
                init_kwargs["gnmi_timeout"] = self.timeout
            elif "timeout" in params:
                init_kwargs["timeout"] = self.timeout
            if "grpc_options" in params or has_varkw:
                init_kwargs["grpc_options"] = [("grpc.keepalive_timeout_ms", max(1000, int(self.timeout * 1000)))]
        except (TypeError, ValueError):
            init_kwargs["gnmi_timeout"] = self.timeout

        try:
            with gNMIclient(**init_kwargs) as gc:
                get_kwargs: dict = {"path": target_paths, "encoding": "json_ietf"}
                try:
                    get_sig = inspect.signature(gc.get)
                    get_params = get_sig.parameters
                    get_has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in get_params.values())
                    if "timeout" in get_params or get_has_varkw:
                        get_kwargs["timeout"] = self.timeout
                except (TypeError, ValueError):
                    pass
                return gc.get(**get_kwargs)
        except Exception as exc:
            logger.warning("[%s] gNMI read-only Get failed; falling back to CLI: %s", self.ip, exc)
            return {}
