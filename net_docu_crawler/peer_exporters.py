# Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Zero-dependency Open-Source Ecosystem Peer Exporters.

Operates strictly offline on canonical ``devices_dict`` / ``net_docu_crawler_dataset.json``
records and ``build_topology_graph_model()`` output (powered by
[netaddr](https://netaddr.readthedocs.io/)) to seed companion open-source
network engineering platforms with zero extra network traffic:

* **NetBox / Nautobot** (https://netboxlabs.com/ · https://nautobot.com/):
  NetBox 4.2+ compatible bulk-import CSVs (``devices.csv``, ``interfaces.csv``,
  ``mac_addresses.csv``, ``ip_addresses.csv``, ``prefixes.csv``, ``vlans.csv``,
  ``cables.csv``).
* **Containerlab** (https://containerlab.dev/):
  Runnable ``topology.clab.yml`` and ``topology.smoke.clab.yml`` virtual
  digital-twin topologies with vendor-kind mapping and physical port mapping comments.
* **Oxidized / Ansible / Nornir** (https://github.com/ytti/oxidized ·
  https://docs.ansible.com/ · https://nornir.readthedocs.io/):
  ``oxidized_router.db``, ``ansible_inventory.ini``, and ``nornir_hosts.yaml``.
"""

from __future__ import annotations

import csv
import os
import re
from typing import Any

from netaddr import AddrFormatError, IPNetwork

from net_docu_crawler.topology_resolver import is_generic_hostname, is_placeholder_serial

# Canonical OS/vendor mapping:
#   key -> (oxidized_model, ansible_network_os, nornir_platform, clab_kind, clab_image)
_PLATFORM_MAP: list[tuple[tuple[str, ...], tuple[str, str, str, str, str]]] = [
    (
        ("ios-xr", "iosxr", "cisco_xr"),
        ("iosxr", "cisco.iosxr.iosxr", "cisco_xr", "cisco_xrd", "ios-xr/xrd-control-plane:latest"),
    ),
    (
        ("nx-os", "nxos", "cisco_nxos"),
        ("nxos", "cisco.nxos.nxos", "cisco_nxos", "cisco_n9kv", "vrnetlab/cisco_n9kv:latest"),
    ),
    (
        ("sg300", "sg350", "cbs350", "ciscosmb", "cisco_s300"),
        ("ciscosmb", "cisco.ios.ios", "cisco_s300", "linux", "alpine:latest"),
    ),
    (("cisco", "ios"), ("ios", "cisco.ios.ios", "cisco_ios", "cisco_csr1000v", "vrnetlab/cisco_csr1000v:latest")),
    (
        ("juniper", "junos"),
        (
            "junos",
            "junipernetworks.junos.junos",
            "juniper_junos",
            "juniper_vjunosswitch",
            "vrnetlab/juniper_vjunosswitch:latest",
        ),
    ),
    (("arista", "eos"), ("eos", "arista.eos.eos", "arista_eos", "ceos", "ceos:latest")),
    (
        ("procurve", "arubaos-s", "hp_procurve"),
        ("procurve", "arubanetworks.aos_switch.aos_switch", "hp_procurve", "linux", "alpine:latest"),
    ),
    (
        ("aruba", "aos-cx", "aoscx"),
        ("aoscx", "arubanetworks.aoscx.aoscx", "aruba_aoscx", "aruba_aoscx", "vrnetlab/aruba_aoscx:latest"),
    ),
    (
        ("mikrotik", "routeros"),
        (
            "routeros",
            "community.routeros.routeros",
            "mikrotik_routeros",
            "mikrotik_ros",
            "vrnetlab/mikrotik_ros:latest",
        ),
    ),
    (
        ("fortinet", "fortios", "fortigate"),
        ("fortios", "fortinet.fortios.fortios", "fortinet", "fortinet_fortigate", "vrnetlab/fortinet_fortigate:latest"),
    ),
    (
        ("palo alto", "pan-os", "panos"),
        ("panos", "paloaltonetworks.panos.panos", "paloalto_panos", "paloalto_panos", "vrnetlab/paloalto_panos:latest"),
    ),
    (("opnsense", "pfsense", "freebsd"), ("opnsense", "freebsd", "freebsd", "freebsd", "vrnetlab/freebsd:latest")),
    (("openwrt",), ("openwrt", "linux", "linux", "openwrt", "openwrt/rootfs:latest")),
    (("frr", "frrouting"), ("frr", "linux", "linux", "linux", "quay.io/frrouting/frr:10.5.5")),
]

_DEFAULT_PLATFORM = ("generic", "linux", "linux", "linux", "alpine:latest")

_YAML_SPECIAL_LITERALS = frozenset(
    {
        "~",
        "-",
        "true",
        "false",
        "null",
        "yes",
        "no",
        "on",
        "off",
        "y",
        "n",
        ".nan",
        ".inf",
        "+.inf",
        "-.inf",
    }
)
_IPV4_LINK_LOCAL_NET = IPNetwork("169.254.0.0/16")
_IPV6_LINK_LOCAL_NET = IPNetwork("fe80::/10")
_JUNOS_INTERNAL_NET = IPNetwork("128.0.0.0/16")
_PLACEHOLDER_MACS = frozenset({"", "unknown", "none", "n/a", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"})


def _slug_node_name(raw: str) -> str:
    """Return a Containerlab/Ansible/DNS-safe node identifier."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "-", (raw or "device").strip()).strip("-_")
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"n-{cleaned or 'device'}"
    return cleaned.lower()


def _strip_controls(text: str) -> str:
    """Replace CR/LF/TAB runs with a single space and strip remaining C0/DEL control characters."""
    s = re.sub(r"[\r\n\t]+", " ", text)
    return re.sub(r"[\x00-\x1f\x7f]", "", s)


def _yaml_scalar(val: Any) -> str:
    """Format a safe single-line YAML scalar without external PyYAML dependency."""
    s = _strip_controls(str(val if val is not None else "")).strip()
    if s == "":
        return '""'
    needs_quotes = (
        s.lower() in _YAML_SPECIAL_LITERALS
        or bool(re.match(r"^[+-]?(?:\d|\.\d)", s))
        or s.startswith(("-", "+"))
        or bool(re.search(r"[:#\[\]{}&*!|>'\\%@`,?\"~ ]", s))
    )
    if needs_quotes:
        escaped = s.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return s


def _resolve_platform(dev: dict[str, Any]) -> tuple[str, str, str, str, str]:
    """Map a crawled device record to (oxidized, ansible_os, nornir_platform, clab_kind, clab_image)."""
    hay = " ".join(
        str(dev.get(k) or "") for k in ("os_type", "driver", "vendor", "model", "firmware", "device_type")
    ).lower()
    for tokens, mapping in _PLATFORM_MAP:
        if any(tok in hay for tok in tokens):
            return mapping
    return _DEFAULT_PLATFORM


def _resolve_site(dev: dict[str, Any], default_site: str = "Default") -> str:
    """Resolve canonical device site from ``site``, ``site_code``, or ``default_site``."""
    raw = _strip_controls(str(dev.get("site") or dev.get("site_code") or default_site or "Default")).strip()
    if not raw or raw.lower() == "auto":
        return "Default"
    return raw


def _infer_netbox_intf_type(port_name: str, speed_str: str = "") -> str:
    """Map interface name/speed to canonical NetBox interface type slugs."""
    pl = (port_name or "").strip().lower()
    sl = (speed_str or "").strip().lower()
    if pl.startswith(
        (
            "vlan",
            "irb",
            "lo",
            "bvi",
            "svi",
            "tun",
            "wg",
            "gre",
            "vti",
            "ipsec",
            "st0",
            "ae",
            "po",
            "port-channel",
            "bond",
            "bridge",
            "reth",
        )
    ):
        if pl.startswith(("ae", "po", "port-channel", "bond", "reth")):
            return "lag"
        return "virtual"
    if re.search(r"\.[1-9]\d*$", pl):
        return "virtual"
    if "100g" in sl or pl.startswith(("et-", "hu", "hundred")):
        return "100gbase-x-qsfp28"
    if "40g" in sl or pl.startswith(("fo", "forty")):
        return "40gbase-x-qsfpp"
    if "25g" in sl or pl.startswith(("twentyfive", "twe")):
        return "25gbase-x-sfp28"
    if "10g" in sl or pl.startswith(("xe-", "te", "ten", "sfp-sfpplus")):
        return "10gbase-x-sfpp"
    if "1000" in sl or "1g" in sl or pl.startswith(("ge-", "gi", "gig", "ether")):
        return "1000base-t"
    if "100" in sl or pl.startswith(("fa", "fe-")):
        return "100base-tx"
    return "other"


def _parse_cidr(ip_str: str) -> tuple[str, str]:
    """Return ``(host_cidr, network_cidr)`` or ``('', '')`` if invalid/internal/link-local.

    Strips IPv6 ``%zone`` identifiers, rejects loopback, unspecified, multicast,
    link-local (``169.254.0.0/16`` and ``fe80::/10``), and Junos internal fabric
    addresses (``128.0.0.0/16``). Bare IPs and ``/32`` or ``/128`` host addresses
    return an empty ``network_cidr`` so they are omitted from ``prefixes.csv``.
    """
    raw = (ip_str or "").strip()
    if not raw or raw.lower() in ("unassigned", "down", "up", "unset", "n/a", "none", "0.0.0.0", "::", "unnumbered"):
        return "", ""

    has_explicit_mask = False
    parts = raw.split()
    if len(parts) == 2 and "/" not in parts[0]:
        addr_part = parts[0].split("%", 1)[0]
        raw_norm = f"{addr_part}/{parts[1]}"
        has_explicit_mask = True
    elif "/" in parts[0]:
        addr_part, mask_part = parts[0].split("/", 1)
        addr_part = addr_part.split("%", 1)[0]
        raw_norm = f"{addr_part}/{mask_part}"
        has_explicit_mask = True
    else:
        raw_norm = parts[0].split("%", 1)[0]

    try:
        net = IPNetwork(raw_norm)
    except (AddrFormatError, ValueError):
        return "", ""

    ip_obj = net.ip
    if ip_obj.is_loopback() or ip_obj.is_multicast() or ip_obj.value == 0:
        return "", ""
    if ip_obj.version == 4:
        if ip_obj in _IPV4_LINK_LOCAL_NET or ip_obj in _JUNOS_INTERNAL_NET:
            return "", ""
        is_host_prefix = net.prefixlen == 32
    else:
        if ip_obj in _IPV6_LINK_LOCAL_NET:
            return "", ""
        is_host_prefix = net.prefixlen == 128

    host_cidr = f"{ip_obj}/{net.prefixlen}"
    net_cidr = "" if (not has_explicit_mask or is_host_prefix) else str(net.cidr)
    return host_cidr, net_cidr


def _iter_edge_port_pairs(edge: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Extract normalized (src_port, dst_port, speed) tuples from a canonical graph edge."""
    default_spd = str(edge.get("speed_label") or edge.get("speed") or "").strip()
    pairs: list[tuple[str, str, str]] = []
    for po in edge.get("port_pair_objs") or []:
        if not isinstance(po, dict):
            continue
        sp = str(po.get("src_port") or "").strip()
        dp = str(po.get("dst_port") or "").strip()
        spd = str(po.get("speed") or default_spd).strip()
        if sp or dp:
            pairs.append((sp, dp, spd))
    if not pairs:
        sp = str(edge.get("source_port") or "").strip()
        dp = str(edge.get("target_port") or "").strip()
        if sp or dp:
            pairs.append((sp, dp, default_spd))
    return pairs


def _iter_crawled_devices(devices_dict: dict[str, dict[str, Any]]) -> list[tuple[str, dict[str, Any]]]:
    """Return deterministically sorted successfully crawled device records."""
    items: list[tuple[str, dict[str, Any]]] = []
    for ip_key, dev in (devices_dict or {}).items():
        if not isinstance(dev, dict):
            continue
        status = str(dev.get("status") or "success").lower()
        if status != "success":
            continue
        items.append((str(ip_key).strip(), dev))
    items.sort(key=lambda kv: (str(kv[1].get("hostname") or kv[0]).strip().lower(), kv[0]))
    return items


def _build_export_names(crawled: list[tuple[str, dict[str, Any]]]) -> dict[str, str]:
    """Precompute a canonical unique export device name per ``ip_key``.

    Disambiguates generic factory-default hostnames (``OpenWrt``, ``MikroTik``,
    ``opnsense``, etc.) and duplicate hostnames across crawled devices as
    ``f"{host}-{ip_key}"``.
    """
    host_counts: dict[str, int] = {}
    for ip_key, dev in crawled:
        raw_h = _strip_controls(str(dev.get("hostname") or "")).strip()
        eff_h = raw_h or ip_key
        host_counts[eff_h.lower()] = host_counts.get(eff_h.lower(), 0) + 1

    export_names: dict[str, str] = {}
    used_lower: set[str] = set()
    for ip_key, dev in crawled:
        raw_h = _strip_controls(str(dev.get("hostname") or "")).strip()
        if not raw_h:
            cand = ip_key
        elif is_generic_hostname(raw_h) or host_counts.get(raw_h.lower(), 0) > 1:
            cand = f"{raw_h}-{ip_key}"
        else:
            cand = raw_h

        if cand.lower() in used_lower:
            cand = f"{cand}-{ip_key}"
            idx = 2
            base = cand
            while cand.lower() in used_lower:
                cand = f"{base}-{idx}"
                idx += 1
        used_lower.add(cand.lower())
        export_names[ip_key] = cand
    return export_names


def _map_graph_nodes_to_ip_keys(
    graph_model: dict[str, Any],
    crawled: list[tuple[str, dict[str, Any]]],
) -> dict[str, str]:
    """Map crawled ``graph_model['nodes']`` IDs to their canonical ``crawled`` ``ip_key``."""
    ip_to_key: dict[str, str] = {}
    host_counts: dict[str, int] = {}
    raw_host_by_key: dict[str, str] = {}

    for ip_key, dev in crawled:
        ip_to_key[ip_key] = ip_key
        dev_ip = str(dev.get("ip") or "").strip()
        if dev_ip:
            ip_to_key.setdefault(dev_ip, ip_key)
        raw_h = _strip_controls(str(dev.get("hostname") or "")).strip()
        raw_host_by_key[ip_key] = raw_h
        if raw_h:
            hl = raw_h.lower()
            host_counts[hl] = host_counts.get(hl, 0) + 1
            short_l = hl.split(".", 1)[0]
            if short_l != hl:
                host_counts[short_l] = host_counts.get(short_l, 0) + 1

    unique_host_to_key: dict[str, str] = {}
    for ip_key, raw_h in raw_host_by_key.items():
        if not raw_h or is_generic_hostname(raw_h):
            continue
        hl = raw_h.lower()
        if host_counts.get(hl, 0) == 1:
            unique_host_to_key[hl] = ip_key
        short_l = hl.split(".", 1)[0]
        if short_l and host_counts.get(short_l, 0) == 1:
            unique_host_to_key.setdefault(short_l, ip_key)

    node_id_to_key: dict[str, str] = {}
    for n in graph_model.get("nodes") or []:
        if not isinstance(n, dict) or not n.get("is_crawled", True):
            continue
        nid = str(n.get("id") or "")
        if not nid:
            continue
        nip = str(n.get("ip") or "").strip()
        matched_key = ip_to_key.get(nip)
        if not matched_key:
            nh = _strip_controls(str(n.get("hostname") or "")).strip().lower()
            matched_key = unique_host_to_key.get(nh) or unique_host_to_key.get(nh.split(".", 1)[0])
        if matched_key:
            node_id_to_key[nid] = matched_key
    return node_id_to_key


def export_netbox_csv_bundle(
    devices_dict: dict[str, dict[str, Any]],
    output_dir: str,
    default_site: str = "Default",
    trunk_audit: dict[str, Any] | None = None,
) -> list[str]:
    """Export NetBox 4.2+ / Nautobot bulk-import CSVs to ``<output_dir>/06_exports/netbox/``.

    Generates seven canonical CSV files aligned with NetBox 4.2+ bulk-import schemas:
    ``devices.csv``, ``interfaces.csv``, ``mac_addresses.csv``, ``ip_addresses.csv``,
    ``prefixes.csv``, ``vlans.csv``, and ``cables.csv``.
    """
    from net_docu_crawler.topology_renderer import build_topology_graph_model

    nb_dir = os.path.join(output_dir, "06_exports", "netbox")
    os.makedirs(nb_dir, exist_ok=True)

    crawled = _iter_crawled_devices(devices_dict)
    export_names = _build_export_names(crawled)
    written: list[str] = []

    # 1. devices.csv (NetBox 4.x schema uses `role` instead of legacy `device_role`)
    dev_path = os.path.join(nb_dir, "devices.csv")
    with open(dev_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["name", "role", "manufacturer", "device_type", "site", "status", "serial", "comments"])
        for ip_key, dev in crawled:
            host = export_names[ip_key]
            role = str(dev.get("device_persona") or dev.get("device_type") or "network-device").strip() or (
                "network-device"
            )
            vendor = str(dev.get("vendor") or "Generic").strip() or "Generic"
            hw_model = str(dev.get("model") or "Unknown").strip() or "Unknown"
            site = _resolve_site(dev, default_site)
            raw_serial = str(dev.get("serial") or "").strip()
            serial = "" if is_placeholder_serial(raw_serial) else raw_serial
            fw = str(dev.get("firmware") or "").strip()
            mgmt_ip = str(dev.get("ip") or ip_key).strip()
            comments = f"Mgmt IP: {mgmt_ip}" + (f" | Firmware: {fw}" if fw else "")
            w.writerow([host, role, vendor, hw_model, site, "active", serial, comments])
    written.append(dev_path)

    # 2. interfaces.csv (NetBox 4.2+ rejects read-only `mac_address` on dcim.Interface CSV import)
    # 3. mac_addresses.csv (`dcim.MACAddress` introduced in NetBox 4.2+)
    intf_path = os.path.join(nb_dir, "interfaces.csv")
    mac_path = os.path.join(nb_dir, "mac_addresses.csv")
    mac_rows: list[list[str]] = []
    with open(intf_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["device", "name", "type", "enabled", "description"])
        for ip_key, dev in crawled:
            host = export_names[ip_key]
            seen_intfs: set[str] = set()
            for pname, pmeta in sorted((dev.get("interfaces_detail") or {}).items()):
                if not isinstance(pmeta, dict):
                    continue
                seen_intfs.add(pname)
                st = str(pmeta.get("status") or "up").lower()
                enabled = "false" if ("admin" in st or "disabled" in st) else "true"
                itype = _infer_netbox_intf_type(pname, str(pmeta.get("speed") or ""))
                desc = str(pmeta.get("description") or "")
                w.writerow([host, pname, itype, enabled, desc])
                mac = str(pmeta.get("mac_address") or "").strip()
                if mac.lower() not in _PLACEHOLDER_MACS:
                    mac_rows.append([mac, "dcim.interface", host, pname, desc])
            for l3 in dev.get("l3_interfaces") or []:
                iname = str(l3.get("interface") or "").strip()
                if iname and iname not in seen_intfs:
                    seen_intfs.add(iname)
                    w.writerow([host, iname, _infer_netbox_intf_type(iname), "true", ""])
    written.append(intf_path)

    with open(mac_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["mac_address", "assigned_object_type", "device", "interface", "description"])
        w.writerows(mac_rows)
    written.append(mac_path)

    # 4. ip_addresses.csv & 5. prefixes.csv (NetBox 4.2+ polymorphic `scope_type` + `scope_name`)
    ip_path = os.path.join(nb_dir, "ip_addresses.csv")
    pfx_path = os.path.join(nb_dir, "prefixes.csv")
    prefixes_seen: dict[str, tuple[str, str, str]] = {}
    with open(ip_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["address", "status", "device", "interface", "description"])
        for ip_key, dev in crawled:
            host = export_names[ip_key]
            site = _resolve_site(dev, default_site)
            for l3 in dev.get("l3_interfaces") or []:
                host_cidr, net_cidr = _parse_cidr(str(l3.get("ip_address") or ""))
                if not host_cidr:
                    continue
                iname = str(l3.get("interface") or "")
                w.writerow([host_cidr, "active", host, iname, f"Discovered on {host} {iname}".strip()])
                if net_cidr and net_cidr not in prefixes_seen:
                    prefixes_seen[net_cidr] = (site, "", f"Observed via {host} ({iname})")
    written.append(ip_path)

    with open(pfx_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["prefix", "status", "scope_type", "scope_name", "vlan", "description"])
        for net_cidr in sorted(prefixes_seen):
            site, vid, desc = prefixes_seen[net_cidr]
            w.writerow([net_cidr, "active", "dcim.site", site, vid, desc])
    written.append(pfx_path)

    # 6. vlans.csv
    vlan_path = os.path.join(nb_dir, "vlans.csv")
    vlans_seen: dict[tuple[str, str], tuple[str, str]] = {}
    for _ip_key, dev in crawled:
        site = _resolve_site(dev, default_site)
        raw_vlans = dev.get("vlans") or {}
        if isinstance(raw_vlans, dict):
            for vid, vinfo in raw_vlans.items():
                vid_s = str(vid).strip()
                if not vid_s.isdigit():
                    continue
                vname = (
                    str(vinfo.get("name") or f"VLAN_{vid_s}")
                    if isinstance(vinfo, dict)
                    else str(vinfo or f"VLAN_{vid_s}")
                )
                vdesc = str(vinfo.get("description") or "") if isinstance(vinfo, dict) else ""
                vlans_seen.setdefault((site, vid_s), (vname, vdesc))
    with open(vlan_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["vid", "name", "site", "status", "description"])
        for site, vid_s in sorted(vlans_seen, key=lambda kv: (kv[0], int(kv[1]))):
            vname, vdesc = vlans_seen[(site, vid_s)]
            w.writerow([vid_s, vname, site, "active", vdesc])
    written.append(vlan_path)

    # 7. cables.csv (strictly physical direct L2 links; excludes logical edges and virtual/LAG interfaces)
    cable_path = os.path.join(nb_dir, "cables.csv")
    graph_model = build_topology_graph_model(devices_dict, trunk_audit=trunk_audit)
    node_id_to_key = _map_graph_nodes_to_ip_keys(graph_model, crawled)
    used_terminations: set[tuple[str, str]] = set()
    with open(cable_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(
            [
                "side_a_device",
                "side_a_type",
                "side_a_name",
                "side_b_device",
                "side_b_type",
                "side_b_name",
                "status",
                "label",
            ]
        )
        for e in graph_model.get("edges") or []:
            if e.get("transport_type", "direct_l2_uplink") != "direct_l2_uplink" or e.get("is_logical"):
                continue
            src_key = node_id_to_key.get(str(e.get("source") or ""), "")
            dst_key = node_id_to_key.get(str(e.get("target") or ""), "")
            if not (src_key and dst_key) or src_key == dst_key:
                continue
            src_h = export_names[src_key]
            dst_h = export_names[dst_key]
            for src_p, dst_p, spd in _iter_edge_port_pairs(e):
                if not (src_p and dst_p):
                    continue
                if _infer_netbox_intf_type(src_p) in ("virtual", "lag") or _infer_netbox_intf_type(dst_p) in (
                    "virtual",
                    "lag",
                ):
                    continue
                term_a = (src_h.lower(), src_p.lower())
                term_b = (dst_h.lower(), dst_p.lower())
                if term_a in used_terminations or term_b in used_terminations:
                    continue
                used_terminations.add(term_a)
                used_terminations.add(term_b)
                w.writerow([src_h, "dcim.interface", src_p, dst_h, "dcim.interface", dst_p, "connected", spd])
    written.append(cable_path)

    return written


def _format_clab_ifname(kind: str, idx: int, smoke_only: bool) -> str:
    """Format Containerlab endpoint interface name per node ``kind``."""
    if not smoke_only and kind == "cisco_xrd":
        return f"Gi0-0-0-{idx - 1}"
    return f"eth{idx}"


def export_containerlab_topology(
    devices_dict: dict[str, dict[str, Any]],
    output_dir: str,
    lab_name: str = "net-docu-twin",
    trunk_audit: dict[str, Any] | None = None,
) -> str:
    """Export Containerlab (https://containerlab.dev) digital-twin topologies.

    Writes two files in ``<output_dir>/06_exports/containerlab/``:
      * ``topology.clab.yml`` — Full vendor-mapped kinds/images (``ceos``,
        ``juniper_vjunosswitch``, ``fortinet_fortigate``, ``quay.io/frrouting/frr:10.5.5``, etc.).
      * ``topology.smoke.clab.yml`` — 100% public-image (``kind: linux`` / ``alpine:latest``)
        smoke-test twin with identical nodes, labels, and inter-device links for instant
        ``containerlab deploy`` validation without licensed vendor images.
    """
    from net_docu_crawler.topology_renderer import build_topology_graph_model

    clab_dir = os.path.join(output_dir, "06_exports", "containerlab")
    os.makedirs(clab_dir, exist_ok=True)
    out_path = os.path.join(clab_dir, "topology.clab.yml")
    smoke_path = os.path.join(clab_dir, "topology.smoke.clab.yml")

    crawled = _iter_crawled_devices(devices_dict)
    export_names = _build_export_names(crawled)
    graph_model = build_topology_graph_model(devices_dict, trunk_audit=trunk_audit)
    node_id_to_key = _map_graph_nodes_to_ip_keys(graph_model, crawled)
    layer_by_key: dict[str, int] = {}
    for n in graph_model.get("nodes") or []:
        nid = str(n.get("id") or "")
        if nid in node_id_to_key:
            layer_by_key[node_id_to_key[nid]] = int(n.get("layer", 2) or 0) + 1

    def _render_clab_yaml(name: str, smoke_only: bool) -> str:
        lines = [
            "# Generated by Net-Docu-Crawler (AGPL-3.0-or-later)",
            "# Containerlab digital-twin blueprint: https://containerlab.dev",
            f"name: {_slug_node_name(name)}",
            "",
            "topology:",
            "  nodes:",
        ]

        slug_by_key: dict[str, str] = {}
        kind_by_key: dict[str, str] = {}
        used_slugs: set[str] = set()
        for ip_key, dev in crawled:
            export_name = export_names[ip_key]
            orig_host = _strip_controls(str(dev.get("hostname") or ip_key)).strip() or ip_key
            base_slug = _slug_node_name(export_name)
            slug = base_slug
            idx = 2
            while slug in used_slugs:
                slug = f"{base_slug}-{idx}"
                idx += 1
            used_slugs.add(slug)
            slug_by_key[ip_key] = slug

            _ox, _ans, _nornir, kind, image = _resolve_platform(dev)
            if smoke_only:
                kind, image = "linux", "alpine:latest"
            kind_by_key[ip_key] = kind

            lines.append(f"    {slug}:")
            lines.append(f"      kind: {kind}")
            lines.append(f"      image: {image}")
            lines.append("      labels:")
            lines.append(f"        graph-level: {layer_by_key.get(ip_key, 2)}")
            lines.append(f"        orig_hostname: {_yaml_scalar(orig_host)}")
            lines.append(f"        orig_mgmt_ip: {_yaml_scalar(dev.get('ip') or ip_key)}")
            lines.append(f"        orig_vendor: {_yaml_scalar(dev.get('vendor') or 'Unknown')}")
            lines.append(f"        orig_model: {_yaml_scalar(dev.get('model') or 'Unknown')}")

        if not crawled:
            lines.append("    {}  # No crawled devices in dataset")

        lines.append("")
        lines.append("  links:")
        eth_counter: dict[str, int] = {}
        link_count = 0

        for e in graph_model.get("edges") or []:
            src_key = node_id_to_key.get(str(e.get("source") or ""), "")
            dst_key = node_id_to_key.get(str(e.get("target") or ""), "")
            src_slug = slug_by_key.get(src_key)
            dst_slug = slug_by_key.get(dst_key)
            if not (src_slug and dst_slug) or src_slug == dst_slug:
                continue

            src_kind = kind_by_key[src_key]
            dst_kind = kind_by_key[dst_key]
            port_pairs = _iter_edge_port_pairs(e) or [
                ("", "", str(e.get("speed_label") or e.get("speed") or "").strip())
            ]
            for src_p, dst_p, spd in port_pairs:
                eth_counter[src_slug] = eth_counter.get(src_slug, 0) + 1
                eth_counter[dst_slug] = eth_counter.get(dst_slug, 0) + 1
                src_if = _format_clab_ifname(src_kind, eth_counter[src_slug], smoke_only)
                dst_if = _format_clab_ifname(dst_kind, eth_counter[dst_slug], smoke_only)
                src_ep = f"{src_slug}:{src_if}"
                dst_ep = f"{dst_slug}:{dst_if}"
                clean_sp = _strip_controls(src_p).strip() or "?"
                clean_dp = _strip_controls(dst_p).strip() or "?"
                clean_spd = _strip_controls(spd).strip()
                spd_note = f" ({clean_spd})" if clean_spd else ""
                lines.append(f'    - endpoints: ["{src_ep}", "{dst_ep}"]  # {clean_sp} <-> {clean_dp}{spd_note}')
                link_count += 1

        if link_count == 0:
            lines.append("    []  # No inter-device links between crawled nodes")

        return "\n".join(lines) + "\n"

    with open(out_path, "w", encoding="utf-8") as f:
        f.write(_render_clab_yaml(lab_name, smoke_only=False))
    with open(smoke_path, "w", encoding="utf-8") as f:
        f.write(_render_clab_yaml(f"{lab_name}-smoke", smoke_only=True))
    return out_path


def export_automation_inventories(
    devices_dict: dict[str, dict[str, Any]],
    output_dir: str,
    default_site: str = "Default",
) -> list[str]:
    """Export Oxidized ``router.db``, Ansible INI inventory, and Nornir ``hosts.yaml``."""
    inv_dir = os.path.join(output_dir, "06_exports", "inventory")
    os.makedirs(inv_dir, exist_ok=True)

    crawled = _iter_crawled_devices(devices_dict)
    export_names = _build_export_names(crawled)
    written: list[str] = []

    # 1. Oxidized router.db (https://github.com/ytti/oxidized)
    ox_path = os.path.join(inv_dir, "oxidized_router.db")
    ox_lines = [
        "# Oxidized router.db generated by Net-Docu-Crawler (format: hostname:model:ip)",
    ]
    used_ox_hosts: set[str] = set()
    for ip_key, dev in crawled:
        raw_ip = _strip_controls(str(dev.get("ip") or ip_key)).strip().split("%", 1)[0]
        ip_clean = re.sub(r"[\s#]+", "", raw_ip)
        if not ip_clean or ":" in ip_clean:
            # Colon-delimited router.db cannot safely embed unbracketed/colon IPv6 literals in field 3
            continue
        ox_host = re.sub(r"[\s:#]+", "_", _strip_controls(export_names[ip_key]).strip()).strip("_") or "device"
        base_ox = ox_host
        idx = 2
        while ox_host.lower() in used_ox_hosts:
            ox_host = f"{base_ox}_{idx}"
            idx += 1
        used_ox_hosts.add(ox_host.lower())
        ox_model, _ans, _nornir, _kind, _img = _resolve_platform(dev)
        ox_lines.append(f"{ox_host}:{ox_model}:{ip_clean}")
    with open(ox_path, "w", encoding="utf-8") as f:
        f.write("\n".join(ox_lines) + "\n")
    written.append(ox_path)

    # 2. Ansible INI inventory (https://docs.ansible.com/)
    ans_path = os.path.join(inv_dir, "ansible_inventory.ini")
    by_role: dict[str, list[str]] = {}
    used_ans_hosts: set[str] = set()
    for ip_key, dev in crawled:
        base_ans = _slug_node_name(export_names[ip_key])
        ans_host = base_ans
        if ans_host in used_ans_hosts:
            ans_host = _slug_node_name(f"{export_names[ip_key]}-{ip_key}")
            idx = 2
            while ans_host in used_ans_hosts:
                ans_host = f"{base_ans}-{idx}"
                idx += 1
        used_ans_hosts.add(ans_host)

        raw_ip = _strip_controls(str(dev.get("ip") or ip_key)).strip().split("%", 1)[0]
        ip_addr = re.sub(r"[\s#;]+", "", raw_ip)
        role_group = _slug_node_name(str(dev.get("device_persona") or dev.get("device_type") or "network")).replace(
            "-", "_"
        )
        site = _resolve_site(dev, default_site)
        _ox, ans_os, _nornir, _kind, _img = _resolve_platform(dev)
        entry = f"{ans_host} ansible_host={ip_addr} ansible_network_os={ans_os} site={_slug_node_name(site)}"
        by_role.setdefault(role_group, []).append(entry)

    ans_lines = ["# Ansible inventory generated by Net-Docu-Crawler"]
    for role_group in sorted(by_role):
        ans_lines.append("")
        ans_lines.append(f"[{role_group}]")
        ans_lines.extend(by_role[role_group])
    with open(ans_path, "w", encoding="utf-8") as f:
        f.write("\n".join(ans_lines) + "\n")
    written.append(ans_path)

    # 3. Nornir SimpleInventory hosts.yaml (https://nornir.readthedocs.io/)
    nornir_path = os.path.join(inv_dir, "nornir_hosts.yaml")
    n_lines = ["---", "# Nornir SimpleInventory hosts.yaml generated by Net-Docu-Crawler"]
    if not crawled:
        n_lines.append("{}")
    for ip_key, dev in crawled:
        host = export_names[ip_key]
        ip_addr = str(dev.get("ip") or ip_key).strip().split("%", 1)[0]
        role = str(dev.get("device_persona") or dev.get("device_type") or "network")
        site = _resolve_site(dev, default_site)
        raw_serial = str(dev.get("serial") or "").strip()
        serial_val = "Unknown" if is_placeholder_serial(raw_serial) else raw_serial
        _ox, _ans, nornir_plat, _kind, _img = _resolve_platform(dev)
        n_lines.append(f"{_yaml_scalar(host)}:")
        n_lines.append(f"  hostname: {_yaml_scalar(ip_addr)}")
        n_lines.append(f"  platform: {_yaml_scalar(nornir_plat)}")
        n_lines.append("  data:")
        n_lines.append(f"    site: {_yaml_scalar(site)}")
        n_lines.append(f"    role: {_yaml_scalar(role)}")
        n_lines.append(f"    vendor: {_yaml_scalar(dev.get('vendor') or 'Unknown')}")
        n_lines.append(f"    model: {_yaml_scalar(dev.get('model') or 'Unknown')}")
        n_lines.append(f"    serial: {_yaml_scalar(serial_val)}")
    with open(nornir_path, "w", encoding="utf-8") as f:
        f.write("\n".join(n_lines) + "\n")
    written.append(nornir_path)

    return written
