# Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Zero-dependency Open-Source Ecosystem Peer Exporters.

Operates strictly offline on canonical ``devices_dict`` / ``net_docu_crawler_dataset.json``
records and ``build_topology_graph_model()`` output to seed companion open-source
network engineering platforms with zero extra network traffic:

* **NetBox / Nautobot** (https://netboxlabs.com/ · https://nautobot.com/):
  Bulk-import CSVs (``devices.csv``, ``interfaces.csv``, ``ip_addresses.csv``,
  ``prefixes.csv``, ``vlans.csv``, ``cables.csv``).
* **Containerlab** (https://containerlab.dev):
  Runnable ``topology.clab.yml`` virtual digital-twin topology with vendor-kind
  mapping and physical port mapping comments.
* **Oxidized / Ansible / Nornir** (https://github.com/ytti/oxidized ·
  https://www.ansible.com/ · https://nornir.readthedocs.io/):
  ``oxidized_router.db``, ``ansible_inventory.ini``, and ``nornir_hosts.yaml``.
"""

from __future__ import annotations

import csv
import os
import re
from typing import Any

from netaddr import AddrFormatError, IPNetwork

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


def _slug_node_name(raw: str) -> str:
    """Return a Containerlab/Ansible/DNS-safe node identifier."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "-", (raw or "device").strip()).strip("-_")
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"n-{cleaned or 'device'}"
    return cleaned.lower()


def _yaml_scalar(val: Any) -> str:
    """Format a safe single-line YAML scalar without external PyYAML dependency."""
    s = str(val if val is not None else "").replace("\r", " ").replace("\n", " ").strip()
    if s == "":
        return '""'
    if re.search(r"[:#\[\]{}&*!|>'\\%@`,?\" ]", s) or s.lower() in ("true", "false", "null", "yes", "no"):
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


def _infer_netbox_intf_type(port_name: str, speed_str: str = "") -> str:
    """Map interface name/speed to canonical NetBox interface type slugs."""
    pl = (port_name or "").lower()
    sl = (speed_str or "").lower()
    if pl.startswith(("vlan", "irb", "lo", "bvi", "ae", "po", "port-channel", "bond", "bridge")):
        if pl.startswith(("ae", "po", "port-channel", "bond")):
            return "lag"
        return "virtual"
    if "100g" in sl or pl.startswith(("et-", "hu", "hundred")):
        return "100gbase-x-qsfp28"
    if "40g" in sl or pl.startswith(("fo", "forty")):
        return "40gbase-x-qsfpp"
    if "25g" in sl or pl.startswith(("twentyfive",)):
        return "25gbase-x-sfp28"
    if "10g" in sl or pl.startswith(("xe-", "te", "ten", "sfp-sfpplus")):
        return "10gbase-x-sfpp"
    if "1000" in sl or "1g" in sl or pl.startswith(("ge-", "gi", "gig", "ether")):
        return "1000base-t"
    if "100" in sl or pl.startswith(("fa", "fe-")):
        return "100base-tx"
    return "other"


def _parse_cidr(ip_str: str) -> tuple[str, str]:
    """Return (host_cidr, network_cidr) or ('', '') if unparseable."""
    raw = (ip_str or "").strip()
    if not raw:
        return "", ""
    parts = raw.split()
    if len(parts) == 2 and "/" not in parts[0]:
        raw = f"{parts[0]}/{parts[1]}"
    try:
        net = IPNetwork(raw)
        if net.ip.is_loopback():
            return "", ""
        return f"{net.ip}/{net.prefixlen}", str(net.cidr)
    except (AddrFormatError, ValueError):
        return "", ""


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
        items.append((ip_key, dev))
    items.sort(key=lambda kv: (str(kv[1].get("hostname") or kv[0]).lower(), kv[0]))
    return items


def export_netbox_csv_bundle(
    devices_dict: dict[str, dict[str, Any]],
    output_dir: str,
    default_site: str = "Default",
    trunk_audit: dict[str, Any] | None = None,
) -> list[str]:
    """Export NetBox/Nautobot bulk-import CSVs to ``<output_dir>/06_exports/netbox/``.

    Generates six canonical CSV files aligned with NetBox bulk-import schemas:
    ``devices.csv``, ``interfaces.csv``, ``ip_addresses.csv``, ``prefixes.csv``,
    ``vlans.csv``, and ``cables.csv``.
    """
    from net_docu_crawler.topology_renderer import build_topology_graph_model

    nb_dir = os.path.join(output_dir, "06_exports", "netbox")
    os.makedirs(nb_dir, exist_ok=True)

    crawled = _iter_crawled_devices(devices_dict)
    written: list[str] = []

    # 1. devices.csv (NetBox 4.x schema uses `role` instead of legacy `device_role`)
    dev_path = os.path.join(nb_dir, "devices.csv")
    with open(dev_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["name", "role", "manufacturer", "device_type", "site", "status", "serial", "comments"])
        for ip_key, dev in crawled:
            host = str(dev.get("hostname") or ip_key)
            role = str(dev.get("device_persona") or dev.get("device_type") or "network-device")
            vendor = str(dev.get("vendor") or "Generic")
            model = str(dev.get("model") or "Unknown")
            site = str(dev.get("site") or default_site or "Default")
            serial = str(dev.get("serial") or "")
            if serial.lower() in ("unknown", "not specified", "default string", "0"):
                serial = ""
            fw = str(dev.get("firmware") or "").strip()
            comments = f"Mgmt IP: {dev.get('ip') or ip_key}" + (f" | Firmware: {fw}" if fw else "")
            w.writerow([host, role, vendor, model, site, "active", serial, comments])
    written.append(dev_path)

    # 2. interfaces.csv
    intf_path = os.path.join(nb_dir, "interfaces.csv")
    with open(intf_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["device", "name", "type", "enabled", "mac_address", "description"])
        for ip_key, dev in crawled:
            host = str(dev.get("hostname") or ip_key)
            seen_intfs: set[str] = set()
            for pname, pmeta in sorted((dev.get("interfaces_detail") or {}).items()):
                if not isinstance(pmeta, dict):
                    continue
                seen_intfs.add(pname)
                st = str(pmeta.get("status") or "up").lower()
                enabled = "false" if ("admin" in st or "disabled" in st) else "true"
                itype = _infer_netbox_intf_type(pname, str(pmeta.get("speed") or ""))
                w.writerow(
                    [
                        host,
                        pname,
                        itype,
                        enabled,
                        str(pmeta.get("mac_address") or ""),
                        str(pmeta.get("description") or ""),
                    ]
                )
            for l3 in dev.get("l3_interfaces") or []:
                iname = str(l3.get("interface") or "").strip()
                if iname and iname not in seen_intfs:
                    seen_intfs.add(iname)
                    w.writerow([host, iname, _infer_netbox_intf_type(iname), "true", "", ""])
    written.append(intf_path)

    # 3. ip_addresses.csv & 4. prefixes.csv
    ip_path = os.path.join(nb_dir, "ip_addresses.csv")
    pfx_path = os.path.join(nb_dir, "prefixes.csv")
    prefixes_seen: dict[str, tuple[str, str, str]] = {}
    with open(ip_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["address", "status", "device", "interface", "description"])
        for ip_key, dev in crawled:
            host = str(dev.get("hostname") or ip_key)
            site = str(dev.get("site") or default_site or "Default")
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
        w.writerow(["prefix", "status", "site", "vlan", "description"])
        for net_cidr in sorted(prefixes_seen):
            site, vid, desc = prefixes_seen[net_cidr]
            w.writerow([net_cidr, "active", site, vid, desc])
    written.append(pfx_path)

    # 5. vlans.csv
    vlan_path = os.path.join(nb_dir, "vlans.csv")
    vlans_seen: dict[tuple[str, str], tuple[str, str]] = {}
    for _ip_key, dev in crawled:
        site = str(dev.get("site") or default_site or "Default")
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

    # 6. cables.csv (from canonical bidirectional graph edges; 1:1 per interface for NetBox import safety)
    cable_path = os.path.join(nb_dir, "cables.csv")
    model = build_topology_graph_model(devices_dict, trunk_audit=trunk_audit)
    crawled_hosts = {str(dev.get("hostname") or ip_k) for ip_k, dev in crawled}
    host_by_id = {str(n["id"]): str(n.get("hostname") or n["id"]) for n in model.get("nodes") or []}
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
        for e in model.get("edges") or []:
            src_h = host_by_id.get(str(e.get("source") or ""), "")
            dst_h = host_by_id.get(str(e.get("target") or ""), "")
            if not (src_h and dst_h) or src_h not in crawled_hosts or dst_h not in crawled_hosts:
                continue
            for src_p, dst_p, spd in _iter_edge_port_pairs(e):
                if not (src_p and dst_p):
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
    model = build_topology_graph_model(devices_dict, trunk_audit=trunk_audit)
    layer_by_host = {
        str(n.get("hostname") or n["id"]).lower(): int(n.get("layer", 2) or 0) + 1 for n in model.get("nodes") or []
    }
    host_by_id = {str(n["id"]): str(n.get("hostname") or n["id"]) for n in model.get("nodes") or []}

    def _render_clab_yaml(name: str, smoke_only: bool) -> str:
        lines = [
            "# Generated by Net-Docu-Crawler (AGPL-3.0-or-later)",
            "# Containerlab digital-twin blueprint: https://containerlab.dev",
            f"name: {_slug_node_name(name)}",
            "",
            "topology:",
            "  nodes:",
        ]

        slug_by_host: dict[str, str] = {}
        used_slugs: set[str] = set()
        for ip_key, dev in crawled:
            host = str(dev.get("hostname") or ip_key)
            base_slug = _slug_node_name(host)
            slug = base_slug
            idx = 2
            while slug in used_slugs:
                slug = f"{base_slug}-{idx}"
                idx += 1
            used_slugs.add(slug)
            slug_by_host[host.lower()] = slug

            _ox, _ans, _nornir, kind, image = _resolve_platform(dev)
            if smoke_only:
                kind, image = "linux", "alpine:latest"
            lines.append(f"    {slug}:")
            lines.append(f"      kind: {kind}")
            lines.append(f"      image: {image}")
            lines.append("      labels:")
            lines.append(f"        graph-level: {layer_by_host.get(host.lower(), 2)}")
            lines.append(f"        orig_hostname: {_yaml_scalar(host)}")
            lines.append(f"        orig_mgmt_ip: {_yaml_scalar(dev.get('ip') or ip_key)}")
            lines.append(f"        orig_vendor: {_yaml_scalar(dev.get('vendor') or 'Unknown')}")
            lines.append(f"        orig_model: {_yaml_scalar(dev.get('model') or 'Unknown')}")

        if not crawled:
            lines.append("    {}  # No crawled devices in dataset")

        lines.append("")
        lines.append("  links:")
        eth_counter: dict[str, int] = {}
        link_count = 0

        for e in model.get("edges") or []:
            src_h = host_by_id.get(str(e.get("source") or ""), "")
            dst_h = host_by_id.get(str(e.get("target") or ""), "")
            src_slug = slug_by_host.get(src_h.lower())
            dst_slug = slug_by_host.get(dst_h.lower())
            if not (src_slug and dst_slug) or src_slug == dst_slug:
                continue

            port_pairs = _iter_edge_port_pairs(e) or [
                ("", "", str(e.get("speed_label") or e.get("speed") or "").strip())
            ]
            for src_p, dst_p, spd in port_pairs:
                eth_counter[src_slug] = eth_counter.get(src_slug, 0) + 1
                eth_counter[dst_slug] = eth_counter.get(dst_slug, 0) + 1
                src_ep = f"{src_slug}:eth{eth_counter[src_slug]}"
                dst_ep = f"{dst_slug}:eth{eth_counter[dst_slug]}"
                spd_note = f" ({spd})" if spd else ""
                lines.append(
                    f'    - endpoints: ["{src_ep}", "{dst_ep}"]  # {src_p or "?"} <-> {dst_p or "?"}{spd_note}'
                )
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
    written: list[str] = []

    # 1. Oxidized router.db (https://github.com/ytti/oxidized)
    ox_path = os.path.join(inv_dir, "oxidized_router.db")
    ox_lines = [
        "# Oxidized router.db generated by Net-Docu-Crawler (format: hostname:model:ip)",
    ]
    for ip_key, dev in crawled:
        host = str(dev.get("hostname") or ip_key).replace(":", "_")
        ip_addr = str(dev.get("ip") or ip_key)
        ox_model, _ans, _nornir, _kind, _img = _resolve_platform(dev)
        ox_lines.append(f"{host}:{ox_model}:{ip_addr}")
    with open(ox_path, "w", encoding="utf-8") as f:
        f.write("\n".join(ox_lines) + "\n")
    written.append(ox_path)

    # 2. Ansible INI inventory (https://www.ansible.com/)
    ans_path = os.path.join(inv_dir, "ansible_inventory.ini")
    by_role: dict[str, list[str]] = {}
    for ip_key, dev in crawled:
        host = _slug_node_name(str(dev.get("hostname") or ip_key))
        ip_addr = str(dev.get("ip") or ip_key)
        role = _slug_node_name(str(dev.get("device_persona") or dev.get("device_type") or "network"))
        site = str(dev.get("site") or default_site or "Default")
        _ox, ans_os, _nornir, _kind, _img = _resolve_platform(dev)
        entry = f"{host} ansible_host={ip_addr} ansible_network_os={ans_os} site={_slug_node_name(site)}"
        by_role.setdefault(role, []).append(entry)

    ans_lines = ["# Ansible inventory generated by Net-Docu-Crawler"]
    for role in sorted(by_role):
        ans_lines.append("")
        ans_lines.append(f"[{role}]")
        ans_lines.extend(by_role[role])
    with open(ans_path, "w", encoding="utf-8") as f:
        f.write("\n".join(ans_lines) + "\n")
    written.append(ans_path)

    # 3. Nornir SimpleInventory hosts.yaml (https://nornir.readthedocs.io/)
    nornir_path = os.path.join(inv_dir, "nornir_hosts.yaml")
    n_lines = ["---", "# Nornir SimpleInventory hosts.yaml generated by Net-Docu-Crawler"]
    if not crawled:
        n_lines.append("{}")
    for ip_key, dev in crawled:
        host = str(dev.get("hostname") or ip_key)
        ip_addr = str(dev.get("ip") or ip_key)
        role = str(dev.get("device_persona") or dev.get("device_type") or "network")
        site = str(dev.get("site") or default_site or "Default")
        _ox, _ans, nornir_plat, _kind, _img = _resolve_platform(dev)
        n_lines.append(f"{_yaml_scalar(host)}:")
        n_lines.append(f"  hostname: {_yaml_scalar(ip_addr)}")
        n_lines.append(f"  platform: {_yaml_scalar(nornir_plat)}")
        n_lines.append("  data:")
        n_lines.append(f"    site: {_yaml_scalar(site)}")
        n_lines.append(f"    role: {_yaml_scalar(role)}")
        n_lines.append(f"    vendor: {_yaml_scalar(dev.get('vendor') or 'Unknown')}")
        n_lines.append(f"    model: {_yaml_scalar(dev.get('model') or 'Unknown')}")
        n_lines.append(f"    serial: {_yaml_scalar(dev.get('serial') or 'Unknown')}")
    with open(nornir_path, "w", encoding="utf-8") as f:
        f.write("\n".join(n_lines) + "\n")
    written.append(nornir_path)

    return written
