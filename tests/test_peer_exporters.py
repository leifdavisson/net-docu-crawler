# Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Unit and offline integration tests for Open-Source Peer Exporters."""

from __future__ import annotations

import configparser
import csv
import json
from typing import Any

import yaml

from net_docu_crawler.crawler import _build_arg_parser, render_from_dataset_file, reparse_logs_dir
from net_docu_crawler.peer_exporters import (
    _parse_cidr,
    _yaml_scalar,
    export_automation_inventories,
    export_containerlab_topology,
    export_netbox_csv_bundle,
)


def _sample_multi_vendor_devices() -> dict[str, dict[str, Any]]:
    return {
        "192.0.2.1": {
            "ip": "192.0.2.1",
            "hostname": "CORE-SW-01",
            "vendor": "Juniper Networks",
            "model": "EX4600-40F",
            "firmware": "21.4R3",
            "serial": "SN-CORE-0001",
            "site": "HQ",
            "device_type": "switch",
            "device_persona": "switch",
            "status": "success",
            "vlans": {"10": {"name": "MGMT", "description": "Management"}, "20": {"name": "CORP"}},
            "l3_interfaces": [{"interface": "irb.10", "ip_address": "192.0.2.1/24", "status": "up"}],
            "interfaces_detail": {
                "xe-0/0/1": {
                    "status": "up",
                    "speed": "10Gb/s",
                    "mac_address": "aa:bb:cc:00:00:01",
                    "description": "To Dist",
                },
                "ae0": {"status": "up", "speed": "20Gb/s"},
            },
            "neighbors": [
                {"local_port": "xe-0/0/1", "remote_device": "DIST-EOS-01", "remote_port": "Ethernet1"},
            ],
        },
        "192.0.2.2": {
            "ip": "192.0.2.2",
            "hostname": "DIST-EOS-01",
            "vendor": "Arista Networks",
            "model": "DCS-7050SX3",
            "serial": "Unknown",
            "site": "HQ",
            "device_type": "switch",
            "device_persona": "switch",
            "status": "success",
            "vlans": {"10": {"name": "MGMT"}},
            "l3_interfaces": [{"interface": "Vlan10", "ip_address": "192.0.2.2/24", "status": "up"}],
            "interfaces_detail": {
                "Ethernet1": {"status": "up", "speed": "10Gb/s", "mac_address": "aa:bb:cc:00:00:02"},
            },
            "neighbors": [
                {"local_port": "Ethernet1", "remote_device": "CORE-SW-01", "remote_port": "xe-0/0/1"},
            ],
        },
        "192.0.2.254": {
            "ip": "192.0.2.254",
            "hostname": "EDGE-FW-01",
            "vendor": "Palo Alto Networks",
            "model": "PA-440",
            "serial": "SN-PA-0440",
            "site": "HQ",
            "device_type": "firewall",
            "device_persona": "firewall",
            "status": "success",
            "l3_interfaces": [{"interface": "ethernet1/1", "ip_address": "198.51.100.1/24", "status": "up"}],
            "interfaces_detail": {"ethernet1/1": {"status": "up", "speed": "1Gb/s"}},
            "neighbors": [],
        },
        "192.0.2.99": {
            "ip": "192.0.2.99",
            "hostname": "UNREACHABLE-HOST",
            "status": "failed",
        },
        "192.0.2.100": {
            "ip": "192.0.2.100",
            "hostname": "UNSUPPORTED-ENDPOINT",
            "status": "unsupported",
        },
    }


def test_export_netbox_csv_bundle(tmp_path):
    files = export_netbox_csv_bundle(_sample_multi_vendor_devices(), str(tmp_path))
    assert len(files) == 7
    nb_dir = tmp_path / "06_exports" / "netbox"

    # devices.csv: skips failed host, strips "Unknown" serial
    with open(nb_dir / "devices.csv", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    names = [r["name"] for r in rows]
    assert names == ["CORE-SW-01", "DIST-EOS-01", "EDGE-FW-01"]
    dist_row = next(r for r in rows if r["name"] == "DIST-EOS-01")
    assert dist_row["serial"] == ""
    core_row = next(r for r in rows if r["name"] == "CORE-SW-01")
    assert core_row["serial"] == "SN-CORE-0001"

    # interfaces.csv: maps 10G, LAG, and virtual SVIs without read-only mac_address column
    with open(nb_dir / "interfaces.csv", encoding="utf-8") as f:
        intf_reader = csv.DictReader(f)
        assert intf_reader.fieldnames == ["device", "name", "type", "enabled", "description"]
        intfs = {(r["device"], r["name"]): r["type"] for r in intf_reader}
    assert intfs[("CORE-SW-01", "xe-0/0/1")] == "10gbase-x-sfpp"
    assert intfs[("CORE-SW-01", "ae0")] == "lag"
    assert intfs[("CORE-SW-01", "irb.10")] == "virtual"

    # mac_addresses.csv: NetBox 4.2+ separate dcim.MACAddress import rows
    with open(nb_dir / "mac_addresses.csv", encoding="utf-8") as f:
        mac_reader = csv.DictReader(f)
        assert mac_reader.fieldnames == [
            "mac_address",
            "assigned_object_type",
            "device",
            "interface",
            "description",
        ]
        mac_rows = list(mac_reader)
    assert [(r["device"], r["interface"], r["mac_address"], r["assigned_object_type"]) for r in mac_rows] == [
        ("CORE-SW-01", "xe-0/0/1", "aa:bb:cc:00:00:01", "dcim.interface"),
        ("DIST-EOS-01", "Ethernet1", "aa:bb:cc:00:00:02", "dcim.interface"),
    ]

    # prefixes.csv: NetBox 4.2+ polymorphic scope_type + scope_name, deduplicated
    with open(nb_dir / "prefixes.csv", encoding="utf-8") as f:
        pfx_reader = csv.DictReader(f)
        assert pfx_reader.fieldnames == ["prefix", "status", "scope_type", "scope_name", "vlan", "description"]
        pfx_rows = list(pfx_reader)
    assert [r["prefix"] for r in pfx_rows] == ["192.0.2.0/24", "198.51.100.0/24"]
    assert all(r["scope_type"] == "dcim.site" and r["scope_name"] == "HQ" for r in pfx_rows)

    # vlans.csv
    with open(nb_dir / "vlans.csv", encoding="utf-8") as f:
        vids = [r["vid"] for r in csv.DictReader(f)]
    assert vids == ["10", "20"]

    # cables.csv: bidirectional confirmed link between CORE-SW-01 and DIST-EOS-01
    with open(nb_dir / "cables.csv", encoding="utf-8") as f:
        cables = list(csv.DictReader(f))
    assert len(cables) == 1
    endpoints = {cables[0]["side_a_device"], cables[0]["side_b_device"]}
    assert endpoints == {"CORE-SW-01", "DIST-EOS-01"}


def test_duplicate_generic_openwrt_hostnames_preserve_links_and_unique_exports(tmp_path):
    devices = {
        "192.0.2.10": {
            "ip": "192.0.2.10",
            "hostname": "OpenWrt",
            "vendor": "OpenWrt",
            "model": "OpenWrt x86/64",
            "serial": "Not Specified",
            "site_code": "BRANCH1",
            "device_type": "router",
            "device_persona": "router",
            "status": "success",
            "mac_address": "02:00:00:00:00:10",
            "l3_interfaces": [{"interface": "eth0", "ip_address": "192.0.2.10/24", "status": "up"}],
            "interfaces_detail": {
                "eth1": {"status": "up", "speed": "1000Mb/s", "mac_address": "02:00:00:00:10:01"},
            },
            "neighbors": [
                {
                    "local_port": "eth1",
                    "remote_device": "OpenWrt",
                    "remote_port": "eth1",
                    "remote_ip": "192.0.2.11",
                    "remote_mac": "02:00:00:00:11:01",
                    "device_type": "router",
                }
            ],
        },
        "192.0.2.11": {
            "ip": "192.0.2.11",
            "hostname": "OpenWrt ",
            "vendor": "OpenWrt",
            "model": "OpenWrt x86/64",
            "serial": "Default string",
            "site_code": "BRANCH1",
            "device_type": "router",
            "device_persona": "router",
            "status": "success",
            "mac_address": "02:00:00:00:00:11",
            "l3_interfaces": [{"interface": "eth0", "ip_address": "192.0.2.11/24", "status": "up"}],
            "interfaces_detail": {
                "eth1": {"status": "up", "speed": "1000Mb/s", "mac_address": "02:00:00:00:11:01"},
            },
            "neighbors": [
                {
                    "local_port": "eth1",
                    "remote_device": "OpenWrt",
                    "remote_port": "eth1",
                    "remote_ip": "192.0.2.10",
                    "remote_mac": "02:00:00:00:10:01",
                    "device_type": "router",
                }
            ],
        },
    }

    export_netbox_csv_bundle(devices, str(tmp_path))
    export_containerlab_topology(devices, str(tmp_path), lab_name="openwrt-twin")
    export_automation_inventories(devices, str(tmp_path))

    nb_dir = tmp_path / "06_exports" / "netbox"
    with open(nb_dir / "devices.csv", encoding="utf-8") as f:
        dev_rows = list(csv.DictReader(f))
    assert [r["name"] for r in dev_rows] == ["OpenWrt-192.0.2.10", "OpenWrt-192.0.2.11"]
    assert all(r["site"] == "BRANCH1" and r["serial"] == "" for r in dev_rows)

    with open(nb_dir / "cables.csv", encoding="utf-8") as f:
        cable_rows = list(csv.DictReader(f))
    assert len(cable_rows) == 1
    assert {cable_rows[0]["side_a_device"], cable_rows[0]["side_b_device"]} == {
        "OpenWrt-192.0.2.10",
        "OpenWrt-192.0.2.11",
    }

    clab_text = (tmp_path / "06_exports" / "containerlab" / "topology.clab.yml").read_text(encoding="utf-8")
    clab_doc = yaml.safe_load(clab_text)
    assert set(clab_doc["topology"]["nodes"].keys()) == {"openwrt-192-0-2-10", "openwrt-192-0-2-11"}
    assert len(clab_doc["topology"]["links"]) == 1
    ep_set = set(clab_doc["topology"]["links"][0]["endpoints"])
    assert ep_set == {"openwrt-192-0-2-10:eth1", "openwrt-192-0-2-11:eth1"}

    inv_dir = tmp_path / "06_exports" / "inventory"
    nornir_doc = yaml.safe_load((inv_dir / "nornir_hosts.yaml").read_text(encoding="utf-8"))
    assert set(nornir_doc.keys()) == {"OpenWrt-192.0.2.10", "OpenWrt-192.0.2.11"}
    assert nornir_doc["OpenWrt-192.0.2.10"]["data"]["site"] == "BRANCH1"

    ox_lines = [
        ln
        for ln in (inv_dir / "oxidized_router.db").read_text(encoding="utf-8").splitlines()
        if ln and not ln.startswith("#")
    ]
    assert ox_lines == [
        "OpenWrt-192.0.2.10:openwrt:192.0.2.10",
        "OpenWrt-192.0.2.11:openwrt:192.0.2.11",
    ]

    ans_text = (inv_dir / "ansible_inventory.ini").read_text(encoding="utf-8")
    assert "openwrt-192-0-2-10 " in ans_text
    assert "openwrt-192-0-2-11 " in ans_text


def test_cables_filter_virtual_lag_and_non_l2_edges(tmp_path):
    devices: dict[str, dict[str, Any]] = {
        "192.0.2.1": {
            "ip": "192.0.2.1",
            "hostname": "SW-A",
            "vendor": "Cisco",
            "model": "C9300",
            "status": "success",
            "device_type": "switch",
            "device_persona": "switch",
            "interfaces_detail": {
                "Gi1/0/1": {"status": "up", "speed": "1Gb/s"},
                "Po1": {"status": "up", "speed": "10Gb/s"},
                "Vlan10": {"status": "up", "speed": "1Gb/s"},
            },
            "neighbors": [
                {"local_port": "Po1", "remote_device": "SW-B", "remote_port": "Po1"},
                {"local_port": "Vlan10", "remote_device": "SW-B", "remote_port": "Vlan10"},
                {"local_port": "Gi1/0/1", "remote_device": "SW-B", "remote_port": "Gi1/0/1"},
                {
                    "local_port": "Gi1/0/2",
                    "remote_device": "SW-C",
                    "remote_port": "Gi1/0/2",
                    "l2_accuracy": "wan_carrier_arp_route",
                    "carrier_cloud": "Metro-WAN",
                },
            ],
        },
        "192.0.2.2": {
            "ip": "192.0.2.2",
            "hostname": "SW-B",
            "vendor": "Cisco",
            "model": "C9300",
            "status": "success",
            "device_type": "switch",
            "device_persona": "switch",
            "interfaces_detail": {
                "Gi1/0/1": {"status": "up", "speed": "1Gb/s"},
                "Po1": {"status": "up", "speed": "10Gb/s"},
                "Vlan10": {"status": "up", "speed": "1Gb/s"},
            },
            "neighbors": [
                {"local_port": "Po1", "remote_device": "SW-A", "remote_port": "Po1"},
                {"local_port": "Gi1/0/1", "remote_device": "SW-A", "remote_port": "Gi1/0/1"},
            ],
        },
        "192.0.2.3": {
            "ip": "192.0.2.3",
            "hostname": "SW-C",
            "vendor": "Cisco",
            "model": "C9300",
            "status": "success",
            "device_type": "switch",
            "device_persona": "switch",
            "interfaces_detail": {"Gi1/0/2": {"status": "up", "speed": "1Gb/s"}},
            "neighbors": [],
        },
    }

    export_netbox_csv_bundle(devices, str(tmp_path))
    with open(tmp_path / "06_exports" / "netbox" / "cables.csv", encoding="utf-8") as f:
        cables = list(csv.DictReader(f))
    # Po1 (LAG), Vlan10 (virtual), and Metro-WAN non-direct edges are excluded; only Gi1/0/1 remains
    assert len(cables) == 1
    assert cables[0]["side_a_name"] == "Gi1/0/1"
    assert cables[0]["side_b_name"] == "Gi1/0/1"


def test_export_containerlab_topology_and_cisco_xrd_ports(tmp_path):
    devices = _sample_multi_vendor_devices()
    devices["192.0.2.50"] = {
        "ip": "192.0.2.50",
        "hostname": "XR-CORE-01",
        "vendor": "Cisco",
        "os_type": "cisco_xr",
        "model": "IOS-XRv9000",
        "status": "success",
        "device_type": "router",
        "device_persona": "router",
        "interfaces_detail": {
            "Gi0/0/0/0": {"status": "up", "speed": "1Gb/s\r\ninjected: bad"},
            "Gi0/0/0/1": {"status": "up", "speed": "10Gb/s"},
        },
        "neighbors": [
            {"local_port": "Gi0/0/0/0\r\ninjected: bad", "remote_device": "CORE-SW-01", "remote_port": "xe-0/0/2"},
            {"local_port": "Gi0/0/0/1", "remote_device": "DIST-EOS-01", "remote_port": "Ethernet2"},
        ],
    }

    clab_path = export_containerlab_topology(devices, str(tmp_path), lab_name="hq-lab")
    text = (tmp_path / "06_exports" / "containerlab" / "topology.clab.yml").read_text(encoding="utf-8")
    assert clab_path.endswith("topology.clab.yml")
    assert "UNREACHABLE-HOST" not in text
    assert "# Gi0/0/0/0 injected: bad <-> xe-0/0/2" in text  # kept inside single-line comment

    doc = yaml.safe_load(text)
    assert doc["name"] == "hq-lab"
    assert doc["topology"]["nodes"]["xr-core-01"]["kind"] == "cisco_xrd"
    all_eps = {ep for lk in doc["topology"]["links"] for ep in lk["endpoints"]}
    assert "xr-core-01:Gi0-0-0-0" in all_eps
    assert "xr-core-01:Gi0-0-0-1" in all_eps

    smoke_text = (tmp_path / "06_exports" / "containerlab" / "topology.smoke.clab.yml").read_text(encoding="utf-8")
    smoke_doc = yaml.safe_load(smoke_text)
    assert smoke_doc["name"] == "hq-lab-smoke"
    assert smoke_doc["topology"]["nodes"]["xr-core-01"]["kind"] == "linux"
    smoke_eps = {ep for lk in smoke_doc["topology"]["links"] for ep in lk["endpoints"]}
    assert "xr-core-01:eth1" in smoke_eps
    assert "xr-core-01:eth2" in smoke_eps
    assert "vrnetlab/" not in smoke_text


def test_export_automation_inventories_escaping_and_ipv6_safety(tmp_path):
    devices = _sample_multi_vendor_devices()
    devices["192.0.2.60"] = {
        "ip": "192.0.2.60",
        "hostname": "HP SW#01:IDF",
        "vendor": "HP ProCurve",
        "model": "2920",
        "serial": "01234567",
        "site_code": "IDF2",
        "device_type": "network-device",
        "device_persona": "network-device",
        "status": "success",
    }
    devices["2001:db8::10"] = {
        "ip": "2001:db8::10%eth0",
        "hostname": "V6-RTR-01",
        "vendor": "FRRouting",
        "model": "FRR",
        "serial": "on",
        "site_code": "V6LAB",
        "device_type": "router",
        "device_persona": "router",
        "status": "success",
    }

    files = export_automation_inventories(devices, str(tmp_path))
    assert len(files) == 3
    inv_dir = tmp_path / "06_exports" / "inventory"

    ox_text = (inv_dir / "oxidized_router.db").read_text(encoding="utf-8")
    assert "CORE-SW-01:junos:192.0.2.1" in ox_text
    assert "HP_SW_01_IDF:procurve:192.0.2.60" in ox_text
    assert "2001:db8::10" not in ox_text
    for line in ox_text.splitlines():
        if line and not line.startswith("#"):
            assert len(line.split(":")) == 3

    ans_text = (inv_dir / "ansible_inventory.ini").read_text(encoding="utf-8")
    assert "[switch]" in ans_text
    assert "[firewall]" in ans_text
    assert "[network_device]" in ans_text
    assert "[network-device]" not in ans_text
    cp = configparser.ConfigParser(allow_no_value=True, delimiters=("=",))
    # Validate section header grammar via ConfigParser after trimming host space-delimited vars
    ini_sections_only = "\n".join(
        ln if (not ln or ln.startswith(("#", "["))) else ln.split()[0] for ln in ans_text.splitlines()
    )
    cp.read_string(ini_sections_only)
    assert set(cp.sections()) == {"switch", "firewall", "network_device", "router"}

    nornir_text = (inv_dir / "nornir_hosts.yaml").read_text(encoding="utf-8")
    nornir_doc = yaml.safe_load(nornir_text)
    hp_rec = nornir_doc["HP SW#01:IDF"]
    assert hp_rec["data"]["serial"] == "01234567"
    assert isinstance(hp_rec["data"]["serial"], str)
    assert hp_rec["data"]["model"] == "2920"
    assert isinstance(hp_rec["data"]["model"], str)
    assert hp_rec["data"]["site"] == "IDF2"
    v6_rec = nornir_doc["V6-RTR-01"]
    assert v6_rec["hostname"] == "2001:db8::10"
    assert v6_rec["data"]["serial"] == "on"
    assert isinstance(v6_rec["data"]["serial"], str)


def test_yaml_scalar_and_parse_cidr_edge_cases():
    for special in ("01234567", "2920", "~", "-", "on", "off", "y", "n", "true", "null", "a\x07b\nc"):
        rendered = _yaml_scalar(special)
        loaded = yaml.safe_load(f"val: {rendered}\n")
        assert isinstance(loaded["val"], str)
        assert "\x07" not in loaded["val"]

    # Zone ID stripped on IPv6 CIDR
    assert _parse_cidr("2001:db8:1::1%eth0/64") == ("2001:db8:1::1/64", "2001:db8:1::/64")
    # Loopback, link-local, and Junos internal 128.0.0.0/16 rejected
    assert _parse_cidr("127.0.0.1/8") == ("", "")
    assert _parse_cidr("::1/128") == ("", "")
    assert _parse_cidr("169.254.10.20/16") == ("", "")
    assert _parse_cidr("fe80::1%eth0/64") == ("", "")
    assert _parse_cidr("128.0.0.16/16") == ("", "")
    # Bare IP and explicit /32 or /128 keep host_cidr for ip_addresses.csv, omit net_cidr for prefixes.csv
    assert _parse_cidr("192.0.2.55") == ("192.0.2.55/32", "")
    assert _parse_cidr("192.0.2.55/32") == ("192.0.2.55/32", "")
    assert _parse_cidr("2001:db8::55/128") == ("2001:db8::55/128", "")


def test_cli_flags_from_dataset_and_reparse_logs_peer_exports(tmp_path):
    parser = _build_arg_parser()
    parsed = parser.parse_args(["--export-all-peers"])
    assert parsed.export_all_peers is True

    raw_list = list(_sample_multi_vendor_devices().values())
    ds_path = tmp_path / "net_docu_crawler_dataset.json"
    ds_path.write_text(json.dumps(raw_list), encoding="utf-8")

    out_dir = tmp_path / "rendered"
    render_from_dataset_file(
        dataset_path=str(ds_path),
        output_dir=str(out_dir),
        export_netbox=True,
        export_containerlab=True,
        export_inventory=True,
    )
    assert (out_dir / "06_exports" / "netbox" / "devices.csv").is_file()
    assert (out_dir / "06_exports" / "netbox" / "mac_addresses.csv").is_file()
    assert (out_dir / "06_exports" / "containerlab" / "topology.clab.yml").is_file()
    assert (out_dir / "06_exports" / "inventory" / "oxidized_router.db").is_file()
    assert (out_dir / "topology_diagrams.vsdx").is_file()

    # Verify reparse_logs_dir also forwards peer export flags
    run_dir = tmp_path / "reparse_run"
    logs_dir = run_dir / "logs"
    logs_dir.mkdir(parents=True)
    (logs_dir / "192.0.2.1_raw_session.log").write_text(
        "SW1#show version\nCisco IOS Software, C2960 Software, Version 15.2(7)E\n"
        "SW1#show ip interface brief\nVlan10 192.0.2.1 YES manual up up\n",
        encoding="utf-8",
    )
    reparse_out = tmp_path / "reparse_out"
    reparse_logs_dir(
        run_dir=str(run_dir),
        output_dir=str(reparse_out),
        export_netbox=True,
        export_containerlab=True,
        export_inventory=True,
    )
    assert (reparse_out / "06_exports" / "netbox" / "mac_addresses.csv").is_file()
    assert (reparse_out / "06_exports" / "containerlab" / "topology.clab.yml").is_file()
    assert (reparse_out / "06_exports" / "inventory" / "nornir_hosts.yaml").is_file()


def test_peer_exporters_empty_dataset_safe(tmp_path):
    assert len(export_netbox_csv_bundle({}, str(tmp_path))) == 7
    assert (tmp_path / "06_exports" / "netbox" / "devices.csv").is_file()
    assert (tmp_path / "06_exports" / "netbox" / "mac_addresses.csv").is_file()
    clab = export_containerlab_topology({}, str(tmp_path))
    assert "No crawled devices" in (tmp_path / "06_exports" / "containerlab" / "topology.clab.yml").read_text(
        encoding="utf-8"
    )
    assert clab.endswith("topology.clab.yml")
    assert len(export_automation_inventories({}, str(tmp_path))) == 3
