# Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Unit and offline integration tests for Open-Source Peer Exporters."""

from __future__ import annotations

import csv
import json

from net_docu_crawler.crawler import _build_arg_parser, render_from_dataset_file
from net_docu_crawler.peer_exporters import (
    export_automation_inventories,
    export_containerlab_topology,
    export_netbox_csv_bundle,
)


def _sample_multi_vendor_devices() -> dict:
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
    assert len(files) == 6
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

    # interfaces.csv: maps 10G, LAG, and virtual SVIs
    with open(nb_dir / "interfaces.csv", encoding="utf-8") as f:
        intfs = {(r["device"], r["name"]): r["type"] for r in csv.DictReader(f)}
    assert intfs[("CORE-SW-01", "xe-0/0/1")] == "10gbase-x-sfpp"
    assert intfs[("CORE-SW-01", "ae0")] == "lag"
    assert intfs[("CORE-SW-01", "irb.10")] == "virtual"

    # prefixes.csv: deduplicates 192.0.2.0/24 across CORE-SW-01 and DIST-EOS-01
    with open(nb_dir / "prefixes.csv", encoding="utf-8") as f:
        pfxs = [r["prefix"] for r in csv.DictReader(f)]
    assert pfxs == ["192.0.2.0/24", "198.51.100.0/24"]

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


def test_export_containerlab_topology(tmp_path):
    clab_path = export_containerlab_topology(_sample_multi_vendor_devices(), str(tmp_path), lab_name="hq-lab")
    text = (tmp_path / "06_exports" / "containerlab" / "topology.clab.yml").read_text(encoding="utf-8")
    assert clab_path.endswith("topology.clab.yml")
    assert "name: hq-lab" in text
    assert "kind: juniper_vjunosswitch" in text
    assert "kind: ceos" in text
    assert "kind: paloalto_panos" in text
    assert "UNREACHABLE-HOST" not in text
    assert 'endpoints: ["core-sw-01:eth1", "dist-eos-01:eth1"]' in text or (
        'endpoints: ["dist-eos-01:eth1", "core-sw-01:eth1"]' in text
    )
    smoke_text = (tmp_path / "06_exports" / "containerlab" / "topology.smoke.clab.yml").read_text(encoding="utf-8")
    assert "name: hq-lab-smoke" in smoke_text
    assert "image: alpine:latest" in smoke_text
    assert "vrnetlab/" not in smoke_text


def test_export_automation_inventories(tmp_path):
    files = export_automation_inventories(_sample_multi_vendor_devices(), str(tmp_path))
    assert len(files) == 3
    inv_dir = tmp_path / "06_exports" / "inventory"

    ox_text = (inv_dir / "oxidized_router.db").read_text(encoding="utf-8")
    assert "CORE-SW-01:junos:192.0.2.1" in ox_text
    assert "DIST-EOS-01:eos:192.0.2.2" in ox_text
    assert "EDGE-FW-01:panos:192.0.2.254" in ox_text

    ans_text = (inv_dir / "ansible_inventory.ini").read_text(encoding="utf-8")
    assert "[switch]" in ans_text
    assert "[firewall]" in ans_text
    assert "ansible_network_os=junipernetworks.junos.junos" in ans_text
    assert "ansible_network_os=arista.eos.eos" in ans_text

    nornir_text = (inv_dir / "nornir_hosts.yaml").read_text(encoding="utf-8")
    assert "platform: juniper_junos" in nornir_text
    assert "platform: arista_eos" in nornir_text
    assert "platform: paloalto_panos" in nornir_text


def test_cli_flags_and_from_dataset_peer_exports(tmp_path):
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
    assert (out_dir / "06_exports" / "containerlab" / "topology.clab.yml").is_file()
    assert (out_dir / "06_exports" / "inventory" / "oxidized_router.db").is_file()
    assert (out_dir / "topology_diagrams.vsdx").is_file()


def test_peer_exporters_empty_dataset_safe(tmp_path):
    assert len(export_netbox_csv_bundle({}, str(tmp_path))) == 6
    assert (tmp_path / "06_exports" / "netbox" / "devices.csv").is_file()
    clab = export_containerlab_topology({}, str(tmp_path))
    assert "No crawled devices" in (tmp_path / "06_exports" / "containerlab" / "topology.clab.yml").read_text(
        encoding="utf-8"
    )
    assert clab.endswith("topology.clab.yml")
    assert len(export_automation_inventories({}, str(tmp_path))) == 3
