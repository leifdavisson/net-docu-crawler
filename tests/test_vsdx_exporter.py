# Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Unit and OPC/XML structure tests for native Microsoft Visio (.vsdx) export."""

from __future__ import annotations

import xml.etree.ElementTree as ET
import zipfile

import report_generator
from net_docu_crawler.topology_renderer import (
    RENDERER_REGISTRY,
    TopologyRenderer,
    get_topology_renderer,
    render_topology_deliverables,
)

_NS = {"v": "http://schemas.microsoft.com/office/visio/2012/main"}


def _sample_devices() -> dict:
    return {
        "192.0.2.1": {
            "ip": "192.0.2.1",
            "hostname": "CORE-SW-01",
            "vendor": "Juniper Networks",
            "model": "EX4600-40F",
            "device_type": "switch",
            "device_persona": "switch",
            "status": "success",
            "stp": {"enabled": True, "is_root": True, "bridge_priority": "4096"},
            "l3_interfaces": [{"interface": "irb.10", "ip_address": "192.0.2.1/24", "status": "up"}],
            "interfaces_detail": {"xe-0/0/1": {"status": "up", "speed": "10Gb/s"}},
            "neighbors": [
                {"local_port": "xe-0/0/1", "remote_device": "ACCESS-SW-01", "remote_port": "xe-0/2/0"},
            ],
        },
        "192.0.2.2": {
            "ip": "192.0.2.2",
            "hostname": "ACCESS-SW-01",
            "vendor": "Juniper Networks",
            "model": "EX3400-48P",
            "device_type": "switch",
            "device_persona": "switch",
            "status": "success",
            "stp": {"enabled": True, "is_root": False},
            "l3_interfaces": [{"interface": "irb.10", "ip_address": "192.0.2.2/24", "status": "up"}],
            "interfaces_detail": {"xe-0/2/0": {"status": "up", "speed": "10Gb/s"}},
            "neighbors": [
                {"local_port": "xe-0/2/0", "remote_device": "CORE-SW-01", "remote_port": "xe-0/0/1"},
            ],
        },
    }


def test_visio_vsdx_renderer_registered():
    assert "visio_vsdx" in RENDERER_REGISTRY
    renderer = get_topology_renderer("visio_vsdx")
    assert isinstance(renderer, TopologyRenderer)
    assert renderer.default_filename == "topology_diagrams.vsdx"


def test_generate_visio_vsdx_valid_opc_and_glued_connectors(tmp_path):
    devices = _sample_devices()
    trunk_audit = {
        "findings": [
            {
                "Side_A_Host": "CORE-SW-01",
                "Side_B_Host": "ACCESS-SW-01",
                "Rule_ID": "TRK-004",
                "Severity": "HIGH",
                "Remediation_Hint": "Align allowed VLANs on uplink",
            }
        ]
    }
    out_file = tmp_path / "topology_diagrams.vsdx"
    written = report_generator.generate_visio_vsdx(devices, output_path=str(out_file), trunk_audit=trunk_audit)
    assert written == str(out_file)
    assert out_file.is_file()

    expected_parts = {
        "[Content_Types].xml",
        "_rels/.rels",
        "docProps/core.xml",
        "docProps/app.xml",
        "visio/document.xml",
        "visio/_rels/document.xml.rels",
        "visio/pages/pages.xml",
        "visio/pages/_rels/pages.xml.rels",
        "visio/pages/page1.xml",
        "visio/pages/page2.xml",
    }

    with zipfile.ZipFile(out_file, "r") as zf:
        names = set(zf.namelist())
        assert expected_parts.issubset(names)

        # Every XML part inside the .vsdx package must parse cleanly
        parsed_parts = {name: ET.fromstring(zf.read(name)) for name in expected_parts}

    # Verify two named Visio tabs exist in pages.xml
    pages_root = parsed_parts["visio/pages/pages.xml"]
    page_names = [p.attrib.get("Name") for p in pages_root.findall("v:Page", _NS)]
    assert page_names == ["L2 Physical Topology", "L3 Logical Topology"]

    # Verify L2 page has both devices, Shape Data, glued connector, and HIGH trunk highlight
    p1 = parsed_parts["visio/pages/page1.xml"]
    p1_texts = [el.text or "" for el in p1.findall(".//v:Text", _NS)]
    assert any("CORE-SW-01" in t and "STP ROOT" in t for t in p1_texts)
    assert any("ACCESS-SW-01" in t for t in p1_texts)
    assert any("TRUNK HIGH" in t and "xe-0/0/1" in t and "xe-0/2/0" in t for t in p1_texts)

    # Verify native Visio Shape Data (Property rows)
    prop_vals = [c.attrib.get("V") for c in p1.findall(".//v:Section[@N='Property']/v:Row/v:Cell[@N='Value']", _NS)]
    assert "CORE-SW-01" in prop_vals
    assert "192.0.2.1" in prop_vals

    # Verify connector is glued via <Connects> (BeginX + EndX) and red for HIGH trunk severity
    connects = p1.findall(".//v:Connects/v:Connect", _NS)
    assert len(connects) >= 2
    from_cells = {c.attrib.get("FromCell") for c in connects}
    assert {"BeginX", "EndX"}.issubset(from_cells)
    line_colors = [c.attrib.get("V") for c in p1.findall(".//v:Shape/v:Cell[@N='LineColor']", _NS)]
    assert "#DC2626" in line_colors

    # Verify L3 page renders subnet block 192.0.2.0/24
    p2 = parsed_parts["visio/pages/page2.xml"]
    p2_texts = [el.text or "" for el in p2.findall(".//v:Text", _NS)]
    assert any("192.0.2.0/24" in t for t in p2_texts)


def test_render_topology_deliverables_supports_html_and_vsdx_together(tmp_path):
    written = render_topology_deliverables(
        _sample_devices(),
        str(tmp_path),
        renderer_names=("interactive_html", "visio_vsdx"),
    )
    assert len(written) == 2
    assert (tmp_path / "topology_interactive.html").is_file()
    assert (tmp_path / "topology_diagrams.vsdx").is_file()


def test_generate_visio_vsdx_empty_devices(tmp_path):
    out_file = tmp_path / "empty.vsdx"
    report_generator.generate_visio_vsdx({}, output_path=str(out_file))
    assert out_file.is_file()
    with zipfile.ZipFile(out_file, "r") as zf:
        ET.fromstring(zf.read("visio/pages/page1.xml"))
        ET.fromstring(zf.read("visio/pages/page2.xml"))
