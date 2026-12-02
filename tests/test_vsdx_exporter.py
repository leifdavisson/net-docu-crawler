# Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Comprehensive OPC, MS-VSDX XSD, sanitization, and topology parity tests for .vsdx export."""

from __future__ import annotations

import posixpath
import shutil
import subprocess
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import pytest

import report_generator
from net_docu_crawler.topology_renderer import (
    RENDERER_REGISTRY,
    TopologyRenderer,
    build_topology_graph_model,
    get_topology_renderer,
    render_topology_deliverables,
)
from net_docu_crawler.vsdx_exporter import (
    _add_rect_shape,
    _safe_text,
    export_graph_model_to_vsdx,
)

_NS = {
    "v": "http://schemas.microsoft.com/office/visio/2012/main",
    "ct": "http://schemas.openxmlformats.org/package/2006/content-types",
    "pr": "http://schemas.openxmlformats.org/package/2006/relationships",
}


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


def _assert_opc_and_page_invariants(vsdx_path: Path) -> dict[str, ET.Element]:
    """Validate OPC relationships, Content_Types, MS-VSDX XSD rules, Z-order, and glue integrity."""
    assert vsdx_path.is_file()
    with zipfile.ZipFile(vsdx_path, "r") as zf:
        namelist = zf.namelist()
        # No duplicate archive entries
        assert len(namelist) == len(set(namelist)), f"Duplicate ZIP entries: {namelist}"
        names = set(namelist)

        # Deterministic ZIP timestamps and POSIX 0644 permissions
        for info in zf.infolist():
            assert info.date_time == (2026, 1, 1, 0, 0, 0)
            assert info.compress_type == zipfile.ZIP_DEFLATED
            assert info.external_attr == (0o644 << 16)

        parsed = {name: ET.fromstring(zf.read(name)) for name in namelist}

    # Validate [Content_Types].xml covers every non-.rels XML part
    ct_root = parsed["[Content_Types].xml"]
    overrides = {el.attrib["PartName"].lstrip("/") for el in ct_root.findall("ct:Override", _NS)}
    xml_parts = {n for n in names if n.endswith(".xml") and n != "[Content_Types].xml"}
    assert xml_parts == overrides

    # Validate every OPC .rels file resolves to existing archive members
    for rels_name in [n for n in names if n.endswith(".rels")]:
        rels_dir = posixpath.dirname(posixpath.dirname(rels_name))
        for rel in parsed[rels_name].findall("pr:Relationship", _NS):
            target = rel.attrib["Target"]
            resolved = posixpath.normpath(posixpath.join(rels_dir, target)).lstrip("/")
            assert resolved in names, f"Broken relationship {rels_name} -> {target} ({resolved})"

    # Validate DocumentSettings & FaceName MS-VSDX 2012/main XSD compliance
    doc = parsed["visio/document.xml"]
    ds = doc.find("v:DocumentSettings", _NS)
    assert ds is not None
    assert ds.attrib.get("DefaultFillStyle") == "0"
    assert ds.attrib.get("DefaultGuideStyle") == "0"

    face_els = doc.findall("v:FaceNames/v:FaceName", _NS)
    assert [f.attrib.get("NameU") for f in face_els] == ["Segoe UI", "Calibri", "Consolas"]
    for f in face_els:
        assert set(f.attrib.keys()) == {"NameU"}, f"Legacy attributes on FaceName: {f.attrib}"

    # Validate PageSheet attributes in pages.xml
    for ps in parsed["visio/pages/pages.xml"].findall("v:Page/v:PageSheet", _NS):
        assert ps.attrib.get("LineStyle") == "0"
        assert ps.attrib.get("FillStyle") == "0"
        assert ps.attrib.get("TextStyle") == "0"

    # Validate per-page Shape IDs, Cell-before-Section order, Font/TextBkgnd, Z-order, & Connects
    for page_part in ("visio/pages/page1.xml", "visio/pages/page2.xml"):
        page_el = parsed[page_part]
        shapes = page_el.findall("v:Shapes/v:Shape", _NS)
        shape_ids = [sh.attrib["ID"] for sh in shapes]
        assert len(shape_ids) == len(set(shape_ids)), f"Duplicate Shape IDs on {page_part}"

        connector_indices: list[int] = []
        rect_indices: list[int] = []
        connector_id_set: set[str] = set()
        rect_id_set: set[str] = set()

        for idx, sh in enumerate(shapes):
            assert sh.attrib.get("LineStyle") == "0"
            assert sh.attrib.get("FillStyle") == "0"
            assert sh.attrib.get("TextStyle") == "0"

            # All <Cell> children MUST precede any <Section> or <Text> children
            tag_seq = [child.tag.rsplit("}", 1)[-1] for child in list(sh)]
            seen_non_cell = False
            seen_text = False
            for tname in tag_seq:
                if tname == "Cell":
                    assert not seen_non_cell, f"<Cell> after <Section>/<Text> in {page_part}: {tag_seq}"
                elif tname == "Section":
                    seen_non_cell = True
                    assert not seen_text, f"<Section> after <Text> in {page_part}: {tag_seq}"
                elif tname == "Text":
                    seen_non_cell = True
                    seen_text = True

            # Font cells must use NameU strings, never numeric indices
            for fcell in sh.findall("v:Section[@N='Character']/v:Row/v:Cell[@N='Font']", _NS):
                assert fcell.attrib.get("V") in ("Segoe UI", "Consolas", "Calibri")

            obj_type = sh.find("v:Cell[@N='ObjType']", _NS)
            if obj_type is not None and obj_type.attrib.get("V") == "2":
                connector_indices.append(idx)
                connector_id_set.add(sh.attrib["ID"])
                if sh.find("v:Text", _NS) is not None:
                    tb_cell = sh.find("v:Cell[@N='TextBkgnd']", _NS)
                    assert tb_cell is not None and tb_cell.attrib.get("V") == "2"
                    tw_cell = sh.find("v:Cell[@N='TxtWidth']", _NS)
                    th_cell = sh.find("v:Cell[@N='TxtHeight']", _NS)
                    tpx_cell = sh.find("v:Cell[@N='TxtPinX']", _NS)
                    tlx_cell = sh.find("v:Cell[@N='TxtLocPinX']", _NS)
                    tly_cell = sh.find("v:Cell[@N='TxtLocPinY']", _NS)
                    assert tw_cell is not None and float(tw_cell.attrib["V"]) >= 1.5
                    assert th_cell is not None and float(th_cell.attrib["V"]) >= 0.3
                    assert tpx_cell is not None and tpx_cell.attrib.get("F") == "Width*0.5"
                    assert tlx_cell is not None and tlx_cell.attrib.get("F") == "TxtWidth*0.5"
                    assert tly_cell is not None and tly_cell.attrib.get("F") == "TxtHeight*0.5"
                    align = sh.find("v:Section[@N='Paragraph']/v:Row/v:Cell[@N='HorzAlign']", _NS)
                    assert align is not None and align.attrib.get("V") == "1"
            else:
                rect_indices.append(idx)
                rect_id_set.add(sh.attrib["ID"])

        # Z-order: all connectors must precede all 2D node/header rectangles
        if connector_indices and rect_indices:
            assert max(connector_indices) < min(rect_indices), (
                f"Connectors must precede 2D shapes in {page_part}: {connector_indices} vs {rect_indices}"
            )

        # Validate <Connect> referential integrity
        for conn in page_el.findall("v:Connects/v:Connect", _NS):
            from_sheet = conn.attrib["FromSheet"]
            to_sheet = conn.attrib["ToSheet"]
            assert from_sheet != to_sheet
            assert from_sheet in connector_id_set
            assert to_sheet in rect_id_set

    return parsed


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

    parsed_parts = _assert_opc_and_page_invariants(out_file)

    # Verify byte-for-byte deterministic archive output for identical graph_model
    model = build_topology_graph_model(devices, trunk_audit=trunk_audit)
    det_a = tmp_path / "det_a.vsdx"
    det_b = tmp_path / "det_b.vsdx"
    export_graph_model_to_vsdx(model, str(det_a))
    export_graph_model_to_vsdx(model, str(det_b))
    assert det_a.read_bytes() == det_b.read_bytes()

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

    # Verify native Visio Shape Data (Property rows) on both nodes and L2 connectors
    prop_vals = [c.attrib.get("V") for c in p1.findall(".//v:Section[@N='Property']/v:Row/v:Cell[@N='Value']", _NS)]
    assert "CORE-SW-01" in prop_vals
    assert "192.0.2.1" in prop_vals
    assert "HIGH" in prop_vals
    assert any("TRK-004" in (v or "") for v in prop_vals)

    # Verify connector is glued via <Connects> (BeginX + EndX) and red for HIGH trunk severity
    connects = p1.findall(".//v:Connects/v:Connect", _NS)
    assert len(connects) >= 2
    from_cells = {c.attrib.get("FromCell") for c in connects}
    assert {"BeginX", "EndX"}.issubset(from_cells)
    line_colors = [c.attrib.get("V") for c in p1.findall(".//v:Shape/v:Cell[@N='LineColor']", _NS)]
    assert "#DC2626" in line_colors

    # Verify L3 page renders subnet block 192.0.2.0/24 and routing mechanism
    p2 = parsed_parts["visio/pages/page2.xml"]
    p2_texts = [el.text or "" for el in p2.findall(".//v:Text", _NS)]
    assert any("192.0.2.0/24" in t for t in p2_texts)
    assert any("CONNECTED_TRANSIT" in t for t in p2_texts)


def test_xml10_sanitization_escaping_and_property_row_names(tmp_path):
    # Direct _safe_text checks including surrogates, C0/DEL/C1 controls, and 0xFFFE/0xFFFF
    raw_dirty = "SW\x00\x07\x1b[31m-CORE\x7f\x85\x9f-\ud800-\ufffe\uffff & <Edge> \"1\" '2'"
    cleaned = _safe_text(raw_dirty, 120)
    assert "\x00" not in cleaned
    assert "\x1b" not in cleaned
    assert "\x7f" not in cleaned
    assert "\x85" not in cleaned
    assert "\ufffe" not in cleaned
    assert "\uffff" not in cleaned
    assert "& <Edge> \"1\" '2'" in cleaned

    # Verify digit-leading and colliding Property row N names are sanitized & deduplicated
    shapes_el = ET.Element("Shapes")
    sh = _add_rect_shape(
        shapes_el=shapes_el,
        shape_id=1,
        name="TestNode",
        pin_x=2.0,
        pin_y=2.0,
        width=2.0,
        height=1.0,
        label="Host\x1b\uffff & <Tag>",
        fill_hex="#DBEAFE",
        line_hex="#2563EB",
        text_hex="#1E3A8A",
        properties={
            "10G_Port": "xe-0/0/0",
            "Port-A": "up",
            "Port/A": "down",
            "EmptyProp": "",
        },
    )
    row_names = [r.attrib["N"] for r in sh.findall("Section[@N='Property']/Row")]
    assert row_names == ["_10G_Port", "Port_A", "Port_A_2"]

    # End-to-end export with hostile XML chars in hostnames, ports, models, and VRFs
    devices = {
        "192.0.2.10": {
            "ip": "192.0.2.10",
            "hostname": "RTR\x1b-A&B<1>\uffff",
            "vendor": 'Vendor "Quote" & Co',
            "model": "ISR'4431\x07",
            "device_type": "router",
            "device_persona": "router",
            "status": "success",
            "vrfs": [{"name": "CORP\x1b&<VRF>\uffff", "interfaces": ["Gi0/0/1"]}],
            "l3_interfaces": [
                {"interface": "Gi0/0/0", "ip_address": "192.0.2.10/24", "status": "up"},
                {"interface": "Gi0/0/1", "ip_address": "198.51.100.1/24", "status": "up"},
            ],
            "interfaces_detail": {"Gi0/0/0": {"status": "up", "speed": "1Gb/s"}},
            "neighbors": [
                {
                    "local_port": "Gi0/0/0\x1b",
                    "remote_device": 'SW-"EDGE" <2>',
                    "remote_port": "Gi1/0/1\uffff",
                    "device_type": "switch",
                }
            ],
        }
    }
    out_file = tmp_path / "sanitized.vsdx"
    report_generator.generate_visio_vsdx(devices, output_path=str(out_file))
    parsed = _assert_opc_and_page_invariants(out_file)
    p1_texts = "\n".join(el.text or "" for el in parsed["visio/pages/page1.xml"].findall(".//v:Text", _NS))
    p2_texts = "\n".join(el.text or "" for el in parsed["visio/pages/page2.xml"].findall(".//v:Text", _NS))
    assert "RTR[31m" not in p1_texts
    assert "RTR-A&B<1>" in p1_texts
    assert "VRF: CORP&<VRF>" in p2_texts


def test_uncrawled_ap_nodes_dist_role_stp_blocked_unverified_and_self_loops(tmp_path):
    graph_model = {
        "metadata": {"generated_at": "2026-01-01 00:00:00", "total_sites": 1, "total_aps": 1},
        "nodes": [
            {
                "id": "node:dist-sw-01",
                "hostname": "DIST-SW-01",
                "ip": "192.0.2.11",
                "site": "HQ",
                "role": "dist",
                "layer": 3,
                "vendor": "Cisco",
                "model": "C9300-24T",
                "stp_root": True,
                "stp_root_scope": "campus_root",
                "is_crawled": True,
            },
            {
                "id": "node:dist-sw-02",
                "hostname": "DIST-SW-02",
                "ip": "192.0.2.12",
                "site": "HQ",
                "role": "dist",
                "layer": 3,
                "vendor": "Cisco",
                "model": "C9300-24T",
                "stp_root": False,
                "stp_root_scope": "non_root",
                "is_crawled": True,
            },
            {
                "id": "node:acc-sw-01",
                "hostname": "ACC-SW-01",
                "ip": "192.0.2.13",
                "site": "HQ",
                "role": "access",
                "layer": 4,
                "vendor": "Cisco",
                "model": "C9200L-48P",
                "stp_root": False,
                "is_crawled": True,
            },
        ],
        "ap_nodes": [
            {
                "id": "ap:00_11_22_33_44_55_node_acc_sw_01",
                "hostname": "AP-LOBBY-01",
                "ip": "192.0.2.201",
                "mac": "00:11:22:33:44:55",
                "site": "HQ",
                "role": "ap",
                "layer": 5,
                "model": "Aruba AP-515",
                "vendor": "Aruba",
                "attached_to": "node:acc-sw-01",
                "attached_hostname": "ACC-SW-01",
                "local_port": "Gi1/0/48",
                "remote_port": "eth0",
                "speed": "1G",
                "is_crawled": False,
            }
        ],
        "edges": [
            # STP-blocked link between DIST-SW-01 and DIST-SW-02
            {
                "id": "e1",
                "source": "node:dist-sw-01",
                "target": "node:dist-sw-02",
                "source_port": "Te1/1/1",
                "target_port": "Te1/1/1",
                "speed_label": "10G",
                "is_verified": True,
                "is_blocked": True,
            },
            # Unverified MAC-inferred link
            {
                "id": "e2",
                "source": "node:dist-sw-02",
                "target": "node:acc-sw-01",
                "source_port": "Gi1/0/24",
                "target_port": "Gi1/0/1",
                "speed_label": "1G",
                "is_verified": False,
                "is_blocked": False,
            },
            # Self-loop must be ignored
            {
                "id": "self_l2",
                "source": "node:dist-sw-01",
                "target": "node:dist-sw-01",
                "source_port": "Gi1/0/2",
                "target_port": "Gi1/0/3",
            },
        ],
        "l3_subnets": [],
        "l3_graph": {
            "l3_nodes": [
                {"id": "node:dist-sw-01", "hostname": "DIST-SW-01", "role": "dist", "layer": 2, "vrf": "default"}
            ],
            "l3_links": [
                {
                    "id": "self_l3",
                    "source": "node:dist-sw-01",
                    "target": "node:dist-sw-01",
                    "transit_cidr": "192.0.2.0/30",
                }
            ],
            "vrfs": ["default"],
        },
    }

    out_file = tmp_path / "l2_features.vsdx"
    export_graph_model_to_vsdx(graph_model, str(out_file))
    parsed = _assert_opc_and_page_invariants(out_file)
    p1 = parsed["visio/pages/page1.xml"]

    texts = [el.text or "" for el in p1.findall(".//v:Text", _NS)]
    # Uncrawled AP node + synthesized port-to-port connector
    assert any("AP-LOBBY-01" in t and "UNCRAWLED" in t for t in texts)
    assert any("Gi1/0/48 <-> eth0" in t for t in texts)
    # Campus STP root on "dist" switch
    assert any("DIST-SW-01" in t and "STP ROOT" in t for t in texts)
    # STP BLK label on blocked link
    assert any("STP BLK" in t for t in texts)

    # Check non-root "dist" role gets indigo fill (#E0E7FF), not unknown gray (#F3F4F6)
    fills: dict[str, str] = {}
    for sh in p1.findall("v:Shapes/v:Shape", _NS):
        fc = sh.find("v:Cell[@N='FillForegnd']", _NS)
        tx = sh.find("v:Text", _NS)
        if fc is not None and tx is not None:
            fills[tx.text or ""] = fc.attrib["V"]
    dist2_fill = next(v for k, v in fills.items() if "DIST-SW-02" in k)
    dist1_fill = next(v for k, v in fills.items() if "DIST-SW-01" in k)
    ap_fill = next(v for k, v in fills.items() if "AP-LOBBY-01" in k)
    assert dist2_fill == "#E0E7FF"
    assert dist1_fill == "#CCFBF1"
    assert ap_fill == "#F3E8FF"

    # Check STP blocked connector is red (#DC2626) + dashed (LinePattern=2), and unverified is #64748B + dashed
    conn_styles: dict[str, tuple[str, str]] = {}
    for sh in p1.findall("v:Shapes/v:Shape", _NS):
        obj = sh.find("v:Cell[@N='ObjType']", _NS)
        txt = sh.find("v:Text", _NS)
        lc_el = sh.find("v:Cell[@N='LineColor']", _NS)
        lp_el = sh.find("v:Cell[@N='LinePattern']", _NS)
        if (
            obj is not None
            and obj.attrib.get("V") == "2"
            and txt is not None
            and lc_el is not None
            and lp_el is not None
        ):
            conn_styles[txt.text or ""] = (lc_el.attrib["V"], lp_el.attrib["V"])

    blk_style = next(v for k, v in conn_styles.items() if "STP BLK" in k)
    unver_style = next(v for k, v in conn_styles.items() if "Gi1/0/24 <-> Gi1/0/1" in k)
    assert blk_style == ("#DC2626", "2")
    assert unver_style == ("#64748B", "2")


def test_multi_vrf_subnet_glue_parallel_l3_links_and_mask_mismatch(tmp_path):
    devices = {
        "192.0.2.1": {
            "ip": "192.0.2.1",
            "hostname": "CORE-RTR-01",
            "vendor": "Cisco",
            "model": "ASR1001-X",
            "device_type": "router",
            "device_persona": "router",
            "status": "success",
            "vrfs": [
                {"name": "CORP", "interfaces": ["Gi0/0/1"]},
                {"name": "GUEST", "interfaces": ["Gi0/0/2"]},
            ],
            "l3_interfaces": [
                {"interface": "Gi0/0/0", "ip_address": "192.0.2.1/24", "status": "up"},
                {"interface": "Gi0/0/3", "ip_address": "203.0.113.1/30", "status": "up"},
                {"interface": "Gi0/0/1", "ip_address": "198.51.100.1/24", "status": "up"},
                {"interface": "Gi0/0/2", "ip_address": "198.51.100.1/24", "status": "up"},
            ],
            "routes": [
                {"subnet": "198.51.100.128/25", "next_hop": "192.0.2.2", "protocol": "ospf", "interface": "Gi0/0/0"},
            ],
        },
        "192.0.2.2": {
            "ip": "192.0.2.2",
            "hostname": "CORE-RTR-02",
            "vendor": "Cisco",
            "model": "ASR1001-X",
            "device_type": "router",
            "device_persona": "router",
            "status": "success",
            "l3_interfaces": [
                # Intentional /25 vs /24 mask mismatch on 192.0.2.x + parallel second link on 203.0.113.0/30
                {"interface": "Gi0/0/0", "ip_address": "192.0.2.2/25", "status": "up"},
                {"interface": "Gi0/0/3", "ip_address": "203.0.113.2/30", "status": "up"},
            ],
        },
    }

    model = build_topology_graph_model(devices)
    # Verify topology_renderer preserves VRF on l3_subnets and splits CORP vs GUEST 198.51.100.0/24
    sub_vrfs = {(s["vrf"], s["cidr"]) for s in model["l3_subnets"]}
    assert ("CORP", "198.51.100.0/24") in sub_vrfs
    assert ("GUEST", "198.51.100.0/24") in sub_vrfs
    assert ("default", "192.0.2.0/24") in sub_vrfs

    out_file = tmp_path / "multi_vrf_l3.vsdx"
    export_graph_model_to_vsdx(model, str(out_file))
    parsed = _assert_opc_and_page_invariants(out_file)
    p2 = parsed["visio/pages/page2.xml"]

    shape_text_by_id: dict[str, str] = {}
    for sh in p2.findall("v:Shapes/v:Shape", _NS):
        tx = sh.find("v:Text", _NS)
        if tx is not None:
            shape_text_by_id[sh.attrib["ID"]] = tx.text or ""

    # Find shape IDs for CORP VRF node, GUEST VRF node, and their respective subnet blocks
    corp_node_id = next(sid for sid, t in shape_text_by_id.items() if "CORE-RTR-01" in t and "VRF: CORP" in t)
    guest_node_id = next(sid for sid, t in shape_text_by_id.items() if "CORE-RTR-01" in t and "VRF: GUEST" in t)
    corp_sub_id = next(sid for sid, t in shape_text_by_id.items() if "198.51.100.0/24" in t and "VRF: CORP" in t)
    guest_sub_id = next(sid for sid, t in shape_text_by_id.items() if "198.51.100.0/24" in t and "VRF: GUEST" in t)

    # Map connector FromSheet -> (BeginX ToSheet, EndX ToSheet)
    glue_by_conn: dict[str, dict[str, str]] = {}
    for c in p2.findall("v:Connects/v:Connect", _NS):
        glue_by_conn.setdefault(c.attrib["FromSheet"], {})[c.attrib["FromCell"]] = c.attrib["ToSheet"]

    # Verify CORP subnet glues to CORP VRF shape and GUEST subnet glues to GUEST VRF shape
    assert any(g.get("BeginX") == corp_node_id and g.get("EndX") == corp_sub_id for g in glue_by_conn.values())
    assert any(g.get("BeginX") == guest_node_id and g.get("EndX") == guest_sub_id for g in glue_by_conn.values())

    # Verify parallel L3 links between CORE-RTR-01 and CORE-RTR-02 were coalesced into 1 connector
    rtr1_def_id = next(sid for sid, t in shape_text_by_id.items() if "CORE-RTR-01" in t and "VRF:" not in t)
    rtr2_def_id = next(sid for sid, t in shape_text_by_id.items() if "CORE-RTR-02" in t and "VRF:" not in t)
    peer_conns = [
        cid for cid, g in glue_by_conn.items() if {g.get("BeginX"), g.get("EndX")} == {rtr1_def_id, rtr2_def_id}
    ]
    assert len(peer_conns) == 1
    coalesced_txt = shape_text_by_id[peer_conns[0]]
    assert "203.0.113.0/30" in coalesced_txt
    assert "MASK MISMATCH" in coalesced_txt
    assert "STATIC_SUMMARY" in coalesced_txt or "CONNECTED_TRANSIT" in coalesced_txt

    coalesced_sh = next(sh for sh in p2.findall("v:Shapes/v:Shape", _NS) if sh.attrib["ID"] == peer_conns[0])
    coalesced_lc = coalesced_sh.find("v:Cell[@N='LineColor']", _NS)
    assert coalesced_lc is not None and coalesced_lc.attrib["V"] == "#DC2626"


def test_render_topology_deliverables_supports_html_and_vsdx_together(tmp_path):
    written = render_topology_deliverables(
        _sample_devices(),
        str(tmp_path),
        renderer_names=("interactive_html", "visio_vsdx"),
    )
    assert len(written) == 2
    assert (tmp_path / "topology_interactive.html").is_file()
    assert (tmp_path / "topology_diagrams.vsdx").is_file()
    _assert_opc_and_page_invariants(tmp_path / "topology_diagrams.vsdx")


def test_generate_visio_vsdx_single_device_and_empty_devices(tmp_path):
    single_out = tmp_path / "single.vsdx"
    only_core = {"192.0.2.1": {**_sample_devices()["192.0.2.1"], "neighbors": []}}
    report_generator.generate_visio_vsdx(only_core, output_path=str(single_out))
    _assert_opc_and_page_invariants(single_out)

    empty_out = tmp_path / "empty.vsdx"
    report_generator.generate_visio_vsdx({}, output_path=str(empty_out))
    _assert_opc_and_page_invariants(empty_out)


@pytest.mark.skipif(shutil.which("libreoffice") is None, reason="LibreOffice not installed")
def test_libreoffice_headless_converts_vsdx_to_svg(tmp_path):
    vsdx_file = tmp_path / "libreoffice_check.vsdx"
    report_generator.generate_visio_vsdx(_sample_devices(), output_path=str(vsdx_file))

    lo_profile = tmp_path / "lo_profile"
    lo_out = tmp_path / "svg_out"
    lo_out.mkdir()

    proc = subprocess.run(
        [
            "libreoffice",
            "--headless",
            f"-env:UserInstallation=file://{lo_profile}",
            "--convert-to",
            "svg",
            "--outdir",
            str(lo_out),
            str(vsdx_file),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, f"LibreOffice failed: {proc.stderr}\n{proc.stdout}"
    svg_file = lo_out / "libreoffice_check.svg"
    assert svg_file.is_file()
    svg_root = ET.fromstring(svg_file.read_bytes())
    assert svg_root.tag.endswith("svg")
    tspans = [el.text for el in svg_root.iter() if el.tag.endswith("tspan") and el.text]
    assert "CORE-SW-01" in tspans
    assert "ACCESS-SW-01" in tspans
    # Steep/vertical connector label must stay on one horizontal line (never 1-char-per-line)
    assert any("xe-0/0/1 <-> xe-0/2/0" in t for t in tspans)
