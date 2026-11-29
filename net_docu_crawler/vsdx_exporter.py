# Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Zero-dependency native Microsoft Visio (``.vsdx``) topology exporter.

Generates standards-compliant Open Packaging Conventions (OPC / MS-VSDX) archives
directly from the canonical ``build_topology_graph_model()`` output using only
the Python standard library (``zipfile`` + ``xml.etree.ElementTree``).

Output workbooks contain two native Visio pages:
  1. **L2 Physical Topology** — Layered switches, firewalls, routers, wireless APs,
     glued port-to-port connectors, speed/LAG labels, and ``TRK-001``–``TRK-007``
     trunk-mismatch highlights.
  2. **L3 Logical Topology** — Routed nodes, VRF/gateway badges, transit links,
     routing protocols (BGP/OSPF/EIGRP/Static), and VLAN/CIDR subnet blocks.

Every device shape includes native Visio Shape Data (``Property`` rows) and every
connector is glued via ``<Connects>`` so dragging shapes in Microsoft Visio,
LibreOffice Draw, Lucidchart, or diagrams.net keeps cables attached.
"""

from __future__ import annotations

import datetime
import math
import os
import xml.etree.ElementTree as ET
import zipfile
from typing import Any

# Official MS-VSDX & Open Packaging Conventions XML namespaces
_NS_VISIO = "http://schemas.microsoft.com/office/visio/2012/main"
_NS_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_NS_PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"
_NS_CT = "http://schemas.openxmlformats.org/package/2006/content-types"
_NS_CP = "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
_NS_DC = "http://purl.org/dc/elements/1.1/"
_NS_DCTERMS = "http://purl.org/dc/terms/"
_NS_XSI = "http://www.w3.org/2001/XMLSchema-instance"
_NS_EP = "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"

# Visual styling by normalized device role (fill hex, border hex, text hex)
_ROLE_STYLES: dict[str, tuple[str, str, str]] = {
    "firewall": ("#FEE2E2", "#DC2626", "#7F1D1D"),
    "router": ("#FEF3C7", "#D97706", "#78350F"),
    "core": ("#CCFBF1", "#0D9488", "#134E4A"),
    "distribution": ("#E0E7FF", "#4F46E5", "#1E1B4B"),
    "access": ("#DBEAFE", "#2563EB", "#1E3A8A"),
    "switch": ("#DBEAFE", "#2563EB", "#1E3A8A"),
    "ap": ("#F3E8FF", "#9333EA", "#4C1D95"),
    "wlc": ("#EDE9FE", "#7C3AED", "#3B0764"),
    "wan_cloud": ("#F1F5F9", "#64748B", "#334155"),
    "isp": ("#F1F5F9", "#475569", "#1E293B"),
    "external_nexthop": ("#F8FAFC", "#64748B", "#334155"),
    "subnet": ("#ECFDF5", "#059669", "#064E3B"),
    "unknown": ("#F3F4F6", "#6B7280", "#1F2937"),
}

_BOX_W = 2.35  # inches
_BOX_H = 1.05  # inches
_COL_GAP = 0.75
_ROW_GAP = 1.25
_MARGIN_X = 0.85
_MARGIN_Y = 0.85
_HEADER_H = 1.15


def _xml_bytes(root: ET.Element) -> bytes:
    """Serialize an ElementTree element to UTF-8 XML bytes with declaration."""
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def _cell(parent: ET.Element, name: str, val: str, unit: str | None = None, formula: str | None = None) -> ET.Element:
    attrs: dict[str, str] = {"N": name, "V": str(val)}
    if unit:
        attrs["U"] = unit
    if formula:
        attrs["F"] = formula
    return ET.SubElement(parent, "Cell", attrs)


def _safe_text(val: Any, max_len: int = 80) -> str:
    """Sanitize control characters so XML parsers never choke on CLI artifacts."""
    raw = str(val if val is not None else "")
    cleaned = "".join(ch if (ch in ("\n", "\t") or ord(ch) >= 32) else " " for ch in raw).strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 1].rstrip() + "…"
    return cleaned


def _role_style(role: str, is_root: bool = False, has_conflict: bool = False) -> tuple[str, str, str]:
    key = (role or "unknown").lower()
    fill, border, text = _ROLE_STYLES.get(key, _ROLE_STYLES["unknown"])
    if is_root and key in ("switch", "core", "distribution", "access"):
        fill, border, text = "#CCFBF1", "#0F766E", "#134E4A"
    if has_conflict:
        border = "#DC2626"
    return fill, border, text


def _build_content_types(page_count: int) -> bytes:
    root = ET.Element("Types", {"xmlns": _NS_CT})
    ET.SubElement(
        root,
        "Default",
        {"Extension": "rels", "ContentType": "application/vnd.openxmlformats-package.relationships+xml"},
    )
    ET.SubElement(root, "Default", {"Extension": "xml", "ContentType": "application/xml"})
    ET.SubElement(
        root,
        "Override",
        {"PartName": "/visio/document.xml", "ContentType": "application/vnd.ms-visio.drawing.main+xml"},
    )
    ET.SubElement(
        root,
        "Override",
        {"PartName": "/visio/pages/pages.xml", "ContentType": "application/vnd.ms-visio.pages+xml"},
    )
    for idx in range(1, page_count + 1):
        ET.SubElement(
            root,
            "Override",
            {"PartName": f"/visio/pages/page{idx}.xml", "ContentType": "application/vnd.ms-visio.page+xml"},
        )
    ET.SubElement(
        root,
        "Override",
        {"PartName": "/docProps/core.xml", "ContentType": "application/vnd.openxmlformats-package.core-properties+xml"},
    )
    ET.SubElement(
        root,
        "Override",
        {
            "PartName": "/docProps/app.xml",
            "ContentType": "application/vnd.openxmlformats-officedocument.extended-properties+xml",
        },
    )
    return _xml_bytes(root)


def _build_root_rels() -> bytes:
    root = ET.Element("Relationships", {"xmlns": _NS_PKG_REL})
    ET.SubElement(
        root,
        "Relationship",
        {
            "Id": "rId1",
            "Type": "http://schemas.microsoft.com/visio/2010/relationships/document",
            "Target": "visio/document.xml",
        },
    )
    ET.SubElement(
        root,
        "Relationship",
        {
            "Id": "rId2",
            "Type": "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties",
            "Target": "docProps/core.xml",
        },
    )
    ET.SubElement(
        root,
        "Relationship",
        {
            "Id": "rId3",
            "Type": "http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties",
            "Target": "docProps/app.xml",
        },
    )
    return _xml_bytes(root)


def _build_core_props(title: str) -> bytes:
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    root = ET.Element(
        "cp:coreProperties",
        {
            "xmlns:cp": _NS_CP,
            "xmlns:dc": _NS_DC,
            "xmlns:dcterms": _NS_DCTERMS,
            "xmlns:xsi": _NS_XSI,
        },
    )
    t_el = ET.SubElement(root, "dc:title")
    t_el.text = title
    c_el = ET.SubElement(root, "dc:creator")
    c_el.text = "Net-Docu-Crawler"
    d_el = ET.SubElement(root, "dc:description")
    d_el.text = "Read-only auto-discovered L2/L3 network topology generated by Net-Docu-Crawler."
    cr_el = ET.SubElement(root, "dcterms:created", {"xsi:type": "dcterms:W3CDTF"})
    cr_el.text = now_iso
    md_el = ET.SubElement(root, "dcterms:modified", {"xsi:type": "dcterms:W3CDTF"})
    md_el.text = now_iso
    return _xml_bytes(root)


def _build_app_props() -> bytes:
    root = ET.Element("Properties", {"xmlns": _NS_EP})
    app = ET.SubElement(root, "Application")
    app.text = "Net-Docu-Crawler"
    return _xml_bytes(root)


def _build_document_xml() -> bytes:
    root = ET.Element(
        "VisioDocument",
        {"xmlns": _NS_VISIO, "xmlns:r": _NS_REL, "xml:space": "preserve"},
    )
    ds = ET.SubElement(root, "DocumentSettings", {"TopPage": "0", "DefaultTextStyle": "0", "DefaultLineStyle": "0"})
    ET.SubElement(ds, "GlueSettings").text = "9"
    ET.SubElement(ds, "SnapSettings").text = "65847"
    ET.SubElement(ds, "SnapExtensions").text = "34"

    colors = ET.SubElement(root, "Colors")
    palette = ["#000000", "#FFFFFF", "#DC2626", "#059669", "#2563EB", "#D97706", "#9333EA", "#64748B"]
    for idx, rgb in enumerate(palette):
        ET.SubElement(colors, "ColorEntry", {"IX": str(idx), "RGB": rgb})

    faces = ET.SubElement(root, "FaceNames")
    for idx, name in enumerate(("Segoe UI", "Calibri", "Consolas"), start=1):
        ET.SubElement(faces, "FaceName", {"ID": str(idx), "Name": name, "UnicodeRanges": "0 0 0 0"})

    styles = ET.SubElement(root, "StyleSheets")
    ss = ET.SubElement(styles, "StyleSheet", {"ID": "0", "Name": "No Style", "NameU": "No Style"})
    _cell(ss, "EnableLineProps", "1")
    _cell(ss, "EnableFillProps", "1")
    _cell(ss, "EnableTextProps", "1")
    _cell(ss, "HideForApply", "0")
    return _xml_bytes(root)


def _build_document_rels() -> bytes:
    root = ET.Element("Relationships", {"xmlns": _NS_PKG_REL})
    ET.SubElement(
        root,
        "Relationship",
        {
            "Id": "rId1",
            "Type": "http://schemas.microsoft.com/visio/2010/relationships/pages",
            "Target": "pages/pages.xml",
        },
    )
    return _xml_bytes(root)


def _build_pages_xml(pages_meta: list[tuple[int, str, float, float]]) -> bytes:
    root = ET.Element(
        "Pages",
        {"xmlns": _NS_VISIO, "xmlns:r": _NS_REL, "xml:space": "preserve"},
    )
    for idx, (page_id, name, width, height) in enumerate(pages_meta, start=1):
        p = ET.SubElement(root, "Page", {"ID": str(page_id), "Name": name, "NameU": name})
        ps = ET.SubElement(p, "PageSheet")
        _cell(ps, "PageWidth", f"{width:.3f}", "IN")
        _cell(ps, "PageHeight", f"{height:.3f}", "IN")
        _cell(ps, "PageScale", "1", "IN")
        _cell(ps, "DrawingScale", "1", "IN")
        _cell(ps, "DrawingSizeType", "0")
        _cell(ps, "DrawingScaleType", "0")
        _cell(ps, "InhibitSnap", "0")
        ET.SubElement(p, "Rel", {"r:id": f"rId{idx}"})
    return _xml_bytes(root)


def _build_pages_rels(page_count: int) -> bytes:
    root = ET.Element("Relationships", {"xmlns": _NS_PKG_REL})
    for idx in range(1, page_count + 1):
        ET.SubElement(
            root,
            "Relationship",
            {
                "Id": f"rId{idx}",
                "Type": "http://schemas.microsoft.com/visio/2010/relationships/page",
                "Target": f"page{idx}.xml",
            },
        )
    return _xml_bytes(root)


def _add_rect_shape(
    shapes_el: ET.Element,
    shape_id: int,
    name: str,
    pin_x: float,
    pin_y: float,
    width: float,
    height: float,
    label: str,
    fill_hex: str,
    line_hex: str,
    text_hex: str,
    font_pt: float = 8.5,
    line_weight_pt: float = 1.25,
    line_pattern: int = 1,
    rounding: float = 0.08,
    properties: dict[str, str] | None = None,
) -> ET.Element:
    """Append a 2D rounded-rectangle Visio shape with explicit geometry and Shape Data."""
    sh = ET.SubElement(
        shapes_el,
        "Shape",
        {"ID": str(shape_id), "Name": name, "NameU": name, "Type": "Shape"},
    )
    _cell(sh, "PinX", f"{pin_x:.4f}", "IN")
    _cell(sh, "PinY", f"{pin_y:.4f}", "IN")
    _cell(sh, "Width", f"{width:.4f}", "IN")
    _cell(sh, "Height", f"{height:.4f}", "IN")
    _cell(sh, "LocPinX", f"{width / 2:.4f}", "IN", "Width*0.5")
    _cell(sh, "LocPinY", f"{height / 2:.4f}", "IN", "Height*0.5")
    _cell(sh, "Angle", "0")
    _cell(sh, "FlipX", "0")
    _cell(sh, "FlipY", "0")
    _cell(sh, "ResizeMode", "0")

    # Fill & border styling
    _cell(sh, "FillForegnd", fill_hex)
    _cell(sh, "FillBkgnd", "#FFFFFF")
    _cell(sh, "FillPattern", "1")
    _cell(sh, "LineColor", line_hex)
    _cell(sh, "LineWeight", f"{line_weight_pt / 72.0:.5f}", "PT")
    _cell(sh, "LinePattern", str(line_pattern))
    _cell(sh, "Rounding", f"{rounding:.3f}", "IN")

    # Character & paragraph styling
    char_sec = ET.SubElement(sh, "Section", {"N": "Character"})
    char_row = ET.SubElement(char_sec, "Row", {"IX": "0"})
    _cell(char_row, "Font", "1")
    _cell(char_row, "Color", text_hex)
    _cell(char_row, "Size", f"{font_pt / 72.0:.5f}", "PT")

    para_sec = ET.SubElement(sh, "Section", {"N": "Paragraph"})
    para_row = ET.SubElement(para_sec, "Row", {"IX": "0"})
    _cell(para_row, "HorzAlign", "1")  # centered

    # Explicit closed rectangle geometry (no external Master stencil required)
    geom = ET.SubElement(sh, "Section", {"N": "Geometry", "IX": "0"})
    _cell(geom, "NoFill", "0")
    _cell(geom, "NoLine", "0")
    _cell(geom, "NoShow", "0")
    _cell(geom, "NoSnap", "0")
    r1 = ET.SubElement(geom, "Row", {"T": "RelMoveTo", "IX": "1"})
    _cell(r1, "X", "0")
    _cell(r1, "Y", "0")
    r2 = ET.SubElement(geom, "Row", {"T": "RelLineTo", "IX": "2"})
    _cell(r2, "X", "1")
    _cell(r2, "Y", "0")
    r3 = ET.SubElement(geom, "Row", {"T": "RelLineTo", "IX": "3"})
    _cell(r3, "X", "1")
    _cell(r3, "Y", "1")
    r4 = ET.SubElement(geom, "Row", {"T": "RelLineTo", "IX": "4"})
    _cell(r4, "X", "0")
    _cell(r4, "Y", "1")
    r5 = ET.SubElement(geom, "Row", {"T": "RelLineTo", "IX": "5"})
    _cell(r5, "X", "0")
    _cell(r5, "Y", "0")

    # Native Visio Shape Data (Property section)
    if properties:
        prop_sec = ET.SubElement(sh, "Section", {"N": "Property"})
        for key, val in properties.items():
            if val is None or str(val).strip() == "":
                continue
            prop_name = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in key)
            prow = ET.SubElement(prop_sec, "Row", {"N": prop_name})
            _cell(prow, "Label", key.replace("_", " "))
            _cell(prow, "Value", _safe_text(val, 160), "STR")
            _cell(prow, "Type", "0")

    txt = ET.SubElement(sh, "Text")
    txt.text = label
    return sh


def _add_connector_shape(
    shapes_el: ET.Element,
    connects_el: ET.Element,
    shape_id: int,
    name: str,
    src_id: int,
    dst_id: int,
    src_xy: tuple[float, float],
    dst_xy: tuple[float, float],
    label: str = "",
    line_hex: str = "#475569",
    line_weight_pt: float = 1.25,
    line_pattern: int = 1,
) -> ET.Element:
    """Append a 1D dynamic connector glued between two 2D Visio shapes."""
    x1, y1 = src_xy
    x2, y2 = dst_xy
    dx = x2 - x1
    dy = y2 - y1
    length = math.hypot(dx, dy) or 0.01
    mid_x = (x1 + x2) / 2.0
    mid_y = (y1 + y2) / 2.0
    angle = math.atan2(dy, dx)

    sh = ET.SubElement(
        shapes_el,
        "Shape",
        {"ID": str(shape_id), "Name": name, "NameU": name, "Type": "Shape"},
    )
    _cell(sh, "PinX", f"{mid_x:.4f}", "IN")
    _cell(sh, "PinY", f"{mid_y:.4f}", "IN")
    _cell(sh, "Width", f"{length:.4f}", "IN")
    _cell(sh, "Height", "0", "IN")
    _cell(sh, "LocPinX", f"{length / 2:.4f}", "IN", "Width*0.5")
    _cell(sh, "LocPinY", "0", "IN")
    _cell(sh, "Angle", f"{angle:.6f}")
    _cell(sh, "BeginX", f"{x1:.4f}", "IN")
    _cell(sh, "BeginY", f"{y1:.4f}", "IN")
    _cell(sh, "EndX", f"{x2:.4f}", "IN")
    _cell(sh, "EndY", f"{y2:.4f}", "IN")
    _cell(sh, "ObjType", "2")  # 2 = routable connector
    _cell(sh, "ShapeRouteStyle", "1")

    _cell(sh, "LineColor", line_hex)
    _cell(sh, "LineWeight", f"{line_weight_pt / 72.0:.5f}", "PT")
    _cell(sh, "LinePattern", str(line_pattern))
    _cell(sh, "EndArrow", "0")

    if label:
        char_sec = ET.SubElement(sh, "Section", {"N": "Character"})
        char_row = ET.SubElement(char_sec, "Row", {"IX": "0"})
        _cell(char_row, "Font", "3")  # Consolas
        _cell(char_row, "Color", line_hex)
        _cell(char_row, "Size", f"{7.0 / 72.0:.5f}", "PT")
        _cell(sh, "TxtAngle", f"{-angle:.6f}")  # keep label horizontal
        _cell(sh, "TextBkgnd", "#FFFFFF")

    geom = ET.SubElement(sh, "Section", {"N": "Geometry", "IX": "0"})
    _cell(geom, "NoFill", "1")
    _cell(geom, "NoLine", "0")
    _cell(geom, "NoShow", "0")
    _cell(geom, "NoSnap", "0")
    r1 = ET.SubElement(geom, "Row", {"T": "MoveTo", "IX": "1"})
    _cell(r1, "X", "0", "IN")
    _cell(r1, "Y", "0", "IN")
    r2 = ET.SubElement(geom, "Row", {"T": "LineTo", "IX": "2"})
    _cell(r2, "X", f"{length:.4f}", "IN", "Width")
    _cell(r2, "Y", "0", "IN")

    if label:
        txt = ET.SubElement(sh, "Text")
        txt.text = _safe_text(label, 64)

    # Glue connector endpoints to shape centers
    ET.SubElement(
        connects_el,
        "Connect",
        {
            "FromSheet": str(shape_id),
            "FromCell": "BeginX",
            "FromPart": "9",
            "ToSheet": str(src_id),
            "ToCell": "PinX",
            "ToPart": "3",
        },
    )
    ET.SubElement(
        connects_el,
        "Connect",
        {
            "FromSheet": str(shape_id),
            "FromCell": "EndX",
            "FromPart": "12",
            "ToSheet": str(dst_id),
            "ToCell": "PinX",
            "ToPart": "3",
        },
    )
    return sh


def _layout_layers(
    items: list[dict[str, Any]], layer_key: str = "layer"
) -> tuple[dict[str, tuple[float, float]], float, float]:
    """Compute clean top-down layered coordinates in Visio inches (origin bottom-left)."""
    buckets: dict[int, list[dict[str, Any]]] = {}
    for item in items:
        lyr = int(item.get(layer_key, 2) or 0)
        buckets.setdefault(lyr, []).append(item)

    if not buckets:
        return {}, 11.0, 8.5

    ordered_layers = sorted(buckets.keys())
    max_cols = max(len(v) for v in buckets.values())
    content_w = max_cols * _BOX_W + max(0, max_cols - 1) * _COL_GAP
    content_h = len(ordered_layers) * _BOX_H + max(0, len(ordered_layers) - 1) * _ROW_GAP

    page_w = max(11.0, content_w + 2 * _MARGIN_X)
    page_h = max(8.5, content_h + 2 * _MARGIN_Y + _HEADER_H)

    coords: dict[str, tuple[float, float]] = {}
    top_y = page_h - _MARGIN_Y - _HEADER_H - (_BOX_H / 2.0)
    for row_idx, lyr in enumerate(ordered_layers):
        row_items = buckets[lyr]
        row_w = len(row_items) * _BOX_W + max(0, len(row_items) - 1) * _COL_GAP
        start_x = (page_w - row_w) / 2.0 + (_BOX_W / 2.0)
        y = top_y - row_idx * (_BOX_H + _ROW_GAP)
        for col_idx, item in enumerate(row_items):
            x = start_x + col_idx * (_BOX_W + _COL_GAP)
            coords[str(item["id"])] = (x, y)

    return coords, page_w, page_h


def _add_page_header(
    shapes_el: ET.Element, shape_id: int, page_w: float, page_h: float, title: str, subtitle: str
) -> None:
    _add_rect_shape(
        shapes_el=shapes_el,
        shape_id=shape_id,
        name="PageHeader",
        pin_x=page_w / 2.0,
        pin_y=page_h - _MARGIN_Y / 2.0 - 0.38,
        width=page_w - 2 * _MARGIN_X,
        height=0.72,
        label=f"{title}\n{subtitle}",
        fill_hex="#0F172A",
        line_hex="#334155",
        text_hex="#F8FAFC",
        font_pt=9.5,
        line_weight_pt=1.0,
        rounding=0.06,
    )


def _build_l2_page_xml(graph_model: dict[str, Any]) -> tuple[bytes, float, float]:
    """Render the L2 Physical Topology page XML."""
    nodes = list(graph_model.get("nodes") or [])
    edges = list(graph_model.get("edges") or [])
    meta = graph_model.get("metadata") or {}

    coords, page_w, page_h = _layout_layers(nodes, layer_key="layer")

    root = ET.Element("PageContents", {"xmlns": _NS_VISIO, "xmlns:r": _NS_REL, "xml:space": "preserve"})
    shapes_el = ET.SubElement(root, "Shapes")
    connects_el = ET.SubElement(root, "Connects")

    next_id = 1
    subtitle = (
        f"Nodes: {meta.get('total_nodes', len(nodes))}  |  Links: {meta.get('total_edges', len(edges))}  |  "
        f"Sites: {meta.get('total_sites', 0)}  |  APs: {meta.get('total_aps', 0)}  |  "
        f"Generated: {meta.get('generated_at', '')}"
    )
    _add_page_header(shapes_el, next_id, page_w, page_h, "Net-Docu-Crawler — L2 Physical Topology", subtitle)
    next_id += 1

    id_by_node: dict[str, int] = {}
    for n in nodes:
        nid = str(n["id"])
        x, y = coords[nid]
        role = str(n.get("role") or n.get("device_type") or "unknown")
        is_root = bool(n.get("is_stp_root") or n.get("stp_root_scope") == "campus_root")
        fill, border, text_c = _role_style(role, is_root=is_root, has_conflict=bool(n.get("has_conflict")))

        hostname = _safe_text(n.get("hostname") or nid, 36)
        model = _safe_text(n.get("model") or n.get("vendor") or role.upper(), 32)
        ip_str = _safe_text(n.get("ip") or "", 24)
        badges: list[str] = []
        if is_root:
            badges.append("STP ROOT")
        if not n.get("is_crawled", True):
            badges.append("UNCRAWLED")
        line_parts = [hostname, model]
        if ip_str:
            line_parts.append(ip_str)
        if badges:
            line_parts.append(f"[{' · '.join(badges)}]")
        label = "\n".join(line_parts)

        props = {
            "Hostname": n.get("hostname", ""),
            "IP_Address": n.get("ip", ""),
            "Vendor": n.get("vendor", ""),
            "Model": n.get("model", ""),
            "Role": role,
            "Site": n.get("site", ""),
            "Crawled": "Yes" if n.get("is_crawled", True) else "No",
            "STP_Root": "Yes" if is_root else "No",
        }
        _add_rect_shape(
            shapes_el=shapes_el,
            shape_id=next_id,
            name=f"Node_{next_id}",
            pin_x=x,
            pin_y=y,
            width=_BOX_W,
            height=_BOX_H,
            label=label,
            fill_hex=fill,
            line_hex=border,
            text_hex=text_c,
            line_pattern=1 if n.get("is_crawled", True) else 2,
            properties=props,
        )
        id_by_node[nid] = next_id
        next_id += 1

    # Render L2 connectors
    for e in edges:
        src_nid = str(e.get("source", ""))
        dst_nid = str(e.get("target", ""))
        if src_nid not in id_by_node or dst_nid not in id_by_node:
            continue

        sev = str(e.get("trunk_severity") or "").upper()
        speed_lbl = str(e.get("speed_label") or e.get("speed") or "").strip()
        pp_objs = e.get("port_pair_objs") or []
        if pp_objs and isinstance(pp_objs[0], dict):
            src_p = str(pp_objs[0].get("src_port") or "").strip()
            dst_p = str(pp_objs[0].get("dst_port") or "").strip()
            extra = f" (+{len(pp_objs) - 1})" if len(pp_objs) > 1 else ""
        else:
            src_p = str(e.get("source_port") or "").strip()
            dst_p = str(e.get("target_port") or "").strip()
            extra = ""
        port_lbl = f"{src_p} <-> {dst_p}{extra}" if (src_p and dst_p) else (src_p or dst_p or "")
        lbl_parts = [p for p in (port_lbl, speed_lbl) if p]
        if sev in ("CRITICAL", "HIGH", "MEDIUM"):
            lbl_parts.append(f"TRUNK {sev}")
        edge_label = " | ".join(lbl_parts)

        if sev in ("CRITICAL", "HIGH"):
            l_hex, l_wt, l_pat = "#DC2626", 2.0, 1
        elif sev == "MEDIUM":
            l_hex, l_wt, l_pat = "#D97706", 1.75, 1
        elif e.get("confirmed", True):
            l_hex, l_wt, l_pat = "#1D4ED8", 1.5, 1
        else:
            l_hex, l_wt, l_pat = "#64748B", 1.0, 2

        _add_connector_shape(
            shapes_el=shapes_el,
            connects_el=connects_el,
            shape_id=next_id,
            name=f"Link_{next_id}",
            src_id=id_by_node[src_nid],
            dst_id=id_by_node[dst_nid],
            src_xy=coords[src_nid],
            dst_xy=coords[dst_nid],
            label=edge_label,
            line_hex=l_hex,
            line_weight_pt=l_wt,
            line_pattern=l_pat,
        )
        next_id += 1

    return _xml_bytes(root), page_w, page_h


def _build_l3_page_xml(graph_model: dict[str, Any]) -> tuple[bytes, float, float]:
    """Render the L3 Logical & VLAN Subnet Topology page XML."""
    l3_graph = graph_model.get("l3_graph") or {}
    l3_nodes = list(l3_graph.get("l3_nodes") or [])
    l3_links = list(l3_graph.get("l3_links") or [])
    l3_subnets = list(graph_model.get("l3_subnets") or [])
    meta = graph_model.get("metadata") or {}

    # Build combined layout items: routed L3 nodes + subnet cards (on bottom layer)
    layout_items: list[dict[str, Any]] = []
    max_node_layer = 0
    for n in l3_nodes:
        lyr = int(n.get("layer", 1) or 0)
        max_node_layer = max(max_node_layer, lyr)
        layout_items.append(n)

    subnet_items: list[dict[str, Any]] = []
    subnet_layer = max_node_layer + 1 if layout_items else 1
    for idx, sub in enumerate(l3_subnets[:24]):  # cap visual clutter on massive flat networks
        sid = f"subnet::{idx}::{sub.get('cidr', '')}"
        s_item = {
            "id": sid,
            "layer": subnet_layer,
            "cidr": sub.get("cidr", ""),
            "vlan_id": sub.get("vlan_id", ""),
            "vlan_name": sub.get("vlan_name", ""),
            "devices": sub.get("devices") or [],
        }
        subnet_items.append(s_item)
        layout_items.append(s_item)

    coords, page_w, page_h = _layout_layers(layout_items, layer_key="layer")

    root = ET.Element("PageContents", {"xmlns": _NS_VISIO, "xmlns:r": _NS_REL, "xml:space": "preserve"})
    shapes_el = ET.SubElement(root, "Shapes")
    connects_el = ET.SubElement(root, "Connects")

    next_id = 1
    subtitle = (
        f"Routed Nodes: {len(l3_nodes)}  |  L3 Links: {len(l3_links)}  |  "
        f"Subnets: {len(l3_subnets)}  |  VRFs: {len(l3_graph.get('vrfs') or [])}  |  "
        f"Generated: {meta.get('generated_at', '')}"
    )
    _add_page_header(shapes_el, next_id, page_w, page_h, "Net-Docu-Crawler — L3 Logical & VLAN Topology", subtitle)
    next_id += 1

    id_by_l3_node: dict[str, int] = {}
    id_by_device_id: dict[str, int] = {}
    for n in l3_nodes:
        nid = str(n["id"])
        x, y = coords[nid]
        role = str(n.get("role") or "router")
        fill, border, text_c = _role_style(role, has_conflict=bool(n.get("has_conflict")))
        hostname = _safe_text(n.get("hostname") or nid, 36)
        vrf = str(n.get("vrf") or "default")
        ip_str = _safe_text(n.get("ip") or "", 24)
        parts = [hostname]
        if ip_str:
            parts.append(ip_str)
        if vrf and vrf != "default":
            parts.append(f"VRF: {vrf}")
        if n.get("has_conflict"):
            parts.append("[CIDR CONFLICT]")

        _add_rect_shape(
            shapes_el=shapes_el,
            shape_id=next_id,
            name=f"L3Node_{next_id}",
            pin_x=x,
            pin_y=y,
            width=_BOX_W,
            height=_BOX_H,
            label="\n".join(parts),
            fill_hex=fill,
            line_hex=border,
            text_hex=text_c,
            properties={
                "Hostname": n.get("hostname", ""),
                "IP_Address": n.get("ip", ""),
                "Role": role,
                "VRF": vrf,
                "Site": n.get("site", ""),
                "Default_Gateway": n.get("default_gateway_ip", ""),
            },
        )
        id_by_l3_node[nid] = next_id
        dev_id = str(n.get("device_id") or nid)
        id_by_device_id.setdefault(dev_id, next_id)
        next_id += 1

    # L3 routed links
    for lk in l3_links:
        src_nid = str(lk.get("source", ""))
        dst_nid = str(lk.get("target", ""))
        if src_nid not in id_by_l3_node or dst_nid not in id_by_l3_node:
            continue
        cidr = str(lk.get("transit_cidr") or "").strip()
        protos = lk.get("protocols") or []
        proto_str = "/".join(str(p).upper() for p in protos) if isinstance(protos, list) else str(protos)
        label = " | ".join(p for p in (cidr, proto_str) if p)
        is_conflict = bool(lk.get("has_conflict"))
        _add_connector_shape(
            shapes_el=shapes_el,
            connects_el=connects_el,
            shape_id=next_id,
            name=f"L3Link_{next_id}",
            src_id=id_by_l3_node[src_nid],
            dst_id=id_by_l3_node[dst_nid],
            src_xy=coords[src_nid],
            dst_xy=coords[dst_nid],
            label=label,
            line_hex="#DC2626" if is_conflict else "#0F766E",
            line_weight_pt=1.75 if is_conflict else 1.35,
            line_pattern=1,
        )
        next_id += 1

    # L3 Subnet / VLAN blocks glued to their gateway devices
    for s_item in subnet_items:
        sid = str(s_item["id"])
        x, y = coords[sid]
        cidr = _safe_text(s_item["cidr"], 28)
        vid = str(s_item.get("vlan_id") or "").strip()
        vname = _safe_text(s_item.get("vlan_name") or "", 28)
        vlan_hdr = f"VLAN {vid}" + (f" ({vname})" if vname else "") if vid else (vname or "Routed Subnet")
        fill, border, text_c = _role_style("subnet")
        _add_rect_shape(
            shapes_el=shapes_el,
            shape_id=next_id,
            name=f"Subnet_{next_id}",
            pin_x=x,
            pin_y=y,
            width=_BOX_W,
            height=_BOX_H * 0.85,
            label=f"{vlan_hdr}\n{cidr}",
            fill_hex=fill,
            line_hex=border,
            text_hex=text_c,
            font_pt=8.0,
            properties={
                "CIDR": cidr,
                "VLAN_ID": vid,
                "VLAN_Name": vname,
                "Gateways": ", ".join(f"{d.get('hostname', '')}:{d.get('ip', '')}" for d in s_item["devices"][:5]),
            },
        )
        sub_shape_id = next_id
        next_id += 1

        connected_dev_shapes: set[int] = set()
        for dev_ref in s_item["devices"]:
            d_id = str(dev_ref.get("id", ""))
            target_shape_id = id_by_l3_node.get(d_id) or id_by_device_id.get(d_id)
            target_coord = coords.get(d_id)
            if target_shape_id is None:
                continue
            if target_coord is None:
                # Resolve matching L3 node coordinate by device_id
                for n in l3_nodes:
                    if str(n.get("device_id") or n["id"]) == d_id and str(n["id"]) in coords:
                        target_coord = coords[str(n["id"])]
                        break
            if target_coord is None or target_shape_id in connected_dev_shapes:
                continue
            connected_dev_shapes.add(target_shape_id)
            gw_lbl = _safe_text(dev_ref.get("ip") or dev_ref.get("interface") or "", 24)
            _add_connector_shape(
                shapes_el=shapes_el,
                connects_el=connects_el,
                shape_id=next_id,
                name=f"SubLink_{next_id}",
                src_id=target_shape_id,
                dst_id=sub_shape_id,
                src_xy=target_coord,
                dst_xy=(x, y),
                label=gw_lbl,
                line_hex="#059669",
                line_weight_pt=1.0,
                line_pattern=2,
            )
            next_id += 1

    return _xml_bytes(root), page_w, page_h


def export_graph_model_to_vsdx(graph_model: dict[str, Any], output_path: str) -> str:
    """Write a native multi-page Microsoft Visio ``.vsdx`` workbook to ``output_path``."""
    page1_bytes, p1_w, p1_h = _build_l2_page_xml(graph_model)
    page2_bytes, p2_w, p2_h = _build_l3_page_xml(graph_model)

    pages_meta = [
        (0, "L2 Physical Topology", p1_w, p1_h),
        (1, "L3 Logical Topology", p2_w, p2_h),
    ]

    out_dir = os.path.dirname(os.path.abspath(output_path))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", _build_content_types(len(pages_meta)))
        zf.writestr("_rels/.rels", _build_root_rels())
        zf.writestr("docProps/core.xml", _build_core_props("Net-Docu-Crawler Network Topology"))
        zf.writestr("docProps/app.xml", _build_app_props())
        zf.writestr("visio/document.xml", _build_document_xml())
        zf.writestr("visio/_rels/document.xml.rels", _build_document_rels())
        zf.writestr("visio/pages/pages.xml", _build_pages_xml(pages_meta))
        zf.writestr("visio/pages/_rels/pages.xml.rels", _build_pages_rels(len(pages_meta)))
        zf.writestr("visio/pages/page1.xml", page1_bytes)
        zf.writestr("visio/pages/page2.xml", page2_bytes)

    return output_path
