# Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Zero-dependency native Microsoft Visio (``.vsdx``) topology exporter.

Generates standards-compliant Open Packaging Conventions
([MS-VSDX](https://learn.microsoft.com/office/client-developer/visio/visio-file-format-reference))
archives directly from the canonical ``build_topology_graph_model()`` output using
only the Python standard library (``zipfile`` + ``xml.etree.ElementTree``).

Output workbooks contain two native Visio pages:
  1. **L2 Physical Topology** — Layered switches, firewalls, routers, crawled and
     LLDP-discovered wireless APs, glued port-to-port connectors, speed/LAG/STP
     labels, and ``TRK-001``–``TRK-007`` trunk-mismatch highlights.
  2. **L3 Logical Topology** — Routed nodes, VRF/gateway badges, coalesced transit
     links, routing mechanisms (BGP/OSPF/EIGRP/Static/Connected), mask-mismatch
     warnings, and VRF-aware VLAN/CIDR subnet blocks.

Every device and link shape includes native Visio Shape Data (``Property`` rows)
and every connector is glued via ``<Connects>`` (rendered behind 2D device cards)
so dragging shapes in
[Microsoft Visio](https://www.microsoft.com/microsoft-365/visio/flowchart-software),
[LibreOffice Draw](https://www.libreoffice.org/discover/draw/),
[Lucidchart](https://www.lucidchart.com/), or
[diagrams.net](https://www.diagrams.net/) keeps cables attached cleanly.
"""

from __future__ import annotations

import math
import os
import re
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
    "dist": ("#E0E7FF", "#4F46E5", "#1E1B4B"),
    "distribution": ("#E0E7FF", "#4F46E5", "#1E1B4B"),
    "access": ("#DBEAFE", "#2563EB", "#1E3A8A"),
    "switch": ("#DBEAFE", "#2563EB", "#1E3A8A"),
    "uncrawled_switch": ("#F1F5F9", "#64748B", "#334155"),
    "uncrawled": ("#F1F5F9", "#64748B", "#334155"),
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
_TXT_BLOCK_W = 1.85  # horizontal connector label width (inches)
_TXT_BLOCK_H = 0.32  # single-line horizontal connector label height (inches)
_FIXED_ZIP_TIMESTAMP = (2026, 1, 1, 0, 0, 0)
_ISO_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})")


def _is_valid_xml10_char(ch: str) -> bool:
    """Return True iff ``ch`` is a legal XML 1.0 ``Char`` without C1 controls."""
    cp = ord(ch)
    return (
        ch in ("\t", "\n")
        or 0x20 <= cp <= 0x7E
        or 0xA0 <= cp <= 0xD7FF
        or 0xE000 <= cp <= 0xFFFD
        or 0x10000 <= cp <= 0x10FFFF
    )


def _safe_text(val: Any, max_len: int | None = 80) -> str:
    """Sanitize text to strict XML 1.0 legal characters, stripping C0/DEL/C1/surrogates/non-chars."""
    raw = str(val if val is not None else "").replace("\r\n", "\n").replace("\r", "\n")
    cleaned = "".join(ch for ch in raw if _is_valid_xml10_char(ch)).strip()
    if max_len is not None and max_len > 0 and len(cleaned) > max_len:
        return cleaned[: max_len - 1].rstrip() + "…"
    return cleaned


def _xml_bytes(root: ET.Element) -> bytes:
    """Serialize an ElementTree element to UTF-8 XML bytes with declaration."""
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def _cell(parent: ET.Element, name: str, val: Any, unit: str | None = None, formula: str | None = None) -> ET.Element:
    attrs: dict[str, str] = {"N": _safe_text(name, 120), "V": _safe_text(val, 512)}
    if unit:
        attrs["U"] = _safe_text(unit, 32)
    if formula:
        attrs["F"] = _safe_text(formula, 256)
    return ET.SubElement(parent, "Cell", attrs)


def _sanitize_prop_row_name(key: str, seen: set[str]) -> str:
    """Build a valid, unique Visio ``Property`` row ``N`` identifier."""
    cleaned = _safe_text(key, 64)
    base = "".join(ch if (ch.isascii() and ch.isalnum()) or ch == "_" else "_" for ch in cleaned)
    if not base:
        base = "_Prop"
    elif base[0].isdigit():
        base = f"_{base}"
    cand = base
    suffix = 2
    while cand in seen:
        cand = f"{base}_{suffix}"
        suffix += 1
    seen.add(cand)
    return cand


def _add_property_section(sh: ET.Element, properties: dict[str, Any] | None) -> None:
    """Append a deduplicated, schema-valid ``Property`` Shape Data section if non-empty."""
    if not properties:
        return
    valid_items: list[tuple[str, str, str]] = []
    seen_names: set[str] = set()
    for key, val in properties.items():
        clean_val = _safe_text(val, 160)
        if not clean_val:
            continue
        prop_name = _sanitize_prop_row_name(str(key), seen_names)
        label_str = _safe_text(str(key).replace("_", " "), 80) or prop_name
        valid_items.append((prop_name, label_str, clean_val))
    if not valid_items:
        return
    prop_sec = ET.SubElement(sh, "Section", {"N": "Property"})
    for prop_name, label_str, clean_val in valid_items:
        prow = ET.SubElement(prop_sec, "Row", {"N": prop_name})
        _cell(prow, "Label", label_str)
        _cell(prow, "Value", clean_val, "STR")
        _cell(prow, "Type", "0")


def _role_style(role: str, is_root: bool = False, has_conflict: bool = False) -> tuple[str, str, str]:
    key = (role or "unknown").lower()
    fill, border, text = _ROLE_STYLES.get(key, _ROLE_STYLES["unknown"])
    if is_root and key in ("switch", "core", "dist", "distribution", "access"):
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


def _normalize_w3cdtf(raw_ts: Any) -> str:
    """Convert optional metadata timestamp to deterministic W3CDTF ISO-8601 UTC."""
    s = _safe_text(raw_ts, 40)
    m = _ISO_TS_RE.match(s)
    if m:
        return f"{m.group(1)}T{m.group(2)}Z"
    return "2026-01-01T00:00:00Z"


def _build_core_props(title: str, generated_at: Any = None) -> bytes:
    w3c_ts = _normalize_w3cdtf(generated_at)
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
    t_el.text = _safe_text(title, 200)
    c_el = ET.SubElement(root, "dc:creator")
    c_el.text = _safe_text("Net-Docu-Crawler", 80)
    d_el = ET.SubElement(root, "dc:description")
    d_el.text = _safe_text("Read-only auto-discovered L2/L3 network topology generated by Net-Docu-Crawler.", 240)
    cr_el = ET.SubElement(root, "dcterms:created", {"xsi:type": "dcterms:W3CDTF"})
    cr_el.text = w3c_ts
    md_el = ET.SubElement(root, "dcterms:modified", {"xsi:type": "dcterms:W3CDTF"})
    md_el.text = w3c_ts
    return _xml_bytes(root)


def _build_app_props() -> bytes:
    root = ET.Element("Properties", {"xmlns": _NS_EP})
    app = ET.SubElement(root, "Application")
    app.text = _safe_text("Net-Docu-Crawler", 80)
    return _xml_bytes(root)


def _build_document_xml() -> bytes:
    root = ET.Element(
        "VisioDocument",
        {"xmlns": _NS_VISIO, "xmlns:r": _NS_REL, "xml:space": "preserve"},
    )
    ds = ET.SubElement(
        root,
        "DocumentSettings",
        {
            "TopPage": "0",
            "DefaultTextStyle": "0",
            "DefaultLineStyle": "0",
            "DefaultFillStyle": "0",
            "DefaultGuideStyle": "0",
        },
    )
    ET.SubElement(ds, "GlueSettings").text = "9"
    ET.SubElement(ds, "SnapSettings").text = "65847"
    ET.SubElement(ds, "SnapExtensions").text = "34"

    colors = ET.SubElement(root, "Colors")
    palette = ["#000000", "#FFFFFF", "#DC2626", "#059669", "#2563EB", "#D97706", "#9333EA", "#64748B"]
    for idx, rgb in enumerate(palette):
        ET.SubElement(colors, "ColorEntry", {"IX": str(idx), "RGB": rgb})

    faces = ET.SubElement(root, "FaceNames")
    for name in ("Segoe UI", "Calibri", "Consolas"):
        ET.SubElement(faces, "FaceName", {"NameU": name})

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
        clean_name = _safe_text(name, 80)
        p = ET.SubElement(root, "Page", {"ID": str(page_id), "Name": clean_name, "NameU": clean_name})
        ps = ET.SubElement(p, "PageSheet", {"LineStyle": "0", "FillStyle": "0", "TextStyle": "0"})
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
    properties: dict[str, Any] | None = None,
) -> ET.Element:
    """Append a 2D rounded-rectangle Visio shape with MS-VSDX XSD-ordered Cells & Sections."""
    clean_name = _safe_text(name, 120) or f"Shape_{shape_id}"
    sh = ET.SubElement(
        shapes_el,
        "Shape",
        {
            "ID": str(shape_id),
            "Name": clean_name,
            "NameU": clean_name,
            "Type": "Shape",
            "LineStyle": "0",
            "FillStyle": "0",
            "TextStyle": "0",
        },
    )
    # 1. All direct <Cell> children MUST precede <Section> children per VisioSchema15.xsd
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

    _cell(sh, "FillForegnd", fill_hex)
    _cell(sh, "FillBkgnd", "#FFFFFF")
    _cell(sh, "FillPattern", "1")
    _cell(sh, "LineColor", line_hex)
    _cell(sh, "LineWeight", f"{line_weight_pt / 72.0:.5f}", "PT")
    _cell(sh, "LinePattern", str(line_pattern))
    _cell(sh, "Rounding", f"{rounding:.3f}", "IN")

    # 2. <Section> elements (Character, Paragraph, Geometry, Property)
    char_sec = ET.SubElement(sh, "Section", {"N": "Character"})
    char_row = ET.SubElement(char_sec, "Row", {"IX": "0"})
    _cell(char_row, "Font", "Segoe UI")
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

    _add_property_section(sh, properties)

    # 3. <Text> element last
    txt = ET.SubElement(sh, "Text")
    txt.text = _safe_text(label, 240)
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
    txt_offset_y: float = 0.0,
    properties: dict[str, Any] | None = None,
) -> ET.Element:
    """Append a 1D dynamic connector glued between two distinct 2D Visio shapes."""
    x1, y1 = src_xy
    x2, y2 = dst_xy
    dx = x2 - x1
    dy = y2 - y1
    length = math.hypot(dx, dy) or 0.01
    mid_x = (x1 + x2) / 2.0
    mid_y = (y1 + y2) / 2.0
    angle = math.atan2(dy, dx)

    clean_name = _safe_text(name, 120) or f"Connector_{shape_id}"
    clean_lbl = _safe_text(label, 140)
    txt_lines = [ln for ln in clean_lbl.splitlines() if ln.strip()] if clean_lbl else []

    sh = ET.SubElement(
        shapes_el,
        "Shape",
        {
            "ID": str(shape_id),
            "Name": clean_name,
            "NameU": clean_name,
            "Type": "Shape",
            "LineStyle": "0",
            "FillStyle": "0",
            "TextStyle": "0",
        },
    )
    # 1. Emit ALL <Cell> children BEFORE any <Section> children per VisioSchema15.xsd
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

    if txt_lines:
        txt_w = _TXT_BLOCK_W
        txt_h = _TXT_BLOCK_H + max(0, len(txt_lines) - 1) * 0.16
        _cell(sh, "TxtPinX", f"{length / 2.0:.4f}", "IN", "Width*0.5")
        _cell(sh, "TxtPinY", f"{txt_offset_y:.4f}", "IN")
        _cell(sh, "TxtWidth", f"{txt_w:.4f}", "IN")
        _cell(sh, "TxtHeight", f"{txt_h:.4f}", "IN")
        _cell(sh, "TxtLocPinX", f"{txt_w / 2.0:.4f}", "IN", "TxtWidth*0.5")
        _cell(sh, "TxtLocPinY", f"{txt_h / 2.0:.4f}", "IN", "TxtHeight*0.5")
        _cell(sh, "TxtAngle", f"{-angle:.6f}")  # keep label horizontal regardless of connector slope
        _cell(sh, "TextBkgnd", "2")  # 1-based palette index -> <ColorEntry IX="1" RGB="#FFFFFF"/>

    # 2. <Section> elements (Character, Paragraph, Geometry, Property)
    if txt_lines:
        char_sec = ET.SubElement(sh, "Section", {"N": "Character"})
        char_row = ET.SubElement(char_sec, "Row", {"IX": "0"})
        _cell(char_row, "Font", "Consolas")
        _cell(char_row, "Color", line_hex)
        _cell(char_row, "Size", f"{7.0 / 72.0:.5f}", "PT")

        para_sec = ET.SubElement(sh, "Section", {"N": "Paragraph"})
        para_row = ET.SubElement(para_sec, "Row", {"IX": "0"})
        _cell(para_row, "HorzAlign", "1")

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

    _add_property_section(sh, properties)

    # 3. <Text> element last
    if txt_lines:
        txt = ET.SubElement(sh, "Text")
        txt.text = "\n".join(txt_lines)

    # Glue connector endpoints to shape centers (only when src_id != dst_id)
    if src_id != dst_id:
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
        label=f"{_safe_text(title, 100)}\n{_safe_text(subtitle, 130)}",
        fill_hex="#0F172A",
        line_hex="#334155",
        text_hex="#F8FAFC",
        font_pt=9.5,
        line_weight_pt=1.0,
        rounding=0.06,
    )


def _build_l2_page_xml(graph_model: dict[str, Any]) -> tuple[bytes, float, float]:
    """Render the L2 Physical Topology page XML (including uncrawled LLDP APs)."""
    base_nodes = list(graph_model.get("nodes") or [])
    base_edges = list(graph_model.get("edges") or [])
    raw_ap_nodes = list(graph_model.get("ap_nodes") or [])
    meta = graph_model.get("metadata") or {}

    existing_ids = {str(n.get("id", "")) for n in base_nodes if n.get("id")}
    max_switch_layer = max((int(n.get("layer", 4) or 0) for n in base_nodes), default=4)
    ap_bottom_layer = max(5, max_switch_layer + 1)

    extra_ap_nodes: list[dict[str, Any]] = []
    synth_ap_edges: list[dict[str, Any]] = []
    for ap in raw_ap_nodes:
        if not isinstance(ap, dict):
            continue
        ap_id = str(ap.get("id") or "").strip()
        if not ap_id or ap_id in existing_ids or ap.get("is_crawled", False):
            continue
        existing_ids.add(ap_id)
        parent_id = str(ap.get("attached_to") or "").strip()
        parent_port = str(ap.get("local_port") or ap.get("parent_port") or "").strip()
        remote_port = str(ap.get("remote_port") or "eth0").strip()
        ap_node = {
            **ap,
            "id": ap_id,
            "role": "ap",
            "layer": ap_bottom_layer,
            "is_crawled": False,
        }
        extra_ap_nodes.append(ap_node)
        if parent_id and parent_id != ap_id:
            synth_ap_edges.append(
                {
                    "id": f"{parent_id}--{ap_id}",
                    "source": parent_id,
                    "target": ap_id,
                    "source_port": parent_port,
                    "target_port": remote_port,
                    "speed_label": str(ap.get("speed") or ""),
                    "transport_type": "direct_l2_uplink",
                    "confidence_tier": "verified-telemetry",
                    "is_verified": bool(ap.get("is_verified", True)),
                    "is_blocked": bool(ap.get("is_blocked", False)),
                    "trunk_severity": "",
                    "trunk_findings": [],
                }
            )

    nodes = base_nodes + extra_ap_nodes
    edges = base_edges + synth_ap_edges

    coords, page_w, page_h = _layout_layers(nodes, layer_key="layer")

    root = ET.Element("PageContents", {"xmlns": _NS_VISIO, "xmlns:r": _NS_REL, "xml:space": "preserve"})
    shapes_el = ET.SubElement(root, "Shapes")
    connects_el = ET.SubElement(root, "Connects")

    node_shapes = ET.Element("_NodeShapes")
    connector_shapes = ET.Element("_ConnectorShapes")

    next_id = 1
    total_aps = meta.get("total_aps", sum(1 for n in nodes if str(n.get("role") or "").lower() == "ap"))
    subtitle = (
        f"Nodes: {len(nodes)}  |  Links: {len(edges)}  |  "
        f"Sites: {meta.get('total_sites', 0)}  |  APs: {total_aps}  |  "
        f"Generated: {meta.get('generated_at', '')}"
    )
    _add_page_header(node_shapes, next_id, page_w, page_h, "Net-Docu-Crawler — L2 Physical Topology", subtitle)
    next_id += 1

    id_by_node: dict[str, int] = {}
    for n in nodes:
        nid = str(n["id"])
        x, y = coords[nid]
        role = str(n.get("role") or n.get("device_type") or "unknown")
        stp_scope = str(n.get("stp_root_scope") or "")
        is_root = bool(n.get("stp_root") or n.get("is_stp_root") or stp_scope == "campus_root")
        fill, border, text_c = _role_style(role, is_root=is_root, has_conflict=bool(n.get("has_conflict")))

        hostname = _safe_text(n.get("hostname") or nid, 36)
        model = _safe_text(n.get("model") or n.get("vendor") or role.upper(), 32)
        ip_str = _safe_text(n.get("ip") or "", 24)
        badges: list[str] = []
        if is_root:
            badges.append("STP ROOT")
        elif stp_scope == "isolated_self_root":
            badges.append("SELF ROOT")
        if not n.get("is_crawled", True):
            badges.append("UNCRAWLED")
        line_parts = [hostname, model]
        if ip_str:
            line_parts.append(ip_str)
        if badges:
            line_parts.append(f"[{' · '.join(badges)}]")
        label = "\n".join(line_parts)

        props: dict[str, Any] = {
            "Hostname": n.get("hostname", ""),
            "IP_Address": n.get("ip", ""),
            "MAC_Address": n.get("mac", ""),
            "Vendor": n.get("vendor", ""),
            "Model": n.get("model", ""),
            "Role": role,
            "Site": n.get("site", ""),
            "Attached_Switch": n.get("attached_hostname", ""),
            "Crawled": "Yes" if n.get("is_crawled", True) else "No",
            "STP_Root": "Yes" if is_root else "No",
        }
        _add_rect_shape(
            shapes_el=node_shapes,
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

    # Render L2 connectors into connector_shapes (placed behind 2D nodes in Z-order)
    pair_counts: dict[tuple[str, str], int] = {}
    for e in edges:
        src_nid = str(e.get("source", ""))
        dst_nid = str(e.get("target", ""))
        if not src_nid or not dst_nid or src_nid == dst_nid:
            continue
        if src_nid not in id_by_node or dst_nid not in id_by_node:
            continue

        canon_pair = (min(src_nid, dst_nid), max(src_nid, dst_nid))
        p_idx = pair_counts.get(canon_pair, 0)
        pair_counts[canon_pair] = p_idx + 1
        offset_y = 0.0 if p_idx == 0 else ((1 if p_idx % 2 == 1 else -1) * ((p_idx + 1) // 2) * 0.28)

        sev = str(e.get("trunk_severity") or "").upper()
        speed_lbl = str(e.get("speed_label") or e.get("speed") or "").strip()
        is_verified = bool(e.get("is_verified", e.get("confirmed", True)))
        is_blocked = bool(e.get("is_blocked", False))

        pp_objs = [po for po in (e.get("port_pair_objs") or []) if isinstance(po, dict)]
        if pp_objs:
            src_p = str(pp_objs[0].get("src_port") or "").strip()
            dst_p = str(pp_objs[0].get("dst_port") or "").strip()
            extra = f" (+{len(pp_objs) - 1})" if len(pp_objs) > 1 else ""
            all_ports_str = ", ".join(
                f"{po.get('src_port', '')}<->{po.get('dst_port', '')}".strip("<->") for po in pp_objs
            )
        else:
            src_p = str(e.get("source_port") or "").strip()
            dst_p = str(e.get("target_port") or "").strip()
            extra = ""
            all_ports_str = f"{src_p}<->{dst_p}".strip("<->")

        port_lbl = f"{src_p} <-> {dst_p}{extra}" if (src_p and dst_p) else (src_p or dst_p or "")
        lbl_parts = [p for p in (port_lbl, speed_lbl) if p]
        if is_blocked:
            lbl_parts.append("STP BLK")
        if sev in ("CRITICAL", "HIGH", "MEDIUM"):
            lbl_parts.append(f"TRUNK {sev}")
        edge_label = " | ".join(lbl_parts)

        if is_blocked:
            l_hex, l_wt, l_pat = "#DC2626", 1.75, 2
        elif sev in ("CRITICAL", "HIGH"):
            l_hex, l_wt, l_pat = "#DC2626", 2.0, 1 if is_verified else 2
        elif sev == "MEDIUM":
            l_hex, l_wt, l_pat = "#D97706", 1.75, 1 if is_verified else 2
        elif is_verified:
            l_hex, l_wt, l_pat = "#1D4ED8", 1.5, 1
        else:
            l_hex, l_wt, l_pat = "#64748B", 1.0, 2

        t_findings = [tf for tf in (e.get("trunk_findings") or []) if isinstance(tf, dict)]
        findings_str = "; ".join(
            f"{tf.get('rule_id', '')}: {tf.get('hint', '')}".strip(": ") for tf in t_findings if tf
        )
        edge_props: dict[str, Any] = {
            "Ports": all_ports_str or port_lbl,
            "Speed": speed_lbl,
            "Transport": e.get("transport_type", ""),
            "Confidence": e.get("confidence_tier") or ("verified" if is_verified else "inferred"),
            "STP_Blocked": "Yes" if is_blocked else "",
            "Trunk_Severity": sev,
            "Trunk_Findings": findings_str,
        }

        _add_connector_shape(
            shapes_el=connector_shapes,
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
            txt_offset_y=offset_y,
            properties=edge_props,
        )
        next_id += 1

    # Z-Order: connectors first (background), opaque 2D header & device rectangles on top
    for c_sh in list(connector_shapes):
        shapes_el.append(c_sh)
    for n_sh in list(node_shapes):
        shapes_el.append(n_sh)

    return _xml_bytes(root), page_w, page_h


def _format_l3_link_segment(lk: dict[str, Any]) -> str:
    cidr = _safe_text(lk.get("transit_cidr") or "", 40)
    raw_mech = lk.get("routing_mechanism") or lk.get("protocols") or ""
    if isinstance(raw_mech, list):
        proto_str = "/".join(_safe_text(p, 20).upper() for p in raw_mech if p)
    else:
        proto_str = _safe_text(raw_mech, 32).upper()
    parts = [p for p in (cidr, proto_str) if p]
    if lk.get("mask_mismatch"):
        detail = _safe_text(lk.get("mask_mismatch_detail") or "", 20)
        parts.append(f"MASK MISMATCH {detail}".strip())
    return " | ".join(parts)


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
        sub_vrf = str(sub.get("vrf") or "default").strip() or "default"
        sid = f"subnet::{idx}::{sub_vrf}::{sub.get('cidr', '')}"
        s_item = {
            "id": sid,
            "layer": subnet_layer,
            "cidr": sub.get("cidr", ""),
            "vrf": sub_vrf,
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

    node_shapes = ET.Element("_NodeShapes")
    connector_shapes = ET.Element("_ConnectorShapes")

    next_id = 1
    subtitle = (
        f"Routed Nodes: {len(l3_nodes)}  |  L3 Links: {len(l3_links)}  |  "
        f"Subnets: {len(l3_subnets)}  |  VRFs: {len(l3_graph.get('vrfs') or [])}  |  "
        f"Generated: {meta.get('generated_at', '')}"
    )
    _add_page_header(node_shapes, next_id, page_w, page_h, "Net-Docu-Crawler — L3 Logical & VLAN Topology", subtitle)
    next_id += 1

    id_by_l3_node: dict[str, int] = {}
    id_by_dev_vrf: dict[tuple[str, str], int] = {}
    coord_by_dev_vrf: dict[tuple[str, str], tuple[float, float]] = {}
    id_by_device_id: dict[str, int] = {}

    for n in l3_nodes:
        nid = str(n["id"])
        x, y = coords[nid]
        role = str(n.get("role") or "router")
        fill, border, text_c = _role_style(role, has_conflict=bool(n.get("has_conflict")))
        hostname = _safe_text(n.get("hostname") or nid, 36)
        raw_vrf = str(n.get("vrf") or "default").strip() or "default"
        vrf = _safe_text(raw_vrf, 36) or "default"
        ip_str = _safe_text(n.get("ip") or "", 24)
        parts = [hostname]
        if ip_str:
            parts.append(ip_str)
        if vrf and vrf != "default":
            parts.append(f"VRF: {vrf}")
        if n.get("has_conflict"):
            parts.append("[CIDR CONFLICT]")

        _add_rect_shape(
            shapes_el=node_shapes,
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
        id_by_dev_vrf[(dev_id, raw_vrf)] = next_id
        coord_by_dev_vrf[(dev_id, raw_vrf)] = (x, y)
        if raw_vrf == "default" or dev_id not in id_by_device_id:
            id_by_device_id[dev_id] = next_id
        next_id += 1

    # Allocate 2D Subnet / VLAN blocks before connectors so all ToSheet IDs are pre-bound
    subnet_shape_ids: dict[str, int] = {}
    for s_item in subnet_items:
        sid = str(s_item["id"])
        x, y = coords[sid]
        cidr = _safe_text(s_item["cidr"], 28)
        vid = _safe_text(s_item.get("vlan_id") or "", 16)
        vname = _safe_text(s_item.get("vlan_name") or "", 28)
        sub_vrf_raw = str(s_item.get("vrf") or "default").strip() or "default"
        sub_vrf = _safe_text(sub_vrf_raw, 28) or "default"
        vlan_hdr = f"VLAN {vid}" + (f" ({vname})" if vname else "") if vid else (vname or "Routed Subnet")
        lbl_lines = [vlan_hdr, cidr]
        if sub_vrf != "default":
            lbl_lines.append(f"VRF: {sub_vrf}")
        fill, border, text_c = _role_style("subnet")
        _add_rect_shape(
            shapes_el=node_shapes,
            shape_id=next_id,
            name=f"Subnet_{next_id}",
            pin_x=x,
            pin_y=y,
            width=_BOX_W,
            height=_BOX_H * 0.85,
            label="\n".join(lbl_lines),
            fill_hex=fill,
            line_hex=border,
            text_hex=text_c,
            font_pt=8.0,
            properties={
                "CIDR": cidr,
                "VRF": sub_vrf,
                "VLAN_ID": vid,
                "VLAN_Name": vname,
                "Gateways": ", ".join(
                    f"{d.get('hostname', '')}:{d.get('ip', '')}" for d in s_item["devices"][:5] if isinstance(d, dict)
                ),
            },
        )
        subnet_shape_ids[sid] = next_id
        next_id += 1

    # Coalesce parallel L3 routed links between the same undirected (src_nid, dst_nid) pair
    grouped_l3_links: dict[tuple[str, str], list[dict[str, Any]]] = {}
    pair_orientation: dict[tuple[str, str], tuple[str, str]] = {}
    for lk in l3_links:
        src_nid = str(lk.get("source", ""))
        dst_nid = str(lk.get("target", ""))
        if not src_nid or not dst_nid or src_nid == dst_nid:
            continue
        if src_nid not in id_by_l3_node or dst_nid not in id_by_l3_node:
            continue
        canon_pair = (min(src_nid, dst_nid), max(src_nid, dst_nid))
        pair_orientation.setdefault(canon_pair, (src_nid, dst_nid))
        grouped_l3_links.setdefault(canon_pair, []).append(lk)

    for canon_pair, grp in grouped_l3_links.items():
        src_nid, dst_nid = pair_orientation[canon_pair]
        seg_labels: list[str] = []
        seen_segs: set[str] = set()
        cidrs_all: list[str] = []
        mechs_all: list[str] = []
        for lk in grp:
            seg = _format_l3_link_segment(lk)
            if seg and seg not in seen_segs:
                seen_segs.add(seg)
                seg_labels.append(seg)
            tc = str(lk.get("transit_cidr") or "").strip()
            if tc and tc not in cidrs_all:
                cidrs_all.append(tc)
            rm = lk.get("routing_mechanism") or lk.get("protocols") or ""
            rm_s = "/".join(str(x) for x in rm) if isinstance(rm, list) else str(rm).strip()
            if rm_s and rm_s not in mechs_all:
                mechs_all.append(rm_s)

        if len(seg_labels) > 3:
            display_lines = seg_labels[:3] + [f"(+{len(seg_labels) - 3} more)"]
        else:
            display_lines = seg_labels
        label = "\n".join(display_lines)

        is_conflict = any(bool(lk.get("mask_mismatch") or lk.get("has_conflict")) for lk in grp)
        is_vrf_leak = any(bool(lk.get("is_vrf_leak")) for lk in grp)
        _add_connector_shape(
            shapes_el=connector_shapes,
            connects_el=connects_el,
            shape_id=next_id,
            name=f"L3Link_{next_id}",
            src_id=id_by_l3_node[src_nid],
            dst_id=id_by_l3_node[dst_nid],
            src_xy=coords[src_nid],
            dst_xy=coords[dst_nid],
            label=label,
            line_hex="#DC2626" if is_conflict else ("#7C3AED" if is_vrf_leak else "#0F766E"),
            line_weight_pt=1.85 if is_conflict else 1.35,
            line_pattern=2 if is_vrf_leak else 1,
            properties={
                "Transit_CIDRs": ", ".join(cidrs_all),
                "Routing_Mechanism": ", ".join(mechs_all),
                "Link_Count": str(len(grp)),
                "Conflict": "Yes" if is_conflict else "",
            },
        )
        next_id += 1

    # Glue Subnet / VLAN blocks to their VRF-matching gateway shapes
    for s_item in subnet_items:
        sid = str(s_item["id"])
        sub_shape_id = subnet_shape_ids[sid]
        x, y = coords[sid]
        s_vrf = str(s_item.get("vrf") or "default").strip() or "default"

        connected_dev_shapes: set[int] = set()
        for dev_ref in s_item["devices"]:
            if not isinstance(dev_ref, dict):
                continue
            d_id = str(dev_ref.get("id", ""))
            if not d_id:
                continue
            d_vrf = str(dev_ref.get("vrf") or s_vrf or "default").strip() or "default"
            vrf_nid = d_id if d_vrf == "default" else f"{d_id}::vrf:{d_vrf}"
            target_shape_id = (
                id_by_dev_vrf.get((d_id, d_vrf))
                or id_by_l3_node.get(vrf_nid)
                or (id_by_l3_node.get(d_id) if d_vrf == "default" else None)
                or (id_by_device_id.get(d_id) if d_vrf == "default" else None)
            )
            target_coord = (
                coord_by_dev_vrf.get((d_id, d_vrf))
                or coords.get(vrf_nid)
                or (coords.get(d_id) if d_vrf == "default" else None)
            )
            if target_shape_id is None or target_shape_id == sub_shape_id:
                continue
            if target_coord is None and d_vrf == "default":
                for n in l3_nodes:
                    if str(n.get("device_id") or n["id"]) == d_id and str(n.get("vrf") or "default") == "default":
                        target_coord = coords.get(str(n["id"]))
                        if target_coord is not None:
                            break
            if target_coord is None or target_shape_id in connected_dev_shapes:
                continue
            connected_dev_shapes.add(target_shape_id)
            gw_lbl = _safe_text(dev_ref.get("ip") or dev_ref.get("interface") or "", 24)
            _add_connector_shape(
                shapes_el=connector_shapes,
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
                properties={
                    "Gateway_Host": dev_ref.get("hostname", ""),
                    "Interface": dev_ref.get("interface", ""),
                    "Gateway_IP": dev_ref.get("ip", ""),
                    "VRF": d_vrf,
                },
            )
            next_id += 1

    # Z-Order: connectors first (background), opaque 2D header, L3 nodes & subnet blocks on top
    for c_sh in list(connector_shapes):
        shapes_el.append(c_sh)
    for n_sh in list(node_shapes):
        shapes_el.append(n_sh)

    return _xml_bytes(root), page_w, page_h


def _write_deterministic_zip_entry(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    """Write a deterministic OPC archive entry with fixed timestamp and 0644 POSIX permissions."""
    zinfo = zipfile.ZipInfo(filename=arcname, date_time=_FIXED_ZIP_TIMESTAMP)
    zinfo.compress_type = zipfile.ZIP_DEFLATED
    zinfo.external_attr = 0o644 << 16
    zf.writestr(zinfo, data)


def export_graph_model_to_vsdx(graph_model: dict[str, Any], output_path: str) -> str:
    """Write a native multi-page Microsoft Visio ``.vsdx`` workbook to ``output_path``."""
    page1_bytes, p1_w, p1_h = _build_l2_page_xml(graph_model)
    page2_bytes, p2_w, p2_h = _build_l3_page_xml(graph_model)
    meta = graph_model.get("metadata") or {}

    pages_meta = [
        (0, "L2 Physical Topology", p1_w, p1_h),
        (1, "L3 Logical Topology", p2_w, p2_h),
    ]

    out_dir = os.path.dirname(os.path.abspath(output_path))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    parts: list[tuple[str, bytes]] = [
        ("[Content_Types].xml", _build_content_types(len(pages_meta))),
        ("_rels/.rels", _build_root_rels()),
        ("docProps/core.xml", _build_core_props("Net-Docu-Crawler Network Topology", meta.get("generated_at"))),
        ("docProps/app.xml", _build_app_props()),
        ("visio/document.xml", _build_document_xml()),
        ("visio/_rels/document.xml.rels", _build_document_rels()),
        ("visio/pages/pages.xml", _build_pages_xml(pages_meta)),
        ("visio/pages/_rels/pages.xml.rels", _build_pages_rels(len(pages_meta))),
        ("visio/pages/page1.xml", page1_bytes),
        ("visio/pages/page2.xml", page2_bytes),
    ]

    with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, payload in parts:
            _write_deterministic_zip_entry(zf, arcname, payload)

    return output_path
