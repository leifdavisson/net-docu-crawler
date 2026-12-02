# Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Zero-dependency NetBox 4.x REST API importer & verifier.

Idempotently pushes Net-Docu-Crawler's ``06_exports/netbox/`` CSV bundle
(``devices.csv``, ``interfaces.csv``, ``mac_addresses.csv``, ``ip_addresses.csv``,
``prefixes.csv``, ``vlans.csv``, ``cables.csv``) to a live [NetBox](https://netboxlabs.com/)
instance via the official [NetBox REST API](https://netboxlabs.com/docs/netbox/integrations/rest-api/),
using only the Python standard library (``urllib.request``).

Supports both NetBox 4.2+ schemas (polymorphic prefix ``scope_type``/``scope_id``,
``/api/dcim/mac-addresses/`` + ``primary_mac_address``) and NetBox 4.5+ v2
``Bearer nbt_...`` tokens while maintaining backward compatibility with NetBox 4.0–4.1.

Never embeds credentials or default hosts: provide ``--netbox-url`` /
``NETBOX_URL`` and ``--netbox-token`` / ``NETBOX_TOKEN``.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import os
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


def _slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (text or "default").lower()).strip("-")
    return (s or "default")[:50]


def _is_netbox_42_plus(version_str: Any) -> bool:
    """Return True unless ``version_str`` explicitly parses as ``< 4.2``."""
    raw = str(version_str or "").strip().lstrip("vV")
    m = re.match(r"^(\d+)\.(\d+)", raw)
    if not m:
        return True
    return (int(m.group(1)), int(m.group(2))) >= (4, 2)


def _extract_obj_id(val: Any) -> int | None:
    """Extract integer object ID from an int or nested NetBox object dict."""
    if isinstance(val, int):
        return val
    if isinstance(val, dict) and isinstance(val.get("id"), int):
        return val["id"]
    return None


def _extract_device_mgmt_ip(row: dict[str, str]) -> str:
    """Extract canonical management IP for a device CSV row if available."""
    comments = row.get("comments") or ""
    m = re.search(r"Mgmt IP:\s*([^\s|]+)", comments)
    cand = m.group(1) if m else (row.get("primary_ip4") or row.get("primary_ip") or row.get("ip") or "")
    cand = cand.split("/", 1)[0].split("%", 1)[0].strip()
    if cand:
        return cand
    name = (row.get("name") or "").strip()
    try:
        ipaddress.ip_address(name)
        return name
    except ValueError:
        return ""


def _same_ip(ip_a: str, ip_b: str) -> bool:
    """Compare two IP literals (IPv4 or IPv6) safely by parsed address value."""
    if not ip_a or not ip_b:
        return False
    try:
        return ipaddress.ip_address(ip_a.split("%", 1)[0]) == ipaddress.ip_address(ip_b.split("%", 1)[0])
    except ValueError:
        return ip_a.lower() == ip_b.lower()


class NetBoxClient:
    """Minimal stdlib-only NetBox 4.x REST API client."""

    def __init__(self, base_url: str, token: str, verify_tls: bool = True, timeout: int = 15):
        cleaned_url = re.sub(r"/api/?$", "", (base_url or "").strip().rstrip("/"))
        parsed = urllib.parse.urlparse(cleaned_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"Invalid NetBox URL {base_url!r}: scheme must be http or https.")
        self.base_url = cleaned_url
        self.timeout = timeout

        tok = (token or "").strip()
        if not tok:
            raise ValueError("NetBox API token must not be empty.")
        if tok.lower().startswith("bearer "):
            secret = tok[7:].strip()
            auth_header = f"Bearer {secret}"
        elif tok.lower().startswith("token "):
            secret = tok[6:].strip()
            auth_header = f"Token {secret}"
        elif tok.startswith("nbt_"):
            secret = tok
            auth_header = f"Bearer {tok}"
        else:
            secret = tok
            auth_header = f"Token {tok}"
        if not secret:
            raise ValueError("NetBox API token must not be empty.")

        self._secret = secret
        self.headers = {
            "Authorization": auth_header,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if verify_tls:
            self._ssl_ctx: ssl.SSLContext | None = ssl.create_default_context()
        else:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self._ssl_ctx = ctx

    def _redact(self, text: str) -> str:
        """Scrub bearer/token secrets from error messages before raising."""
        if not text:
            return ""
        out = text
        if self._secret:
            out = out.replace(self._secret, "<REDACTED>")
        out = re.sub(r"(?i)\b(Bearer|Token)\s+\S+", r"\1 <REDACTED>", out)
        return out

    def request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> Any:
        url = f"{self.base_url}{path}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, headers=self.headers, method=method)
        try:
            with urllib.request.urlopen(req, context=self._ssl_ctx, timeout=self.timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                return json.loads(body) if body.strip() else {}
        except urllib.error.HTTPError as exc:
            err_body = self._redact(exc.read().decode("utf-8", errors="replace"))
            raise RuntimeError(f"{method} {path} -> HTTP {exc.code}: {err_body[:300]}") from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            reason = self._redact(str(getattr(exc, "reason", exc)))
            raise RuntimeError(f"{method} {path} -> connection error: {reason[:300]}") from exc
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"{method} {path} -> invalid JSON response: {self._redact(exc.msg)[:200]}") from exc

    def get_or_create(
        self,
        path: str,
        lookup: dict[str, Any],
        create_payload: dict[str, Any],
        fallback_lookup: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], bool]:
        query = {"limit": 1, **lookup}
        res = self.request("GET", path, params=query)
        results = res.get("results") or []
        if results:
            return results[0], False
        if fallback_lookup:
            fb_query = {"limit": 1, **fallback_lookup}
            fb_res = self.request("GET", path, params=fb_query)
            fb_results = fb_res.get("results") or []
            if fb_results:
                return fb_results[0], False
        created = self.request("POST", path, payload=create_payload)
        return created, True


def _read_csv(csv_dir: str, filename: str) -> list[dict[str, str]]:
    path = os.path.join(csv_dir, filename)
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def push_netbox_csv_bundle(
    csv_dir: str,
    netbox_url: str,
    netbox_token: str,
    verify_tls: bool = True,
    client: NetBoxClient | None = None,
) -> dict[str, Any]:
    """Push a ``06_exports/netbox/`` CSV bundle to NetBox 4.x and return parity stats."""
    if not (netbox_url and netbox_url.strip()) or not (netbox_token and netbox_token.strip()):
        raise ValueError("Both netbox_url (NETBOX_URL) and netbox_token (NETBOX_TOKEN) are required.")

    nb = client or NetBoxClient(netbox_url, netbox_token, verify_tls=verify_tls)
    status = nb.request("GET", "/api/status/")
    nb_version = str(status.get("netbox-version") or "unknown")
    is_nb42 = _is_netbox_42_plus(nb_version)

    devices_rows = _read_csv(csv_dir, "devices.csv")
    intfs_rows = _read_csv(csv_dir, "interfaces.csv")
    macs_rows = _read_csv(csv_dir, "mac_addresses.csv")
    ips_rows = _read_csv(csv_dir, "ip_addresses.csv")
    pfxs_rows = _read_csv(csv_dir, "prefixes.csv")
    vlans_rows = _read_csv(csv_dir, "vlans.csv")
    cables_rows = _read_csv(csv_dir, "cables.csv")

    errors: list[str] = []
    site_ids: dict[str, int] = {}
    role_ids: dict[str, int] = {}
    mfg_ids: dict[str, int] = {}
    dtype_ids: dict[tuple[int, str], int] = {}

    def _ensure_site(raw_site: str) -> int | None:
        s_name = (raw_site or "Default").strip() or "Default"
        if s_name in site_ids:
            return site_ids[s_name]
        try:
            obj, _ = nb.get_or_create(
                "/api/dcim/sites/",
                {"slug": _slug(s_name)},
                {"name": s_name, "slug": _slug(s_name)},
                fallback_lookup={"name": s_name},
            )
            site_ids[s_name] = obj["id"]
            return obj["id"]
        except Exception as exc:
            errors.append(f"Site {s_name}: {exc}")
            return None

    for row in devices_rows:
        s_name = row.get("site") or "Default"
        _ensure_site(s_name)

        r_name = (row.get("role") or row.get("device_role") or "network-device").strip() or "network-device"
        if r_name not in role_ids:
            role_display = r_name.title() if r_name.islower() else r_name
            try:
                obj, _ = nb.get_or_create(
                    "/api/dcim/device-roles/",
                    {"slug": _slug(r_name)},
                    {"name": role_display, "slug": _slug(r_name), "color": "2563eb"},
                    fallback_lookup={"name": role_display},
                )
                role_ids[r_name] = obj["id"]
            except Exception as exc:
                errors.append(f"Device role {r_name}: {exc}")

        m_name = (row.get("manufacturer") or "Generic").strip() or "Generic"
        if m_name not in mfg_ids:
            try:
                obj, _ = nb.get_or_create(
                    "/api/dcim/manufacturers/",
                    {"slug": _slug(m_name)},
                    {"name": m_name, "slug": _slug(m_name)},
                    fallback_lookup={"name": m_name},
                )
                mfg_ids[m_name] = obj["id"]
            except Exception as exc:
                errors.append(f"Manufacturer {m_name}: {exc}")

        mid = mfg_ids.get(m_name)
        model = (row.get("device_type") or "Unknown").strip()[:100] or "Unknown"
        if mid is not None and (mid, model) not in dtype_ids:
            try:
                obj, _ = nb.get_or_create(
                    "/api/dcim/device-types/",
                    {"manufacturer_id": mid, "slug": _slug(model)},
                    {"manufacturer": mid, "model": model, "slug": _slug(model)},
                    fallback_lookup={"manufacturer_id": mid, "model": model},
                )
                dtype_ids[(mid, model)] = obj["id"]
            except Exception as exc:
                errors.append(f"Device type {m_name}/{model}: {exc}")

    vlan_ids: dict[tuple[int, int], int] = {}
    vlan_created = 0
    for row in vlans_rows:
        s_name = row.get("site") or "Default"
        sid = _ensure_site(s_name)
        if sid is None:
            continue
        try:
            vid = int(row["vid"])
            v_obj, created = nb.get_or_create(
                "/api/ipam/vlans/",
                {"vid": vid, "site_id": sid},
                {
                    "vid": vid,
                    "name": (row.get("name") or f"VLAN_{vid}")[:64],
                    "site": sid,
                    "status": "active",
                    "description": row.get("description", "")[:200],
                },
            )
            vlan_ids[(sid, vid)] = v_obj["id"]
            vlan_created += int(created)
        except Exception as exc:
            errors.append(f"VLAN {row.get('vid')}: {exc}")

    pfx_created = 0
    for row in pfxs_rows:
        pfx = (row.get("prefix") or "").strip()
        if not pfx:
            continue
        s_name = (row.get("scope_name") or row.get("site") or "").strip()
        sid = _ensure_site(s_name) if s_name else None
        pfx_payload: dict[str, Any] = {
            "prefix": pfx,
            "status": row.get("status") or "active",
            "description": row.get("description", "")[:200],
        }
        if sid is not None:
            if is_nb42:
                pfx_payload["scope_type"] = (row.get("scope_type") or "dcim.site").strip() or "dcim.site"
                pfx_payload["scope_id"] = sid
            else:
                pfx_payload["site"] = sid
            vid_raw = (row.get("vlan") or "").strip()
            if vid_raw.isdigit() and (sid, int(vid_raw)) in vlan_ids:
                pfx_payload["vlan"] = vlan_ids[(sid, int(vid_raw))]
        try:
            _, created = nb.get_or_create("/api/ipam/prefixes/", {"prefix": pfx}, pfx_payload)
            pfx_created += int(created)
        except Exception as exc:
            errors.append(f"Prefix {pfx}: {exc}")

    dev_ids: dict[str, int] = {}
    dev_objs: dict[str, dict[str, Any]] = {}
    dev_mgmt_ips: dict[str, str] = {}
    dev_created = 0
    for row in devices_rows:
        name = (row.get("name") or "").strip()
        if not name:
            continue
        s_name = (row.get("site") or "Default").strip() or "Default"
        m_name = (row.get("manufacturer") or "Generic").strip() or "Generic"
        model = (row.get("device_type") or "Unknown").strip()[:100] or "Unknown"
        r_name = (row.get("role") or row.get("device_role") or "network-device").strip() or "network-device"

        sid = site_ids.get(s_name)
        mid = mfg_ids.get(m_name)
        dtid = dtype_ids.get((mid, model)) if mid is not None else None
        rid = role_ids.get(r_name)
        if sid is None or dtid is None or rid is None:
            errors.append(f"Device {name}: skipped due to unresolved site/role/device_type prerequisites")
            continue

        dev_mgmt_ips[name] = _extract_device_mgmt_ip(row)
        try:
            obj, created = nb.get_or_create(
                "/api/dcim/devices/",
                {"name": name, "site_id": sid},
                {
                    "name": name,
                    "role": rid,
                    "device_type": dtid,
                    "site": sid,
                    "status": row.get("status") or "active",
                    "serial": row.get("serial", "")[:50],
                    "comments": row.get("comments", ""),
                },
            )
            dev_ids[name] = obj["id"]
            dev_objs[name] = obj
            dev_created += int(created)
        except Exception as exc:
            errors.append(f"Device {name}: {exc}")

    intf_ids: dict[tuple[str, str], int] = {}
    intf_objs: dict[tuple[str, str], dict[str, Any]] = {}
    intf_created = 0
    legacy_mac_rows: list[dict[str, str]] = []
    for row in intfs_rows:
        dname = (row.get("device") or "").strip()
        iname = (row.get("name") or "").strip()
        did = dev_ids.get(dname)
        if not (did and iname):
            continue
        try:
            obj, created = nb.get_or_create(
                "/api/dcim/interfaces/",
                {"device_id": did, "name": iname},
                {
                    "device": did,
                    "name": iname[:64],
                    "type": row.get("type") or "other",
                    "enabled": row.get("enabled", "true").lower() == "true",
                    "description": row.get("description", "")[:200],
                },
            )
            intf_ids[(dname, iname)] = obj["id"]
            intf_objs[(dname, iname)] = obj
            intf_created += int(created)
            legacy_mac = (row.get("mac_address") or "").strip()
            if legacy_mac and not macs_rows:
                legacy_mac_rows.append(
                    {
                        "mac_address": legacy_mac,
                        "assigned_object_type": "dcim.interface",
                        "device": dname,
                        "interface": iname,
                        "description": row.get("description", ""),
                    }
                )
        except Exception as exc:
            errors.append(f"Interface {dname}:{iname}: {exc}")

    mac_created = 0
    for row in macs_rows or legacy_mac_rows:
        mac = (row.get("mac_address") or "").strip()
        dname = (row.get("device") or "").strip()
        iname = (row.get("interface") or "").strip()
        iid = intf_ids.get((dname, iname))
        if not (mac and iid):
            continue
        try:
            if is_nb42:
                obj_type = (row.get("assigned_object_type") or "dcim.interface").strip() or "dcim.interface"
                mac_obj, created = nb.get_or_create(
                    "/api/dcim/mac-addresses/",
                    {"mac_address": mac, "assigned_object_id": iid},
                    {
                        "mac_address": mac,
                        "assigned_object_type": obj_type,
                        "assigned_object_id": iid,
                        "description": row.get("description", "")[:200],
                    },
                    fallback_lookup={"mac_address": mac},
                )
                mac_created += int(created)
                if not created and not mac_obj.get("assigned_object_id"):
                    patched_mac = nb.request(
                        "PATCH",
                        f"/api/dcim/mac-addresses/{mac_obj['id']}/",
                        payload={"assigned_object_type": obj_type, "assigned_object_id": iid},
                    )
                    if isinstance(patched_mac, dict) and patched_mac.get("id"):
                        mac_obj = patched_mac
                cur_pmac_id = _extract_obj_id((intf_objs.get((dname, iname)) or {}).get("primary_mac_address"))
                if cur_pmac_id != mac_obj["id"]:
                    patched_intf = nb.request(
                        "PATCH",
                        f"/api/dcim/interfaces/{iid}/",
                        payload={"primary_mac_address": mac_obj["id"]},
                    )
                    if isinstance(patched_intf, dict):
                        intf_objs[(dname, iname)] = patched_intf
            else:
                cur_mac = str((intf_objs.get((dname, iname)) or {}).get("mac_address") or "").strip()
                if cur_mac.lower() != mac.lower():
                    patched_intf = nb.request(
                        "PATCH",
                        f"/api/dcim/interfaces/{iid}/",
                        payload={"mac_address": mac},
                    )
                    if isinstance(patched_intf, dict):
                        intf_objs[(dname, iname)] = patched_intf
                    mac_created += 1
        except Exception as exc:
            errors.append(f"MAC {dname}:{iname} ({mac}): {exc}")

    ip_created = 0
    for row in ips_rows:
        addr = (row.get("address") or "").strip()
        if not addr:
            continue
        dname = (row.get("device") or "").strip()
        iname = (row.get("interface") or "").strip()
        did = dev_ids.get(dname)
        iid = intf_ids.get((dname, iname))
        payload: dict[str, Any] = {
            "address": addr,
            "status": row.get("status") or "active",
            "description": row.get("description", "")[:200],
        }
        if iid:
            payload["assigned_object_type"] = "dcim.interface"
            payload["assigned_object_id"] = iid
        try:
            ip_obj, created = nb.get_or_create("/api/ipam/ip-addresses/", {"address": addr}, payload)
            ip_created += int(created)

            assigned_id = _extract_obj_id(ip_obj.get("assigned_object_id"))
            if not created and iid and not assigned_id:
                patched_ip = nb.request(
                    "PATCH",
                    f"/api/ipam/ip-addresses/{ip_obj['id']}/",
                    payload={"assigned_object_type": "dcim.interface", "assigned_object_id": iid},
                )
                if isinstance(patched_ip, dict) and patched_ip.get("id"):
                    ip_obj = patched_ip
                assigned_id = iid

            bare_ip = addr.split("/", 1)[0].strip()
            if did and iid and (created or assigned_id == iid) and _same_ip(bare_ip, dev_mgmt_ips.get(dname, "")):
                prim_field = "primary_ip6" if ":" in bare_ip else "primary_ip4"
                cur_prim_id = _extract_obj_id((dev_objs.get(dname) or {}).get(prim_field))
                if cur_prim_id != ip_obj["id"]:
                    patched_dev = nb.request(
                        "PATCH",
                        f"/api/dcim/devices/{did}/",
                        payload={prim_field: ip_obj["id"]},
                    )
                    if isinstance(patched_dev, dict):
                        dev_objs[dname] = patched_dev
        except Exception as exc:
            errors.append(f"IP {addr}: {exc}")

    cable_created = 0
    for row in cables_rows:
        side_a_dev = (row.get("side_a_device") or "").strip()
        side_a_name = (row.get("side_a_name") or "").strip()
        side_b_dev = (row.get("side_b_device") or "").strip()
        side_b_name = (row.get("side_b_name") or "").strip()
        cable_desc = f"{side_a_dev}:{side_a_name} <-> {side_b_dev}:{side_b_name}"
        try:
            for dev_k, intf_k in ((side_a_dev, side_a_name), (side_b_dev, side_b_name)):
                if (dev_k, intf_k) not in intf_ids and dev_k in dev_ids and intf_k:
                    obj, _ = nb.get_or_create(
                        "/api/dcim/interfaces/",
                        {"device_id": dev_ids[dev_k], "name": intf_k},
                        {"device": dev_ids[dev_k], "name": intf_k[:64], "type": "other", "enabled": True},
                    )
                    intf_ids[(dev_k, intf_k)] = obj["id"]
                    intf_objs[(dev_k, intf_k)] = obj
            a_id = intf_ids.get((side_a_dev, side_a_name))
            b_id = intf_ids.get((side_b_dev, side_b_name))
            if not (a_id and b_id):
                errors.append(f"Cable missing endpoint: {cable_desc}")
                continue
            a_obj = nb.request("GET", f"/api/dcim/interfaces/{a_id}/")
            if a_obj.get("cable"):
                continue
            b_obj = nb.request("GET", f"/api/dcim/interfaces/{b_id}/")
            if b_obj.get("cable"):
                continue
            nb.request(
                "POST",
                "/api/dcim/cables/",
                payload={
                    "a_terminations": [{"object_type": "dcim.interface", "object_id": a_id}],
                    "b_terminations": [{"object_type": "dcim.interface", "object_id": b_id}],
                    "status": "connected",
                    "label": row.get("label", "")[:100],
                },
            )
            cable_created += 1
        except Exception as exc:
            errors.append(f"Cable {cable_desc}: {exc}")

    return {
        "netbox_version": nb_version,
        "created": {
            "devices": dev_created,
            "interfaces": intf_created,
            "mac_addresses": mac_created,
            "ip_addresses": ip_created,
            "prefixes": pfx_created,
            "vlans": vlan_created,
            "cables": cable_created,
        },
        "csv_counts": {
            "devices": len(devices_rows),
            "interfaces": len(intfs_rows),
            "mac_addresses": len(macs_rows),
            "ip_addresses": len(ips_rows),
            "prefixes": len(pfxs_rows),
            "vlans": len(vlans_rows),
            "cables": len(cables_rows),
        },
        "errors": errors,
    }
