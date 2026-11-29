# Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Zero-dependency NetBox 4.x REST API importer & verifier.

Idempotently pushes Net-Docu-Crawler's ``06_exports/netbox/`` CSV bundle
(``devices.csv``, ``interfaces.csv``, ``ip_addresses.csv``, ``prefixes.csv``,
``vlans.csv``, ``cables.csv``) to a live [NetBox](https://netboxlabs.com/)
instance via the official [NetBox REST API](https://netboxlabs.com/docs/netbox/integrations/rest-api/),
using only the Python standard library (``urllib.request``).

Never embeds credentials or default hosts: provide ``--netbox-url`` /
``NETBOX_URL`` and ``--netbox-token`` / ``NETBOX_TOKEN``.
"""

from __future__ import annotations

import csv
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


class NetBoxClient:
    """Minimal stdlib-only NetBox 4.x REST API client."""

    def __init__(self, base_url: str, token: str, verify_tls: bool = True, timeout: int = 15):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.headers = {
            "Authorization": f"Token {token.strip()}",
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

    def request(self, method: str, path: str, payload: dict | None = None, params: dict | None = None) -> Any:
        url = f"{self.base_url}{path}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, headers=self.headers, method=method)
        try:
            with urllib.request.urlopen(req, context=self._ssl_ctx, timeout=self.timeout) as resp:
                body = resp.read().decode("utf-8")
                return json.loads(body) if body else {}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"{method} {path} -> HTTP {exc.code}: {err_body[:300]}") from exc

    def get_or_create(self, path: str, lookup: dict, create_payload: dict) -> tuple[dict, bool]:
        res = self.request("GET", path, params=lookup)
        results = res.get("results") or []
        if results:
            return results[0], False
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
    if not netbox_url or not netbox_token:
        raise ValueError("Both netbox_url (NETBOX_URL) and netbox_token (NETBOX_TOKEN) are required.")

    nb = client or NetBoxClient(netbox_url, netbox_token, verify_tls=verify_tls)
    status = nb.request("GET", "/api/status/")

    devices_rows = _read_csv(csv_dir, "devices.csv")
    intfs_rows = _read_csv(csv_dir, "interfaces.csv")
    ips_rows = _read_csv(csv_dir, "ip_addresses.csv")
    pfxs_rows = _read_csv(csv_dir, "prefixes.csv")
    vlans_rows = _read_csv(csv_dir, "vlans.csv")
    cables_rows = _read_csv(csv_dir, "cables.csv")

    errors: list[str] = []
    site_ids: dict[str, int] = {}
    role_ids: dict[str, int] = {}
    mfg_ids: dict[str, int] = {}
    dtype_ids: dict[tuple[int, str], int] = {}

    for row in devices_rows:
        s_name = row.get("site") or "Default"
        if s_name not in site_ids:
            obj, _ = nb.get_or_create(
                "/api/dcim/sites/", {"slug": _slug(s_name)}, {"name": s_name, "slug": _slug(s_name)}
            )
            site_ids[s_name] = obj["id"]

        r_name = row.get("role") or row.get("device_role") or "network-device"
        if r_name not in role_ids:
            obj, _ = nb.get_or_create(
                "/api/dcim/device-roles/",
                {"slug": _slug(r_name)},
                {"name": r_name.title(), "slug": _slug(r_name), "color": "2563eb"},
            )
            role_ids[r_name] = obj["id"]

        m_name = row.get("manufacturer") or "Generic"
        if m_name not in mfg_ids:
            obj, _ = nb.get_or_create(
                "/api/dcim/manufacturers/",
                {"slug": _slug(m_name)},
                {"name": m_name, "slug": _slug(m_name)},
            )
            mfg_ids[m_name] = obj["id"]

        mid = mfg_ids[m_name]
        model = (row.get("device_type") or "Unknown")[:100]
        if (mid, model) not in dtype_ids:
            obj, _ = nb.get_or_create(
                "/api/dcim/device-types/",
                {"manufacturer_id": mid, "slug": _slug(model)},
                {"manufacturer": mid, "model": model, "slug": _slug(model)},
            )
            dtype_ids[(mid, model)] = obj["id"]

    vlan_created = 0
    for row in vlans_rows:
        s_name = row.get("site") or "Default"
        sid = site_ids.get(s_name)
        if sid is None:
            obj, _ = nb.get_or_create(
                "/api/dcim/sites/", {"slug": _slug(s_name)}, {"name": s_name, "slug": _slug(s_name)}
            )
            sid = site_ids[s_name] = obj["id"]
        vid = int(row["vid"])
        try:
            _, created = nb.get_or_create(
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
            vlan_created += int(created)
        except Exception as exc:
            errors.append(f"VLAN {vid}: {exc}")

    pfx_created = 0
    for row in pfxs_rows:
        pfx = row["prefix"]
        try:
            _, created = nb.get_or_create(
                "/api/ipam/prefixes/",
                {"prefix": pfx},
                {"prefix": pfx, "status": "active", "description": row.get("description", "")[:200]},
            )
            pfx_created += int(created)
        except Exception as exc:
            errors.append(f"Prefix {pfx}: {exc}")

    dev_ids: dict[str, int] = {}
    dev_created = 0
    for row in devices_rows:
        name = row["name"]
        mid = mfg_ids[row.get("manufacturer") or "Generic"]
        model = (row.get("device_type") or "Unknown")[:100]
        r_name = row.get("role") or row.get("device_role") or "network-device"
        try:
            obj, created = nb.get_or_create(
                "/api/dcim/devices/",
                {"name": name},
                {
                    "name": name,
                    "role": role_ids[r_name],
                    "device_type": dtype_ids[(mid, model)],
                    "site": site_ids[row.get("site") or "Default"],
                    "status": "active",
                    "serial": row.get("serial", "")[:50],
                    "comments": row.get("comments", ""),
                },
            )
            dev_ids[name] = obj["id"]
            dev_created += int(created)
        except Exception as exc:
            errors.append(f"Device {name}: {exc}")

    intf_ids: dict[tuple[str, str], int] = {}
    intf_created = 0
    for row in intfs_rows:
        dname = row["device"]
        iname = row["name"]
        did = dev_ids.get(dname)
        if not did:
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
            intf_created += int(created)
        except Exception as exc:
            errors.append(f"Interface {dname}:{iname}: {exc}")

    ip_created = 0
    for row in ips_rows:
        addr = row["address"]
        iid = intf_ids.get((row.get("device", ""), row.get("interface", "")))
        payload: dict[str, Any] = {
            "address": addr,
            "status": "active",
            "description": row.get("description", "")[:200],
        }
        if iid:
            payload["assigned_object_type"] = "dcim.interface"
            payload["assigned_object_id"] = iid
        try:
            _, created = nb.get_or_create("/api/ipam/ip-addresses/", {"address": addr}, payload)
            ip_created += int(created)
        except Exception as exc:
            errors.append(f"IP {addr}: {exc}")

    cable_created = 0
    for row in cables_rows:
        for dev_k, intf_k in ((row["side_a_device"], row["side_a_name"]), (row["side_b_device"], row["side_b_name"])):
            if (dev_k, intf_k) not in intf_ids and dev_k in dev_ids:
                obj, _ = nb.get_or_create(
                    "/api/dcim/interfaces/",
                    {"device_id": dev_ids[dev_k], "name": intf_k},
                    {"device": dev_ids[dev_k], "name": intf_k[:64], "type": "other", "enabled": True},
                )
                intf_ids[(dev_k, intf_k)] = obj["id"]
        a_id = intf_ids.get((row["side_a_device"], row["side_a_name"]))
        b_id = intf_ids.get((row["side_b_device"], row["side_b_name"]))
        if not (a_id and b_id):
            errors.append(f"Cable missing endpoint: {row}")
            continue
        a_obj = nb.request("GET", f"/api/dcim/interfaces/{a_id}/")
        if a_obj.get("cable"):
            continue
        try:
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
            errors.append(
                f"Cable {row['side_a_device']}:{row['side_a_name']} <-> {row['side_b_device']}:{row['side_b_name']}: {exc}"
            )

    return {
        "netbox_version": status.get("netbox-version", "unknown"),
        "created": {
            "devices": dev_created,
            "interfaces": intf_created,
            "ip_addresses": ip_created,
            "prefixes": pfx_created,
            "vlans": vlan_created,
            "cables": cable_created,
        },
        "csv_counts": {
            "devices": len(devices_rows),
            "interfaces": len(intfs_rows),
            "ip_addresses": len(ips_rows),
            "prefixes": len(pfxs_rows),
            "vlans": len(vlans_rows),
            "cables": len(cables_rows),
        },
        "errors": errors,
    }
