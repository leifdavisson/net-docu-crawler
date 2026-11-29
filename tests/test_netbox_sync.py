# Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Unit tests for the built-in NetBox 4.x REST API importer (`netbox_sync.py`)."""

from __future__ import annotations

from typing import Any

import pytest

from net_docu_crawler.crawler import _build_arg_parser
from net_docu_crawler.netbox_sync import NetBoxClient, push_netbox_csv_bundle
from net_docu_crawler.peer_exporters import export_netbox_csv_bundle


class _FakeNetBoxClient(NetBoxClient):
    """In-memory NetBox 4.x REST API stub for offline unit tests."""

    def __init__(self) -> None:
        super().__init__("https://netbox.example.com", "testtoken111111", verify_tls=True)
        self._store: dict[str, list[dict[str, Any]]] = {}
        self._next_id = 1

    def request(self, method: str, path: str, payload: dict | None = None, params: dict | None = None) -> Any:
        if method == "GET" and path == "/api/status/":
            return {"netbox-version": "4.6.2"}
        if method == "GET" and path.startswith("/api/dcim/interfaces/") and path.count("/") == 5:
            iid = int(path.rstrip("/").split("/")[-1])
            for obj in self._store.get("/api/dcim/interfaces/", []):
                if obj["id"] == iid:
                    return obj
            return {}
        if method == "GET":
            items = self._store.get(path, [])
            if params:
                matched = []
                for obj in items:
                    ok = True
                    for k, v in params.items():
                        target_k = k[:-3] if k.endswith("_id") else k
                        if str(obj.get(target_k, "")) != str(v):
                            ok = False
                            break
                    if ok:
                        matched.append(obj)
                return {"count": len(matched), "results": matched}
            return {"count": len(items), "results": list(items)}
        if method == "POST":
            rec = dict(payload or {})
            rec["id"] = self._next_id
            self._next_id += 1
            self._store.setdefault(path, []).append(rec)
            if path == "/api/dcim/cables/":
                for term in (rec.get("a_terminations") or []) + (rec.get("b_terminations") or []):
                    for intf in self._store.get("/api/dcim/interfaces/", []):
                        if intf["id"] == term["object_id"]:
                            intf["cable"] = {"id": rec["id"]}
            return rec
        raise AssertionError(f"Unexpected request: {method} {path}")


def test_push_netbox_csv_bundle_idempotent(tmp_path):
    devices = {
        "192.0.2.1": {
            "ip": "192.0.2.1",
            "hostname": "CORE-SW-01",
            "vendor": "Juniper Networks",
            "model": "EX4600-40F",
            "site": "HQ",
            "device_type": "switch",
            "device_persona": "switch",
            "status": "success",
            "vlans": {"10": {"name": "MGMT"}},
            "l3_interfaces": [{"interface": "irb.10", "ip_address": "192.0.2.1/24", "status": "up"}],
            "interfaces_detail": {"xe-0/0/1": {"status": "up", "speed": "10Gb/s"}},
            "neighbors": [{"local_port": "xe-0/0/1", "remote_device": "EDGE-SW-02", "remote_port": "xe-0/0/1"}],
        },
        "192.0.2.2": {
            "ip": "192.0.2.2",
            "hostname": "EDGE-SW-02",
            "vendor": "Juniper Networks",
            "model": "EX3400-48P",
            "site": "HQ",
            "device_type": "switch",
            "device_persona": "switch",
            "status": "success",
            "vlans": {"10": {"name": "MGMT"}},
            "l3_interfaces": [{"interface": "irb.10", "ip_address": "192.0.2.2/24", "status": "up"}],
            "interfaces_detail": {"xe-0/0/1": {"status": "up", "speed": "10Gb/s"}},
            "neighbors": [{"local_port": "xe-0/0/1", "remote_device": "CORE-SW-01", "remote_port": "xe-0/0/1"}],
        },
    }
    export_netbox_csv_bundle(devices, str(tmp_path))
    nb_dir = str(tmp_path / "06_exports" / "netbox")
    fake = _FakeNetBoxClient()

    first = push_netbox_csv_bundle(nb_dir, "https://netbox.example.com", "testtoken111111", client=fake)
    assert first["netbox_version"] == "4.6.2"
    assert first["errors"] == []
    assert first["created"] == {
        "devices": 2,
        "interfaces": 4,
        "ip_addresses": 2,
        "prefixes": 1,
        "vlans": 1,
        "cables": 1,
    }

    # Re-running against the same state must create 0 duplicate records
    second = push_netbox_csv_bundle(nb_dir, "https://netbox.example.com", "testtoken111111", client=fake)
    assert second["errors"] == []
    assert all(v == 0 for v in second["created"].values())


def test_push_netbox_requires_url_and_token(tmp_path):
    with pytest.raises(ValueError, match="NETBOX_URL"):
        push_netbox_csv_bundle(str(tmp_path), "", "")


def test_cli_push_netbox_args():
    parser = _build_arg_parser()
    args = parser.parse_args(["--push-netbox", "--netbox-url", "https://netbox.example.com", "--netbox-insecure"])
    assert args.push_netbox is True
    assert args.netbox_url == "https://netbox.example.com"
    assert args.netbox_insecure is True
