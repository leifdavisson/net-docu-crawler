# Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Unit tests for the built-in NetBox 4.x REST API importer (`netbox_sync.py`)."""

from __future__ import annotations

import csv
import io
import ssl
import urllib.error
import urllib.request
from typing import Any

import pytest

from net_docu_crawler.crawler import _build_arg_parser
from net_docu_crawler.netbox_sync import NetBoxClient, push_netbox_csv_bundle
from net_docu_crawler.peer_exporters import export_netbox_csv_bundle


class _FakeNetBoxClient(NetBoxClient):
    """In-memory NetBox 4.x REST API stub for offline unit tests."""

    def __init__(self, netbox_version: str = "4.6.2") -> None:
        super().__init__("https://netbox.example.com", "testtoken111111", verify_tls=True)
        self.netbox_version = netbox_version
        self._store: dict[str, list[dict[str, Any]]] = {}
        self._next_id = 1
        self.calls: list[tuple[str, str, dict[str, Any] | None, dict[str, Any] | None]] = []
        self.fail_paths: set[str] = set()

    def seed(self, path: str, record: dict[str, Any]) -> dict[str, Any]:
        rec = dict(record)
        if "id" not in rec:
            rec["id"] = self._next_id
            self._next_id += 1
        else:
            self._next_id = max(self._next_id, int(rec["id"]) + 1)
        self._store.setdefault(path, []).append(rec)
        return rec

    def request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> Any:
        self.calls.append((method, path, payload, params))
        if path in self.fail_paths:
            raise RuntimeError(f"Simulated API error on {path}")
        if method == "GET" and path == "/api/status/":
            return {"netbox-version": self.netbox_version}

        # Detail endpoint `/api/<app>/<resource>/<id>/`
        parts = path.strip("/").split("/")
        if len(parts) == 4 and parts[0] == "api" and parts[3].isdigit():
            coll_path = f"/{parts[0]}/{parts[1]}/{parts[2]}/"
            obj_id = int(parts[3])
            for obj in self._store.get(coll_path, []):
                if obj["id"] == obj_id:
                    if method == "GET":
                        return obj
                    if method == "PATCH":
                        obj.update(payload or {})
                        return obj
            return {}

        if method == "GET":
            items = self._store.get(path, [])
            if params:
                matched = []
                for obj in items:
                    ok = True
                    for k, v in params.items():
                        if k in ("limit", "offset"):
                            continue
                        target_k = k[:-3] if k.endswith("_id") else k
                        if str(obj.get(target_k, "")) != str(v):
                            ok = False
                            break
                    if ok:
                        matched.append(obj)
                limit = int(params["limit"]) if "limit" in params else len(matched)
                return {"count": len(matched), "results": matched[:limit]}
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


class _MockHTTPResponse:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _MockHTTPResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def test_netbox_client_url_token_and_tls_normalization():
    c_v2 = NetBoxClient("https://netbox.example.com/api/", "nbt_aaaa.11111111", verify_tls=False)
    assert c_v2.base_url == "https://netbox.example.com"
    assert c_v2.headers["Authorization"] == "Bearer nbt_aaaa.11111111"
    assert c_v2._ssl_ctx is not None and c_v2._ssl_ctx.verify_mode == ssl.CERT_NONE

    c_v1 = NetBoxClient("http://netbox.example.com/api", "testtoken111111", verify_tls=True)
    assert c_v1.base_url == "http://netbox.example.com"
    assert c_v1.headers["Authorization"] == "Token testtoken111111"

    c_explicit_bearer = NetBoxClient("https://netbox.example.com/", "Bearer testtoken111111")
    assert c_explicit_bearer.headers["Authorization"] == "Bearer testtoken111111"

    c_explicit_tok = NetBoxClient("https://netbox.example.com", "Token testtoken111111")
    assert c_explicit_tok.headers["Authorization"] == "Token testtoken111111"

    with pytest.raises(ValueError, match="scheme"):
        NetBoxClient("ftp://netbox.example.com", "testtoken111111")
    with pytest.raises(ValueError, match="scheme"):
        NetBoxClient("netbox.example.com", "testtoken111111")
    with pytest.raises(ValueError, match="token"):
        NetBoxClient("https://netbox.example.com", "   ")


def test_netbox_client_urlopen_errors_and_redaction(monkeypatch):
    tok = "nbt_aaaa.11111111"
    client = NetBoxClient("https://netbox.example.com/api/", tok)

    # 1. Successful GET + fallback_lookup when ?slug= misses
    captured_urls: list[str] = []

    def _fake_urlopen_ok(req: urllib.request.Request, context: Any = None, timeout: int = 15):
        captured_urls.append(req.full_url)
        assert req.get_header("Authorization") == f"Bearer {tok}"
        if "slug=hq" in req.full_url:
            return _MockHTTPResponse(b'{"count": 0, "results": []}')
        return _MockHTTPResponse(b'{"count": 1, "results": [{"id": 42, "name": "HQ", "slug": "custom-hq"}]}')

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen_ok)
    obj, created = client.get_or_create(
        "/api/dcim/sites/",
        {"slug": "hq"},
        {"name": "HQ", "slug": "hq"},
        fallback_lookup={"name": "HQ"},
    )
    assert created is False
    assert obj["id"] == 42
    assert "limit=1" in captured_urls[0]
    assert "name=HQ" in captured_urls[1]

    # 2. HTTPError redacts leaked token
    def _fake_http_err(req: urllib.request.Request, context: Any = None, timeout: int = 15):
        body = io.BytesIO(f'{{"detail": "Rejected {tok} header Bearer {tok}"}}'.encode())
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", hdrs=None, fp=body)  # type: ignore[arg-type]

    monkeypatch.setattr(urllib.request, "urlopen", _fake_http_err)
    with pytest.raises(RuntimeError, match="HTTP 403") as exc_info:
        client.request("GET", "/api/status/")
    assert tok not in str(exc_info.value)
    assert "<REDACTED>" in str(exc_info.value)

    # 3. URLError / TimeoutError
    def _fake_url_err(req: urllib.request.Request, context: Any = None, timeout: int = 15):
        raise urllib.error.URLError(f"proxy auth failed for {tok}")

    monkeypatch.setattr(urllib.request, "urlopen", _fake_url_err)
    with pytest.raises(RuntimeError, match="connection error") as exc_url:
        client.request("GET", "/api/status/")
    assert tok not in str(exc_url.value)

    def _fake_timeout(req: urllib.request.Request, context: Any = None, timeout: int = 15):
        raise TimeoutError("timed out")

    monkeypatch.setattr(urllib.request, "urlopen", _fake_timeout)
    with pytest.raises(RuntimeError, match="connection error"):
        client.request("GET", "/api/status/")

    # 4. Malformed JSON response
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **kw: _MockHTTPResponse(b"<html>502</html>"))
    with pytest.raises(RuntimeError, match="invalid JSON"):
        client.request("GET", "/api/status/")


def test_push_netbox_csv_bundle_idempotent_with_macs_and_primary_ip4(tmp_path):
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
            "interfaces_detail": {
                "xe-0/0/1": {"status": "up", "speed": "10Gb/s", "mac_address": "aa:bb:cc:00:00:01"},
            },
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
            "interfaces_detail": {
                "xe-0/0/1": {"status": "up", "speed": "10Gb/s", "mac_address": "aa:bb:cc:00:00:02"},
            },
            "neighbors": [{"local_port": "xe-0/0/1", "remote_device": "CORE-SW-01", "remote_port": "xe-0/0/1"}],
        },
    }
    export_netbox_csv_bundle(devices, str(tmp_path))
    nb_dir = str(tmp_path / "06_exports" / "netbox")
    fake = _FakeNetBoxClient(netbox_version="4.6.2")

    first = push_netbox_csv_bundle(nb_dir, "https://netbox.example.com", "testtoken111111", client=fake)
    assert first["netbox_version"] == "4.6.2"
    assert first["errors"] == []
    assert first["created"] == {
        "devices": 2,
        "interfaces": 4,
        "mac_addresses": 2,
        "ip_addresses": 2,
        "prefixes": 1,
        "vlans": 1,
        "cables": 1,
    }

    # Verify NetBox 4.2+ prefix scope, primary_mac_address PATCH, site_id device lookup, and primary_ip4 PATCH
    pfx = fake._store["/api/ipam/prefixes/"][0]
    assert pfx["scope_type"] == "dcim.site"
    assert pfx["scope_id"] == fake._store["/api/dcim/sites/"][0]["id"]

    devs_by_name = {d["name"]: d for d in fake._store["/api/dcim/devices/"]}
    assert "primary_ip4" in devs_by_name["CORE-SW-01"]
    assert "primary_ip4" in devs_by_name["EDGE-SW-02"]

    xe_intfs = [i for i in fake._store["/api/dcim/interfaces/"] if i["name"] == "xe-0/0/1"]
    assert len(xe_intfs) == 2
    assert all(i.get("primary_mac_address") is not None for i in xe_intfs)

    dev_get_params = [
        params for method, path, _, params in fake.calls if method == "GET" and path == "/api/dcim/devices/"
    ]
    assert all(p is not None and "site_id" in p and p.get("limit") == 1 for p in dev_get_params)

    # Re-running against the same state must create 0 duplicate records and 0 redundant PATCH calls
    fake.calls.clear()
    second = push_netbox_csv_bundle(nb_dir, "https://netbox.example.com", "testtoken111111", client=fake)
    assert second["errors"] == []
    assert all(v == 0 for v in second["created"].values())
    assert [c for c in fake.calls if c[0] in ("POST", "PATCH")] == []


def test_push_netbox_pre42_unassigned_ip_and_side_b_cable_idempotency(tmp_path):
    devices = {
        "192.0.2.1": {
            "ip": "192.0.2.1",
            "hostname": "RTR-01",
            "vendor": "Cisco",
            "model": "ISR4331",
            "site": "DC1",
            "device_type": "router",
            "device_persona": "router",
            "status": "success",
            "l3_interfaces": [{"interface": "Gi0/0/0", "ip_address": "192.0.2.1/30", "status": "up"}],
            "interfaces_detail": {
                "Gi0/0/0": {"status": "up", "speed": "1Gb/s", "mac_address": "aa:bb:cc:11:22:01"},
            },
            "neighbors": [{"local_port": "Gi0/0/0", "remote_device": "RTR-02", "remote_port": "Gi0/0/0"}],
        },
        "192.0.2.2": {
            "ip": "192.0.2.2",
            "hostname": "RTR-02",
            "vendor": "Cisco",
            "model": "ISR4331",
            "site": "DC1",
            "device_type": "router",
            "device_persona": "router",
            "status": "success",
            "l3_interfaces": [{"interface": "Gi0/0/0", "ip_address": "192.0.2.2/30", "status": "up"}],
            "interfaces_detail": {
                "Gi0/0/0": {"status": "up", "speed": "1Gb/s", "mac_address": "aa:bb:cc:11:22:02"},
            },
            "neighbors": [{"local_port": "Gi0/0/0", "remote_device": "RTR-01", "remote_port": "Gi0/0/0"}],
        },
    }
    export_netbox_csv_bundle(devices, str(tmp_path))
    nb_dir = tmp_path / "06_exports" / "netbox"

    fake = _FakeNetBoxClient(netbox_version="4.1.11")
    # Pre-seed unassigned IP and custom-slug manufacturer + pre-cabled side_b interface
    site_rec = fake.seed("/api/dcim/sites/", {"name": "DC1", "slug": "custom-dc1"})
    mfg_rec = fake.seed("/api/dcim/manufacturers/", {"name": "Cisco", "slug": "cisco-systems"})
    role_rec = fake.seed("/api/dcim/device-roles/", {"name": "Router", "slug": "wan-router"})
    dt_rec = fake.seed(
        "/api/dcim/device-types/",
        {"manufacturer": mfg_rec["id"], "model": "ISR4331", "slug": "cisco-isr4331"},
    )
    dev2 = fake.seed(
        "/api/dcim/devices/",
        {"name": "RTR-02", "site": site_rec["id"], "role": role_rec["id"], "device_type": dt_rec["id"]},
    )
    fake.seed(
        "/api/dcim/interfaces/",
        {"device": dev2["id"], "name": "Gi0/0/0", "type": "1000base-t", "cable": {"id": 99}},
    )
    unassigned_ip = fake.seed("/api/ipam/ip-addresses/", {"address": "192.0.2.1/30", "status": "active"})

    stats = push_netbox_csv_bundle(str(nb_dir), "https://netbox.example.com", "testtoken111111", client=fake)
    assert stats["errors"] == []
    assert stats["created"]["devices"] == 1  # Only RTR-01 created; RTR-02 matched via site_id
    assert stats["created"]["cables"] == 0  # Skipped cleanly because RTR-02 Gi0/0/0 already has cable id 99

    # Pre-4.2 prefix uses legacy `site` instead of `scope_id`, and MAC patched directly onto interface
    pfx = fake._store["/api/ipam/prefixes/"][0]
    assert pfx["site"] == site_rec["id"]
    assert "scope_id" not in pfx
    rtr1_intf = next(i for i in fake._store["/api/dcim/interfaces/"] if i["device"] != dev2["id"])
    assert rtr1_intf["mac_address"] == "aa:bb:cc:11:22:01"

    # Unassigned IP was PATCHed onto RTR-01 Gi0/0/0 and set as primary_ip4 on RTR-01
    assert unassigned_ip["assigned_object_id"] == rtr1_intf["id"]
    rtr1_dev = next(d for d in fake._store["/api/dcim/devices/"] if d["name"] == "RTR-01")
    assert rtr1_dev["primary_ip4"] == unassigned_ip["id"]


def test_push_netbox_partial_failure_collects_errors_without_aborting(tmp_path):
    nb_dir = tmp_path / "netbox"
    nb_dir.mkdir()
    with open(nb_dir / "devices.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["name", "role", "manufacturer", "device_type", "site", "status", "serial", "comments"])
        w.writerow(["SW-01", "switch", "Cisco", "C9300", "HQ", "active", "", "Mgmt IP: 192.0.2.1"])

    fake = _FakeNetBoxClient()
    fake.fail_paths.add("/api/dcim/manufacturers/")
    stats = push_netbox_csv_bundle(str(nb_dir), "https://netbox.example.com", "testtoken111111", client=fake)
    assert stats["created"]["devices"] == 0
    assert any("Manufacturer Cisco" in e for e in stats["errors"])
    assert any("Device SW-01" in e for e in stats["errors"])


def test_push_netbox_requires_url_and_token(tmp_path):
    with pytest.raises(ValueError, match="NETBOX_URL"):
        push_netbox_csv_bundle(str(tmp_path), "", "")


def test_cli_push_netbox_args():
    parser = _build_arg_parser()
    args = parser.parse_args(["--push-netbox", "--netbox-url", "https://netbox.example.com", "--netbox-insecure"])
    assert args.push_netbox is True
    assert args.netbox_url == "https://netbox.example.com"
    assert args.netbox_insecure is True


def test_crawl_options_redacts_token_and_sanitizes_url_userinfo(monkeypatch, capsys):
    from net_docu_crawler.crawler import CrawlOptions, _sanitize_url_for_log, main

    opts = CrawlOptions(netbox_url="https://netbox.example.com", netbox_token="testtoken111111")
    assert "testtoken111111" not in repr(opts)
    assert _sanitize_url_for_log("https://admin:pass111@netbox.example.com:8443/api/?foo=1") == (
        "https://netbox.example.com:8443/api/"
    )

    monkeypatch.delenv("NETBOX_URL", raising=False)
    monkeypatch.delenv("NETBOX_TOKEN", raising=False)
    monkeypatch.setattr("sys.argv", ["net-crawler", "--push-netbox", "--no-mascot"])
    with pytest.raises(SystemExit) as exc_info:
        main()
    assert exc_info.value.code == 1
    assert "--push-netbox requires both" in capsys.readouterr().err
