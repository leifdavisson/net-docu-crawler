# Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""Tests for zero-blast-radius DNS domain detection and --site folder naming."""

from unittest.mock import patch

from net_docu_crawler.crawler import compute_organized_output_dir
from net_docu_crawler.domain_detector import (
    detect_environment_dns_domain,
    detect_local_dns_suffix,
    domain_to_site_slug,
    extract_device_dns_domains,
)


def test_extract_device_dns_domains_from_configs_and_tls():
    devices = [
        {"hostname": "core-sw01", "raw_config": "hostname core-sw01\nip domain-name campus.k12.example.org\n"},
        {"hostname": "fw01.campus.k12.example.org", "model": "*.campus.k12.example.org"},
        {"hostname": "bad", "raw_config": "ip domain-name localhost\n"},
    ]
    assert extract_device_dns_domains(devices) == ["campus.k12.example.org"]


def test_domain_to_site_slug():
    assert domain_to_site_slug("campus.k12.example.org") == "campus"
    assert domain_to_site_slug("localhost") == "lan"
    assert domain_to_site_slug("") == "lan"


def test_detect_local_dns_suffix_windows_ipconfig():
    sample = (
        "Ethernet adapter Ethernet0:\n"
        "   Connection-specific DNS Suffix  . : campus.k12.example.org\n"
        "   IPv4 Address. . . . . . . . . . . : 10.1.0.50\n"
    )
    with patch("net_docu_crawler.domain_detector.os.name", "nt"):
        with patch("net_docu_crawler.domain_detector.subprocess.run") as mock_run:
            mock_run.return_value.stdout = sample
            assert detect_local_dns_suffix() == "campus.k12.example.org"


def test_detect_environment_dns_domain_prefers_device_domain():
    res = detect_environment_dns_domain(
        devices=[{"hostname": "sw1", "raw_config": "ip domain-name campus.k12.example.org\n"}],
        local_suffix="corp.example.com",
    )
    assert res["primary_domain"] == "campus.k12.example.org"
    assert res["local_dns_suffix"] == "corp.example.com"
    assert res["site_slug"] == "campus"


def test_compute_organized_output_dir_site_auto_and_override():
    with patch("net_docu_crawler.domain_detector.detect_local_dns_suffix", return_value="campus.k12.example.org"):
        p_auto = compute_organized_output_dir(["10.1.0.1"], base_dir="deliverables", site="auto")
        assert p_auto.endswith("_campus")
    p_explicit = compute_organized_output_dir(["10.1.0.1"], base_dir="deliverables", site="campus-a")
    assert p_explicit.endswith("_campus-a")
    p_legacy = compute_organized_output_dir(["10.1.0.1"], base_dir="deliverables", domain="legacy")
    assert p_legacy.endswith("_legacy")


def test_detect_environment_dns_domain_ignores_ssh_banner_models():
    res = detect_environment_dns_domain(
        devices=[
            {"hostname": "10.1.0.50", "status": "unsupported", "model": "SSH-1.99-Cisco-1.25"},
            {"hostname": "10.1.0.51", "status": "unsupported", "model": "SSH-2.0-CrestronSSH"},
            {"hostname": "sw1", "status": "success", "raw_config": "ip domain-name campus.k12.example.org\n"},
        ],
        local_suffix="",
    )
    assert res["primary_domain"] == "campus.k12.example.org"
    assert "ssh-1.99-cisco-1.25" not in res["device_domains"]
    assert "ssh-2.0-crestronssh" not in res["device_domains"]
