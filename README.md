<!--
Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
SPDX-License-Identifier: AGPL-3.0-or-later
-->

<p align="center">
  <img src="docs/assets/spindle-hero.jpg" alt="Spindle the Spider — kawaii neon synthwave mascot wearing round glasses and glowing headphones in an IDF server room, holding a network topology tablet and labeling patch cables" width="760" />
</p>

<h1 align="center">Net-Docu-Crawler ✦ Meet Spindle the Spider</h1>

<p align="center">
  <em>Zero-blast-radius network discovery, topology stitching &amp; documentation — with your friendly IDF closet companion.</em>
</p>

<p align="center">
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-AGPL%20v3-ff6ec7?style=for-the-badge" alt="License: AGPL v3" />
  </a>
  <a href="https://www.python.org/">
    <img src="https://img.shields.io/badge/Python-3.10%2B-00e5ff?style=for-the-badge&logo=python&logoColor=1a1033" alt="Python Support" />
  </a>
  <a href="https://github.com/ktbyers/netmiko">
    <img src="https://img.shields.io/badge/Transport-Netmiko%20%2B%20Paramiko-c084fc?style=for-the-badge" alt="Netmiko + Paramiko" />
  </a>
  <a href="docs/index.html">
    <img src="https://img.shields.io/badge/Mascot-Spindle%20the%20Spider-5eead4?style=for-the-badge" alt="Mascot: Spindle the Spider" />
  </a>
  <a href="https://leifdavisson.github.io/net-docu-crawler/llms.txt">
    <img src="https://img.shields.io/badge/AI_Context-llms.txt-a855f7?style=for-the-badge" alt="llms.txt" />
  </a>
  <a href="https://ko-fi.com/leifdavisson">
    <img src="https://img.shields.io/badge/Ko--fi-Fuel%20the%20Lab-FF5E5B?style=for-the-badge&logo=ko-fi&logoColor=white" alt="Sponsor on Ko-fi" />
  </a>
</p>

**Net-Docu-Crawler** is a zero-blast-radius, vendor-neutral network discovery, topology stitching, and documentation engine. It queries switches, routers, firewalls, wireless controllers/APs, and virtual routing daemons using strictly read-only operational state commands to produce authoritative Layer 1/2 cabling matrices, Layer 2 & Layer 3 Mermaid diagrams, asset inventories, and health audits.

> **Meet Spindle the Spider**: Working the IDF closet shift with oversized round glasses, glowing synthwave headphones, and a trusty tablet, Spindle accompanies interactive CLI runs with phase-aware neon animations — peeking down rack LEDs during port scans, crawling patch cables while querying devices, tracing CDP/LLDP uplinks, weaving your L2/L3 topology web, and **knitting tidy Markdown reports, Mermaid diagrams, and CSVs**. Animations automatically turn off in CI/non-TTY pipes or anytime you pass `--no-mascot`.

---

## Architectural Highlights

```mermaid
flowchart LR
    Targets["Target IPs / Routed Subnets<br>(192.168.1.0/24, 172.16.1.0/24)"]
    Cascade["4-Tier Zero-Blast-Radius Cascade<br>1. Offline ARP OUI<br>2. TCP 22 SSH Banner<br>3. Post-Auth Prompt<br>4. Version Probe"]
    Drivers["13 Multi-Vendor Read-Only Drivers<br>(Netmiko CLI + Paramiko Exec)"]
    Registry["DeviceRegistry<br>- SVI and Hypervisor MAC Safe<br>- Global ARP Neighbor Resolution<br>- Bidirectional Link Stitching"]
    Reports["Deliverables (deliverables/)<br>- L2 and L3 Mermaid Topologies<br>- Asset Inventory and Cabling CSVs<br>- Health Audit and Migration Blueprint"]

    Targets --> Cascade
    Cascade --> Drivers
    Drivers --> Registry
    Registry --> Reports
```

* **4-Tier Pre-Identification Cascade**: Resolves hardware vendors offline via [`oui_lookup.py`](oui_lookup.py), automatically bypasses hypervisor virtual NIC OUIs (`BC:24:11` [Proxmox VE](https://www.proxmox.com/), `52:54:00` QEMU/KVM, VMware, VirtualBox, Hyper-V, Xen) so virtual appliances and targets behind L3 gateways (`172.16.1.0/24`) identify cleanly via pre-auth SSH banners and prompts.
* **3-Stage Legacy & Hardened SSH Compatibility Ladder**: [`ssh_compat.py`](net_docu_crawler/ssh_compat.py) negotiates modern hardened KEX (`curve25519-sha256`, `diffie-hellman-group18-sha512`) and automatically falls back across legacy `ssh-dss` ([pyca/cryptography](https://cryptography.io/) DSA SHA-1 verification) and `disable_sha2_fix` (`ssh-rsa` SHA-1) without failing on `IncompatiblePeer` errors.
* **AAA Anti-Lockout & Console-Menu Safety**: Sorts candidate credentials by detected OS before connecting, aborts socket timeouts immediately, and uses non-interactive [Paramiko](https://www.paramiko.org/) `exec_command` channels on [OPNsense](https://docs.opnsense.org/) to avoid interactive PTY menu traps.
* **Cross-Vendor Topology Stitching & Trunk VLAN Audit**: Deduplicates multi-SVI chassis without merging cloned VMs/containers, enriches MAC-only LLDP neighbors (such as wireless APs) via Global ARP tables, confirms bidirectional links across mixed vendors, and audits inter-switch trunk symmetry (`TRK-001`–`TRK-007`).

---

## Supported Platforms & Official Documentation

| Platform / OS | Driver | Transport | Official Reference |
| :--- | :--- | :--- | :--- |
| **Cisco IOS / IOS-XE / NX-OS** | [`CiscoDriver`](net_docu_crawler/drivers/cisco.py) | [Netmiko](https://github.com/ktbyers/netmiko) (`cisco_ios`) | [Cisco IOS & NX-OS Docs](https://www.cisco.com/c/en/us/support/ios-nx-os-software/index.html) |
| **Cisco IOS-XR (ASR 9000 / NCS / XRv)** | [`CiscoXRDriver`](net_docu_crawler/drivers/cisco_xr.py) | Netmiko (`cisco_xr`; optional NETCONF/gNMI) | [Cisco IOS-XR Docs](https://www.cisco.com/c/en/us/support/ios-nx-os-software/ios-xr-software/tsd-products-support-series-home.html) |
| **Cisco Small Business (SG250 / SG300 / SG350 / CBS350)** | [`CiscoSMBDriver`](net_docu_crawler/drivers/ciscosmb.py) | Netmiko (`cisco_s300`) | [Cisco SMB 300 Command Ref](https://www.cisco.com/c/en/us/support/switches/small-business-300-series-managed-switches/products-command-reference-list.html) |
| **Juniper Junos OS (EX / QFX / SRX / MX)** | [`JuniperDriver`](net_docu_crawler/drivers/juniper.py) | Netmiko (`juniper_junos` JSON) | [Juniper Junos Documentation](https://www.juniper.net/documentation/product/us/en/junos-os/) |
| **Arista EOS / vEOS** | [`AristaDriver`](net_docu_crawler/drivers/arista.py) | Netmiko (`arista_eos` JSON) | [Arista EOS User Manual](https://www.arista.com/en/um-eos) |
| **HP ProCurve / ArubaOS-S (Provision)** | [`HPProCurveDriver`](net_docu_crawler/drivers/hpprocurve.py) | Netmiko (`hp_procurve`) | [ArubaOS-S Documentation](https://www.arubanetworks.com/techdocs/AOS-S/16.10/MWG/content/home.htm) |
| **Aruba Instant / AOS-CX** | [`ArubaDriver`](net_docu_crawler/drivers/aruba.py) | Netmiko (`aruba_os` / AOS-CX) | [HPE Aruba AOS-CX Docs](https://www.arubanetworks.com/techdocs/AOS-CX/help_portal/Content/home.htm) / [Aruba Instant](https://www.arubanetworks.com/techdocs/ArubaDocPortal/content/cons-instant-home.htm) |
| **MikroTik RouterOS / CHR** | [`MikroTikDriver`](net_docu_crawler/drivers/mikrotik.py) | Netmiko (`mikrotik_routeros`) | [MikroTik RouterOS CLI Docs](https://help.mikrotik.com/docs/spaces/ROS/pages/8519681/Command+Line+Interface) |
| **Fortinet FortiOS (FortiGate)** | [`FortinetDriver`](net_docu_crawler/drivers/fortinet.py) | Read-only Netmiko (`ReadOnlyFortinetSSH`) | [FortiOS CLI Reference](https://docs.fortinet.com/document/fortigate/hardware/fortios-cli-reference) |
| **Palo Alto PAN-OS** | [`PaloAltoDriver`](net_docu_crawler/drivers/paloalto.py) | Netmiko (`paloalto_panos`) | [Palo Alto PAN-OS Docs](https://docs.paloaltonetworks.com/pan-os) |
| **OPNsense (FreeBSD)** | [`OPNsenseDriver`](net_docu_crawler/drivers/opnsense.py) | [Paramiko](https://www.paramiko.org/) (`exec_command`) | [OPNsense Documentation](https://docs.opnsense.org/) |
| **OpenWrt (`ubus` / `uci`)** | [`OpenWrtDriver`](net_docu_crawler/drivers/openwrt.py) | Netmiko (`linux` + `ubus` JSON) | [OpenWrt Documentation](https://openwrt.org/docs/start) |
| **FRRouting (`vtysh` on Linux/LXC)** | [`FRRDriver`](net_docu_crawler/drivers/frr.py) | Netmiko (`linux` + `vtysh -c`) | [FRRouting User Guide](https://docs.frrouting.org/) |

> **Note on Excluded Platforms:** Cloud-only controllers (Meraki, UniFi), web-only smart/unmanaged switches (including Cisco SG110/SG200/CBS110), ANSI menu-driven legacy gear, ISP-owned CPEs, and non-forwarding endpoints are intentionally documented passively (LLDP + ARP/OUI + HTTP/TLS + optional SNMP) rather than via CLI drivers. See [Driver Support Policy & Excluded Platforms](docs/drivers/overview.md#7-driver-support-policy--explicitly-excluded-platforms) for details.

---

## Quick Start

### 1. Install Dependencies

**Windows (fresh machine):** run the assessor from PowerShell in the project folder. It checks Python 3.10-3.12, Git, PATH, the x64 [VC++ Redistributable](https://learn.microsoft.com/cpp/windows/latest-supported-vc-redist), and installs dependencies into `.venv`. Use `-Fix` to repair (uses [winget](https://learn.microsoft.com/windows/package-manager/winget/)).

```powershell
powershell -ExecutionPolicy Bypass -File .\setup_windows.ps1        # assess only
powershell -ExecutionPolicy Bypass -File .\setup_windows.ps1 -Fix   # assess + fix
```

**Linux/macOS (recommended isolated `.venv`):**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .          # runtime + `net-crawler` CLI (or `pip install -e ".[dev]"` for pytest/ruff/mypy)
cp credentials.example.json credentials.json
```

*(Runtime-only alternative without the `net-crawler` console script: `pip install -r requirements.txt`. For optional Cisco IOS-XR NETCONF/gNMI extras, run `pip install -e ".[xr]"`.)*

### 2. Run Discovery & Generate Documentation

```bash
# Auto-detect local subnet and crawl SSH (22) + Telnet (23) + HTTP/ARP inventory
python3 net_crawler.py

# Try vendor defaults first, then your site credentials
python3 net_crawler.py --credentials credentials.example.json credentials.json --organize

# Crawl specific hosts / custom ports (ip:port or --ssh-ports 22 2222) AND follow connected ARP-guided subnets
python3 net_crawler.py --targets 192.168.1.1 192.168.1.220:2222 --follow-subnets --organize

# Re-parse raw logs/*_raw_session.log offline through updated drivers, or regenerate reports from dataset JSON
python3 net_crawler.py --reparse-logs deliverables/<run_dir>/
python3 net_crawler.py --from-dataset deliverables/<run_dir>/net_docu_crawler_dataset.json

# Generate staged target-vendor migration configs + save/compare cutover baselines
python3 net_crawler.py --targets 192.168.1.0/24 --target-vendor juniper --save-baseline baseline.json --organize
python3 net_crawler.py --targets 192.168.1.0/24 --compare-baseline baseline.json --organize

# Opt-in read-only SNMPv2c enrichment for headless/unauthenticated devices
python3 net_crawler.py --snmp --snmp-community public --organize

# Export NetBox/Nautobot bulk CSVs, Containerlab .clab.yml digital twin, and Oxidized/Ansible/Nornir inventories
python3 net_crawler.py --from-dataset deliverables/<run_dir>/net_docu_crawler_dataset.json --export-all-peers

# Export AND idempotently push directly to a live NetBox 4.x REST API
# (reads NETBOX_URL / NETBOX_TOKEN or --netbox-url / --netbox-token; add --netbox-insecure for lab self-signed TLS)
NETBOX_URL=https://netbox.example.com NETBOX_TOKEN=<token> \
  python3 net_crawler.py --from-dataset deliverables/<run_dir>/net_docu_crawler_dataset.json --push-netbox
```

---

## Generated Deliverables

When executed (organized into `deliverables/<Target>_<Timestamp>_<site>/` by default, or flat into `docs/net_docu_crawler/` with `--no-organize`), the crawler automatically builds an engineer-ready deliverable bundle:

1. **`Network_Analysis.md`** & **`cutover_runbook.md`**: Complete Network Migration Blueprint and phased cutover runbook tailored for network engineers (chassis migration, VLAN mappings, cabling schedules, routing and default gateway requirements, risk matrix).
2. **`asset_inventory.csv`**: Normalized infrastructure inventory (`Hostname`, `IP Address`, `MAC Address`, `Device Type`, `Model`, `Firmware`, `Serial Number`, `Role`, `Management Method`) for successfully authenticated network infrastructure. Unauthenticated, unsupported, and ARP-discovered hosts are tracked separately in `00_manifest/failures.csv` and `failed_hosts.json`.
3. **`bom_hardware_sizing.csv`**: Hardware sizing & Bill-of-Materials rollup (port counts, PoE wattage budgets/draw, SFP/SFP+/QSFP optics totals; defaults target SKU sizing to Juniper unless `--target-vendor` is set).
4. **`migration_cabling_matrix.csv`** & **`port_mac_endpoint_mapping.csv`**: Physical port-by-port patching matrix with link speeds, duplex, and LLDP/CDP neighbor mapping, plus switchport-to-MAC/OUI endpoint mapping.
5. **`L2_network_diagrams.md`**, **`topology_interactive.html`**, & **`topology_diagrams.vsdx`**: Interactive Mermaid physical switching diagram, self-contained HTML topology explorer, native multi-page **[Microsoft Visio](https://www.microsoft.com/microsoft-365/visio/flowchart-software) (`.vsdx`)** workbook (L2 Physical + L3 Logical tabs with glued connectors & Shape Data), and Wireless Access Point overlay table.
6. **`L3_network_diagrams.md`**: Authoritative VLAN, CIDR subnet ([netaddr](https://netaddr.readthedocs.io/)), and SVI routing topology diagram.
7. **`net_docu_crawler_live_report.md`**, **`health_check_report.md`**, & **`manual_followup_report.md`**: Layered L1–L7 network health analysis (interface utilization, STP root/blocking audit, L3 routing checks `RT-001`–`RT-010` including circular loops, stale static next-hops, missing return routes, stuck OSPF/EIGRP/IS-IS adjacencies, L3 mask/IP conflicts, and `INFO`-classified Fibre Channel/FCoE/iSCSI/HA/OOB isolated fabrics, DNS/NTP/AAA posture, per-port L2 intent, trunk VLAN mismatch summary, routing peers/FHRP, DHCP, and PoE/optics sizing) plus actionable manual follow-up checklist.
8. **`trunk_vlan_audit.md`**, **`03_correlated/trunk_audit.json`**, & **`03_correlated/trunk_mismatches.csv`**: Dedicated cross-vendor Trunk VLAN Mismatch Detection report (`05_reports/trunk_vlan_audit.md` and top-level `trunk_vlan_audit.md`), structured edge audit JSON, and per-discrepancy remediation CSV (`TRK-001`–`TRK-007`, LAG aggregation, QinQ boundaries, and uncrawled/asymmetric neighbor flags).
9. **`cisco_to_target_translation.md`** *(and `target_migration_<vendor>.md` with `--target-vendor`)*: Cross-vendor configuration translation and staged target CLI.
10. **`net_docu_crawler_dataset.json`**, **`validate_cutover.sh`**, & **`failed_hosts.json`**: Canonical normalized JSON dataset (for `--from-dataset`), read-only post-cutover smoke test script, and unauthenticated/unsupported host log (for `--retry-failed`).
11. **Layered Subdirectories (`00_manifest/`, `01_raw/`, `02_normalized/`, `03_correlated/`, `04_migration/`, `05_reports/`, optional `06_exports/`) & `logs/`**: Machine-readable CSVs, `00_manifest/data_quality_report.md`, `00_manifest/collection_manifest.json`, `00_manifest/failures.csv`, `03_correlated/trunk_audit.json`, `03_correlated/trunk_mismatches.csv`, `05_reports/trunk_vlan_audit.md`, `05_reports/topology_diagrams.vsdx`, optional `06_exports/` peer bundles for [NetBox](https://netboxlabs.com/)/[Nautobot](https://nautobot.com/) (`--export-netbox`, `--push-netbox`), [Containerlab](https://containerlab.dev/) (`--export-containerlab`), and [Oxidized](https://github.com/ytti/oxidized)/[Ansible](https://docs.ansible.com/)/[Nornir](https://nornir.readthedocs.io/) (`--export-inventory`, `--export-all-peers`), and complete operational/raw session logs.

---

## How Net-Docu-Crawler Compares

Net-Docu-Crawler focuses on **ephemeral, zero-infrastructure field discovery, trunk/routing health audits, and migration-ready deliverables** — complementing rather than competing with 24/7 NMS platforms and Sources of Truth:

| Tool / Category | License / Pricing | Infra Required | SNMP Required? | Primary Sweet Spot |
| :--- | :--- | :--- | :--- | :--- |
| **Net-Docu-Crawler** | **AGPLv3 ($0)** | **None (local CLI)** | **No (SSH-first)** | Air-gapped brownfield audits, Mermaid/HTML/**Visio (`.vsdx`)** topologies, trunk VLAN audits (`TRK-001`–`TRK-007`), BOM & cutover runbooks |
| [Auvik](https://www.auvik.com) / [Domotz](https://www.domotz.com) | Commercial SaaS | Local collector + Cloud | Yes (primary) | 24/7 MSP RMM, multi-site monitoring, alerting & IT-doc sync |
| [SolarWinds NTM](https://www.solarwinds.com/network-topology-mapper) / [Lucidchart](https://www.lucidchart.com) | Commercial / SaaS | Windows desktop / Cloud | SNMP / Manual | Desktop topology mapping, Visio export & collaborative diagramming |
| [IP Fabric](https://ipfabric.io) / [NetBrain](https://www.netbrain.com) / [Forward Networks](https://www.forwardnetworks.com) | Enterprise Commercial | Dedicated VM / cluster | CLI / API / SNMP | Continuous enterprise digital twins, compliance & packet-level "what-if" verification |
| [Netdisco](https://netdisco.org/) / [LibreNMS](https://www.librenms.org/) / [NetXMS](https://github.com/netxms/netxms) | BSD-3 / GPL ($0) | Server + SQL DB | Yes (primary) | Persistent L2 MAC/port search & 24/7 SNMP graphing/alerting |
| [Lansweeper](https://www.lansweeper.com/) / [OpManager](https://www.manageengine.com/network-monitoring) / [OpUtils](https://www.manageengine.com/products/oputils/) / [PRTG](https://www.paessler.com/prtg) / [TNI](https://www.total-network-inventory.com) | Commercial (free tiers) | Windows/Linux server | Yes (primary) | ITAM asset inventory, on-prem monitoring, IPAM/port mapping & sensors |
| [natlas](https://github.com/MJL85/natlas) / [Scanopy](https://github.com/scanopy/scanopy) / [atlas-portmap](https://github.com/orionparker33/atlas-portmap) / [SwitchMap](https://github.com/gais3ric/switchmap) / [Switch Miner](https://sourceforge.net/projects/switchminer/) | OSS ($0) | CLI / Go binary / Docker | Mostly SNMP/LLDP | Point switch-port mapping, rack faceplates & workload auto-maps |
| [Nmap](https://nmap.org/) / [Masscan](https://github.com/robertdavidgraham/masscan) / [PortFinder](https://github.com/packetThrower/PortFinder) | OSS ($0) | Local CLI | No | Fast IP/port sweeps & zero-cred local NIC LLDP/CDP cable trace |
| [NetBox](https://netboxlabs.com/) / [Nautobot](https://nautobot.com/) | Apache-2.0 ($0) | Server + PostgreSQL + Redis | N/A (SoT) | Authoritative DCIM/IPAM Source of Truth & automation state |
| [Oxidized](https://github.com/ytti/oxidized) / [Batfish](https://batfish.org/) | Apache-2.0 ($0) | Daemon / Docker | No | Continuous Git config backups & offline mathematical config analysis |

See the full 30+ tool comparison (commercial platforms, ITAM/port mappers, GitHub switch-discovery projects, TCO breakdown & "Better Together" pairing guide) in **[Product Comparison (`docs/comparison.md`)](docs/comparison.md)**.

---

## Documentation & Guides

* **[GitHub Pages Showcase (Spindle the Spider)](docs/index.html)**: Kawaii neon synthwave landing page with an interactive preview of Spindle's live IDF CLI animations.
* **[Product Comparison (`docs/comparison.md`)](docs/comparison.md)**: Objective 30+ tool comparison against commercial platforms (Auvik, SolarWinds NTM/NPM, IP Fabric, NetBrain, Forward Networks, Lansweeper, OpUtils, PRTG) and open-source/GitHub tools (Netdisco, LibreNMS, NetXMS, NetBox, Nautobot, Oxidized, Batfish, natlas, Scanopy, atlas-portmap, SwitchMap, Switch Miner, Nmap, PortFinder).
* **[Junior Operator Playbook (Zero-Knowledge Beginner Guide)](docs/junior_operator_playbook.md)**: Beginner-friendly step-by-step walkthrough for technicians who only know basic IP concepts.
* **[Agent & Contributor Architecture Guide](AGENTS.md)**: Operational guardrails, zero-blast-radius rules, and code architecture.
* **[Model & Prompt Routing Strategy](docs/model_prompt_routing_strategy.md)**: [Google Gemini](https://ai.google.dev/gemini-api/docs/models) capability/cost routing matrix, thinking-level policy, quota fallback chains, and swarm task assignment.
* **[Driver Command Reference](docs/drivers/overview.md)**: Supported read-only CLI command matrices, 3-stage SSH compatibility ladder, and transport notes for all 13 supported network operating system drivers.
* **[Manual Page (`net-crawler(1)`)](docs/man/net-crawler.1.md)**: Full CLI reference.
* **[Virtual Lab & Driver Roadmap](docs/proxmox_lab_and_driver_roadmap.md)**: Architecture and setup for virtualized multi-vendor Proxmox VE testbeds.

---

## Verification & Development

* **Run Linter & Test Suite**:
  ```bash
  ruff check .
  pytest -v
  ```

---

## Sponsorship & Lab Fuel

If **Net-Docu-Crawler** saves your engineering team or MSP hours in the IDF closet during brownfield site audits and network cutovers, consider fueling multi-vendor switch testbeds and exporter R&D on **[Ko-fi (`https://ko-fi.com/leifdavisson`)](https://ko-fi.com/leifdavisson)** — see [`FUNDING.md`](FUNDING.md) for details.

---

## License

Licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**. See [`LICENSE`](LICENSE) for full terms.
