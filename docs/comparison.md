<!--
Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Net-Docu-Crawler vs. Network Discovery, Topology & Documentation Tools

Choosing the right network visibility tool depends on the job you are trying to do: **ephemeral field audits & migration documentation**, **24/7 monitoring & alerting**, **Source of Truth (DCIM/IPAM)**, or **continuous mathematical digital-twin verification**.

**Net-Docu-Crawler** is purpose-built for **zero-blast-radius, zero-infrastructure network discovery, topology stitching, trunk/routing health auditing, and migration-ready documentation** — running locally from a laptop, jump host, or CI runner with strictly read-only CLI telemetry and producing Git-friendly Markdown, Mermaid diagrams, interactive HTML, native [Microsoft Visio](https://www.microsoft.com/microsoft-365/visio/flowchart-software) (`.vsdx`) workbooks, CSVs, and cutover runbooks.

This guide compares Net-Docu-Crawler objectively against six enterprise commercial discovery/topology platforms, six open-source NMS/Source-of-Truth platforms, and 20+ switch-port mappers and GitHub open-source utilities, including where each tool excels and how they pair together.

---

## 1. Landscape Overview: Where Each Tool Sits

```mermaid
flowchart TD
    Root["Network Visibility & Documentation Landscape"]

    Root --> Ephemeral["Ephemeral Discovery & Migration Docs"]
    Root --> NMS["24/7 Monitoring, RMM & Alerting"]
    Root --> Twin["Enterprise Network Digital Twins"]
    Root --> SoT["Source of Truth (DCIM / IPAM)"]
    Root --> Point["Specialized Config Backup & Verification"]

    Ephemeral --> NDC["Net-Docu-Crawler (AGPLv3)<br>Read-only CLI, Mermaid/Visio/CSV/Runbooks"]
    Ephemeral --> NTM["SolarWinds NTM (Commercial)<br>Windows Desktop Mapper"]

    NMS --> Auvik["Auvik & Domotz (Commercial SaaS)<br>MSP RMM + Live Map"]
    NMS --> LibreNMS["LibreNMS (GPLv3)<br>SNMP NMS + Graphing"]
    NMS --> Netdisco["Netdisco (BSD-3)<br>SNMP L2/Port Tracker"]

    Twin --> IPFabric["IP Fabric (Commercial)<br>Snapshot Assurance"]
    Twin --> NetBrain["NetBrain (Commercial)<br>Runbook Automation"]
    Twin --> Forward["Forward Networks (Commercial)<br>Mathematical Path Verification"]

    SoT --> NetBox["NetBox (Apache-2.0)<br>DCIM / IPAM SoT"]
    SoT --> Nautobot["Nautobot (Apache-2.0)<br>SoT + Automation Platform"]

    Point --> Oxidized["Oxidized (Apache-2.0)<br>Git Config Backup"]
    Point --> Batfish["Batfish (Apache-2.0)<br>Offline Config Analysis"]
```

---

## 2. Comparison vs. Commercial Discovery & Topology Platforms

| Capability | **Net-Docu-Crawler** | [Auvik](https://www.auvik.com) | [Domotz](https://www.domotz.com) | [SolarWinds NTM](https://www.solarwinds.com/network-topology-mapper) | [IP Fabric](https://ipfabric.io) | [NetBrain](https://www.netbrain.com) | [Forward Networks](https://www.forwardnetworks.com) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Primary Category** | Zero-infra discovery, health audit & migration docs | Cloud-based MSP network RMM & monitoring | Cloud MSP monitoring, discovery & IT-doc sync | Standalone desktop topology mapper | Automated read-only network digital twin | Dynamic mapping & no-code runbook automation | Mathematical network verification & multi-cloud twin |
| **License / Pricing Model** | **GNU AGPLv3 ($0)**, no per-node fees | SaaS subscription per billable device | SaaS subscription per managed device / site | Commercial license by discovered node tier | Annual enterprise subscription per device | Enterprise subscription (seats + nodes + services) | Enterprise subscription per device / cloud node |
| **Deployment Footprint** | **Single Python CLI** (laptop, jump host, container); zero DB/server | Local collector (VM/Docker/OVA) + **Cloud SaaS** | Local collector agent (box/VM/Docker) + **Cloud SaaS** | Windows desktop/server installation | Dedicated VM appliance (OVA / QCOW2) | Multi-node Windows/Linux server cluster | On-prem appliance or cloud-hosted SaaS |
| **Air-Gapped / Offline Ready** | **Native** (zero cloud telemetry; offline `--reparse-logs` & `--from-dataset`) | No (requires outbound cloud SaaS relay) | No (requires outbound cloud SaaS relay) | Yes (local Windows host) | Yes (on-prem appliance) | Yes (on-prem deployment) | Optional (on-prem appliance tier) |
| **Primary Telemetry Transport** | Read-only SSH/CLI ([Netmiko](https://github.com/ktbyers/netmiko) + [Paramiko](https://www.paramiko.org/)), opt-in SNMPv2c, local ARP/OUI | SNMP, WMI, NetFlow/sFlow, SSH/API | SNMP, ARP/L2, SSH/API, PSA/IT-doc integrations | SNMP, ICMP, WMI, CDP/LLDP | Read-only SSH/CLI & vendor APIs | SNMP, SSH/CLI, vendor APIs | Read-only SSH/CLI & cloud/SDN APIs |
| **Zero-Blast-Radius Read-Only Guarantee** | **Strict** (read-only commands, AAA anti-lockout ordering, console-menu bypass) | Read-only + optional config backup/remote tunnel | Read-only monitoring + optional remote power/access | Read-only scanning | Strict read-only snapshot collection | Supports both read-only and automated remediation | Strict read-only collection |
| **Legacy SSH & Hypervisor OUI Handling** | **Built-in** (3-stage SSH KEX/DSA/RSA ladder + Proxmox/VMware/KVM OUI bypass) | Standard collector discovery | Standard collector discovery | Standard SNMP/ICMP discovery | Broad vendor CLI support | Broad vendor CLI support | Broad enterprise/cloud support |
| **L2/L3 Diagrams & Export Formats** | **Git-native Mermaid (`.md`), self-contained HTML, native Microsoft Visio (`.vsdx`), CSV, JSON** | Live web UI map (PNG/SVG/PDF export) | Live web UI map + PSA/IT-doc sync | Desktop map (Visio, PDF, PNG, Orion) | Interactive web UI, Visio/SVG/API | Dynamic interactive maps (Visio/Word export) | Interactive web UI, path diagrams, NQE API |
| **Trunk VLAN Mismatch Audit** | **Dedicated** (`TRK-001`–`TRK-007`, LAG & QinQ-aware CSV/JSON/MD) | Basic topology/VLAN visibility | Basic VLAN/port visibility | No | Yes (intent verification rules) | Yes (via custom runbooks/Qapps) | Yes (via NQE intent checks) |
| **Migration Blueprint, BOM & Cutover Scripts** | **Built-in** (`Network_Analysis.md`, `bom_hardware_sizing.csv`, `cutover_runbook.md`, `validate_cutover.sh`, `--target-vendor` translation) | No | No | No | Snapshot diffs & compliance reports | Change management runbooks | Pre-change "what-if" verification |
| **24/7 Alerting & Time-Series Monitoring** | No (point-in-time & baseline diffing via `--compare-baseline`) | **Yes** (real-time alerts, Syslog, traffic insights) | **Yes** (multi-site alerts, uptime, remote access) | Scheduled rescans only | Scheduled snapshots & intent drift alerts | Continuous monitoring / trigger-based automation | Scheduled snapshots & drift checks |
| **Data-Plane Packet "What-If" Simulation** | No (control-plane & routing audit `RT-001`–`RT-010`) | No | No | No | End-to-end path simulation | Path calculator | **Industry-leading** mathematical L2–L4 forwarding model |

---

## 3. Comparison vs. Open-Source Discovery, NMS & Source-of-Truth Tools

| Capability | **Net-Docu-Crawler** | [Netdisco](https://netdisco.org/) | [LibreNMS](https://www.librenms.org/) | [NetBox](https://netboxlabs.com/) | [Nautobot](https://nautobot.com/) | [Oxidized](https://github.com/ytti/oxidized) | [Batfish](https://batfish.org/) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **License** | **AGPL-3.0-or-later** | [BSD-3-Clause](https://github.com/netdisco/netdisco) | [GPL-3.0-or-later](https://github.com/librenms/librenms) | [Apache-2.0](https://github.com/netbox-community/netbox) | [Apache-2.0](https://github.com/nautobot/nautobot) | [Apache-2.0](https://github.com/ytti/oxidized) | [Apache-2.0](https://github.com/batfish/batfish) |
| **Primary Role** | Ephemeral discovery, auditing & migration docs | L2 switchport / MAC / IP tracker | 24/7 SNMP network monitoring & graphing | Network Source of Truth (DCIM / IPAM) | Extensible SoT & automation platform | Automated Git config backups ([RANCID](https://shrubbery.net/rancid/) successor) | Offline static config & data-plane verification |
| **Server / DB Infrastructure Required** | **None** (runs from CLI, outputs flat files) | PostgreSQL + Perl web/daemon | MySQL/MariaDB + PHP + RRDtool + cron/poller | PostgreSQL + Redis + Django web/worker | PostgreSQL + Redis + Celery + Django | Ruby daemon + Git repo | Java/Docker service + Pybatfish client |
| **Works Without SNMP Enabled** | **Yes** (SSH/CLI-first; SNMP is opt-in) | Mostly SNMP-dependent | Primarily SNMP-dependent | N/A (manual/API/plugin-populated) | Via Golden Config / SSoT plugins | Yes (SSH/Telnet/API) | Yes (consumes collected config files) |
| **Auto-Discovery & Multi-Hop Crawl** | **Yes** (4-tier cascade + `--follow-subnets` ARP/LLDP/CDP hop) | Yes (SNMP CDP/LLDP) | Yes (SNMP ARP/FDB/LLDP/CDP/BGP/OSPF) | No (requires external discovery / Diode / plugins) | Via SSoT / onboarding plugins | No (reads static router.db / source inventory) | No (analyzes pre-collected config snapshots) |
| **Vendor-Neutral Topology & Cabling Deliverables** | **Yes** (L2/L3 Mermaid, HTML explorer, native `.vsdx` Visio, cabling & MAC-to-port CSVs) | Web UI netmap & port search | Web UI network maps (Weathermap/LLDP) | Cable tracing UI (must be modeled first) | Cable tracing + topology apps | No | Programmatic topology graph via Python API |
| **Config Translation & Cutover Runbooks** | **Yes** (staged target CLI, BOM sizing, runbook, smoke-test script) | No | No | No | Via custom automation Jobs | No (backup & diff only) | No (validates configs, does not author migrations) |
| **24/7 Metrics, Graphs & Alerting** | No | No | **Yes** (RRD graphs, syslog, alert rules) | No | No | Config-change hooks only | No |
| **Intended State (SoT) Modeling** | No (captures **actual live state**) | No (captures live state) | No (captures live state) | **Yes** (intended state DCIM/IPAM) | **Yes** (intended state + Jobs/GraphQL) | Historical config archive | Validates snapshot configs against assertions |

---

## 4. Comparison vs. Switch Discovery, Port Mappers & GitHub Open-Source Tools

Beyond enterprise digital twins and full NMS suites, network engineers frequently reach for lightweight switch-port mappers, IP/port scanners, ITAM tools, and specialized GitHub CLI utilities. Here is how **Net-Docu-Crawler** compares against both mainstream switch-discovery utilities and active GitHub open-source projects.

### 4.1 Mainstream Switch Discovery, ITAM & Port-Mapping Utilities

| Tool | Model / Platform | Primary Discovery Method | Key Capability | How Net-Docu-Crawler Differs |
| :--- | :--- | :--- | :--- | :--- |
| **Net-Docu-Crawler** | **AGPLv3 ($0) · Cross-platform CLI** | **Read-only SSH/CLI-first** (13 OS drivers) + opt-in SNMPv2c + local ARP/OUI | Full L1–L7 topology, `port_mac_endpoint_mapping.csv`, trunk VLAN audit (`TRK-001`–`007`), routing audit (`RT-001`–`010`), BOM & cutover runbooks | Goes far beyond switch-port lookup to full multi-vendor firewall/router/switch auditing & migration deliverables without requiring SNMP |
| [Nmap](https://nmap.org/) ([GitHub](https://github.com/nmap/nmap)) | Open source (NPSL) · CLI | ICMP, ARP, TCP/UDP port scan, OS fingerprinting | Fast host/port scanning and service detection | Nmap sees open ports and OS fingerprints; Net-Docu-Crawler authenticates read-only to extract switchport MAC tables, VLAN trunks, STP, LLDP/CDP, routing tables, and configs |
| [Advanced IP Scanner](https://www.advanced-ip-scanner.com/) | Freeware · Windows GUI | ICMP, ARP, NetBIOS/HTTP | Quick subnet scan showing IP, MAC, hostname, OUI | Endpoint-only subnet scanner; does not crawl switch/router/firewall internals or stitch L2/L3 topologies |
| [Switch Miner](https://sourceforge.net/projects/switchminer/) | Open source (GPL) · Windows & Linux | SNMP | Switch-port mapper exporting Excel, draw.io, and Graphviz diagrams | SNMP-only switch mapper; Net-Docu-Crawler works SSH-first across switches, routers & firewalls and adds trunk/routing audits and cutover blueprints |
| [lldpd (`lldpcli`)](https://lldpd.github.io/) / [LDWin](https://github.com/chall32/LDWin) | Open source · Host CLI / Windows | Passive local NIC LLDP/CDP sniff | Identifies which single switch port the local host is plugged into | Single-port local host utility; Net-Docu-Crawler crawls the entire multi-hop switch/router fabric |
| [SolarWinds NPM](https://www.solarwinds.com/network-performance-monitor) | Commercial · Enterprise Windows Server | SNMP, ICMP, WMI, NetPath | Continuous performance monitoring, alerting, automated discovery & switch-port mapper | Heavy commercial monitoring suite; Net-Docu-Crawler requires zero server/license and focuses on ephemeral audits & migration deliverables |
| [Lansweeper](https://www.lansweeper.com/) | Commercial (free ≤100 assets) | SNMP, WMI, SSH, AD | Broad IT asset inventory (PCs, servers, printers) + SNMP switch-port mapping | ITAM-first platform; Net-Docu-Crawler is network-engineering-first (STP, BGP/OSPF, trunk mismatches, PoE/optics BOM, target CLI translation) |
| [ManageEngine OpUtils](https://www.manageengine.com/products/oputils/) / [OpManager](https://www.manageengine.com/network-monitoring) | Commercial (free tier / paid) | SNMP, ICMP, WMI | Switch-port mapping, IPAM, on-prem monitoring & built-in L2 maps | Server-hosted SNMP/monitoring consoles; Net-Docu-Crawler is zero-infra, SSH-first, and Git-native |
| [Total Network Inventory](https://www.total-network-inventory.com) | Commercial · Windows desktop | WMI, SNMP, SSH (agentless) | SMB IT asset inventory, software/license tracking & basic network map | Endpoint/ITAM-focused Windows scanner; lacks multi-vendor switch/router/firewall CLI audits, trunk VLAN checks, and cutover runbooks |
| [Lucidchart](https://www.lucidchart.com) | Commercial SaaS · Browser | Manual drawing (plus cloud/CSV imports) | Collaborative cloud diagramming for executive & architecture docs | Diagramming canvas only (does not crawl live switches/routers); pairs cleanly with Net-Docu-Crawler's auto-discovered Mermaid/Visio/CSV outputs |
| [Paessler PRTG](https://www.paessler.com/prtg) | Commercial (free ≤100 sensors) | SNMP, WMI, NetFlow, Packet Sniffing | Sensor-based 24/7 monitoring and alerting | Continuous sensor monitoring; does not generate migration cabling schedules or cutover runbooks |
| [Spiceworks](https://www.spiceworks.com/) | Free (ad-supported) | WMI, SNMP | Entry-level SMB IT inventory and helpdesk | Lightweight SMB ITAM; lacks deep multi-vendor CLI topology stitching and trunk/routing health checks |
| [Cisco FindIT](https://www.cisco.com/c/en/us/support/cloud-systems-management/findit-network-manager/series.html) / [Netgear Switch Discovery Tool](https://www.netgear.com/support/product/netgear-switch-discovery-tool/) | Free · Vendor-specific | Proprietary L2 discovery (Bonjour/CDP/NSDP) | Finds single-vendor SMB/Smart switches on a local LAN | Single-vendor L2 LAN utilities; Net-Docu-Crawler is vendor-neutral across 13 OSes and routed L3 subnets |

### 4.2 GitHub & Open-Source Switch Discovery & Auto-Diagramming Projects

| Tool | Repository / Home | Tech & License | What It Does Best | Net-Docu-Crawler Comparison |
| :--- | :--- | :--- | :--- | :--- |
| [NetXMS](https://www.netxms.org/) | [`netxms/netxms`](https://github.com/netxms/netxms) | C++/Java · GPLv2 | Full enterprise monitoring + L2/L3 topology discovery via ARP, FDB, LLDP, CDP, STP | Persistent server/agent NMS; Net-Docu-Crawler is zero-infra CLI focused on read-only field audits & cutover docs |
| [natlas](https://github.com/MJL85/natlas) | [`MJL85/natlas`](https://github.com/MJL85/natlas) | Python · CLI | Auto-diagramming via CDP/LLDP, MAC/ARP collection, `tracemac` | Closest Python CLI cousin for diagramming; Net-Docu-Crawler adds 13 full OS drivers (incl. OPNsense, FortiGate, PAN-OS, FRR, OpenWrt), hypervisor OUI bypass, legacy SSH ladder, `TRK-001`–`007` trunk audits, BOM sizing, and cutover runbooks |
| [Scanopy](https://github.com/scanopy/scanopy) | [`scanopy/scanopy`](https://github.com/scanopy/scanopy) | Docker · Self-hosted | Scheduled scanning; auto-draws L2, L3, workload & application topology views | Great for Docker/workload/app visibility; Net-Docu-Crawler focuses deeper on physical/logical network gear (VLAN trunks, STP, PoE/optics, routing peers, hardware refresh BOMs) |
| [atlas-portmap](https://github.com/orionparker33/atlas-portmap) | [`orionparker33/atlas-portmap`](https://github.com/orionparker33/atlas-portmap) | Go · Single static binary | Read-only SNMP switch-port mapper with CLI + embedded web GUI | Ultra-fast single Go binary for quick SNMP port lookups; Net-Docu-Crawler works when SNMP is disabled and covers L3 routing, firewalls, and full migration bundles |
| [SwitchMap](https://github.com/gais3ric/switchmap) | [`gais3ric/switchmap`](https://github.com/gais3ric/switchmap) | MIT · Web/CLI | Rack-style visual port maps, SNMP v2c/v3, LLDP topology, Telegram/email alerts | Strong rack-faceplate visual port maps & SNMPv3; Net-Docu-Crawler provides SSH-first multi-vendor depth, L3 routing/CIDR audits, and Git-native Markdown/Mermaid/CSV outputs |
| [PortFinder](https://github.com/packetThrower/PortFinder) | [`packetThrower/PortFinder`](https://github.com/packetThrower/PortFinder) | CLI utility | Zero-credential NIC sniffing (CDP/LLDP/MNDP) to find your own switch, port & VLAN | Zero-auth local cable-trace tool; complementary to Net-Docu-Crawler when you first walk up to an unlabeled wall jack |
| [Network Topology Mapper](https://github.com/RafaDevpt/network-topology-mapper) | [`RafaDevpt/network-topology-mapper`](https://github.com/RafaDevpt/network-topology-mapper) | Python | Walks from a core switch or UniFi controller; maps every device to its switchport | Great for core-switch/UniFi port walks; Net-Docu-Crawler spans 13 enterprise/open-source OSes with bidirectional stitching, health audits, and cutover artifacts |
| [NetCrawl](https://github.com/Wyko/netcrawl) | [`Wyko/netcrawl`](https://github.com/Wyko/netcrawl) | Python | Switchport tracing, wireless audit, MAC audit, and config backup | Similar Python crawl spirit; Net-Docu-Crawler adds structured JSON drivers, offline `--reparse-logs` / `--compare-baseline`, trunk mismatch auditing, and target-vendor config translation |
| [NetCable](https://github.com/Joao-Monticelli/NetCable-v1) | [`Joao-Monticelli/NetCable-v1`](https://github.com/Joao-Monticelli/NetCable-v1) | Self-hosted Web App | Drag-and-drop network map canvas, rack view, ping monitoring & alerts | Interactive visual rack/canvas editor; Net-Docu-Crawler auto-generates authoritative cabling matrices & diagrams directly from live CLI state |
| [Masscan](https://github.com/robertdavidgraham/masscan) | [`robertdavidgraham/masscan`](https://github.com/robertdavidgraham/masscan) | C · AGPL-3.0 | Internet-scale asynchronous TCP port scanner | High-speed port discovery only; not a device telemetry or topology documentation tool |
| [NeDi](https://www.nedi.ch/) | [nedi.ch](https://www.nedi.ch/) | Open source · Server | Network discovery, asset inventory, MAC mapping, network maps, syslog correlation | Full server-based SNMP/CLI discovery suite; heavier to deploy than Net-Docu-Crawler's portable CLI |

### 4.3 Quick Picks by Use Case

| What You Need Right Now | Best Fit |
| :--- | :--- |
| **Full brownfield audit, L2/L3 diagrams, trunk VLAN audit, BOM & cutover runbook (no server, no SNMP needed)** | **Net-Docu-Crawler** |
| **Which switch port is *this* wall jack / laptop plugged into (zero credentials)?** | [PortFinder](https://github.com/packetThrower/PortFinder) or [`lldpcli`](https://lldpd.github.io/) |
| **Fast single-binary SNMP switch-port lookup** | [atlas-portmap](https://github.com/orionparker33/atlas-portmap) or [Switch Miner](https://sourceforge.net/projects/switchminer/) |
| **Persistent switchport/MAC history across a campus** | [Netdisco](https://netdisco.org/) or [NeDi](https://www.nedi.ch/) |
| **Rack-style visual faceplate port maps** | [SwitchMap](https://github.com/gais3ric/switchmap) or [NetCable](https://github.com/Joao-Monticelli/NetCable-v1) |
| **Docker/workload + L2/L3 auto-topology** | [Scanopy](https://github.com/scanopy/scanopy) |
| **24/7 SNMP monitoring, graphing & alerting** | [LibreNMS](https://www.librenms.org/), [NetXMS](https://github.com/netxms/netxms), [Auvik](https://www.auvik.com), [PRTG](https://www.paessler.com/prtg), or [SolarWinds NPM](https://www.solarwinds.com/network-performance-monitor) |
| **Quick one-off IP/port sweep** | [Nmap](https://nmap.org/) or [Masscan](https://github.com/robertdavidgraham/masscan) |
| **Authoritative DCIM/IPAM Source of Truth** | [NetBox](https://netboxlabs.com/) or [Nautobot](https://nautobot.com/) |

---

## 5. Deep-Dive: Where Net-Docu-Crawler Stands Out

### 1. Zero Infrastructure, Zero-Blast-Radius Field Operation
Most enterprise discovery platforms (NetBrain, IP Fabric, LibreNMS, NetBox, Netdisco) require deploying persistent servers, databases, collectors, or cloud relays before you get a single diagram. When an MSP, consultant, or incident responder walks into an undocumented client site or an air-gapped IDF closet, waiting days for VM provisioning or firewall pinholes is a non-starter.

Net-Docu-Crawler runs directly from an engineer's laptop or jump host (`python3 net_crawler.py --targets 192.0.2.0/24 --organize`), issues strictly read-only operational queries, orders credentials by detected vendor to avoid AAA/fail2ban lockouts, and uses non-interactive [Paramiko](https://www.paramiko.org/) `exec_command` channels on appliances like [OPNsense](https://docs.opnsense.org/) to avoid console-menu traps.

### 2. Works When SNMP Is Disabled, Locked Down, or Broken
Legacy brownfield networks and security-hardened firewalls frequently disable SNMPv2c/v3 or expose inconsistent MIBs. Net-Docu-Crawler is **SSH/CLI-first** (preferring native structured JSON such as Junos `| display json`, Arista `| json`, and OpenWrt `ubus call` with POSIX/regex fallbacks), while keeping SNMPv2c (`--snmp`) as an optional read-only enrichment layer for headless devices.

### 3. Built for Real-World Brownfield Quirks
* **3-Stage SSH Compatibility Ladder** ([`ssh_compat.py`](../net_docu_crawler/ssh_compat.py)): Negotiates modern hardened KEX first, then gracefully falls back across legacy `ssh-dss` (DSA SHA-1) and `ssh-rsa` SHA-1 gear without crashing on `IncompatiblePeer` errors.
* **Hypervisor-Safe 4-Tier Identification** ([`detector.py`](../net_docu_crawler/drivers/detector.py)): Automatically detects and bypasses virtual NIC OUIs (Proxmox, QEMU/KVM, VMware, VirtualBox, Hyper-V, Xen) and filters cloned-VM placeholder serials so virtualized routers/firewalls behind L3 gateways identify accurately without colliding in the topology registry.
* **Offline Re-Parsing & Cutover Diffing**: Every crawl archives raw session logs (`logs/*_raw_session.log`) and a canonical `net_docu_crawler_dataset.json`. Teams can refine drivers and re-run `--reparse-logs` or `--from-dataset` completely offline without ever touching production switches again, or run `--save-baseline` / `--compare-baseline` before and after a maintenance window.

### 4. Migration-Ready Deliverables Out of the Box
Rather than trapping data inside a proprietary web UI, Net-Docu-Crawler writes a structured, Git-committable deliverable bundle:
* **Diagrams**: `L2_network_diagrams.md` & `L3_network_diagrams.md` (Mermaid), self-contained `topology_interactive.html`, and native multi-page **Microsoft Visio** `topology_diagrams.vsdx` (editable shapes, glued connectors, and Visio Shape Data).
* **Audits**: `health_check_report.md` (`RT-001`–`RT-010` routing & L1–L7 checks) and dedicated `trunk_vlan_audit.md` / `trunk_mismatches.csv` (`TRK-001`–`TRK-007`, LAG & QinQ-aware).
* **Migration & Cutover**: `Network_Analysis.md`, `bom_hardware_sizing.csv` (port/PoE/optics rollup), `migration_cabling_matrix.csv`, `port_mac_endpoint_mapping.csv`, `cutover_runbook.md`, `validate_cutover.sh`, and cross-vendor `--target-vendor` translation configs.

---

## 6. Where Other Tools Are the Better Choice

Transparency matters. Net-Docu-Crawler is **not** trying to replace every tool in a network operations stack:

* **Need 24/7 SNMP polling, interface bandwidth graphs, syslog, and PagerDuty/Slack alerting?** Use [LibreNMS](https://www.librenms.org/) (open-source) or [Auvik](https://www.auvik.com) (commercial MSP SaaS).
* **Need an authoritative Source of Truth (DCIM/IPAM) for rack elevations, IP allocations, circuits, and automation state?** Use [NetBox](https://netboxlabs.com/) or [Nautobot](https://nautobot.com/).
* **Need mathematical, packet-level "what-if" firewall/ACL/BGP forwarding verification across hybrid multi-cloud?** Use [Batfish](https://batfish.org/) (open-source) or [Forward Networks](https://www.forwardnetworks.com) (commercial).
* **Need an enterprise multi-team digital twin with continuous compliance rules across 1,000+ devices?** Use [IP Fabric](https://ipfabric.io) or [NetBrain](https://www.netbrain.com).
* **Need lightweight, scheduled Git backups of running-configs across 100+ vendor OSes?** Use [Oxidized](https://github.com/ytti/oxidized).
* **Need a quick SNMP-backed web search for "which switchport is this MAC/IP plugged into right now?"** Use [Netdisco](https://netdisco.org/).

---

## 7. MSP & Enterprise Buyer Summary (TCO & Time-to-Value)

| Evaluation Criterion | **Net-Docu-Crawler** | Commercial SaaS (Auvik) | Enterprise Digital Twins (IP Fabric / NetBrain / Forward) | Open-Source Server Stack (LibreNMS / NetBox / Netdisco) |
| :--- | :--- | :--- | :--- | :--- |
| **Software License Cost** | **$0 (AGPLv3)** | Recurring per-device SaaS | High annual enterprise subscription | $0 (OSS) |
| **Infrastructure / Hosting Cost** | **$0** (runs on existing laptop/jump host) | Collector VM + SaaS fees | Dedicated VM cluster / appliances | Linux VM(s) + DB + backups + patching |
| **Time to First Topology & Audit** | **< 10 minutes** (install `.venv` + run CLI) | 15–30 minutes (deploy collector + cloud onboarding) | Days to weeks (procurement, appliance deploy, tuning) | Hours to days (server install, SNMP rollout, modeling) |
| **Data Residency & Air-Gap** | **100% local**; zero external calls | Cloud-hosted telemetry | On-prem appliance or cloud | 100% self-hosted |
| **Ideal Use Case** | MSP client onboarding, brownfield audits, hardware refreshes, pre/post-cutover verification | Ongoing multi-tenant MSP monitoring & RMM | Continuous enterprise assurance & Tier-3 incident response | Permanent in-house NMS and SoT |

---

## 8. Better Together: Complementary Pairings

Net-Docu-Crawler's structured JSON (`net_docu_crawler_dataset.json`), CSVs, and raw session logs make it an ideal **Day-0 discovery front-end** for permanent platforms:

1. **Net-Docu-Crawler + [NetBox](https://netboxlabs.com/) / [Nautobot](https://nautobot.com/)**: Run `--export-netbox` to emit ready-to-import bulk CSVs (`06_exports/netbox/`: `devices.csv`, `interfaces.csv`, `mac_addresses.csv`, `ip_addresses.csv`, `prefixes.csv`, `vlans.csv`, `cables.csv`), or add `--push-netbox` (`NETBOX_URL` / `NETBOX_TOKEN`) to idempotently populate a live NetBox 4.x REST API in minutes instead of weeks of manual rack-walking.
2. **Net-Docu-Crawler + [Containerlab](https://containerlab.dev)**: Run `--export-containerlab` to generate both a vendor-mapped `06_exports/containerlab/topology.clab.yml` digital twin and a zero-license public-image `topology.smoke.clab.yml` twin from your live crawl for instant pre-cutover testing.
3. **Net-Docu-Crawler + [Oxidized](https://github.com/ytti/oxidized) / [Ansible](https://docs.ansible.com/) / [Nornir](https://nornir.readthedocs.io/)**: Run `--export-inventory` (or `--export-all-peers`) to emit `oxidized_router.db`, `ansible_inventory.ini`, and `nornir_hosts.yaml` directly from discovered inventory.
4. **Net-Docu-Crawler + [LibreNMS](https://www.librenms.org/)**: Use Net-Docu-Crawler for pre-onboarding audits, trunk VLAN validation, and migration cutover baselines; hand off steady-state 24/7 polling and graphing to LibreNMS.
5. **Net-Docu-Crawler + [Batfish](https://batfish.org/)**: Capture live multi-vendor configs safely with Net-Docu-Crawler, then feed staged target configs into Batfish for mathematical ACL/routing "what-if" validation prior to cutover.

---

## 9. Official Project References

* **Commercial Discovery, Monitoring, Diagramming & Digital Twins**: [Auvik](https://www.auvik.com) · [Domotz](https://www.domotz.com) · [SolarWinds NTM](https://www.solarwinds.com/network-topology-mapper) · [SolarWinds NPM](https://www.solarwinds.com/network-performance-monitor) · [IP Fabric](https://ipfabric.io) · [NetBrain](https://www.netbrain.com) · [Forward Networks](https://www.forwardnetworks.com) · [Lansweeper](https://www.lansweeper.com/) · [ManageEngine OpUtils](https://www.manageengine.com/products/oputils/) · [ManageEngine OpManager](https://www.manageengine.com/network-monitoring) · [Paessler PRTG](https://www.paessler.com/prtg) · [Total Network Inventory](https://www.total-network-inventory.com) · [Lucidchart](https://www.lucidchart.com) · [Microsoft Visio](https://www.microsoft.com/microsoft-365/visio/flowchart-software) · [Spiceworks](https://www.spiceworks.com/) · [Advanced IP Scanner](https://www.advanced-ip-scanner.com/) · [Cisco FindIT](https://www.cisco.com/c/en/us/support/cloud-systems-management/findit-network-manager/series.html) · [Netgear Switch Discovery Tool](https://www.netgear.com/support/product/netgear-switch-discovery-tool/)
* **Open-Source NMS, SoT, Labs & Verification**: [Netdisco](https://netdisco.org/) ([GitHub](https://github.com/netdisco/netdisco)) · [LibreNMS](https://www.librenms.org/) ([GitHub](https://github.com/librenms/librenms)) · [NetXMS](https://www.netxms.org/) ([GitHub](https://github.com/netxms/netxms)) · [NeDi](https://www.nedi.ch/) · [NetBox](https://netboxlabs.com/) ([GitHub](https://github.com/netbox-community/netbox)) · [Nautobot](https://nautobot.com/) ([GitHub](https://github.com/nautobot/nautobot)) · [Containerlab](https://containerlab.dev/) · [Oxidized](https://github.com/ytti/oxidized) · [RANCID](https://shrubbery.net/rancid/) · [Ansible](https://docs.ansible.com/) · [Nornir](https://nornir.readthedocs.io/) · [Batfish](https://batfish.org/) ([GitHub](https://github.com/batfish/batfish))
* **Open-Source Switch Discovery, Port Mappers & Scanners**: [Nmap](https://nmap.org/) ([GitHub](https://github.com/nmap/nmap)) · [Masscan](https://github.com/robertdavidgraham/masscan) · [Switch Miner](https://sourceforge.net/projects/switchminer/) · [lldpd](https://lldpd.github.io/) · [LDWin](https://github.com/chall32/LDWin) · [natlas](https://github.com/MJL85/natlas) · [Scanopy](https://github.com/scanopy/scanopy) · [atlas-portmap](https://github.com/orionparker33/atlas-portmap) · [SwitchMap](https://github.com/gais3ric/switchmap) · [PortFinder](https://github.com/packetThrower/PortFinder) · [Network Topology Mapper](https://github.com/RafaDevpt/network-topology-mapper) · [NetCrawl](https://github.com/Wyko/netcrawl) · [NetCable](https://github.com/Joao-Monticelli/NetCable-v1)
* **Core Transport & Parsing Libraries Used by Net-Docu-Crawler**: [Netmiko](https://github.com/ktbyers/netmiko) · [Paramiko](https://www.paramiko.org/) · [netaddr](https://netaddr.readthedocs.io/)
