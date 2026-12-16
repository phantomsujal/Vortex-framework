# <p align="center" style="font-family: 'Times New Roman', serif; font-size: 16pt; font-weight: bold; letter-spacing: 0.5px;">PRE-PROJECT SYNOPSIS</p>

---

<p align="center" style="font-family: 'Times New Roman', serif;">

<span style="font-size: 16pt; font-weight: bold;">THE VORTEX FRAMEWORK</span><br>
<span style="font-size: 14pt; font-weight: bold;">An Automated Wireless Auditing, High-Fidelity Traffic Dissection, and Extensible Post-Exploitation Orchestration Suite</span>

<br><br>

<span style="font-size: 12pt;">
<b>A Pre-Project Synopsis Submitted in Partial Fulfilment of the Requirements for the Degree of</b><br>
<b>Bachelor of Technology in Computer Science & Engineering / Information Security</b>
</span>

<br><br>

<b>Submitted By:</b> [Candidate Name / Roll Number] &emsp;|&emsp; <b>Project Supervisor:</b> [Supervisor Name, Designation]<br>
<b>Department of Computer Science & Engineering</b> &emsp;|&emsp; [Institution / University Name]<br>
<b>Academic Year:</b> 2026–2027 &emsp;|&emsp; <b>Project Duration:</b> December 2026 – March 2027 (12–13 Weeks)

</p>

---

> [!NOTE]
> **Academic Formatting & Typographic Specifications**  
> This synopsis is prepared in accordance with institutional academic guidelines:
> * **Title & Major Headings:** 16 pt, Bold, Centered / Primary Section Headings.
> * **Subsections & Subheadings:** 14 pt, Bold, Left-Aligned.
> * **Body Text & Tabular Data:** 12 pt, Regular, 1.15 Line Spacing, Justified.
> * **Project Status:** Work In Progress / Proposed System (Pre-Implementation Phase).

---

## TABLE OF CONTENTS

1. [Abstract](#1-abstract)
2. [Problem Statement & Research Gap](#2-problem-statement--research-gap)
3. [Project Objectives](#3-project-objectives)
4. [Adaptive Scope & Extensibility Model](#4-adaptive-scope--extensibility-model)
5. [Contributions to Open Source & Cybersecurity Education](#5-contributions-to-open-source--cybersecurity-education)
6. [Literature Review & Comparative Analysis](#6-literature-review--comparative-analysis)
7. [Proposed System Architecture & Plugin Design](#7-proposed-system-architecture--plugin-design)
8. [Proposed System Execution Workflows](#8-proposed-system-execution-workflows)
9. [Data Flow Architecture (DFD Level 1)](#9-data-flow-architecture-dfd-level-1)
10. [Proposed Technology Stack & System Specifications](#10-proposed-technology-stack--system-specifications)
11. [Detailed Project Timeline & Milestone Schedule (12–13 Weeks)](#11-detailed-project-timeline--milestone-schedule-1213-weeks)
12. [Expected Deliverables & Impact Metrics](#12-expected-deliverables--impact-metrics)
13. [Ethical, Legal & Responsible Disclosure Compliance](#13-ethical-legal--responsible-disclosure-compliance)
14. [References](#14-references)

---

## 1. ABSTRACT

Wireless local area network (WLAN) auditing and post-exploitation security assessments are currently hindered by severe tooling fragmentation. Conducting an authorized assessment requires practitioners to manually coordinate multiple standalone command-line tools across independent terminals. This paradigm leads to frequent wireless adapter lockups, loss of session continuity between capture and exploitation phases, and unmanageable terminal output during live packet sniffing.

**The Vortex Framework** is proposed as a unified, modular, open-source penetration testing and educational orchestration suite. The system automates the multi-phase audit lifecycle:
1. Automated environment auditing, hardware validation, and blocker-process isolation.
2. Controlled WPA2-PSK 4-way handshake and PMKID acquisition paired with dictionary verification.
3. Resilient state restoration that guarantees the return of wireless interfaces to managed network mode and automated DHCP lease renewal.
4. Curated post-exploitation Man-in-the-Middle (MITM) analysis utilizing an intelligent terminal-based packet dissection engine with Wireshark-level protocol fidelity.

The framework features an **extensible plugin architecture** allowing security teams and academic researchers to register new audit modules and specialized workflows without altering the core pipeline. Vortex eliminates the high friction of wireless lab setups, protects hardware states, and serves as an open pedagogical platform for network security education.

**Keywords:** Wireless Network Security, IEEE 802.11, WPA2-PSK, Packet Dissection, Terminal User Interface, Extensible Framework, Cybersecurity Pedagogy, Open-Source Software.

---

## 2. PROBLEM STATEMENT & RESEARCH GAP

### 2.1 Critical Problem Domains

Standard wireless auditing methodologies rely on sequentially invoking disparate tools (such as `airmon-ng`, `wifite`, `bettercap`, and `tshark`). This workflow suffers from five critical failure modes:

| Identifier | Problem Domain | Root Technical Cause | Practical Consequence |
|:---|:---|:---|:---|
| **PS-01** | Interface Mode Lockup | Unhandled termination of background daemons (`wpa_supplicant`, `NetworkManager`) during monitor mode activation. | Wireless NIC becomes unresponsive; requires hard system reboot to restore connectivity. |
| **PS-02** | Credential Handoff Discontinuity | Handshake cracking tools execute independently from network management layers. | Operators must manually extract cracked passphrases, reconfigure `nmcli`, and re-authenticate by hand. |
| **PS-03** | Terminal Output Saturation | Standard packet sniffers stream unparsed Layer 2/3/4 broadcasts (mDNS, SSDP, raw UDP) to standard output. | Critical plaintext credentials, DNS queries, and session handshakes are drowned in noise. |
| **PS-04** | Headless Inspection Deficit | High-fidelity protocol visualization is restricted to desktop GUI applications such as Wireshark. | Headless cloud instances and remote SSH laboratory environments lack structured packet insight. |
| **PS-05** | Fragile Tool Orchestration | Existing automation scripts are tightly coupled, hardcoding specific commands without modular expansion points. | Adding modern audit capabilities (e.g., Rogue AP detection or BLE analysis) requires rewriting core scripts. |

### 2.2 Research Gap

Current security utilities exist as isolated point solutions: specialized attack scripts that terminate abruptly upon key recovery, or broad traffic sniffers that lack automated upstream wireless acquisition. There is an absence of an open, modular orchestrator capable of managing the transition from Layer 2 frame acquisition to Layer 7 packet inspection while guaranteeing interface recovery and supporting extensible workflow integration.

---

## 3. PROJECT OBJECTIVES

The proposed project targets the accomplishment of six specific engineering and research objectives over a 12–13 week timeline:

1. **Design an Idempotent Multi-Stage Orchestrator:** Develop an orchestration engine capable of coordinating environment preparation, wireless reconnaissance, network transition, and traffic analysis through deterministic state-machine logic.
2. **Implement Fail-Safe Signal and State Management:** Engineer an automated recovery mechanism that traps POSIX interrupts (`SIGINT`, `SIGTERM`, `ERR`) to ensure 100% restoration of network interfaces and system daemons under all exit conditions.
3. **Build a Wireshark-Fidelity Terminal Dissector:** Develop a streaming packet engine (`wireshark_stream.py`) leveraging TShark libraries to render real-time, noise-filtered, color-coded protocol streams matching standard Wireshark tabular schemas directly in headless terminals.
4. **Construct an Extensible Plugin Architecture:** Implement a dynamic module registry and standardized hook interface that permits seamless integration of future modules, custom caplets, and novel workflows without modifying the core orchestrator.
5. **Develop Dual-Channel Telemetry (CLI & Web):** Build a responsive, dark-mode web monitoring interface (Flask + Socket.IO) alongside the primary terminal interface to facilitate remote lab observation and instructor demonstrations.
6. **Publish Open Educational Curricula:** Release comprehensive laboratory worksheets, reproducible testbed scenarios, and multi-distribution setup scripts (`setup.sh`) to support hands-on academic training.

---

## 4. ADAPTIVE SCOPE & EXTENSIBILITY MODEL

To ensure long-term viability and accommodate continuous research developments, the project adopts an **Adaptive Scope Model**. The scope is divided into a verified baseline scope and a standardized pluggable extension scope.

```mermaid
graph TD
    subgraph Core Baseline Scope
        B1[Environment & Hardware Audit]
        B2[WPA2-PSK & PMKID Acquisition]
        B3[Automated Interface Recovery & DHCP]
        B4[ARP Spoofing & Credential Harvesting]
        B5[Wireshark Terminal Stream Dissector]
        B6[Dual CLI and Web Dashboard UI]
    end

    subgraph Pluggable Extension Scope [Dynamic Module Additions]
        E1[Rogue AP & Evil Twin Detection]
        E2[Captive Portal Extraction Engine]
        E3[Bluetooth Low Energy - BLE Recon]
        E4[Automated PDF/JSON Audit Report Generator]
        E5[Custom Protocol Parser Caplets]
    end

    Core Baseline Scope -->|Dynamic Module Loader| Pluggable Extension Scope
```

### 4.1 In-Scope Capabilities (Baseline)

* Automated hardware profiling and wireless chipset compatibility verification.
* Automated capture of WPA2 4-way handshakes and PMKID hashes using targeted deauthentication.
* Local dictionary attack orchestration using standardized and custom wordlists.
* Automated interface mode switching with multi-tiered fallback verification.
* Full-duplex Layer 2 ARP cache poisoning and selective SSLStrip credential harvesting.
* Real-time terminal protocol dissection for DNS, HTTP, TLS, ARP, ICMP, TCP, and UDP.
* Turnkey cross-distribution deployment for Debian, Ubuntu, Kali Linux, and Arch Linux.

### 4.2 Pluggable Extension Scope (Adaptable Additions)

The architecture is specifically engineered to accommodate upcoming and secondary modules without structural refactoring:
* **Rogue Access Point & Evil Twin Module:** Detection and containment of unauthorized access points mirroring enterprise SSIDs.
* **Captive Portal Automation Module:** Extraction and analysis of client authentication forms in guest wireless environments.
* **Bluetooth Low Energy (BLE) Reconnaissance:** Extension of the environment audit phase to catalog nearby wireless peripheral attack surfaces.
* **Automated Audit Reporting Engine:** Dynamic compilation of session PCAP logs, identified credentials, and network topologies into compliance-ready PDF and JSON documentation.

### 4.3 Explicit Out-of-Scope Constraints

* Automated exploitation of WPA3-SAE Dragonfly handshake protocol vulnerabilities.
* High-performance GPU-accelerated hash cracking (delegated to external distributed clusters).
* RF jamming, signal replay, and physical-layer radio frequency manipulation.
* Native execution on Microsoft Windows or macOS platforms due to kernel-level raw socket and driver divergence.

---

## 5. CONTRIBUTIONS TO OPEN SOURCE & CYBERSECURITY EDUCATION

### 5.1 Educational Value and Pedagogical Impact

* **Demystifying Low-Level Network Protocols:** Academic instruction frequently relies on conceptual diagrams or completely automated black-box penetration tools. Vortex bridges theoretical networking with practical inspection by surfacing each distinct phase: 802.11 management frames, EAPOL exchanges, ARP broadcast manipulation, and Layer 7 protocol transactions.
* **Elimination of Lab Infrastructure Failure:** In academic networking labs, student misconfigurations frequently leave wireless network cards in corrupted states, forcing instructors to spend class time troubleshooting operating system drivers. Vortex’s automated cleanup guarantees hardware stability across multi-user laboratory sessions.
* **Curated Academic Demonstration Workflows:** The framework introduces isolated workflows (such as *Direct Traffic Analysis* and *Instant Wireshark*) allowing professors to conduct focused 15-minute live classroom demonstrations of specific protocol behaviors without executing full attack sequences.
* **Turnkey Reproducibility:** Standardized installation routines and self-contained lab profiles enable students to deploy identical test environments on physical workstations or isolated virtual machines.

### 5.2 Open-Source Community Contributions

* **Resolution of Sniffer Output Clutter:** Bettercap’s standard terminal packet sniffing produces overwhelming raw broadcast logs. The Vortex project isolates its TShark-based streaming parser (`wireshark_stream.py`) as a standalone, reusable open-source command-line tool for the broader security community.
* **Modular Plugin Architecture:** By standardizing module interaction through configuration contracts and environment hooks, open-source contributors can author new attack techniques or telemetry filters without altering orchestrator logic.
* **Standardized Dataset Generation:** All audit sessions output cleanly structured PCAP traces, verified handshake captures, and metadata logs, providing the open research community with ground-truth datasets for intrusion detection and machine learning research.
* **Permissive Open Licensing:** The project will be published under the **MIT License**, permitting unrestricted academic, personal, and research application.

---

## 6. LITERATURE REVIEW & COMPARATIVE ANALYSIS

### 6.1 Academic Literature Review

1. **Analysis of 802.11 Protocol Vulnerabilities:** Vanhoef & Piessens (2017) demonstrated fundamental design flaws in the WPA2 4-way handshake state machine, showing that nonce retransmission enables cryptographic key reinstallation [1]. In 2018, Steube published methods for recovering the Pairwise Master Key Identifier (PMKID) from initial EAPOL frames, removing the requirement for active client deauthentication [2]. The Vortex Framework integrates both capture vectors to demonstrate modern wireless risk profiles.
2. **Man-in-the-Middle Topologies and Defenses:** Callegati et al. (2009) established a taxonomy of Layer 2 ARP cache poisoning and evaluated the effectiveness of SSL interception proxies [3]. Ornaghi & Valleri (2003) originally documented the implementation of bidirectional ARP redirection [4]. Vortex builds upon these foundational principles by providing structured, real-time protocol visualization of MITM transit traffic.
3. **Cybersecurity Educational Tooling:** Peterson & Shenoi (2021) established that effective instructional tools must minimize cognitive friction caused by complex command syntax while preserving deep visibility into underlying data structures [5]. Vortex explicitly implements these recommendations through automated workflow routing and structured terminal tables.

### 6.2 Feature and Capability Comparison

| Capability / Operational Feature | Wifite 2 | Bettercap | Wireshark GUI | Airgeddon | Vortex Framework (Proposed) |
|:---|:---:|:---:|:---:|:---:|:---:|
| Automated Handshake / PMKID Capture | Supported | Not Supported | Not Supported | Supported | **Fully Automated** |
| Automated Wireless Interface Recovery | Not Supported | Not Supported | Not Applicable | Partial | **Guaranteed (3-Stage Fallback)** |
| Automatic DHCP Lease Acquisition | Not Supported | Not Supported | Not Applicable | Not Supported | **Fully Automated** |
| Bidirectional ARP Spoofing / MITM | Not Supported | Supported | Not Supported | Supported | **Automated Profile Integration** |
| High-Fidelity Terminal Packet Dissection | Not Supported | Raw / Unfiltered | Desktop GUI Only | Not Supported | **Wireshark-Fidelity (TShark)** |
| Protocol-Specific ANSI Color Output | Not Supported | Not Supported | Supported (GUI) | Not Supported | **Supported (7 Protocol Classes)** |
| Real-Time Plaintext Credential Alerts | Not Supported | Supported | Not Supported | Not Supported | **Highlighted Visual Interception** |
| Dynamic Extensible Plugin Architecture | Not Supported | Caplet Scripts | Dissector Plugins | Bash Plugins | **Modular Plugin & Hook System** |
| Headless Web Monitoring Interface | Not Supported | Web UI (Manual) | Not Supported | Not Supported | **Lightweight Flask + Socket.IO** |
| Permissive Open-Source Licensing | GPL-2.0 | GPL-3.0 | GPL-2.0 | GPL-3.0 | **MIT License** |

---

## 7. PROPOSED SYSTEM ARCHITECTURE & PLUGIN DESIGN

### 7.1 Core Pipeline Architecture

The Vortex Framework is structured as a decoupled, layered system comprising four primary functional layers: Orchestration & Signal Management, Execution Modules & Pluggable Extensions, Packet Processing & Dissection, and Telemetry Presentation.

### Figure 1: Core System Architecture Pipeline
![Figure 1: Core System Architecture Pipeline showing the 4-stage pipeline from Environment Audit to Wireless Reconnaissance, Network State Transition, and Wireshark-Fidelity Post-Exploitation](./system_architecture_1791172321298.jpg)

### 7.2 Extensible Plugin and Hook Design

To accommodate custom security workflows, additional audit modules, and community contributions without modifying the core pipeline, Vortex incorporates a formal hook architecture and plugin loader.

### Figure 2: Extensible Plugin & Hook Architecture
![Figure 2: Extensible Plugin & Hook Architecture showing core pipeline, dynamic plugin registry, telemetry channels, and shared workspace stores](./vortex_plugin_architecture_hq.png)

### 7.3 Extensible Repository Organization

The repository layout is organized to support dynamic module additions, user-defined plugins, and independent execution of core components:

```
vortex-framework/
├── config.conf                    # Global runtime variables and module thresholds
├── setup.sh                       # Multi-distribution dependency provisioning script
├── vortex_orchestrator.sh         # Core orchestration engine and signal handling logic
├── modules/
│   ├── env_check.sh               # Stage 1: Hardware validation and environment profiling
│   ├── wifite_mgr.sh              # Stage 2: Blocker termination and handshake acquisition
│   ├── network_mgr.sh             # Stage 3: State restoration, AP authentication, DHCP polling
│   ├── bettercap_mgr.sh           # Stage 4: Caplet configuration and MITM supervisor
│   └── wireshark_stream.py        # Independent TShark packet dissector and terminal formatter
├── plugins/                       # Dynamic extension directory for community modules
│   ├── rogue_ap_detector.sh       # [Extension] Rogue AP and Evil Twin detection plugin
│   ├── captive_portal_audit.sh    # [Extension] Captive portal form harvesting plugin
│   ├── ble_scanner.py             # [Extension] Bluetooth Low Energy peripheral reconnaissance
│   └── report_generator.py        # [Extension] Automated PDF/JSON executive audit report generator
├── workspace/                     # Persistent session data storage
│   ├── handshakes/                # Captured .cap, .pcap, and .22000 hash files
│   └── logs/                      # Session packet dumps and discovered credential stores
└── web/
    ├── server.py                  # Flask server and Socket.IO terminal broadcaster
    └── public/                    # Clean dark-mode web application (HTML5/CSS3/JavaScript)
```

---

## 8. PROPOSED SYSTEM EXECUTION WORKFLOWS

### 8.1 Workflow Execution Flowchart

### Figure 3: Operational Workflow Execution Flowchart
![Figure 3: Operational Workflow Execution Flowchart showing multi-branch decision logic from environment auditing to Full Pipeline, Direct Analysis, Wi-Fi Reconnaissance, and Instant Wireshark modes](./workflow_flowchart_1791172334586.jpg)

### 8.2 Operational Workflow Specifications

The system defines four standardized execution pathways designed for diverse testing and instructional requirements:

```mermaid
graph TD
    Start([Launch Vortex Framework]) --> Env[Stage 1: Hardware & Environment Audit]
    Env --> Check{Validation Success?}
    Check -->|No| Terminate[Exit with Diagnostic Report]
    Check -->|Yes| Menu[Workflow Selection Interface]
    
    Menu -->|Workflow 1| WF1[Full Automated Pipeline]
    Menu -->|Workflow 2| WF2[Direct Traffic Analysis]
    Menu -->|Workflow 3| WF3[Wireless Reconnaissance Only]
    Menu -->|Workflow 4| WF4[Instant Wireshark Dissector]
    Menu -->|Extension| WF5[Registered Plugin Workflows]
    
    WF1 --> Post[Stage 4: Post-Exploitation & Dissection]
    WF2 --> Post
    WF3 --> Store[Save Handshake & Hash Files]
    WF4 --> Stream[Live Terminal Packet Dissection]
    WF5 --> PluginExec[Execute Dynamic Plugin Logic]
    
    Post --> Clean[Guaranteed Interface Recovery & Teardown]
    Store --> Clean
    Stream --> Clean
    PluginExec --> Clean
    Clean --> End([Session Complete & Safe State])
```

* **Workflow 1: Full Automated Pipeline:** Complete penetration audit. Executes pre-flight checks, acquires WPA2 handshakes, recovers managed mode, authenticates to the target network, requests a DHCP lease, and launches post-exploitation traffic dissection.
* **Workflow 2: Direct Traffic Analysis:** Classroom and defensive demonstration mode. Attaches immediately to an existing active wireless or wired network interface, bypassing Layer 2 cracking to demonstrate MITM mechanics and packet analysis.
* **Workflow 3: Wireless Reconnaissance Only:** Specialized wireless auditing mode. Focuses purely on channel analysis, client deauthentication, and EAPOL/PMKID handshake extraction.
* **Workflow 4: Instant Wireshark Dissector:** Standalone educational monitoring mode. Deploys the noise-filtered, colorized terminal dissector on any interface without conducting active network attacks.

---

## 9. DATA FLOW ARCHITECTURE (DFD LEVEL 1)

The system manages the transformation of network data across clear operational boundaries, as illustrated in the Level 1 Data Flow Diagram:

### Figure 4: Level 1 Data Flow Diagram (DFD)
![Figure 4: Level 1 Data Flow Diagram showing interactions between User, Orchestration Processes, Security Engines, and Persistent Data Stores](./data_flow_diagram_1791172346220.jpg)

### 9.1 Data Flow Entity Mapping

| Entity / Store | Entity Classification | Operational Function |
|:---|:---|:---|
| **Operator / Instructor** | External Entity | Initiates workflow selection, provides configuration overrides, inspects live telemetry. |
| **System Kernel Utilities** | External Entity | `nmcli`, `iw`, `airmon-ng`, `tshark`, `bettercap` executed as managed subprocesses. |
| **P-1.0: Environment Auditor** | Process | Interrogates kernel interfaces, validates raw socket privileges, parses wordlist paths. |
| **P-2.0: Recon Engine** | Process | Transitions interface to monitor mode, collects raw 802.11 frames, isolates EAPOL packets. |
| **P-3.0: State Transition Engine** | Process | Tears down monitor virtual interfaces, restarts `NetworkManager`, queries DHCP server. |
| **P-4.0: Dissection & MITM Engine** | Process | Injects ARP poison packets, captures transit frames, filters noise, formats tabular stream. |
| **D-1: Handshake Store** | Data Store | Local filesystem repository containing captured `.cap`, `.pcap`, and hash files (`workspace/handshakes/`). |
| **D-2: Credential Store** | Data Store | Structured text log recording discovered cleartext credentials and HTTP auth headers. |
| **D-3: PCAP Archive** | Data Store | Comprehensive, unfiltered packet captures preserved for post-session forensic analysis. |

---

## 10. PROPOSED TECHNOLOGY STACK & SYSTEM SPECIFICATIONS

### 10.1 Software Architecture & Dependencies

| System Component | Technology / Utility | Minimum Version | Technical Justification |
|:---|:---|:---:|:---|
| **Pipeline Controller** | GNU Bash | 5.0+ | Native Linux process orchestration, signal handling, and execution speed. |
| **Dissection Engine** | Python 3 | 3.8+ | Efficient string manipulation, regular expression parsing, and process streaming. |
| **Packet Engine** | TShark / Libpcap | 4.0+ | Industry-standard protocol dissectors supporting over 3,000 network protocols. |
| **MITM Orchestrator** | Bettercap | 2.32+ | High-performance Go-based ARP poisoning and dynamic caplet execution engine. |
| **Wireless Security Tool** | Wifite 2 / Aircrack-ng | 2.7+ / 1.7+ | Automated 802.11 channel hopping, packet injection, and PMKID capture. |
| **Interface Management** | NetworkManager (`nmcli`) | 1.30+ | Standardized Linux API for managed mode profiles and DHCP lease negotiation. |
| **Web Server** | Flask & Flask-SocketIO | 3.0+ / 5.3+ | Lightweight asynchronous event streaming to browser clients with minimal overhead. |
| **Web Presentation** | HTML5 / Vanilla CSS / ES6 | Modern Standards | Native browser execution without external build toolchain or heavy frameworks. |

### 10.2 Hardware & Testing Environment Requirements

* **Processing Unit:** Dual-Core x86_64 or ARM64 processor (2.0 GHz clock frequency or higher).
* **System Memory:** 4 GB physical RAM minimum (8 GB recommended for simultaneous capture and web streaming).
* **Secondary Storage:** 10 GB available SSD storage for operating system tools, wordlists, and PCAP archives.
* **Network Hardware:** Dedicated external USB wireless network adapter supporting **Packet Injection and Monitor Mode** (Chipsets: Atheros AR9271 / `ath9k_htc`, Realtek RTL8812AU / RTL8814AU, or Ralink RT3070).

---

## 11. DETAILED PROJECT TIMELINE & MILESTONE SCHEDULE (12–13 WEEKS)

The project will be executed over a structured **13-week development lifecycle** from **December 2026 through March 2027**, organized into five consecutive engineering phases.

### Figure 5: 13-Week Detailed Engineering Roadmap and Gantt Chart
![Figure 5: Detailed 13-Week Engineering Roadmap and Gantt Chart from December 2026 to March 2027 showing 5 phases, 17 work packages, and 5 key milestones](./vortex_gantt_chart_hq.png)

### 11.1 Detailed Mermaid Gantt Roadmap

```mermaid
gantt
    title The Vortex Framework — 13-Week Detailed Engineering Roadmap (Dec 2026 – Mar 2027)
    dateFormat YYYY-MM-DD
    axisFormat %d %b
    
    section Phase 1: Inception & Foundation (Wk 1–3)
    Literature Review & System Architecture Specification   :done,   t1_1, 2026-12-01, 7d
    Turnkey setup.sh & Multi-Distro Dependency Installer    :active, t1_2, 2026-12-08, 7d
    Stage 1: Environment Auditor & Hardware Profiler        :        t1_3, 2026-12-15, 7d
    Milestone 1: Environment Audit Validation Complete      :milestone, m1, 2026-12-21, 0d
    
    section Phase 2: Core Engine & Recovery (Wk 4–7)
    Stage 2: Wifite Integration & Blocker Process Killer    :        t2_1, 2026-12-22, 10d
    Stage 3: Network State Recovery Engine & DHCP Poller    :        t2_2, 2027-01-01, 10d
    Stage 4: Bettercap Supervisor & Caplet Template Engine  :        t2_3, 2027-01-11, 10d
    Core Orchestrator Integration & 4 Standard Workflows    :        t2_4, 2027-01-21, 7d
    Milestone 2: Pipeline Prototype v1.0 Functional         :milestone, m2, 2027-01-27, 0d
    
    section Phase 3: High-Fidelity Dissector (Wk 7–9)
    TShark Subprocess Integration & Streaming Buffer Layer  :        t3_1, 2027-01-25, 7d
    ANSI Protocol Colorization Engine (7 Protocol Classes)  :        t3_2, 2027-02-01, 7d
    Noise Suppression Filter & Real-Time Credential RegEx   :        t3_3, 2027-02-08, 7d
    Milestone 3: Standalone wireshark_stream.py Validated   :milestone, m3, 2027-02-14, 0d
    
    section Phase 4: Web UI & Educational Suite (Wk 9–11)
    Flask & Socket.IO Telemetry Streaming Backend           :        t4_1, 2027-02-12, 7d
    Dark-Mode Responsive Web Dashboard Frontend             :        t4_2, 2027-02-19, 7d
    Dynamic Module Plugin Hook Architecture Implementation  :        t4_3, 2027-02-23, 6d
    Educational Lab Scenarios & Student Manual Authoring    :        t4_4, 2027-02-26, 6d
    Milestone 4: Web Dashboard & Lab Suite Alpha Release    :milestone, m4, 2027-03-04, 0d
    
    section Phase 5: Testing, Documentation & Defense (Wk 11–13)
    Isolated Cyber-Range Penetration Testing & Fault Audits :        t5_1, 2027-03-01, 7d
    Comprehensive Technical Report & User Manual Completion :        t5_2, 2027-03-08, 7d
    Open-Source Code Release & Final Viva Voce Defense      :crit,   t5_3, 2027-03-15, 7d
    Milestone 5: Final Project Defense & Public Release     :milestone, m5, 2027-03-21, 0d
```

### 11.2 Sprint Work Packages and Verification Criteria

| Sprint / Week | Phase Focus | Key Technical Deliverables | Verification and Success Criteria |
|:---:|:---|:---|:---|
| **Weeks 1–2** | Foundation | Project repository setup, configuration schema (`config.conf`), and multi-distro `setup.sh`. | Automated dependency installation succeeds on clean Kali, Debian, and Ubuntu environments. |
| **Week 3** | Environment Audit | Development of `modules/env_check.sh` implementing raw socket checks, wireless card profiling, and wordlist detection. | Accurately detects compatible wireless hardware and displays clear remediation advice for missing drivers. |
| **Weeks 4–5** | Reconnaissance | Construction of `modules/wifite_mgr.sh` wrapper, process isolation (`airmon-ng check kill`), and PMKID capture logic. | Successfully captures WPA2 test handshake without terminal hangs or dangling processes. |
| **Week 6** | State Recovery | Implementation of `modules/network_mgr.sh` incorporating 3-tier fallback interface teardown and DHCP negotiation. | 100% verified recovery of managed mode interface following forced `SIGINT` interruption. |
| **Weeks 7–8** | MITM & Orchestrator | Construction of `modules/bettercap_mgr.sh` with automated caplet generation; integration into master orchestrator. | Deterministic execution of Workflow 1 through all four stages in an isolated laboratory subnet. |
| **Weeks 9–10** | Packet Dissector | Engineering of `wireshark_stream.py` leveraging TShark; implementation of ANSI color formatting and credential alerts. | Renders structured 7-column table with zero unparsed UDP noise; extracts test plaintext HTTP credentials in real time. |
| **Week 11** | Web UI & Plugins | Deployment of Flask/Socket.IO backend; dark-mode web console; implementation of dynamic module loader (`plugins/`). | Live packet stream renders concurrently in terminal and web browser with latency below 100 milliseconds. |
| **Week 12** | Educational Suite | Creation of 3 guided academic laboratory practical worksheets; stress-testing recovery hooks under edge conditions. | Independent undergraduate test user completes lab exercise without instructor intervention. |
| **Week 13** | Release & Defense | Finalization of academic project report, public open-source repository release under MIT license, project viva defense. | Successful live technical demonstration of the multi-workflow pipeline before academic committee. |

---

## 12. EXPECTED DELIVERABLES & IMPACT METRICS

### 12.1 Concrete Project Deliverables

1. **Vortex Master Orchestrator:** Fully documented POSIX Bash orchestration engine supporting 4 standard workflows and dynamic plugin registration.
2. **Standalone TShark Dissection Utility (`wireshark_stream.py`):** Open-source Python 3 utility for clean terminal packet analysis, reusable across independent security projects.
3. **Turnkey Deployment Suite (`setup.sh`):** Automated installer supporting major security and standard Linux distributions.
4. **Browser Telemetry Interface:** Responsive, lightweight Flask + Socket.IO dashboard for remote session monitoring and credential review.
5. **Academic Cyber-Range Curriculum:** Three structured laboratory exercises covering 802.11 security mechanics, ARP poisoning, and network defense strategies.
6. **Comprehensive Technical Documentation:** Academic project thesis, architecture documentation, and module development guidelines.

### 12.2 Measurable Performance Benchmarks

* **Execution Velocity:** Reduces average audit configuration and execution duration from **~25 minutes of manual terminal commands to under 4 minutes** of automated pipeline runtime.
* **Interface State Reliability:** Achieves a **100% success rate in wireless interface state restoration**, eliminating system reboots caused by locked monitor modes.
* **Visual Noise Reduction:** Filters out **more than 90% of non-actionable background broadcast packets** (such as mDNS, LLMNR, and SSDP) from the terminal stream while maintaining complete forensic capture in background PCAP files.
* **Educational Setup Efficiency:** Decreases initial student lab configuration and driver onboarding time by **greater than 75%** in undergraduate academic courses.

---

## 13. ETHICAL, LEGAL & RESPONSIBLE DISCLOSURE COMPLIANCE

> [!CAUTION]
> **Strict Regulatory and Legal Compliance Notice**  
> The Vortex Framework is proposed, designed, and developed strictly for **authorized educational training**, **defensive network analysis**, and **authorized security assessments in controlled laboratory environments**.

Operating wireless frame injection, deauthentication attacks, or Layer 2 Man-in-the-Middle packet sniffing on communications networks without explicit, prior, written authorization from the system owner is illegal under international and domestic cyber law:
* **India:** Sections 43, 66, 66C, and 66D of the **Information Technology Act, 2000**.
* **United States:** The **Computer Fraud and Abuse Act (CFAA)**, 18 U.S.C. § 1030.
* **United Kingdom:** The **Computer Misuse Act 1990**.
* **European Union:** Directives on Attacks Against Information Systems and **GDPR** Article 32.

To reinforce ethical use and prevent accidental or unauthorized operation, the framework incorporates mandatory safety controls:
1. **Explicit Operator Confirmation:** Transmission of active wireless deauthentication frames or ARP poisoning packets requires mandatory interactive confirmation.
2. **Diagnostic Warning Displays:** The framework visibly displays operating IP routing configurations, active MAC addresses, and legal disclaimers during initialization.
3. **Defensive Research Orientation:** All educational modules emphasize vulnerability mitigation, detection signature authoring, and secure network architecture design.

---

## 14. REFERENCES

1. Vanhoef, M., & Piessens, F. (2017). Key Reinstallation Attacks: Forcing Nonce Reuse in WPA2. *Proceedings of the 2017 ACM SIGSAC Conference on Computer and Communications Security (CCS '17)*, 1313–1328. https://doi.org/10.1145/3133956.3134027
2. Steube, J. (2018). *WPA-PBKDF2/PMKID Calculation from EAPOL First Frame*. Hashcat Technical Advisory. https://hashcat.net/forum/thread-7717.html
3. Callegati, F., Cerroni, W., & Ramilli, M. (2009). Man-in-the-Middle Attack to the HTTPS Protocol. *IEEE Security & Privacy*, 7(1), 78–81. https://doi.org/10.1109/MSP.2009.12
4. Ornaghi, A., & Valleri, M. (2003). *Man in the Middle Attacks*. Proceedings of BlackHat USA 2003.
5. Peterson, G., & Shenoi, S. (2021). *Advances in Digital Forensics XVII*. IFIP Advances in Information and Communication Technology, vol 612. Springer, Cham.
6. Combs, G., et al. (2024). *Wireshark Network Analysis and Protocol Dissection Reference (v4.4)*. Wireshark Foundation. https://www.wireshark.org/docs/
7. Evilsocket. (2023). *Bettercap: Extensible Framework for Network Reconnaissance and MITM Operations*. https://www.bettercap.org/
8. derv82. (2021). *Wifite 2: Automated Wireless Attack Suite*. GitHub. https://github.com/derv82/wifite2
9. IEEE Standards Association. (2024). *IEEE Standard for Information Technology - Telecommunications and Information Exchange Between Systems - Local and Metropolitan Area Networks: Wireless LAN Medium Access Control (MAC) and Physical Layer (PHY) Specifications (IEEE 802.11-2024)*.
10. National Institute of Standards and Technology (NIST). (2024). *Cybersecurity Framework (CSF) 2.0*. NIST Special Publication SP 1300. https://doi.org/10.6028/NIST.SP.1300

---

<br>

<p align="center" style="font-family: 'Times New Roman', serif; font-size: 12pt;">

<b>END OF PRE-PROJECT SYNOPSIS</b>

<br><br><br>

<b>Formal Submission Date:</b> ___________________________

<br><br><br>

________________________________________ &emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp; ________________________________________<br>
<b>Signature of Student / Candidate</b> &emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp; <b>Signature of Project Supervisor / Head of Department</b><br>
Department of Computer Science & Engineering &emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp;&emsp; Department of Computer Science & Engineering

</p>
