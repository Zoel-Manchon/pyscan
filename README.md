```
██████╗ ██╗   ██╗███████╗ ██████╗ █████╗ ███╗   ██╗
██╔══██╗╚██╗ ██╔╝██╔════╝██╔════╝██╔══██╗████╗  ██║
██████╔╝ ╚████╔╝ ███████╗██║     ███████║██╔██╗ ██║
██╔═══╝   ╚██╔╝  ╚════██║██║     ██╔══██║██║╚██╗██║
██║        ██║   ███████║╚██████╗██║  ██║██║ ╚████║
╚═╝        ╚═╝   ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
```

# pyscan

[![CI](https://github.com/Zoel-Manchon/pyscan/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Zoel-Manchon/pyscan/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Zoel-Manchon/pyscan/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/Zoel-Manchon/pyscan/actions/workflows/codeql.yml)
![Python 3.11+](https://img.shields.io/badge/Python-3.11_|_3.12_|_3.13-3776AB?style=flat-square&logo=python&logoColor=white)
![coverage](https://img.shields.io/badge/coverage-93%25-3FB950?style=flat-square)
![mypy strict](https://img.shields.io/badge/mypy-strict-2A6DB0?style=flat-square)
![OT Modbus - IEC-104 - S7comm - DNP3 - EtherNet/IP](https://img.shields.io/badge/OT-Modbus_--_IEC--104_--_S7comm_--_DNP3_--_EtherNet%2FIP-E8B339?style=flat-square)
![license MIT](https://img.shields.io/badge/license-MIT-2A3340?style=flat-square)



**A port scanner, an OT protocol identifier, a packet sniffer and an ICS
detection engine — all hanging off one small hexagon.**

https://github.com/user-attachments/assets/ad3e4071-137c-411f-9e3b-ee4022adcc8b

<p align="center"><sub>Narrated demo and automated test suite · 58 seconds</sub></p>

---

## At a glance

|  |  |
| --- | --- |
| **What it is** | Two products in one core. A **red-team-shaped** scanner (seven techniques, read-only identification of four OT protocols, CIDR sweep) and a **blue-team-shaped** monitor: an ICS intrusion detector over five OT protocols, a passive asset inventory and a baseline learned from normal operation, every alarm mapped to ATT&CK for ICS. Both are built on the same pure protocol codecs. |
| **The one idea** | The engine never changes. A new scan technique is a new file and one `@register` line. A new output format is one interface. A whole second product — the IDS — is a new rule module over decoders that already existed. |
| **Where the line is** | Probing (I/O) is kept apart from identifying (pure logic). The domain knows nothing about sockets, files, the terminal or Typer, so every rule and every codec is testable in memory. |
| **Built with** | Python 3.11+ · asyncio · Typer · rich · Textual. The console adds FastAPI, uvicorn and pywebview, and ships as `pyscan.exe`. scapy is optional: the raw SYN scan, and live capture on Windows and macOS. So is a Rust capture core (`pyscan-capture`): libpcap on its own thread, with a kernel filter, on every OS. |
| **Quality** | **972 tests** and 36 Rust tests, **94% coverage** (gated in CI, nothing excluded), `mypy --strict`, ruff, bandit, CodeQL and pip-audit on every push, across Linux, macOS and Windows. |
| **OT posture** | Read-only, and meant for simulators. On live ICS gear the scan can *be* the incident. |
| **Try it** | `pip install -e ".[desktop]"` then `pyscan desktop`, and follow the Lab screen. Or, in a terminal: `pyscan lab capture.pcap`, then `pyscan baseline learn capture-normal.pcap` and `pyscan monitor capture.pcap --baseline baseline.json` |

**Contents** — [What it does](#what-it-does) · [Quick start](#quick-start) ·
[The console](#the-console) ·
[Two products, one core](#two-products-one-core) · [Architecture](#architecture) ·
[How a scan flows](#how-a-scan-flows) · [How detection flows](#how-detection-flows) ·
[Where it sits on an OT network](#where-it-sits-on-an-ot-network) ·
[Detection rules](#detection-rules) · [Project layout](#project-layout) ·
[How to extend](#how-to-extend) · [Engineering](#engineering) ·
[Docker](#docker) · [Privileges](#privileges) · [Safety](#safety-and-legality)

---

## What it does

### Scanning

- **Async TCP connect scan** — unprivileged, concurrency-capped, fast.
- **SYN / half-open scan** — raw packets via scapy (`pip install pyscan[syn]`),
  IPv4 and IPv6, with a clear hint instead of a traceback when run without
  privileges.
- **UDP scan** — unprivileged, on asyncio datagram endpoints rather than a
  thread pool, with protocol-aware payloads (DNS, SNMP, NTP, DNP3, Modbus/UDP)
  so silent services actually answer.
- **Retries** — `--retries N` retransmits ports that stayed silent. Silence is
  not evidence: a dropped probe looks exactly like a filtered port.
- **Banner grabbing and version detection** — reads what services volunteer,
  nudges web servers with a `HEAD`, then identifies them with a pure,
  regex-driven fingerprint engine (`OpenSSH 9.6p1`, `nginx 1.24.0`, …).
- **Host discovery and CIDR sweep** — TCP-ping a range, then inventory the
  hosts that answered. `--max-rate` caps probes per second across the **whole
  sweep**, not per host.
- **IPv4 and IPv6 throughout**, with non-blocking DNS resolution.

### OT / ICS identification — read-only, simulators only

- **Modbus/TCP** — vendor / product / firmware, via the device-ID object.
- **IEC 60870-5-104** — liveness, via a TESTFR keepalive.
- **S7comm** — module order number (MLFB) and firmware version, via an SZL read.
- **EtherNet/IP** — vendor, product name and code, revision and serial, via one
  CIP ListIdentity.

### Capture and detection

- **Packet sniffer** — decodes **pcap and pcapng** (Wireshark's default format),
  classic captures in either byte order and at microsecond or nanosecond
  resolution, streaming so a multi-gigabyte capture does not become
  multi-gigabyte memory. Ethernet, 802.1Q, Linux cooked capture, IPv4, IPv6 with
  extension headers, TCP, UDP, ICMP, ICMPv6, ARP.
- **OT intrusion detection** — `pyscan monitor` watches Modbus, IEC-104,
  S7comm, DNP3 and EtherNet/IP (with the CIP services it carries) against a
  baseline of who is allowed to drive the process, and raises severity-rated
  alerts mapped to MITRE ATT&CK for ICS, each with the action a responder should
  actually take.
- **Passive inventory** — every device that sends OT traffic, from the traffic
  alone: address, MAC and maker (from a curated table of ICS vendors' MAC
  prefixes shipped with pyscan; nothing is downloaded), the protocols it speaks,
  whom it talks to, and the role it plays (PLC, HMI, engineering workstation),
  with the evidence for it. Identity and firmware are read off the replies
  other stations already asked for: Modbus device identification, the S7 SZL
  and EtherNet/IP ListIdentity. A new device, a new protocol, or a changed
  identity or firmware is an alarm.
- **A learned baseline** — `pyscan baseline learn` watches a capture of normal
  operation and records who talks to whom, over which protocol, and how
  (read, write, program, mode change, diagnostics). The monitor then alarms on
  whatever departs from it: a new talker pair, an operation a pair never did,
  a write from a station that never wrote. It also suggests which stations are
  the HMI and the PLCs, so `--hmi` becomes optional.
- **Known vulnerabilities** — `pyscan cve import` reads the NVD's CVE feeds and
  CISA's known-exploited catalog from files carried in, never from the
  network. Each identified device is then matched by its vendor, product and
  firmware, with what the match rests on and the known-exploited ones first.
  [How it matches](#known-vulnerabilities).
- **SIEM forwarding** — pyscan is not a SIEM; it feeds the one a SOC already
  runs (Splunk, Sentinel, Elastic, QRadar, Wazuh). `--siem` streams every alert
  as CEF, or as JSON with ECS field names, over syslog (UDP or TCP) or into a
  file a log shipper tails. A slow or dead SIEM costs a counter, never
  detection. `pyscan siem test` sends one sample event first and shows the
  exact line, and the command centre gives the link its own faceplate.
  [Samples below](#forwarding-alerts-to-a-siem).
- **Two TUIs** — a live scrolling packet view, and an OT command centre laid
  out like the HMI it watches: an annunciator that lights one tile per alarm
  priority, an evidence timeline, and a one-keystroke (F8) Markdown incident
  report.
- **One visual language** — the CLI and both TUIs share one palette
  (`adapters/output/theme.py`) built on the high-performance HMI rule: normal
  is grey, and colour means an alarm. A closed port is never red.
- **A practice lab** — `pyscan lab` writes two captures of the same plant, a
  normal shift to learn from and a full attack, built from the standard library
  alone.

### One console for all of it

- **`pyscan desktop`** — every feature above in one window. Alarms are
  acknowledged and annotated, the inventory grows from every scan, and the
  incident report is written from the run. It also ships as `pyscan.exe`.
- **`pyscan server`** — the same console served to browsers, for a team:
  each person signs in with their own account, or through the organisation's
  identity provider, and their role decides what they may do.
- **`pyscan sensor`** — pyscan without a screen beside a SPAN port at another
  site, reporting alarms, inventory and learned baselines to one console over
  mutual TLS. It only listens, and keeps what it finds on disk while the link
  is down.
- **Safe by construction** — loopback, a secret for each session, a `Host`
  check and no CORS. Served, every request carries a role and every route
  names the permission it needs. Nothing transmits without the operator's
  confirmation, and every transmission is audited. [The console](#the-console) explains how.

---

## Quick start

```bash
pip install -e ".[dev,tui]"     # or: make dev
pytest -q                        # 972 tests (8 need the Rust core), 94% covered
```

### The offline demo — no network, no privileges, sixty seconds

```bash
pyscan lab capture.pcap                       # an attack, and a normal shift beside it
pyscan monitor capture.pcap \
    --hmi 10.10.30.10 --plc 10.10.30.21,10.10.40.7
```

```
 ▼ MEDIUM    22:13:26  10.10.30.142 → 10.10.30.21  Modbus  New connection (SYN) to OT port 502
             ATT&CK: T0846 Remote System Discovery
             Action: Unexpected talker reaching OT. Watch it: this is the prelude.
 ▼ MEDIUM    22:13:27  10.10.30.142 → 10.10.30.21  Modbus  Reconnaissance - FC43 Read Device Identification
             ATT&CK: T0888 Remote System Information Discovery
             Action: Enumeration usually precedes the write. Track this source now.
 ◆ CRITICAL  22:13:30  10.10.30.142 → 10.10.30.21  Modbus  WRITE to the process - FC6 Write Single Register
             ATT&CK: T0855 Unauthorized Command Message / T0836 Modify Parameter
             Action: Confirm the source is not the HMI, then isolate it. Do NOT reboot the PLC.
 ◆ CRITICAL  22:13:33  10.10.30.142 → 10.10.40.7  IEC-104  CONTROL COMMAND - C_SC_NA single command
             ATT&CK: T0855 Unauthorized Command Message
             Action: A legitimate command from an illegitimate source is the Industroyer signature.

Summary ──────────────────────────────────────────────────────────────────────────────────────────
15 OT packets reviewed, 9 alerts raised
◆ 3 CRITICAL   ▲ 2 HIGH   ▼ 4 MEDIUM   ○ 0 INFO
Hostile sources: 10.10.30.142
```

Severity is coded three ways, the way an ISA-18.2 alarm indicator is: colour,
shape (◆ ▲ ▼ ○) and text, so it still reads on a monochrome terminal or to a
colour-blind analyst. Everything that is not an alarm stays grey. On a console
that cannot encode the shapes, ASCII stand-ins take their place.

Then open the command centre over the same capture:

```bash
pyscan monitor capture.pcap --tui
```

### Scanning

```bash
pyscan scan scanme.nmap.org -p 22,80,443           # connect scan + banners + version
pyscan scan scanme.nmap.org --top-ports 100        # the 100 most common ports
pyscan scan scanme.nmap.org -p 1-1024 --csv out.csv
pyscan scan scanme.nmap.org -p 22,80 --retries 2   # retransmit silent ports
pyscan scan example.com -p 443 --ipv6              # prefer the AAAA record

pyscan scan scanme.nmap.org -p 22,80,443 --type syn       # half-open (needs root/Npcap)
pyscan scan 8.8.8.8        -p 53,123     --type udp --all # UDP with protocol-aware probes
```

### Sweeping a network

```bash
pyscan sweep 192.168.1.0/24
pyscan sweep 192.168.1.0/24 --detail               # + per-host port tables
pyscan sweep 10.0.0.0/28 --json net.json           # machine-readable inventory
pyscan sweep 10.10.30.0/24 --max-rate 5            # 5 probes/sec across the whole sweep
```

### OT identification — simulators and lab gear only

```bash
pyscan scan 127.0.0.1 -p 502  --type modbus  --max-rate 5
pyscan scan 127.0.0.1 -p 2404 --type iec104
pyscan scan 127.0.0.1 -p 102  --type s7comm
```

### Capture and monitoring

```bash
pyscan sniff capture.pcapng                        # pcap or pcapng
pyscan sniff capture.pcapng --proto tcp --count 50
pyscan sniff capture.pcapng --tui
sudo pyscan sniff --live --iface eth0 --tui        # live capture (root / Administrator)

pyscan monitor capture.pcapng --hmi 10.10.30.10 --report incident.md
sudo pyscan monitor --live --iface eth0 --tui      # the command centre, live
```

#### Learning the baseline instead of declaring it

`--hmi` asks you to know which station drives the process. Often nobody is
sure. Learn it from a capture of a normal shift instead, then watch for what
departs from it:

```bash
pyscan baseline learn normal.pcapng --out baseline.json   # the matrix, and the roles it suggests
pyscan monitor capture.pcapng --baseline baseline.json    # no --hmi: the learned stations stand in
pyscan monitor --live --iface eth0 --baseline baseline.json --tui
```

`baseline learn` prints the communication matrix and the role it infers for
each address, with the evidence. On the lab's normal shift:

```
Suggested roles  from what each address did, not from its name ────────────────
Address       Role                      Device                        Evidence
10.10.30.10   HMI                       Dell                          Polls: sent 39 reads and 2 writes,
                                                                      nothing that changes logic
10.10.30.15   Engineering workstation   Intel                         Sent 1 program or mode-change operation
10.10.30.21   PLC                       Schneider Electric BMX P34    Answers Modbus requests on its server port
                                        2020 3.1
```

Against it, the attack raises what no rule can, because no rule knows what is
normal here. The engineering workstation's first ever write is one:

```
 ▼ MEDIUM    22:13:26  10.10.30.142  Inventory  New asset on the OT network: 10.10.30.142
             Action: Find out what this device is and who connected it. If nobody can say, isolate its port.
 ◆ CRITICAL  22:13:41  10.10.30.15 → 10.10.30.21  Modbus  Not in the learned baseline: a write from
             a source that never wrote - FC6 Write Single Register
             ATT&CK: T0855 Unauthorized Command Message

Learned baseline: 14 deviations, 5 assets seen
```

`--hmi` and `--plc` still work, and win over what the file suggests. Learn on
a capture you believe is clean: the baseline trusts what it sees. Review the
matrix before you rely on it.

With the optional Rust capture core installed (`pip install ./rust/pyscan_capture`,
see [Privileges](#privileges)), `--live` captures through libpcap on every OS
and filters in the kernel. By default only the OT ports reach pyscan:

```bash
pyscan monitor --live --iface Ethernet             # Windows: the name Windows shows
sudo pyscan sniff --live --bpf "" --tui            # every packet, no filter
sudo pyscan monitor --live --bpf "tcp port 502"    # a filter of your own
pyscan sniff --live --backend scapy --tui          # pick a back end: auto, rust, af_packet, scapy
```

#### Forwarding alerts to a SIEM

```bash
pyscan siem test udp://10.10.50.5:514              # one sample event: the exact line, and whether it got there
pyscan monitor capture.pcapng --hmi 10.10.30.10 --siem udp://10.10.50.5:514
pyscan monitor capture.pcapng --hmi 10.10.30.10 --siem tcp://10.10.50.5:601 --siem-format json
pyscan monitor capture.pcapng --hmi 10.10.30.10 --siem-file alerts.jsonl   # for Filebeat or a Splunk forwarder
```

Every alert the console shows is also sent. Over UDP or TCP each one is an
RFC 5424 syslog message, and TCP puts one event per line. A file gets the bare
event, one per line. The format is CEF unless you ask for JSON or the file ends
in `.json` or `.jsonl`. The run ends with what went where: sent and failed per
destination, and what to check if some did not arrive. In `--tui`, the SIEM
faceplate beside the alarm list takes a destination, sends a test event and
counts live; it stays grey while forwarding works and turns orange when it
does not.

A Modbus write from the lab capture, as CEF over syslog:

```text
<34>1 2023-11-14T22:13:30.512Z ot-sensor-01 pyscan 4242 alert - CEF:0|pyscan|pyscan|0.1.0|Modbus-T0855-T0836|WRITE to the process - FC6 Write Single Register|10|rt=1700000010500 src=10.10.30.142 dst=10.10.30.21 app=Modbus msg=WRITE to the process - FC6 Write Single Register cs1Label=ATT&CK technique cs1=T0855,T0836 cs2Label=ATT&CK tactic cs2=Impair Process Control cs3Label=Recommended action cs3=Confirm the source is not the HMI, then isolate it. Do NOT reboot the PLC; coordinate any restoration with operations.
```

The same alert as JSON with ECS field names:

```json
{"@timestamp":"2023-11-14T22:13:30.500Z","message":"WRITE to the process - FC6 Write Single Register","event":{"kind":"alert","category":["intrusion_detection","network"],"type":["info"],"severity":10,"dataset":"pyscan.alert"},"rule":{"id":"Modbus-T0855-T0836"},"source":{"ip":"10.10.30.142"},"destination":{"ip":"10.10.30.21"},"network":{"protocol":"modbus"},"threat":{"framework":"MITRE ATT&CK for ICS","technique":{"id":["T0855","T0836"],"name":["Unauthorized Command Message","Modify Parameter"]},"tactic":{"name":["Impair Process Control"]}},"observer":{"vendor":"pyscan","product":"pyscan","version":"0.1.0","type":"ids"},"pyscan":{"severity":"CRITICAL","recommended_action":"Confirm the source is not the HMI, then isolate it. Do NOT reboot the PLC; coordinate any restoration with operations."}}
```

Severity is the same number in both: CRITICAL 10, HIGH 8, MEDIUM 5, INFO 1.
The signature (`Modbus-T0855-T0836`) is protocol plus techniques, so a
correlation rule can key on it. A deviation from the learned baseline and an
inventory change say which they are: in the signature
(`deviation-Modbus-T0855`, or `asset-Modbus-T0839` for a changed firmware), in
CEF's `cat` and in the JSON's `pyscan.category`. An inventory change concerns
one device, so it carries no destination. Text that came from a device is made
inert and then escaped for CEF, so a hostile PLC can neither forge a field nor
split one event into two.

> **Only use this on hosts you own or are authorised to test.**
> `scanme.nmap.org` exists precisely for practice.

### A Modbus target to scan

`tools/modbus_sim.py` is a self-contained Modbus/TCP simulator — a fake
energy-substation RTU — so the OT scanner has something real to identify.

```bash
pip install -e ".[lab]"                            # installs pymodbus
python tools/modbus_sim.py                         # listens on 127.0.0.1:5020
pyscan scan 127.0.0.1 -p 5020 --type modbus        # -> pyscan-lab VPLC-01 1.4.2
```

---

## The console

Everything above is also in one interface. `pyscan desktop` opens it in its own
window. It follows the same HMI rule as the TUIs: grey while everything is
normal, colour only for an alarm, and severity shown as colour, shape and word
together.

```bash
pip install -e ".[desktop]"     # FastAPI, uvicorn and pywebview (Edge WebView2 on Windows)
pyscan desktop                  # the console in its own window
pyscan desktop --browser        # the same console in your default browser
```

| Screen | What it is for |
| --- | --- |
| Overview | What this computer can capture with, whether Npcap is installed, open alarms, the SIEM link, recent runs |
| OT monitor | The command centre: replay a capture or watch an interface against the learned baseline, a declared one, or both. Alarms from the rules, the baseline and the inventory are acknowledged, closed and annotated, filtered by kind, and an evidence timeline records each step. A deviation someone planned is accepted into the baseline from its alarm |
| Inventory | Every device on the OT network, merged from its own traffic (passive) and from scans and sweeps (active), each fact marked with where it came from. A faceplate per device: its role and the evidence, identity and firmware, MAC and maker, whom it talks to, and its changes |
| Baseline | The learned communication matrix as a grid of talkers and devices, with each class of operation and the open deviations marked on it. Learn a new version from a capture or from the wire for a set number of minutes, see the suggested roles and every version, and review the deviations |
| Sensors | The sensors at other sites: whether each is reporting, what it watches, its alarms and what waits in its spool. Add one with a one-time token, ask one to learn its site's baseline, revoke one |
| Captures | Open pcap and pcapng files, read them a page at a time with a filter, a packet's fields and its hex, and record live traffic |
| Scan | One host: technique, ports, pacing, retries and banners, with live progress |
| Sweep | A network of up to a /16, with discovery. What it finds joins the inventory |
| SIEM | Forwarding destinations, each with its counters, plus a test event that shows the exact line sent |
| Reports | Markdown incident reports written from a monitor run, which you can copy, save or download |
| Lab | Two practice captures of one plant, in seven steps: learn the baseline from the normal shift, replay the attack against it, acknowledge or accept, check the controllers against a practice feed of advisories, write the report, test the SIEM |
| Vulnerabilities | Which published advisories name a device of the inventory, from NVD and CISA feeds imported as files. Known exploited first, each match saying whether the firmware is affected or needs checking. The Inventory faceplate shows the worst one. See [Known vulnerabilities](#known-vulnerabilities) |
| Users | On a served console, for administrators: who may sign in and with which role. Add an account, change a role, reset a password, sign someone out, disable an account. Make and revoke the service tokens other programs read the API with |
| Data | For administrators: how big the database and the captures are, how long each kind of data is kept, the last purge and "Purge now", and the commands that back the console up and restore it |

`Alt+1` to `Alt+9`, and `Alt+0` for Reports, move between the first ten; the
Lab, Vulnerabilities, Users and Data are one click on the bar. When the window is too
narrow for every display, the bar scrolls sideways and keeps the current one in
view. On a served console, the bar and each
display show only what the signed-in role may do: a viewer sees no Scan, no
Sweep and no acknowledge button. Once sensors report from more than one site,
Inventory and Baseline show a site picker, and the monitor filters and tags its
alarms by site.

The CLI and the two TUIs stay as they are. The console is a third front end on
the same core, not a replacement.

### Two ways to run it

**`pyscan desktop`** is for one analyst on one computer. The engine and its API
start on 127.0.0.1, on a port the system picks, with a secret made for that
launch, and the window opens on them. Closing the window stops every job.
Captures open where they lie on disk, so a large file is never uploaded, and
reports are saved through the system's Save dialog.

**`pyscan server`** serves the same console to browsers, for a team:

```bash
pip install -e ".[server]"
pyscan server                                   # 127.0.0.1:8750; prints the administrator's link
pyscan server --host 10.10.50.20 --allow-host pyscan.plant.example \
    --tls-cert cert.pem --tls-key key.pem       # reachable by name, over HTTPS
```

Listening on every address requires `--allow-host` with the name browsers will
use. Without TLS, pyscan warns that passwords and the launch link cross the
network in clear text.

### Accounts and roles

On a served console everyone signs in at `/login` with an account of their
own. The link `pyscan server` prints at start-up signs in as administrator:
it carries a secret made for that launch, so treat it like a password. It is
how the first accounts are added, and the way back in for whoever can read the
server's output.

Administrators manage accounts on the Users display, or from the command line
on the console's machine:

```bash
pyscan users add ana.garcia --role operator     # prints a one-time password, shown once
pyscan users add marc --role admin --password-stdin < first-password.txt
pyscan users list                               # role, how each signs in, last sign-in, state
pyscan users set-role ana.garcia analyst
pyscan users reset-password ana.garcia          # a new one-time password; her sessions end
pyscan users disable ana.garcia                 # signed out now; nothing she did is removed
pyscan users enable ana.garcia
pyscan users sign-out ana.garcia                # ends her open sessions; the account stays as it is
```

A one-time password works once: at the first sign-in the person chooses their
own, and can do nothing else until they have. A role change, a reset or a
disable reaches the person's open sessions at once from the Users display, and
within 15 seconds from the command line. The last enabled administrator cannot be
demoted or disabled.

| Role | May |
| --- | --- |
| Viewer | Read everything: alarms, inventory, baseline, captures, reports. Changes nothing |
| Operator | A viewer who also works the alarms (acknowledge, close, annotate), replays, watches, records and writes reports |
| Analyst | An operator who also sets the baseline (learn, accept a deviation), the captures, SIEM forwarding, webhooks and sensor learning, and works remediation tasks |
| Engineer | An analyst who may also scan and sweep: the only role that puts packets on a network |
| Administrator | Everything, plus accounts, enrolling and revoking sensors, the audit log, and accepting a risk on a remediation task |

Every route of the API names the permission it needs, and a test fails if one
does not. The page hides what a role cannot do, but the engine is what
refuses it, with `403` and the permission it needs. The desktop window has no
accounts: it is the person at its keyboard, with every permission.

#### Service tokens

Another program (a SIEM, a SOAR, a CMDB) reads the API with a service token
of its own rather than someone's account. An administrator makes one on the
Users display or on the console's machine:

```bash
pyscan users token add siem --role viewer --days 365   # prints the token once: pyscan_...
pyscan users token list                                # role, when it ends, last used and from where
pyscan users token revoke siem                         # refused from now on, its event stream included
```

The program sends it as `Authorization: Bearer pyscan_...` on `/api/v1/...`,
and may open the event WebSocket with it. A token holds the role it was made
with, and only a viewer, operator or analyst: never one that scans, sweeps or
manages accounts. It lasts 1 to 730 days, or until it is revoked, and works
for the API only, never for the page. Making and revoking one is in the audit
log, and so is anything it changes, under the token's name; the Users display
shows when each was last used and from where.

#### Single sign-on

A served console can also take sign-ins from the organisation's identity
provider over OpenID Connect (Entra ID, Okta, Keycloak and the like). Register
a confidential client with the provider, with the redirect URI `pyscan server`
prints, then:

```bash
export PYSCAN_OIDC_CLIENT_SECRET=...            # or --oidc-client-secret-file FILE
pyscan server --host 10.10.50.20 --allow-host pyscan.plant.example --tls-cert cert.pem --tls-key key.pem \
    --oidc-issuer https://login.plant.example/realms/ot --oidc-client-id pyscan-console \
    --oidc-role ot-operators=operator --oidc-role ot-engineers=engineer --oidc-role ot-admins=admin \
    --oidc-label "Plant ID"
```

The sign-in page then offers "Sign in with Plant ID". The role comes from the
groups in the ID token (`--oidc-role-claim` names another claim): the highest
mapped role wins, and it is read again at every sign-in, so it follows the
provider. Someone with no mapped group is refused, and the refusal is audited.
An account is made the first time a person signs in, keyed to the provider's
subject, not to a name that can be reused. Its password is the provider's
business: on the Users display such an account can only be disabled.

### How the local API is protected

The console can transmit: a scan or a sweep puts packets on a network. So a
web page the user happens to visit must never be able to drive it through
127.0.0.1. Browsers will send requests to loopback on a page's behalf, so every
HTTP and WebSocket request is checked (`server/security.py`):

- **Loopback, on a random port.** `pyscan desktop` binds 127.0.0.1 and lets the
  system choose the port.
- **A secret for each session.** The launch link's token is 256 bits, made
  fresh on each start. Opening the link, or signing in, makes a session with
  two secrets: an `HttpOnly`, `SameSite=Strict` cookie that serves the page,
  and a key the page reads from itself. Every `/api` call must present that
  key as a `Bearer` header, because a browser attaches a cookie on a page's
  behalf but never a header. A WebSocket offers the key as a subprotocol.
- **The `Host` header must name this console.** That defeats DNS rebinding,
  where an attacker's domain is re-pointed at 127.0.0.1.
- **No CORS.** Another origin can neither read a response nor send the header.
  When a browser sends an `Origin`, it must be the console's own, which also
  stops cross-site WebSocket hijacking.
- **Every transmission needs consent, and each one is audited.** A scan or
  sweep request is refused with `428` and a plan until the UI shows that plan
  and the operator confirms it. The plan lists the targets, the address and
  port counts, the most probes it can send, and a caution when it reaches OT
  ports. The `audit` table records what was done, when, from where and on
  which targets.
- **Changing the baseline is the same.** Learning a version and accepting a
  deviation need the configure permission. An accept is refused with `428` and
  the edge it would add until the operator confirms it. It writes a new version
  and never edits an old one, and the audit records who accepted what.
  Learning only listens: it sends nothing.
- **Device text is inert.** Anything that came off the network is rendered with
  `textContent`, never as HTML. The page's Content Security Policy allows no
  inline script or style, and a test fails if a module uses an HTML sink.

### How sign-in is protected

A served console is reachable by everyone on its network, so its accounts are
built on the assumption that someone will try them (`server/accounts.py`,
`server/oidc.py`):

- **Passwords are hashed with scrypt** (N=2^15, r=8, p=1), a salt each, and
  compared in constant time. The policy follows NIST SP 800-63B: at least 12
  characters, up to 1,024, no composition rules, and not the account's name.
- **Nobody picks a password for someone else.** Adding an account or resetting
  one makes a one-time password from an alphabet without look-alikes. Until
  the person has chosen their own, their session can do nothing else.
- **Guessing is slowed down.** After 5 failures for one name in 15 minutes, or
  20 from one address, each attempt waits, 30 seconds at first and doubling up
  to 15 minutes. A wrong name and a wrong password get the same answer after
  the same work, so the answer never says which names exist.
- **Signing in needs the console's own `Origin`**, so another site cannot sign
  a browser in to an account of its choosing.
- **Sessions end, and survive a restart.** One is idle for at most 8 hours (a
  shift) and lasts at most 12. The database keeps only the SHA-256 of each
  session's cookie and key, never the secrets, so a restarted console signs
  nobody out and a copy of the database signs nobody in. Signing out,
  disabling an account, resetting its password or changing its role reaches
  its open pages and its live updates at once, from the command line too.
  Every sign-in, refusal and sign-out is in the audit log.
- **Service tokens are kept as hashes too**, shown once, and named in the
  audit log for whatever they change. A revoked or expired one is refused at
  its next request, and an open event stream ends within one heartbeat.
- **Single sign-on is the authorization code flow with PKCE.** The state lives
  in its own `HttpOnly` cookie for ten minutes, and the ID token must carry the
  nonce sent with it. The token's signature is checked against the provider's
  published keys (RS256 or ES256 only, the key's type matching the algorithm;
  `none` and shared-secret algorithms are refused), and so are its issuer,
  audience, expiry and subject. The provider must be `https://`, every answer
  from it is size-capped, and a key the console has not seen fetches the key
  set again at most every 10 seconds.
- **Two-factor sign-in is built in** (`server/totp.py`, RFC 6238). Under the
  account menu, "Two-factor sign-in" shows a QR code for any authenticator
  app. The console draws the code itself (`server/qr.py`), so the secret never
  goes to a web service. The first good code turns it on and shows ten
  recovery codes once. Only their SHA-256 is kept, and each works once. A code
  is good for its 30 seconds and one step either side, and only once: a code
  read over a shoulder cannot be used again. Wrong codes count against the same
  limits as wrong passwords. On the Users display an administrator can require
  it of administrators or of everyone; until such an account sets it up, its
  session can do nothing else. A lost phone is `pyscan users mfa reset NAME`,
  or "Reset two-factor" on the Users display, which also ends the account's
  sessions. SSO accounts are left to the identity provider's own MFA.
  Every step (start, enable, recovery code used, refusal, reset, policy) is
  audited.
- **The launch link is the one door that needs no account.** It changes at
  every start, and is printed only to the server's own output.

### Sensors at other sites

One console can watch several plants. A **sensor** is pyscan without a
screen, on a small machine beside a SPAN or TAP port at another site. It runs
the same monitor, inventory and baseline watcher as the console, and reports
what it finds to the console over mutual TLS. Each site keeps its own
inventory and its own learned baseline; alarms from every site share one list,
each tagged with its site.

```bash
# On the console: take sensors on port 8765 (sensors connect there; browsers keep their own port)
pyscan server --host 10.10.50.20 --allow-host pyscan.plant.example --sensors 8765

# In the console, Sensors > Add a sensor: a name and a site, then confirm.
# It shows a one-time token, valid for an hour. On the sensor's machine:
pip install -e ".[sensor]"                      # plus [live] on Windows and macOS
pyscan sensor enroll pyscan1.eyJob3N0Ijo...     # once: makes its key, gets its certificate
pyscan sensor run --iface eth1                  # watch the SPAN port; Ctrl+C or SIGTERM stops it
pyscan sensor status                            # who it is, where it reports, what waits to be sent
```

From the console, a sensor can be asked to **learn** its site's baseline from
its own wire for a set time; the result is the site's next version, and every
sensor of that site then watches against it. A deviation accepted from a
sensor's alarm goes into its site's baseline the same way. `--console
HOST[:PORT]` on `enroll` or `run` reaches the console somewhere other than the
address in the token, through NAT for example; `--sensor-address` on the
console names the address tokens carry. `pyscan sensor run --replay
capture.pcap` replays a capture instead of watching, which is how the lab
story runs with a sensor on one computer.

**In a container**, on the Linux machine beside the SPAN port. The capture
needs the host's interfaces and `NET_RAW`; the volume keeps the sensor's key,
certificate and spool across restarts:

```bash
docker run --rm -v pyscan-sensor:/sensor pyscan sensor enroll --dir /sensor pyscan1.eyJob3N0Ijo...
docker run -d --name pyscan-sensor --restart unless-stopped --network host --cap-add NET_RAW \
    -v pyscan-sensor:/sensor pyscan sensor run --dir /sensor --iface eth1
```

**As a service**, with systemd. The sensor needs `CAP_NET_RAW` to capture and
nothing else; it stops cleanly on `SIGTERM`, closing its link and its spool:

```ini
# /etc/systemd/system/pyscan-sensor.service
[Unit]
Description=pyscan sensor
After=network-online.target
Wants=network-online.target

[Service]
User=pyscan
ExecStart=/opt/pyscan/bin/pyscan sensor run --dir /var/lib/pyscan-sensor --iface eth1
Restart=always
RestartSec=5
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/pyscan-sensor

[Install]
WantedBy=multi-user.target
```

### How the sensor link is protected

A sensor's link is a way into the console from another network, so it is
built on the assumption that someone else can reach the port
(`adapters/sensor/`, `server/sensors.py`, `domain/sensor_link.py`):

- **Mutual TLS, on the console's own authority.** The console makes its own
  certificate authority (EC P-256) the first time it takes sensors, and signs
  every certificate the link uses. TLS 1.2 is the floor. The console's
  certificate can only serve, and a sensor's can only be a client, so neither
  can pose as the other.
- **A sensor's key never leaves it.** Enrolling makes the key on the sensor
  and sends the console a signing request. The certificate it gets back lasts
  825 days.
- **Certificates are renewed before they end.** From 60 days before its
  certificate ends, a reporting sensor makes a new key and asks for a new
  certificate over the link its current one already authenticates; the console
  answers only within 90 days of the end, once per link, and audits it. Both
  certificates work until the sensor connects with the new one, and from then
  on only the new one does, so a renewal lost on the way costs nothing. The
  sensor swaps its key and certificate only once the pair checks out against
  the CA it already trusts, and finishes a swap that was cut short when it next
  starts. The console renews its own certificate at start and once a day; sensors
  trust its CA (ten years), not one certificate, so they notice nothing.
- **Enrollment is a one-time token, issued on purpose.** Issuing one needs an
  administrator and a confirmation in the console (`428` until then), and the
  audit log records it. The token works once, within an hour. The
  console keeps only a hash of its secret.
- **The sensor checks the console before it trusts it.** The token carries the
  SHA-256 fingerprint of the console's certificate. The sensor refuses any
  console that does not present exactly that certificate, then checks that its
  issued certificate is for its own key and from the authority it was given.
- **Revocation is immediate.** Revoking a sensor needs an administrator and a
  confirmation, and is audited. Its open link is closed, and its certificate is refused from then
  on: the console checks every connection against the sensors it still
  trusts, by certificate fingerprint.
- **Everything a sensor sends is checked.** Frames have a length prefix, with a
  64 KiB limit before a peer is authenticated and 32 MiB after. Every field of
  every message is validated against the protocol's own limits; an item that
  fails is counted and dropped, never stored. Device text from a sensor goes
  through the same `safe_text` as any other, and the page renders it as text.
- **Strangers get little.** A connection without a certificate may only
  enroll. At most 16 such connections are served at once, each must speak
  within 10 seconds, and a sensor that goes quiet for 75 seconds is dropped.
- **Nothing is lost while the link is down.** A sensor writes what it finds to
  a spool on its disk (SQLite, at most 200,000 items, the oldest dropped and
  counted) and sends it in order once the link is back, each batch
  acknowledged. Delivery is at least once; the console skips what it already
  has.
- **A sensor only listens.** It never transmits on the network it watches.
  The only connection it makes is its own, out to the console.

The Sensors display shows when the console's certificate ends, and a note on
any sensor whose certificate is in its last 60 days or has been renewed and not
yet taken up. `pyscan sensor status` prints the date on the sensor. The CA
itself is not renewed: a console older than ten years enrolls its sensors
again.

### Known vulnerabilities

The Vulnerabilities display, and `pyscan cve` on the command line, say which
published advisories name a device of the inventory. pyscan fetches nothing.
Someone downloads the feeds on a machine with internet access and carries
them in:

- **The NVD's CVE JSON 2.0 feeds**: the yearly files from the NVD's Data Feeds
  page (`nvdcve-2.0-2025.json.gz`), or answers saved from its CVE API,
  gzipped or not. The retired 1.1 format is refused, with a message.
- **CISA's Known Exploited Vulnerabilities catalog**, in JSON. The NVD's
  records carry a copy of the listing too. When the catalog is imported, it
  wins.

```bash
pyscan cve import nvdcve-2.0-*.json.gz known_exploited_vulnerabilities.json
pyscan cve status                 # what is on file, and the last imports
pyscan cve list --exploited       # the advisories that name a device, the most urgent first
```

A console running on the same data folder shows an import at once. In the
console, **Import a feed** takes a file of up to 512 MiB and needs an analyst
or above; a larger file goes through the command line. Every import is
audited. A newer revision of a CVE replaces an older one, whatever order the
files come in, and a CVE the NVD has rejected is withdrawn.

How a device is matched (`domain/vulns.py`, `server/advisories.py`):

- **Only a device that said what it is.** Its vendor, product and firmware
  come from its own OT protocol, seen passively or read by an identification
  scan. The rest are counted, not guessed at.
- **The device's names become the ones advisories use.** For example,
  Rockwell Automation becomes `rockwellautomation`, and a 1756-L8x controller
  becomes `controllogix_5580`. A Siemens order number such as `6ES7 214-…`
  becomes `s7-1200`, and a Schneider `BMX P34` becomes `modicon_m340`. Any
  other product is folded into one word.
- **Only vulnerable configurations count.** Each CPE marked `vulnerable` in an
  advisory is checked against the vendor and the product, including the
  product's `_firmware` name. When a CPE names models one by one, it must name
  this device's model. Ranges use the NVD's start and end bounds. Versions
  compare number by number, so `V4.2`, `rev 4.2` and `4.2.0` read alike.
- **Each match says what it rests on.** **Affected** means the firmware is in
  the range, or every version is affected. **Check firmware** means the
  firmware is not known or cannot be compared. A known firmware outside the
  range is not reported.
- **The most urgent comes first.** Known exploited first, then affected, then
  by CVSS score (3.1, else 4.0, 3.0 or 2).

What it does not do:

- It does not match IT software from a scan's service banners; it matches OT
  devices only.
- It matches by product family. An advisory's hardware condition (the
  firmware "running on" a given module) is not checked. pyscan may name an
  advisory that a particular hardware variant escapes, but it does not miss
  one because of that.

A feed is someone else's file, so it is read as hostile. It is decompressed to
at most 1 GiB, with gzip bombs stopped. A malformed item is skipped and
counted. Summaries and reference lists are capped, and only `https://` and
`http://` references become links. Every piece of text goes through
`safe_text` and the page renders it as text.

The Lab's step **Check the controllers against advisories** imports a practice
feed instead. Its made-up advisories have CVE ids from the year 0000, name the
lab's own controllers, and say they are not real vulnerabilities.

### Remediation, compliance, webhooks and the CMDB export

**Tasks.** An alarm in the monitor, or a match in Vulnerabilities, has a
**Create task** button. A task has an owner, a due date and a state: open, in
progress, done, or accepted risk. Comments and evidence go on it; every change
is a line on the task and an entry in the audit log. An analyst makes and
works tasks; only an administrator accepts a risk, with a reason in words and,
if they like, a date to look again, and only an administrator reopens one. One
alarm, or one advisory on one device, has at most one task being worked:
pressing the button again opens the one that exists. Tasks are never purged.

**Compliance.** The Compliance display sets what pyscan measured against
IEC 62443-3-3 (SR 1.1 to SR 7.8) and NIS2 Article 21(2)(a) to (j). Each
requirement gets one of three words. *Covered*: current evidence that passes
the check written beside it (for SR 7.8, at least 80% of devices identified
and one seen in the last 30 days). *Partial*: some evidence, or a requirement
larger than a passive monitor can see (segmentation is observed, not
enforced). *Not measured*: nothing to say. Not measured is never counted as
covered: passwords on the PLCs, malware protection, suppliers and training are
not measured however clean the rest is. Where the evidence is the console's
own (its audit log, its backups) the report says so. It exports to Markdown
and to a self-contained HTML page made to print, with no PDF library; each
export is audited.

**Webhooks.** The Webhooks display (analyst and up) sends chosen events
(`alert.raised`, `alert.changed`, `task.created`, `task.updated`) as JSON to a
URL. Adding one sends data off the computer, so it is confirmed first, like a
scan, and audited. Each request carries:

```text
X-Pyscan-Event: alert.raised
X-Pyscan-Delivery: 5f0c...
X-Pyscan-Timestamp: 1765180800
X-Pyscan-Signature: v1=<hex HMAC-SHA256 of "1765180800." + body, keyed with the webhook's secret>
```

The secret is shown once. A receiver recomputes the signature over the bytes
it got, compares in constant time and refuses a timestamp more than five
minutes from its clock (`pyscan.server.webhooks.verify` does exactly that).
Deliveries wait in the database: a receiver that is down is tried again after
30 s, then twice as long each time, eight tries in all, and then the delivery
is a dead letter, listed with its last error to retry or discard. Redirects
are not followed.

**CMDB export.** The Inventory has **Export JSON** and **Export CSV**
(`GET /api/v1/assets/export?format=json|csv`). The JSON is the documented
`pyscan-inventory` format, version 1 (see `server/cmdb.py`): one object per
device with address, MAC, vendor, product, firmware, serial, role, first and
last seen in UTC ISO 8601, open ports, protocols, peers and sources; unknown
fields are null. Every CSV cell goes through `safe_cell`, so a device that
names itself `=HYPERLINK(...)` stays text in a spreadsheet. Exports are audited.

### Keeping the data: backups, restores and retention

Everything a console knows is in its data folder (`pyscan server --data-dir`,
by default your user data folder): the database `pyscan.db`, the sensors'
certificate authority in `sensors/`, and `captures/`. One console runs on a
folder at a time: `pyscan server` and `pyscan desktop` hold an operating-system
lock on `console.lock`, and a second one on the same folder is refused.

```bash
pyscan data backup --to /backups/pyscan --keep 14     # a dated zip; keeps the newest 14
pyscan data backup --to /backups/pyscan --with-captures
pyscan data verify /backups/pyscan/pyscan-backup-20261208-020000.zip
pyscan data restore /backups/pyscan/pyscan-backup-20261208-020000.zip   # the console stopped
```

- **A backup is safe while the console runs.** The database is copied with
  SQLite's online backup, so it is consistent however busy the console is.
  The zip holds it, the sensors' CA and the console's certificate (so enrolled
  sensors still trust a restored console), the captures when asked, and a
  manifest with each file's size and SHA-256. It is written readable by its
  owner only: it holds password hashes and the CA's private key, so keep it
  like a key, on another disk or machine.
- **Verify reads every byte.** It checks the manifest, every file's size and
  hash, and refuses names that would leave the data folder.
- **Restore checks everything before it touches anything**: the manifest, the
  hashes, the names, the schema (a backup from a newer pyscan is refused) and
  SQLite's own integrity check. Only then is the current data moved aside, to
  `before-restore-<time>/` in the data folder, never deleted. It refuses while
  a console holds the folder. Backups and restores are in the audit log.

Schedule the backup once a day. With cron, `0 2 * * * pyscan data backup --to
/backups/pyscan --keep 14`; with a systemd timer:

```ini
# /etc/systemd/system/pyscan-backup.service
[Service]
Type=oneshot
User=pyscan
ExecStart=/opt/pyscan/bin/pyscan data backup --data-dir /var/lib/pyscan --to /backups/pyscan --keep 14

# /etc/systemd/system/pyscan-backup.timer
[Timer]
OnCalendar=*-*-* 02:00
Persistent=true

[Install]
WantedBy=timers.target
```

On Windows, with the Task Scheduler:

```powershell
schtasks /Create /TN "pyscan backup" /SC DAILY /ST 02:00 /RU SYSTEM `
    /TR "C:\pyscan\pyscan.exe data backup --data-dir C:\ProgramData\pyscan --to D:\Backups\pyscan --keep 14"
```

**Retention.** Left alone, a console keeps everything. On the Data display an
administrator sets how long three kinds of data are kept, each optional:
finished work (closed alarms and their notes, timeline entries, the
inventory's change log, scan results; from 7 days), the audit log (from 30
days, for compliance regimes that ask for a year or more), and captures the
console made itself (from 1 day; a file opened from disk is never deleted).
Open and acknowledged alarms, runs, reports, baselines, the inventory,
accounts and sensors are never purged. The purge runs five minutes after
start, every six hours, and on "Purge now", which asks first; keeping less
asks first too. Each change of policy and each purge that removed anything is
in the audit log, the purge's own entry written after it so it survives.

**The audit log shows tampering** (`server/auditchain.py`). Each entry carries
a SHA-256 over the entry before it and its own content: id, time, site, who,
from where, action, target and detail. An entry changed, removed or slipped in
breaks the chain at that row. A retention purge removes only the oldest entries,
a contiguous run, and first records an anchor: the last removed entry's hash,
id and time. The chain then goes on from the anchor, and the purge's own
`audit.purge` entry is chained after it. Every write takes SQLite's write lock
first (`BEGIN IMMEDIATE`), so a command line writing beside a running console
cannot fork the chain. Check it at any time; it changes nothing:

```bash
pyscan data verify-audit                 # "The audit chain holds: 1824 rows" and the head's hash, or
                                         # "breaks at row 913: the row was changed" (exit code 1)
```

The Data display shows the same, with the head (the newest row and its hash).
A chain on one disk proves nothing against whoever can rewrite that disk, so
an administrator can have the head sent to every SIEM destination after each
purge and once a day ("Send the head to the SIEM", which asks first). Once
someone else holds a head, rewriting the history before it no longer matches.
Rows written before the chain existed (schema 8 and older) are chained once,
the first time a database with the chain is opened.

### Live capture and Npcap

Live capture on Windows needs [Npcap](https://npcap.com/#download). pyscan
cannot include it: Npcap's free licence forbids redistribution. Install it
yourself. The Overview screen shows whether it is installed and whether it was
installed in admin-only mode. pyscan never asks for Administrator at start-up.
Everything except live capture works as a standard user, and so does live
capture, unless Npcap was installed with "Restrict driver access to
Administrators only". In that case, run pyscan as Administrator only when you
need to capture.

### Building pyscan.exe

`pyscan.exe` is the console frozen with PyInstaller, so Python does not need to
be installed. The Rust capture core is included when it is installed. scapy is
left out unless you ask for it.

```powershell
pip install ./rust/pyscan_capture                # optional: the Rust capture core
pip install -e ".[desktop]" "pyinstaller>=6.10"
pyinstaller packaging/pyscan.spec --noconfirm    # -> dist\pyscan\pyscan.exe and its _internal folder

# The self-test starts the engine, checks the API end to end and exits: 0 means it passed
(Start-Process dist\pyscan\pyscan.exe "--self-test --data-dir $env:TEMP\pyscan-check" -Wait -PassThru).ExitCode
```

The default is one folder: `pyscan.exe` with its libraries beside it. It starts
quickly, and an antivirus scans its files once. Two environment variables
change the build. `$env:PYSCAN_ONEFILE = "1"` builds a single file instead,
which unpacks itself into `%TEMP%` on every launch. `$env:PYSCAN_SCAPY = "1"`
adds scapy, for the SYN scan and the scapy capture back end.
The window is Edge WebView2, which Windows 10 and 11 already have. Without a
console, `pyscan.exe` writes what it would have printed to `pyscan.log` in its
data folder.

CI builds the one-folder exe on `windows-latest` with the Rust core, runs its
self-test, and keeps it as the `pyscan-windows-unsigned` artifact for 14 days.

**What is inside, and that it is what CI built.** Beside it, the
`pyscan-windows-provenance` artifact holds a CycloneDX SBOM of the Python
environment pyscan.exe was frozen from (`pyscan-python.cdx.json`, made by
`cyclonedx-py`), one of the Rust capture core's crates
(`pyscan-capture-rust.cdx.json`, made by `cargo cyclonedx` from `Cargo.lock`),
and `SHA256SUMS`, one line for every file of the build and of both SBOMs. The
`package` job does the same for the wheel and sdist (`pyscan-python-package`).
To check a download against it:

```bash
cd dist && sha256sum -c provenance/SHA256SUMS     # Linux, macOS, Git Bash: every line says OK
```

```powershell
# Windows PowerShell, from the folder holding pyscan\ and provenance\
Get-Content provenance\SHA256SUMS | ForEach-Object {
    $hash, $file = $_ -split "  ", 2
    if ((Get-FileHash -Algorithm SHA256 $file).Hash.ToLower() -ne $hash) { "MISMATCH $file" }
}                                                  # prints nothing when every file matches
```

A checksum only shows that the files are the ones the build listed. It does
not show who made them. That needs a signature, and pyscan ships no key. The
hook for one is `packaging/sign.sh`. CI runs it when the repository variable
`PYSCAN_SIGNING` is `on`, after the self-test and before the checksums, so
`SHA256SUMS` covers the signed files. Put your organisation's signing there:
Authenticode with `signtool` and a certificate held in a secret or a cloud HSM,
and Sigstore's `cosign sign-blob` for the SBOMs and `SHA256SUMS`. As shipped,
the script fails on purpose, so turning the variable on without filling it in
fails the build instead of passing unsigned files off as signed ones.

> **Sign it before you give it to anyone.** The build is unsigned. Microsoft
> Defender and SmartScreen flag unsigned network tools, and a port scanner
> with a packet sniffer is exactly what they look for. The CI artifact is for
> testing on your own computer only. Before you distribute `pyscan.exe`, sign
> it with a code-signing certificate (`signtool sign /fd SHA256 /tr <timestamp
> server> /td SHA256 dist\pyscan\pyscan.exe`). Sign the one-file build the
> same way. A signed build gains SmartScreen reputation as people run it; an
> unsigned build never does.

---

## Two products, one core

The interesting claim of this repository is not that it scans ports. It is that
a **scanner** and an **intrusion detector** — opposite ends of the same trade —
turn out to need the same knowledge, and here they share it rather than each
keeping their own copy.

```mermaid
flowchart LR
    subgraph CODECS["domain · pure protocol codecs"]
        MB["modbus.py<br/><i>MBAP framing<br/>function classes</i>"]
        IEC["iec104.py<br/><i>APCI framing<br/>ASDU type ids</i>"]
        S7["s7comm.py<br/><i>TPKT / COTP<br/>job functions</i>"]
        DNP["dnp3.py<br/><i>link · transport · app<br/>CRC-checked</i>"]
        ENIP["enip.py<br/><i>encapsulation<br/>CIP services</i>"]
    end

    subgraph RED["scanning · 'what is this device?'"]
        ID["OT identification<br/>read-only probes"]
    end

    subgraph BLUE["detection · 'who is touching it?'"]
        RULES["ot_detect.py<br/>baseline rules<br/>ATT&amp;CK mapping"]
        LEARN["inventory.py · learned_baseline.py<br/>who is there, and what is normal"]
    end

    MB --> ID
    IEC --> ID
    S7 --> ID
    ENIP --> ID
    CODECS --> RULES
    CODECS --> LEARN

    style CODECS fill:#1f2937,stroke:#e8b339,color:#e5e7eb
    style RED fill:#1f2937,stroke:#f87171,color:#e5e7eb
    style BLUE fill:#1f2937,stroke:#60a5fa,color:#e5e7eb
```

`modbus.classify_function(0x05)` returns `WRITE` whether the caller is the
scanner deciding what is safe to send, or the detector deciding whether to wake
somebody up. One definition of what a Modbus write is. Fix it once, and both
products are fixed. `ot_operations.py` puts every protocol's requests on one
scale (read, write, program, mode change, diagnostics), so the inventory and
the learned baseline reason about a DNP3 Direct Operate and a CIP Write_Tag the
same way. The S7 SZL record that tells the scanner a module's order number
tells the passive inventory the same thing when the engineering workstation
asks for it.

The same holds one layer down: the detection engine reads captures through
pyscan's own pure `pcap_reader` and `packet.decode`, and the practice capture is
written by pyscan's own `pcap_writer`. **The entire OT toolkit runs on the
standard library** — no packet library at all, except for the optional raw SYN
scan.

---

## Architecture

Dependencies point **inward**. The domain knows nothing about sockets, files,
the terminal or Typer. Adapters depend on the domain's interfaces, never the
reverse — so anything on the outer ring is replaceable in isolation.

```mermaid
flowchart TB
    CLI["<b>cli</b> · Typer · the composition root<br/>scan · sweep · sniff · monitor · baseline · lab"]

    subgraph APP["application · orchestration, no I/O of its own"]
        SCAN["ScanService<br/><i>concurrency · pacing · retries</i>"]
        SWEEP["SweepService<br/><i>discover, then scan</i>"]
        MON["MonitorService<br/><i>frames in, alerts out</i>"]
        LRN["LearnService<br/><i>frames in, a matrix out</i>"]
    end

    subgraph DOMAIN["domain · pure core, no I/O, 95%+ covered"]
        MODELS["<b>models</b> · targets · port_spec · well_known<br/>fingerprint · rate · syn · udp_probes · top_ports"]
        CODECS["<b>protocol codecs</b><br/>modbus · iec104 · s7comm · dnp3 · enip · packet<br/>ot_ports · ot_operations"]
        RULES["<b>ot_detect</b> · baseline rules + ATT&amp;CK<br/><b>inventory</b> · <b>learned_baseline</b> · oui<br/><b>ot_traffic</b> · synthetic plant, normal and attacked"]
        PORTS["<b>ports.py</b> — the interfaces<br/>ScanStrategy · HostDiscovery<br/>ResultSink · NetworkSink"]
    end

    subgraph ADAPTERS["adapters · every byte of I/O"]
        STRAT["<b>strategies</b> (registry)<br/>tcp_connect · syn · udp<br/>modbus · iec104 · s7comm · enip"]
        DISC["<b>discovery</b><br/>tcp_ping"]
        CAP["<b>capture</b><br/>pcap_reader · pcap_writer<br/>live_capture"]
        OUT["<b>output</b><br/>table · json · csv · network_*<br/>packet_table · alert_console · baseline_table<br/>incident_report · siem · sniff_tui · monitor_tui"]
    end

    CLI --> SCAN & SWEEP & MON & LRN
    SWEEP --> SCAN
    SCAN --> PORTS
    SWEEP --> PORTS
    MON --> RULES
    LRN --> RULES
    RULES --> CODECS
    STRAT -. implements .-> PORTS
    DISC -. implements .-> PORTS
    OUT -. implements .-> PORTS
    STRAT --> CODECS
    SCAN --> MODELS
    CAP --> CODECS
    CLI --> STRAT
    CLI --> CAP

    style DOMAIN fill:#111827,stroke:#3fb950,color:#e5e7eb
    style APP fill:#111827,stroke:#e8b339,color:#e5e7eb
    style ADAPTERS fill:#111827,stroke:#60a5fa,color:#e5e7eb
```

The rule that makes it work: **an arrow may never point outward from the domain.**
`ot_detect.py` imports `modbus.py`; neither has ever heard of a socket. That is
why the detection rules, the inventory and the learned baseline can be tested
exhaustively without a PLC.

The console is a second front end beside `cli`. `server/` calls the same
services and the same rules the commands call, and adds what a long-running
console needs around them: storage, jobs, the API and its guard. Nothing in
`domain/` or `application/` knows it exists.

---

## How a scan flows

Probing (I/O) is separated from identifying (pure logic), so each stage is
testable and replaceable on its own.

```mermaid
flowchart LR
    A["CIDR or host"] --> B["expand_targets<br/><i>pure</i>"]
    B --> C["resolve<br/><i>async getaddrinfo</i>"]
    C --> D["discover<br/><i>TCP-ping</i>"]
    D --> E["probe each port<br/><i>I/O · capped · paced</i>"]
    E -->|silent| E2["retry<br/><i>--retries</i>"]
    E2 --> E
    E --> F["fingerprint<br/><i>pure</i>"]
    F --> G["render<br/><i>table · JSON · CSV</i>"]

    style B fill:#0f2a16,stroke:#3fb950,color:#e5e7eb
    style F fill:#0f2a16,stroke:#3fb950,color:#e5e7eb
    style E fill:#1e293b,stroke:#60a5fa,color:#e5e7eb
    style C fill:#1e293b,stroke:#60a5fa,color:#e5e7eb
    style D fill:#1e293b,stroke:#60a5fa,color:#e5e7eb
```

Three knobs govern how hard it pushes, and they compose:
`--concurrency` (how many probes are in flight), `--max-rate` (how many start
per second, shared across an entire sweep), and `--retries` (how many times a
silence is questioned before it is believed).

---

## How detection flows

The same pipeline runs whether the frames come off a wire or out of a file,
which is the point: the code path used during an exercise is the one that was
exercised against a capture.

```mermaid
flowchart LR
    F1["capture file<br/><i>pcap / pcapng</i>"] --> DEC
    F2["live interface<br/><i>Rust core (libpcap) · AF_PACKET · scapy</i>"] --> DEC
    DEC["packet.decode<br/><i>pure</i>"] --> PAY["transport payload"]
    PAY --> RULES
    PAY --> INV["inventory<br/><i>who is there, what they are</i>"]
    PAY --> WATCH["learned baseline<br/><i>is this pair, this operation, normal?</i>"]

    subgraph RULES["ot_detect · pure rules"]
        direction TB
        R1["is the destination protected?"] --> R2["is the source the HMI?"]
        R2 --> R3["what does this message DO?<br/><i>read · recon · write · program · control</i>"]
    end

    RULES --> SEV["severity + ATT&amp;CK + action"]
    INV --> SEV
    WATCH --> SEV
    SEV --> O1["console"]
    SEV --> O2["command-centre TUI"]
    SEV --> O3["Markdown incident report"]

    style DEC fill:#0f2a16,stroke:#3fb950,color:#e5e7eb
    style RULES fill:#0f2a16,stroke:#3fb950,color:#e5e7eb
    style INV fill:#0f2a16,stroke:#3fb950,color:#e5e7eb
    style WATCH fill:#0f2a16,stroke:#3fb950,color:#e5e7eb
```

The three run on the same frames, side by side. The rules know what each
protocol's messages do; the inventory and the baseline know what this site
looks like. A rule cannot tell that the engineering workstation has never
written before; the baseline cannot tell that a Cold Restart is dangerous.
Together they can.

Severity is a function of two things — **what the message does**, and **whether
the source is the station that is supposed to be doing it**. A `Write Single
Coil` from the HMI is a Tuesday. The identical frame from an engineering laptop
that has never spoken to that PLC before is an incident.

---

## Where it sits on an OT network

The Purdue model, and where each command belongs. The short version: **scan from
above the line, listen from beside it.**

```mermaid
flowchart TB
    subgraph L45["Level 4/5 · enterprise IT"]
        ENT["business network"]
    end

    subgraph IDMZ["Industrial DMZ"]
        JUMP["jump host / data historian<br/><b>the choke point</b>"]
    end

    subgraph L3["Level 3 · site operations"]
        ENG["engineering workstation"]
        SPAN["SPAN / mirror port"]
    end

    subgraph L2["Level 2 · supervisory"]
        HMI["HMI / SCADA<br/><i>the only legitimate driver</i>"]
    end

    subgraph L01["Level 0/1 · process"]
        PLC["PLC · Modbus 502"]
        RTU["RTU · IEC-104 2404"]
        S7["S7 CPU · 102"]
        OUT["outstation · DNP3 20000"]
        CLX["controller · EtherNet/IP 44818"]
    end

    ENT --> JUMP --> ENG
    ENG --- SPAN
    HMI --> PLC & RTU & S7 & OUT & CLX
    SPAN -.mirrors.-> HMI

    SWEEP(["<b>pyscan sweep --max-rate 5</b><br/>inventory, from L3"]) -.-> ENG
    SCAN(["<b>pyscan scan --type modbus</b><br/>identification, read-only"]) -.-> ENG
    MON(["<b>pyscan monitor --live</b><br/>passive detection"]) -.-> SPAN

    style L01 fill:#2a1215,stroke:#f87171,color:#e5e7eb
    style L2 fill:#2a2312,stroke:#e8b339,color:#e5e7eb
    style IDMZ fill:#12242a,stroke:#60a5fa,color:#e5e7eb
    style MON fill:#0f2a16,stroke:#3fb950,color:#e5e7eb
    style SWEEP fill:#1e293b,stroke:#60a5fa,color:#e5e7eb
    style SCAN fill:#1e293b,stroke:#60a5fa,color:#e5e7eb
```

`monitor` is entirely passive — it reads a mirrored copy of traffic and never
transmits, so it is the only one of the three that is safe to point at Level 0/1
during production. `scan` and `sweep` transmit, so they belong at Level 3,
throttled, against equipment you have written authorisation to touch.

**Baseline first.** The detector is only as good as the answer to "which station
is the HMI?", and that question is answered by watching, not by scanning. So
watch: `pyscan baseline learn` on a capture from the mirror port answers it,
with the evidence, and the passive inventory names every device on the way
without sending it a byte.

---

## Detection rules

| What is seen | Severity | ATT&CK for ICS | The reasoning |
| --- | --- | --- | --- |
| SYN to an OT port from an unknown source | MEDIUM | T0846 Remote System Discovery | A new talker is the prelude |
| Any OT payload from an unknown source | HIGH | T0846 Remote System Discovery | Reported once per source/target pair |
| Modbus FC 8 / 17 / 43 (recon) | MEDIUM | T0888 Remote System Information Discovery | Enumeration precedes the write |
| IEC-104 interrogation (C_IC / C_CI) | MEDIUM | T0888 | Same shape, different protocol |
| **Modbus write** (FC 5 / 6 / 15 / 16 / 22 / 23) | **CRITICAL** | T0855 Unauthorized Command Message · T0836 Modify Parameter | Something moved in the plant |
| **IEC-104 control command** (C_SC / C_DC / C_SE …) | **CRITICAL** | T0855 | The Industroyer signature |
| **S7 write / block download / CPU stop** | **CRITICAL** | T0855 · T0843 Program Download · T0858 Change Operating Mode · T0813 Denial of Control | The logic itself is being changed |
| IEC-104 STOPDT act | MEDIUM | T0804 Block Reporting Message | Telemetry is being silenced |
| **DNP3 Write, Operate, Direct Operate** (with or without acknowledgement) | **CRITICAL** | T0855 Unauthorized Command Message | An output was driven or a value written. A Select alone raises nothing: the Operate after it does |
| **DNP3 Cold or Warm Restart** | **CRITICAL** | T0816 Device Restart/Shutdown | The outstation goes blind while it boots |
| **DNP3 application control** (Initialize Data or Application, Start, Stop, Enable Unsolicited) | **CRITICAL** | T0858 Change Operating Mode | The outstation's application is being driven |
| **DNP3 configuration save or activation** | **CRITICAL** | T0843 Program Download | A new configuration takes effect |
| DNP3 Disable Unsolicited | HIGH | T0804 Block Reporting Message | The outstation stops telling the master what changed |
| DNP3 Freeze and Clear, Assign Class | HIGH | T0836 Modify Parameter | Counters or reporting classes on the outstation changed |
| DNP3 file transfer | HIGH | T0867 Lateral Tool Transfer | Configuration or firmware is moving |
| **CIP Write_Tag**, Read_Modify_Write_Tag, Write_Tag_Fragmented, and Create, Delete, Save, Restore (also inside a Multiple Service Packet or an Unconnected Send) | **CRITICAL** | T0855 Unauthorized Command Message | A controller tag or object was written |
| **CIP Set_Attribute** (Single, List, All), Set_Member, Apply_Attributes | **CRITICAL** | T0836 Modify Parameter | A device parameter changed |
| **CIP Reset** | **CRITICAL** | T0816 Device Restart/Shutdown | The device or one of its objects restarts |
| **CIP Start / Stop** | **CRITICAL** | T0858 Change Operating Mode | The controller's mode is changing |
| **CIP File object download** (and partial write, clear) | **CRITICAL** | T0843 Program Download | Logic or a file is written to the device |
| CIP File object upload (and partial read) | HIGH | T0845 Program Upload | The logic is being copied off: the attacker is studying the process |
| EtherNet/IP ListIdentity from an unknown station | MEDIUM | T0888 Remote System Information Discovery | Enumeration, on the protocol's own discovery service |

DNP3 is read on TCP and UDP 20000, link, transport and application layer, with
every CRC checked. EtherNet/IP is read on TCP 44818 and its UDP ListIdentity.
Cyclic I/O on UDP 2222 raises no rule, since the Forward_Open that sets it up
does, but the learned baseline still sees a new pair there.

### Against the learned baseline

With `--baseline` (or a learned version in the console), whatever departs from
the matrix is an alarm too. Each is raised once per run.

| What is seen | Severity | ATT&CK for ICS | The reasoning |
| --- | --- | --- | --- |
| A source speaking a protocol to a device it never did | HIGH | T0846 Remote System Discovery | A talker the site never had |
| **A write from a source that never wrote, to anything** | **CRITICAL** | T0855 Unauthorized Command Message | Nothing it sent while the site was learned changed a value |
| **A pair's first program transfer or mode change** | **CRITICAL** | T0843 Program Download · T0858 Change Operating Mode | The logic or the mode is being changed by someone who never did |
| A pair's first write (from a source that has written elsewhere) | HIGH | T0855 Unauthorized Command Message | A known writer reaching a new value |
| A pair's first diagnostic request | MEDIUM | T0888 Remote System Information Discovery | Enumeration by a known talker |

And from the passive inventory:

| What is seen | Severity | ATT&CK for ICS | The reasoning |
| --- | --- | --- | --- |
| A new device on the OT network | MEDIUM once a baseline is learned, INFO before | | Before a baseline exists, every device is new |
| A device that starts speaking a new protocol | MEDIUM | | Something started it |
| A different identity at a known address | HIGH | | The device was replaced, or something answers in its place |
| **A changed firmware version** | HIGH | T0839 Module Firmware | Firmware survives a restart and a program download |

A deviation someone planned is accepted into the baseline: in the console,
from its alarm, as a new version. Every other open alarm for the same pair and
operation closes with it.

Two behaviours of the rules are worth spelling out:

* **A write from the HMI is logged at INFO, not suppressed.** It is normal
  operation — but a compromised HMI is a real scenario, and a rule that cannot
  see the legitimate station is blind to the worst case.
* **With no baseline configured, a write is HIGH, never CRITICAL.** The tool
  will not call a source hostile when it has not been told who is friendly.
  With no PLC list, every OT destination is treated as protected, so it is
  useful before you have finished mapping the site.

---

## Project layout

```
src/pyscan/
├── domain/                    pure core — no I/O, unit-tested exhaustively
│   ├── models.py                  value objects · ScanReport · NetworkReport
│   ├── ports.py                   the 4 interfaces (the hexagon boundary)
│   ├── targets.py                 CIDR / IP / host expansion, v4 and v6
│   ├── port_spec.py               "1-1024,8080" parser
│   ├── well_known.py              port -> service map
│   ├── fingerprint.py             banner -> service / product / version
│   ├── top_ports.py               nmap-style frequency ordering
│   ├── rate.py                    the pacing maths (clock-injected)
│   ├── syn.py                     SYN response -> PortState
│   ├── udp_probes.py              protocol-aware UDP payloads
│   ├── packet.py                  Ethernet · VLAN · SLL · IPv4/IPv6 · TCP/UDP/ICMP
│   ├── modbus.py                  MBAP codec + function classification
│   ├── iec104.py                  APCI/ASDU codec + type-id classification
│   ├── s7comm.py                  TPKT/COTP/S7 codec + job classification, SZL identity
│   ├── dnp3.py                    link/transport/application codec, CRC-checked, + function kinds
│   ├── enip.py                    encapsulation + CIP services, ListIdentity, nested requests
│   ├── ot_ports.py                ★ the one OT port map, TCP and UDP
│   ├── ot_operations.py           every protocol's requests on one scale: read · write · program …
│   ├── ot_detect.py               ★ the detection rules
│   ├── inventory.py               ★ the passive inventory: assets, roles, identity, changes
│   ├── learned_baseline.py        ★ the communication matrix, the watcher, the suggested roles
│   ├── oui.py                     curated MAC prefixes of ICS vendors (no download)
│   ├── attack_ics.py              ATT&CK for ICS: techniques, tactics, deviation mapping
│   ├── sensor_link.py             ★ the sensor protocol: frames, messages, every field checked
│   ├── vulns.py                   ★ NVD and KEV feeds read as hostile, CPE and version ranges, matching
│   └── ot_traffic.py              ★ a synthetic plant, a normal shift and an attack, byte for byte
├── application/                orchestration, still no I/O of its own
│   ├── scan_service.py            single host: concurrency, pacing, retries
│   ├── sweep_service.py           discovery + per-host scan + inventory
│   ├── monitor_service.py         ★ frames -> decode -> rules, inventory, baseline -> alerts
│   ├── learn_service.py           frames -> a learned matrix and the devices seen
│   ├── sensor_service.py          a sensor's capture loop: monitor, inventory, learning on order
│   └── rate_limiter.py            the async gate around the pure pacer
├── adapters/                   every byte of I/O lives here
│   ├── strategies/                registry (@register) · tcp_connect · syn · udp · modbus · iec104
│   │                              s7comm · enip
│   ├── discovery/                 tcp_ping
│   ├── capture/                   pcap_reader (pcap + pcapng) · pcap_writer · live_capture
│   │                              fast_capture (the Rust core's adapter) · pacing
│   ├── sensor/                    pki (the console's CA, mTLS contexts) · spool · wire
│   │                              identity (a sensor's folder) · uplink (enroll, report, reconnect)
│   └── output/                    theme (the shared look) · table · json · csv · network_*
│                                  packet_table · alert_console · baseline_table
│                                  incident_report · siem · siem_console · sniff_tui · monitor_tui
│                                  sanitize (device text made inert, for screens and spreadsheets)
├── cli/                        main (Typer) · sensor (enroll, run, status) · users (and tokens) · cve
│                               data (backup, verify, restore, verify-audit) · banner · __main__ (python -m pyscan)
└── server/                     the console: a second front end over the same core
    ├── config.py                  one instance: mode, data folder, the names it answers to
    ├── security.py                ★ Host, Origin and session, checked on every request
    ├── accounts.py                ★ accounts, roles and permissions, passwords, sessions kept as
    │                              hashes, service tokens, throttling, the two-factor policy
    ├── totp.py                    ★ RFC 6238 codes, each step used once; recovery codes kept as hashes
    ├── qr.py                      a QR code made here (ISO/IEC 18004, byte mode, level M), for enrollment
    ├── auditchain.py              ★ the audit log's hash chain: canonical rows, the purge anchor, verify
    ├── oidc.py                    ★ single sign-on: discovery, PKCE, the ID token's signature and claims
    ├── api.py                     the routes under /api/v1, and the event WebSocket
    ├── errors.py                  what can go wrong in a request, each kind with its HTTP status
    ├── engine.py                  the use cases: runs, alarms, learning, consent plans, the audit
    ├── jobs.py · events.py        long work on threads; live updates for each client
    ├── store.py                   SQLite, versioned schema: runs, alarms, timeline, assets and
    │                              their changes, baseline versions, reports, audit, sensors
    │                              and their enrollments, accounts, advisories, tasks, webhook
    │                              deliveries; every row of a
    │                              site's own carries its site
    ├── captures.py                the captures on file, paged without loading them
    ├── siem_hub.py                SIEM destinations, open for the console's lifetime
    ├── sensors.py                 ★ the sensor listener: enrollment, renewal, sessions, revocation,
    │                              sites
    ├── advisories.py              feeds imported and audited; which devices each advisory names
    ├── tasks.py                   remediation tasks: owner, due date, states, accepted risks
    ├── compliance.py              IEC 62443-3-3 and NIS2 Art. 21 against measured evidence
    ├── webhooks.py                ★ signed outgoing webhooks, retries, dead letters
    ├── cmdb.py                    the inventory as CSV and documented JSON, and its reader
    ├── backup.py                  ★ a backup made while the console runs; a restore checked first
    ├── maintenance.py             how long each kind of data is kept, and the purge
    ├── datalock.py                one console per data folder, held with an OS lock
    ├── views.py                   how rows leave the console: device text made inert
    ├── system.py                  what this computer can capture with, Npcap included
    ├── runner.py · desktop.py     uvicorn on a bound socket; the pywebview window
    └── static/                    index.html · login.html · console.css · app.js · js/ (api, dom,
                                   account, login, transmit, deviations, sites, markdown) ·
                                   js/screens/ (one module per screen)

packaging/                      pyscan.spec and the entry point frozen into pyscan.exe
rust/pyscan_capture/            optional capture core, its own wheel: libpcap on a Rust thread
tools/bench_capture.py          frames per second: pure Python against the Rust core
```

---

## How to extend

The engine does not change when pyscan grows. `ScanService`, `SweepService` and
`MonitorService` stay as they are when you add a technique, a protocol, a rule, an
output or a capture source. What you add is a pure module, an adapter, and the
line in `cli/main.py` that wires it in. This section is the contract for doing
that. For each extension point it gives what you implement, where it lives, how
it is wired in, and which tests prove it.

### Extension points

**Scanning**

| Extension | Contract | Add it in | Wire it in | Proven by |
| --- | --- | --- | --- | --- |
| Scan technique (FIN, Xmas, ACK) | `ScanStrategy`: `async scan_port(host, port, timeout) -> PortResult` | a module in `adapters/strategies/`, decorated `@register("name")` | one import in `adapters/strategies/__init__.py`. `--type` and `pyscan strategies` then list it | `test_tcp_connect.py`, `test_ot_strategies.py` |
| Host discovery (ICMP, ARP) | `HostDiscovery`: `async is_up(host, timeout) -> bool` | `adapters/discovery/` | the `discovery=` argument to `SweepService` in `cli/main.py` | `test_sweep.py` |
| Product fingerprint | one `_Signature` row, with optional `product` and `version` groups | `domain/fingerprint.py`, most specific first | none | `test_fingerprint.py` |
| Service name | one `port: name` entry | `_WELL_KNOWN` in `domain/well_known.py` | none | `test_fingerprint.py` |
| UDP probe payload | one `port: bytes` entry | `_PROBES` in `domain/udp_probes.py` | none | `test_udp_probes.py` |

**Detection**

| Extension | Contract | Add it in | Wire it in | Proven by |
| --- | --- | --- | --- | --- |
| Detection rule | `Packet -> list[Alert]`, raised through `Detector._alert` so the counters stay right | a method on `Detector` in `domain/ot_detect.py` | its protocol's branch in `Detector.feed` | `test_ot_detect.py`, `test_ot_detect_dnp3_enip.py` |
| What a protocol's requests do | `payload -> list[Operation]`, each an `OpClass` (read, write, program, mode change, diagnostics, other) and a name | a decoder in `domain/ot_operations.py` | its entry in `_DECODERS`. The inventory's roles and the learned baseline's matrix then understand the protocol | `test_inventory.py`, `test_learned_baseline.py` |
| Device identity, read passively | a reply that names its device becomes an `Identity` (vendor, product, firmware, serial, and where it was said) | a branch in `identity_of`, `domain/inventory.py` | none: every run's inventory calls it | `test_inventory.py` |
| MAC vendor | one `"aa:bb:cc": "Vendor"` entry, from the IEEE registry | `OUI` in `domain/oui.py` | none | `test_inventory.py` |
| ATT&CK technique | `"T0000 Name"` in `Alert.technique`; several are joined with ` / ` | its tactic in `TECHNIQUE_TACTIC`, `domain/attack_ics.py` | none: the report places it on the kill chain | `test_incident_report.py` |
| Containment step | technique ids mapped to one checklist line | `_EXTRA_ACTIONS` in `adapters/output/incident_report.py` | none | `test_incident_report.py` |
| Alert consumer (webhook, ticketing) | iterate `MonitorService.run(source, cancelled)`, which yields `Alert` | `adapters/output/` | the `monitor` command in `cli/main.py` | `test_ot_codecs.py` |
| SIEM format or transport (LEEF, syslog over TLS, an HTTP collector) | a formatter `Alert -> str` beside `to_cef` and `to_json`, or a `Transport` whose `send(line)` raises `OSError` on failure | `adapters/output/siem.py` | a `Format` member, or a scheme in `parse_destination` and `open_transport`. `SiemForwarder` then queues, counts and keeps the SIEM from ever stalling detection | `test_siem.py` |

**Capture**

| Extension | Contract | Add it in | Wire it in | Proven by |
| --- | --- | --- | --- | --- |
| Capture file format | `Iterator[(ts, linktype, bytes)]`, read on demand | a reader in `adapters/capture/pcap_reader.py` | the magic-number dispatch in `read_pcap`. `open_capture` then checks the header up front for free | `test_capture_formats.py`, `test_streaming.py` |
| Live capture back end (PF_RING, eBPF, remote tap) | `start(deliver) -> stop`, turned into a frame stream with `None` heartbeats by `queue_stream`. A batching back end implements `next_batch(max, timeout)` and uses `fast_capture.batch_stream` | `adapters/capture/live_capture.py` | `BACKENDS` and the dispatch in `live_capture()` / `choose_backend()`; `--backend` then offers it | `test_live_capture.py`, `test_fast_capture.py` |
| Link type | raw link-layer bytes in, `Packet` out | a branch in `domain/packet.decode`. Library-specific numbering goes in `live_capture.normalise` | none | `test_packet.py`, `test_live_capture.py` |

**Presentation**

| Extension | Contract | Add it in | Wire it in | Proven by |
| --- | --- | --- | --- | --- |
| Scan or sweep output (SQLite, SIEM, syslog) | `ResultSink` / `NetworkSink`: `emit(report)` | `adapters/output/` | one `sinks.append(...)` behind a CLI option in `cli/main.py` | `test_adapters.py`, `test_csv_sink.py` |
| Console view | the renderers in `adapters/output/theme.py`: `data_table`, `heading`, `severity_badge`, `alert_block`, `untrusted` | `adapters/output/` | the command in `cli/main.py` | `test_theme.py` |
| Textual view | `install_textual_theme(app)` and the shared `TUI_CSS` | `adapters/output/` | the command's `--tui` path | `test_sniff_tui.py`, `test_monitor_tui.py` |
| Console API route | a method on `Engine` that raises one of `server/errors.py`, and a thin route with a pydantic body that depends on the permission it needs (`Viewer`, `Operator`, `Transmitter`, `Configurer`). A route that transmits, or changes the baseline, raises `ConfirmationRequired` with a plan until the request is confirmed, and audits what it did | `server/engine.py`, `server/api.py` | none: `security.Guard` checks every request before it reaches a route | `test_server_api.py`, `test_server_parts.py` |
| Console screen | an ES module whose default export is `{id, title, mount(root, context)}`. It builds DOM nodes with `h()` from `js/dom.js` and writes device text with `textContent`, never HTML | `server/static/js/screens/` | one entry in `SCREENS` in `screens/index.js`; its place there is its `Alt` key | `test_console_static.py` |

### In code

A scan technique is a class with the right shape and a name. Constructors take
`**options`, because the CLI hands every strategy the same options
(`grab_banner`, for one):

```python
# adapters/strategies/fin.py   (then add `fin` to adapters/strategies/__init__.py)
from pyscan.adapters.strategies.registry import register
from pyscan.domain.models import PortResult, PortState


@register("fin")
class FinScan:
    name = "fin"

    def __init__(self, **_options: object) -> None: ...

    async def scan_port(self, host: str, port: int, timeout: float) -> PortResult:
        ...  # probe here; work out what the reply means in domain/
        return PortResult(port, PortState.FILTERED)
```

An alert consumer needs no hook at all. It reads the same stream the console
and the command centre read, from a file or from the wire:

```python
from pyscan.adapters.capture.pcap_reader import open_capture
from pyscan.application.monitor_service import MonitorService
from pyscan.domain.ot_detect import Baseline, Detector

service = MonitorService(Detector(Baseline.of(hmi="10.10.30.10")))
for alert in service.run(open_capture("plant.pcapng")):
    forward(alert)  # alert.src and alert.summary carry device text: sanitise first
```

### Playbook: a new OT protocol, end to end

A protocol is the one extension that touches both products, so it is the one
with a fixed order. DNP3 (`dnp3.py`) and EtherNet/IP (`enip.py`) were added
this way, and are the worked examples; OPC UA on TCP 4840 would follow the same
steps.

1. **Codec.** Write `domain/<proto>.py`: framing, plus a classifier that sorts
   each message by what it does to the plant, the way `modbus.classify_function`
   does. It takes bytes and returns dataclasses. It never opens a socket. Every
   length and offset is checked against the bytes actually there: a short,
   garbled or hostile frame returns nothing, and never raises. Put the frame
   builders the tests and the lab need in the codec too (`dnp3.build_frame`,
   `enip.build_list_identity`), so every frame pyscan writes is built from the
   same field layout it reads.
2. **Ports.** Add the port to `OT_PORTS` in `domain/ot_ports.py`, and to
   `OT_UDP_PORTS` if the protocol runs on UDP. Add its name to `OT_PROTOCOLS`,
   and its scan service name to `SERVICE_PROTOCOLS`. Everything that labels or
   filters OT traffic reads these: the rules, the inventory, the learned
   baseline, the packet table and sniff view, the kernel filter, the incident
   report and the console's scan consent plan. None keeps a copy.
3. **Probe** (if the protocol has a read-only identity request). Write
   `adapters/strategies/<proto>.py`, decorated `@register("<proto>")`. It sends
   that one request and returns the answer as the banner. Its docstring opens
   with a `SAFETY:` paragraph, like the other OT strategies. Import it in
   `adapters/strategies/__init__.py`, and add a signature row in
   `fingerprint.py` and the service name in `well_known.py`.
4. **Watch.** Write a `_<proto>` rule method on `Detector` and its `elif`
   branch in `Detector.feed`. Grade each rule with `_severity(src, when_hostile)`:
   the same message is INFO from the HMI, and a step lower than hostile when no
   baseline was given.
5. **Learn.** Add a decoder to `domain/ot_operations.py` that puts each request
   on the shared scale. That is all the inventory's roles and the learned
   baseline's matrix need. If the protocol has a reply that names the device,
   read it in `inventory.identity_of`, so the passive inventory learns
   identity and firmware without sending a byte.
6. **Map.** Give every technique the new rules raise its tactic in
   `TECHNIQUE_TACTIC`. Without one, the incident report files it under "Other".
   If a technique needs a specific response, add it to `_EXTRA_ACTIONS`.
7. **Teach.** These still name each protocol, so add it to each: the
   [Detection rules](#detection-rules) table above, the command centre's
   `ATTACK_ROWS` reference card and its command hints, the Wireshark display
   filter in `incident_report.py`, and in the console, the OT monitor's
   description and the short name the Baseline matrix shows (`SHORT` in
   `screens/baseline.js`).
8. **Rehearse.** Give the protocol a part in `domain/ot_traffic.py`: in the
   normal shift if the plant uses it, and in the attack. The lab and every
   end-to-end test then run it.
9. **Prove.** Test the codec on valid, truncated and corrupted frames, and on
   random bytes. Test the strategy against the local `tcp_server` fixture. Test
   each rule three ways: from the HMI, from an unknown station, and with no
   baseline. Those are the three severities a rule can produce. Test that the
   learned baseline raises a first write in the new protocol.

### Requirements for every extension

| Requirement | What it means | Held by |
| --- | --- | --- |
| Pure core | `domain/` imports no sockets, files, terminal or framework. It takes bytes and returns dataclasses. | review, and a domain suite that runs with no network |
| Read-only on OT | A strategy may ask a device who it is. It never writes, controls or fuzzes, and sends one request per port. | review, and the `SAFETY:` docstring on every OT strategy |
| Device text stays inert | Any string that came off the network goes through `theme.untrusted()` or `safe_text()` before a terminal or a report, and through `safe_cell()` before a spreadsheet. In the console it is written with `textContent`, never as HTML. | `test_sanitize.py`, `test_console_static.py` |
| Bounded memory | Take iterables and stream them; never `list()` a capture. Views cap what they keep (`MAX_ROWS`, `max_lines`). A live queue drops packets rather than grow. | `test_streaming.py`, `test_live_capture.py` |
| Stoppable | When idle, a live source yields `None`. A consumer skips it, and checks for cancellation on every item, heartbeats included. | `test_ot_codecs.py` |
| Fails early, in one sentence | Open devices and files before any screen is drawn. Raise `RuntimeError` or `ValueError` saying what to install or how to run it. The CLI prints that sentence; nothing prints a traceback. | `test_cli.py`, `test_live_capture.py` |
| One visual language | Tables, headings and severities come from `theme`. Severity is colour, shape and word together. Colour is for alarms, not decoration. `glyphs_for()` falls back to ASCII on consoles that need it. | `test_theme.py` |
| Optional stays optional | A dependency lives in an extra (`[syn]`, `[live]`, `[tui]`, `[lab]`, `[fast]`, `[server]`, `[desktop]`). It is imported inside the function that needs it, and a missing install becomes a hint, not an `ImportError`. | `test_live_capture.py` |
| Typed and gated | `mypy --strict`, ruff and bandit clean. Coverage stays at or above 85%, with nothing excluded. | CI: Linux, macOS and Windows, Python 3.11 to 3.13 |

### Definition of done

- [ ] The contract is implemented and wired; `pyscan --help` (and `pyscan strategies`, for a technique) shows it.
- [ ] Tests sit beside the existing ones for that area. Anything that parses bytes is tested on truncated, oversized and hostile input, and is added to the corpus of `tests/test_hostile_input.py`.
- [ ] `make check` passes locally: ruff, mypy, pytest with the coverage gate, bandit, pip-audit.
- [ ] Nothing was added to the coverage `omit` list.
- [ ] New techniques are mapped in `attack_ics.py`, and new rules appear in the Detection rules table.
- [ ] The README's layout and tables match the code, and no runtime dependency was added outside an extra.
- [ ] Anything security-relevant found along the way is reported privately, as [SECURITY.md](SECURITY.md) describes.

### What outside code can rely on

Extending pyscan in this repository means editing the tables above, underscored
names included. Code that lives outside it should build only on the names the
tests pin:

- the protocols in `domain/ports.py`, and `register`, `get_strategy` and `available`;
- `Alert` (with its `category` and `key`), `Severity`, `Baseline` and `Detector.feed`;
- `MonitorService.run(source, cancelled)` and `LearnService.run(source, cancelled)`;
- the baseline file `pyscan baseline learn` writes: `Matrix.to_json()` plus an
  `assets` key, read back by `Matrix.from_json` and `known_from_json`;
- the frame stream: `(ts, linktype, bytes)` items, with `None` heartbeats from live sources;
- the `theme` renderers, and `safe_text` / `safe_cell`.

Names that begin with an underscore are internal and may change without notice.

---

## Engineering

Every push and pull request runs the full set:

| Gate | Tool | Enforcing |
| --- | --- | --- |
| Lint | ruff (`E,F,I,UP,B,SIM,C4`) | style, bug patterns, modern idiom |
| Types | **mypy `--strict`** | the whole `src/` tree, no escapes |
| Tests | pytest · cargo test | **972 tests**, Linux · macOS · Windows, Python 3.11 / 3.12 / 3.13; 36 Rust tests for the capture core |
| Coverage | pytest-cov | **94%**, gated — the build fails below 85% |
| Static analysis | bandit | insecure API use |
| Semantic analysis | CodeQL | injection and taint flow, weekly as well as per-push |
| Dependencies | pip-audit | known CVEs |
| Packaging | build + twine | the wheel installs, carries the console's page, and the CLI runs |
| Desktop | PyInstaller on Windows | `pyscan.exe` builds with the Rust core, passes its self-test, and is kept unsigned for testing |
| Container | docker build | the image builds and runs |
| Updates | Dependabot | pip, GitHub Actions, Docker base image |

Locally, `make check` runs all of it. `pre-commit install` moves the same gates
to the moment before a commit exists.

The coverage number is deliberately not 100%, and nothing is excluded from it.
The two Textual views run headless under Textual's test pilot; live capture is
tested against a stand-in socket, a stand-in for scapy and a stand-in for the
Rust core, on every OS. A separate CI job builds the Rust core's wheel on all
three systems and runs `cargo test` and its integration tests, including live
capture on loopback where the runner can capture. What
stays uncovered is mostly defensive branches that need a real device to misbehave.

---

## Docker

```bash
docker build -t pyscan .
docker run --rm pyscan scan scanme.nmap.org -p 22,80,443
docker run --rm -v "$PWD:/data" -w /data pyscan monitor capture.pcapng --hmi 10.10.30.10
```

For the full exercise kit — pyscan with every extra, plus tshark and nmap,
driven by a menu:

```bash
./otkit.sh          # or: make menu
```

See [DOCKER.md](DOCKER.md) for the whole story, including why the compose file
asks for `network_mode: host` and `NET_RAW`.

---

## Privileges

| Feature | Needs root? |
| --- | --- |
| TCP connect scan, UDP scan, TCP-ping discovery | no |
| Reading a pcap / pcapng, replaying it through the detector | no |
| OT identification (Modbus, IEC-104, S7comm) | no |
| SYN / half-open scan | **yes** — raw sockets |
| Live capture (`--live`) | **yes** — the Rust core over libpcap/Npcap when it is installed; otherwise AF_PACKET on Linux, scapy over Npcap (Windows) or libpcap (macOS) |
| The console (`pyscan desktop`, `pyscan.exe`, `pyscan server`) | no. It never asks for Administrator at start-up. Inside it, live capture needs what live capture always needs |

That is the operating system gating raw sockets, not Python. Without anything
extra, live capture on Linux uses AF_PACKET from the standard library. On
Windows and macOS it goes through scapy and the system capture library:

```bash
pip install 'pyscan[live]'        # scapy; on Windows also install Npcap (npcap.com)
pyscan sniff --live --tui         # from an Administrator terminal on Windows
```

### The fast back end

For high-rate links there is an optional capture core written in Rust,
`pyscan-capture`. It is its own wheel, so pyscan itself still installs with no
Rust toolchain. It captures through libpcap on every OS: Npcap on Windows, the
system libpcap on macOS and Linux. The library is loaded at run time, so
building needs neither the Npcap SDK nor libpcap headers.

```bash
pip install ./rust/pyscan_capture   # builds the wheel (needs a stable Rust toolchain)
pip install -e ".[fast]"            # now satisfied by the wheel just built
```

Once it is installed, `--backend auto` (the default) uses it whenever libpcap
loads. It differs from the pure-Python back ends in four ways:

- **It filters in the kernel.** The default filter is the OT ports the
  detector reads, with or without a VLAN tag (`tcp port 502 or tcp port 2404 or
  tcp port 102`). Other traffic is never copied up to pyscan. `--bpf "..."`
  sets your own filter, and `--bpf ""` captures everything.
- **It holds no GIL while it captures.** A Rust thread reads libpcap into a
  bounded queue (65,536 frames, 64 MiB). When the queue is full it drops the
  newest frames and counts them, so memory stays flat while the decoder catches
  up.
- **It hands frames over in batches**, already shaped as pyscan's
  `(ts, linktype, bytes)` stream, with the usual `None` heartbeat on a quiet wire.
- **It accepts the interface names people use.** On Windows, `--iface Ethernet`
  works as well as `\Device\NPF_{GUID}`. With no `--iface`, it captures on
  "any" on Linux, and on the interface that carries the default route
  elsewhere.

It needs the same privileges as any capture: Administrator on Windows (or
Npcap installed without its admin-only option), root on macOS, and root or
`CAP_NET_RAW` plus `CAP_NET_ADMIN` on Linux. The library must be present: Npcap
on Windows, `libpcap0.8` or the equivalent on Linux. To use a particular
libpcap build, such as PF_RING's, set `PYSCAN_LIBPCAP=/path/to/libpcap.so`.

`python tools/bench_capture.py` measures both paths on the same large capture.
It reads files, so it needs no live traffic. These figures come from an
i9-13900H laptop with Windows 11, Python 3.14 and Npcap 1.88: best of 3
runs, 1,000,000 frames per file, in frames on the wire per second.

| Traffic | Path | Capture only | Capture + decode |
| --- | --- | ---: | ---: |
| all OT | pure Python (`read_pcap`) | 3.0 M | 296 k |
| all OT | Rust core | 8.6 M | 321 k |
| all OT | scapy | | 79 k |
| 1 frame in 10 is OT | pure Python (`read_pcap`) | 3.0 M | 293 k |
| 1 frame in 10 is OT | Rust core, no filter | 6.0 M | 318 k |
| 1 frame in 10 is OT | Rust core, OT filter (the default) | | **3.1 M** |
| 1 frame in 10 is OT | scapy | | 80 k |

Three things follow from these numbers:

- **Decoding sets the limit, not capture.** `packet.decode` runs in Python and
  takes about 3 µs a frame, so both paths decode roughly 300,000 frames a
  second. Before decoding, the Rust core hands frames to Python two to three
  times as fast as the fastest pure-Python reader.
- **The kernel filter is the big win on a real link.** When only 1 frame in 10
  is OT traffic, Python decodes only that one. The Rust path then keeps up with
  about ten times as many frames on the wire.
- **It is four times as fast as scapy**, the back end Windows and macOS used
  until now. scapy builds a Python packet object for every frame before pyscan
  sees it.

At 1–10 Gbps (1–15 million frames a second) the filter carries most of the
load. Decoding in Rust as well is the next step.

pyscan opens the capture before it draws anything, so a missing driver, library
or privilege is reported as one plain sentence saying what to install or how
to run it, never as a traceback inside the TUI.

---

## Safety and legality

Use this only against systems you own or have written authorisation to test.
Unsolicited scanning of third-party networks is illegal in many jurisdictions.

**It deliberately cannot write to an OT device.** Identification is read-only by
design, and the code to write a coil, issue a control command or stop a CPU is
not in this repository. The difference between reading a device ID and writing a
coil is the difference between an audit and an outage.

When you must touch real equipment: throttle it (`--max-rate 5`), prefer a
simulator, and remember that on live ICS gear the scan itself can be the
incident. See [SECURITY.md](SECURITY.md).

---

## License

MIT — see [LICENSE](LICENSE).
