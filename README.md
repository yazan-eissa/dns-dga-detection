# DNS & DGA Detection System — Bumblebee case study

Real-time monitoring of outbound DNS traffic that detects **DGA activity**,
**C2 communication** and **DNS tunneling** the way the Bumblebee loader
behaves (case study: *From Bing Search to Ransomware — Bumblebee + AdaptixC2 → Akira*,
DFIR Report, Aug 2025). Detections are enriched with **VirusTotal** and
**abuse.ch ThreatFox** threat intelligence.

## Architecture

```
 live NIC / PCAP ──► sniffer.py (scapy) ─┐
                                         ├─► engine.py ──► alerts ──► console
 simulator.py ──► dns_server.py (lab) ───┘      │   ▲                 SQLite (db_logger.py)
                                                │   │                 dashboard.py (Streamlit)
                      dga_detector.py (score) ◄─┘   │
                      threat_intel.py ──────────────┘  VirusTotal + ThreatFox (async, cached)
```

| File | Role |
|---|---|
| `sniffer.py` | scapy capture (live or `--pcap`), pairs each query with its response (NXDOMAIN / resolved IPs) |
| `dga_detector.py` | lexical DGA score 0–1 with explainable reasons |
| `engine.py` | behavioural rules per client IP + threat-intel checks |
| `threat_intel.py` | ThreatFox feed (local, instant) + ThreatFox search + VirusTotal, rate-limited, cached 24h |
| `dns_server.py` | closed lab resolver on 127.0.0.1:5300 (never forwards to the Internet) |
| `simulator.py` | Bumblebee-style traffic: DGA → C2 resolution → beaconing → tunneling → volume |
| `bumblebee_dga.py` | DGA modelled on Bumblebee: 100 domains, 11 chars `[a-z0-9]`, `.life`, LCG |
| `lookup.py` | manual VirusTotal / ThreatFox check of any domain or IP |
| `evaluate.py` | detection-rate / false-positive measurement |
| `dashboard.py` | Streamlit dashboard (alerts, per-IP hosts, TI hits, traffic) |

## Detection rules

| Rule | Logic (defaults in `config.py`) | Severity | MITRE |
|---|---|---|---|
| DGA score | length, entropy, digit mix, vowels, consonant runs, English-bigram pronounceability, hex, suspicious TLD (`.life`…) → score ≥ 0.6 | — | T1568.002 |
| `DGA_BURST` | ≥ 6 distinct DGA-like domains from one IP in 60 s | high | T1568.002 |
| `NXDOMAIN_FLOOD` | ≥ 10 NXDOMAIN and ≥ 50 % of the IP's queries in 60 s | medium | T1568.002 |
| `DGA_C2_RESOLVED` | a DGA-like domain **resolves** after ≥ 5 failed DGA lookups → the live C2 | critical | T1568.002, T1071.004 |
| `BEACONING` | ≥ 6 queries to one domain, interval ≥ 5 s, jitter ≤ 20 % (15 min window) | medium/high | T1071.004 |
| `DNS_TUNNELING` | ≥ 30 unique long (≥ 25 chars) subdomains of one domain in 60 s | high | T1071.004, T1048.003 |
| `HIGH_VOLUME` | ≥ 300 queries from one IP in 60 s | medium | T1071.004 |
| `TI_THREATFOX_FEED` | domain **or resolved IP** is in the recent ThreatFox IOC feed | critical | T1071.004 |
| `TI_THREATFOX` / `TI_VIRUSTOTAL` | online lookup confirms the indicator is malicious | critical/high | T1071.004 |

API quota strategy: the ThreatFox feed (downloaded hourly) checks **every**
domain and IP for free; ThreatFox search is used for each DGA-like domain;
VirusTotal (4/min, 500/day) only for domains/IPs that triggered
`DGA_C2_RESOLVED`, `BEACONING` or `DNS_TUNNELING`. Private / documentation
IPs are never sent out.

## Setup (Windows / VS Code)

1. Install [Npcap](https://npcap.com) (tick *"Support loopback traffic"*).
2. `py -m pip install -r requirements.txt`
3. Copy `.env.example` to `.env` and add your free keys (VirusTotal, abuse.ch).
   Without keys everything works except the threat-intel rules.
4. `py lookup.py --refresh-feed` — downloads the ThreatFox IOC feed.

## Running

**Real monitoring** (terminal as Administrator):
```
py sniffer.py --list-ifaces
py sniffer.py --iface <Index from --list-ifaces>
py -m streamlit run dashboard.py
```

**Attack simulation demo** — option A (simplest, detection inside the lab server):
```
Terminal 1: py dns_server.py
Terminal 2: py simulator.py all        (or: dga / beacon / tunnel / flood / ioc / normal)
Terminal 3: py -m streamlit run dashboard.py
```
Option B (the real sniffer sees the simulated traffic on loopback):
```
Terminal 1: py dns_server.py --no-detect
Terminal 2: py sniffer.py --iface loopback     (Linux: --iface lo)
Terminal 3: py simulator.py all
```

**Virtual-machine lab** (the VM is the infected host, your computer is the SOC sensor):
```
VM network: VirtualBox/VMware "Host-only" adapter  (host is usually 192.168.56.1)

Host (Administrator), once:
  netsh advfirewall firewall add rule name="DNS Lab 5300" dir=in action=allow protocol=UDP localport=5300
Host:
  py dns_server.py --host 0.0.0.0
  py -m streamlit run dashboard.py
VM (needs only Python + simulator.py, bumblebee_dga.py, config.py):
  python simulator.py all --server 192.168.56.1
```
Alerts are attributed to the VM's own IP (e.g. 192.168.56.101) in the Hosts tab.
To capture the VM's traffic with scapy instead: `py dns_server.py --host 0.0.0.0 --no-detect`
and `py sniffer.py --iface <index of the Host-only adapter>`.
Host and VM must have the same date (the daily DGA seed).

**Offline analysis:** `py sniffer.py --pcap capture.pcap`
**Manual lookup:** `py lookup.py wmds946t.life 185.174.100.203`

## Testing & evaluation
```
py -m pytest -q          # 33 tests: scoring, rules, TI parsing (mocked APIs), query/response pairing
py evaluate.py
```
Current results (threshold 0.6): Bumblebee generator 96.8 %, real Bumblebee IOCs 5/5,
random-letter DGA 78 %, hex DGA 80 %, **0 false positives on 182 benign domains**.

## Limitations
* Lexical scoring cannot catch dictionary-word DGAs (e.g. Suppobox); those rely on the
  behavioural and threat-intel rules.
* Beaconing over DNS is partly hidden by OS caching (TTL); the C2 IP itself
  should also be monitored at the firewall / NetFlow level.
* Encrypted DNS (DoH / DoT) bypasses port-53 sniffing — block or proxy it in the organisation.
* Add organisation domains that poll periodically to `allowlist.txt`.

## Safety
The lab resolver binds to 127.0.0.1, never forwards queries and answers only
documentation IP ranges (192.0.2.0/24). The simulator only talks to it. No
malware is executed and no real C2 is contacted.
