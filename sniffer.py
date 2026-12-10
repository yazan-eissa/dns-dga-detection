"""Real-time DNS monitoring with scapy (live interface or PCAP file).

    python sniffer.py                       # default interface, live
    python sniffer.py --iface 12            # interface by index (see --list-ifaces)
    python sniffer.py --iface wi-fi         # or part of its name/description
    python sniffer.py --pcap capture.pcap   # offline analysis
    python sniffer.py --list-ifaces

Every DNS query is paired with its response (transaction ID + client port),
so the engine knows whether the name resolved (NOERROR + IPs) or failed
(NXDOMAIN). Unanswered queries are reported as NO_RESPONSE after a timeout.

Live capture needs administrator/root rights and, on Windows, Npcap.
"""

import argparse
import sys

from models import DnsEvent

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
          28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP",
          5: "REFUSED"}


def _text(value):
    return value.decode(errors="ignore") if isinstance(value, bytes) else str(value)


def _records(field):
    """DNS answer records as a list (works with scapy 2.4, 2.5 and 2.6+)."""
    if field is None:
        return []
    if isinstance(field, list):                 # scapy >= 2.6
        return field
    records, layer = [], field                  # older scapy: chained layers
    while layer and type(layer).__name__.startswith("DNSRR"):
        records.append(layer)
        layer = layer.payload
    return records


def parse_packet(pkt):
    """scapy packet -> plain dict (or None if it is not a usable DNS packet)."""
    from scapy.all import DNS, IP, IPv6, UDP

    if not pkt.haslayer(DNS) or not pkt.haslayer(UDP):
        return None
    if pkt.haslayer(IP):
        src, dst = pkt[IP].src, pkt[IP].dst
    elif pkt.haslayer(IPv6):
        src, dst = pkt[IPv6].src, pkt[IPv6].dst
    else:
        return None
    dns, udp = pkt[DNS], pkt[UDP]
    question = dns.qd[0] if isinstance(dns.qd, list) and dns.qd else dns.qd
    if question is None or not hasattr(question, "qname"):
        return None

    answers = []
    for rr in _records(dns.an):
        if getattr(rr, "type", None) in (1, 28, 5):         # A, AAAA, CNAME
            answers.append(_text(rr.rdata).rstrip("."))

    return {
        "ts": float(pkt.time),
        "is_response": bool(dns.qr),
        "txid": dns.id,
        "src": src, "dst": dst, "sport": udp.sport, "dport": udp.dport,
        "qname": _text(question.qname).rstrip(".").lower(),
        "qtype": QTYPES.get(question.qtype, str(question.qtype)),
        "rcode": RCODES.get(dns.rcode, str(dns.rcode)),
        "answers": answers,
    }


class TransactionTracker:
    """Pairs DNS queries with responses and emits DnsEvent objects."""

    def __init__(self, timeout=5.0, source="sniffer"):
        self.timeout, self.source = timeout, source
        self.pending = {}

    def add(self, p):
        events = []
        if not p["is_response"]:
            key = (p["src"], p["sport"], p["txid"], p["qname"])
            self.pending[key] = p
        else:
            key = (p["dst"], p["dport"], p["txid"], p["qname"])
            query = self.pending.pop(key, None)
            events.append(DnsEvent(
                client_ip=p["dst"], domain=p["qname"], qtype=p["qtype"],
                rcode=p["rcode"], answers=p["answers"], server_ip=p["src"],
                source=self.source, ts=query["ts"] if query else p["ts"]))
        return events + self.flush(p["ts"])

    def flush(self, now, force=False):
        expired = [k for k, q in self.pending.items()
                   if force or now - q["ts"] > self.timeout]
        events = []
        for key in expired:
            q = self.pending.pop(key)
            events.append(DnsEvent(
                client_ip=q["src"], domain=q["qname"], qtype=q["qtype"],
                rcode="NO_RESPONSE", server_ip=q["dst"], source=self.source, ts=q["ts"]))
        return events


def build_engine(use_ti=True):
    import db_logger
    from engine import DetectionEngine
    from threat_intel import ThreatIntelService

    db_logger.init_db()
    engine = DetectionEngine(store=db_logger, sinks=[print_alert])
    if use_ti:
        engine.ti = ThreatIntelService(on_result=engine.on_ti_result)
        engine.ti.start()
    return engine


def print_alert(alert):
    colors = {"critical": "\033[1;41m", "high": "\033[1;31m", "medium": "\033[1;33m"}
    print(f"{colors.get(alert.severity, '')}{alert}\033[0m", flush=True)


def list_interfaces(conf):
    """Print every interface with an index that can be passed to --iface."""
    print(f"{'Index':>5}  {'Name':35} {'IPv4':16} Description")
    for iface in sorted(conf.ifaces.values(), key=lambda i: i.index):
        ip = getattr(iface, "ip", "") or ""
        print(f"{iface.index:>5}  {iface.name[:35]:35} {ip:16} {iface.description}")
    print(f"\nDefault interface: {conf.iface}")
    print('Use:  py sniffer.py --iface <Index>     e.g.  py sniffer.py --iface 12')


def resolve_interfaces(requested, conf):
    """Accept an index ("12"), an exact name, or part of the name/description ("wi-fi")."""
    resolved = []
    for value in requested:
        value = value.strip()
        if value.isdigit():
            try:
                resolved.append(conf.ifaces.dev_from_index(int(value)))
                continue
            except Exception:
                pass
        matches = [i for i in conf.ifaces.values()
                   if value.lower() in {i.name.lower(), i.description.lower()}]
        if not matches:
            matches = [i for i in conf.ifaces.values()
                       if value.lower() in f"{i.name} {i.description}".lower()]
        if len(matches) == 1:
            resolved.append(matches[0])
        else:
            problem = "matches several interfaces" if matches else "was not found"
            print(f"Interface '{value}' {problem}. Available interfaces:\n")
            list_interfaces(conf)
            if not conf.ifaces:
                print("\nNo interfaces at all - install Npcap from https://npcap.com "
                      "(tick 'Support loopback traffic') and reopen the terminal.")
            sys.exit(1)
    return resolved


def main(argv=None):
    parser = argparse.ArgumentParser(description="Real-time DNS / DGA / C2 monitor")
    parser.add_argument("--iface", action="append",
                        help="interface to sniff; repeat for several (default: scapy's "
                             "default interface). Lab traffic on 127.0.0.1 needs the "
                             "loopback interface (Windows: 'Npcap Loopback Adapter')")
    parser.add_argument("--pcap", help="analyse a PCAP file instead of live traffic")
    parser.add_argument("--extra-port", type=int, action="append", default=[5300],
                        help="additional UDP port carrying DNS (lab server uses 5300)")
    parser.add_argument("--no-ti", action="store_true", help="disable VirusTotal/abuse.ch")
    parser.add_argument("--quiet", action="store_true", help="do not print every query")
    parser.add_argument("--list-ifaces", action="store_true")
    args = parser.parse_args(argv)

    try:
        from scapy.all import DNS, UDP, bind_layers, conf, sniff
    except ImportError:
        sys.exit("scapy is not installed: py -m pip install scapy")

    if args.list_ifaces:
        list_interfaces(conf)
        return

    ifaces = resolve_interfaces(args.iface, conf) if args.iface else None

    for port in set(args.extra_port):
        bind_layers(UDP, DNS, dport=port)
        bind_layers(UDP, DNS, sport=port)

    engine = build_engine(use_ti=not args.no_ti)
    tracker = TransactionTracker(source="pcap" if args.pcap else "sniffer")

    def handle(pkt):
        parsed = parse_packet(pkt)
        if not parsed:
            return
        for event in tracker.add(parsed):
            if not args.quiet:
                print(f"[DNS] {event.client_ip:>15} -> {event.domain} "
                      f"{event.qtype} {event.rcode} {','.join(event.answers)}")
            engine.process(event)

    ports = " or ".join(f"udp port {p}" for p in {53, *args.extra_port})
    where = (f"file {args.pcap}" if args.pcap else
             "interface " + ", ".join(f"{i.name} ({i.description})" for i in ifaces)
             if ifaces else f"default interface {conf.iface}")
    print(f"Monitoring DNS on {where} | filter: {ports} | Ctrl+C to stop.")
    try:
        if args.pcap:
            sniff(offline=args.pcap, prn=handle, store=False)
        else:
            sniff(iface=ifaces, filter=ports, prn=handle, store=False)
    except KeyboardInterrupt:
        pass
    except PermissionError:
        sys.exit("Permission denied: run the terminal as Administrator / with sudo.")
    for event in tracker.flush(0, force=True):
        engine.process(event)
    print(f"\nDone. events={engine.stats['events']} "
          f"suspicious={engine.stats['suspicious']} alerts={engine.stats['alerts']}")
    if args.pcap and engine.ti:
        print("Waiting 5s for pending threat-intel lookups...")
        import time
        time.sleep(5)


if __name__ == "__main__":
    main()
