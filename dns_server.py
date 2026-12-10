"""Closed lab DNS resolver (127.0.0.1:5300) used for the attack simulation.

It never forwards queries to the Internet. It answers a few *.test names and
the Bumblebee-style "live C2" domain of the day (with a documentation-only
IP), and returns NXDOMAIN for everything else - exactly what an infected
host sees when most DGA domains are unregistered.

    python dns_server.py              # resolver + built-in detection
    python dns_server.py --no-detect  # resolver only (when sniffer.py watches port 5300)
    python dns_server.py --host 0.0.0.0   # accept queries from a virtual machine
"""

import argparse
import time

from dnslib import A, QTYPE, RCODE, RR
from dnslib.server import BaseResolver, DNSServer

import bumblebee_dga
import config
from models import DnsEvent

LAB_RECORDS = {
    "portal.test": "192.0.2.10",
    "docs.test": "192.0.2.11",
}


class LabResolver(BaseResolver):

    def __init__(self, engine=None):
        self.engine = engine

    def records(self):
        records = dict(LAB_RECORDS)
        records[bumblebee_dga.live_c2_domain()] = bumblebee_dga.LIVE_C2_IP
        return records

    def resolve(self, request, handler):
        domain = str(request.q.qname).rstrip(".").lower()
        qtype = QTYPE[request.q.qtype]
        reply = request.reply()
        answers = []

        ip = self.records().get(domain)
        if ip:
            if qtype == "A":
                reply.add_answer(RR(rname=request.q.qname, rtype=QTYPE.A,
                                    rdata=A(ip), ttl=5))
                answers.append(ip)
            result = "NOERROR"
        else:
            reply.header.rcode = RCODE.NXDOMAIN
            result = "NXDOMAIN"

        print(f"[LAB DNS] {handler.client_address[0]} -> {domain} {qtype} {result}")
        if self.engine:
            self.engine.process(DnsEvent(
                client_ip=handler.client_address[0], domain=domain, qtype=qtype,
                rcode=result, answers=answers, server_ip=handler.server.server_address[0], source="lab"))
        return reply


def main():
    parser = argparse.ArgumentParser(description="Closed lab DNS resolver")
    parser.add_argument("--no-detect", action="store_true",
                        help="only answer queries (use when sniffer.py is running)")
    parser.add_argument("--no-ti", action="store_true", help="disable VirusTotal/abuse.ch")
    parser.add_argument("--host", default=config.LAB_HOST,
                        help="address to listen on; 0.0.0.0 or the host-only adapter IP "
                             "lets a virtual machine reach the lab server")
    parser.add_argument("--port", type=int, default=config.LAB_PORT)
    args = parser.parse_args()

    engine = None
    if not args.no_detect:
        from sniffer import build_engine
        engine = build_engine(use_ti=not args.no_ti)

    server = DNSServer(LabResolver(engine), address=args.host, port=args.port)
    print("=" * 60)
    print(f"Lab DNS resolver on {args.host}:{args.port} "
          f"(detection {'OFF' if args.no_detect else 'ON'})")
    if args.host != "127.0.0.1":
        print("Reachable from other machines (VM). It still never forwards queries to the "
              "Internet. Use a Host-only network for the VM.")
    print(f"Today's simulated live C2: {bumblebee_dga.live_c2_domain()} "
          f"-> {bumblebee_dga.LIVE_C2_IP}")
    print("=" * 60)
    server.start_thread()
    try:
        while server.isAlive():
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nLab DNS server stopped.")
        server.stop()


if __name__ == "__main__":
    main()
