"""Shared data structures used by every part of the pipeline."""

from dataclasses import dataclass, field
from typing import List, Optional
import time


@dataclass
class DnsEvent:
    """One DNS transaction (query + response when available)."""
    client_ip: str
    domain: str
    qtype: str = "A"
    rcode: str = "NOERROR"            # NOERROR / NXDOMAIN / SERVFAIL / NO_RESPONSE
    answers: List[str] = field(default_factory=list)   # resolved IPs / CNAMEs
    server_ip: str = ""
    source: str = "sniffer"           # "sniffer", "pcap" or "lab"
    ts: float = field(default_factory=time.time)


@dataclass
class Alert:
    rule: str                         # e.g. DGA_BURST, TI_THREATFOX_MATCH
    severity: str                     # low / medium / high / critical
    client_ip: str
    indicator: str                    # domain or IP the alert is about
    description: str
    mitre: str = ""
    details: dict = field(default_factory=dict)
    ts: float = field(default_factory=time.time)

    def __str__(self):
        return (f"[{self.severity.upper()}] {self.rule} | client={self.client_ip} "
                f"| {self.indicator} | {self.description}"
                + (f" | MITRE {self.mitre}" if self.mitre else ""))


@dataclass
class TIResult:
    """Normalised answer from a threat-intelligence source."""
    indicator: str
    kind: str                         # "domain" or "ip"
    source: str                       # "virustotal" / "threatfox"
    malicious: bool
    summary: str = ""
    raw: Optional[dict] = None
