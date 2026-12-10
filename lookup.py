"""Manually check domains / IPs against VirusTotal and abuse.ch ThreatFox.

    python lookup.py wmds946t.life 185.174.100.203
    python lookup.py --refresh-feed          # download the recent ThreatFox IOC feed
"""

import argparse
import ipaddress

import config
import db_logger
import dga_detector
from threat_intel import ThreatFoxClient, ThreatFoxFeed, VirusTotalClient


def kind_of(value):
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        return "domain"


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("indicators", nargs="*")
    parser.add_argument("--refresh-feed", action="store_true")
    args = parser.parse_args()
    db_logger.init_db()

    tf = ThreatFoxClient(config.ABUSECH_AUTH_KEY) if config.ABUSECH_AUTH_KEY else None
    vt = VirusTotalClient(config.VT_API_KEY) if config.VT_API_KEY else None
    if not (tf or vt):
        print("No API keys found. Copy .env.example to .env and add VT_API_KEY / ABUSECH_AUTH_KEY.")

    feed = ThreatFoxFeed(tf)
    if args.refresh_feed and tf:
        print(f"ThreatFox feed: {feed.refresh()} IOCs downloaded -> data/threatfox_feed.json")
    else:
        feed.load_from_disk()

    for value in args.indicators:
        value = value.strip().lower().replace("[.]", ".")
        kind = kind_of(value)
        print(f"\n=== {value} ({kind})")
        if kind == "domain":
            score, reasons, _ = dga_detector.score_domain(value)
            print(f"  DGA score: {score} {'(SUSPICIOUS)' if score >= config.DGA_SCORE_THRESHOLD else ''}")
            for reason in reasons:
                print(f"    - {reason}")
        hit = feed.match(value, kind)
        print(f"  ThreatFox feed : {hit.summary if hit else 'not in recent feed'}")
        for name, client in (("ThreatFox API", tf), ("VirusTotal", vt)):
            if not client:
                continue
            try:
                result = client.search(value, kind) if client is tf else client.lookup(value, kind)
                db_logger.ti_put(result)
                flag = "MALICIOUS" if result.malicious else "clean/unknown"
                print(f"  {name:14} : {flag} - {result.summary}")
            except Exception as err:
                print(f"  {name:14} : error - {err}")


if __name__ == "__main__":
    main()
