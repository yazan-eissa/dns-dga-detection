import config
import bumblebee_dga
import db_logger
from engine import DetectionEngine
from models import DnsEvent
from threat_intel import ThreatFoxFeed

CLIENT = "10.0.0.15"


def run(events, engine=None):
    engine = engine or DetectionEngine(store=db_logger, sinks=[])
    alerts = []
    for ev in events:
        alerts += engine.process(ev)
    return engine, alerts


def rules(alerts):
    return {a.rule for a in alerts}


def test_normal_browsing_produces_no_alerts():
    names = ["www.google.com", "www.ynet.co.il", "github.com", "moodle.sce.ac.il",
             "www.youtube.com", "login.microsoftonline.com"] * 5
    events = [DnsEvent(CLIENT, n, answers=["142.250.1.1"], ts=1000 + i * 2.7)
              for i, n in enumerate(names)]
    assert run(events)[1] == []


def test_bumblebee_dga_then_c2_resolution():
    domains = bumblebee_dga.generate()
    c2 = domains[bumblebee_dga.LIVE_C2_INDEX]
    events = []
    for i, name in enumerate(domains[: bumblebee_dga.LIVE_C2_INDEX + 1]):
        if name == c2:
            events.append(DnsEvent(CLIENT, name, answers=["203.0.113.66"], ts=1000 + i * 0.1))
        else:
            events.append(DnsEvent(CLIENT, name, rcode="NXDOMAIN", ts=1000 + i * 0.1))
    _, alerts = run(events)
    found = rules(alerts)
    assert {"DGA_BURST", "NXDOMAIN_FLOOD", "DGA_C2_RESOLVED"} <= found
    c2_alert = next(a for a in alerts if a.rule == "DGA_C2_RESOLVED")
    assert c2_alert.indicator == c2 and c2_alert.severity == "critical"


def test_alerts_are_per_client_ip():
    domains = bumblebee_dga.generate()[:20]
    events = [DnsEvent(f"10.0.0.{i % 10}", n, rcode="NXDOMAIN", ts=1000 + i)
              for i, n in enumerate(domains)]
    # 20 DGA names spread over 10 hosts = 2 per host: below the per-host threshold
    assert "DGA_BURST" not in rules(run(events)[1])


def test_beaconing_detected_with_small_jitter():
    times = [1000, 1010.3, 1019.8, 1030.1, 1040.0, 1049.7, 1060.2]
    events = [DnsEvent(CLIENT, "update-check.example.org", answers=["198.51.100.7"], ts=t)
              for t in times]
    alerts = run(events)[1]
    assert "BEACONING" in rules(alerts)


def test_irregular_queries_are_not_beaconing():
    times = [1000, 1003, 1040, 1041, 1100, 1180, 1185, 1300]
    events = [DnsEvent(CLIENT, "news.example.org", ts=t) for t in times]
    assert "BEACONING" not in rules(run(events)[1])


def test_dns_tunneling():
    events = [DnsEvent(CLIENT, f"{'a' * 20}{i:012d}.{i}.sync-cdn.xyz", "TXT",
                       rcode="NXDOMAIN", ts=1000 + i * 0.2) for i in range(40)]
    assert "DNS_TUNNELING" in rules(run(events)[1])


def test_high_volume_from_one_host():
    events = [DnsEvent(CLIENT, f"host{i}.portal.test", ts=1000 + i * 0.05)
              for i in range(config.HIGH_VOLUME_QUERIES + 5)]
    assert "HIGH_VOLUME" in rules(run(events)[1])


def test_cooldown_prevents_alert_storm():
    domains = bumblebee_dga.generate()
    events = [DnsEvent(CLIENT, n, rcode="NXDOMAIN", ts=1000 + i * 0.1)
              for i, n in enumerate(domains)]
    alerts = run(events)[1]
    assert sum(a.rule == "DGA_BURST" for a in alerts) == 1


class FakeTI:
    """Threat-intel stub with a preloaded ThreatFox feed."""

    def __init__(self):
        self.feed = ThreatFoxFeed()
        self.feed.load([
            {"ioc": "wmds946t.life", "ioc_type": "domain", "malware": "win.bumblebee",
             "malware_printable": "BumbleBee", "threat_type": "botnet_cc",
             "confidence_level": 100},
            {"ioc": "45.9.148.10:443", "ioc_type": "ip:port", "malware_printable": "BumbleBee",
             "threat_type": "botnet_cc", "confidence_level": 75},
        ])
        self.submitted = []

    def local_match(self, indicator, kind):
        return self.feed.match(indicator, kind)

    def submit(self, indicator, kind, client_ip, reason, use_vt=True):
        self.submitted.append((indicator, kind, use_vt))


def test_threatfox_feed_match_on_domain_and_resolved_ip():
    ti = FakeTI()
    engine = DetectionEngine(store=db_logger, ti=ti, sinks=[])
    _, alerts = run([
        DnsEvent(CLIENT, "wmds946t.life", answers=["45.9.148.10"], ts=1000),
        DnsEvent(CLIENT, "innocent-looking.example.com", answers=["45.9.148.10"], ts=1400),
    ], engine)
    hits = [a for a in alerts if a.rule == "TI_THREATFOX_FEED"]
    assert {a.indicator for a in hits} == {"wmds946t.life", "45.9.148.10"}
    assert all("BumbleBee" in a.description for a in hits)


def test_suspicious_domains_are_sent_for_online_lookup():
    ti = FakeTI()
    engine = DetectionEngine(store=db_logger, ti=ti, sinks=[])
    run([DnsEvent(CLIENT, "cmid1s1zeiu.life", rcode="NXDOMAIN", ts=1000),
         DnsEvent(CLIENT, "www.google.com", ts=1001)], engine)
    assert ("cmid1s1zeiu.life", "domain", False) in ti.submitted
    assert all(i != "www.google.com" for i, _, _ in ti.submitted)


def test_events_and_alerts_are_stored():
    domains = bumblebee_dga.generate()[:10]
    run([DnsEvent(CLIENT, n, rcode="NXDOMAIN", ts=1000 + i) for i, n in enumerate(domains)])
    import sqlite3
    with sqlite3.connect(db_logger.DB_PATH) as conn:
        assert conn.execute("SELECT COUNT(*) FROM dns_events").fetchone()[0] == 10
        assert conn.execute("SELECT COUNT(*) FROM alerts WHERE rule='DGA_BURST'").fetchone()[0] == 1


def test_reset_clears_database_and_engine_state():
    domains = bumblebee_dga.generate()
    engine, alerts = run([DnsEvent(CLIENT, n, rcode="NXDOMAIN", ts=1000 + i * 0.1)
                          for i, n in enumerate(domains[:20])])
    assert "DGA_BURST" in rules(alerts)
    db_logger.reset_data()
    engine._reset_checked = 0                  # skip the 2-second polling delay
    _, alerts = run([DnsEvent(CLIENT, n, rcode="NXDOMAIN", ts=1010 + i * 0.1)
                     for i, n in enumerate(domains[20:40])], engine)
    assert "DGA_BURST" in rules(alerts)        # cooldown was cleared -> alerts again
    import sqlite3
    with sqlite3.connect(db_logger.DB_PATH) as conn:
        assert conn.execute("SELECT COUNT(*) FROM dns_events").fetchone()[0] == 20
