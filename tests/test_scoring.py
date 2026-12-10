from datetime import date, timedelta

import bumblebee_dga
import config
import dga_detector as d
from conftest import REAL_BUMBLEBEE, benign_domains


def test_real_bumblebee_domains_are_flagged():
    for domain in REAL_BUMBLEBEE:
        assert d.is_suspicious(domain), (domain, d.score_domain(domain))


def test_old_rule_regression_11_char_labels():
    # The first prototype required >= 12 chars and missed every Bumblebee domain.
    assert d.score_domain("cmid1s1zeiu.life")[0] >= config.DGA_SCORE_THRESHOLD


def test_no_false_positives_on_benign_dataset():
    flagged = [x for x in benign_domains() if d.is_suspicious(x)]
    assert flagged == []


def test_generated_bumblebee_detection_rate_above_90_percent():
    domains = []
    for offset in range(30):
        domains += bumblebee_dga.generate(day=date(2026, 1, 1) + timedelta(days=offset))
    rate = sum(d.is_suspicious(x) for x in domains) / len(domains)
    assert rate >= 0.90, rate


def test_registered_domain_and_suffixes():
    assert d.registered_domain("www.ynet.co.il") == "ynet.co.il"
    assert d.registered_domain("a.b.example.com") == "example.com"
    assert d.registered_domain("abc.life.") == "abc.life"


def test_skips_cdn_local_and_ip():
    for name in ["d3ag4hukkh62yn.cloudfront.net", "wpad.corp.local",
                 "1.0.168.192.in-addr.arpa", "8.8.8.8", "_ldap._tcp.dc._msdcs.x.com"]:
        assert d.score_domain(name)[0] == 0.0


def test_reasons_explain_the_score():
    score, reasons, feats = d.score_domain("wmds946t.life")
    assert score >= config.DGA_SCORE_THRESHOLD
    assert any("TLD .life" in r for r in reasons)
    assert feats["length"] == 8


def test_generator_shape():
    domains = bumblebee_dga.generate()
    assert len(domains) == 100
    assert all(len(x.split(".")[0]) == 11 and x.endswith(".life") for x in domains)
    assert bumblebee_dga.live_c2_domain() in domains
