import time

import pytest

import db_logger
import threat_intel
from models import TIResult
from threat_intel import (RateLimiter, ThreatFoxClient, ThreatFoxFeed, ThreatIntelService,
                          VirusTotalClient, ioc_value, is_public_ip)


def test_ioc_value_normalisation():
    assert ioc_value({"ioc": "1.2.3.4:443", "ioc_type": "ip:port"}) == ("ip", "1.2.3.4")
    assert ioc_value({"ioc": "Evil.LIFE", "ioc_type": "domain"}) == ("domain", "evil.life")
    assert ioc_value({"ioc": "http://bad.example/x", "ioc_type": "url"}) == ("domain", "bad.example")
    assert ioc_value({"ioc": "abc", "ioc_type": "md5_hash"}) is None


def test_feed_matches_parent_domain():
    feed = ThreatFoxFeed()
    feed.load([{"ioc": "evil.life", "ioc_type": "domain", "malware_printable": "BumbleBee"}])
    assert feed.match("sub.evil.life", "domain").malicious
    assert feed.match("notevil.life", "domain") is None


def test_private_and_documentation_ips_never_leave():
    assert not is_public_ip("192.168.1.5")
    assert not is_public_ip("192.0.2.66")
    assert is_public_ip("8.8.8.8")


def test_rate_limiter_four_per_minute():
    limiter = RateLimiter(4, 500)
    for _ in range(4):
        assert limiter.wait_time() == 0.0
        limiter.record()
    assert limiter.wait_time() > 50


def test_rate_limiter_daily_quota():
    limiter = RateLimiter(100, 2)
    limiter.record(); limiter.record()
    assert limiter.wait_time() is None


def test_virustotal_parsing(monkeypatch):
    def fake_http(url, data=None, headers=None, timeout=15):
        assert url.endswith("/domains/wmds946t.life") and headers["x-apikey"] == "KEY"
        return 200, {"data": {"attributes": {"last_analysis_stats": {
            "malicious": 9, "suspicious": 1, "harmless": 60, "undetected": 24, "timeout": 0}}}}
    monkeypatch.setattr(threat_intel, "_http_json", fake_http)
    result = VirusTotalClient("KEY").lookup("wmds946t.life", "domain")
    assert result.malicious and "9/94" in result.summary


def test_virustotal_not_found(monkeypatch):
    monkeypatch.setattr(threat_intel, "_http_json", lambda *a, **k: (404, None))
    assert not VirusTotalClient("KEY").lookup("unknown.example", "domain").malicious


def test_threatfox_search(monkeypatch):
    def fake_http(url, data=None, headers=None, timeout=15):
        assert headers["Auth-Key"] == "AK" and data["query"] == "search_ioc"
        return 200, {"query_status": "ok", "data": [{
            "malware_printable": "BumbleBee", "threat_type": "botnet_cc",
            "confidence_level": 100}]}
    monkeypatch.setattr(threat_intel, "_http_json", fake_http)
    result = ThreatFoxClient("AK").search("wmds946t.life", "domain")
    assert result.malicious and "BumbleBee" in result.summary


def test_threatfox_no_result(monkeypatch):
    monkeypatch.setattr(threat_intel, "_http_json",
                        lambda *a, **k: (200, {"query_status": "no_result", "data": None}))
    assert not ThreatFoxClient("AK").search("clean.example", "domain").malicious


def test_service_worker_reports_malicious_and_caches(monkeypatch):
    calls = []

    def fake_http(url, data=None, headers=None, timeout=15):
        calls.append(url)
        if "virustotal" in url:
            return 200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 5}}}}
        return 200, {"query_status": "no_result"}
    monkeypatch.setattr(threat_intel, "_http_json", fake_http)

    results = []
    service = ThreatIntelService(on_result=lambda r, ip, why: results.append((r, ip)),
                                 vt_key="KEY", abuse_key="AK", log=lambda *_: None)
    monkeypatch.setattr(service, "_feed_loop", lambda: None)
    service.start()
    service.submit("wmds946t.life", "domain", "10.0.0.15", "test")
    for _ in range(50):
        if results:
            break
        time.sleep(0.1)
    service.stop()
    assert results and results[0][0].source == "virustotal" and results[0][1] == "10.0.0.15"
    assert db_logger.ti_get("wmds946t.life", "virustotal")["malicious"] is True
    assert db_logger.ti_get("wmds946t.life", "threatfox")["malicious"] is False


def test_service_without_keys_does_nothing():
    service = ThreatIntelService(on_result=lambda *a: None, vt_key="", abuse_key="",
                                 log=lambda *_: None)
    service.submit("evil.life", "domain", "10.0.0.1", "x")
    assert service.queue.empty()
