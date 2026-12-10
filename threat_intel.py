"""Threat-intelligence enrichment: abuse.ch ThreatFox + VirusTotal.

Design
------
* ThreatFox feed  - the recent IOC list (get_iocs, last 7 days) is downloaded
  once an hour and kept in memory, so EVERY domain and resolved IP is checked
  locally and instantly, without spending API calls.
* ThreatFox search - on-demand lookup (search_ioc) for suspicious indicators
  that are older than the feed window.
* VirusTotal      - reputation of domains / IPs that already triggered a rule.
  The public API allows 4 requests/minute and 500/day, so lookups go through
  a rate limiter, a queue and a 24h SQLite cache.

All network calls run in a background worker thread so packet capture never
blocks. Results that are malicious are reported through `on_result`.

Note: indicators sent to these services leave your network. Private and
documentation IP ranges are never sent.
"""

import ipaddress
import json
import queue
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

import config
import db_logger
from models import TIResult

THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
VT_URL = "https://www.virustotal.com/api/v3"
FEED_FILE = config.DATA_DIR / "threatfox_feed.json"
USER_AGENT = "DNS-DGA-Detector/2.0 (student project)"


def is_public_ip(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_global


def _http_json(url, data=None, headers=None, timeout=15):
    """Return (status_code, parsed_json_or_None)."""
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, method="POST" if body else "GET")
    req.add_header("User-Agent", USER_AGENT)
    if body:
        req.add_header("Content-Type", "application/json")
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode() or "null")
    except urllib.error.HTTPError as err:
        return err.code, None


class RateLimiter:
    """Sliding-window limiter: N per minute and M per day."""

    def __init__(self, per_minute, per_day):
        self.per_minute, self.per_day = per_minute, per_day
        self.calls = []
        self.day_count, self.day = 0, time.strftime("%Y-%m-%d")

    def wait_time(self):
        now = time.time()
        if time.strftime("%Y-%m-%d") != self.day:
            self.day, self.day_count = time.strftime("%Y-%m-%d"), 0
        if self.day_count >= self.per_day:
            return None                                   # quota exhausted
        self.calls = [t for t in self.calls if now - t < 60]
        if len(self.calls) < self.per_minute:
            return 0.0
        return 60 - (now - self.calls[0]) + 0.1

    def record(self):
        self.calls.append(time.time())
        self.day_count += 1


# --------------------------------------------------------------------------- #
# abuse.ch ThreatFox
# --------------------------------------------------------------------------- #
class ThreatFoxClient:
    def __init__(self, auth_key):
        self.auth_key = auth_key

    def _post(self, payload):
        status, data = _http_json(THREATFOX_URL, payload, {"Auth-Key": self.auth_key})
        if status != 200 or not isinstance(data, dict):
            raise RuntimeError(f"ThreatFox HTTP {status}")
        return data

    def recent_iocs(self, days=config.THREATFOX_FEED_DAYS):
        data = self._post({"query": "get_iocs", "days": days})
        if data.get("query_status") != "ok":
            return []
        return data.get("data") or []

    def search(self, term, kind):
        data = self._post({"query": "search_ioc", "search_term": term, "exact_match": True})
        if data.get("query_status") == "ok" and data.get("data"):
            first = data["data"][0]
            return TIResult(term, kind, "threatfox", True, describe_ioc(first), first)
        return TIResult(term, kind, "threatfox", False, "not listed")


def describe_ioc(ioc):
    return (f"ThreatFox: {ioc.get('malware_printable') or ioc.get('malware')} "
            f"({ioc.get('threat_type')}, confidence {ioc.get('confidence_level')}%)")


def ioc_value(ioc):
    """Normalise a ThreatFox IOC to (kind, value) or None."""
    kind, value = ioc.get("ioc_type"), (ioc.get("ioc") or "").strip().lower()
    if kind == "domain":
        return "domain", value.rstrip(".")
    if kind == "ip:port":
        return "ip", value.rsplit(":", 1)[0].strip("[]")
    if kind == "url":
        host = urlparse(value).hostname
        if host:
            return ("ip" if is_public_ip(host) else "domain"), host
    return None


class ThreatFoxFeed:
    """In-memory index of recent ThreatFox IOCs, persisted to disk."""

    def __init__(self, client=None):
        self.client = client
        self.domains, self.ips = {}, {}
        self.fetched_at = 0.0
        self.lock = threading.Lock()

    def load(self, iocs, fetched_at=None):
        domains, ips = {}, {}
        for ioc in iocs:
            parsed = ioc_value(ioc)
            if not parsed:
                continue
            kind, value = parsed
            (domains if kind == "domain" else ips)[value] = describe_ioc(ioc)
        with self.lock:
            self.domains, self.ips = domains, ips
            self.fetched_at = fetched_at or time.time()

    def load_from_disk(self):
        if FEED_FILE.exists():
            saved = json.loads(FEED_FILE.read_text(encoding="utf-8"))
            self.load(saved.get("iocs", []), saved.get("fetched_at"))

    def refresh(self):
        iocs = self.client.recent_iocs()
        FEED_FILE.parent.mkdir(parents=True, exist_ok=True)
        FEED_FILE.write_text(json.dumps({"fetched_at": time.time(), "iocs": iocs}),
                             encoding="utf-8")
        self.load(iocs)
        return len(iocs)

    def match(self, indicator, kind):
        indicator = indicator.lower().rstrip(".")
        with self.lock:
            if kind == "ip":
                summary = self.ips.get(indicator)
            else:
                # match the domain itself or any parent (sub.evil.life -> evil.life)
                parts = indicator.split(".")
                summary = next((self.domains[".".join(parts[i:])]
                                for i in range(len(parts) - 1)
                                if ".".join(parts[i:]) in self.domains), None)
        if summary:
            return TIResult(indicator, kind, "threatfox-feed", True, summary)
        return None

    def __len__(self):
        return len(self.domains) + len(self.ips)


# --------------------------------------------------------------------------- #
# VirusTotal
# --------------------------------------------------------------------------- #
class VirusTotalClient:
    def __init__(self, api_key):
        self.api_key = api_key

    def lookup(self, indicator, kind):
        path = "ip_addresses" if kind == "ip" else "domains"
        status, data = _http_json(f"{VT_URL}/{path}/{indicator}",
                                  headers={"x-apikey": self.api_key})
        if status == 404:
            return TIResult(indicator, kind, "virustotal", False, "VT: not found")
        if status == 429:
            raise RuntimeError("VT rate limited")
        if status != 200 or not data:
            raise RuntimeError(f"VT HTTP {status}")
        stats = data["data"]["attributes"].get("last_analysis_stats", {})
        bad = stats.get("malicious", 0)
        total = sum(stats.values()) or 0
        malicious = bad >= config.VT_MALICIOUS_THRESHOLD
        summary = (f"VT: {bad}/{total} engines malicious, "
                   f"{stats.get('suspicious', 0)} suspicious")
        return TIResult(indicator, kind, "virustotal", malicious, summary, stats)


# --------------------------------------------------------------------------- #
# Service used by the detection engine
# --------------------------------------------------------------------------- #
class ThreatIntelService:
    def __init__(self, on_result, vt_key=config.VT_API_KEY,
                 abuse_key=config.ABUSECH_AUTH_KEY, log=print):
        self.on_result, self.log = on_result, log
        self.threatfox = ThreatFoxClient(abuse_key) if abuse_key else None
        self.vt = VirusTotalClient(vt_key) if vt_key else None
        self.feed = ThreatFoxFeed(self.threatfox)
        self.vt_limiter = RateLimiter(config.VT_REQUESTS_PER_MINUTE,
                                      config.VT_REQUESTS_PER_DAY)
        self.tf_limiter = RateLimiter(30, 5000)          # be polite to abuse.ch
        self.queue = queue.Queue(maxsize=500)
        self.pending = set()
        self.pending_lock = threading.Lock()
        self._stop = threading.Event()

    # -- lifecycle ---------------------------------------------------------
    def start(self):
        try:
            self.feed.load_from_disk()
        except (OSError, ValueError) as err:
            self.log(f"[TI] could not read cached feed: {err}")
        self.log(f"[TI] ThreatFox: {'enabled' if self.threatfox else 'DISABLED (no ABUSECH_AUTH_KEY)'}"
                 f" | VirusTotal: {'enabled' if self.vt else 'DISABLED (no VT_API_KEY)'}"
                 f" | cached feed IOCs: {len(self.feed)}")
        threading.Thread(target=self._worker, daemon=True, name="ti-worker").start()
        if self.threatfox:
            threading.Thread(target=self._feed_loop, daemon=True, name="ti-feed").start()

    def stop(self):
        self._stop.set()

    def _feed_loop(self):
        while not self._stop.is_set():
            if time.time() - self.feed.fetched_at >= config.THREATFOX_REFRESH_SECONDS:
                try:
                    count = self.feed.refresh()
                    self.log(f"[TI] ThreatFox feed refreshed: {count} IOCs "
                             f"({len(self.feed.domains)} domains, {len(self.feed.ips)} IPs)")
                except Exception as err:                    # network errors, bad key...
                    self.log(f"[TI] ThreatFox feed refresh failed: {err}")
            self._stop.wait(60)

    # -- API used by the engine -------------------------------------------
    def local_match(self, indicator, kind):
        """Instant check against the in-memory ThreatFox feed."""
        if kind == "ip" and not is_public_ip(indicator):
            return None
        return self.feed.match(indicator, kind)

    def submit(self, indicator, kind, client_ip, reason, use_vt=True):
        """Queue an online lookup (ThreatFox search + optionally VirusTotal)."""
        if kind == "ip" and not is_public_ip(indicator):
            return
        if not (self.threatfox or (self.vt and use_vt)):
            return
        with self.pending_lock:
            if indicator in self.pending:
                return
            self.pending.add(indicator)
        try:
            self.queue.put_nowait((indicator, kind, client_ip, reason, use_vt))
        except queue.Full:
            with self.pending_lock:
                self.pending.discard(indicator)
            self.log(f"[TI] queue full, skipped {indicator}")

    # -- worker ------------------------------------------------------------
    def _worker(self):
        while not self._stop.is_set():
            try:
                indicator, kind, client_ip, reason, use_vt = self.queue.get(timeout=1)
            except queue.Empty:
                continue
            try:
                if self.threatfox:
                    self._lookup("threatfox", self.threatfox.search, self.tf_limiter,
                                 indicator, kind, client_ip, reason)
                if self.vt and use_vt:
                    self._lookup("virustotal", self.vt.lookup, self.vt_limiter,
                                 indicator, kind, client_ip, reason)
            finally:
                with self.pending_lock:
                    self.pending.discard(indicator)

    def _lookup(self, source, func, limiter, indicator, kind, client_ip, reason):
        cached = db_logger.ti_get(indicator, source)
        if cached is not None:
            result = TIResult(indicator, kind, source, cached["malicious"], cached["summary"])
        else:
            wait = limiter.wait_time()
            while wait and not self._stop.is_set():
                time.sleep(min(wait, 5))
                wait = limiter.wait_time()
            if wait is None:
                self.log(f"[TI] {source} daily quota reached, skipped {indicator}")
                return
            limiter.record()
            try:
                result = func(indicator, kind)
            except Exception as err:
                self.log(f"[TI] {source} lookup failed for {indicator}: {err}")
                return
            db_logger.ti_put(result)
            self.log(f"[TI] {source}: {indicator} -> {result.summary}")
        if result.malicious:
            self.on_result(result, client_ip, reason)
