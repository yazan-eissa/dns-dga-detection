"""Detection engine: turns DNS events into alerts.

Input : DnsEvent objects (from the scapy sniffer, a PCAP file or the lab server)
Output: Alert objects (printed, stored in SQLite, shown in the dashboard)

Rules
-----
Per domain (lexical)      DGA score from dga_detector.score_domain
Per client IP, 60s window DGA_BURST, NXDOMAIN_FLOOD, HIGH_VOLUME,
                          DGA_C2_RESOLVED, DNS_TUNNELING
Per client + domain       BEACONING (regular intervals over 15 minutes)
Threat intelligence       TI_THREATFOX_FEED (local, instant),
                          TI_THREATFOX / TI_VIRUSTOTAL (online, async)
"""

import statistics
import threading
import time
from collections import defaultdict, deque

import config
import dga_detector
from models import Alert

MITRE_DGA = "T1568.002 Dynamic Resolution: Domain Generation Algorithms"
MITRE_DNS_C2 = "T1071.004 Application Layer Protocol: DNS"
MITRE_EXFIL_DNS = "T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol"


class DetectionEngine:
    def __init__(self, store=None, ti=None, sinks=None):
        """
        store : module/object with save_event(...) and save_alert(...) (db_logger) or None
        ti    : ThreatIntelService or None
        sinks : list of callables that receive every Alert (default: print)
        """
        self.store, self.ti = store, ti
        self.sinks = sinks if sinks is not None else [print]
        self.lock = threading.RLock()
        self.window = defaultdict(deque)        # client -> deque of event records
        self.beacons = defaultdict(deque)       # (client, reg_domain) -> timestamps
        self.last_alert = {}                    # (rule, client, key) -> ts
        self.stats = defaultdict(int)
        self._reset_seen = self._read_reset_at()
        self._reset_checked = time.time()

    # ------------------------------------------------------------------ #
    def process(self, event):
        """Analyse one DNS event and return the alerts it produced."""
        self._check_reset()
        score, reasons, feats = dga_detector.score_domain(event.domain)
        suspicious = score >= config.DGA_SCORE_THRESHOLD
        reg = feats.get("registered_domain") or dga_detector.registered_domain(event.domain)
        alerts = []

        with self.lock:
            self.stats["events"] += 1
            self.stats["suspicious"] += int(suspicious)
            alerts += self._threat_feed_checks(event)
            alerts += self._window_rules(event, reg, score, suspicious, reasons)
            alerts += self._beacon_rule(event, reg, suspicious)
            alerts = [a for a in alerts if self._not_in_cooldown(a, event.ts)]

        if self.store:
            self.store.save_event(event, score, suspicious, alert=bool(alerts))
        for alert in alerts:
            self.emit(alert)
        self._queue_online_lookups(event, reg, suspicious, alerts)
        return alerts

    def emit(self, alert):
        self.stats["alerts"] += 1
        if self.store:
            self.store.save_alert(alert)
        for sink in self.sinks:
            sink(alert)

    def on_ti_result(self, result, client_ip, reason):
        """Callback from the ThreatIntelService worker thread."""
        rule = "TI_VIRUSTOTAL" if result.source == "virustotal" else "TI_THREATFOX"
        alert = Alert(rule, "critical" if result.source != "virustotal" else "high",
                      client_ip, result.indicator,
                      f"{result.summary} (looked up because: {reason})",
                      MITRE_DNS_C2, {"source": result.source})
        with self.lock:
            if not self._not_in_cooldown(alert, alert.ts):
                return
        self.emit(alert)

    # ------------------------------------------------------------------ #
    def _threat_feed_checks(self, event):
        if not self.ti:
            return []
        alerts = []
        hit = self.ti.local_match(event.domain, "domain")
        if hit:
            alerts.append(Alert("TI_THREATFOX_FEED", "critical", event.client_ip,
                                event.domain, f"Known malicious domain - {hit.summary}",
                                MITRE_DNS_C2))
        for ip in event.answers:
            hit = self.ti.local_match(ip, "ip")
            if hit:
                alerts.append(Alert("TI_THREATFOX_FEED", "critical", event.client_ip, ip,
                                    f"{event.domain} resolved to known malicious IP - "
                                    f"{hit.summary}", MITRE_DNS_C2,
                                    {"domain": event.domain}))
        return alerts

    def _window_rules(self, event, reg, score, suspicious, reasons):
        win = self.window[event.client_ip]
        win.append({"ts": event.ts, "domain": event.domain, "reg": reg,
                    "rcode": event.rcode, "suspicious": suspicious})
        while win and event.ts - win[0]["ts"] > config.WINDOW_SECONDS:
            win.popleft()

        alerts, client = [], event.client_ip
        total = len(win)
        nx = sum(r["rcode"] == "NXDOMAIN" for r in win)
        dga_domains = {r["reg"] for r in win if r["suspicious"]}
        failed_dga = {r["reg"] for r in win if r["suspicious"] and r["rcode"] == "NXDOMAIN"}

        # 1. Many different random-looking domains in a short time
        if len(dga_domains) >= config.DGA_BURST_MIN_DOMAINS:
            alerts.append(Alert(
                "DGA_BURST", "high", client, f"{len(dga_domains)} domains",
                f"{len(dga_domains)} distinct DGA-like domains in "
                f"{config.WINDOW_SECONDS}s", MITRE_DGA,
                {"sample": sorted(dga_domains)[:10]}))

        # 2. Lots of failed lookups (typical for DGA: most names are unregistered)
        if nx >= config.NXDOMAIN_MIN_COUNT and nx / total >= config.NXDOMAIN_MIN_RATIO:
            alerts.append(Alert(
                "NXDOMAIN_FLOOD", "medium", client, f"{nx}/{total} NXDOMAIN",
                f"{nx} of {total} queries failed (NXDOMAIN) in "
                f"{config.WINDOW_SECONDS}s", MITRE_DGA))

        # 3. After many failed DGA names one finally resolves -> active C2
        if (suspicious and event.rcode == "NOERROR" and event.answers
                and len(failed_dga - {reg}) >= config.C2_RESOLVED_MIN_FAILURES):
            alerts.append(Alert(
                "DGA_C2_RESOLVED", "critical", client, event.domain,
                f"DGA-like domain resolved to {', '.join(event.answers)} after "
                f"{len(failed_dga)} failed DGA lookups - probable live C2",
                f"{MITRE_DGA}; {MITRE_DNS_C2}",
                {"answers": event.answers, "score": score, "reasons": reasons}))

        # 4. Volume: one client sending an abnormal number of queries
        if total >= config.HIGH_VOLUME_QUERIES:
            alerts.append(Alert(
                "HIGH_VOLUME", "medium", client, f"{total} queries",
                f"{total} DNS queries in {config.WINDOW_SECONDS}s from one host",
                MITRE_DNS_C2))

        # 5. DNS tunneling: many long unique subdomains under one domain
        sub = event.domain[: -len(reg)].rstrip(".") if event.domain.endswith(reg) else ""
        if len(sub) >= config.TUNNEL_MIN_LABEL_LEN and not dga_detector.is_allowlisted(event.domain):
            unique = {r["domain"] for r in win if r["reg"] == reg
                      and len(r["domain"]) - len(reg) - 1 >= config.TUNNEL_MIN_LABEL_LEN}
            if len(unique) >= config.TUNNEL_MIN_SUBDOMAINS:
                alerts.append(Alert(
                    "DNS_TUNNELING", "high", client, reg,
                    f"{len(unique)} long unique subdomains of {reg} in "
                    f"{config.WINDOW_SECONDS}s (possible data tunneling)",
                    f"{MITRE_DNS_C2}; {MITRE_EXFIL_DNS}"))
        return alerts

    def _beacon_rule(self, event, reg, suspicious):
        if dga_detector.should_skip(event.domain):
            return []
        times = self.beacons[(event.client_ip, reg)]
        if times and event.ts - times[-1] < 1.0:      # A + AAAA / retries = one beacon
            return []
        times.append(event.ts)
        while times and event.ts - times[0] > config.BEACON_WINDOW_SECONDS:
            times.popleft()
        if len(times) < config.BEACON_MIN_QUERIES:
            return []
        intervals = [b - a for a, b in zip(times, list(times)[1:])]
        mean = statistics.mean(intervals)
        if mean < config.BEACON_MIN_INTERVAL:
            return []
        jitter = statistics.pstdev(intervals) / mean
        if jitter > config.BEACON_MAX_JITTER:
            return []
        return [Alert(
            "BEACONING", "high" if suspicious else "medium", event.client_ip, reg,
            f"{len(times)} queries to {reg} every ~{mean:.1f}s "
            f"(jitter {jitter:.0%}) - periodic C2 check-in pattern",
            MITRE_DNS_C2, {"mean_interval": round(mean, 2), "jitter": round(jitter, 3)})]

    # ------------------------------------------------------------------ #
    def _read_reset_at(self):
        getter = getattr(self.store, "get_reset_at", None)
        return getter() if getter else 0.0

    def _check_reset(self):
        """Clear in-memory state when the dashboard "Reset" button was pressed."""
        if time.time() - self._reset_checked < 2:
            return
        self._reset_checked = time.time()
        reset_at = self._read_reset_at()
        if reset_at > self._reset_seen:
            self._reset_seen = reset_at
            self.reset()

    def reset(self):
        with self.lock:
            self.window.clear()
            self.beacons.clear()
            self.last_alert.clear()
            self.stats.clear()
        print("[ENGINE] state cleared (reset from dashboard)")

    def _not_in_cooldown(self, alert, ts):
        key = (alert.rule, alert.client_ip,
               "" if alert.rule in {"DGA_BURST", "NXDOMAIN_FLOOD", "HIGH_VOLUME"}
               else alert.indicator)
        last = self.last_alert.get(key)
        if last is not None and ts - last < config.ALERT_COOLDOWN_SECONDS:
            return False
        self.last_alert[key] = ts
        return True

    def _queue_online_lookups(self, event, reg, suspicious, alerts):
        """Spend API quota only on indicators that matter."""
        if not self.ti:
            return
        rules = {a.rule for a in alerts}
        important = rules & {"DGA_C2_RESOLVED", "BEACONING", "DNS_TUNNELING"}
        if suspicious or important:
            reason = ", ".join(sorted(rules)) or "DGA-like domain"
            # ThreatFox search for every suspicious name; VirusTotal (4/min) only
            # when a behavioural rule fired.
            self.ti.submit(reg, "domain", event.client_ip, reason, use_vt=bool(important))
            if important:
                for ip in event.answers:
                    self.ti.submit(ip, "ip", event.client_ip, reason, use_vt=True)
