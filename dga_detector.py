"""Lexical DGA scoring of a single domain name.

Instead of one hard rule (length >= 12 AND entropy >= X) the domain gets a
score between 0 and 1 built from several independent features. Each feature
that fires adds a weight and a human-readable reason, so every decision can
be explained during the project defence.

Bumblebee's DGA produces 11-character second-level labels from [a-z0-9]
under the .life TLD (e.g. "cmid1s1zeiu.life"). The old rule (>= 12 chars)
missed all of them; these features catch them while ignoring normal names.
"""

import ipaddress
import math
import re
from collections import Counter

import config

VOWELS = set("aeiou")

# Most frequent English letter pairs. Real names ("crowdstrike", "letsencrypt")
# are built from them; random DGA labels almost never are.
COMMON_BIGRAMS = set("""
th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha
as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur ca el
ta la ns ge ly ei os no pe do su pa ec ac ot di ol tr sh il wa et ow ad mi us
ss ee ct oo id un rt so ke pr ne ni ir lo ry ap ck ag ut ov am po ia sp mo ab
ok bo im ev ex fo go ho ip ki ku nk ob od op pl rd ps qu rk sa sc sk sl sm sn
sw ty ub ud ul up vi wo ye yo ze
""".split())

# Second-level public suffixes that matter for our region / common traffic.
MULTI_PART_SUFFIXES = {
    "co.il", "org.il", "ac.il", "gov.il", "net.il", "muni.il", "k12.il", "idf.il",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "com.br", "co.in", "co.za", "com.cn", "com.tr", "com.mx", "co.kr",
}

# Infrastructure that legitimately uses random-looking hostnames.
ALLOWLIST_SUFFIXES = (
    "cloudfront.net", "amazonaws.com", "akamaized.net", "akamaiedge.net",
    "akamai.net", "edgekey.net", "edgesuite.net", "azureedge.net", "azurefd.net",
    "windows.net", "cloudapp.net", "trafficmanager.net", "msedge.net",
    "office.net", "microsoft.com", "windowsupdate.com", "googlevideo.com",
    "googleusercontent.com", "gvt1.com", "gvt2.com", "1e100.net", "google.com",
    "fbcdn.net", "cdninstagram.com", "cloudflare.net", "fastly.net",
    "fastlylb.net", "apple.com", "icloud.com", "in-addr.arpa", "ip6.arpa",
    "home.arpa",
)
LOCAL_TLDS = {"local", "lan", "localdomain", "internal", "arpa"}


def _load_user_allowlist(path=config.BASE_DIR / "allowlist.txt"):
    """Extra trusted suffixes, one per line (tune false positives without code changes)."""
    if not path.exists():
        return ()
    lines = path.read_text(encoding="utf-8").splitlines()
    return tuple(l.strip().lower().lstrip(".") for l in lines
                 if l.strip() and not l.strip().startswith("#"))


ALLOWLIST_SUFFIXES = ALLOWLIST_SUFFIXES + _load_user_allowlist()


def normalize(domain):
    return domain.strip().lower().rstrip(".")


def registered_domain(domain):
    """'a.b.example.co.il' -> 'example.co.il' (small built-in suffix list)."""
    labels = normalize(domain).split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def tld(domain):
    return normalize(domain).rsplit(".", 1)[-1]


def is_allowlisted(domain):
    d = normalize(domain)
    return any(d == s or d.endswith("." + s) for s in ALLOWLIST_SUFFIXES)


def shannon_entropy(text):
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _max_consonant_run(label):
    runs = re.findall(r"[bcdfghjklmnpqrstvwxyz]+", label)
    return max((len(r) for r in runs), default=0)


def _digit_letter_transitions(label):
    return sum(
        1 for a, b in zip(label, label[1:])
        if a.isdigit() != b.isdigit() and a.isalnum() and b.isalnum()
    )


def _common_bigram_ratio(label):
    """Share of adjacent letter pairs that are common in English."""
    pairs = [a + b for a, b in zip(label, label[1:]) if a.isalpha() and b.isalpha()]
    if not pairs:
        return 0.0
    return sum(p in COMMON_BIGRAMS for p in pairs) / len(pairs)


def features(domain):
    """Return the raw lexical features of the domain's registered label."""
    reg = registered_domain(domain)
    label = reg.split(".")[0]
    n = len(label)
    letters = [c for c in label if c.isalpha()]
    entropy = shannon_entropy(label)
    max_entropy = math.log2(min(n, 36)) if n > 1 else 1.0
    return {
        "registered_domain": reg,
        "label": label,
        "length": n,
        "entropy": round(entropy, 3),
        "entropy_ratio": round(entropy / max_entropy, 3) if n > 1 else 0.0,
        "digit_ratio": round(sum(c.isdigit() for c in label) / n, 3) if n else 0.0,
        "vowel_ratio": round(sum(c in VOWELS for c in letters) / len(letters), 3) if letters else 0.0,
        "max_consonant_run": _max_consonant_run(label),
        "transitions": _digit_letter_transitions(label),
        "bigram_ratio": round(_common_bigram_ratio(label), 3),
        "tld": tld(domain),
    }


def should_skip(domain):
    """Names we never score: IP literals, local names, SRV records, allowlist."""
    d = normalize(domain)
    if not d or "." not in d:
        return True
    try:
        ipaddress.ip_address(d)
        return True
    except ValueError:
        pass
    if tld(d) in LOCAL_TLDS or d.startswith("_") or "._" in d:
        return True
    return is_allowlisted(d)


def score_domain(domain):
    """Return (score 0..1, reasons list, features dict)."""
    if should_skip(domain):
        return 0.0, ["skipped (local / allowlisted / IP)"], {}

    f = features(domain)
    score, reasons = 0.0, []

    def add(weight, reason):
        nonlocal score
        score += weight
        reasons.append(reason)

    if f["length"] >= 8:
        add(0.15, f"label length {f['length']} >= 8")
    if f["length"] >= 11:
        add(0.10, "label length >= 11")
    if f["length"] >= 6 and f["entropy_ratio"] >= 0.85:
        add(0.25, f"high character entropy ({f['entropy']}, ratio {f['entropy_ratio']})")
    if 0.1 <= f["digit_ratio"] <= 0.85:
        add(0.20, f"mixed letters/digits (digit ratio {f['digit_ratio']})")
    if f["length"] >= 6 and f["vowel_ratio"] < 0.25:
        add(0.15, f"few vowels (ratio {f['vowel_ratio']})")
    if f["max_consonant_run"] >= 4:
        add(0.15, f"consonant run of {f['max_consonant_run']}")
    if f["transitions"] >= 3:
        add(0.10, f"{f['transitions']} digit/letter switches")
    if f["length"] >= 6 and f["bigram_ratio"] <= 0.2:
        add(0.15, f"unpronounceable (common-bigram ratio {f['bigram_ratio']})")
    if f["bigram_ratio"] >= 0.5:
        add(-0.30, f"pronounceable, word-like (common-bigram ratio {f['bigram_ratio']})")
    if f["length"] >= 12 and set(f["label"]) <= set("0123456789abcdef") and f["digit_ratio"] >= 0.2:
        add(0.20, "hex-like label (hash/hex encoded)")
    if f["tld"] in config.SUSPICIOUS_TLDS:
        add(0.15, f"suspicious TLD .{f['tld']}")

    return round(max(0.0, min(score, 1.0)), 3), reasons, f


def is_suspicious(domain, threshold=None):
    threshold = config.DGA_SCORE_THRESHOLD if threshold is None else threshold
    return score_domain(domain)[0] >= threshold
