"""Central configuration for the DNS & DGA detection system.

API keys are read from environment variables or from a local `.env` file
(never commit real keys). Every threshold used by the detection rules lives
here so it can be tuned and explained in one place.
"""

import os
from pathlib import Path

BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"


def _load_dotenv(path=BASE_DIR / ".env"):
    """Minimal .env loader (KEY=VALUE per line) so no extra package is needed."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv()

# --- Threat intelligence -----------------------------------------------------
VT_API_KEY = os.getenv("VT_API_KEY", "")
ABUSECH_AUTH_KEY = os.getenv("ABUSECH_AUTH_KEY", "")

VT_REQUESTS_PER_MINUTE = 4          # VirusTotal public API limit
VT_REQUESTS_PER_DAY = 500           # VirusTotal public API daily quota
VT_MALICIOUS_THRESHOLD = 2          # engines that must say "malicious"
TI_CACHE_TTL_SECONDS = 24 * 3600    # do not re-query the same indicator for a day
THREATFOX_FEED_DAYS = 7             # get_iocs accepts 1..7
THREATFOX_REFRESH_SECONDS = 3600    # refresh the local IOC feed every hour

# --- Lab DNS server ----------------------------------------------------------
LAB_HOST = "127.0.0.1"
LAB_PORT = 5300

# --- Domain scoring ----------------------------------------------------------
DGA_SCORE_THRESHOLD = 0.6
SUSPICIOUS_TLDS = {
    "life", "xyz", "top", "click", "buzz", "icu", "cyou", "rest", "monster",
    "quest", "sbs", "cfd", "bond", "lol", "pw", "tk", "gq", "ml", "cf", "ga",
}

# --- Behaviour rules (per client IP) -----------------------------------------
WINDOW_SECONDS = 60                 # sliding window for burst rules
DGA_BURST_MIN_DOMAINS = 6           # distinct high-score domains -> DGA burst
NXDOMAIN_MIN_COUNT = 10             # NXDOMAIN answers in window
NXDOMAIN_MIN_RATIO = 0.5            # ... and at least this share of queries
C2_RESOLVED_MIN_FAILURES = 5        # failed DGA lookups before a success
HIGH_VOLUME_QUERIES = 300           # queries per window from one client
TUNNEL_MIN_SUBDOMAINS = 30          # unique subdomains under one domain
TUNNEL_MIN_LABEL_LEN = 25           # ... with long, encoded-looking labels

BEACON_WINDOW_SECONDS = 15 * 60     # history kept per (client, domain)
BEACON_MIN_QUERIES = 6
BEACON_MIN_INTERVAL = 5.0           # ignore sub-5s retries/caching noise
BEACON_MAX_JITTER = 0.2             # coefficient of variation of intervals

ALERT_COOLDOWN_SECONDS = 300        # same rule + client + key alerts once per 5 min
