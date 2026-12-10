"""Measure the lexical DGA detector: detection rate and false-positive rate.

    python evaluate.py

Datasets
  benign   : tests/data/benign_domains.txt (global + Israeli sites, CDN names)
  bumblebee: 30 days x 100 domains from the Bumblebee-style generator
  real     : real Bumblebee C2 domains (bin.re analysis + ThreatFox IOCs)
  other    : random-letter and hex DGAs (other malware families' style)
"""

import random
import string
from datetime import date, timedelta
from pathlib import Path

import bumblebee_dga
import config
import dga_detector

ROOT = Path(__file__).parent
REAL_BUMBLEBEE = ["cmid1s1zeiu.life", "itszko2ot5u.life", "3v1n35i5kwx.life",
                  "x70eca9dqaj6k.life", "wmds946t.life"]


def load_benign():
    path = ROOT / "tests" / "data" / "benign_domains.txt"
    return [l.strip() for l in path.read_text().splitlines()
            if l.strip() and not l.startswith("#")]


def datasets():
    rnd = random.Random(42)
    bumblebee = []
    for offset in range(30):
        bumblebee += bumblebee_dga.generate(day=date(2026, 1, 1) + timedelta(days=offset))
    letters = ["".join(rnd.choices(string.ascii_lowercase, k=rnd.randint(12, 20))) + ".com"
               for _ in range(500)]
    hexes = ["".join(rnd.choices("0123456789abcdef", k=16)) + ".net" for _ in range(500)]
    return {
        "Bumblebee generator (3000)": (bumblebee, True),
        "Real Bumblebee IOCs (5)": (REAL_BUMBLEBEE, True),
        "Random-letter DGA (500)": (letters, True),
        "Hex DGA (500)": (hexes, True),
        f"Benign domains ({len(load_benign())})": (load_benign(), False),
    }


def main():
    print(f"Threshold: {config.DGA_SCORE_THRESHOLD}\n")
    print(f"{'Dataset':34} {'flagged':>8} {'rate':>8}")
    print("-" * 52)
    tp = fn = fp = tn = 0
    for name, (domains, malicious) in datasets().items():
        flagged = sum(dga_detector.is_suspicious(d) for d in domains)
        print(f"{name:34} {flagged:>8} {flagged / len(domains):>8.1%}")
        if malicious:
            tp += flagged; fn += len(domains) - flagged
        else:
            fp += flagged; tn += len(domains) - flagged
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0
    print("-" * 52)
    print(f"Per-domain  recall {recall:.1%} | precision {precision:.1%} | F1 {f1:.3f} "
          f"| false-positive rate {fp / (fp + tn):.1%}")
    print("\nNote: alerts are raised per HOST, not per domain - a DGA burst needs only "
          f"{config.DGA_BURST_MIN_DOMAINS} flagged names out of ~100 tried, so the "
          "per-host detection is far more robust than the per-domain numbers above.")


if __name__ == "__main__":
    main()
