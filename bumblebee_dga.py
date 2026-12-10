"""Bumblebee-style domain generation algorithm (for SIMULATION only).

Modelled on the public analysis of Bumblebee's DGA (bin.re, Sept 2023):
  * 100 domains per run
  * 11-character labels from [a-z0-9]
  * .life TLD
  * linear congruential generator (a=1664525, c=1013904223), 64-bit state
  * seed derived from a "magic" string plus the date

This is a simplified re-implementation: it reproduces the *shape* of the
traffic (what the detector must catch), not the exact domains of a live
sample. The generated names are only ever sent to the local lab resolver.
"""

from datetime import date

CHARSET = "abcdefghijklmnopqrstuvwxyz0123456789"
MASK64 = 0xFFFFFFFFFFFFFFFF


def _seed(magic, day):
    value = day.year * 10000 + day.month * 100 + day.day
    for ch in magic:
        value = (value * 131 + ord(ch)) & MASK64
    return value


def generate(magic="TEST_SEE", day=None, count=100, length=11, tld="life"):
    day = day or date.today()
    state = _seed(magic, day)
    domains = []
    for _ in range(count):
        label = []
        for _ in range(length):
            state = (state * 1664525 + 1013904223) & MASK64
            label.append(CHARSET[(state >> 24) % len(CHARSET)])
        domains.append("".join(label) + "." + tld)
    return domains


# Index of the generated domain that the lab server treats as the "live" C2.
LIVE_C2_INDEX = 73
LIVE_C2_IP = "192.0.2.66"            # TEST-NET-1, documentation-only address


def live_c2_domain(magic="TEST_SEE", day=None):
    return generate(magic, day)[LIVE_C2_INDEX]


if __name__ == "__main__":
    for d in generate()[:10]:
        print(d)
    print("...\nlive C2 for today:", live_c2_domain())
