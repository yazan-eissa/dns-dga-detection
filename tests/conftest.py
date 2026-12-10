import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

DATA = Path(__file__).parent / "data"

# Real Bumblebee DGA domains: examples from the public DGA analysis (bin.re)
# and C2 IOCs reported on ThreatFox.
REAL_BUMBLEBEE = [
    "cmid1s1zeiu.life", "itszko2ot5u.life", "3v1n35i5kwx.life",
    "x70eca9dqaj6k.life", "wmds946t.life",
]


def benign_domains():
    return [l.strip() for l in (DATA / "benign_domains.txt").read_text().splitlines()
            if l.strip() and not l.startswith("#")]


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    """Every test gets its own empty database."""
    import db_logger
    monkeypatch.setattr(db_logger, "DB_PATH", tmp_path / "test.db")
    db_logger.init_db()
    yield
