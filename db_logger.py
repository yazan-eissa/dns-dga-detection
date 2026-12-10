"""SQLite storage: DNS events, alerts and a threat-intelligence cache.

Every function opens and closes its own connection, so it is safe to call
from the sniffer thread, the TI worker thread and the Streamlit dashboard.
"""

import json
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timezone

import config

DB_PATH = config.DATA_DIR / "dns_events.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS dns_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    client_ip TEXT NOT NULL,
    domain TEXT NOT NULL,
    query_type TEXT NOT NULL,
    dns_result TEXT NOT NULL,
    suspicious INTEGER NOT NULL,
    alert INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    client_ip TEXT NOT NULL,
    indicator TEXT NOT NULL,
    description TEXT NOT NULL,
    mitre TEXT,
    details TEXT
);
CREATE TABLE IF NOT EXISTS ti_cache (
    indicator TEXT NOT NULL,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    malicious INTEGER NOT NULL,
    summary TEXT,
    fetched_at REAL NOT NULL,
    PRIMARY KEY (indicator, source)
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_client ON dns_events(client_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_client ON alerts(client_ip);
"""

# Columns added after the first prototype (migrated automatically).
EXTRA_EVENT_COLUMNS = {
    "score": "REAL DEFAULT 0",
    "answers": "TEXT DEFAULT ''",
    "server_ip": "TEXT DEFAULT ''",
    "source": "TEXT DEFAULT 'lab'",
}


def _connect():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def _iso(ts=None):
    return datetime.fromtimestamp(ts or time.time(), timezone.utc).isoformat()


def init_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with closing(_connect()) as conn, conn:
        conn.executescript(SCHEMA)
        existing = {row[1] for row in conn.execute("PRAGMA table_info(dns_events)")}
        for column, ddl in EXTRA_EVENT_COLUMNS.items():
            if column not in existing:
                conn.execute(f"ALTER TABLE dns_events ADD COLUMN {column} {ddl}")


def save_event(event, score, suspicious, alert=False):
    with closing(_connect()) as conn, conn:
        conn.execute(
            """INSERT INTO dns_events (timestamp, client_ip, domain, query_type,
                   dns_result, suspicious, alert, score, answers, server_ip, source)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (_iso(event.ts), event.client_ip, event.domain, event.qtype,
             event.rcode, int(suspicious), int(alert), score,
             ",".join(event.answers), event.server_ip, event.source),
        )


def save_alert(alert):
    with closing(_connect()) as conn, conn:
        conn.execute(
            """INSERT INTO alerts (timestamp, rule, severity, client_ip, indicator,
                   description, mitre, details)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (_iso(alert.ts), alert.rule, alert.severity, alert.client_ip,
             alert.indicator, alert.description, alert.mitre,
             json.dumps(alert.details, default=str)),
        )


def ti_get(indicator, source, max_age=config.TI_CACHE_TTL_SECONDS):
    with closing(_connect()) as conn:
        row = conn.execute(
            "SELECT kind, malicious, summary, fetched_at FROM ti_cache "
            "WHERE indicator = ? AND source = ?", (indicator, source)).fetchone()
    if row and time.time() - row[3] <= max_age:
        return {"kind": row[0], "malicious": bool(row[1]), "summary": row[2]}
    return None


def ti_put(result):
    with closing(_connect()) as conn, conn:
        conn.execute(
            """INSERT OR REPLACE INTO ti_cache
               (indicator, source, kind, malicious, summary, fetched_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (result.indicator, result.source, result.kind,
             int(result.malicious), result.summary, time.time()),
        )


def reset_data(clear_ti_cache=False):
    """Delete all DNS events and alerts (dashboard "Reset" button).

    The TI cache is kept by default so VirusTotal quota is not wasted.
    A reset timestamp is stored so a running engine also clears its
    in-memory state (sliding windows, beacon history, alert cooldowns).
    """
    with closing(_connect()) as conn, conn:
        conn.execute("DELETE FROM dns_events")
        conn.execute("DELETE FROM alerts")
        if clear_ti_cache:
            conn.execute("DELETE FROM ti_cache")
        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('reset_at', ?)",
                     (str(time.time()),))


def get_reset_at():
    try:
        with closing(_connect()) as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = 'reset_at'").fetchone()
        return float(row[0]) if row else 0.0
    except sqlite3.Error:
        return 0.0
