"""Print the latest DNS events and alerts from the database."""

import sqlite3
from contextlib import closing

from db_logger import DB_PATH

with closing(sqlite3.connect(DB_PATH)) as conn:
    print("\n===== LAST 15 DNS EVENTS =====\n")
    for ts, ip, domain, result, score, suspicious, alert in conn.execute(
            """SELECT timestamp, client_ip, domain, dns_result, score, suspicious, alert
               FROM dns_events ORDER BY id DESC LIMIT 15"""):
        status = "ALERT" if alert else "SUSPICIOUS" if suspicious else "NORMAL"
        print(f"{ts} | {ip:15} | {domain:40} | {result:9} | score {score or 0:.2f} | {status}")

    print("\n===== LAST 15 ALERTS =====\n")
    for ts, severity, rule, ip, indicator, description in conn.execute(
            """SELECT timestamp, severity, rule, client_ip, indicator, description
               FROM alerts ORDER BY id DESC LIMIT 15"""):
        print(f"{ts} | {severity.upper():8} | {rule:18} | {ip:15} | {indicator} | {description}")
