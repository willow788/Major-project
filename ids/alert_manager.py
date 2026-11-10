import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "server"))
from database import get_db

ALLOWLIST = {"127.0.0.1", "::1"}   # never auto-block these
DEDUPE_SECONDS = 60                # one alert per (type, ip) per minute


def raise_alert(alert_type, severity, ip, details, auto_block=False):
    """Store an alert (skipping duplicates) and optionally block the source IP."""
    with get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        dup = conn.execute(
            "SELECT 1 FROM security_alerts "
            "WHERE type = ? AND source_ip = ? AND timestamp >= datetime('now', ?)",
            (alert_type, ip, f"-{DEDUPE_SECONDS} seconds"),
        ).fetchone()
        if dup:
            return False
        conn.execute(
            "INSERT INTO security_alerts (type, severity, source_ip, details) "
            "VALUES (?, ?, ?, ?)",
            (alert_type, severity, ip, details),
        )
        blocked = False
        if auto_block and ip not in ALLOWLIST:
            conn.execute(
                "INSERT OR IGNORE INTO blocked_ips (ip, reason) VALUES (?, ?)",
                (ip, alert_type),
            )
            blocked = True
    print(f"[ALERT] {severity.upper():6} {alert_type:16} {ip}  {details}"
          f"{'  -> BLOCKED' if blocked else ''}")
    return True