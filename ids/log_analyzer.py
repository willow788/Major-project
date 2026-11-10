import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from alert_manager import raise_alert
from database import get_db

POLL_SECONDS = 2

# Each rule is a query returning (ip, n). Thresholds are deliberately easy to tune.
RULES = [
    {
        "type": "LOGIN_FAILURES", "severity": "medium", "block": False,
        "sql": """SELECT ip, COUNT(*) AS n FROM login_attempts
                  WHERE success = 0 AND kind IN ('password', 'locked')
                    AND timestamp >= datetime('now', '-60 seconds')
                  GROUP BY ip HAVING n >= 5 AND n < 10""",
        "detail": lambda n: f"{n} failed logins in 60s",
    },
    {
        "type": "BRUTE_FORCE", "severity": "high", "block": True,
        "sql": """SELECT ip, COUNT(*) AS n FROM login_attempts
                  WHERE success = 0 AND kind IN ('password', 'locked')
                    AND timestamp >= datetime('now', '-60 seconds')
                  GROUP BY ip HAVING n >= 10""",
        "detail": lambda n: f"{n} failed logins in 60s",
    },
    {
        "type": "PASSWORD_SPRAY", "severity": "high", "block": True,
        "sql": """SELECT ip, COUNT(DISTINCT username) AS n FROM login_attempts
                  WHERE success = 0 AND kind = 'password'
                    AND timestamp >= datetime('now', '-120 seconds')
                  GROUP BY ip HAVING n >= 5""",
        "detail": lambda n: f"{n} different usernames failed in 120s",
    },
    {
        "type": "MFA_GUESSING", "severity": "high", "block": True,
        "sql": """SELECT ip, COUNT(*) AS n FROM login_attempts
                  WHERE success = 0 AND kind = 'mfa'
                    AND timestamp >= datetime('now', '-120 seconds')
                  GROUP BY ip HAVING n >= 5""",
        "detail": lambda n: f"{n} wrong MFA codes in 120s",
    },
]


def run_once():
    with get_db() as conn:
        found = []
        for rule in RULES:
            for row in conn.execute(rule["sql"]).fetchall():
                found.append((rule, row["ip"], row["n"]))
    # Alerts are raised after the read connection is closed (avoids holding two connections)
    for rule, ip, n in found:
        raise_alert(rule["type"], rule["severity"], ip, rule["detail"](n), rule["block"])


if __name__ == "__main__":
    print(f"Log analyzer running (every {POLL_SECONDS}s). Ctrl+C to stop.")
    try:
        while True:
            run_once()
            time.sleep(POLL_SECONDS)
    except KeyboardInterrupt:
        print("Stopped.")