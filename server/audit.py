from database import get_db


def log_event(event, user_id=None, username=None, ip=None, details=None, conn=None):
    """
    Append one row to audit_log. Pass `conn` when you're already inside a transaction:
    opening a second connection while one holds the write lock gives 'database is locked'.
    NEVER log passwords, MFA codes, or secrets.
    """
    if username is not None:
        username = str(username)[:64]      # cap attacker-controlled text
    if details is not None:
        details = str(details)[:200]
    sql = ("INSERT INTO audit_log (event, user_id, username, ip, details) "
           "VALUES (?, ?, ?, ?, ?)")
    params = (event, user_id, username, ip, details)
    if conn is not None:
        conn.execute(sql, params)
    else:
        with get_db() as c:
            c.execute(sql, params)