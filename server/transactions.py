from decimal import Decimal, InvalidOperation
from database import get_db

MAX_TRANSFER_CENTS = 10_000_000  # 100,000.00 per transfer


def cents_to_str(cents):
    """Integer cents -> '1000.00'. The only place money is formatted, and no floats are used."""
    return f"{cents // 100}.{cents % 100:02d}"


def parse_amount(raw):
    """Return a positive integer number of cents, or None if the input is invalid."""
    if isinstance(raw, bool) or raw is None:
        return None
    try:
        d = Decimal(str(raw).strip())
        if not d.is_finite() or d <= 0:
            return None
        if d != d.quantize(Decimal("0.01")):   # more than 2 decimal places
            return None
        cents = int(d * 100)
    except (InvalidOperation, ValueError):
        return None
    if cents <= 0 or cents > MAX_TRANSFER_CENTS:
        return None
    return cents


def get_balance(user_id):
    with get_db() as conn:
        row = conn.execute(
            "SELECT account_no, balance_cents FROM accounts WHERE user_id = ?",
            (user_id,),
        ).fetchone()
    if row is None:
        return None
    return {"account_no": row["account_no"], "balance": cents_to_str(row["balance_cents"])}


def transfer(user_id, to_account_no, raw_amount):
    """Return (ok, message, new_balance_cents)."""
    cents = parse_amount(raw_amount)
    if cents is None:
        return False, "Invalid amount", None
    if not isinstance(to_account_no, str) or not to_account_no.strip():
        return False, "Invalid destination account", None
    to_account_no = to_account_no.strip()

    with get_db() as conn:
        # Take the write lock now so no other transfer can run between our
        # balance check and our update. get_db() commits at the end, or rolls back on error.
        conn.execute("BEGIN IMMEDIATE")

        # The sender comes from the SESSION user id, never from the request (prevents IDOR)
        sender = conn.execute(
            "SELECT id FROM accounts WHERE user_id = ?", (user_id,)
        ).fetchone()
        receiver = conn.execute(
            "SELECT id FROM accounts WHERE account_no = ?", (to_account_no,)
        ).fetchone()

        if sender is None:
            return False, "No account found", None
        if receiver is None:
            return False, "Destination account not found", None
        if receiver["id"] == sender["id"]:
            return False, "Cannot transfer to your own account", None

        # The balance check and the debit are ONE statement, so they can't be split by a race
        cur = conn.execute(
            "UPDATE accounts SET balance_cents = balance_cents - ? "
            "WHERE id = ? AND balance_cents >= ?",
            (cents, sender["id"], cents),
        )
        if cur.rowcount != 1:
            conn.execute(
                "INSERT INTO transactions (from_acc, to_acc, amount_cents, status) "
                "VALUES (?, ?, ?, 'failed')",
                (sender["id"], receiver["id"], cents),
            )
            return False, "Insufficient funds", None   # the 'failed' row is still committed

        conn.execute(
            "UPDATE accounts SET balance_cents = balance_cents + ? WHERE id = ?",
            (cents, receiver["id"]),
        )
        conn.execute(
            "INSERT INTO transactions (from_acc, to_acc, amount_cents, status) "
            "VALUES (?, ?, ?, 'completed')",
            (sender["id"], receiver["id"], cents),
        )
        new_balance = conn.execute(
            "SELECT balance_cents FROM accounts WHERE id = ?", (sender["id"],)
        ).fetchone()["balance_cents"]
    return True, "Transfer completed", new_balance


def get_history(user_id, limit=50):
    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT t.id, t.timestamp, t.amount_cents, t.status,
                   fa.account_no AS from_acc, ta.account_no AS to_acc,
                   fa.user_id AS from_user
            FROM transactions t
            JOIN accounts fa ON fa.id = t.from_acc
            JOIN accounts ta ON ta.id = t.to_acc
            WHERE fa.user_id = ?
               OR (ta.user_id = ? AND t.status = 'completed')
            ORDER BY t.id DESC
            LIMIT ?
            """,
            (user_id, user_id, limit),
        ).fetchall()
    return [
        {
            "id": r["id"],
            "time": r["timestamp"],
            "direction": "sent" if r["from_user"] == user_id else "received",
            "from": r["from_acc"],
            "to": r["to_acc"],
            "amount": cents_to_str(r["amount_cents"]),
            "status": r["status"],
        }
        for r in rows
    ]