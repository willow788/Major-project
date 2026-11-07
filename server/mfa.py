import hmac
import time
import pyotp
from database import get_db
import crypto_utils

STEP = 30  # seconds per TOTP code


def begin_enrollment(user_id):
    """Create and store (encrypted) a new secret. Returns (info, error)."""
    with get_db() as conn:
        row = conn.execute(
            "SELECT username, mfa_enabled FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if row is None:
            return None, "User not found"
        if row["mfa_enabled"]:
            return None, "MFA already enabled"
        secret = pyotp.random_base32()
        conn.execute(
            "UPDATE users SET totp_secret = ?, totp_last_step = 0 WHERE id = ?",
            (crypto_utils.encrypt(secret), user_id),
        )
    uri = pyotp.TOTP(secret).provisioning_uri(name=row["username"], issuer_name="SecureBank")
    return {"secret": secret, "uri": uri}, None


def _matching_step(secret, code, last_step):
    """Return the time step the code belongs to, or None if wrong or already used."""
    if not isinstance(code, str) or len(code) != 6 or not code.isdigit():
        return None
    totp = pyotp.TOTP(secret)
    now_step = int(time.time()) // STEP
    for step in (now_step - 1, now_step, now_step + 1):   # tolerate small clock drift
        expected = totp.at(step * STEP)
        if hmac.compare_digest(expected, code) and step > last_step:
            return step
    return None


def verify_code(user_id, code, enabling=False):
    """
    enabling=True : confirm enrollment (MFA must not be on yet) and switch it on.
    enabling=False: check a login code (MFA must already be on).
    """
    with get_db() as conn:
        conn.execute("BEGIN IMMEDIATE")   # check and "mark as used" must be atomic
        row = conn.execute(
            "SELECT totp_secret, totp_last_step, mfa_enabled FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if row is None or not row["totp_secret"]:
            return False
        if enabling and row["mfa_enabled"]:
            return False
        if not enabling and not row["mfa_enabled"]:
            return False

        secret = crypto_utils.decrypt(row["totp_secret"])
        step = _matching_step(secret, code, row["totp_last_step"])
        if step is None:
            return False

        if enabling:
            conn.execute(
                "UPDATE users SET totp_last_step = ?, mfa_enabled = 1 WHERE id = ?",
                (step, user_id),
            )
        else:
            conn.execute(
                "UPDATE users SET totp_last_step = ? WHERE id = ?", (step, user_id)
            )
        return True