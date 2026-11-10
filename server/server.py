import os
from flask import Flask, request, session, jsonify
from database import init_db
import auth
from functools import wraps
import transactions
import time
import mfa
import audit
from database import init_db, get_db

PENDING_TTL = 5 * 60  # seconds to wait for a pending TOTP code before it expires
IDLE_TTL = int(os.environ.get("BANK_IDLE_TTL", 900))   # 15 min of inactivity
ABSOLUTE_TTL = 8 * 3600                                # hard cap, however active
app = Flask(__name__)

# Secret key signs the session cookie so users can't edit it. Keep it out of the code.
app.secret_key = os.environ["BANK_SECRET_KEY"]
app.config.update(
    SESSION_COOKIE_SECURE=True,     # only sent over HTTPS
    SESSION_COOKIE_HTTPONLY=True,   # not readable from JavaScript
    SESSION_COOKIE_SAMESITE="Lax",
)
@app.before_request
def block_banned_ips():
    with get_db() as conn:
        row = conn.execute(
            "SELECT 1 FROM blocked_ips WHERE ip = ?", (request.remote_addr,)
        ).fetchone()
    if row:
        return jsonify({"ok": False, "message": "Access denied"}), 403


def start_session(user_id):
    session.clear()
    now = time.time()
    session["user_id"] = user_id
    session["login_at"] = now
    session["last_seen"] = now


@app.before_request
def enforce_session_expiry():
    """Timestamps live in the signed cookie, so users can't edit them."""
    if "user_id" not in session:
        return
    now = time.time()
    if (now - session.get("last_seen", 0) > IDLE_TTL
            or now - session.get("login_at", 0) > ABSOLUTE_TTL):
        uid = session.get("user_id")
        session.clear()
        audit.log_event("session_expired", user_id=uid, ip=request.remote_addr)
    else:
        session["last_seen"] = now      # sliding idle window


@app.route("/")
def hello():
    return "Secure bank is running"


@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    ok, message = auth.register_user(
        data.get("username"), data.get("password"), request.remote_addr)
    return jsonify({"ok": ok, "message": message}), (201 if ok else 400)


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    user = auth.check_login(username, data.get("password"), request.remote_addr)
    if user["status"] == "locked":
        return jsonify({
            "ok": False,
            "message": "Too many failed attempts, try again later",
            "retry_after": user["retry_after"],
        }), 429
    if user["status"] != "ok":
        return jsonify({"ok": False, "message": "Invalid username or password"}), 401

    if user["mfa_enabled"]:
        # Password was right, but NOT fully logged in: no "user_id", so login_required still blocks
        session.clear()
        session["pending"] = {"id": user["id"], "username": username, "t": time.time()}
        return jsonify({"ok": True, "mfa_required": True,
                        "message": "Enter your authenticator code"})
    start_session(user["id"])
    audit.log_event("login_success", user["id"], username, request.remote_addr,
                    details="no mfa")
    return jsonify({"ok": True, "mfa_required": False, "message": "Logged in"})


def login_required(f):
    @wraps(f)   # keeps the original function name, which Flask needs for routing
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"ok": False, "message": "Login required"}), 401
        return f(*args, **kwargs)
    return wrapper

@app.route("/login/mfa", methods=["POST"])
def login_mfa():
    pending = session.get("pending")
    if not pending or time.time() - pending["t"] > PENDING_TTL:
        session.clear()
        return jsonify({"ok": False, "message": "Start login again"}), 401

    # The counter lives in the DB, not the cookie: a cookie can be replayed to reset a counter
    if auth.too_many_failures(pending["username"], "mfa"):
        audit.log_event("mfa_rate_limited", pending["id"], pending["username"],
                        request.remote_addr)
        return jsonify({"ok": False, "message": "Too many attempts, try again later"}), 429

    data = request.get_json(silent=True) or {}
    ok = mfa.verify_code(pending["id"], data.get("code"))
    auth.record_attempt(pending["username"], request.remote_addr, ok, "mfa")
    if not ok:
        audit.log_event("mfa_failed", pending["id"], pending["username"],
                        request.remote_addr)
        return jsonify({"ok": False, "message": "Invalid code"}), 401

    start_session(pending["id"])
    audit.log_event("login_success", pending["id"], pending["username"],
                    request.remote_addr, details="mfa")
    return jsonify({"ok": True, "message": "Logged in"})


@app.route("/mfa/setup", methods=["POST"])
@login_required
def mfa_setup():
    info, err = mfa.begin_enrollment(session["user_id"])
    if err:
        return jsonify({"ok": False, "message": err}), 400
    audit.log_event("mfa_setup_started", user_id=session["user_id"], ip=request.remote_addr)
    return jsonify({"ok": True, **info})


@app.route("/mfa/enable", methods=["POST"])
@login_required
def mfa_enable():
    data = request.get_json(silent=True) or {}
    ok = mfa.verify_code(session["user_id"], data.get("code"), enabling=True)
    audit.log_event("mfa_enabled" if ok else "mfa_enable_failed",
                    user_id=session["user_id"], ip=request.remote_addr)
    if ok:
        return jsonify({"ok": True, "message": "MFA enabled"})
    return jsonify({"ok": False, "message": "Invalid code"}), 400


@app.route("/logout", methods=["POST"])
def logout():
    uid = session.get("user_id")
    if uid:
        audit.log_event("logout", user_id=uid, ip=request.remote_addr)
    session.clear()
    return jsonify({"ok": True, "message": "Logged out"})


@app.route("/balance")
@login_required
def balance():
    info = transactions.get_balance(session["user_id"])
    if info is None:
        return jsonify({"ok": False, "message": "No account found"}), 404
    return jsonify({"ok": True, **info})


@app.route("/history")
@login_required
def history():
    return jsonify({"ok": True, "transactions": transactions.get_history(session["user_id"])})


@app.route("/transfer", methods=["POST"])
@login_required
def transfer():
    data = request.get_json(silent=True) or {}
    ok, message, new_balance = transactions.transfer(
        session["user_id"], data.get("to_account"), data.get("amount")
    )
    # Logged AFTER the transfer's transaction has finished (avoids a second writer lock)
    audit.log_event(
        "transfer_completed" if ok else "transfer_failed",
        user_id=session["user_id"], ip=request.remote_addr,
        details=f"to={data.get('to_account')} amount={data.get('amount')} result={message}")
    body = {"ok": ok, "message": message}
    if ok:
        body["new_balance"] = transactions.cents_to_str(new_balance)
    return jsonify(body), (200 if ok else 400)


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000,
            ssl_context=("certs/server.crt", "certs/server.key"))