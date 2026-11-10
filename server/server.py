import os
from flask import Flask, request, session, jsonify
from database import init_db
import auth
from functools import wraps
import transactions
import time
import mfa
from database import init_db, get_db

PENDING_TTL = 5 * 60  # seconds to wait for a pending TOTP code before it expires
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


@app.route("/")
def hello():
    return "Secure bank is running"


@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    ok, message = auth.register_user(data.get("username"), data.get("password"))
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

    session.clear()
    if user["mfa_enabled"]:
        # Password was right, but NOT fully logged in: no "user_id", so login_required still blocks
        session["pending"] = {"id": user["id"], "username": username, "t": time.time()}
        return jsonify({"ok": True, "mfa_required": True,
                        "message": "Enter your authenticator code"})
    session["user_id"] = user["id"]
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
        return jsonify({"ok": False, "message": "Too many attempts, try again later"}), 429

    data = request.get_json(silent=True) or {}
    ok = mfa.verify_code(pending["id"], data.get("code"))
    auth.record_attempt(pending["username"], request.remote_addr, ok, "mfa")
    if not ok:
        return jsonify({"ok": False, "message": "Invalid code"}), 401

    session.clear()
    session["user_id"] = pending["id"]
    return jsonify({"ok": True, "message": "Logged in"})


@app.route("/mfa/setup", methods=["POST"])
@login_required
def mfa_setup():
    info, err = mfa.begin_enrollment(session["user_id"])
    if err:
        return jsonify({"ok": False, "message": err}), 400
    return jsonify({"ok": True, **info})


@app.route("/mfa/enable", methods=["POST"])
@login_required
def mfa_enable():
    data = request.get_json(silent=True) or {}
    if mfa.verify_code(session["user_id"], data.get("code"), enabling=True):
        return jsonify({"ok": True, "message": "MFA enabled"})
    return jsonify({"ok": False, "message": "Invalid code"}), 400


@app.route("/logout", methods=["POST"])
def logout():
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
    body = {"ok": ok, "message": message}
    if ok:
        body["new_balance"] = transactions.cents_to_str(new_balance)
    return jsonify(body), (200 if ok else 400)


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000,
            ssl_context=("certs/server.crt", "certs/server.key"))