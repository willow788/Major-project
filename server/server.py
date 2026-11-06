import os
from flask import Flask, request, session, jsonify
from database import init_db
import auth
from functools import wraps
import transactions

app = Flask(__name__)

# Secret key signs the session cookie so users can't edit it. Keep it out of the code.
app.secret_key = os.environ["BANK_SECRET_KEY"]
app.config.update(
    SESSION_COOKIE_SECURE=True,     # only sent over HTTPS
    SESSION_COOKIE_HTTPONLY=True,   # not readable from JavaScript
    SESSION_COOKIE_SAMESITE="Lax",
)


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
    user_id = auth.check_login(data.get("username"), data.get("password"), request.remote_addr)
    if user_id is None:
        # Same message for wrong user and wrong password
        return jsonify({"ok": False, "message": "Invalid username or password"}), 401
    session.clear()
    session["user_id"] = user_id
    return jsonify({"ok": True, "message": "Logged in"})

def login_required(f):
    @wraps(f)   # keeps the original function name, which Flask needs for routing
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"ok": False, "message": "Login required"}), 401
        return f(*args, **kwargs)
    return wrapper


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