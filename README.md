# SecureBank

SecureBank is a small Flask-based banking API project for demonstrating authentication and defensive security controls. It uses SQLite for accounts and transaction history, and includes optional TOTP multi-factor authentication (MFA), an append-only audit log, and a log analyzer that can alert on and block suspicious IP addresses.

> **Development and educational use only.** This project is not suitable for real banking, handling real funds, or deployment to the public internet. It has not been independently security-audited.

## Features

- User registration and password login, with bcrypt password hashes
- Per-user accounts and balance transfers using integer paise for money calculations
- Optional time-based one-time password (TOTP) MFA
- Login rate limiting and temporary account lockouts
- Signed, secure session cookies with idle and absolute expiry
- Audit events stored in SQLite with database-level update/delete protection
- A background IDS log analyzer that reports repeated login failures and can block source IPs
- Local HTTPS using a self-signed certificate

## Requirements

- Python 3.9 or newer
- The packages listed in `requirements.txt`

## Local setup

Run these commands from the repository root:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

In PowerShell, activate the virtual environment with `.venv\Scripts\Activate.ps1`.

The application requires two secret environment variables. Generate fresh values for local development:

```bash
export BANK_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export BANK_FERNET_KEY="$(python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
```

Keep both values private and stable while using the database. Losing or changing `BANK_FERNET_KEY` prevents the app from decrypting stored MFA secrets. On PowerShell, set the variables with:

```powershell
$env:BANK_SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
$env:BANK_FERNET_KEY = python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Generate a local TLS certificate and start the API:

```bash
python certs/generate_certs.py
python server/server.py
```

The certificate script creates `certs/server.key` and `certs/server.crt`; the private key is ignored by Git. The server listens on `https://localhost:5000` and initializes the SQLite database at `server/bank.db`.

For local API calls, the self-signed certificate is not trusted by clients by default. `curl -k` below bypasses certificate verification for this local development certificate only. Do not use that option with production services.

## API

All request and response bodies use JSON. Login state is maintained in a secure cookie, so use HTTPS and a cookie jar when testing with `curl`.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/` | Check that the server is running |
| `POST` | `/register` | Create a user and account. Body: `{"username":"alice","password":"..."}` |
| `POST` | `/login` | Log in. Body: `{"username":"alice","password":"..."}` |
| `POST` | `/login/mfa` | Complete a pending MFA login. Body: `{"code":"123456"}` |
| `POST` | `/mfa/setup` | Start MFA enrollment for the logged-in user |
| `POST` | `/mfa/enable` | Confirm enrollment. Body: `{"code":"123456"}` |
| `POST` | `/logout` | Clear the current session |
| `GET` | `/balance` | Get the logged-in user's account number and balance |
| `GET` | `/history` | Get the logged-in user's recent sent and received transactions |
| `POST` | `/transfer` | Transfer funds. Body: `{"to_account":"<account number>","amount":"12.34"}` |

Example registration, login, and balance request:

```bash
curl -k -X POST https://localhost:5000/register \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"a-long-local-password"}'

curl -k -c cookies.txt -X POST https://localhost:5000/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"a-long-local-password"}'

curl -k -b cookies.txt https://localhost:5000/balance
```

Registration creates an account with an initial balance. If MFA is enabled, `/login` returns `mfa_required: true`; submit the authenticator code to `/login/mfa` with the same cookie jar before calling authenticated endpoints. To enroll MFA, call `/mfa/setup`, add the returned provisioning URI or secret to an authenticator app, then submit a current code to `/mfa/enable`.

## Intrusion detection

In a second terminal, activate the same virtual environment, set the same `BANK_SECRET_KEY` and `BANK_FERNET_KEY` values, then run:

```bash
python ids/log_analyzer.py
```

The analyzer checks the database every two seconds for repeated password failures, password spraying, and MFA guessing. It records deduplicated alerts in SQLite and automatically blocks qualifying source IPs, except for `127.0.0.1` and `::1`. Blocked addresses are denied by the API. Stop the analyzer with Ctrl+C.

## Database tests

Run all tests from the repository root with:

```bash
python -m unittest discover -s tests -p "test_*.py"
```

The separate test files cover account foreign keys, transfers and amount validation, and audit-log behavior. They use temporary databases and do not modify `server/bank.db`.

## Data and configuration

- SQLite data is stored in `server/bank.db` and is created when the server initializes. The database and its journal files are excluded from Git.
- `BANK_SECRET_KEY` signs Flask session cookies.
- `BANK_FERNET_KEY` encrypts stored TOTP secrets.
- `BANK_IDLE_TTL` optionally sets the idle session timeout in seconds; it defaults to `900`. The absolute session lifetime is eight hours.
- The default development server uses a self-signed certificate and is not a production deployment configuration.