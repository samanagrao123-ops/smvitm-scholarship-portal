from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import sqlite3
import time
import uuid

from flask import Flask, abort, jsonify, redirect, render_template_string, request, send_from_directory, session, url_for
from markupsafe import Markup
from openpyxl import load_workbook
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
if os.environ.get("FLASK_ENV") == "production":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)


def _load_or_create_secret_key():
    env_key = os.environ.get("SCHOLARSHIP_SECRET_KEY", "").strip()
    if env_key:
        return env_key
    secret_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".secret_key")
    if os.path.isfile(secret_file):
        with open(secret_file, "r", encoding="utf-8") as fh:
            stored = fh.read().strip()
            if stored:
                return stored
    generated = secrets.token_hex(32)
    with open(secret_file, "w", encoding="utf-8") as fh:
        fh.write(generated)
    return generated


app.secret_key = _load_or_create_secret_key()
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("FLASK_ENV") == "production",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=4),
    MAX_CONTENT_LENGTH=10 * 1024 * 1024,
)

DB = os.environ.get("SCHOLARSHIP_DB_PATH", "scholarship.db")
UPLOAD_DIR = os.environ.get("SCHOLARSHIP_UPLOAD_DIR", "uploads")
HASH_PREFIXES = ("pbkdf2:", "scrypt:", "argon2:")
MIN_PASSWORD_LENGTH = 8
RESET_TOKEN_EXPIRY_MINUTES = 15
LOGIN_MAX_ATTEMPTS = 5
LOGIN_WINDOW_SECONDS = 300
_LOGIN_ATTEMPTS = {}
EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
LOGO_URL = "/static/images/smvitm_logo.jpg"


# =========================================================
# SECURITY HELPERS (PASSWORD HASHING, CSRF, RATE LIMITING)
# =========================================================

def is_password_hashed(value):
    return isinstance(value, str) and value.startswith(HASH_PREFIXES)


def hash_password(password):
    return generate_password_hash(password)


def verify_password(stored_password, provided_password):
    if not stored_password or not provided_password:
        return False
    if is_password_hashed(stored_password):
        return check_password_hash(stored_password, provided_password)
    return hmac.compare_digest(str(stored_password), str(provided_password))


def validate_password_strength(password):
    if not password or len(password) < MIN_PASSWORD_LENGTH:
        return False, f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        return False, "Password must contain at least one letter and one number."
    return True, ""


def is_valid_email(email):
    return bool(email and EMAIL_REGEX.match(email.strip()))


def hash_reset_token(raw_token):
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def is_admin():
    return "admin_id" in session and session.get("admin_role") == "admin"


def is_swb():
    return "admin_id" in session and session.get("admin_role") == "swb"


def is_student():
    return "student_id" in session and "admin_id" not in session


def get_csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def csrf_input():
    return Markup(f'<input type="hidden" name="csrf_token" value="{get_csrf_token()}">')


@app.context_processor
def inject_security_context():
    return {"csrf_token": get_csrf_token, "csrf_input": csrf_input, "logo_url": LOGO_URL}


@app.before_request
def enforce_csrf():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        session_token = session.get("_csrf_token")
        submitted_token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not session_token or not submitted_token or not hmac.compare_digest(session_token, submitted_token):
            abort(403, description="Invalid or missing CSRF token. Please refresh the page and try again.")


@app.before_request
def enforce_password_change():
    if session.get("must_change_password") and ("admin_id" in session or "student_id" in session):
        allowed_endpoints = {"change_password", "logout", "static", "api_health", "api_auth_me"}
        if request.endpoint not in allowed_endpoints:
            return redirect("/change-password?forced=1")


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    if "student_id" in session or "admin_id" in session:
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return response


def log_audit_event(action, details="", user_role=None, user_id=None, user_email=""):
    try:
        role = user_role if user_role is not None else session.get("user_role", "anonymous")
        uid = user_id if user_id is not None else (session.get("admin_id") or session.get("student_id"))
        ip = request.headers.get("X-Forwarded-For", request.remote_addr or "local").split(",")[0].strip() if request else "system"
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        conn = db()
        conn.execute(
            """INSERT INTO audit_logs (action, details, user_role, user_id, user_email, ip_address, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (action, str(details)[:500], role or "anonymous", uid, user_email or "", ip, now_iso),
        )
        conn.commit()
        conn.close()
    except Exception:
        pass


def get_or_create_admin_invite_code(conn):
    env_code = os.environ.get("ADMIN_SIGNUP_CODE", "").strip()
    if env_code:
        return env_code
    row = conn.execute("SELECT value FROM app_settings WHERE key='admin_invite_code'").fetchone()
    if row and row["value"]:
        return row["value"]
    code = "SMVITM-" + secrets.token_hex(4).upper()
    conn.execute(
        "INSERT OR REPLACE INTO app_settings (key, value, updated_at) VALUES ('admin_invite_code', ?, ?)",
        (code, datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")),
    )
    conn.commit()
    return code


def rotate_admin_invite_code(conn):
    code = "SMVITM-" + secrets.token_hex(4).upper()
    conn.execute(
        "INSERT OR REPLACE INTO app_settings (key, value, updated_at) VALUES ('admin_invite_code', ?, ?)",
        (code, datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")),
    )
    conn.commit()
    return code


def send_password_reset_email(to_email, reset_url, recipient_name="User"):
    smtp_host = os.environ.get("SMTP_HOST", "").strip()
    if not smtp_host:
        return False
    smtp_port = int(os.environ.get("SMTP_PORT", "587"))
    smtp_user = os.environ.get("SMTP_USER", "").strip()
    smtp_password = os.environ.get("SMTP_PASSWORD", "").strip()
    smtp_from = os.environ.get("SMTP_FROM", smtp_user or "scholarship@sode-edu.in").strip()
    msg = EmailMessage()
    msg["Subject"] = "SMVITM Scholarship Portal — Password Reset Request"
    msg["From"] = smtp_from
    msg["To"] = to_email
    msg.set_content(
        f"Hello {recipient_name},\n\n"
        "We received a request to reset your password for the SMVITM Scholarship Management Portal.\n"
        f"Click the link below to set a new password (valid for {RESET_TOKEN_EXPIRY_MINUTES} minutes):\n\n"
        f"{reset_url}\n\n"
        "If you did not request this, you can safely ignore this email.\n\n"
        "— SMVITM Student Welfare Office"
    )
    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
            server.starttls()
            if smtp_user and smtp_password:
                server.login(smtp_user, smtp_password)
            server.send_message(msg)
        return True
    except Exception:
        return False


def _rate_limit_key(email):
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "local").split(",")[0].strip()
    return f"{ip}:{email.strip().lower()}"


def is_login_rate_limited(email):
    key = _rate_limit_key(email)
    now = time.time()
    attempts = [ts for ts in _LOGIN_ATTEMPTS.get(key, []) if now - ts < LOGIN_WINDOW_SECONDS]
    _LOGIN_ATTEMPTS[key] = attempts
    return len(attempts) >= LOGIN_MAX_ATTEMPTS


def record_failed_login(email):
    key = _rate_limit_key(email)
    now = time.time()
    attempts = [ts for ts in _LOGIN_ATTEMPTS.get(key, []) if now - ts < LOGIN_WINDOW_SECONDS]
    attempts.append(now)
    _LOGIN_ATTEMPTS[key] = attempts


def clear_failed_logins(email):
    _LOGIN_ATTEMPTS.pop(_rate_limit_key(email), None)


# =========================================================
# DATABASE
# =========================================================

def db():
    connection = sqlite3.connect(DB, timeout=15)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def migrate_plaintext_passwords(cursor):
    """Hash any legacy plaintext passwords stored in admins or students tables."""
    for table in ("admins", "students"):
        rows = cursor.execute(f"SELECT id, password FROM {table}").fetchall()
        for row in rows:
            pw = row["password"]
            if pw and not is_password_hashed(pw):
                cursor.execute(f"UPDATE {table} SET password=? WHERE id=?", (hash_password(pw), row["id"]))


def create_database():

    os.makedirs(UPLOAD_DIR, exist_ok=True)
    db_parent = os.path.dirname(os.path.abspath(DB))
    if db_parent:
        os.makedirs(db_parent, exist_ok=True)

    connection = db()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            email TEXT UNIQUE,
            password TEXT,
            usn TEXT,
            course TEXT,
            year INTEGER,
            category TEXT,
            percentage REAL,
            income REAL,
            phone TEXT,
            signature_filename TEXT,
            marks_obtained REAL,
            max_marks REAL,
            average_marks REAL,
            subject_count INTEGER,
            overall_percentage REAL,
            occupation TEXT,
            earning_members INTEGER,
            family_circumstances TEXT,
            subcaste TEXT DEFAULT ''
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            email TEXT UNIQUE,
            password TEXT,
            role TEXT NOT NULL DEFAULT 'admin',
            phone TEXT DEFAULT '',
            designation TEXT DEFAULT ''
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scholarships (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            description TEXT,
            categories TEXT,
            min_percentage REAL,
            max_income REAL,
            amount REAL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS applications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER,
            scholarship_id INTEGER,
            status TEXT,
            remarks TEXT
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER,
            document_type TEXT,
            filename TEXT
        )
    """)

    # Safe schema migration: add verification fields to existing databases.
    document_columns = {row[1] for row in cursor.execute("PRAGMA table_info(documents)").fetchall()}
    if "status" not in document_columns:
        cursor.execute("ALTER TABLE documents ADD COLUMN status TEXT NOT NULL DEFAULT 'Pending'")
    if "remarks" not in document_columns:
        cursor.execute("ALTER TABLE documents ADD COLUMN remarks TEXT DEFAULT ''")

    # Safe migrations for the new SWB, contact, signature, and marks features.
    student_columns = {row[1] for row in cursor.execute("PRAGMA table_info(students)").fetchall()}
    for column, definition in [("phone", "TEXT"), ("signature_filename", "TEXT"), ("marks_obtained", "REAL"), ("max_marks", "REAL"), ("average_marks", "REAL"), ("subject_count", "INTEGER"), ("overall_percentage", "REAL")]:
        if column not in student_columns:
            cursor.execute(f"ALTER TABLE students ADD COLUMN {column} {definition}")
    admin_columns = {row[1] for row in cursor.execute("PRAGMA table_info(admins)").fetchall()}
    if "role" not in admin_columns:
        cursor.execute("ALTER TABLE admins ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'")
    for column, definition in [("phone", "TEXT DEFAULT ''"), ("designation", "TEXT DEFAULT ''"), ("must_change_password", "INTEGER NOT NULL DEFAULT 0"), ("status", "TEXT NOT NULL DEFAULT 'active'"), ("staff_id", "TEXT DEFAULT ''"), ("created_at", "TEXT DEFAULT ''")]:
        if column not in admin_columns:
            cursor.execute(f"ALTER TABLE admins ADD COLUMN {column} {definition}")

    for column, definition in [("occupation", "TEXT"), ("earning_members", "INTEGER"), ("family_circumstances", "TEXT"), ("subcaste", "TEXT DEFAULT ''"), ("must_change_password", "INTEGER NOT NULL DEFAULT 0"), ("created_at", "TEXT DEFAULT ''")]:
        if column not in student_columns:
            cursor.execute(f"ALTER TABLE students ADD COLUMN {column} {definition}")

    cursor.execute("""CREATE TABLE IF NOT EXISTS password_reset_tokens (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_type TEXT NOT NULL,
        user_id INTEGER NOT NULL,
        email TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        expires_at TEXT NOT NULL,
        used INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
    )""")

    cursor.execute("""CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        action TEXT NOT NULL,
        details TEXT DEFAULT '',
        user_role TEXT DEFAULT 'anonymous',
        user_id INTEGER,
        user_email TEXT DEFAULT '',
        ip_address TEXT DEFAULT '',
        created_at TEXT NOT NULL
    )""")

    cursor.execute("""CREATE TABLE IF NOT EXISTS app_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )""")
    cursor.execute("""CREATE TABLE IF NOT EXISTS swb_ratings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        student_id INTEGER NOT NULL,
        member_id INTEGER NOT NULL,
        rating INTEGER,
        caste_rating INTEGER NOT NULL DEFAULT 0,
        academic_rating INTEGER NOT NULL DEFAULT 0,
        income_rating INTEGER NOT NULL DEFAULT 0,
        family_rating INTEGER NOT NULL DEFAULT 0,
        comments TEXT DEFAULT '',
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(student_id, member_id)
    )""")
    swb_rating_columns = {row[1] for row in cursor.execute("PRAGMA table_info(swb_ratings)").fetchall()}
    if "rating" not in swb_rating_columns:
        cursor.execute("ALTER TABLE swb_ratings ADD COLUMN rating INTEGER")
        cursor.execute("""
            UPDATE swb_ratings
            SET rating = MAX(1, MIN(10, CAST(ROUND((caste_rating + academic_rating + income_rating + family_rating) / 4.0) AS INTEGER)))
            WHERE rating IS NULL
        """)
    # Each SWB member casts exactly ONE final selection across all students.
    cursor.execute("""CREATE TABLE IF NOT EXISTS swb_final_votes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        member_id INTEGER NOT NULL UNIQUE,
        student_id INTEGER NOT NULL,
        comments TEXT DEFAULT '',
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    )""")

    migrate_plaintext_passwords(cursor)

    # Ensure an admin invite code exists for authenticated admin signups.
    existing_code = cursor.execute("SELECT value FROM app_settings WHERE key='admin_invite_code'").fetchone()
    if not existing_code:
        initial_code = os.environ.get("ADMIN_SIGNUP_CODE", "").strip() or ("SMVITM-" + secrets.token_hex(4).upper())
        cursor.execute(
            "INSERT INTO app_settings (key, value, updated_at) VALUES ('admin_invite_code', ?, ?)",
            (initial_code, datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")),
        )

    # Demo scholarships
    count = cursor.execute(
        "SELECT COUNT(*) FROM scholarships"
    ).fetchone()[0]

    if count == 0:

        scholarships = [
            (
                "SC/ST Student Scholarship",
                "Scholarship for eligible SC/ST students.",
                "SC,ST",
                50,
                300000,
                25000
            ),
            (
                "Merit Scholarship",
                "Scholarship for academically excellent students.",
                "SC,ST,OBC,GENERAL",
                80,
                500000,
                30000
            ),
            (
                "Economically Weaker Student Scholarship",
                "Scholarship for students from lower income families.",
                "SC,ST,OBC,GENERAL",
                60,
                250000,
                20000
            )
        ]

        cursor.executemany("""
            INSERT INTO scholarships
            (
                name, description, categories,
                min_percentage, max_income, amount
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, scholarships)

    connection.commit()
    connection.close()


# =========================================================
# CASTE & SUBCASTE TAXONOMY
# =========================================================

MAIN_CASTES = [
    "GENERAL",
    "EWS",
    "OBC",
    "SC",
    "ST",
    "CAT-1",
    "2A",
    "2B",
    "3A",
    "3B",
    "MINORITY",
]

SUBCASTE_GROUPS = [
    ("General / OC / EWS Subcastes", ("GENERAL", "EWS"), [
        "Brahmin", "Madhwa Brahmin", "Smartha Brahmin", "Saraswat Brahmin",
        "Iyengar", "Iyer", "Kshatriya", "Vaishya", "Bunt", "Nadava", "Nair",
        "Reddy", "Kayastha", "Rajput", "Maratha", "Jain", "Kamma", "Velama",
        "Balija", "Naidu", "Raju", "Gowda (General)", "Konkani",
    ]),
    ("OBC / Cat-1 / 2A / 2B / 3A / 3B / Minority Subcastes", ("OBC", "CAT-1", "2A", "2B", "3A", "3B", "MINORITY"), [
        "Billava", "Poojary", "Ediga / Idiga", "Mogaveera", "Kuruba",
        "Vishwakarma", "Devanga", "Ganiga", "Kumbara", "Kulala", "Madivala",
        "Bhandari", "Besta / Bestha", "Koli", "Uppara", "Thigala",
        "Savitha / Nayinda", "Vokkaliga", "Lingayat / Veerashaiva", "Sadaru",
        "Panchamasali", "Banajiga", "Golla / Yadava", "Kurmi", "Teli", "Jat",
        "Gujjar", "Saini", "Kushwaha / Koeri", "Mallah / Nishad", "Lohar",
        "Badhai", "Sunar", "Darzi", "Muslim", "Christian", "Sikh", "Buddhist",
        "Parsi", "Ansari", "Qureshi", "Sheikh", "Syed", "Pathan",
    ]),
    ("SC (Scheduled Caste) Subcastes", ("SC",), [
        "Adi Karnataka", "Adi Dravida", "Adi Andhra", "Banjara / Lambani",
        "Bhovi / Voddar", "Holeya", "Madiga", "Korama", "Koracha",
        "Samagara", "Mogera", "Chalavadi", "Mochi", "Mahar", "Chamar",
        "Mala", "Valmiki (SC)", "Bhangi", "Khatik", "Pasi", "Dhobi", "Dom",
    ]),
    ("ST (Scheduled Tribe) Subcastes", ("ST",), [
        "Nayaka / Naik", "Valmiki (ST)", "Soliga", "Koraga", "Malekudiya",
        "Jenukuruba", "Kadukuruba", "Halakki Vokkaliga", "Siddi", "Gond",
        "Bhil", "Santhal", "Munda", "Oraon", "Meena", "Toda", "Irula",
        "Yerava", "Hasalaru", "Marati (ST)",
    ]),
]

ALL_SUBCASTES = [
    sub for _, _, subs in SUBCASTE_GROUPS for sub in subs
]

SUBCASTE_TO_MAIN = {}
for _, main_list, subs in SUBCASTE_GROUPS:
    for sub in subs:
        SUBCASTE_TO_MAIN[sub.lower()] = {m.lower() for m in main_list}


def build_caste_dropdown_groups(connection):
    """Return grouped caste/subcaste options including all existing DB values."""
    known_lower = {c.lower() for c in MAIN_CASTES}
    for sub in ALL_SUBCASTES:
        known_lower.add(sub.lower())

    extra_existing = []
    seen_extra = set()
    rows = connection.execute(
        "SELECT DISTINCT TRIM(COALESCE(category, '')) AS c, TRIM(COALESCE(subcaste, '')) AS sc FROM students"
    ).fetchall()
    for row in rows:
        for val in (row["c"], row["sc"]):
            if val and val.lower() not in known_lower and val.lower() not in seen_extra:
                seen_extra.add(val.lower())
                extra_existing.append(val)

    groups = [("Main Castes / Categories", list(MAIN_CASTES))]
    for label, _, subs in SUBCASTE_GROUPS:
        groups.append((label, list(subs)))
    if extra_existing:
        groups.append(("Other Existing Castes in Database", sorted(extra_existing, key=str.lower)))
    return groups


def matches_caste_filter(student_category, student_subcaste, caste_filter):
    """Match a student's category/subcaste against a selected main caste or subcaste."""
    target = (caste_filter or "").strip().lower()
    if not target:
        return True

    cat = (student_category or "").strip().lower()
    sub = (student_subcaste or "").strip().lower()

    if cat == target or sub == target:
        return True

    # Handle composite values like "OBC - Billava" or "GENERAL / Brahmin".
    for field in (cat, sub):
        if field:
            tokens = [t.strip() for t in field.replace("/", ",").replace("-", ",").replace("(", ",").replace(")", ",").split(",") if t.strip()]
            if target in tokens:
                return True

    # If filtering by a main category, also match students whose subcaste maps to that main category.
    if target in {m.lower() for m in MAIN_CASTES} and sub in SUBCASTE_TO_MAIN:
        if target in SUBCASTE_TO_MAIN[sub]:
            return True

    return False


# =========================================================
# STYLE
# =========================================================

STYLE = """
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<style>

:root {
    --navy-950: #091a32;
    --navy-900: #0f294a;
    --navy-800: #163a66;
    --navy-700: #1e4b82;
    --blue-600: #1d4ed8;
    --blue-500: #2563eb;
    --blue-100: #dbeafe;
    --blue-50: #eff6ff;
    --teal-900: #0b3538;
    --teal-800: #0f4c4c;
    --teal-600: #0d9488;
    --gold-500: #d97706;
    --gold-400: #eab308;
    --gold-100: #fef3c7;
    --green-600: #16a34a;
    --green-100: #dcfce7;
    --red-600: #dc2626;
    --red-100: #fee2e2;
    --amber-600: #d97706;
    --amber-100: #fef3c7;
    --bg-page: #f3f6fb;
    --bg-card: #ffffff;
    --border-subtle: #e2e8f0;
    --text-primary: #0f172a;
    --text-secondary: #475569;
    --text-muted: #64748b;
    --shadow-sm: 0 2px 8px rgba(15, 41, 74, 0.05);
    --shadow-md: 0 8px 24px rgba(15, 41, 74, 0.08);
    --shadow-lg: 0 18px 42px rgba(15, 41, 74, 0.12);
    --radius-sm: 8px;
    --radius-md: 12px;
    --radius-lg: 16px;
    --radius-xl: 22px;
}

* {
    box-sizing: border-box;
}

body {
    margin: 0;
    font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    background: var(--bg-page);
    color: var(--text-primary);
    line-height: 1.55;
    -webkit-font-smoothing: antialiased;
}

h1, h2, h3, h4 {
    color: var(--navy-900);
    letter-spacing: -0.02em;
    margin-top: 0;
}

hr {
    border: none;
    border-top: 1px solid var(--border-subtle);
    margin: 18px 0;
}

/* =========================================================
   TOP NAVBAR (Shared across inner pages & dashboards)
   ========================================================= */
.navbar {
    background: #ffffff;
    color: var(--navy-900);
    padding: 14px 36px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    border-bottom: 1px solid var(--border-subtle);
    box-shadow: 0 2px 12px rgba(15, 41, 74, 0.04);
    position: sticky;
    top: 0;
    z-index: 100;
}

.navbar h2 {
    margin: 0;
    font-size: 1.2rem;
    font-weight: 800;
    color: var(--navy-900);
    display: flex;
    align-items: center;
    gap: 10px;
}

.navbar-brand {
    display: flex;
    align-items: center;
    gap: 14px;
}

.navbar-brand-sub {
    font-size: 0.78rem;
    font-weight: 500;
    color: var(--text-muted);
    border-left: 1px solid var(--border-subtle);
    padding-left: 12px;
}

.navbar-right {
    display: flex;
    align-items: center;
    gap: 14px;
    font-size: 0.92rem;
    font-weight: 600;
    color: var(--text-secondary);
}

.navbar a {
    color: #ffffff;
    text-decoration: none;
    background: linear-gradient(135deg, #dc2626, #b91c1c);
    padding: 8px 16px;
    border-radius: 8px;
    font-size: 0.85rem;
    font-weight: 600;
    transition: transform 0.15s ease, box-shadow 0.15s ease;
    box-shadow: 0 2px 6px rgba(220, 38, 38, 0.22);
}

.navbar a:hover {
    transform: translateY(-1px);
    box-shadow: 0 4px 12px rgba(220, 38, 38, 0.3);
}

.navbar-user-pill {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    background: var(--bg-page);
    border: 1px solid var(--border-subtle);
    padding: 6px 14px 6px 8px;
    border-radius: 999px;
    font-size: 0.86rem;
    font-weight: 600;
    color: var(--navy-900);
}

.navbar-avatar {
    width: 28px;
    height: 28px;
    border-radius: 50%;
    background: linear-gradient(135deg, var(--navy-900), var(--blue-600));
    color: #fff;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: 0.78rem;
    font-weight: 700;
}

/* =========================================================
   DASHBOARD SHELL (Sidebar + Main Content)
   ========================================================= */
.app-shell {
    display: flex;
    min-height: calc(100vh - 63px);
}

.sidebar {
    width: 255px;
    flex-shrink: 0;
    background: linear-gradient(180deg, var(--navy-950) 0%, var(--navy-900) 55%, var(--navy-800) 100%);
    color: #cbd5e1;
    padding: 22px 14px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    box-shadow: 4px 0 20px rgba(9, 26, 50, 0.08);
}

.sidebar.sidebar-swb {
    background: linear-gradient(180deg, #072628 0%, var(--teal-900) 55%, var(--teal-800) 100%);
}

.sidebar-menu {
    display: flex;
    flex-direction: column;
    gap: 6px;
}

.sidebar-label {
    font-size: 0.7rem;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: rgba(255, 255, 255, 0.45);
    font-weight: 700;
    padding: 8px 14px 4px;
}

.sidebar-link {
    display: flex;
    align-items: center;
    gap: 11px;
    padding: 11px 14px;
    border-radius: 10px;
    color: rgba(255, 255, 255, 0.8);
    text-decoration: none;
    font-size: 0.9rem;
    font-weight: 500;
    transition: all 0.18s ease;
}

.sidebar-link:hover {
    background: rgba(255, 255, 255, 0.1);
    color: #ffffff;
    transform: translateX(2px);
}

.sidebar-link.active {
    background: linear-gradient(135deg, var(--blue-500), var(--blue-600));
    color: #ffffff;
    font-weight: 600;
    box-shadow: 0 4px 14px rgba(37, 99, 235, 0.35);
}

.sidebar-swb .sidebar-link.active {
    background: linear-gradient(135deg, #0d9488, #0f766e);
    box-shadow: 0 4px 14px rgba(13, 148, 136, 0.35);
}

.sidebar-footer {
    border-top: 1px solid rgba(255, 255, 255, 0.12);
    padding-top: 14px;
    margin-top: 20px;
}

.main-content {
    flex: 1;
    min-width: 0;
    padding: 28px 34px;
}

/* =========================================================
   CONTAINERS & CARDS
   ========================================================= */
.container {
    width: 94%;
    max-width: 1280px;
    margin: 28px auto;
}

.main-content .container {
    width: 100%;
    max-width: 1240px;
    margin: 0 auto;
}

.login-container {
    width: 440px;
    margin: 50px auto;
}

.card {
    background: var(--bg-card);
    padding: 24px 26px;
    margin-bottom: 22px;
    border-radius: var(--radius-lg);
    border: 1px solid var(--border-subtle);
    box-shadow: var(--shadow-sm);
    transition: box-shadow 0.2s ease;
}

.card:hover {
    box-shadow: var(--shadow-md);
}

.welcome-banner {
    background: linear-gradient(135deg, #ffffff 0%, #eff6ff 100%);
    border: 1px solid #dbeafe;
    border-radius: var(--radius-lg);
    padding: 24px 28px;
    margin-bottom: 24px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 20px;
    box-shadow: var(--shadow-sm);
}

.welcome-banner.swb-banner {
    background: linear-gradient(135deg, #ffffff 0%, #f0fdfa 100%);
    border-color: #ccfbf1;
}

.welcome-banner h1 {
    margin: 0 0 4px;
    font-size: 1.65rem;
    font-weight: 800;
    color: var(--navy-900);
}

.welcome-banner p {
    margin: 0;
    color: var(--text-secondary);
    font-size: 0.95rem;
}

/* =========================================================
   FORMS & INPUTS
   ========================================================= */
label {
    display: block;
    font-size: 0.85rem;
    font-weight: 600;
    color: var(--navy-900);
    margin-bottom: 4px;
}

input,
select,
textarea {
    width: 100%;
    padding: 11px 14px;
    margin: 4px 0 16px;
    border: 1.5px solid #cbd5e1;
    border-radius: 10px;
    font-size: 0.92rem;
    font-family: inherit;
    color: var(--text-primary);
    background: #f8fafc;
    transition: border-color 0.18s ease, box-shadow 0.18s ease, background 0.18s ease;
}

input:focus,
select:focus,
textarea:focus {
    outline: none;
    border-color: var(--blue-500);
    background: #ffffff;
    box-shadow: 0 0 0 3.5px rgba(37, 99, 235, 0.14);
}

textarea {
    min-height: 100px;
    resize: vertical;
}

/* =========================================================
   BUTTONS
   ========================================================= */
button,
.button {
    background: linear-gradient(135deg, var(--navy-900), var(--navy-700));
    color: #ffffff;
    padding: 10px 18px;
    border: none;
    border-radius: 10px;
    cursor: pointer;
    text-decoration: none;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    font-family: inherit;
    font-size: 0.88rem;
    font-weight: 600;
    transition: transform 0.15s ease, box-shadow 0.15s ease, filter 0.15s ease;
    box-shadow: 0 3px 10px rgba(15, 41, 74, 0.18);
}

button:hover,
.button:hover {
    transform: translateY(-1px);
    box-shadow: 0 6px 16px rgba(15, 41, 74, 0.24);
    filter: brightness(1.06);
}

.button-blue {
    background: linear-gradient(135deg, var(--blue-600), var(--blue-500));
    box-shadow: 0 3px 10px rgba(37, 99, 235, 0.22);
}

.button-green {
    background: linear-gradient(135deg, #15803d, #16a34a);
    box-shadow: 0 3px 10px rgba(22, 163, 74, 0.22);
}

.button-red {
    background: linear-gradient(135deg, #b91c1c, #dc2626);
    box-shadow: 0 3px 10px rgba(220, 38, 38, 0.22);
}

.button-orange {
    background: linear-gradient(135deg, #d97706, #f59e0b);
    box-shadow: 0 3px 10px rgba(217, 119, 6, 0.22);
}

.button-gray {
    background: linear-gradient(135deg, #475569, #64748b);
    box-shadow: 0 3px 10px rgba(71, 85, 105, 0.2);
}

/* =========================================================
   KPI STATS & SCHOLARSHIP CARDS
   ========================================================= */
.stats {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 18px;
    margin-bottom: 24px;
}

.stat {
    background: var(--bg-card);
    padding: 20px 22px;
    border-radius: var(--radius-lg);
    border: 1px solid var(--border-subtle);
    box-shadow: var(--shadow-sm);
    text-align: left;
    position: relative;
    overflow: hidden;
    transition: transform 0.18s ease, box-shadow 0.18s ease;
}

.stat:hover {
    transform: translateY(-2px);
    box-shadow: var(--shadow-md);
}

.stat::before {
    content: "";
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    height: 3.5px;
    background: linear-gradient(90deg, var(--navy-900), var(--blue-500));
}

.stat h3 {
    margin: 0 0 8px;
    font-size: 0.84rem;
    font-weight: 600;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.04em;
}

.stat h1 {
    margin: 0;
    font-size: 2rem;
    font-weight: 800;
    color: var(--navy-900);
}

.scholarships {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 20px;
}

.scholarship {
    background: var(--bg-card);
    padding: 24px;
    border-radius: var(--radius-lg);
    border: 1px solid var(--border-subtle);
    box-shadow: var(--shadow-sm);
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    transition: transform 0.18s ease, box-shadow 0.18s ease, border-color 0.18s ease;
}

.scholarship:hover {
    transform: translateY(-3px);
    box-shadow: var(--shadow-md);
    border-color: #bfdbfe;
}

/* =========================================================
   BADGES & ALERTS
   ========================================================= */
.badge {
    display: inline-block;
    padding: 5px 12px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 700;
    color: #ffffff;
}

.pending {
    background: #fef3c7;
    color: #92400e;
    border: 1px solid #fde68a;
}

.approved {
    background: #dcfce7;
    color: #166534;
    border: 1px solid #bbf7d0;
}

.rejected {
    background: #fee2e2;
    color: #991b1b;
    border: 1px solid #fecaca;
}

.alert {
    padding: 14px 18px;
    background: #ecfdf5;
    color: #065f46;
    border: 1px solid #a7f3d0;
    border-left: 4px solid #10b981;
    border-radius: 10px;
    margin-bottom: 20px;
    font-weight: 500;
}

.error {
    padding: 14px 18px;
    background: #fef2f2;
    color: #991b1b;
    border: 1px solid #fecaca;
    border-left: 4px solid #ef4444;
    border-radius: 10px;
    margin-bottom: 20px;
    font-weight: 500;
}

.info {
    padding: 14px 18px;
    background: #eff6ff;
    color: #1e40af;
    border: 1px solid #bfdbfe;
    border-left: 4px solid #3b82f6;
    border-radius: 10px;
    margin-bottom: 20px;
    font-weight: 500;
}

/* =========================================================
   TABLES
   ========================================================= */
table {
    width: 100%;
    border-collapse: separate;
    border-spacing: 0;
    background: #ffffff;
    border-radius: var(--radius-md);
    overflow: hidden;
    border: 1px solid var(--border-subtle);
}

th,
td {
    padding: 13px 15px;
    border-bottom: 1px solid var(--border-subtle);
    text-align: left;
    font-size: 0.9rem;
}

th {
    background: var(--navy-900);
    color: #ffffff;
    font-weight: 600;
    font-size: 0.82rem;
    text-transform: uppercase;
    letter-spacing: 0.04em;
}

tr:last-child td {
    border-bottom: none;
}

tbody tr:hover {
    background: #f8fafc;
}

.action-buttons a {
    margin: 3px;
}

.section-title {
    margin-top: 30px;
    margin-bottom: 14px;
    font-size: 1.25rem;
    font-weight: 700;
    color: var(--navy-900);
}

.form-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 20px;
}

/* =========================================================
   SMVITM LANDING & LOGIN PORTAL STYLES
   ========================================================= */
.portal-body {
    background: #eef3fa;
    min-height: 100vh;
    display: flex;
    flex-direction: column;
}

.portal-topbar {
    background: rgba(255, 255, 255, 0.96);
    backdrop-filter: blur(12px);
    border-bottom: 1px solid var(--border-subtle);
    padding: 14px 48px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    position: sticky;
    top: 0;
    z-index: 50;
}

.portal-logo-wrap {
    display: flex;
    align-items: center;
    gap: 14px;
}

.portal-crest {
    width: 52px;
    height: 52px;
    border-radius: 10px;
    background: #ffffff;
    border: 1px solid #e2e8f0;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 3px;
    box-shadow: 0 3px 10px rgba(15, 41, 74, 0.12);
    flex-shrink: 0;
    overflow: hidden;
}

.portal-logo-img {
    width: 100%;
    height: 100%;
    object-fit: contain;
    display: block;
}

.brand-logo-badge {
    display: inline-flex;
    width: 38px;
    height: 38px;
    border-radius: 8px;
    background: #ffffff;
    border: 1px solid #e2e8f0;
    padding: 2px;
    align-items: center;
    justify-content: center;
    overflow: hidden;
    flex-shrink: 0;
    vertical-align: middle;
}

.brand-logo-badge img {
    width: 100%;
    height: 100%;
    object-fit: contain;
    display: block;
}

.forgot-link {
    font-size: 0.8rem;
    font-weight: 600;
    color: var(--royal-600);
    text-decoration: none;
}

.forgot-link:hover {
    text-decoration: underline;
}

.signup-actions-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
    margin-top: 10px;
}

.signup-actions-grid .button {
    width: 100%;
    text-align: center;
    font-size: 0.84rem;
    padding: 10px 12px;
    margin: 0;
}

.portal-inst-title {
    font-size: 1.25rem;
    font-weight: 800;
    color: var(--navy-900);
    line-height: 1.1;
}

.portal-inst-sub {
    font-size: 0.78rem;
    color: var(--text-secondary);
    font-weight: 500;
    border-left: 2px solid var(--gold-400);
    padding-left: 12px;
    margin-left: 4px;
    max-width: 260px;
    line-height: 1.3;
}

.portal-nav-links {
    display: flex;
    align-items: center;
    gap: 28px;
}

.portal-nav-links a {
    text-decoration: none;
    color: var(--text-secondary);
    font-weight: 600;
    font-size: 0.92rem;
    padding-bottom: 4px;
    border-bottom: 2px solid transparent;
    transition: color 0.18s ease, border-color 0.18s ease;
}

.portal-nav-links a.active,
.portal-nav-links a:hover {
    color: var(--navy-900);
    border-bottom-color: var(--gold-500);
}

.portal-hero-wrap {
    position: relative;
    background: linear-gradient(135deg, #f8fbff 0%, #e4edf9 55%, #d6e4f7 100%);
    overflow: hidden;
    padding: 44px 48px 64px;
    flex: 1;
}

.portal-hero-wrap::before {
    content: "";
    position: absolute;
    top: -120px;
    right: -120px;
    width: 520px;
    height: 520px;
    border-radius: 50%;
    background: radial-gradient(circle, rgba(37, 99, 235, 0.12) 0%, transparent 70%);
    pointer-events: none;
}

.portal-hero-ribbon {
    position: absolute;
    bottom: 0;
    left: 0;
    right: 0;
    height: 10px;
    background: linear-gradient(90deg, var(--navy-900) 0%, var(--blue-600) 50%, var(--gold-400) 100%);
}

.portal-main-grid {
    max-width: 1260px;
    margin: 0 auto;
    display: grid;
    grid-template-columns: 1.2fr 0.85fr;
    gap: 40px;
    align-items: center;
    position: relative;
    z-index: 2;
}

.hero-badge {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    background: #ffffff;
    border: 1px solid #dbeafe;
    color: var(--navy-900);
    padding: 6px 14px;
    border-radius: 999px;
    font-size: 0.8rem;
    font-weight: 700;
    box-shadow: var(--shadow-sm);
    margin-bottom: 18px;
}

.hero-badge-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--gold-400);
    box-shadow: 0 0 0 3px rgba(234, 179, 8, 0.25);
}

.portal-hero-title {
    font-size: 3rem;
    font-weight: 800;
    line-height: 1.12;
    color: var(--navy-900);
    margin: 0 0 12px;
    letter-spacing: -0.03em;
}

.portal-hero-subtitle {
    font-size: 1.2rem;
    font-weight: 700;
    color: var(--blue-600);
    margin: 0 0 12px;
}

.portal-hero-desc {
    font-size: 1rem;
    color: var(--text-secondary);
    max-width: 540px;
    margin: 0 0 28px;
}

.role-cards-grid {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 16px;
}

.role-card {
    background: rgba(255, 255, 255, 0.92);
    backdrop-filter: blur(8px);
    border: 2px solid #e2e8f0;
    border-radius: 16px;
    padding: 20px 16px;
    text-align: center;
    cursor: pointer;
    transition: all 0.22s ease;
    box-shadow: var(--shadow-sm);
}

.role-card:hover {
    transform: translateY(-4px);
    border-color: #93c5fd;
    box-shadow: var(--shadow-md);
}

.role-card.active {
    background: #ffffff;
    border-color: var(--navy-900);
    box-shadow: 0 12px 28px rgba(15, 41, 74, 0.14);
    transform: translateY(-4px);
}

.role-card-icon {
    width: 48px;
    height: 48px;
    margin: 0 auto 12px;
    border-radius: 12px;
    background: var(--blue-50);
    color: var(--navy-900);
    display: flex;
    align-items: center;
    justify-content: center;
    transition: all 0.2s ease;
}

.role-card.active .role-card-icon {
    background: linear-gradient(135deg, var(--navy-900), var(--blue-600));
    color: #ffffff;
}

.role-card h3 {
    margin: 0 0 4px;
    font-size: 0.98rem;
    font-weight: 700;
    color: var(--navy-900);
}

.role-card p {
    margin: 0 0 14px;
    font-size: 0.78rem;
    color: var(--text-muted);
}

.role-card-pill {
    display: inline-block;
    padding: 6px 14px;
    border-radius: 8px;
    font-size: 0.78rem;
    font-weight: 700;
    background: var(--navy-900);
    color: #ffffff;
    transition: background 0.2s ease;
}

.role-card.active .role-card-pill {
    background: var(--blue-600);
}

/* Powerful Login Box */
.login-glass-card {
    background: rgba(255, 255, 255, 0.97);
    border: 1px solid rgba(255, 255, 255, 0.9);
    border-radius: 22px;
    padding: 32px 30px;
    box-shadow: 0 24px 54px rgba(15, 41, 74, 0.14), 0 0 0 1px rgba(226, 232, 240, 0.8);
    position: relative;
    overflow: hidden;
}

.login-glass-card::before {
    content: "";
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    height: 5px;
    background: linear-gradient(90deg, var(--navy-900), var(--blue-500), var(--gold-400));
}

.login-card-header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    margin-bottom: 22px;
}

.login-card-header h2 {
    margin: 0 0 4px;
    font-size: 1.45rem;
    font-weight: 800;
}

.login-card-header p {
    margin: 0;
    font-size: 0.85rem;
    color: var(--text-muted);
}

.login-role-badge {
    padding: 5px 12px;
    border-radius: 999px;
    font-size: 0.75rem;
    font-weight: 700;
    background: var(--blue-50);
    color: var(--blue-600);
    border: 1px solid #bfdbfe;
    white-space: nowrap;
}

.input-icon-group {
    position: relative;
    margin-bottom: 16px;
}

.input-icon-group input,
.input-icon-group select {
    margin: 4px 0 0;
    padding-left: 40px;
}

.input-icon-left {
    position: absolute;
    left: 13px;
    top: 38px;
    color: var(--text-muted);
    pointer-events: none;
}

.password-toggle-btn {
    position: absolute;
    right: 10px;
    top: 31px;
    background: transparent !important;
    color: var(--text-muted) !important;
    box-shadow: none !important;
    padding: 6px 8px !important;
    font-size: 0.78rem;
    font-weight: 600;
}

.password-toggle-btn:hover {
    color: var(--navy-900) !important;
    transform: none !important;
}

.login-submit-btn {
    width: 100%;
    padding: 13px 20px;
    font-size: 0.96rem;
    font-weight: 700;
    border-radius: 12px;
    background: linear-gradient(135deg, var(--navy-900) 0%, var(--blue-600) 100%);
    box-shadow: 0 8px 20px rgba(29, 78, 216, 0.28);
    margin-top: 6px;
}

.login-submit-btn:hover {
    box-shadow: 0 12px 26px rgba(29, 78, 216, 0.36);
}

.demo-box {
    margin-top: 18px;
    padding: 12px 14px;
    border-radius: 12px;
    background: #f8fafc;
    border: 1px dashed #cbd5e1;
    font-size: 0.8rem;
    color: var(--text-secondary);
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
}

.portal-footer {
    background: #ffffff;
    border-top: 1px solid var(--border-subtle);
    padding: 16px 48px;
    text-align: center;
    font-size: 0.88rem;
    font-weight: 600;
    color: var(--navy-900);
}

/* =========================================================
   RESPONSIVE DESIGN
   ========================================================= */
@media(max-width: 1024px) {
    .portal-main-grid {
        grid-template-columns: 1fr;
    }
    .app-shell {
        flex-direction: column;
    }
    .sidebar {
        width: 100%;
        padding: 14px;
    }
    .sidebar-menu {
        flex-direction: row;
        flex-wrap: wrap;
    }
    .sidebar-footer {
        margin-top: 10px;
    }
}

@media(max-width: 800px) {
    .stats,
    .scholarships,
    .form-grid,
    .role-cards-grid {
        grid-template-columns: 1fr;
    }

    .portal-topbar,
    .portal-hero-wrap {
        padding: 16px 20px;
    }

    .portal-inst-sub,
    .portal-nav-links {
        display: none;
    }

    .portal-hero-title {
        font-size: 2.1rem;
    }

    .navbar {
        padding: 12px 18px;
    }

    .navbar-brand-sub {
        display: none;
    }

    .main-content {
        padding: 18px 16px;
    }

    .container {
        width: 96%;
    }

    .login-container {
        width: 92%;
    }

    table {
        display: block;
        overflow-x: auto;
    }
}

</style>
"""


# =========================================================
# LOGIN PAGE
# =========================================================

LOGIN_PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SMVITM — Scholarship Management System</title>
<link rel="icon" type="image/jpeg" href="{{ logo_url }}">
{{ style|safe }}
</head>
<body class="portal-body">

<header class="portal-topbar">
  <div class="portal-logo-wrap">
    <div class="portal-crest">
      <img src="{{ logo_url }}" alt="SMVITM Logo" class="portal-logo-img">
    </div>
    <div>
      <div class="portal-inst-title">SMVITM</div>
    </div>
    <div class="portal-inst-sub">
      Shri Madhwa Vadiraja Institute of Technology and Management
    </div>
  </div>
  <nav class="portal-nav-links">
    <a href="/" class="active">Home</a>
    <a href="#about-portal" onclick="document.getElementById('infoModal').style.display='flex';return false;">About</a>
    <a href="#contact-portal" onclick="document.getElementById('infoModal').style.display='flex';return false;">Contact</a>
  </nav>
</header>

<main class="portal-hero-wrap">
  <div class="portal-main-grid">

    <!-- Left Hero & Interactive Role Cards -->
    <div>
      <div class="hero-badge">
        <span class="hero-badge-dot"></span>
        Unified Scholarship &amp; Student Welfare Portal
      </div>

      <h1 class="portal-hero-title">Scholarship<br>Management System</h1>
      <p class="portal-hero-subtitle">Empowering Education, Building Futures</p>
      <p class="portal-hero-desc">
        A unified platform for scholarship applications, document verification, and transparent Student Welfare Board review.
      </p>

      <div class="role-cards-grid" id="roleCards">
        <div class="role-card active" data-role="student" onclick="selectRole('student', 'Student Portal')">
          <div class="role-card-icon">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M22 10v6M2 10l10-5 10 5-10 5z"/><path d="M6 12v5c3 3 9 3 12 0v-5"/>
            </svg>
          </div>
          <h3>Student</h3>
          <p>Apply for scholarships</p>
          <span class="role-card-pill">Select &rarr;</span>
        </div>

        <div class="role-card" data-role="admin" onclick="selectRole('admin', 'Admin Portal')">
          <div class="role-card-icon">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
              <path d="m9 12 2 2 4-4"/>
            </svg>
          </div>
          <h3>Admin</h3>
          <p>Manage applications</p>
          <span class="role-card-pill">Select &rarr;</span>
        </div>

        <div class="role-card" data-role="swb" onclick="selectRole('swb', 'SWB Portal')">
          <div class="role-card-icon">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M3 21h18"/><path d="M5 21V7l7-4 7 4v14"/><path d="M9 21v-6h6v6"/>
            </svg>
          </div>
          <h3>Student Welfare Board</h3>
          <p>Review applications</p>
          <span class="role-card-pill">Select &rarr;</span>
        </div>
      </div>
    </div>

    <!-- Right Powerful Login Card -->
    <div>
      <div class="login-glass-card">
        <div class="login-card-header">
          <div>
            <h2>Portal Sign In</h2>
            <p>Access your personalized dashboard</p>
          </div>
          <span class="login-role-badge" id="roleBadge">Student Portal</span>
        </div>

        {% if message %}
        <div class="alert">
          {{ message }}
        </div>
        {% endif %}

        {% if error %}
        <div class="error">
          {{ error }}
        </div>
        {% endif %}

        <form method="POST" id="loginForm">{{ csrf_input() }}
          <div class="input-icon-group">
            <label for="emailInput">Email Address</label>
            <span class="input-icon-left">
              <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <rect width="20" height="16" x="2" y="4" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/>
              </svg>
            </span>
            <input id="emailInput" type="email" name="email" placeholder="you@sode-edu.in" required>
          </div>

          <div class="input-icon-group">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <label for="passwordInput" style="margin-bottom:4px;">Password</label>
              <a href="/forgot-password" class="forgot-link">Forgot Password?</a>
            </div>
            <span class="input-icon-left">
              <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>
              </svg>
            </span>
            <input id="passwordInput" type="password" name="password" placeholder="Enter your password" required style="padding-right:64px;">
            <button type="button" class="password-toggle-btn" onclick="togglePassword()">Show</button>
          </div>

          <div class="input-icon-group">
            <label for="userTypeSelect">Login As</label>
            <span class="input-icon-left">
              <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>
              </svg>
            </span>
            <select id="userTypeSelect" name="user_type" onchange="syncRoleFromSelect(this.value)">
              <option value="student">Student</option>
              <option value="admin">Administrator</option>
              <option value="swb">Student Welfare Board (SWB)</option>
            </select>
          </div>

          <button type="submit" class="login-submit-btn">
            Sign In to Portal &rarr;
          </button>
        </form>

        <hr>

        <div style="text-align:center;">
          <p style="margin:0;font-size:0.86rem;color:var(--text-secondary);">New to the SMVITM Scholarship Portal?</p>
          <div class="signup-actions-grid">
            <a href="/register" class="button button-green">
              Student Sign Up
            </a>
            <a href="/register/admin" class="button button-blue">
              Admin Sign Up
            </a>
          </div>
          <p style="margin:12px 0 0;font-size:0.76rem;color:var(--text-secondary);">
            SWB committee accounts are issued by the Scholarship Administrator.
          </p>
        </div>
      </div>
    </div>

  </div>
  <div class="portal-hero-ribbon"></div>
</main>

<footer class="portal-footer">
  Together for a Brighter Tomorrow &#10022; SMVITM Scholarship Management System
</footer>

<!-- Clean About / Contact Modal -->
<div id="infoModal" style="display:none;position:fixed;inset:0;background:rgba(9,26,50,0.55);backdrop-filter:blur(4px);z-index:200;align-items:center;justify-content:center;padding:20px;" onclick="if(event.target===this)this.style.display='none'">
  <div class="card" style="max-width:520px;width:100%;margin:0;position:relative;">
    <button type="button" onclick="document.getElementById('infoModal').style.display='none'" style="position:absolute;top:16px;right:16px;padding:6px 12px;" class="button-gray">Close</button>
    <h2 style="margin-bottom:8px;">SMVITM Scholarship Portal</h2>
    <p style="color:var(--text-secondary);font-size:0.92rem;">
      Shri Madhwa Vadiraja Institute of Technology and Management provides merit-based, need-based, and welfare scholarships through a transparent digital workflow.
    </p>
    <hr>
    <p style="font-size:0.88rem;margin:6px 0;"><b>Student Welfare Office:</b> Bantakal, Udupi, Karnataka</p>
    <p style="font-size:0.88rem;margin:6px 0;"><b>Support Email:</b> scholarship@sode-edu.in</p>
  </div>
</div>

<script>
function selectRole(role, label) {
  document.getElementById('userTypeSelect').value = role;
  document.getElementById('roleBadge').textContent = label;
  document.querySelectorAll('.role-card').forEach(function(card) {
    card.classList.toggle('active', card.getAttribute('data-role') === role);
  });
  document.getElementById('emailInput').focus();
}

function syncRoleFromSelect(role) {
  var labels = { student: 'Student Portal', admin: 'Admin Portal', swb: 'SWB Portal' };
  selectRole(role, labels[role] || 'Portal');
}

function togglePassword() {
  var pwd = document.getElementById('passwordInput');
  var btn = document.querySelector('.password-toggle-btn');
  if (pwd.type === 'password') {
    pwd.type = 'text';
    btn.textContent = 'Hide';
  } else {
    pwd.type = 'password';
    btn.textContent = 'Show';
  }
}
</script>

</body>
</html>
"""


# =========================================================
# LOGIN
# =========================================================

@app.route("/", methods=["GET", "POST"])
def login():

    error = None
    message = request.args.get("message", "").strip()

    if request.method == "POST":

        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        user_type = request.form.get("user_type", "student")

        if not email or not password:
            error = "Please enter both email and password."
        elif is_login_rate_limited(email):
            error = "Too many failed login attempts. Please wait a few minutes and try again."
        else:
            connection = db()

            if user_type == "student":
                user = connection.execute("""
                    SELECT * FROM students
                    WHERE lower(email)=lower(?)
                """, (email,)).fetchone()

                if user and verify_password(user["password"], password):
                    if not is_password_hashed(user["password"]):
                        connection.execute(
                            "UPDATE students SET password=? WHERE id=?",
                            (hash_password(password), user["id"])
                        )
                        connection.commit()
                    clear_failed_logins(email)
                    must_change = bool(user["must_change_password"]) if "must_change_password" in user.keys() else False
                    session.clear()
                    session.permanent = True
                    session["student_id"] = user["id"]
                    session["student_name"] = user["name"]
                    session["user_email"] = user["email"]
                    session["user_role"] = "student"
                    session["must_change_password"] = must_change
                    get_csrf_token()
                    connection.close()
                    log_audit_event("login_success", "Student signed in", "student", user["id"], user["email"])
                    if must_change:
                        return redirect("/change-password?forced=1")
                    return redirect("/student")

            else:
                requested_role = "swb" if user_type == "swb" else "admin"
                user = connection.execute("""
                    SELECT * FROM admins
                    WHERE lower(email)=lower(?) AND lower(role)=?
                """, (email, requested_role)).fetchone()

                if user and verify_password(user["password"], password):
                    acct_status = (user["status"] if "status" in user.keys() else "active") or "active"
                    if acct_status.lower() == "pending":
                        connection.close()
                        log_audit_event("login_blocked_pending", f"Pending {requested_role} login attempt", requested_role, user["id"], user["email"])
                        error = "Your administrator account is pending approval by an active administrator."
                        return render_template_string(LOGIN_PAGE, style=STYLE, error=error, message=None)
                    if acct_status.lower() == "rejected":
                        connection.close()
                        log_audit_event("login_blocked_rejected", f"Rejected {requested_role} login attempt", requested_role, user["id"], user["email"])
                        error = "Your administrator account request was declined. Please contact the Student Welfare Office."
                        return render_template_string(LOGIN_PAGE, style=STYLE, error=error, message=None)
                    if not is_password_hashed(user["password"]):
                        connection.execute(
                            "UPDATE admins SET password=? WHERE id=?",
                            (hash_password(password), user["id"])
                        )
                        connection.commit()
                    clear_failed_logins(email)
                    must_change = bool(user["must_change_password"]) if "must_change_password" in user.keys() else False
                    session.clear()
                    session.permanent = True
                    session["admin_id"] = user["id"]
                    session["admin_name"] = user["name"]
                    session["admin_role"] = requested_role
                    session["user_email"] = user["email"]
                    session["user_role"] = requested_role
                    session["must_change_password"] = must_change
                    get_csrf_token()
                    connection.close()
                    log_audit_event("login_success", f"{requested_role.upper()} signed in", requested_role, user["id"], user["email"])
                    if must_change:
                        return redirect("/change-password?forced=1")
                    return redirect("/admin")

            connection.close()
            record_failed_login(email)
            log_audit_event("login_failed", f"Failed {user_type} login", user_type, None, email)
            error = "Invalid login details."

    return render_template_string(
        LOGIN_PAGE,
        style=STYLE,
        error=error,
        message=message or None
    )


# =========================================================
# FORGOT PASSWORD & RESET PASSWORD
# =========================================================

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    error = None
    message = None
    dev_reset_link = None

    if request.method == "POST":
        email = request.form.get("email", "").strip()
        user_type = request.form.get("user_type", "student").strip().lower()
        if user_type not in ("student", "admin", "swb"):
            user_type = "student"

        if not is_valid_email(email):
            error = "Please enter a valid registered email address."
        else:
            conn = db()
            if user_type == "student":
                user = conn.execute("SELECT id, name, email FROM students WHERE lower(email)=lower(?)", (email,)).fetchone()
            else:
                user = conn.execute(
                    "SELECT id, name, email, COALESCE(status,'active') AS status FROM admins WHERE lower(email)=lower(?) AND lower(role)=?",
                    (email, user_type),
                ).fetchone()

            # Always show a neutral confirmation to avoid account enumeration.
            message = "If an account matches that email and role, a password reset link has been generated (valid for 15 minutes)."

            if user:
                raw_token = secrets.token_urlsafe(32)
                token_h = hash_reset_token(raw_token)
                now_utc = datetime.now(timezone.utc)
                expires_at = (now_utc + timedelta(minutes=RESET_TOKEN_EXPIRY_MINUTES)).strftime("%Y-%m-%d %H:%M:%S UTC")
                created_at = now_utc.strftime("%Y-%m-%d %H:%M:%S UTC")

                # Invalidate previous unused tokens for this user.
                conn.execute(
                    "UPDATE password_reset_tokens SET used=1 WHERE user_type=? AND user_id=? AND used=0",
                    (user_type, user["id"]),
                )
                conn.execute(
                    """INSERT INTO password_reset_tokens (user_type, user_id, email, token_hash, expires_at, used, created_at)
                       VALUES (?, ?, ?, ?, ?, 0, ?)""",
                    (user_type, user["id"], user["email"], token_h, expires_at, created_at),
                )
                conn.commit()
                reset_url = url_for("reset_password", token=raw_token, _external=True)
                email_sent = send_password_reset_email(user["email"], reset_url, user["name"] or "User")
                log_audit_event("password_reset_requested", f"Reset requested (email_sent={email_sent})", user_type, user["id"], user["email"])
                if not email_sent and os.environ.get("FLASK_ENV") != "production":
                    dev_reset_link = reset_url
            conn.close()

    return render_template_string("""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Forgot Password — SMVITM Scholarship Portal</title>
<link rel="icon" type="image/jpeg" href="{{ logo_url }}">
{{ style|safe }}
</head>
<body>
<div class="navbar">
  <div class="navbar-brand">
    <h2><span class="brand-logo-badge"><img src="{{ logo_url }}" alt="SMVITM Logo"></span> SMVITM</h2>
    <span class="navbar-brand-sub">Scholarship Management System</span>
  </div>
  <div class="navbar-right">
    <a href="/">Back to Login</a>
  </div>
</div>
<div class="container" style="max-width:540px;margin-top:42px;">
  <div class="card">
    <h1>Forgot Password</h1>
    <p style="color:var(--text-secondary);">Enter your registered email address and account role to receive a secure one-time password reset link.</p>
    {% if error %}<div class="error">{{ error }}</div>{% endif %}
    {% if message %}<div class="alert">{{ message }}</div>{% endif %}
    {% if dev_reset_link %}
    <div style="margin:14px 0;padding:14px;border-radius:10px;background:#fef9c3;border:1px solid #facc15;font-size:0.86rem;word-break:break-all;">
      <strong>Local Setup Notice:</strong> SMTP email is not configured on this server. Use this one-time reset link directly:<br>
      <a href="{{ dev_reset_link }}" style="color:#1d4ed8;font-weight:700;">{{ dev_reset_link }}</a>
    </div>
    {% endif %}
    <form method="POST">{{ csrf_input() }}
      <label for="fpRole">Account Role</label>
      <select id="fpRole" name="user_type">
        <option value="student">Student</option>
        <option value="admin">Administrator</option>
        <option value="swb">Student Welfare Board (SWB)</option>
      </select>
      <label for="fpEmail">Registered Email Address</label>
      <input id="fpEmail" type="email" name="email" placeholder="you@sode-edu.in" required>
      <button type="submit" class="button button-blue" style="width:100%;">Send Password Reset Link</button>
    </form>
    <p style="text-align:center;margin-top:16px;font-size:0.88rem;">
      Remembered your password? <a href="/" class="forgot-link">Sign in here</a>
    </p>
  </div>
</div>
</body>
</html>""", style=STYLE, error=error, message=message, dev_reset_link=dev_reset_link)


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    token_h = hash_reset_token(token)
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    conn = db()
    record = conn.execute(
        "SELECT * FROM password_reset_tokens WHERE token_hash=? AND used=0",
        (token_h,),
    ).fetchone()

    invalid_reason = None
    if not record:
        invalid_reason = "This password reset link is invalid or has already been used."
    elif record["expires_at"] < now_str:
        invalid_reason = "This password reset link has expired. Please request a new one."

    error = None
    if not invalid_reason and request.method == "POST":
        new_pw = request.form.get("new_password", "")
        confirm_pw = request.form.get("confirm_password", "")
        ok, pw_err = validate_password_strength(new_pw)
        if not ok:
            error = pw_err
        elif new_pw != confirm_pw:
            error = "New password and confirmation do not match."
        else:
            table = "students" if record["user_type"] == "student" else "admins"
            conn.execute(
                f"UPDATE {table} SET password=?, must_change_password=0 WHERE id=?",
                (hash_password(new_pw), record["user_id"]),
            )
            conn.execute("UPDATE password_reset_tokens SET used=1 WHERE id=?", (record["id"],))
            conn.commit()
            conn.close()
            log_audit_event("password_reset_completed", "Password updated via reset token", record["user_type"], record["user_id"], record["email"])
            return redirect("/?message=Password reset successful. Please sign in with your new password.")

    conn.close()
    return render_template_string("""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Reset Password — SMVITM Scholarship Portal</title>
<link rel="icon" type="image/jpeg" href="{{ logo_url }}">
{{ style|safe }}
</head>
<body>
<div class="navbar">
  <div class="navbar-brand">
    <h2><span class="brand-logo-badge"><img src="{{ logo_url }}" alt="SMVITM Logo"></span> SMVITM</h2>
    <span class="navbar-brand-sub">Scholarship Management System</span>
  </div>
  <div class="navbar-right">
    <a href="/">Back to Login</a>
  </div>
</div>
<div class="container" style="max-width:540px;margin-top:42px;">
  <div class="card">
    <h1>Set New Password</h1>
    {% if invalid_reason %}
      <div class="error">{{ invalid_reason }}</div>
      <a href="/forgot-password" class="button button-blue">Request New Reset Link</a>
    {% else %}
      <p style="color:var(--text-secondary);">Create a strong password (minimum {{ min_len }} characters, including at least one letter and one number).</p>
      {% if error %}<div class="error">{{ error }}</div>{% endif %}
      <form method="POST">{{ csrf_input() }}
        <label>New Password</label>
        <input type="password" name="new_password" minlength="{{ min_len }}" required>
        <label>Confirm New Password</label>
        <input type="password" name="confirm_password" minlength="{{ min_len }}" required>
        <button type="submit" class="button button-green" style="width:100%;">Reset Password</button>
      </form>
    {% endif %}
  </div>
</div>
</body>
</html>""", style=STYLE, invalid_reason=invalid_reason, error=error, min_len=MIN_PASSWORD_LENGTH)


# =========================================================
# ADMIN REGISTRATION (SIMILAR TO STUDENT SIGNUP)
# =========================================================

@app.route("/register/admin", methods=["GET", "POST"])
def register_admin():
    error = None
    message = None

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()
        designation = request.form.get("designation", "").strip()
        staff_id = request.form.get("staff_id", "").strip()
        invite_code = request.form.get("invite_code", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        ok, pw_err = validate_password_strength(password)
        if not name or not email or not designation or not phone:
            error = "Full name, email, contact number, and designation are required."
        elif not is_valid_email(email):
            error = "Please enter a valid email address."
        elif not ok:
            error = pw_err
        elif password != confirm_password:
            error = "Passwords do not match."
        else:
            conn = db()
            existing = conn.execute("SELECT id FROM admins WHERE lower(email)=lower(?)", (email,)).fetchone()
            if existing:
                conn.close()
                error = "An admin or SWB account with this email already exists."
            else:
                active_admin_count = conn.execute(
                    "SELECT COUNT(*) FROM admins WHERE lower(role)='admin' AND COALESCE(status,'active')='active'"
                ).fetchone()[0]
                valid_code = get_or_create_admin_invite_code(conn)
                if active_admin_count == 0 or (invite_code and hmac.compare_digest(invite_code, valid_code)):
                    acct_status = "active"
                elif invite_code:
                    conn.close()
                    error = "Invalid Admin Invite Code. Leave it blank to submit a request for existing admin approval."
                    return render_template_string(ADMIN_REGISTER_PAGE, style=STYLE, error=error, message=None, min_len=MIN_PASSWORD_LENGTH)
                else:
                    acct_status = "pending"

                now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                conn.execute(
                    """INSERT INTO admins (name, email, password, role, phone, designation, staff_id, status, must_change_password, created_at)
                       VALUES (?, ?, ?, 'admin', ?, ?, ?, ?, 0, ?)""",
                    (name, email, hash_password(password), phone, designation, staff_id, acct_status, now_iso),
                )
                conn.commit()
                conn.close()
                log_audit_event("admin_signup", f"Admin registered (status={acct_status})", "admin", None, email)
                if acct_status == "active":
                    return redirect("/?message=Admin account created successfully. Please sign in.")
                return redirect("/?message=Admin registration submitted. An active administrator will approve your account before sign-in.")

    return render_template_string(ADMIN_REGISTER_PAGE, style=STYLE, error=error, message=message, min_len=MIN_PASSWORD_LENGTH)


ADMIN_REGISTER_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Admin Registration — SMVITM Scholarship Portal</title>
<link rel="icon" type="image/jpeg" href="{{ logo_url }}">
{{ style|safe }}
</head>
<body>
<div class="navbar">
  <div class="navbar-brand">
    <h2><span class="brand-logo-badge"><img src="{{ logo_url }}" alt="SMVITM Logo"></span> SMVITM</h2>
    <span class="navbar-brand-sub">Administrator Registration</span>
  </div>
  <div class="navbar-right">
    <a href="/">Back to Login</a>
  </div>
</div>
<div class="container" style="max-width:680px;margin-top:32px;">
  <div class="card">
    <h1>Admin Account Registration</h1>
    <p style="color:var(--text-secondary);">
      Register for a Scholarship Administrator account. Enter the college <strong>Admin Invite Code</strong> for immediate activation, or leave it blank to submit your request for approval by an active administrator.
    </p>
    {% if error %}<div class="error">{{ error }}</div>{% endif %}
    {% if message %}<div class="alert">{{ message }}</div>{% endif %}
    <form method="POST">{{ csrf_input() }}
      <div class="form-grid">
        <div>
          <label>Full Name *</label>
          <input type="text" name="name" placeholder="Dr. / Prof. / Mr. / Ms. Full Name" required>
        </div>
        <div>
          <label>Official Email Address *</label>
          <input type="email" name="email" placeholder="name@sode-edu.in" required>
        </div>
        <div>
          <label>Contact Number *</label>
          <input type="tel" name="phone" placeholder="10-digit mobile number" required>
        </div>
        <div>
          <label>Staff / Employee ID</label>
          <input type="text" name="staff_id" placeholder="e.g. SMVITM-ADM-01">
        </div>
        <div>
          <label>Designation / Department *</label>
          <input type="text" name="designation" placeholder="e.g. Scholarship Coordinator, Office" required>
        </div>
        <div>
          <label>Admin Invite Code <span style="font-weight:400;color:var(--text-secondary);">(Optional)</span></label>
          <input type="text" name="invite_code" placeholder="SMVITM-XXXXXXXX">
        </div>
        <div>
          <label>Password * (min {{ min_len }} chars, letter + number)</label>
          <input type="password" name="password" minlength="{{ min_len }}" required>
        </div>
        <div>
          <label>Confirm Password *</label>
          <input type="password" name="confirm_password" minlength="{{ min_len }}" required>
        </div>
      </div>
      <div style="display:flex;gap:10px;margin-top:16px;flex-wrap:wrap;">
        <button type="submit" class="button button-blue">Register Admin Account</button>
        <a href="/" class="button button-gray">Cancel</a>
      </div>
    </form>
  </div>
</div>
</body>
</html>"""


# =========================================================
# STUDENT DASHBOARD
# =========================================================

@app.route("/student")
def student_dashboard():

    if "student_id" not in session:
        return redirect("/")

    connection = db()

    student = connection.execute("""
        SELECT * FROM students
        WHERE id=?
    """, (session["student_id"],)).fetchone()

    scholarships = connection.execute("""
        SELECT * FROM scholarships
        ORDER BY id DESC
    """).fetchall()

    applications = connection.execute("""
        SELECT
            applications.*,
            scholarships.name
        FROM applications
        JOIN scholarships
        ON applications.scholarship_id = scholarships.id
        WHERE applications.student_id=?
        ORDER BY applications.id DESC
    """, (session["student_id"],)).fetchall()

    connection.close()

    eligible = []

    for scholarship in scholarships:

        categories = [
            x.strip().upper()
            for x in scholarship["categories"].split(",")
        ]

        category_ok = (
            student["category"].upper() in categories
        )

        percentage_ok = (
            student["percentage"] >=
            scholarship["min_percentage"]
        )

        income_ok = (
            student["income"] <=
            scholarship["max_income"]
        )

        if category_ok and percentage_ok and income_ok:
            eligible.append(scholarship)

    html = """

<!DOCTYPE html>

<html>

<head>

<title>Student Dashboard</title>

{{ style|safe }}

</head>

<body>

<div class="navbar">

<div class="navbar-brand">
  <h2>
    <span class="brand-logo-badge"><img src="{{ logo_url }}" alt="SMVITM Logo"></span>
    SMVITM
  </h2>
  <span class="navbar-brand-sub">Student Scholarship Portal</span>
</div>

<div class="navbar-right">
  <span class="navbar-user-pill">
    <span class="navbar-avatar">{{ (student.name or 'S')[0]|upper }}</span>
    {{ student.name }}
  </span>
  <a href="/logout">Logout</a>
</div>

</div>

<div class="app-shell">
<aside class="sidebar">
  <div class="sidebar-menu">
    <div class="sidebar-label">Student Menu</div>
    <a href="/student" class="sidebar-link active">🏠 Dashboard</a>
    <a href="#profile-section" class="sidebar-link">👤 My Profile</a>
    <a href="#eligible-section" class="sidebar-link">🎓 Scholarships</a>
    <a href="/documents" class="sidebar-link">📄 Documents</a>
    <a href="#applications-section" class="sidebar-link">📋 Track Application</a>
    <a href="/change-password" class="sidebar-link">🔒 Change Password</a>
  </div>
  <div class="sidebar-footer">
    <a href="/logout" class="sidebar-link">🚪 Logout</a>
  </div>
</aside>

<main class="main-content">
<div class="container">

<div class="welcome-banner">
  <div>
    <h1>Hello, {{ student.name }}!</h1>
    <p>Here's your scholarship overview, academic profile, and application status.</p>
  </div>
  <a href="/documents" class="button button-blue">Manage Documents &rarr;</a>
</div>

<div class="card" id="profile-section"><h3>Academic Details</h3>
<p>Marks obtained: {{ student.marks_obtained if student.marks_obtained is not none else "Not entered" }} / {{ student.max_marks if student.max_marks is not none else "Not entered" }}</p>
<p>Average marks per subject: {{ student.average_marks if student.average_marks is not none else "Not entered" }}</p>
<p>Overall percentage: {{ student.overall_percentage if student.overall_percentage is not none else student.percentage }}%</p>
<p>Phone: {{ student.phone or "Please update your details" }}</p></div>

{% if message %}

<div class="alert">
{{ message }}
</div>

{% endif %}


<div class="card">

<h2>Student Profile</h2>

<hr>

<div class="form-grid">

<div>

<p><b>Name:</b> {{ student.name }}</p>

<p><b>USN:</b> {{ student.usn }}</p>

<p><b>Course:</b> {{ student.course }}</p>

</div>

<div>

<p><b>Category:</b> {{ student.category }}</p>

<p><b>Percentage:</b> {{ student.percentage }}%</p>

<p>
<b>Family Income:</b>
₹{{ "{:,.0f}".format(student.income) }}
</p>

</div>

</div>

</div>

<div class="card">

<h3>📄 Supporting Documents</h3>

<p>
Upload your caste certificate, income certificate,
marks card and student ID for verification.
</p>

<a
href="/documents"
class="button"
>
MANAGE DOCUMENTS
</a>

</div>
<h2 id="eligible-section" class="section-title">
🎯 Scholarships You Are Eligible For
</h2>


<div class="scholarships">

{% for scholarship in eligible %}

<div class="scholarship">

<h3>{{ scholarship.name }}</h3>

<p>{{ scholarship.description }}</p>

<hr>

<p>
<b>Category:</b>
{{ scholarship.categories }}
</p>

<p>
<b>Minimum Percentage:</b>
{{ scholarship.min_percentage }}%
</p>

<p>
<b>Maximum Income:</b>
₹{{ "{:,.0f}".format(scholarship.max_income) }}
</p>

<p>
<b>Scholarship Amount:</b>
₹{{ "{:,.0f}".format(scholarship.amount) }}
</p>

<a
class="button button-green"
href="/apply/{{ scholarship.id }}"
>
APPLY NOW
</a>

</div>

{% else %}

<div class="card">

<h3>No eligible scholarships found.</h3>

</div>

{% endfor %}

</div>


<h2 id="applications-section" class="section-title">
📋 My Applications
</h2>


<div class="card">

<table>

<tr>

<th>Scholarship</th>

<th>Status</th>

<th>Remarks</th>

</tr>

{% for application in applications %}

<tr>

<td>{{ application.name }}</td>

<td>

{% if application.status == "Approved" %}

<span class="badge approved">
Approved
</span>

{% elif application.status == "Rejected" %}

<span class="badge rejected">
Rejected
</span>

{% else %}

<span class="badge pending">
Pending
</span>

{% endif %}

</td>

<td>
{{ application.remarks or "-" }}
</td>

</tr>

{% else %}

<tr>

<td colspan="3">
No applications yet.
</td>

</tr>

{% endfor %}

</table>

</div>

</div>

</main>
</div>

</body>

</html>

"""

    return render_template_string(
        html,
        style=STYLE,
        student=student,
        eligible=eligible,
        applications=applications,
        message=request.args.get("message")
    )

@app.route("/documents", methods=["GET", "POST"])
def documents():

    if "student_id" not in session:
        return redirect("/")

    message = None
    error = None

    if request.method == "POST":

        document_type = request.form["document_type"]
        file = request.files.get("document")

        if not file or file.filename == "":
            error = "Please select a document."

        else:

            allowed_extensions = {
                "pdf",
                "jpg",
                "jpeg",
                "png"
            }

            extension = file.filename.rsplit(".", 1)[-1].lower()

            if extension not in allowed_extensions:

                error = "Only PDF, JPG, JPEG and PNG files are allowed."

            else:

                filename = secure_filename(file.filename)

                filename = (
                    str(session["student_id"])
                    + "_"
                    + document_type.replace(" ", "_")
                    + "_"
                    + filename
                )

                upload_path = os.path.join(
                    UPLOAD_DIR,
                    filename
                )

                file.save(upload_path)

                connection = db()

                connection.execute("""
                    INSERT INTO documents
                    (
                        student_id,
                        document_type,
                        filename
                    )
                    VALUES (?, ?, ?)
                """, (
                    session["student_id"],
                    document_type,
                    filename
                ))

                connection.commit()
                connection.close()

                message = "Document uploaded successfully."

    connection = db()

    documents_list = connection.execute("""
        SELECT *
        FROM documents
        WHERE student_id=?
        ORDER BY id DESC
    """, (
        session["student_id"],
    )).fetchall()

    connection.close()

    html = """
<!DOCTYPE html>
<html>
<head>

<title>Student Documents</title>

{{ style|safe }}

</head>

<body>

<div class="navbar">

<h2>📄 Student Documents</h2>

<a href="/student">
Back to Dashboard
</a>

</div>

<div class="container">

<div class="card">

<h2>Upload Supporting Documents</h2>

<p style="color:#666;">
Upload documents required for scholarship verification.
</p>

{% if message %}
<div class="alert">
{{ message }}
</div>
{% endif %}

{% if error %}
<div class="error">
{{ error }}
</div>
{% endif %}

<form method="POST" enctype="multipart/form-data">{{ csrf_input() }}

<label>Document Type</label>

<select name="document_type" required>

<option value="">
Select Document
</option>

<option value="Caste Certificate">
Caste Certificate
</option>

<option value="Income Certificate">
Income Certificate
</option>

<option value="Marks Card">
Marks Card (PU / Previous Markscard / Result Sheet)
</option>

<option value="Student ID">
Student ID
</option>

</select>

<label>Select File</label>

<input
type="file"
name="document"
accept=".pdf,.jpg,.jpeg,.png"
required
>

<button
type="submit"
class="button-green"
>
UPLOAD DOCUMENT
</button>

</form>

</div>

<div class="card">

<h2>📋 My Uploaded Documents</h2>

<table>

<tr>

<th>Document Type</th>

<th>File Name</th>

<th>Verification Status</th>

<th>Admin Remarks</th>

<th>Action</th>

</tr>

{% for document in documents_list %}

<tr>

<td>
{{ document.document_type }}
</td>

<td>
{{ document.filename }}
</td>

<td>{{ document.status or 'Pending' }}</td>

<td>{{ document.remarks or '-' }}</td>

<td>

<a
class="button"
href="/download_document/{{ document.filename }}"
target="_blank"
>
VIEW
</a>

</td>

</tr>

{% else %}

<tr>

<td colspan="5">
No documents uploaded yet.
</td>

</tr>

{% endfor %}

</table>

</div>

</div>

</body>
</html>
"""

    return render_template_string(
        html,
        style=STYLE,
        documents_list=documents_list,
        message=message,
        error=error
    )
@app.route("/download_document/<filename>")
def download_document(filename):

    if "student_id" not in session and "admin_id" not in session:
        return redirect("/")

    # Students may download only their own documents; admins may review all.
    if "student_id" in session and "admin_id" not in session:
        connection = db()
        owned = connection.execute(
            "SELECT id FROM documents WHERE filename=? AND student_id=?",
            (filename, session["student_id"])
        ).fetchone()
        connection.close()
        if not owned:
            return "You are not allowed to access this document.", 403

    return send_from_directory(UPLOAD_DIR, filename, as_attachment=False)


@app.route("/admin/documents")
def admin_documents():
    if session.get("admin_role") == "swb":
        return redirect("/students")
    if "admin_id" not in session:
        return redirect("/")

    connection = db()
    documents_list = connection.execute("""
        SELECT documents.id, documents.student_id, documents.document_type,
               documents.filename, documents.status, documents.remarks,
               students.name AS student_name, students.email AS student_email,
               students.usn AS student_usn
        FROM documents
        JOIN students ON students.id = documents.student_id
        ORDER BY CASE WHEN COALESCE(documents.status, 'Pending')='Pending' THEN 0 ELSE 1 END,
                 documents.id DESC
    """).fetchall()
    connection.close()

    html = '''<!DOCTYPE html><html><head><title>Document Verification</title>{{ style|safe }}</head>
    <body><div class="navbar"><h2>📄 Document Verification</h2><a href="/admin">Back to Admin Dashboard</a></div>
    <div class="container"><h1>Student Supporting Documents</h1>
    <p>Open each document to review it before changing its status. Use a reason when rejecting.</p>
    {% if message %}<div class="alert">{{ message }}</div>{% endif %}
    <div class="card"><table><tr><th>Student</th><th>Email / USN</th><th>Document</th><th>File</th><th>Status</th><th>Remarks</th><th>Review Action</th></tr>
    {% for d in documents_list %}<tr><td>{{ d.student_name }}</td><td>{{ d.student_email }}<br>{{ d.student_usn }}</td>
    <td>{{ d.document_type }}</td><td><a class="button" href="/download_document/{{ d.filename }}" target="_blank">View File</a><br>{{ d.filename }}</td>
    <td>{{ d.status or 'Pending' }}</td><td>{{ d.remarks or '-' }}</td><td>
    <form method="POST" action="/admin/document/{{ d.id }}/verify" style="margin-bottom:8px">{{ csrf_input() }}<button class="button-green" type="submit">Mark Verified</button></form>
    <form method="POST" action="/admin/document/{{ d.id }}/reject">{{ csrf_input() }}<input name="remarks" type="text" placeholder="Reason for rejection (optional)"><button type="submit" class="button">Reject Document</button></form>
    </td></tr>{% else %}<tr><td colspan="7">No student documents have been uploaded yet.</td></tr>{% endfor %}
    </table></div></div></body></html>'''
    return render_template_string(html, style=STYLE, documents_list=documents_list,
                                  message=request.args.get("message"))


@app.route("/admin/document/<int:document_id>/verify", methods=["POST"])
def verify_document(document_id):
    if session.get("admin_role") == "swb":
        return redirect("/students")
    if "admin_id" not in session:
        return redirect("/")
    connection = db()
    document = connection.execute("SELECT id FROM documents WHERE id=?", (document_id,)).fetchone()
    if not document:
        connection.close()
        return redirect("/admin/documents?message=Document+not+found")
    connection.execute("UPDATE documents SET status='Verified', remarks='' WHERE id=?", (document_id,))
    connection.commit()
    connection.close()
    return redirect("/admin/documents?message=Document+marked+Verified")


@app.route("/admin/document/<int:document_id>/reject", methods=["POST"])
def reject_document(document_id):
    if session.get("admin_role") == "swb":
        return redirect("/students")
    if "admin_id" not in session:
        return redirect("/")
    remarks = request.form.get("remarks", "").strip()
    connection = db()
    document = connection.execute("SELECT id FROM documents WHERE id=?", (document_id,)).fetchone()
    if not document:
        connection.close()
        return redirect("/admin/documents?message=Document+not+found")
    connection.execute("UPDATE documents SET status='Rejected', remarks=? WHERE id=?", (remarks[:500], document_id))
    connection.commit()
    connection.close()
    return redirect("/admin/documents?message=Document+marked+Rejected")
# =========================================================
# APPLY
# =========================================================

@app.route("/apply/<int:scholarship_id>")
def apply(scholarship_id):

    if "student_id" not in session:
        return redirect("/")

    connection = db()

    student = connection.execute("""
        SELECT * FROM students
        WHERE id=?
    """, (session["student_id"],)).fetchone()

    scholarship = connection.execute("""
        SELECT * FROM scholarships
        WHERE id=?
    """, (scholarship_id,)).fetchone()

    if not scholarship:

        connection.close()

        return redirect(
            "/student?message=Scholarship not found."
        )

    categories = [
        x.strip().upper()
        for x in scholarship["categories"].split(",")
    ]

    eligible = (
        student["category"].upper() in categories
        and student["percentage"] >= scholarship["min_percentage"]
        and student["income"] <= scholarship["max_income"]
    )

    if not eligible:

        connection.close()

        return redirect(
            "/student?message=You are not eligible for this scholarship."
        )

    existing = connection.execute("""
        SELECT * FROM applications
        WHERE student_id=?
        AND scholarship_id=?
    """, (
        session["student_id"],
        scholarship_id
    )).fetchone()

    if existing:

        connection.close()

        return redirect(
            "/student?message=You have already applied for this scholarship."
        )

    connection.execute("""
        INSERT INTO applications
        (
            student_id,
            scholarship_id,
            status,
            remarks
        )
        VALUES (?, ?, ?, ?)
    """, (
        session["student_id"],
        scholarship_id,
        "Pending",
        "Application submitted successfully."
    ))

    connection.commit()
    connection.close()

    return redirect(
        "/student?message=Application submitted successfully!"
    )


# =========================================================
# ADMIN DASHBOARD
# =========================================================

@app.route("/admin")
def admin_dashboard():

    if "admin_id" not in session:
        return redirect("/")

    connection = db()

    students = connection.execute("""
        SELECT COUNT(*) AS count
        FROM students
    """).fetchone()["count"]

    applications_count = connection.execute("""
        SELECT COUNT(*) AS count
        FROM applications
    """).fetchone()["count"]

    pending = connection.execute("""
        SELECT COUNT(*) AS count
        FROM applications
        WHERE status='Pending'
    """).fetchone()["count"]

    approved = connection.execute("""
        SELECT COUNT(*) AS count
        FROM applications
        WHERE status='Approved'
    """).fetchone()["count"]

    scholarships_count = connection.execute("""
        SELECT COUNT(*) AS count
        FROM scholarships
    """).fetchone()["count"]

    applications = connection.execute("""
        SELECT
            applications.id,
            applications.status,
            applications.remarks,
            students.name AS student_name,
            students.usn,
            students.category,
            students.percentage,
            students.income,
            scholarships.name AS scholarship_name
        FROM applications
        JOIN students
        ON applications.student_id = students.id
        JOIN scholarships
        ON applications.scholarship_id = scholarships.id
        ORDER BY applications.id DESC
    """).fetchall()

    scholarships = connection.execute("""
        SELECT * FROM scholarships
        ORDER BY id DESC
    """).fetchall()

    swb_members = connection.execute(
        "SELECT id, name, email FROM admins WHERE lower(role)='swb'"
    ).fetchall()
    required_swb_ratings = min(students, 10)
    swb_member_counts = {
        row["member_id"]: row["cnt"]
        for row in connection.execute("""
            SELECT r.member_id, COUNT(DISTINCT r.student_id) AS cnt
            FROM swb_ratings r
            JOIN admins a ON a.id = r.member_id
            WHERE lower(a.role)='swb' AND r.rating BETWEEN 1 AND 10
            GROUP BY r.member_id
        """).fetchall()
    }
    swb_completed_ratings = sum(
        1 for m in swb_members
        if required_swb_ratings > 0 and swb_member_counts.get(m["id"], 0) >= required_swb_ratings
    )
    swb_all_ratings_done = len(swb_members) > 0 and required_swb_ratings > 0 and swb_completed_ratings == len(swb_members)
    swb_rating_leaderboard = connection.execute("""
        SELECT s.id, s.name, s.usn,
               COALESCE(SUM(r.rating), 0) AS total_rating,
               ROUND(AVG(r.rating), 2) AS avg_rating,
               COUNT(DISTINCT r.id) AS rating_count
        FROM students s
        JOIN swb_ratings r ON r.student_id = s.id
        JOIN admins a ON a.id = r.member_id
        WHERE lower(a.role)='swb' AND r.rating BETWEEN 1 AND 10
        GROUP BY s.id
        ORDER BY total_rating DESC, avg_rating DESC, rating_count DESC, s.name COLLATE NOCASE ASC
    """).fetchall()
    swb_final_vote_leaderboard = connection.execute("""
        SELECT s.id, s.name, s.usn,
               COUNT(DISTINCT v.id) AS final_votes
        FROM students s
        JOIN swb_final_votes v ON v.student_id = s.id
        JOIN admins a ON a.id = v.member_id
        WHERE lower(a.role)='swb'
        GROUP BY s.id
        ORDER BY final_votes DESC, s.name COLLATE NOCASE ASC
    """).fetchall()

    connection.close()

    html = """

<!DOCTYPE html>

<html>

<head>

<title>Administrator Dashboard</title>

{{ style|safe }}

</head>

<body>

<div class="navbar">

<div class="navbar-brand">
  <h2>
    <span class="brand-logo-badge"><img src="{{ logo_url }}" alt="SMVITM Logo"></span>
    SMVITM
  </h2>
  <span class="navbar-brand-sub">{{ "Student Welfare Board Portal" if session.get("admin_role") == "swb" else "Scholarship Administration" }}</span>
</div>

<div class="navbar-right">
  <span class="navbar-user-pill">
    <span class="navbar-avatar">{{ (session.admin_name or 'A')[0]|upper }}</span>
    {{ session.admin_name }}
  </span>
  <a href="/logout">Logout</a>
</div>

</div>

<div class="app-shell">
<aside class="sidebar {{ 'sidebar-swb' if session.get('admin_role') == 'swb' else '' }}">
  <div class="sidebar-menu">
    <div class="sidebar-label">{{ "SWB Committee" if session.get("admin_role") == "swb" else "Administration" }}</div>
    <a href="/admin" class="sidebar-link active">🏠 Dashboard</a>
    <a href="/students" class="sidebar-link">👩‍🎓 Students</a>
    {% if session.get("admin_role") == "swb" %}
      <a href="/swb/final-vote" class="sidebar-link">🗳️ Final Committee Vote</a>
    {% else %}
      <a href="/admin/documents" class="sidebar-link">📄 Document Verification</a>
      <a href="/admin/swb-ratings" class="sidebar-link">🏆 SWB Ratings &amp; Votes</a>
      <a href="/admin/swb-members" class="sidebar-link">👥 SWB Members</a>
      <a href="/admin/manage-admins" class="sidebar-link">🛡️ Admin Accounts</a>
      <a href="/admin/audit-logs" class="sidebar-link">📜 Audit Logs</a>
    {% endif %}
    <a href="/change-password" class="sidebar-link">🔒 Change Password</a>
  </div>
  <div class="sidebar-footer">
    <a href="/logout" class="sidebar-link">🚪 Logout</a>
  </div>
</aside>

<main class="main-content">
<div class="container">

<div class="welcome-banner {{ 'swb-banner' if session.get('admin_role') == 'swb' else '' }}">
  <div>
    <h1>{{ "Student Welfare Board Portal" if session.get("admin_role") == "swb" else "Admin Dashboard" }}</h1>
    <p>{{ "Review, rate, and sanction student scholarship applications" if session.get("admin_role") == "swb" else "Overview of scholarship activities, students, and verifications" }}</p>
  </div>
  <a href="/students" class="button button-blue">Open Student Records &rarr;</a>
</div>


{% if message %}

<div class="alert">
{{ message }}
</div>

{% endif %}


<div class="stats">

<div class="stat">

<h3>Students</h3>

<h1>{{ students }}</h1>

</div>

<div class="stat">

<h3>Applications</h3>

<h1>{{ applications_count }}</h1>

</div>

<div class="stat">

<h3>Pending</h3>

<h1>{{ pending }}</h1>

</div>

<div class="stat">

<h3>Scholarships</h3>

<h1>{{ scholarships_count }}</h1>

</div>

</div>


<div class="card" style="margin-top:20px;">
<h2>👩‍🎓 Student Records</h2>
<p>View all registered and Excel-imported student records.</p>
{% if session.get("admin_role") == "swb" %}
<a class="button button-blue" href="/students">Open Student Review &amp; Voting</a>
<p>Rate every student individually, then submit one final selection for the scholarship shortlist.</p>
<a class="button button-green" href="/swb/final-vote">Submit Final Committee Vote</a>
{% else %}
<a class="button button-blue" href="/students">View All Students</a>
<a class="button button-gray" href="/admin/swb-ratings">View SWB Ratings &amp; Votes</a>
{% endif %}
</div>

{% if session.get("admin_role") != "swb" %}
<div class="card" style="margin-top:20px;">
<h2>🏆 SWB Ratings &amp; Final Vote Standings</h2>
<p><b>SWB Rating Completion:</b> {{ swb_completed_ratings }} / {{ swb_members|length }} members completed ({{ required_swb_ratings }} ratings each)</p>
{% if swb_all_ratings_done and swb_rating_leaderboard %}
  <p style="color:#1e8449;"><b>All SWB members have finished rating!</b> Top-rated students in order:</p>
  <table>
    <tr><th>Rank</th><th>Student</th><th>USN</th><th>Total Rating</th><th>Average (/10)</th></tr>
    {% for r in swb_rating_leaderboard %}
    <tr><td><b>#{{ loop.index }}</b></td><td>{{ r.name or '—' }}</td><td>{{ r.usn or '—' }}</td><td><b>{{ r.total_rating }}</b></td><td>{{ r.avg_rating }}</td></tr>
    {% endfor %}
  </table>
{% else %}
  <p style="color:#b9770e;">Waiting for all {{ swb_members|length }} SWB members to complete ratings before finalizing the rating order.</p>
{% endif %}
{% if swb_final_vote_leaderboard %}
  <h3 style="margin-top:16px;">Final Committee Vote Standings (Highest Voted First)</h3>
  <table>
    <tr><th>Rank</th><th>Student</th><th>USN</th><th>Final Votes</th></tr>
    {% for v in swb_final_vote_leaderboard %}
    <tr><td><b>#{{ loop.index }}</b></td><td>{{ v.name or '—' }}</td><td>{{ v.usn or '—' }}</td><td><b>{{ v.final_votes }}</b> / {{ swb_members|length }}</td></tr>
    {% endfor %}
  </table>
{% endif %}
<p style="margin-top:12px;"><a class="button button-blue" href="/admin/swb-ratings">Open Full SWB Report</a></p>
</div>
{% endif %}

<div class="card" style="margin-top:20px;">
<h2>📄 Document Verification</h2>
<p>Review student certificates and supporting documents, then mark them Verified or Rejected.</p>
{% if session.get("admin_role") != "swb" %}<a class="button button-blue" href="/admin/documents">Review Student Documents</a>{% endif %}
</div>

<!-- =====================================================
IMPORT STUDENTS FROM EXCEL
===================================================== -->

{% if session.get("admin_role") != "swb" %}<p><a class="button" href="/admin/swb-members">Manage SWB Member Accounts</a></p><h2 class="section-title">📥 Import Students from Excel (all data fields optional)</h2>

<div class="card">
<p>Upload an .xlsx file with these column headings: <strong>Name, Email, USN, Course, Year, Category, Percentage, Income</strong>.</p>
<form method="POST" action="/import_students" enctype="multipart/form-data">{{ csrf_input() }}
<label>Excel file (.xlsx)</label>
<input type="file" name="student_file" accept=".xlsx">
<button class="button" type="submit">Preview Student Import</button>
</form>
</div>

<!-- =====================================================
IMPORT SCHOLARSHIPS FROM EXCEL
===================================================== -->

<h2 class="section-title">📥 Import Scholarships from Excel (all data fields optional)</h2>
<div class="card">
<p>Upload an .xlsx file with these column headings: <strong>Name, Description, Categories, Minimum Percentage, Maximum Income, Amount</strong>. The file will be previewed before anything is added.</p>
<form method="POST" action="/import_scholarships" enctype="multipart/form-data">{{ csrf_input() }}
<label>Scholarship Excel file (.xlsx)</label>
<input type="file" name="scholarship_file" accept=".xlsx">
<button class="button" type="submit">Preview Scholarship Import</button>
</form>
</div>

<!-- =====================================================
COMBINED STUDENT + SCHOLARSHIP EXCEL IMPORT
===================================================== -->
<h2 class="section-title">📚 Import Students and Scholarships from One Excel Workbook</h2>
<div class="card">
<p>Upload one .xlsx workbook with two sheets named <strong>Students</strong> and <strong>Scholarships</strong>. A preview is shown before import. Student and scholarship data columns/cells are optional; duplicate emails/USNs and scholarship names are skipped.</p>
<form method="POST" action="/import_combined_excel" enctype="multipart/form-data">{{ csrf_input() }}
<label>Combined Excel workbook (.xlsx)</label>
<input type="file" name="combined_file" accept=".xlsx">
<button class="button" type="submit">Preview Combined Import</button>
</form>
</div>

<!-- =====================================================
ADD SCHOLARSHIP
===================================================== -->

<h2 class="section-title">
➕ Add New Scholarship
</h2>

<div class="card">

<form method="POST" action="/add_scholarship">{{ csrf_input() }}

<div class="form-grid">

<div>

<label>
Scholarship Name
</label>

<input
type="text"
name="name"
placeholder="Example: Minority Scholarship"
>

<label>
Eligible Categories
</label>

<input
type="text"
name="categories"
placeholder="SC,ST,OBC,GENERAL"
>

<label>
Minimum Percentage
</label>

<input
type="number"
name="min_percentage"
min="0"
max="100"
step="0.01"
placeholder="60"
>

</div>


<div>

<label>
Maximum Family Income
</label>

<input
type="number"
name="max_income"
min="0"
step="1"
placeholder="300000"
>

<label>
Scholarship Amount
</label>

<input
type="number"
name="amount"
min="0"
step="1"
placeholder="25000"
>

<label>
Description
</label>

<textarea
name="description"
placeholder="Enter scholarship description"
></textarea>

</div>

</div>

<button type="submit" class="button-green">
ADD SCHOLARSHIP
</button>

</form>

</div>


<!-- =====================================================
APPLICATIONS
===================================================== -->

<h2 class="section-title">
📋 Scholarship Applications
</h2>

<div class="card">

<table>

<tr>

<th>Student</th>

<th>USN</th>

<th>Category</th>

<th>Percentage</th>

<th>Income</th>

<th>Scholarship</th>

<th>Status</th>

<th>Action</th>

</tr>

{% for application in applications %}

<tr>

<td>
{{ application.student_name }}
</td>

<td>
{{ application.usn }}
</td>

<td>
{{ application.category }}
</td>

<td>
{{ application.percentage }}%
</td>

<td>
₹{{ "{:,.0f}".format(application.income) }}
</td>

<td>
{{ application.scholarship_name }}
</td>

<td>

{% if application.status == "Approved" %}

<span class="badge approved">
Approved
</span>

{% elif application.status == "Rejected" %}

<span class="badge rejected">
Rejected
</span>

{% else %}

<span class="badge pending">
Pending
</span>

{% endif %}

</td>

<td class="action-buttons">

{% if application.status == "Pending" and session.get("admin_role") != "swb" %}

<form method="POST" action="/approve/{{ application.id }}" style="display:inline;">{{ csrf_input() }}
  <button type="submit" class="button button-green">Approve</button>
</form>

<form method="POST" action="/reject/{{ application.id }}" style="display:inline;">{{ csrf_input() }}
  <button type="submit" class="button button-red">Reject</button>
</form>

{% elif application.status == "Pending" %}

<span style="color:var(--text-secondary);font-size:0.85rem;">Awaiting Admin</span>

{% else %}

Completed

{% endif %}

</td>

</tr>

{% else %}

<tr>

<td colspan="8">
No applications yet.
</td>

</tr>

{% endfor %}

</table>

</div>


<!-- =====================================================
MANAGE SCHOLARSHIPS
===================================================== -->

<h2 class="section-title">
🎓 Manage Scholarships
</h2>

<div class="card">

<table>

<tr>

<th>Name</th>

<th>Categories</th>

<th>Min %</th>

<th>Max Income</th>

<th>Amount</th>

<th>Actions</th>

</tr>

{% for scholarship in scholarships %}

<tr>

<td>
{{ scholarship.name }}
</td>

<td>
{{ scholarship.categories }}
</td>

<td>
{{ scholarship.min_percentage }}%
</td>

<td>
₹{{ "{:,.0f}".format(scholarship.max_income) }}
</td>

<td>
₹{{ "{:,.0f}".format(scholarship.amount) }}
</td>

<td>

<a
class="button button-orange"
href="/edit_scholarship/{{ scholarship.id }}"
>
Edit
</a>

<form method="POST" action="/delete_scholarship/{{ scholarship.id }}" style="display:inline;" onsubmit="return confirm('Delete this scholarship and all its applications?');">
  {{ csrf_input() }}
  <button type="submit" class="button button-red">Delete</button>
</form>

</td>

</tr>

{% endfor %}

</table>

</div>


</div>

{% endif %}
</main>
</div>
</body>

</html>

"""

    return render_template_string(
        html,
        style=STYLE,
        students=students,
        applications_count=applications_count,
        pending=pending,
        approved=approved,
        scholarships_count=scholarships_count,
        applications=applications,
        scholarships=scholarships,
        swb_members=swb_members,
        required_swb_ratings=required_swb_ratings,
        swb_completed_ratings=swb_completed_ratings,
        swb_all_ratings_done=swb_all_ratings_done,
        swb_rating_leaderboard=swb_rating_leaderboard,
        swb_final_vote_leaderboard=swb_final_vote_leaderboard,
        message=request.args.get("message")
    )


# =========================================================
# VIEW ALL STUDENTS (ADMIN ONLY)
# =========================================================

@app.route("/students")
def view_students():
    if "admin_id" not in session:
        return redirect("/")

    if session.get("admin_role") not in ("admin", "swb"):
        return redirect("/")

    search_text = request.args.get("q", "").strip()
    caste_filter = request.args.get("category", "").strip()
    income_filter = request.args.get("income", "").strip()
    percentage_filter = request.args.get("percentage", "").strip()
    connection = db()

    is_swb = session.get("admin_role") == "swb"
    member_id = session.get("admin_id")
    base_query = """
        SELECT s.*,
               (SELECT ROUND(AVG(r.rating), 2)
                FROM swb_ratings r JOIN admins a ON a.id=r.member_id
                WHERE r.student_id=s.id AND lower(a.role)='swb' AND r.rating BETWEEN 1 AND 10) AS committee_rating,
               (SELECT COALESCE(SUM(r.rating), 0)
                FROM swb_ratings r JOIN admins a ON a.id=r.member_id
                WHERE r.student_id=s.id AND lower(a.role)='swb' AND r.rating BETWEEN 1 AND 10) AS total_rating,
               (SELECT AVG(r.rating)
                FROM swb_ratings r JOIN admins a ON a.id=r.member_id
                WHERE r.student_id=s.id AND lower(a.role)='swb' AND r.rating BETWEEN 1 AND 10) AS raw_committee_rating,
               (SELECT COUNT(*)
                FROM swb_ratings r JOIN admins a ON a.id=r.member_id
                WHERE r.student_id=s.id AND lower(a.role)='swb' AND r.rating BETWEEN 1 AND 10) AS rating_count,
               (SELECT COUNT(*)
                FROM swb_final_votes v JOIN admins a ON a.id=v.member_id
                WHERE v.student_id=s.id AND lower(a.role)='swb') AS final_vote_count,
               (SELECT r.rating FROM swb_ratings r WHERE r.student_id=s.id AND r.member_id=? AND r.rating BETWEEN 1 AND 10) AS my_rating
        FROM students s
        WHERE (?='' OR (?='low' AND COALESCE(s.income,0)<200000) OR (?='medium' AND COALESCE(s.income,0)>=200000 AND COALESCE(s.income,0)<500000) OR (?='high' AND COALESCE(s.income,0)>=500000))
          AND (?='' OR (?='below60' AND COALESCE(s.overall_percentage,s.percentage,0)<60) OR (?='60to74' AND COALESCE(s.overall_percentage,s.percentage,0)>=60 AND COALESCE(s.overall_percentage,s.percentage,0)<75) OR (?='75plus' AND COALESCE(s.overall_percentage,s.percentage,0)>=75))
    """
    params = [
        member_id,
        income_filter, income_filter, income_filter, income_filter,
        percentage_filter, percentage_filter, percentage_filter, percentage_filter,
    ]
    if search_text:
        pattern = f"%{search_text}%"
        base_query += " AND (s.name LIKE ? OR s.email LIKE ? OR s.usn LIKE ? OR s.course LIKE ? OR s.category LIKE ? OR COALESCE(s.subcaste,'') LIKE ?)"
        params.extend([pattern, pattern, pattern, pattern, pattern, pattern])

    base_query += """
        ORDER BY CASE WHEN committee_rating IS NULL AND final_vote_count = 0 THEN 1 ELSE 0 END,
                 total_rating DESC,
                 COALESCE(raw_committee_rating, -1) DESC,
                 final_vote_count DESC,
                 rating_count DESC,
                 s.id DESC
    """
    all_matching = connection.execute(base_query, params).fetchall()
    if caste_filter:
        students_list = [
            s for s in all_matching
            if matches_caste_filter(s["category"], s["subcaste"] if "subcaste" in s.keys() else "", caste_filter)
        ]
    else:
        students_list = all_matching

    caste_groups = build_caste_dropdown_groups(connection)
    total_students = connection.execute("SELECT COUNT(*) FROM students").fetchone()[0]
    required_ratings = min(total_students, 10)
    my_rated_count = 0
    if is_swb:
        my_rated_count = connection.execute(
            "SELECT COUNT(DISTINCT student_id) FROM swb_ratings WHERE member_id=? AND rating BETWEEN 1 AND 10",
            (member_id,),
        ).fetchone()[0]
    connection.close()

    html = """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>All Students</title>
        {{ style|safe }}
        <style>
            .table-wrap { overflow-x: auto; }
            .search-row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
            .search-row input { flex: 1; min-width: 220px; }
            .search-row select { flex: 0 1 220px; }
            .count-note { color: #555; margin: 12px 0; }
            table { min-width: 950px; }
        </style>
    </head>
    <body>
        <div class="navbar">
            <h2><span class="brand-logo-badge"><img src="{{ logo_url }}" alt="SMVITM Logo"></span> SMVITM Scholarship Portal</h2>
            <div>
                <a href="/admin">Admin Dashboard</a>
                &nbsp;&nbsp;
                <a href="/logout">Logout</a>
            </div>
        </div>
        <div class="container">
            <h1>View All Students</h1>
            <div class="card">
                <form method="GET" action="/students" class="search-row">
                    <input type="text" name="q" value="{{ search_text }}"
                           placeholder="Search name, email, USN, course, caste, or subcaste">
                    <select name="category">
                        <option value="">All castes / categories</option>
                        {% for group_label, options in caste_groups %}
                        <optgroup label="{{ group_label }}">
                            {% for c in options %}
                            <option value="{{ c }}" {% if caste_filter.lower() == c.lower() %}selected{% endif %}>{{ c }}</option>
                            {% endfor %}
                        </optgroup>
                        {% endfor %}
                    </select>
                    <select name="income"><option value="">All incomes</option><option value="low" {% if income_filter=='low' %}selected{% endif %}>Below ₹2 lakh</option><option value="medium" {% if income_filter=='medium' %}selected{% endif %}>₹2–5 lakh</option><option value="high" {% if income_filter=='high' %}selected{% endif %}>₹5 lakh and above</option></select>
                    <select name="percentage"><option value="">All percentages</option><option value="below60" {% if percentage_filter=='below60' %}selected{% endif %}>Below 60%</option><option value="60to74" {% if percentage_filter=='60to74' %}selected{% endif %}>60–74.99%</option><option value="75plus" {% if percentage_filter=='75plus' %}selected{% endif %}>75% and above</option></select>
                    <button type="submit" class="button button-blue">Search / Filter</button>
                    <a class="button button-gray" href="/students">Clear</a>
                </form>
                <p class="count-note">Total students in database: <strong>{{ total_students }}</strong> · Matching records: <strong>{{ students_list|length }}</strong>{% if is_swb %} · Your ratings submitted: <strong>{{ my_rated_count }} / {{ required_ratings }}</strong>{% endif %}</p>
                <div class="table-wrap">
                    <table>
                        <tr>
                            <th>#</th><th>Name</th><th>Email</th><th>USN</th>
                            <th>Course</th><th>Year</th><th>Category / Subcaste</th>
                            <th>Average Marks</th><th>Overall %</th><th>Phone</th><th>Occupation</th><th>Earning Members</th><th>Family Circumstances</th><th>Income</th><th>Committee Rating</th>{% if is_swb %}<th>My Rating</th>{% endif %}<th>Action</th>
                        </tr>
                        {% for student in students_list %}
                        <tr>
                            <td>{{ student.id }}</td>
                            <td>{{ student.name or "—" }}</td>
                            <td>{{ student.email or "—" }}</td>
                            <td>{{ student.usn or "—" }}</td>
                            <td>{{ student.course or "—" }}</td>
                            <td>{{ student.year or "—" }}</td>
                            <td>{{ student.category or "—" }}{% if student.subcaste %} ({{ student.subcaste }}){% endif %}</td>
                            <td>{{ student.average_marks if student.average_marks is not none else "—" }}</td>
                            <td>{{ student.overall_percentage if student.overall_percentage is not none else student.percentage if student.percentage is not none else "—" }}%</td>
                            <td>{{ student.phone or "—" }}</td><td>{{ student.occupation or "—" }}</td><td>{{ student.earning_members if student.earning_members is not none else "—" }}</td><td>{{ student.family_circumstances or "—" }}</td>
                            <td>{% if student.income is not none %}₹{{ "{:,.0f}".format(student.income) }}{% else %}—{% endif %}</td>
                            <td>{{ (student.committee_rating|string ~ ' / 10 (Total: ' ~ student.total_rating ~ ')') if student.committee_rating is not none else "Not rated" }} ({{ student.rating_count }} reviews{% if student.final_vote_count %}, {{ student.final_vote_count }} vote{{ "s" if student.final_vote_count != 1 else "" }}{% endif %})</td>
                            {% if is_swb %}<td><b>{{ student.my_rating if student.my_rating is not none else "Pending" }}</b></td>{% endif %}
                            <td><a class="button button-blue" href="/swb/review/{{ student.id }}">{{ "Rate & Vote" if is_swb else "View SWB Ratings" }}</a>{% if not is_swb %} <a class="button button-gray" href="/edit_student/{{ student.id }}">Edit</a>{% endif %}</td>
                        </tr>
                        {% else %}
                        <tr><td colspan="{{ 17 if is_swb else 16 }}">No students matched your search.</td></tr>
                        {% endfor %}
                    </table>
                </div>
            </div>
            <p><a class="button button-gray" href="/admin">← Back to Admin Dashboard</a></p>
        </div>
    </body>
    </html>
    """

    return render_template_string(
        html,
        style=STYLE,
        students_list=students_list,
        total_students=total_students,
        search_text=search_text,
        caste_filter=caste_filter,
        caste_groups=caste_groups,
        income_filter=income_filter,
        percentage_filter=percentage_filter,
        is_swb=is_swb,
        my_rated_count=my_rated_count,
        required_ratings=required_ratings,
    )


# =========================================================
# EDIT STUDENT DETAILS (ADMIN ONLY)
# =========================================================

@app.route("/swb/review/<int:student_id>", methods=["GET", "POST"])
def swb_review_student(student_id):
    if "admin_id" not in session or session.get("admin_role") not in ("admin", "swb"):
        return redirect("/")

    # The role verified at login is authoritative for this browser session.
    # Do not replace it here with a possibly stale legacy database role.
    editable = session.get("admin_role") == "swb"
    conn = db()
    student = conn.execute("SELECT * FROM students WHERE id=?", (student_id,)).fetchone()
    if not student:
        conn.close()
        return redirect("/students")

    message = ""
    error = ""
    if request.method == "POST":
        if not editable:
            conn.close()
            return "Administrator accounts can view ratings but cannot submit them.", 403
        form_type = request.form.get("form_type", "rating")
        if form_type == "final_vote":
            conn.execute("""INSERT INTO swb_final_votes(member_id,student_id,comments,updated_at)
                VALUES(?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(member_id) DO UPDATE SET
                student_id=excluded.student_id, comments=excluded.comments, updated_at=CURRENT_TIMESTAMP""",
                (session["admin_id"], student_id, request.form.get("vote_comments", "").strip()))
            conn.commit()
            message = "Your final committee vote has been recorded for this student."
        else:
            try:
                rating_val = int(request.form.get("rating", ""))
                if rating_val < 1 or rating_val > 10:
                    raise ValueError
            except (TypeError, ValueError):
                error = "Please select a rating from 1 to 10."
            else:
                duplicate = conn.execute(
                    """SELECT r.student_id, st.name AS student_name
                       FROM swb_ratings r
                       LEFT JOIN students st ON st.id = r.student_id
                       WHERE r.member_id=? AND r.rating=? AND r.student_id!=?""",
                    (session["admin_id"], rating_val, student_id),
                ).fetchone()
                if duplicate:
                    error = (
                        f"You have already assigned rating {rating_val} to "
                        f"{duplicate['student_name'] or 'another student'}. "
                        "Each number (1–10) can only be used for one student."
                    )
                else:
                    conn.execute("""INSERT INTO swb_ratings
                        (student_id,member_id,rating,caste_rating,academic_rating,income_rating,family_rating,comments,updated_at)
                        VALUES(?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)
                        ON CONFLICT(student_id,member_id) DO UPDATE SET
                        rating=excluded.rating,
                        caste_rating=excluded.caste_rating, academic_rating=excluded.academic_rating,
                        income_rating=excluded.income_rating, family_rating=excluded.family_rating,
                        comments=excluded.comments, updated_at=CURRENT_TIMESTAMP""",
                        (student_id, session["admin_id"], rating_val,
                         rating_val, rating_val, rating_val, rating_val,
                         request.form.get("comments", "").strip()))
                    conn.commit()
                    message = "Your rating has been saved."

    mine = conn.execute("SELECT * FROM swb_ratings WHERE student_id=? AND member_id=?",
                        (student_id, session["admin_id"])).fetchone()
    summary = conn.execute("""SELECT ROUND(AVG(r.rating), 2) avg,
                             COALESCE(SUM(r.rating), 0) total_score,
                             COUNT(*) n FROM swb_ratings r JOIN admins a ON a.id=r.member_id
                             WHERE r.student_id=? AND lower(a.role)='swb' AND r.rating BETWEEN 1 AND 10""", (student_id,)).fetchone()
    final_vote_count = conn.execute("""SELECT COUNT(*) FROM swb_final_votes v
                                       JOIN admins a ON a.id=v.member_id
                                       WHERE v.student_id=? AND lower(a.role)='swb'""", (student_id,)).fetchone()[0]
    current_vote = None
    available_ratings = list(range(1, 11))
    used_other_rows = []
    my_rated_count = 0
    required_ratings_count = 0
    if editable:
        current_vote = conn.execute("""SELECT v.*, st.name AS student_name, st.usn AS student_usn
                                       FROM swb_final_votes v
                                       JOIN students st ON st.id=v.student_id
                                       WHERE v.member_id=?""", (session["admin_id"],)).fetchone()
        used_other_rows = conn.execute("""SELECT r.rating, r.student_id, st.name AS student_name
                                          FROM swb_ratings r
                                          LEFT JOIN students st ON st.id=r.student_id
                                          WHERE r.member_id=? AND r.student_id!=? AND r.rating BETWEEN 1 AND 10
                                          ORDER BY r.rating""",
                                       (session["admin_id"], student_id)).fetchall()
        used_other_numbers = {row["rating"] for row in used_other_rows}
        available_ratings = [n for n in range(1, 11) if n not in used_other_numbers]
        total_students_count = conn.execute("SELECT COUNT(*) FROM students").fetchone()[0]
        required_ratings_count = min(total_students_count, 10)
        my_rated_count = conn.execute(
            "SELECT COUNT(DISTINCT student_id) FROM swb_ratings WHERE member_id=? AND rating BETWEEN 1 AND 10",
            (session["admin_id"],),
        ).fetchone()[0]
    conn.close()
    return render_template_string("""{{style|safe}}
    <div class="navbar">
      <h2><span class="brand-logo-badge"><img src="{{ logo_url }}" alt="SMVITM Logo"></span> SMVITM Scholarship Portal</h2>
      <div><a href="/students">All Students</a> &nbsp;&nbsp; <a href="/admin">Dashboard</a> &nbsp;&nbsp; <a href="/logout">Logout</a></div>
    </div>
    <div class=container>
      <h1>Student Background Review</h1>
      {% if message %}<div class="alert">{{ message }}</div>{% endif %}
      {% if error %}<div class="error">{{ error }}</div>{% endif %}
      <div class="card">
        <p><b>{{s.name or 'Name not provided'}}</b> · {{s.usn or 'USN unavailable'}}</p>
        <p>Category: {{s.category or '—'}}{% if s.subcaste %} ({{s.subcaste}}){% endif %} | Annual income: {{s.income if s.income is not none else '—'}} |
        Average marks: {{s.average_marks if s.average_marks is not none else '—'}} |
        Overall percentage: {{s.overall_percentage if s.overall_percentage is not none else s.percentage if s.percentage is not none else '—'}}%</p>
        <h3>Family background</h3>
        <p>Occupation: {{s.occupation or '—'}} | Earning members: {{s.earning_members if s.earning_members is not none else '—'}}</p>
        <p>{{s.family_circumstances or 'No family circumstances provided'}}</p>
        <h3>Committee rating &amp; votes</h3>
        <p>Current average: <b>{{summary.avg if summary.avg is not none else 'Not rated'}} / 10</b> (Total: <b>{{summary.total_score}}</b>) · {{summary.n}} member ratings · <b>{{final_vote_count}}</b> final committee vote{{ 's' if final_vote_count != 1 else '' }}</p>
      </div>
      {% if editable %}
      <div class=card>
        <h2>Your Rating for This Student</h2>
        <p>Your rating progress: <b>{{ my_rated_count }} / {{ required_ratings_count }}</b> students rated. Choose one unique number from <b>1 to 10</b> (each number can only be assigned to one student).</p>
        {% if used_other_rows %}
          <p style="color:#555;font-size:0.95em;">Numbers already used for other students:
            {% for ur in used_other_rows %}<b>{{ ur.rating }}</b> ({{ ur.student_name or 'Student #' ~ ur.student_id }}){% if not loop.last %}, {% endif %}{% endfor %}
          </p>
        {% endif %}
        <form method=post>{{ csrf_input() }}
          <input type="hidden" name="form_type" value="rating">
          <label>Select Rating (1–10)</label>
          {% if available_ratings %}
          <select name="rating" required>
            <option value="" {% if not mine or not mine.rating %}selected{% endif %} disabled>-- Select a number (1 to 10) --</option>
            {% for n in available_ratings %}
            <option value="{{n}}" {% if mine and mine.rating==n %}selected{% endif %}>{{n}}</option>
            {% endfor %}
          </select>
          {% else %}
          <p class="error">You have already assigned all 10 numbers (1–10) to other students.</p>
          {% endif %}
          <label>Your opinion about this student</label>
          <textarea name=comments placeholder="Write your observations and reasons">{{mine.comments if mine else ''}}</textarea>
          <button class="button button-blue" type=submit {% if not available_ratings %}disabled{% endif %}>Save / Update My Rating</button>
        </form>
      </div>
      <div class=card>
        <h2>Final Committee Vote</h2>
        {% if current_vote %}
          <p>Your current final committee vote is for: <b>{{ current_vote.student_name or 'Unnamed' }}</b> ({{ current_vote.student_usn or 'No USN' }}){% if current_vote.student_id == s.id %} — <b>this student</b>{% endif %}.</p>
        {% else %}
          <p>You have not cast your final committee vote yet.</p>
        {% endif %}
        <form method=post>{{ csrf_input() }}
          <input type="hidden" name="form_type" value="final_vote">
          <label>Final recommendation reason (optional)</label>
          <textarea name="vote_comments" placeholder="Explain why you recommend this student as your final selection">{{ current_vote.comments if current_vote and current_vote.student_id == s.id else '' }}</textarea>
          <button class="button button-green" type=submit>{% if current_vote and current_vote.student_id == s.id %}Update Final Vote for {{ s.name or 'This Student' }}{% else %}Vote for {{ s.name or 'This Student' }} as Final Selection{% endif %}</button>
          &nbsp;
          <a class="button button-gray" href="/swb/final-vote">Choose from All Students</a>
        </form>
      </div>
      {% else %}
      <p><b>Administrator view: read-only.</b></p>
      {% endif %}
      <p><a class="button button-gray" href=/students>Back to student list</a>
      {% if editable %}<a class="button button-blue" href=/swb/final-vote>Go to Final Committee Vote</a>{% endif %}</p>
    </div>""", style=STYLE, s=student, mine=mine, summary=summary, editable=editable,
       message=message, error=error, available_ratings=available_ratings,
       used_other_rows=used_other_rows, my_rated_count=my_rated_count,
       required_ratings_count=required_ratings_count,
       final_vote_count=final_vote_count, current_vote=current_vote)


@app.route("/swb/final-vote", methods=["GET", "POST"])
def swb_final_vote():
    if "admin_id" not in session or session.get("admin_role") != "swb":
        return redirect("/")
    conn = db()
    students = conn.execute("""SELECT s.id, s.name, s.usn, s.category,
                                      COALESCE(s.overall_percentage, s.percentage) AS percentage,
                                      COALESCE(SUM(CASE WHEN lower(a.role)='swb' AND r.rating BETWEEN 1 AND 10 THEN r.rating END), 0) AS total_rating,
                                      ROUND(AVG(CASE WHEN lower(a.role)='swb' AND r.rating BETWEEN 1 AND 10 THEN r.rating END), 2) AS avg_rating,
                                      MAX(CASE WHEN r.member_id=? AND r.rating BETWEEN 1 AND 10 THEN r.rating END) AS my_rating
                               FROM students s
                               LEFT JOIN swb_ratings r ON r.student_id = s.id
                               LEFT JOIN admins a ON a.id = r.member_id
                               GROUP BY s.id
                               ORDER BY total_rating DESC, COALESCE(avg_rating, -1) DESC, s.name COLLATE NOCASE""",
                            (session["admin_id"],)).fetchall()
    current = conn.execute("SELECT * FROM swb_final_votes WHERE member_id=?",
                           (session["admin_id"],)).fetchone()
    required_ratings = min(len(students), 10)
    my_rated_count = conn.execute(
        "SELECT COUNT(DISTINCT student_id) FROM swb_ratings WHERE member_id=? AND rating BETWEEN 1 AND 10",
        (session["admin_id"],),
    ).fetchone()[0]
    message = ""
    if request.method == "POST":
        try:
            chosen = int(request.form.get("student_id", ""))
        except ValueError:
            chosen = 0
        valid_ids = {row["id"] for row in students}
        if chosen not in valid_ids:
            message = "Please select one valid student."
        else:
            conn.execute("""INSERT INTO swb_final_votes(member_id,student_id,comments,updated_at)
                VALUES(?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(member_id) DO UPDATE SET
                student_id=excluded.student_id, comments=excluded.comments, updated_at=CURRENT_TIMESTAMP""",
                (session["admin_id"], chosen, request.form.get("comments", "").strip()))
            conn.commit()
            current = conn.execute("SELECT * FROM swb_final_votes WHERE member_id=?",
                                   (session["admin_id"],)).fetchone()
            message = "Your final vote has been saved. You can change it until voting closes."
    conn.close()
    return render_template_string("""{{style|safe}}<div class=container><h1>Final Committee Vote</h1>
      <p>After reviewing and rating students (1–10), choose <b>one final student only</b> as your final committee selection.</p>
      <p>Your rating progress: <b>{{ my_rated_count }} / {{ required_ratings }}</b> students rated.{% if my_rated_count < required_ratings %} <span style="color:#b9770e;">(You can still finish rating remaining students before finalizing.)</span>{% endif %}</p>
      {% if message %}<div class=alert>{{message}}</div>{% endif %}
      <form method=post class=card>{{ csrf_input() }}<label>Select one student</label>
      <select name=student_id required><option value="">-- Choose one student --</option>
      {% for s in students %}<option value={{s.id}} {% if current and current.student_id==s.id %}selected{% endif %}>{{s.name or 'Unnamed'}} · {{s.usn or 'No USN'}} · {{s.percentage if s.percentage is not none else '—'}}% · Total Rating: {{s.total_rating}}{% if s.my_rating %} (My Rating: {{s.my_rating}}){% endif %}</option>{% endfor %}</select>
      <label>Reason / final opinion</label><textarea name=comments placeholder="Explain why you recommend this student">{{current.comments if current else ''}}</textarea>
      <button class=button type=submit>Submit / Update Final Vote</button></form>
      <p><a class=button href=/students>Back to student list</a></p></div>""",
      style=STYLE, students=students, current=current, message=message,
      my_rated_count=my_rated_count, required_ratings=required_ratings)


@app.route("/admin/swb-ratings")
def admin_swb_ratings():
    # Only administrators may inspect individual SWB member ratings and voting progress.
    if "admin_id" not in session or session.get("admin_role") == "swb":
        return redirect("/")

    sort_by = request.args.get("sort", "avg").strip().lower()
    if sort_by not in ("avg", "votes"):
        sort_by = "avg"

    order_clause = (
        "has_activity ASC, final_vote_count DESC, total_rating DESC, COALESCE(raw_avg, -1) DESC, votes DESC, s.name COLLATE NOCASE ASC"
        if sort_by == "votes"
        else "has_activity ASC, total_rating DESC, COALESCE(raw_avg, -1) DESC, final_vote_count DESC, votes DESC, s.name COLLATE NOCASE ASC"
    )

    conn = db()
    members = conn.execute(
        "SELECT id, name, email FROM admins WHERE lower(role)='swb' ORDER BY name, id"
    ).fetchall()
    students = conn.execute(f"""
        SELECT s.id, s.name, s.usn, s.category, COALESCE(s.subcaste, '') AS subcaste, s.income,
               COALESCE(s.overall_percentage, s.percentage) AS percentage,
               COALESCE(SUM(r.rating), 0) AS total_rating,
               ROUND(AVG(r.rating), 2) AS average_rating,
               AVG(r.rating) AS raw_avg,
               COUNT(DISTINCT r.id) AS votes,
               COALESCE(fv.final_vote_count, 0) AS final_vote_count,
               CASE WHEN COUNT(DISTINCT r.id) = 0 AND COALESCE(fv.final_vote_count, 0) = 0 THEN 1 ELSE 0 END AS has_activity
        FROM students s
        LEFT JOIN (
            SELECT sr.*
            FROM swb_ratings sr
            JOIN admins sa ON sa.id = sr.member_id
            WHERE lower(sa.role) = 'swb' AND sr.rating BETWEEN 1 AND 10
        ) r ON r.student_id = s.id
        LEFT JOIN (
            SELECT v.student_id, COUNT(*) AS final_vote_count
            FROM swb_final_votes v
            JOIN admins a ON a.id = v.member_id
            WHERE lower(a.role) = 'swb'
            GROUP BY v.student_id
        ) fv ON fv.student_id = s.id
        GROUP BY s.id
        ORDER BY {order_clause}
    """).fetchall()
    final_votes = conn.execute("""SELECT v.student_id, COUNT(*) AS final_vote_count
        FROM swb_final_votes v JOIN admins a ON a.id=v.member_id
        WHERE lower(a.role)='swb' GROUP BY v.student_id""").fetchall()
    final_details = conn.execute("""SELECT v.student_id, v.member_id, v.comments, v.updated_at,
        a.name AS member_name, a.email FROM swb_final_votes v
        JOIN admins a ON a.id=v.member_id WHERE lower(a.role)='swb'
        ORDER BY a.name COLLATE NOCASE""").fetchall()
    details = conn.execute("""
        SELECT r.student_id, r.member_id, a.name AS member_name, a.email,
               r.rating, r.comments, r.updated_at
        FROM swb_ratings r
        JOIN admins a ON a.id=r.member_id
        WHERE lower(a.role)='swb' AND r.rating BETWEEN 1 AND 10
        ORDER BY r.rating DESC, a.name COLLATE NOCASE
    """).fetchall()
    conn.close()

    detail_map = {}
    member_rated_counts = {}
    for row in details:
        detail_map.setdefault(row["student_id"], []).append(row)
        member_rated_counts[row["member_id"]] = member_rated_counts.get(row["member_id"], 0) + 1

    member_names = {m["id"]: (m["name"] or m["email"]) for m in members}
    final_vote_counts = {row["student_id"]: row["final_vote_count"] for row in final_votes}
    final_vote_details = {}
    voted_member_ids = set()
    for row in final_details:
        final_vote_details.setdefault(row["student_id"], []).append(row)
        voted_member_ids.add(row["member_id"])

    required_ratings = min(len(students), 10)
    member_progress = []
    for m in members:
        rc = member_rated_counts.get(m["id"], 0)
        member_progress.append({
            "id": m["id"],
            "name": m["name"] or m["email"],
            "email": m["email"],
            "rated_count": rc,
            "ratings_done": required_ratings > 0 and rc >= required_ratings,
            "final_vote_done": m["id"] in voted_member_ids,
        })
    completed_rating_members = sum(1 for mp in member_progress if mp["ratings_done"])
    completed_vote_members = sum(1 for mp in member_progress if mp["final_vote_done"])
    all_ratings_complete = len(members) > 0 and required_ratings > 0 and completed_rating_members == len(members)
    all_votes_complete = len(members) > 0 and completed_vote_members == len(members)

    rating_ranked_students = sorted(
        students,
        key=lambda st: (
            st["votes"] == 0,
            -(st["total_rating"] or 0),
            -(st["raw_avg"] if st["raw_avg"] is not None else -1),
            -(st["final_vote_count"] or 0),
            (st["name"] or "").lower(),
        ),
    )
    final_vote_ranked_students = sorted(
        students,
        key=lambda st: (
            -(final_vote_counts.get(st["id"], 0)),
            -(st["total_rating"] or 0),
            -(st["raw_avg"] if st["raw_avg"] is not None else -1),
            (st["name"] or "").lower(),
        ),
    )

    pending_map = {}
    for student in students:
        submitted_ids = {r["member_id"] for r in detail_map.get(student["id"], [])}
        pending_map[student["id"]] = [
            member_names[mid] for mid in member_names if mid not in submitted_ids
        ]

    return render_template_string("""
    {{style|safe}}
    <div class="navbar">
      <h2><span class="brand-logo-badge"><img src="{{ logo_url }}" alt="SMVITM Logo"></span> SMVITM Scholarship Portal</h2>
      <div><a href="/admin">Admin Dashboard</a> &nbsp;&nbsp; <a href="/logout">Logout</a></div>
    </div>
    <div class=container>
      <h1>SWB Committee Ratings &amp; Votes</h1>
      <p>Administrator-only report. Each SWB member assigns unique ratings from 1 to 10 (up to {{ required_ratings }} students) and casts 1 final committee vote.</p>
      <p><b>SWB members:</b> {{ members|length }} &nbsp; <b>Students:</b> {{ students|length }} &nbsp; <b>Ratings completed:</b> {{ completed_rating_members }} / {{ members|length }} &nbsp; <b>Final votes cast:</b> {{ completed_vote_members }} / {{ members|length }}</p>

      {% if all_ratings_complete %}
        <div class="alert"><b>All SWB members have completed their ratings!</b> The final ordered rating leaderboard is ready below.</div>
      {% else %}
        <div class="card" style="border-left:4px solid #e67e22;background:#fff8ec;">
          <b>Ratings in progress:</b> {{ completed_rating_members }} of {{ members|length }} SWB members have finished rating all {{ required_ratings }} required students. Rankings below will finalize once all members finish.
        </div>
      {% endif %}

      <div class="card" style="overflow-x:auto;">
        <h2>SWB Member Progress</h2>
        <table>
          <tr><th>SWB Member</th><th>Email</th><th>Ratings Submitted</th><th>Ratings Status</th><th>Final Vote</th></tr>
          {% for mp in member_progress %}
          <tr>
            <td>{{ mp.name }}</td>
            <td>{{ mp.email }}</td>
            <td>{{ mp.rated_count }} / {{ required_ratings }}</td>
            <td>{% if mp.ratings_done %}<span style="color:#1e8449;font-weight:bold;">Completed</span>{% else %}<span style="color:#b9770e;">Pending</span>{% endif %}</td>
            <td>{% if mp.final_vote_done %}<span style="color:#1e8449;font-weight:bold;">Voted</span>{% else %}<span style="color:#b9770e;">Pending</span>{% endif %}</td>
          </tr>
          {% else %}
          <tr><td colspan="5">No SWB member accounts found.</td></tr>
          {% endfor %}
        </table>
      </div>

      {% if students %}
      <div class="card" style="overflow-x:auto;">
        <h2>1. Student Rating Leaderboard (Highest Ratings First){% if not all_ratings_complete %} <small style="color:#b9770e;">(Provisional)</small>{% endif %}</h2>
        <table>
          <tr>
            <th>Rank</th>
            <th>Student</th>
            <th>USN</th>
            <th>Category / Subcaste</th>
            <th>Total Rating</th>
            <th>Average Rating</th>
            <th>Member Ratings</th>
          </tr>
          {% for student in rating_ranked_students %}
          <tr>
            <td><b>#{{ loop.index }}</b></td>
            <td>{{ student.name or 'Name not provided' }}</td>
            <td>{{ student.usn or '—' }}</td>
            <td>{{ student.category or '—' }}{% if student.subcaste %} ({{ student.subcaste }}){% endif %}</td>
            <td><b>{{ student.total_rating or 0 }}</b></td>
            <td>{{ student.average_rating if student.average_rating is not none else 'Not rated' }}{% if student.average_rating is not none %} / 10{% endif %}</td>
            <td>{{ student.votes }} / {{ members|length }}</td>
          </tr>
          {% endfor %}
        </table>
      </div>

      <div class="card" style="overflow-x:auto;">
        <h2>2. Final Committee Vote Results (Highest Voted First){% if not all_votes_complete %} <small style="color:#b9770e;">({{ completed_vote_members }}/{{ members|length }} voted)</small>{% endif %}</h2>
        <table>
          <tr>
            <th>Rank</th>
            <th>Student</th>
            <th>USN</th>
            <th>Final Votes</th>
            <th>Total Rating</th>
            <th>Average Rating</th>
            <th>Voted By</th>
          </tr>
          {% for student in final_vote_ranked_students %}
          <tr>
            <td><b>#{{ loop.index }}</b></td>
            <td>{{ student.name or 'Name not provided' }}</td>
            <td>{{ student.usn or '—' }}</td>
            <td><b>{{ final_vote_counts.get(student.id, 0) }}</b> / {{ members|length }}</td>
            <td>{{ student.total_rating or 0 }}</td>
            <td>{{ student.average_rating if student.average_rating is not none else 'Not rated' }}{% if student.average_rating is not none %} / 10{% endif %}</td>
            <td>
              {% if final_vote_details.get(student.id) %}
                {% for fv in final_vote_details[student.id] %}{{ fv.member_name or fv.email }}{% if not loop.last %}, {% endif %}{% endfor %}
              {% else %}
                —
              {% endif %}
            </td>
          </tr>
          {% endfor %}
        </table>
      </div>
      {% endif %}

      <p style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;">
        <b>Detailed breakdown sort order:</b>
        <a class="button {{ 'button-blue' if sort_by=='avg' else 'button-gray' }}" href="/admin/swb-ratings?sort=avg">Highest Rating First</a>
        <a class="button {{ 'button-blue' if sort_by=='votes' else 'button-gray' }}" href="/admin/swb-ratings?sort=votes">Most Final Votes First</a>
      </p>

      {% for student in students %}
        <div class=card style="margin:16px 0;">
          <h2>#{{ loop.index }} · {{ student.name or 'Name not provided' }} <small>({{ student.usn or 'USN unavailable' }})</small></h2>
          <p>Category: {{ student.category or '—' }}{% if student.subcaste %} ({{ student.subcaste }}){% endif %} | Income: {{ student.income if student.income is not none else '—' }} | Percentage: {{ student.percentage if student.percentage is not none else '—' }}%</p>
          <p><b>Total rating:</b> {{ student.total_rating or 0 }}
             &nbsp; <b>Committee average:</b> {{ student.average_rating if student.average_rating is not none else 'Not rated' }}{% if student.average_rating is not none %} / 10{% endif %}
             &nbsp; <b>Ratings submitted:</b> {{ student.votes }} / {{ members|length }}
             &nbsp; <b>Final votes:</b> {{ final_vote_counts.get(student.id, 0) }} / {{ members|length }}</p>
          {% if final_vote_details.get(student.id) %}<p><b>Final selections and opinions:</b></p><ul>
            {% for fv in final_vote_details[student.id] %}<li>{{ fv.member_name or fv.email }} — {{ fv.comments or 'No comment' }}</li>{% endfor %}</ul>{% endif %}
          {% if detail_map.get(student.id) %}
            <div style="overflow-x:auto;">
            <table style="width:100%;border-collapse:collapse;">
              <tr><th>SWB Member</th><th>Rating (1–10)</th><th>Comments</th><th>Updated</th></tr>
              {% for vote in detail_map[student.id] %}
                <tr>
                  <td>{{ vote.member_name or vote.email }}</td>
                  <td><b>{{ vote.rating }} / 10</b></td>
                  <td>{{ vote.comments or '—' }}</td>
                  <td>{{ vote.updated_at or '—' }}</td>
                </tr>
              {% endfor %}
            </table>
            </div>
          {% else %}
            <p>No SWB member has rated this student yet.</p>
          {% endif %}
          {% if pending_map.get(student.id) %}
            <p><b>Awaiting ratings from:</b> {{ pending_map[student.id]|join(', ') }}</p>
          {% else %}
            <p><b>Voting complete:</b> All listed SWB members have submitted a rating.</p>
          {% endif %}
        </div>
      {% else %}
        <p>No student records found.</p>
      {% endfor %}
      <p><a class=button href=/admin>Back to Administrator Dashboard</a></p>
    </div>
    """, style=STYLE, members=members, students=students, detail_map=detail_map, pending_map=pending_map,
      final_vote_counts=final_vote_counts, final_vote_details=final_vote_details, sort_by=sort_by,
      member_progress=member_progress, required_ratings=required_ratings,
      completed_rating_members=completed_rating_members, completed_vote_members=completed_vote_members,
      all_ratings_complete=all_ratings_complete, all_votes_complete=all_votes_complete,
      rating_ranked_students=rating_ranked_students, final_vote_ranked_students=final_vote_ranked_students)

@app.route("/admin/swb-members", methods=["GET", "POST"])
def manage_swb_members():
    if "admin_id" not in session or session.get("admin_role") != "admin":
        return redirect("/")
    conn = db()
    message = ""
    error = ""
    if request.method == "POST":
        action = request.form.get("action", "create").strip()
        if action == "update":
            try:
                member_id = int(request.form.get("member_id", ""))
            except ValueError:
                member_id = 0
            name = request.form.get("name", "").strip()
            phone = request.form.get("phone", "").strip()
            designation = request.form.get("designation", "").strip()
            email = request.form.get("email", "").strip()
            existing_member = conn.execute(
                "SELECT id, email FROM admins WHERE id=? AND lower(role)='swb'", (member_id,)
            ).fetchone()
            if not existing_member:
                error = "SWB member account not found."
            elif not is_valid_email(email):
                error = "A valid email address is required."
            elif conn.execute(
                "SELECT id FROM admins WHERE lower(email)=lower(?) AND id!=?", (email, member_id)
            ).fetchone():
                error = "Another account already uses that email."
            else:
                # Admins can only update profile details; SWB member passwords are strictly private.
                conn.execute(
                    "UPDATE admins SET name=?, phone=?, designation=?, email=? WHERE id=? AND lower(role)='swb'",
                    (name or email, phone, designation, email, member_id),
                )
                conn.commit()
                log_audit_event("swb_member_updated", f"Updated profile for SWB member #{member_id} ({email})")
                message = "SWB member profile updated. Passwords can only be changed by the member in their personal login."
        elif action == "delete":
            try:
                member_id = int(request.form.get("member_id", ""))
            except ValueError:
                member_id = 0
            target = conn.execute("SELECT email FROM admins WHERE id=? AND lower(role)='swb'", (member_id,)).fetchone()
            conn.execute("DELETE FROM swb_ratings WHERE member_id=?", (member_id,))
            conn.execute("DELETE FROM swb_final_votes WHERE member_id=?", (member_id,))
            cur = conn.execute("DELETE FROM admins WHERE id=? AND lower(role)='swb'", (member_id,))
            conn.commit()
            if cur.rowcount:
                log_audit_event("swb_member_deleted", f"Removed SWB member #{member_id} ({target['email'] if target else ''})")
                message = "SWB member account removed."
            else:
                error = "SWB member account not found."
        else:
            name = request.form.get("name", "").strip()
            phone = request.form.get("phone", "").strip()
            designation = request.form.get("designation", "").strip()
            email = request.form.get("email", "").strip()
            password = request.form.get("password", "")
            ok, pw_err = validate_password_strength(password)
            if not email or not password:
                error = "Enter an email and temporary initial password."
            elif not is_valid_email(email):
                error = "Please enter a valid email address."
            elif not ok:
                error = pw_err
            elif conn.execute("SELECT id FROM admins WHERE lower(email)=lower(?)", (email,)).fetchone():
                error = "That email already exists."
            else:
                try:
                    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                    conn.execute(
                        """INSERT INTO admins(name,email,password,role,phone,designation,status,must_change_password,created_at)
                           VALUES(?,?,?,'swb',?,?,'active',1,?)""",
                        (name or email, email, hash_password(password), phone, designation, now_iso),
                    )
                    conn.commit()
                    log_audit_event("swb_member_created", f"Created SWB member ({email}); must change password on first login")
                    message = "SWB member account created. They will be required to set their own personal password upon first sign-in."
                except sqlite3.IntegrityError:
                    error = "That email already exists."
    members = conn.execute(
        """SELECT id,name,email,COALESCE(phone,'') AS phone,COALESCE(designation,'') AS designation,
                  COALESCE(must_change_password,0) AS must_change_password
           FROM admins WHERE lower(role)='swb' ORDER BY id"""
    ).fetchall()
    conn.close()
    return render_template_string("""{{style|safe}}
    <div class="navbar">
      <div class="navbar-brand">
        <h2><span class="brand-logo-badge"><img src="{{ logo_url }}" alt="SMVITM Logo"></span> SMVITM</h2>
        <span class="navbar-brand-sub">SWB Member Management</span>
      </div>
      <div class="navbar-right">
        <a href="/admin">Admin Dashboard</a>
        <a href="/change-password">Change Password</a>
        <a href="/logout">Logout</a>
      </div>
    </div>
    <div class=container>
      <h1>SWB Member Accounts</h1>
      <p style="color:var(--text-secondary);">Add Student Welfare Board committee members or update their profile details. For authentication security, administrators <strong>cannot view or change</strong> existing member passwords — each member manages their own password in their personal login session (or via Forgot Password).</p>
      {% if message %}<div class="alert">{{ message }}</div>{% endif %}
      {% if error %}<div class="error">{{ error }}</div>{% endif %}
      <div class="card">
        <h3>Add New SWB Member</h3>
        <form method=post>{{ csrf_input() }}
          <input type="hidden" name="action" value="create">
          <div class="form-grid">
            <div>
              <label>Member Name</label>
              <input name=name placeholder='Member name' required>
            </div>
            <div>
              <label>Contact Number</label>
              <input type=tel name=phone placeholder='Contact number'>
            </div>
            <div>
              <label>Designation / Department</label>
              <input name=designation placeholder='Designation / Department'>
            </div>
            <div>
              <label>Email / Login ID</label>
              <input type=email name=email placeholder='name@sode-edu.in' required>
            </div>
          </div>
          <label>Temporary Initial Password (member must change it on first login)</label>
          <input name=password type=password minlength="{{ min_len }}" placeholder='Min {{ min_len }} chars, letter + number' required>
          <button class=button type=submit>Create Account</button>
        </form>
      </div>
      <div class="card" style="overflow-x:auto;">
        <h3>Current SWB Members ({{members|length}})</h3>
        {% if members %}
        <table>
          <tr><th>Name</th><th>Contact Number</th><th>Designation / Department</th><th>Email / Login ID</th><th>Password Status</th><th>Actions</th></tr>
          {% for m in members %}
          <tr>
            <td><input form="member-form-{{m.id}}" name=name value="{{m.name or ''}}" placeholder='Member name' style="margin:0;"></td>
            <td><input form="member-form-{{m.id}}" type=tel name=phone value="{{m.phone or ''}}" placeholder='Contact number' style="margin:0;"></td>
            <td><input form="member-form-{{m.id}}" name=designation value="{{m.designation or ''}}" placeholder='Designation / Department' style="margin:0;"></td>
            <td><input form="member-form-{{m.id}}" type=email name=email value="{{m.email}}" required style="margin:0;"></td>
            <td style="font-size:0.82rem;white-space:nowrap;">
              {% if m.must_change_password %}
                <span style="display:inline-block;padding:4px 8px;border-radius:999px;background:#fef3c7;color:#92400e;font-weight:700;">Awaiting first login</span>
              {% else %}
                <span style="display:inline-block;padding:4px 8px;border-radius:999px;background:#dcfce7;color:#166534;font-weight:700;">Private (Member-managed)</span>
              {% endif %}
            </td>
            <td style="white-space:nowrap;">
              <form id="member-form-{{m.id}}" method=post style="display:inline;">{{ csrf_input() }}
                <input type="hidden" name="member_id" value="{{m.id}}">
                <button class="button button-green" type=submit name="action" value="update">Update Profile</button>
                <button class="button button-red" type=submit name="action" value="delete" onclick="return confirm('Remove this SWB member account?');">Remove</button>
              </form>
            </td>
          </tr>
          {% endfor %}
        </table>
        {% else %}
        <p>No SWB member accounts added yet. Add member accounts above so they can log in as SWB.</p>
        {% endif %}
      </div>
      <p><a class="button button-gray" href=/admin>Back to Dashboard</a></p>
    </div>""", style=STYLE, members=members, message=message, error=error, min_len=MIN_PASSWORD_LENGTH)

@app.route("/edit_student/<int:student_id>", methods=["GET", "POST"])
def edit_student(student_id):
    if session.get("admin_role") == "swb":
        return redirect("/students")
    if "admin_id" not in session:
        return redirect("/")

    connection = db()
    student = connection.execute(
        "SELECT id, name, email, usn, course, year, category, COALESCE(subcaste, '') AS subcaste, percentage, income FROM students WHERE id=?",
        (student_id,)
    ).fetchone()

    if student is None:
        connection.close()
        return redirect("/students?message=Student+not+found")

    error = None
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip()
        usn = request.form.get("usn", "").strip()
        course = request.form.get("course", "").strip()
        category = request.form.get("category", "").strip()
        subcaste = request.form.get("subcaste", "").strip()

        try:
            year = int(float(request.form.get("year") or 1))
            percentage = float(request.form.get("percentage") or 0)
            income = float(request.form.get("income") or 0)
            # Admin/SWB editing is intentionally permissive: blank fields are allowed.
            if not 1 <= year <= 8:
                year = 1
            if not 0 <= percentage <= 100:
                percentage = 0
            if income < 0:
                income = 0
            if not email:
                email = f"student-{student_id}-{uuid.uuid4().hex[:8]}@no-email.invalid"
        except ValueError as exc:
            error = str(exc) or "Please enter valid numeric values."
        else:
            duplicate = connection.execute(
                "SELECT id FROM students WHERE (lower(email)=lower(?) OR (? != '' AND upper(usn)=upper(?))) AND id<>?",
                (email, usn, usn, student_id)
            ).fetchone()
            if duplicate:
                error = "Another student already uses this email or USN."
            else:
                connection.execute("""
                    UPDATE students
                    SET name=?, email=?, usn=?, course=?, year=?, category=?, subcaste=?, percentage=?, income=?
                    WHERE id=?
                """, (name, email, usn, course, year, category, subcaste, percentage, income, student_id))
                connection.commit()
                connection.close()
                return redirect("/students?message=Student+details+updated+successfully")

    # Refresh the row after a failed POST so the form can be safely rendered.
    student = connection.execute(
        "SELECT id, name, email, usn, course, year, category, COALESCE(subcaste, '') AS subcaste, percentage, income FROM students WHERE id=?",
        (student_id,)
    ).fetchone()
    connection.close()

    html = """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Edit Student</title>
        {{ style|safe }}
        <style>
            .edit-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(230px,1fr)); gap:14px; }
            .edit-grid label { display:block; margin:10px 0 5px; }
            .edit-grid input, .edit-grid select { width:100%; box-sizing:border-box; }
        </style>
    </head>
    <body>
        <div class="navbar">
            <h2><span class="brand-logo-badge"><img src="{{ logo_url }}" alt="SMVITM Logo"></span> SMVITM Scholarship Portal</h2>
            <div><a href="/students">Student Records</a> &nbsp;&nbsp; <a href="/logout">Logout</a></div>
        </div>
        <div class="container">
            <h1>Edit Student Details</h1>
            <div class="card">
                {% if error %}<div class="error">{{ error }}</div>{% endif %}
                <form method="POST">{{ csrf_input() }}
                    <div class="edit-grid">
                        <div><label>Full Name (optional)</label><input name="name" value="{{ student.name or '' }}"></div>
                        <div><label>Email</label><input type="email" name="email" value="{{ student.email or '' }}"></div>
                        <div><label>USN / Student ID (optional)</label><input name="usn" value="{{ student.usn or '' }}"></div>
                        <div><label>Course</label><input name="course" value="{{ student.course or '' }}"></div>
                        <div><label>Year</label><input type="number" name="year" min="1" max="8" value="{{ student.year or 1 }}"></div>
                        <div>
                            <label>Category / Main Caste</label>
                            <input name="category" list="edit-main-castes" value="{{ student.category or '' }}">
                            <datalist id="edit-main-castes">{% for c in main_castes %}<option value="{{ c }}">{% endfor %}</datalist>
                        </div>
                        <div>
                            <label>Subcaste (optional)</label>
                            <input name="subcaste" list="edit-subcastes" value="{{ student.subcaste or '' }}" placeholder="e.g. Billava, Vokkaliga, Adi Karnataka">
                            <datalist id="edit-subcastes">{% for sc in all_subcastes %}<option value="{{ sc }}">{% endfor %}</datalist>
                        </div>
                        <div><label>Percentage</label><input type="number" name="percentage" min="0" max="100" step="0.01" value="{{ student.percentage if student.percentage is not none else 0 }}"></div>
                        <div><label>Family Income (₹)</label><input type="number" name="income" min="0" step="1" value="{{ student.income if student.income is not none else 0 }}"></div>
                    </div>
                    <p><button type="submit" class="button button-blue">Save Changes</button> <a class="button button-gray" href="/students">Cancel</a></p>
                </form>
            </div>
        </div>
    </body>
    </html>
    """
    return render_template_string(html, style=STYLE, student=student, error=error, main_castes=MAIN_CASTES, all_subcastes=ALL_SUBCASTES)


# =========================================================
# EXCEL STUDENT IMPORT (ADMIN ONLY)
# =========================================================

@app.route("/import_students", methods=["POST"])
def import_students():
    if session.get("admin_role") == "swb":
        return redirect("/students")
    if "admin_id" not in session:
        return redirect("/")

    uploaded = request.files.get("student_file")
    if not uploaded or not uploaded.filename:
        return redirect("/admin?message=Please select an Excel file.")
    if not uploaded.filename.lower().endswith(".xlsx"):
        return redirect("/admin?message=Please upload an .xlsx Excel file.")

    try:
        workbook = load_workbook(uploaded, read_only=True, data_only=True)
        sheet = workbook.active
        rows = sheet.iter_rows(values_only=True)
        headers_row = next(rows, None)
        if not headers_row:
            workbook.close()
            return redirect("/admin?message=The Excel file is empty.")

        def normalize(value):
            return "".join(ch for ch in str(value or "").strip().lower() if ch.isalnum())

        aliases = {
            "name": {"name", "studentname", "fullname"},
            "email": {"email", "emailaddress", "studentemail"},
            "usn": {"usn", "studentid", "studentnumber", "registrationnumber"},
            "course": {"course", "program", "department"},
            "year": {"year", "studyyear", "academicyear"},
            "category": {"category", "caste", "castecategory"},
            "subcaste": {"subcaste", "subcategory", "castesubcategory"},
            "percentage": {"percentage", "markspercentage", "marks"},
            "income": {"income", "familyincome", "annualfamilyincome"},
        }
        header_positions = {}
        for index, heading in enumerate(headers_row):
            normalized = normalize(heading)
            for field, accepted in aliases.items():
                if normalized in accepted and field not in header_positions:
                    header_positions[field] = index

        # Admin/SWB Excel imports are permissive: every student field may be blank
        # or its column may be omitted. Missing values receive safe defaults below.

        preview = []
        errors = []
        for row_number, row in enumerate(rows, start=2):
            if not row or all(value is None or str(value).strip() == "" for value in row):
                continue
            try:
                item = {field: (row[index] if index < len(row) else None) for field, index in header_positions.items()}
                name = str(item.get("name") or "").strip()
                email = str(item.get("email") or "").strip().lower()
                usn = str(item.get("usn") or "").strip()
                course = str(item.get("course") or "").strip()
                category = str(item.get("category") or "").strip().upper()
                subcaste = str(item.get("subcaste") or "").strip()
                if not email:
                    email = f"excel-student-{uuid.uuid4().hex[:12]}@no-email.invalid"
                try: year = int(float(item.get("year") or 1))
                except (ValueError, TypeError): year = 1
                try: percentage = float(item.get("percentage") or 0)
                except (ValueError, TypeError): percentage = 0
                try: income = float(item.get("income") or 0)
                except (ValueError, TypeError): income = 0
                if year < 1 or year > 10: year = 1
                if percentage < 0 or percentage > 100: percentage = 0
                if income < 0: income = 0
                preview.append({"row": row_number, "name": name, "email": email, "usn": usn,
                                "course": course, "year": year, "category": category,
                                "subcaste": subcaste,
                                "percentage": percentage, "income": income})
            except (ValueError, TypeError, IndexError) as exc:
                errors.append(f"Row {row_number}: {exc}")
        workbook.close()

        if not preview:
            detail = errors[0] if errors else "No student rows were found."
            return redirect("/admin?message=Import preview failed. " + detail.replace(" ", "+"))

        token = uuid.uuid4().hex
        pending_path = os.path.join(UPLOAD_DIR, "student_import_" + token + ".json")
        with open(pending_path, "w", encoding="utf-8") as pending_file:
            json.dump({"students": preview, "errors": errors}, pending_file)
        session["pending_student_import"] = token

        preview_html = """<!doctype html><html><head><title>Preview Student Import</title>{{ style|safe }}</head><body>
        <div class="navbar"><h2>Student Import Preview</h2><a href="/admin">Cancel</a></div><div class="container">
        <h1>Review before importing</h1><p>Valid rows: {{ students|length }}. Existing duplicate email/USN records will be skipped.</p>
        {% if errors %}<div class="alert"><strong>Rows with errors (will not be imported):</strong><ul>{% for error in errors %}<li>{{ error }}</li>{% endfor %}</ul></div>{% endif %}
        <div class="card" style="overflow-x:auto"><table><thead><tr><th>Excel Row</th><th>Name</th><th>Email</th><th>USN</th><th>Course</th><th>Year</th><th>Category</th><th>Percentage</th><th>Income</th></tr></thead><tbody>
        {% for s in students %}<tr><td>{{ s.row }}</td><td>{{ s.name }}</td><td>{{ s.email }}</td><td>{{ s.usn }}</td><td>{{ s.course }}</td><td>{{ s.year }}</td><td>{{ s.category }}</td><td>{{ s.percentage }}</td><td>{{ s.income }}</td></tr>{% endfor %}
        </tbody></table></div><form method="POST" action="/confirm_student_import">{{ csrf_input() }}<button class="button" type="submit">Confirm Import</button> <a class="button" href="/admin">Cancel</a></form></div></body></html>"""
        return render_template_string(preview_html, style=STYLE, students=preview, errors=errors)
    except Exception as exc:
        app.logger.exception("Student Excel import preview failed")
        return redirect("/admin?message=Could not read Excel file. Check that it is a valid .xlsx file.")


@app.route("/confirm_student_import", methods=["POST"])
def confirm_student_import():
    if session.get("admin_role") == "swb":
        return redirect("/students")
    if "admin_id" not in session:
        return redirect("/")
    token = session.pop("pending_student_import", None)
    if not token or not token.isalnum():
        return redirect("/admin?message=Import session expired. Please upload the file again.")
    pending_path = os.path.join(UPLOAD_DIR, "student_import_" + token + ".json")
    if not os.path.isfile(pending_path):
        return redirect("/admin?message=Import preview expired. Please upload the file again.")
    try:
        with open(pending_path, "r", encoding="utf-8") as pending_file:
            payload = json.load(pending_file)
        os.remove(pending_path)
        connection = db()
        imported = 0
        skipped = 0
        for student in payload.get("students", []):
            duplicate = connection.execute(
                "SELECT id FROM students WHERE lower(email)=lower(?) OR (? != '' AND lower(usn)=lower(?))",
                (student["email"], student.get("usn", ""), student.get("usn", ""))
            ).fetchone()
            if duplicate:
                skipped += 1
                continue
            connection.execute("""INSERT INTO students
                (name, email, password, usn, course, year, category, subcaste, percentage, income)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (student["name"], student["email"], "", student["usn"], student["course"],
                 student["year"], student["category"], student.get("subcaste", ""), student["percentage"], student["income"]))
            imported += 1
        connection.commit()
        connection.close()
        message = f"Import complete: {imported} student(s) added, {skipped} duplicate(s) skipped. Imported students need account setup before they can log in."
        return redirect("/admin?message=" + message.replace(" ", "+"))
    except Exception:
        app.logger.exception("Student Excel import confirmation failed")
        return redirect("/admin?message=Import failed. Please check the server console.")


# =========================================================
# EXCEL SCHOLARSHIP IMPORT (ADMIN ONLY)
# =========================================================

@app.route("/import_combined_excel", methods=["POST"])
def import_combined_excel():
    if session.get("admin_role") == "swb":
        return redirect("/students")
    if "admin_id" not in session: return redirect("/")
    file = request.files.get("combined_file")
    if not file or not file.filename.lower().endswith(".xlsx"):
        return redirect("/admin?message=Please+upload+an+.xlsx+workbook")
    token = uuid.uuid4().hex
    try:
        wb = load_workbook(file, data_only=True, read_only=True)
        if "Students" not in wb.sheetnames or "Scholarships" not in wb.sheetnames:
            return redirect("/admin?message=Workbook+must+contain+Students+and+Scholarships+sheets")
        def read_sheet(ws):
            rows = list(ws.iter_rows(values_only=True))
            if not rows: return [], []
            headers = [str(x).strip().lower().replace(" ", "_") if x is not None else "" for x in rows[0]]
            return headers, [dict(zip(headers, row)) for row in rows[1:] if any(v is not None and str(v).strip() for v in row)]
        sh, sr = read_sheet(wb["Students"]); kh, kr = read_sheet(wb["Scholarships"]); wb.close()
        # No student or scholarship data columns are mandatory for Admin/SWB imports.
        # Missing columns and blank cells are handled with safe defaults.
        connection = db()
        students_preview=[]; scholarships_preview=[]
        for r in sr:
            try:
                name=str(r.get("name") or "").strip(); email=str(r.get("email") or "").strip(); usn=str(r.get("usn") or "").strip(); phone=str(r.get("phone") or "").strip()
                if not email: email=f"excel-student-{uuid.uuid4().hex[:12]}@no-email.invalid"
                try: year=int(float(r.get("year") or 1))
                except (ValueError, TypeError): year=1
                try: percentage=float(r.get("percentage") or 0)
                except (ValueError, TypeError): percentage=0
                try: income=float(r.get("income") or 0)
                except (ValueError, TypeError): income=0
                try: earning_members=int(float(r.get("earning_members") or 0))
                except (ValueError, TypeError): earning_members=0
                occupation=str(r.get("occupation") or "").strip()
                family_circumstances=str(r.get("family_circumstances") or "").strip()
                course=str(r.get("course") or ""); category=str(r.get("category") or ""); subcaste=str(r.get("subcaste") or r.get("sub_caste") or "").strip()
                existing=connection.execute("SELECT id FROM students WHERE lower(email)=lower(?) OR (? != '' AND upper(usn)=upper(?))",(email,usn,usn)).fetchone()
                students_preview.append({"name":name,"email":email,"usn":usn,"phone":phone,"course":course,"year":year,"category":category,"subcaste":subcaste,"percentage":percentage,"income":income,"occupation":occupation,"earning_members":earning_members,"family_circumstances":family_circumstances,"duplicate":bool(existing)})
            except (ValueError, TypeError): continue
        for r in kr:
            try:
                name=str(r.get("name") or "").strip()
                if not name: name=f"Unnamed Scholarship {uuid.uuid4().hex[:8]}"
                try: min_percentage=float(r.get("minimum_percentage") or 0)
                except (ValueError, TypeError): min_percentage=0
                try: max_income=float(r.get("maximum_income") or 0)
                except (ValueError, TypeError): max_income=0
                try: amount=float(r.get("amount") or 0)
                except (ValueError, TypeError): amount=0
                existing=connection.execute("SELECT id FROM scholarships WHERE lower(name)=lower(?)",(name,)).fetchone()
                scholarships_preview.append({"name":name,"description":str(r.get("description") or ""),"categories":str(r.get("categories") or ""),"min_percentage":min_percentage,"max_income":max_income,"amount":amount,"duplicate":bool(existing)})
            except (ValueError, TypeError): continue
        connection.close()
        os.makedirs(UPLOAD_DIR,exist_ok=True)
        payload={"students":students_preview,"scholarships":scholarships_preview}
        with open(os.path.join(UPLOAD_DIR,f"combined_import_{token}.json"),"w",encoding="utf-8") as f: json.dump(payload,f)
        session["combined_import_token"]=token
        html="""{{ style|safe }}<div class='container'><div class='card'><h1>Combined Import Preview</h1><h2>Students ({{ students|length }})</h2><ul>{% for x in students %}<li>{{ x.name }} — {{ x.usn }} — {{ 'Duplicate: will skip' if x.duplicate else 'New student' }}</li>{% endfor %}</ul><h2>Scholarships ({{ scholarships|length }})</h2><ul>{% for x in scholarships %}<li>{{ x.name }} — {{ 'Duplicate: will skip' if x.duplicate else 'New scholarship' }}</li>{% endfor %}</ul><form method='POST' action='/confirm_combined_excel'>{{ csrf_input() }}<button class='button' type='submit'>Confirm Combined Import</button></form><p><a href='/admin'>Cancel and return</a></p></div></div>"""
        return render_template_string(html,style=STYLE,students=students_preview,scholarships=scholarships_preview)
    except Exception:
        return redirect("/admin?message=Could+not+read+workbook.+Check+sheet+names+and+column+headings")

@app.route("/confirm_combined_excel", methods=["POST"])
def confirm_combined_excel():
    if session.get("admin_role") == "swb":
        return redirect("/students")
    if "admin_id" not in session: return redirect("/")
    token=session.pop("combined_import_token",None)
    if not token: return redirect("/admin?message=Import+preview+expired")
    path=os.path.join(UPLOAD_DIR,f"combined_import_{token}.json")
    if not os.path.exists(path): return redirect("/admin?message=Import+preview+not+found")
    with open(path,encoding="utf-8") as f: payload=json.load(f)
    connection=db(); sa=ss=sd=kd=0
    try:
        for x in payload["students"]:
            if x["duplicate"] or connection.execute("SELECT 1 FROM students WHERE lower(email)=lower(?) OR (? != '' AND upper(usn)=upper(?))",(x["email"],x.get("usn", ""),x.get("usn", ""))).fetchone(): sd+=1; continue
            connection.execute("INSERT INTO students (name,email,password,usn,course,year,category,subcaste,percentage,income,phone,overall_percentage,occupation,earning_members,family_circumstances) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",(x["name"],x["email"],hash_password("ChangeMe123!"),x["usn"],x["course"],x["year"],x["category"],x.get("subcaste",""),x["percentage"],x["income"],x["phone"],x["percentage"],x.get("occupation",""),x.get("earning_members",0),x.get("family_circumstances",""))); sa+=1
        for x in payload["scholarships"]:
            if x["duplicate"] or connection.execute("SELECT 1 FROM scholarships WHERE lower(name)=lower(?)",(x["name"],)).fetchone(): kd+=1; continue
            connection.execute("INSERT INTO scholarships (name,description,categories,min_percentage,max_income,amount) VALUES (?,?,?,?,?,?)",(x["name"],x["description"],x["categories"],x["min_percentage"],x["max_income"],x["amount"])); ss+=1
        connection.commit()
    except Exception:
        connection.rollback(); connection.close(); return redirect("/admin?message=Import+failed.+No+partial+changes+were+saved")
    connection.close(); os.remove(path)
    return redirect(f"/admin?message=Combined+import+complete:+{sa}+students+added,+{sd}+students+skipped,+{ss}+scholarships+added,+{kd}+scholarships+skipped")

@app.route("/import_scholarships", methods=["POST"])
def import_scholarships():
    if session.get("admin_role") == "swb":
        return redirect("/students")
    if "admin_id" not in session:
        return redirect("/")

    uploaded = request.files.get("scholarship_file")
    if not uploaded or not uploaded.filename:
        return redirect("/admin?message=Please+select+a+scholarship+Excel+file")
    if not uploaded.filename.lower().endswith(".xlsx"):
        return redirect("/admin?message=Please+upload+an+.xlsx+Excel+file")

    try:
        workbook = load_workbook(uploaded, read_only=True, data_only=True)
        sheet = workbook.active
        rows = sheet.iter_rows(values_only=True)
        headings = next(rows, None)
        if not headings:
            workbook.close()
            return redirect("/admin?message=The+scholarship+Excel+file+is+empty")

        def normalize(value):
            return "".join(ch for ch in str(value or "").strip().lower() if ch.isalnum())

        aliases = {
            "name": {"name", "scholarshipname", "title"},
            "description": {"description", "details", "scholarshipdescription"},
            "categories": {"categories", "category", "eligiblecategories", "castecategory"},
            "min_percentage": {"minpercentage", "minimumpercentage", "minimummarks", "minimummarkspercentage"},
            "max_income": {"maxincome", "maximumincome", "familyincome", "maximumfamilyincome"},
            "amount": {"amount", "scholarshipamount", "awardamount"},
        }
        positions = {}
        for index, heading in enumerate(headings):
            normalized = normalize(heading)
            for field, accepted in aliases.items():
                if normalized in accepted and field not in positions:
                    positions[field] = index
        # All scholarship columns are optional for Admin/SWB Excel imports.

        preview, errors = [], []
        for row_number, row in enumerate(rows, start=2):
            if not row or all(value is None or str(value).strip() == "" for value in row):
                continue
            try:
                item = {field: (row[index] if index < len(row) else None) for field, index in positions.items()}
                name = str(item.get("name") or "").strip() or f"Unnamed Scholarship {uuid.uuid4().hex[:8]}"
                description = str(item.get("description") or "").strip()
                categories = str(item.get("categories") or "").strip().upper()
                try: min_percentage = float(item.get("min_percentage") or 0)
                except (ValueError, TypeError): min_percentage = 0
                try: max_income = float(item.get("max_income") or 0)
                except (ValueError, TypeError): max_income = 0
                try: amount = float(item.get("amount") or 0)
                except (ValueError, TypeError): amount = 0
                if not 0 <= min_percentage <= 100: min_percentage = 0
                if max_income < 0: max_income = 0
                if amount < 0: amount = 0
                preview.append({"row": row_number, "name": name, "description": description,
                                "categories": categories, "min_percentage": min_percentage,
                                "max_income": max_income, "amount": amount})
            except (ValueError, TypeError, IndexError) as exc:
                errors.append(f"Row {row_number}: {exc}")
        workbook.close()
        if not preview:
            detail = errors[0] if errors else "No scholarship rows were found"
            return redirect("/admin?message=Import+preview+failed:+" + detail.replace(" ", "+"))

        token = uuid.uuid4().hex
        pending_path = os.path.join(UPLOAD_DIR, "scholarship_import_" + token + ".json")
        os.makedirs(UPLOAD_DIR, exist_ok=True)
        with open(pending_path, "w", encoding="utf-8") as f:
            json.dump({"scholarships": preview, "errors": errors}, f)
        session["pending_scholarship_import"] = token

        html = """<!doctype html><html><head><title>Scholarship Import Preview</title>{{ style|safe }}</head><body>
        <div class="navbar"><h2>Scholarship Import Preview</h2><a href="/admin">Cancel</a></div><div class="container">
        <h1>Review scholarships before importing</h1><p>Valid rows: {{ scholarships|length }}. Scholarships with an existing name will be skipped.</p>
        {% if errors %}<div class="alert"><strong>Rows with errors (not imported):</strong><ul>{% for error in errors %}<li>{{ error }}</li>{% endfor %}</ul></div>{% endif %}
        <div class="card" style="overflow-x:auto"><table><thead><tr><th>Excel Row</th><th>Name</th><th>Description</th><th>Categories</th><th>Minimum %</th><th>Maximum Income</th><th>Amount</th></tr></thead><tbody>
        {% for s in scholarships %}<tr><td>{{ s.row }}</td><td>{{ s.name }}</td><td>{{ s.description }}</td><td>{{ s.categories }}</td><td>{{ s.min_percentage }}</td><td>{{ s.max_income }}</td><td>{{ s.amount }}</td></tr>{% endfor %}
        </tbody></table></div><form method="POST" action="/confirm_scholarship_import">{{ csrf_input() }}<button class="button" type="submit">Confirm Import</button> <a class="button" href="/admin">Cancel</a></form></div></body></html>"""
        return render_template_string(html, style=STYLE, scholarships=preview, errors=errors)
    except Exception:
        app.logger.exception("Scholarship Excel import preview failed")
        return redirect("/admin?message=Could+not+read+Excel+file.+Check+that+it+is+a+valid+.xlsx+file")


@app.route("/confirm_scholarship_import", methods=["POST"])
def confirm_scholarship_import():
    if session.get("admin_role") == "swb":
        return redirect("/students")
    if "admin_id" not in session:
        return redirect("/")
    token = session.pop("pending_scholarship_import", None)
    if not token or not token.isalnum():
        return redirect("/admin?message=Import+session+expired.+Please+upload+the+file+again")
    pending_path = os.path.join(UPLOAD_DIR, "scholarship_import_" + token + ".json")
    if not os.path.isfile(pending_path):
        return redirect("/admin?message=Import+preview+expired.+Please+upload+the+file+again")
    try:
        with open(pending_path, "r", encoding="utf-8") as f:
            payload = json.load(f)
        os.remove(pending_path)
        connection = db()
        imported = skipped = 0
        for scholarship in payload.get("scholarships", []):
            duplicate = connection.execute("SELECT id FROM scholarships WHERE lower(name)=lower(?)", (scholarship["name"],)).fetchone()
            if duplicate:
                skipped += 1
                continue
            connection.execute("""INSERT INTO scholarships
                (name, description, categories, min_percentage, max_income, amount)
                VALUES (?, ?, ?, ?, ?, ?)""",
                (scholarship["name"], scholarship["description"], scholarship["categories"],
                 scholarship["min_percentage"], scholarship["max_income"], scholarship["amount"]))
            imported += 1
        connection.commit()
        connection.close()
        message = f"Scholarship import complete: {imported} added, {skipped} duplicate(s) skipped."
        from urllib.parse import quote_plus
        return redirect("/admin?message=" + quote_plus(message))
    except Exception:
        app.logger.exception("Scholarship Excel import confirmation failed")
        return redirect("/admin?message=Scholarship+import+failed.+Check+the+server+console")


# =========================================================
# ADD SCHOLARSHIP
# =========================================================

@app.route("/add_scholarship", methods=["POST"])
def add_scholarship():
    if session.get("admin_role") == "swb":
        return redirect("/students")

    if "admin_id" not in session:
        return redirect("/")

    name = request.form.get("name", "").strip() or f"Unnamed Scholarship {uuid.uuid4().hex[:8]}"
    description = request.form.get("description", "").strip()
    categories = request.form.get("categories", "").upper()
    try: min_percentage = float(request.form.get("min_percentage") or 0)
    except ValueError: min_percentage = 0
    try: max_income = float(request.form.get("max_income") or 0)
    except ValueError: max_income = 0
    try: amount = float(request.form.get("amount") or 0)
    except ValueError: amount = 0

    connection = db()

    connection.execute("""
        INSERT INTO scholarships
        (
            name,
            description,
            categories,
            min_percentage,
            max_income,
            amount
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        name,
        description,
        categories,
        min_percentage,
        max_income,
        amount
    ))

    connection.commit()
    connection.close()

    return redirect(
        "/admin?message=Scholarship added successfully!"
    )


# =========================================================
# EDIT SCHOLARSHIP
# =========================================================

@app.route("/edit_scholarship/<int:scholarship_id>", methods=["GET", "POST"])
def edit_scholarship(scholarship_id):
    if session.get("admin_role") == "swb":
        return redirect("/students")

    if "admin_id" not in session:
        return redirect("/")

    connection = db()

    scholarship = connection.execute("""
        SELECT * FROM scholarships
        WHERE id=?
    """, (scholarship_id,)).fetchone()

    if not scholarship:

        connection.close()

        return redirect(
            "/admin?message=Scholarship not found."
        )

    if request.method == "POST":

        name = request.form.get("name", "").strip() or scholarship["name"] or f"Unnamed Scholarship {scholarship_id}"
        description = request.form.get("description", "").strip()
        categories = request.form.get("categories", "").upper()
        try: min_percentage = float(request.form.get("min_percentage") or 0)
        except ValueError: min_percentage = 0
        try: max_income = float(request.form.get("max_income") or 0)
        except ValueError: max_income = 0
        try: amount = float(request.form.get("amount") or 0)
        except ValueError: amount = 0

        connection.execute("""
            UPDATE scholarships
            SET
                name=?,
                description=?,
                categories=?,
                min_percentage=?,
                max_income=?,
                amount=?
            WHERE id=?
        """, (
            name,
            description,
            categories,
            min_percentage,
            max_income,
            amount,
            scholarship_id
        ))

        connection.commit()
        connection.close()

        return redirect(
            "/admin?message=Scholarship updated successfully!"
        )

    connection.close()

    html = """

<!DOCTYPE html>

<html>

<head>

<title>Edit Scholarship</title>

{{ style|safe }}

</head>

<body>

<div class="navbar">

<h2>🎓 Edit Scholarship</h2>

<a href="/admin">
Back to Admin
</a>

</div>

<div class="container">

<div class="card">

<h2>Edit Scholarship</h2>

<form method="POST">{{ csrf_input() }}

<label>
Scholarship Name
</label>

<input
type="text"
name="name"
value="{{ scholarship.name }}"
>


<label>
Description
</label>

<textarea
name="description"
>{{ scholarship.description }}</textarea>


<label>
Eligible Categories
</label>

<input
type="text"
name="categories"
value="{{ scholarship.categories }}"
>


<label>
Minimum Percentage
</label>

<input
type="number"
name="min_percentage"
value="{{ scholarship.min_percentage }}"
min="0"
max="100"
step="0.01"
>


<label>
Maximum Family Income
</label>

<input
type="number"
name="max_income"
value="{{ scholarship.max_income }}"
min="0"
step="1"
>


<label>
Scholarship Amount
</label>

<input
type="number"
name="amount"
value="{{ scholarship.amount }}"
min="0"
step="1"
>


<button type="submit" class="button-green">
UPDATE SCHOLARSHIP
</button>

<a
href="/admin"
class="button button-gray"
>
CANCEL
</a>

</form>

</div>

</div>

</body>

</html>

"""

    return render_template_string(
        html,
        style=STYLE,
        scholarship=scholarship
    )


# =========================================================
# DELETE SCHOLARSHIP
# =========================================================

@app.route("/delete_scholarship/<int:scholarship_id>", methods=["POST"])
def delete_scholarship(scholarship_id):
    if not is_admin():
        return redirect("/students" if is_swb() else "/")

    connection = db()
    sch = connection.execute("SELECT name FROM scholarships WHERE id=?", (scholarship_id,)).fetchone()

    # Remove applications belonging to this scholarship
    connection.execute("""
        DELETE FROM applications
        WHERE scholarship_id=?
    """, (scholarship_id,))

    # Remove scholarship
    connection.execute("""
        DELETE FROM scholarships
        WHERE id=?
    """, (scholarship_id,))

    connection.commit()
    connection.close()
    log_audit_event("scholarship_deleted", f"Deleted scholarship #{scholarship_id} ({sch['name'] if sch else ''})")

    return redirect(
        "/admin?message=Scholarship deleted successfully!"
    )


# =========================================================
# APPROVE
# =========================================================

@app.route("/approve/<int:application_id>", methods=["POST"])
def approve(application_id):

    if not is_admin():
        return redirect("/students" if is_swb() else "/")

    connection = db()

    connection.execute("""
        UPDATE applications
        SET
            status='Approved',
            remarks='Application approved by administrator.'
        WHERE id=?
    """, (application_id,))

    connection.commit()
    connection.close()
    log_audit_event("application_approved", f"Approved application #{application_id}")

    return redirect("/admin?message=Application approved.")


# =========================================================
# REJECT
# =========================================================

@app.route("/reject/<int:application_id>", methods=["POST"])
def reject(application_id):

    if not is_admin():
        return redirect("/students" if is_swb() else "/")

    connection = db()

    connection.execute("""
        UPDATE applications
        SET
            status='Rejected',
            remarks='Application rejected by administrator.'
        WHERE id=?
    """, (application_id,))

    connection.commit()
    connection.close()
    log_audit_event("application_rejected", f"Rejected application #{application_id}")

    return redirect("/admin?message=Application rejected.")

# =========================================================
# STUDENT REGISTRATION
# =========================================================

@app.route("/register", methods=["GET", "POST"])
def register():

    error = None

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        email = request.form["email"].strip()
        password = request.form["password"]
        usn = request.form.get("usn", "").strip()
        course = request.form["course"]
        year = request.form["year"]
        category = request.form["category"]
        subcaste = request.form.get("subcaste", "").strip()
        phone = request.form.get("phone", "").strip()
        marks_obtained = float(request.form["marks_obtained"])
        max_marks = float(request.form["max_marks"])
        subject_count = int(request.form["subject_count"])
        income = float(request.form["income"])
        occupation = request.form.get("occupation", "").strip()
        earning_members = int(request.form.get("earning_members") or 0)
        family_circumstances = request.form.get("family_circumstances", "").strip()
        signature = request.files.get("signature")
        if not name or not usn or not phone:
            return render_template_string("<h3>Name, USN and phone number are required for student registration. <a href='/register'>Go back</a></h3>")
        if len(password) < MIN_PASSWORD_LENGTH:
            return render_template_string(f"<h3>Password must be at least {MIN_PASSWORD_LENGTH} characters long. <a href='/register'>Go back</a></h3>")
        if not signature or not signature.filename:
            return render_template_string("<h3>Please upload your signature image. <a href='/register'>Go back</a></h3>")
        if max_marks <= 0 or marks_obtained < 0 or marks_obtained > max_marks or subject_count < 1:
            return render_template_string("<h3>Marks must be valid and obtained marks cannot exceed maximum marks. <a href='/register'>Go back</a></h3>")
        signature_ext = signature.filename.rsplit(".", 1)[-1].lower() if "." in signature.filename else ""
        if signature_ext not in {"jpg", "jpeg", "png"}:
            return render_template_string("<h3>Signature must be JPG, JPEG, or PNG. <a href='/register'>Go back</a></h3>")
        percentage = round((marks_obtained / max_marks) * 100, 2)
        os.makedirs(UPLOAD_DIR, exist_ok=True)
        signature_filename = f"signature_{uuid.uuid4().hex}.{signature_ext}"
        signature.save(os.path.join(UPLOAD_DIR, signature_filename))

        connection = db()

        existing = connection.execute("""
            SELECT * FROM students
            WHERE lower(email)=lower(?) OR (? != '' AND upper(usn)=upper(?))
        """, (email, usn, usn)).fetchone()

        if existing:

            connection.close()

            error = "Email or USN already registered."

        else:

            connection.execute("""
                INSERT INTO students
                (
                    name,
                    email,
                    password,
                    usn,
                    course,
                    year,
                    category,
                    subcaste,
                    percentage,
                    income, phone, signature_filename, marks_obtained, max_marks, average_marks, subject_count, overall_percentage, occupation, earning_members, family_circumstances
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                name,
                email,
                hash_password(password),
                usn,
                course,
                year,
                category,
                subcaste,
                percentage,
                income, phone, signature_filename, marks_obtained, max_marks, round(marks_obtained / subject_count, 2), subject_count, percentage, occupation, earning_members, family_circumstances
            ))

            connection.commit()
            connection.close()

            return redirect(
                "/?message=Registration successful. Please login."
            )

    html = """

<!DOCTYPE html>

<html>

<head>

<title>Student Registration</title>

{{ style|safe }}

</head>

<body>

<div class="navbar">

<h2><span class="brand-logo-badge"><img src="{{ logo_url }}" alt="SMVITM Logo"></span> SMVITM Scholarship Portal</h2>

<a href="/">
Back to Login
</a>

</div>


<div class="container">

<div class="card">

<h1>
Student Registration
</h1>

<p style="color:#666;">
Create your student account to check scholarship eligibility
and apply for scholarships.
</p>


{% if error %}

<div class="error">
{{ error }}
</div>

{% endif %}


<form method="POST" enctype="multipart/form-data">{{ csrf_input() }}


<h3>Personal Information</h3>

<div class="form-grid">

<div>

<label>
Full Name (optional)
</label>

<input
type="text"
name="name"
placeholder="Enter full name"
required
>


<label>
Phone Number (mandatory)
</label>
<input type="tel" name="phone" pattern="[0-9+() -]{7,20}" placeholder="Enter phone number" required>

<label>
Signature Image (mandatory)
</label>
<input type="file" name="signature" accept=".jpg,.jpeg,.png" required>

<label>
Email
</label>

<input
type="email"
name="email"
placeholder="Enter email address"
required
>


<label>
Password
</label>

<input
type="password"
name="password"
placeholder="Create password"
required
>


<label>
USN (mandatory)
</label>

<input
type="text"
name="usn"
placeholder="Example: 4XX21CS001"
required
>

</div>


<div>

<label>
Course
</label>

<input
type="text"
name="course"
placeholder="Example: B.E Computer Science"
required
>


<label>
Year
</label>

<select name="year" required>

<option value="">
Select Year
</option>

<option value="1">
1st Year
</option>

<option value="2">
2nd Year
</option>

<option value="3">
3rd Year
</option>

<option value="4">
4th Year
</option>

</select>


<label>
Category / Main Caste
</label>

<select name="category" required>

<option value="">
Select Category
</option>

{% for c in main_castes %}
<option value="{{ c }}">
{{ c }}
</option>
{% endfor %}

</select>


<label>Subcaste (optional)</label>
<input type="text" name="subcaste" list="reg-subcastes" placeholder="Optional: e.g. Billava, Vokkaliga, Adi Karnataka">
<datalist id="reg-subcastes">{% for sc in all_subcastes %}<option value="{{ sc }}">{% endfor %}</datalist>


<label>Marks Obtained</label>
<input type="number" name="marks_obtained" min="0" step="0.01" placeholder="Example: 420" required>

<label>Maximum Marks</label>
<input type="number" name="max_marks" min="1" step="0.01" placeholder="Example: 500" required>

<label>Number of Subjects</label>
<input type="number" name="subject_count" min="1" max="30" step="1" placeholder="Example: 5" required>
<p>Average marks = marks obtained ÷ number of subjects. Percentage = marks obtained ÷ maximum marks × 100.</p>


<label>Parent / Guardian Occupation</label>
<input type="text" name="occupation" placeholder="Enter occupation">
<label>Number of Earning Family Members</label>
<input type="number" name="earning_members" min="0" max="30" value="0">
<label>Family Circumstances</label>
<textarea name="family_circumstances" rows="4" placeholder="Describe relevant family circumstances"></textarea>

<label>
Annual Family Income
</label>

<input
type="number"
name="income"
min="0"
step="1"
placeholder="Example: 250000"
required
>

</div>

</div>


<br>

<button
type="submit"
class="button-green"
style="width:100%;"
>
CREATE ACCOUNT
</button>


</form>

</div>

</div>

</body>

</html>

"""

    return render_template_string(
        html,
        style=STYLE,
        error=error,
        main_castes=MAIN_CASTES,
        all_subcastes=ALL_SUBCASTES
    )


# =========================================================
# CHANGE PASSWORD & BACKEND API ENDPOINTS
# =========================================================

@app.route("/change-password", methods=["GET", "POST"])
def change_password():
    if "student_id" not in session and "admin_id" not in session:
        return redirect("/")

    is_student_user = "student_id" in session and "admin_id" not in session
    forced = bool(session.get("must_change_password")) or request.args.get("forced") == "1"
    back_url = "/student" if is_student_user else ("/students" if session.get("admin_role") == "swb" else "/admin")
    message = None
    error = None

    if request.method == "POST":
        current_pw = request.form.get("current_password", "")
        new_pw = request.form.get("new_password", "")
        confirm_pw = request.form.get("confirm_password", "")
        ok, pw_err = validate_password_strength(new_pw)

        if not current_pw or not new_pw or not confirm_pw:
            error = "All password fields are required."
        elif not ok:
            error = pw_err
        elif new_pw != confirm_pw:
            error = "New password and confirmation do not match."
        elif new_pw == current_pw:
            error = "New password must be different from your current password."
        else:
            connection = db()
            if is_student_user:
                row = connection.execute("SELECT id, email, password FROM students WHERE id=?", (session["student_id"],)).fetchone()
                table = "students"
                role = "student"
            else:
                row = connection.execute("SELECT id, email, password FROM admins WHERE id=?", (session["admin_id"],)).fetchone()
                table = "admins"
                role = session.get("admin_role", "admin")

            if not row or not verify_password(row["password"], current_pw):
                error = "Current password is incorrect."
            else:
                connection.execute(
                    f"UPDATE {table} SET password=?, must_change_password=0 WHERE id=?",
                    (hash_password(new_pw), row["id"]),
                )
                connection.commit()
                session["must_change_password"] = False
                forced = False
                log_audit_event("password_changed", "User changed own password", role, row["id"], row["email"])
                message = "Password updated successfully. You now have full access to your dashboard."
            connection.close()

    return render_template_string("""{{ style|safe }}
    <div class="navbar">
      <div class="navbar-brand">
        <h2><span class="brand-logo-badge"><img src="{{ logo_url }}" alt="SMVITM Logo"></span> SMVITM</h2>
        <span class="navbar-brand-sub">Account Security</span>
      </div>
      <div class="navbar-right">
        {% if not forced %}<a href="{{ back_url }}">Back to Dashboard</a>{% endif %}
        <a href="/logout">Logout</a>
      </div>
    </div>
    <div class="container" style="max-width:540px;margin-top:36px;">
      <div class="card">
        <h1>{{ "Set Your Personal Password" if forced else "Change Password" }}</h1>
        {% if forced %}
        <div style="margin:12px 0;padding:12px 14px;border-radius:10px;background:#fef9c3;border:1px solid #facc15;font-size:0.88rem;color:#713f12;">
          <strong>First-Time Sign-In Security:</strong> Your account was created with a temporary password. Please set a private personal password before continuing.
        </div>
        {% endif %}
        <p style="color:var(--text-secondary);">Minimum {{ min_len }} characters, including at least one letter and one number.</p>
        {% if message %}<div class="alert">{{ message }}</div>{% endif %}
        {% if error %}<div class="error">{{ error }}</div>{% endif %}
        <form method="POST">{{ csrf_input() }}
          <label>Current Password</label>
          <input type="password" name="current_password" required>
          <label>New Password</label>
          <input type="password" name="new_password" minlength="{{ min_len }}" required>
          <label>Confirm New Password</label>
          <input type="password" name="confirm_password" minlength="{{ min_len }}" required>
          <div style="display:flex;gap:10px;margin-top:8px;">
            <button type="submit" class="button button-blue">Update Password</button>
            {% if not forced %}
              <a href="{{ back_url }}" class="button button-gray">Cancel</a>
            {% else %}
              <a href="{{ back_url }}" class="button button-green">Continue to Dashboard</a>
            {% endif %}
          </div>
        </form>
      </div>
    </div>""", style=STYLE, back_url=back_url, message=message, error=error, min_len=MIN_PASSWORD_LENGTH, forced=forced)


@app.route("/api/health")
def api_health():
    connection = db()
    try:
        connection.execute("SELECT 1").fetchone()
        return jsonify({"status": "ok", "database": "connected"})
    finally:
        connection.close()


@app.route("/api/auth/me")
def api_auth_me():
    if "student_id" in session:
        return jsonify({
            "authenticated": True,
            "role": "student",
            "id": session["student_id"],
            "name": session.get("student_name", ""),
        })
    if "admin_id" in session:
        return jsonify({
            "authenticated": True,
            "role": session.get("admin_role", "admin"),
            "id": session["admin_id"],
            "name": session.get("admin_name", ""),
        })
    return jsonify({"authenticated": False}), 401


@app.route("/api/scholarships")
def api_scholarships():
    if "student_id" not in session and "admin_id" not in session:
        return jsonify({"error": "Authentication required"}), 401
    connection = db()
    try:
        rows = connection.execute(
            "SELECT id, name, description, categories, min_percentage, max_income, amount FROM scholarships ORDER BY id DESC"
        ).fetchall()
        return jsonify({"scholarships": [dict(row) for row in rows]})
    finally:
        connection.close()


# =========================================================
# ADMIN ACCOUNTS & SECURITY AUDIT LOGS
# =========================================================

@app.route("/admin/manage-admins", methods=["GET", "POST"])
def manage_admins():
    if not is_admin():
        return redirect("/students" if is_swb() else "/")

    conn = db()
    message = ""
    error = ""

    if request.method == "POST":
        action = request.form.get("action", "").strip()
        if action == "rotate_code":
            new_code = rotate_admin_invite_code(conn)
            log_audit_event("invite_code_rotated", "Admin rotated the Admin Invite Code")
            message = f"New Admin Invite Code generated: {new_code}"
        elif action in ("approve", "reject", "delete"):
            try:
                target_id = int(request.form.get("admin_id", "0"))
            except ValueError:
                target_id = 0
            target = conn.execute("SELECT id, email, status FROM admins WHERE id=? AND lower(role)='admin'", (target_id,)).fetchone()
            if not target:
                error = "Administrator account not found."
            elif target_id == session.get("admin_id") and action in ("reject", "delete"):
                error = "You cannot decline or remove your own currently signed-in account."
            elif action == "approve":
                conn.execute("UPDATE admins SET status='active' WHERE id=?", (target_id,))
                conn.commit()
                log_audit_event("admin_approved", f"Approved admin account {target['email']}")
                message = f"Approved administrator account: {target['email']}"
            elif action == "reject":
                conn.execute("UPDATE admins SET status='rejected' WHERE id=?", (target_id,))
                conn.commit()
                log_audit_event("admin_rejected", f"Declined admin account {target['email']}")
                message = f"Declined administrator account: {target['email']}"
            elif action == "delete":
                conn.execute("DELETE FROM admins WHERE id=?", (target_id,))
                conn.commit()
                log_audit_event("admin_deleted", f"Removed admin account {target['email']}")
                message = f"Removed administrator account: {target['email']}"

    invite_code = get_or_create_admin_invite_code(conn)
    admins = conn.execute(
        """SELECT id, name, email, COALESCE(phone,'') AS phone, COALESCE(designation,'') AS designation,
                  COALESCE(staff_id,'') AS staff_id, COALESCE(status,'active') AS status,
                  COALESCE(created_at,'') AS created_at
           FROM admins WHERE lower(role)='admin' ORDER BY CASE status WHEN 'pending' THEN 0 WHEN 'active' THEN 1 ELSE 2 END, id"""
    ).fetchall()
    conn.close()

    return render_template_string("""{{ style|safe }}
    <div class="navbar">
      <div class="navbar-brand">
        <h2><span class="brand-logo-badge"><img src="{{ logo_url }}" alt="SMVITM Logo"></span> SMVITM</h2>
        <span class="navbar-brand-sub">Administrator Management</span>
      </div>
      <div class="navbar-right">
        <a href="/admin">Admin Dashboard</a>
        <a href="/admin/audit-logs">Audit Logs</a>
        <a href="/change-password">Change Password</a>
        <a href="/logout">Logout</a>
      </div>
    </div>
    <div class="container">
      <h1>Administrator Accounts &amp; Approvals</h1>
      <p style="color:var(--text-secondary);">Review new administrator signup requests, manage active administrators, and control the college Admin Invite Code.</p>
      {% if message %}<div class="alert">{{ message }}</div>{% endif %}
      {% if error %}<div class="error">{{ error }}</div>{% endif %}

      <div class="card">
        <h3>Admin Invite Code</h3>
        <p style="color:var(--text-secondary);font-size:0.9rem;">
          Share this code privately with authorized SMVITM staff who need instant activation on <a href="/register/admin" class="forgot-link">/register/admin</a>. Without this code, new admin signups remain <strong>Pending</strong> until approved below.
        </p>
        <div style="display:flex;align-items:center;gap:14px;flex-wrap:wrap;margin-top:10px;">
          <code style="font-size:1.15rem;font-weight:800;letter-spacing:1px;padding:10px 18px;border-radius:10px;background:#f1f5f9;border:1px solid #cbd5e1;color:#0f294a;">{{ invite_code }}</code>
          <form method="POST" style="margin:0;">{{ csrf_input() }}
            <input type="hidden" name="action" value="rotate_code">
            <button type="submit" class="button button-blue" onclick="return confirm('Generate a new Admin Invite Code? The previous code will stop working immediately.');">Regenerate Code</button>
          </form>
        </div>
      </div>

      <div class="card" style="overflow-x:auto;">
        <h3>All Administrator Accounts ({{ admins|length }})</h3>
        <table>
          <tr><th>Name</th><th>Email</th><th>Staff ID</th><th>Designation</th><th>Phone</th><th>Status</th><th>Actions</th></tr>
          {% for a in admins %}
          <tr>
            <td><strong>{{ a.name }}</strong>{% if a.id == current_id %} <span style="font-size:0.74rem;color:var(--royal-600);">(You)</span>{% endif %}</td>
            <td>{{ a.email }}</td>
            <td>{{ a.staff_id or '—' }}</td>
            <td>{{ a.designation or '—' }}</td>
            <td>{{ a.phone or '—' }}</td>
            <td>
              {% if a.status == 'pending' %}
                <span style="padding:4px 10px;border-radius:999px;background:#fef3c7;color:#92400e;font-weight:700;font-size:0.8rem;">Pending Approval</span>
              {% elif a.status == 'active' %}
                <span style="padding:4px 10px;border-radius:999px;background:#dcfce7;color:#166534;font-weight:700;font-size:0.8rem;">Active</span>
              {% else %}
                <span style="padding:4px 10px;border-radius:999px;background:#fee2e2;color:#991b1b;font-weight:700;font-size:0.8rem;">Declined</span>
              {% endif %}
            </td>
            <td style="white-space:nowrap;">
              <form method="POST" style="display:inline;">{{ csrf_input() }}
                <input type="hidden" name="admin_id" value="{{ a.id }}">
                {% if a.status != 'active' %}
                  <button type="submit" name="action" value="approve" class="button button-green">Approve</button>
                {% endif %}
                {% if a.status == 'pending' and a.id != current_id %}
                  <button type="submit" name="action" value="reject" class="button button-orange">Decline</button>
                {% endif %}
                {% if a.id != current_id %}
                  <button type="submit" name="action" value="delete" class="button button-red" onclick="return confirm('Remove this administrator account?');">Remove</button>
                {% endif %}
              </form>
            </td>
          </tr>
          {% endfor %}
        </table>
      </div>
      <p><a class="button button-gray" href="/admin">Back to Dashboard</a></p>
    </div>""", style=STYLE, admins=admins, invite_code=invite_code, message=message, error=error, current_id=session.get("admin_id"))


@app.route("/admin/audit-logs")
def admin_audit_logs():
    if not is_admin():
        return redirect("/students" if is_swb() else "/")
    conn = db()
    logs = conn.execute(
        "SELECT action, details, user_role, user_email, ip_address, created_at FROM audit_logs ORDER BY id DESC LIMIT 150"
    ).fetchall()
    conn.close()
    return render_template_string("""{{ style|safe }}
    <div class="navbar">
      <div class="navbar-brand">
        <h2><span class="brand-logo-badge"><img src="{{ logo_url }}" alt="SMVITM Logo"></span> SMVITM</h2>
        <span class="navbar-brand-sub">Security &amp; Audit Logs</span>
      </div>
      <div class="navbar-right">
        <a href="/admin">Admin Dashboard</a>
        <a href="/admin/manage-admins">Admins</a>
        <a href="/change-password">Change Password</a>
        <a href="/logout">Logout</a>
      </div>
    </div>
    <div class="container">
      <h1>Security &amp; Activity Audit Log</h1>
      <p style="color:var(--text-secondary);">Recent authentication, password, admin, SWB, and scholarship management events (latest 150 entries).</p>
      <div class="card" style="overflow-x:auto;">
        {% if logs %}
        <table>
          <tr><th>Timestamp (UTC)</th><th>Action</th><th>Role</th><th>User Email</th><th>Details</th><th>IP</th></tr>
          {% for log in logs %}
          <tr>
            <td style="white-space:nowrap;font-size:0.82rem;">{{ log.created_at }}</td>
            <td><code>{{ log.action }}</code></td>
            <td>{{ log.user_role }}</td>
            <td>{{ log.user_email or '—' }}</td>
            <td>{{ log.details }}</td>
            <td style="font-size:0.82rem;">{{ log.ip_address }}</td>
          </tr>
          {% endfor %}
        </table>
        {% else %}
        <p style="color:var(--text-secondary);">No audit events recorded yet.</p>
        {% endif %}
      </div>
      <p><a class="button button-gray" href="/admin">Back to Dashboard</a></p>
    </div>""", style=STYLE, logs=logs)


# =========================================================
# LOGOUT
# =========================================================

@app.route("/logout")
def logout():

    session.clear()

    return redirect("/")


@app.route("/healthz")
def healthz():
    return jsonify({"status": "ok"}), 200


# Ensure database tables and upload directory exist when loaded by a WSGI server (e.g. Gunicorn).
create_database()


# =========================================================
# START APPLICATION
# =========================================================

if __name__ == "__main__":

    print("")
    print("==========================================")
    print(" SMVITM SCHOLARSHIP MANAGEMENT PORTAL")
    print("==========================================")
    print("")
    print("Open your browser:")
    print("http://127.0.0.1:5000")
    print("")
    print("Student Registration: http://127.0.0.1:5000/register")
    print("Admin Registration:   http://127.0.0.1:5000/register/admin")
    print("Forgot Password:      http://127.0.0.1:5000/forgot-password")
    print("")
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")