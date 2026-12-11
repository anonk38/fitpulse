"""
FitPulse - Pro Edition  |  Flask backend

Configuration (all optional, set as environment variables):
  FITPULSE_SECRET_KEY          Flask session signing key. If unset, a random key is generated once
                               and stored in ".secret_key" next to this file.
  FITPULSE_ADMIN_PASSWORD      Password used when the admin account is first created (default: 1234).
  FITPULSE_ADMIN_RECOVERY_KEY  Enables the "forgot admin password" form on /admin. Disabled if unset.
  FITPULSE_COOKIE_SECURE       Set to 1 when the site is served over HTTPS (adds the Secure cookie flag).
  FITPULSE_PROXY_HOPS          Number of reverse proxies in front of the app (so rate limiting sees real IPs).
  FITPULSE_DB                  Path of the SQLite file (default: physique.db next to this file).

Command line:
  python flask_app.py              run the development server on port 5000
  python flask_app.py reset-admin  set a new admin password directly in the database
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlparse

from flask import (Flask, jsonify, make_response, redirect, render_template_string,
                   request, send_file, session)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.environ.get('FITPULSE_DB', os.path.join(BASE_DIR, 'physique.db'))
HTML_FILE = os.path.join(BASE_DIR, 'index.html')
SECRET_FILE = os.path.join(BASE_DIR, '.secret_key')

# Admin password recovery is only possible when this key is provided by the server owner.
ADMIN_RECOVERY_KEY = os.environ.get('FITPULSE_ADMIN_RECOVERY_KEY', '')
DEFAULT_ADMIN_PASSWORD = os.environ.get('FITPULSE_ADMIN_PASSWORD', '1234')

USERNAME_RE = re.compile(r'^[a-z0-9_.\-]{3,32}$')
DATE_RE = re.compile(r'^\d{4}-\d{2}-\d{2}$')
LEGACY_HASH_RE = re.compile(r'^[0-9a-f]{64}$')
MIN_PASSWORD_LEN = 4
MAX_PASSWORD_LEN = 128
ADMIN_SESSION_SECONDS = 2 * 60 * 60


def load_secret_key():
    env_key = os.environ.get('FITPULSE_SECRET_KEY')
    if env_key:
        return env_key
    try:
        with open(SECRET_FILE, 'r') as f:
            stored = f.read().strip()
        if stored:
            return stored
    except OSError:
        pass
    key = secrets.token_hex(32)
    try:
        fd = os.open(SECRET_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write(key)
    except FileExistsError:  # another worker created it first
        with open(SECRET_FILE, 'r') as f:
            key = f.read().strip()
    except OSError:
        pass  # read-only file system: fall back to a per-process key
    return key


app = Flask(__name__)
app.secret_key = load_secret_key()
# 10-year permanent sessions
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=3650)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('FITPULSE_COOKIE_SECURE', '0') == '1'
app.config['MAX_CONTENT_LENGTH'] = 4 * 1024 * 1024

_proxy_hops = int(os.environ.get('FITPULSE_PROXY_HOPS', '0') or 0)
if _proxy_hops > 0:
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=_proxy_hops, x_proto=_proxy_hops, x_host=_proxy_hops)


# ---------------------------------------------------------------- helpers
def bd_now():
    """Current Bangladesh time (UTC+6)."""
    return datetime.now(timezone.utc) + timedelta(hours=6)


def get_bd_time_str():
    return bd_now().strftime("%Y-%m-%d %I:%M %p")


def calc_age(dob_str, today=None):
    """Exact age in whole years from a YYYY-MM-DD string."""
    today = today or bd_now().date()
    born = datetime.strptime(dob_str, '%Y-%m-%d').date()
    years = today.year - born.year - ((today.month, today.day) < (born.month, born.day))
    return max(0, years)


def safe_json(text, fallback):
    try:
        value = json.loads(text) if text else fallback
    except (TypeError, ValueError):
        return fallback
    return value if isinstance(value, type(fallback)) else fallback


def hash_password(password):
    return generate_password_hash(password, method='pbkdf2:sha256:600000')


def is_legacy_hash(stored):
    return bool(stored and LEGACY_HASH_RE.match(stored))


def verify_password(stored, password):
    """Checks a password against a modern salted hash or a legacy unsalted SHA-256 hash."""
    if not stored or len(password) > 1024:
        return False
    if is_legacy_hash(stored):
        return hmac.compare_digest(stored, hashlib.sha256(password.encode()).hexdigest())
    try:
        return check_password_hash(stored, password)
    except ValueError:
        return False


def valid_new_password(password):
    return MIN_PASSWORD_LEN <= len(password) <= MAX_PASSWORD_LEN


# ---------------------------------------------------------------- rate limiting
class RateLimiter:
    """Small in-memory sliding-window limiter (per worker process)."""

    def __init__(self):
        self._hits = {}
        self._lock = threading.Lock()

    def _recent(self, key, window, now):
        return [t for t in self._hits.get(key, []) if now - t < window]

    def blocked(self, key, limit, window):
        now = time.time()
        with self._lock:
            recent = self._recent(key, window, now)
            self._hits[key] = recent
            return len(recent) >= limit

    def record(self, key, window=3600):
        now = time.time()
        with self._lock:
            recent = self._recent(key, window, now)
            recent.append(now)
            self._hits[key] = recent
            if len(self._hits) > 5000:
                self._hits = {k: v for k, v in self._hits.items() if v and now - v[-1] < window}

    def reset(self, key):
        with self._lock:
            self._hits.pop(key, None)


limiter = RateLimiter()
LOGIN_LIMIT, LOGIN_WINDOW = 8, 600
REGISTER_LIMIT, REGISTER_WINDOW = 30, 3600


def client_ip():
    return request.remote_addr or 'unknown'


def too_many_response():
    return jsonify({"status": "error", "code": "rate_limited",
                    "message": "Too many attempts. Please wait a few minutes and try again."}), 429


# ---------------------------------------------------------------- database
def init_db():
    os.makedirs(os.path.dirname(DB_FILE) or '.', exist_ok=True)
    conn = sqlite3.connect(DB_FILE, timeout=10)
    try:
        c = conn.cursor()
        c.execute('''
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password TEXT NOT NULL,
                profile TEXT NOT NULL,
                customFoodDB TEXT NOT NULL,
                history TEXT NOT NULL
            )
        ''')
        existing = {row[1] for row in c.execute('PRAGMA table_info(users)')}
        for column, ddl in (('latitude', 'REAL'), ('longitude', 'REAL'), ('altitude', 'REAL'),
                            ('last_location_update', 'TEXT'), ('rev', 'INTEGER NOT NULL DEFAULT 0')):
            if column not in existing:
                c.execute(f'ALTER TABLE users ADD COLUMN {column} {ddl}')
        c.execute('''
            CREATE TABLE IF NOT EXISTS admin_config (
                key TEXT PRIMARY KEY,
                val TEXT NOT NULL
            )
        ''')
        if not c.execute('SELECT 1 FROM admin_config WHERE key = ?', ('admin_pass',)).fetchone():
            c.execute('INSERT INTO admin_config (key, val) VALUES (?, ?)',
                      ('admin_pass', hash_password(DEFAULT_ADMIN_PASSWORD)))
        conn.commit()
    finally:
        conn.close()


init_db()  # runs once when the app is loaded, not on every request


@contextmanager
def db():
    conn = sqlite3.connect(DB_FILE, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_admin_pass_hash():
    with db() as conn:
        row = conn.execute('SELECT val FROM admin_config WHERE key = ?', ('admin_pass',)).fetchone()
    return row['val'] if row else None


def set_admin_pass(new_password):
    with db() as conn:
        conn.execute('INSERT OR REPLACE INTO admin_config (key, val) VALUES (?, ?)',
                     ('admin_pass', hash_password(new_password)))


def user_payload(row):
    return {
        "profile": safe_json(row['profile'], {}),
        "customFoodDB": safe_json(row['customFoodDB'], []),
        "history": safe_json(row['history'], {}),
    }


# ---------------------------------------------------------------- request hooks
@app.before_request
def reject_cross_site_posts():
    """CSRF defence in depth: a state-changing request must come from this site."""
    if request.method in ('GET', 'HEAD', 'OPTIONS'):
        return None
    source = request.headers.get('Origin') or request.headers.get('Referer')
    if not source:
        return None
    allowed = {request.host.lower()}
    forwarded_host = request.headers.get('X-Forwarded-Host')
    if forwarded_host:
        allowed.add(forwarded_host.split(',')[0].strip().lower())
    if urlparse(source).netloc.lower() not in allowed:
        return jsonify({"status": "error", "message": "Cross-site request blocked"}), 403
    return None


@app.after_request
def add_security_headers(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('Referrer-Policy', 'same-origin')
    if request.path.startswith('/admin') or request.path.startswith('/api/'):
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Cache-Control'] = 'no-store'
    return response


# ---------------------------------------------------------------- public pages
@app.route('/')
def home():
    return send_file(HTML_FILE, mimetype='text/html')


@app.route('/manifest.json')
def manifest():
    manifest_data = {
        "name": "FitPulse - Pro Edition",
        "short_name": "FitPulse",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#0b0f0c",
        "theme_color": "#84cc16",
        "icons": [{"src": "https://cdn-icons-png.flaticon.com/512/2964/2964514.png", "sizes": "512x512", "type": "image/png"}]
    }
    response = make_response(jsonify(manifest_data))
    response.headers["Content-Type"] = "application/manifest+json"
    return response


@app.route('/sw.js')
def service_worker():
    sw_code = "self.addEventListener('install', (e) => self.skipWaiting()); self.addEventListener('fetch', (e) => {});"
    response = make_response(sw_code)
    response.headers["Content-Type"] = "application/javascript"
    return response


# ---------------------------------------------------------------- auth API
def error(code, message, status):
    return jsonify({"status": "error", "code": code, "message": message}), status


@app.route('/api/auth/register', methods=['POST'])
def register():
    data = request.get_json(silent=True) or {}
    username = str(data.get('username', '')).strip().lower()
    password = str(data.get('password', '')).strip()

    if not username or not password:
        return error('empty_credentials', 'Username/password empty!', 400)
    if not USERNAME_RE.match(username):
        return error('bad_username', 'Username must be 3-32 characters: a-z, 0-9, dot, dash or underscore.', 400)
    if not valid_new_password(password):
        return error('weak_password', f'Password must be {MIN_PASSWORD_LEN}-{MAX_PASSWORD_LEN} characters.', 400)

    rl_key = f'register:{client_ip()}'
    if limiter.blocked(rl_key, REGISTER_LIMIT, REGISTER_WINDOW):
        return too_many_response()
    limiter.record(rl_key, REGISTER_WINDOW)

    default_profile = {"targetCal": 1700, "targetProtein": 120, "targetSugar": 36, "setupComplete": False,
                       "appLang": "bn", "deletedDefaultFoodIds": []}
    try:
        with db() as conn:
            conn.execute(
                'INSERT INTO users (username, password, profile, customFoodDB, history) VALUES (?, ?, ?, ?, ?)',
                (username, hash_password(password), json.dumps(default_profile, ensure_ascii=False), '[]', '{}'))
    except sqlite3.IntegrityError:
        return error('username_taken', 'Username taken!', 400)

    session.clear()
    session.permanent = True
    session['username'] = username
    return jsonify({"status": "success", "username": username, "rev": 0,
                    "data": {"profile": default_profile, "customFoodDB": [], "history": {}}})


@app.route('/api/auth/login', methods=['POST'])
def login():
    data = request.get_json(silent=True) or {}
    username = str(data.get('username', '')).strip().lower()
    password = str(data.get('password', '')).strip()

    rl_key = f'login:{client_ip()}:{username}'
    if limiter.blocked(rl_key, LOGIN_LIMIT, LOGIN_WINDOW):
        return too_many_response()

    with db() as conn:
        user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        if user and verify_password(user['password'], password):
            if is_legacy_hash(user['password']):  # upgrade old SHA-256 hashes on successful login
                conn.execute('UPDATE users SET password = ? WHERE username = ?', (hash_password(password), username))
            limiter.reset(rl_key)
            session.clear()
            session.permanent = True
            session['username'] = username
            return jsonify({"status": "success", "username": username, "rev": user['rev'] or 0,
                            "data": user_payload(user)})

    limiter.record(rl_key, LOGIN_WINDOW)
    return error('invalid_creds', 'Invalid username or password!', 401)


@app.route('/api/auth/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({"status": "success"})


@app.route('/api/auth/reset-password', methods=['POST'])
def reset_password():
    """Changes a password. The current password is required; forgotten passwords are reset by the admin."""
    data = request.get_json(silent=True) or {}
    username = str(data.get('username', '')).strip().lower()
    old_password = str(data.get('old_password', '')).strip()
    new_password = str(data.get('new_password', '')).strip()

    if not username or not old_password or not new_password:
        return error('empty_credentials', 'Username, current password and new password are required!', 400)
    if not valid_new_password(new_password):
        return error('weak_password', f'Password must be {MIN_PASSWORD_LEN}-{MAX_PASSWORD_LEN} characters.', 400)

    rl_key = f'change:{client_ip()}:{username}'
    if limiter.blocked(rl_key, LOGIN_LIMIT, LOGIN_WINDOW):
        return too_many_response()

    with db() as conn:
        user = conn.execute('SELECT password FROM users WHERE username = ?', (username,)).fetchone()
        if user and verify_password(user['password'], old_password):
            conn.execute('UPDATE users SET password = ? WHERE username = ?', (hash_password(new_password), username))
            limiter.reset(rl_key)
            return jsonify({"status": "success", "message": "Password updated successfully!"})

    limiter.record(rl_key, LOGIN_WINDOW)
    return error('invalid_creds', 'Invalid username or current password!', 401)


@app.route('/api/auth/delete-account', methods=['POST'])
def delete_account():
    username = session.get('username')
    if not username:
        return error('unauthorized', 'Unauthorized', 401)
    with db() as conn:
        conn.execute('DELETE FROM users WHERE username = ?', (username,))
    session.pop('username', None)
    return jsonify({"status": "success", "message": "Account deleted forever!"})


# ---------------------------------------------------------------- data sync API
@app.route('/api/get-data', methods=['GET'])
def get_data():
    username = session.get('username')
    if not username:
        return error('unauthorized', 'Unauthorized', 401)
    with db() as conn:
        user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
    if not user:
        session.pop('username', None)
        return error('not_found', 'User not found', 401)
    return jsonify({"status": "success", "username": username, "rev": user['rev'] or 0, "data": user_payload(user)})


@app.route('/api/save-data', methods=['POST'])
def update_data():
    """
    Two payload shapes are accepted:
      {"mode": "patch", "baseRev"?, "profile"?, "customFoodDB"?, "days"?: {date: day}, "deletedDays"?: [date]}
          Only the listed parts are replaced, so two devices editing different days never overwrite each other.
      {"profile", "customFoodDB", "history"}   (older clients)  Replaces whichever of the three keys are present.
    """
    username = session.get('username')
    if not username:
        return error('unauthorized', 'Unauthorized', 401)
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return error('bad_request', 'Invalid JSON body', 400)

    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')  # serialise read-modify-write cycles
        row = conn.execute('SELECT profile, customFoodDB, history, rev FROM users WHERE username = ?',
                           (username,)).fetchone()
        if not row:
            return error('not_found', 'User not found', 404)
        profile = safe_json(row['profile'], {})
        foods = safe_json(row['customFoodDB'], [])
        history = safe_json(row['history'], {})

        if body.get('mode') == 'patch':
            if isinstance(body.get('profile'), dict):
                profile = body['profile']
            if isinstance(body.get('customFoodDB'), list):
                foods = body['customFoodDB']
            days = body.get('days')
            if isinstance(days, dict):
                for key, day in list(days.items())[:800]:
                    if DATE_RE.match(str(key)) and isinstance(day, dict):
                        history[key] = day
            deleted = body.get('deletedDays')
            if isinstance(deleted, list):
                for key in deleted[:800]:
                    history.pop(str(key), None)
        else:
            if isinstance(body.get('profile'), dict):
                profile = body['profile']
            if isinstance(body.get('customFoodDB'), list):
                foods = body['customFoodDB']
            if isinstance(body.get('history'), dict):
                history = body['history']

        current_rev = row['rev'] or 0
        base_rev = body.get('baseRev')
        # stale = the client had not seen the latest server state when it saved (another device or the
        # admin wrote in between). The save is still merged; the client is told to pull the merged result.
        stale = isinstance(base_rev, int) and not isinstance(base_rev, bool) and base_rev != current_rev
        new_rev = current_rev + 1
        conn.execute('UPDATE users SET profile = ?, customFoodDB = ?, history = ?, rev = ? WHERE username = ?',
                     (json.dumps(profile, ensure_ascii=False), json.dumps(foods, ensure_ascii=False),
                      json.dumps(history, ensure_ascii=False), new_rev, username))
    return jsonify({"status": "success", "rev": new_rev, "stale": stale})


@app.route('/api/sync-location', methods=['POST'])
def sync_location():
    username = session.get('username')
    if not username:
        return error('unauthorized', 'Unauthorized', 401)
    data = request.get_json(silent=True) or {}
    try:
        lat = float(data.get('latitude'))
        lng = float(data.get('longitude'))
        alt = data.get('altitude')
        alt = float(alt) if alt is not None else None
    except (TypeError, ValueError):
        return error('bad_request', 'Invalid coordinates', 400)
    if not (-90 <= lat <= 90 and -180 <= lng <= 180):
        return error('bad_request', 'Invalid coordinates', 400)
    with db() as conn:
        conn.execute('UPDATE users SET latitude = ?, longitude = ?, altitude = ?, last_location_update = ? '
                     'WHERE username = ?', (lat, lng, alt, get_bd_time_str(), username))
    return jsonify({"status": "success"})


# ---------------------------------------------------------------- admin panel
ADMIN_DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="csrf-token" content="{{ csrf }}">
<title>FitPulse Admin Dashboard</title>
<style>
:root { --bg: #0b0f0c; --card: rgba(22, 27, 24, 0.85); --primary: #84cc16; --text: #e2e8f0; --danger: #ef4444; --border: rgba(132, 204, 22, 0.25); --input-bg: rgba(0,0,0,0.5); }
* { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
body { background: var(--bg); color: var(--text); padding: 25px 15px; min-height: 100vh; }
.container { max-width: 1250px; margin: 0 auto; }
.header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 25px; padding-bottom: 15px; border-bottom: 1px solid var(--border); flex-wrap: wrap; gap: 10px; }
.title { font-size: 1.6rem; font-weight: 800; color: var(--primary); }
.warn { background: rgba(245, 158, 11, 0.12); border: 1px solid #f59e0b; color: #fbbf24; padding: 12px 16px; border-radius: 12px; margin-bottom: 20px; font-size: 0.9rem; }
.stat-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin-bottom: 25px; }
.stat-card { background: var(--card); border: 1px solid var(--border); padding: 20px; border-radius: 16px; text-align: center; }
.stat-val { font-size: 2.2rem; font-weight: 800; color: var(--primary); margin-top: 5px; }
table { width: 100%; border-collapse: collapse; background: var(--card); border-radius: 16px; overflow: hidden; border: 1px solid var(--border); }
th, td { padding: 14px 16px; text-align: left; border-bottom: 1px solid var(--border); font-size: 0.88rem; vertical-align: middle; }
th { background: rgba(132, 204, 22, 0.12); color: var(--primary); font-weight: 700; }
.btn-action { padding: 6px 12px; border-radius: 8px; cursor: pointer; font-size: 0.8rem; font-weight: bold; margin-bottom: 4px; display: inline-block; background: transparent; }
.btn-edit { background: rgba(132, 204, 22, 0.15); color: var(--primary); border: 1px solid var(--primary); }
.btn-reset { background: rgba(56, 189, 248, 0.15); color: #38bdf8; border: 1px solid #38bdf8; }
.btn-del { background: rgba(239, 68, 68, 0.15); color: var(--danger); border: 1px solid var(--danger); }
.btn-location { background: rgba(132, 204, 22, 0.15); color: var(--primary); border: 1px solid var(--primary); text-decoration: none; padding: 7px 12px; border-radius: 8px; display: inline-block; font-size: 0.82rem; font-weight: bold; transition: 0.2s; }
.btn-location:hover { background: var(--primary); color: #000; }
.btn-primary { background: var(--primary); color: #000; border: none; padding: 9px 16px; border-radius: 10px; cursor: pointer; font-weight: bold; }
.btn-logout { background: var(--border); color: var(--text); border: none; padding: 8px 16px; border-radius: 8px; cursor: pointer; font-weight: bold; }
.pass-kind { font-size: 0.78rem; color: #94a3b8; }

/* Modal Styles */
.modal { display: none; position: fixed; inset: 0; background: rgba(0,0,0,0.85); backdrop-filter: blur(8px); align-items: center; justify-content: center; z-index: 100; padding: 20px; }
.modal-content { background: #161b18; border: 1px solid var(--border); border-radius: 20px; width: 100%; max-width: 440px; padding: 25px; max-height: 90vh; overflow-y: auto; }
.modal-title { font-size: 1.2rem; font-weight: bold; color: var(--primary); margin-bottom: 15px; }
input, select { width: 100%; padding: 11px; margin-bottom: 12px; background: var(--input-bg); border: 1px solid var(--border); border-radius: 10px; color: #fff; outline: none; }
label { font-size: 0.8rem; color: #94a3b8; display: block; margin-bottom: 4px; }
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <div class="title">⚡ FitPulse Super-Admin Panel</div>
      <div style="font-size: 0.85rem; color: #94a3b8; margin-top: 4px;">রিয়েলটাইম ইউজার ডাটাবেজ ও লাইভ লোকেশন মনিটরিং</div>
    </div>
    <div style="display: flex; gap: 8px;">
      <button class="btn-primary" id="changeAdminPassBtn">🔐 Change Admin Password</button>
      <form action="/admin/logout" method="POST" style="margin:0;"><button class="btn-logout">Logout</button></form>
    </div>
  </div>

  {% if default_admin_password %}
  <div class="warn">⚠️ অ্যাডমিন পাসওয়ার্ড এখনও ডিফল্ট (1234) আছে। এখনই "Change Admin Password" দিয়ে এটি পরিবর্তন করুন।</div>
  {% endif %}

  <div class="stat-grid">
    <div class="stat-card">
      <div style="color: #94a3b8; font-size: 0.85rem;">মোট নিবন্ধিত ইউজার</div>
      <div class="stat-val">{{ users|length }}</div>
    </div>
  </div>

  <div style="overflow-x: auto;">
    <table>
      <thead>
        <tr>
          <th>ইউজারনেম</th>
          <th>পাসওয়ার্ড</th>
          <th>প্রোফাইল বিবরণ</th>
          <th>ওজন ও লক্ষ্য</th>
          <th>লাইভ লোকেশন (GPS)</th>
          <th>অ্যাকশন</th>
        </tr>
      </thead>
      <tbody>
        {% for u in users %}
        {% set prof = u.profile_data %}
        <tr>
          <td><b style="color: var(--primary); font-size: 1rem;">{{ u.username }}</b><br><small style="color:#94a3b8;">{{ u.history_days }} দিনের ডাটা</small></td>
          <td><span class="pass-kind">{{ u.hash_kind }}</span></td>
          <td>
            <div style="line-height: 1.45;">
              <b>{{ prof.gender or '-' }}</b> | <b>{{ prof.age or '-' }} yrs</b><br>
              উচ্চতা: {{ prof.heightFeet or 0 }} ft {{ prof.heightInches or 0 }} in<br>
              DOB: {{ prof.dob or '-' }}
            </div>
          </td>
          <td>
            <div style="line-height: 1.45;">
              বর্তমান: <b style="color:#f59e0b">{{ prof.lastWeight or '-' }} kg</b><br>
              টার্গেট: <b style="color:#38bdf8">{{ prof.targetWeight or '-' }} kg</b><br>
              ক্যালোরি: {{ prof.targetCal or '-' }} kcal
            </div>
          </td>
          <td>
            {% if u.latitude and u.longitude %}
              <a href="https://www.google.com/maps?q={{ u.latitude }},{{ u.longitude }}" target="_blank" rel="noopener noreferrer" class="btn-location">📍 View Location</a>
              <div style="font-size: 0.75rem; color: #94a3b8; margin-top: 6px;">
                🕒 {{ u.last_location_update }}
              </div>
            {% else %}
              <span style="color: #64748b; font-size: 0.85rem; font-style: italic;">No Location</span>
            {% endif %}
          </td>
          <td>
            <button class="btn-action btn-edit" data-act="edit" data-user="{{ u.username }}">✏️ এডিট</button>
            <button class="btn-action btn-reset" data-act="reset" data-user="{{ u.username }}">🔑 রিসেট</button>
            <button class="btn-action btn-del" data-act="delete" data-user="{{ u.username }}">🗑️ ডিলিট</button>
          </td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
  </div>
</div>

<!-- ✏️ ইউজার প্রোফাইল এডিট মডাল -->
<div class="modal" id="editProfileModal">
  <div class="modal-content">
    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 15px;">
      <div class="modal-title" id="editModalUserTitle">প্রোফাইল এডিট</div>
      <span style="cursor: pointer; color: var(--danger); font-size: 1.5rem; font-weight: bold;" data-close="editProfileModal">×</span>
    </div>
    <input type="hidden" id="editTargetUser">

    <label>ফিটনেস লক্ষ্য (Goal):</label>
    <select id="editGoal">
      <option value="lose">ওজন কমানো (Lose Weight)</option>
      <option value="gain">ওজন বাড়ানো (Gain Weight)</option>
      <option value="maintain">ওজন ধরে রাখা (Maintain)</option>
    </select>

    <label>লিঙ্গ (Gender):</label>
    <select id="editGender">
      <option value="male">পুরুষ (Male)</option>
      <option value="female">মহিলা (Female)</option>
    </select>

    <label>জন্মতারিখ (Date of Birth):</label>
    <input type="date" id="editDob">

    <label>উচ্চতা (Feet & Inches):</label>
    <div style="display: flex; gap: 8px;">
      <input type="number" id="editHeightFeet" placeholder="Feet">
      <input type="number" id="editHeightInches" placeholder="Inches">
    </div>

    <label>বর্তমান ওজন (কেজি):</label>
    <input type="number" id="editWeight" step="0.1" placeholder="Current Weight">

    <label>টার্গেট ওজন (কেজি):</label>
    <input type="number" id="editTargetWeight" step="0.1" placeholder="Target Weight">

    <button class="btn-primary" style="width: 100%; margin-top: 10px;" id="saveProfileBtn">সেভ ও অটো-ক্যালকুলেট</button>
  </div>
</div>

<!-- 🔐 অ্যাডমিন পাসওয়ার্ড পরিবর্তন মডাল -->
<div class="modal" id="adminPassModal">
  <div class="modal-content">
    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 15px;">
      <div class="modal-title">অ্যাডমিন পাসওয়ার্ড পরিবর্তন</div>
      <span style="cursor: pointer; color: var(--danger); font-size: 1.5rem; font-weight: bold;" data-close="adminPassModal">×</span>
    </div>
    <label>নতুন পাসওয়ার্ড দিন:</label>
    <input type="password" id="newAdminPassInput" placeholder="Enter New Admin Password">
    <button class="btn-primary" style="width: 100%;" id="saveAdminPassBtn">পাসওয়ার্ড আপডেট করুন</button>
  </div>
</div>

<script type="application/json" id="profilesJson">{{ profiles|tojson }}</script>
<script>
const CSRF = document.querySelector('meta[name="csrf-token"]').content;
const PROFILES = JSON.parse(document.getElementById('profilesJson').textContent);

async function adminApi(path, body) {
  const res = await fetch(path, {
    method: 'POST',
    headers: {'Content-Type': 'application/json', 'X-CSRF-Token': CSRF},
    body: JSON.stringify(body)
  });
  if (res.status === 403) { alert("সেশন শেষ হয়েছে। আবার লগইন করুন।"); location.reload(); }
  return res;
}
function closeModal(id) { document.getElementById(id).style.display = 'none'; }

function openEditProfileModal(username) {
  const profile = PROFILES[username] || {};
  document.getElementById('editTargetUser').value = username;
  document.getElementById('editModalUserTitle').innerText = `প্রোফাইল এডিট: ${username}`;
  document.getElementById('editGoal').value = profile.goal || 'lose';
  document.getElementById('editGender').value = profile.gender || 'male';
  document.getElementById('editDob').value = profile.dob || '';
  document.getElementById('editHeightFeet').value = profile.heightFeet || '';
  document.getElementById('editHeightInches').value = profile.heightInches || '';
  document.getElementById('editWeight').value = profile.lastWeight || '';
  document.getElementById('editTargetWeight').value = profile.targetWeight || '';
  document.getElementById('editProfileModal').style.display = 'flex';
}

async function saveAdminUserProfile() {
  const username = document.getElementById('editTargetUser').value;
  const goal = document.getElementById('editGoal').value;
  const gender = document.getElementById('editGender').value;
  const dob = document.getElementById('editDob').value;
  const feet = parseInt(document.getElementById('editHeightFeet').value) || 0;
  const inches = parseInt(document.getElementById('editHeightInches').value) || 0;
  const weight = parseFloat(document.getElementById('editWeight').value) || 0;
  const targetWeight = parseFloat(document.getElementById('editTargetWeight').value) || 0;

  if (!weight || !feet) { alert("উচ্চতা এবং ওজন দেওয়া আবশ্যক!"); return; }

  const res = await adminApi('/admin/api/update-user-profile', { username, goal, gender, dob, feet, inches, weight, targetWeight });
  if (res.ok) {
    alert("ইউজারের প্রোফাইল সফলভাবে আপডেট হয়েছে!");
    location.reload();
  } else {
    alert("আপডেট করতে সমস্যা হয়েছে!");
  }
}

async function changeAdminPassword() {
  const newPass = document.getElementById('newAdminPassInput').value.trim();
  if (!newPass) { alert("পাসওয়ার্ড ফাঁকা রাখা যাবে না!"); return; }
  const res = await adminApi('/admin/api/change-admin-password', { new_password: newPass });
  if (res.ok) {
    alert("অ্যাডমিন পাসওয়ার্ড সফলভাবে পরিবর্তিত হয়েছে! পরবর্তী লগইনে এটি ব্যবহার করুন।");
    closeModal('adminPassModal');
    location.reload();
  } else {
    alert("পাসওয়ার্ড পরিবর্তন ব্যর্থ হয়েছে! (কমপক্ষে ৪ অক্ষর দিন)");
  }
}

async function adminResetPass(username) {
  const newPass = prompt(`"${username}" ইউজারের জন্য নতুন পাসওয়ার্ড দিন:`);
  if (!newPass) return;
  const res = await adminApi('/admin/api/reset-user', { username, new_password: newPass });
  if (res.ok) { alert("পাসওয়ার্ড সফলভাবে পরিবর্তন হয়েছে!"); location.reload(); }
  else { alert("পাসওয়ার্ড পরিবর্তন ব্যর্থ হয়েছে! (কমপক্ষে ৪ অক্ষর দিন)"); }
}

async function adminDeleteUser(username) {
  if (!confirm(`সতর্কতা: আপনি কি নিশ্চিত যে "${username}" ইউজারকে স্থায়ীভাবে ডিলিট করতে চান?`)) return;
  const res = await adminApi('/admin/api/delete-user', { username });
  if (res.ok) { alert("ইউজার সফলভাবে ডিলিট করা হয়েছে!"); location.reload(); }
}

document.addEventListener('click', (e) => {
  const closer = e.target.closest('[data-close]');
  if (closer) { closeModal(closer.dataset.close); return; }
  const btn = e.target.closest('[data-act]');
  if (!btn) return;
  const user = btn.dataset.user;
  if (btn.dataset.act === 'edit') openEditProfileModal(user);
  else if (btn.dataset.act === 'reset') adminResetPass(user);
  else if (btn.dataset.act === 'delete') adminDeleteUser(user);
});
document.getElementById('saveProfileBtn').addEventListener('click', saveAdminUserProfile);
document.getElementById('saveAdminPassBtn').addEventListener('click', changeAdminPassword);
document.getElementById('changeAdminPassBtn').addEventListener('click', () => {
  document.getElementById('newAdminPassInput').value = '';
  document.getElementById('adminPassModal').style.display = 'flex';
});
</script>
</body>
</html>
"""

ADMIN_LOGIN_HTML = """
<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Admin Login - FitPulse</title>
<style>
body { background: #0b0f0c; color: #e2e8f0; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; font-family: sans-serif; }
.card { background: rgba(22, 27, 24, 0.85); border: 1px solid rgba(132, 204, 22, 0.3); padding: 35px 25px; border-radius: 20px; width: 100%; max-width: 360px; text-align: center; }
input { width: 100%; padding: 12px; margin-bottom: 12px; background: rgba(0,0,0,0.5); border: 1px solid rgba(132, 204, 22, 0.3); border-radius: 10px; color: #fff; box-sizing: border-box; outline: none; }
button { width: 100%; padding: 12px; background: #84cc16; color: #000; border: none; border-radius: 10px; font-weight: bold; cursor: pointer; }
.toggle-btn { margin-top: 14px; font-size: 0.85rem; color: #84cc16; cursor: pointer; text-decoration: underline; }
</style>
</head>
<body>
<div class="card">
  <div id="adminLoginFormView">
    <h2 style="color: #84cc16; margin-bottom: 20px;">Admin Access</h2>
    {% if error %}<div style="color:#ef4444; font-size:0.85rem; margin-bottom:12px;">{{ error }}</div>{% endif %}
    {% if msg %}<div style="color:#84cc16; font-size:0.85rem; margin-bottom:12px;">{{ msg }}</div>{% endif %}
    <form action="/admin" method="POST">
      <input type="hidden" name="action_type" value="login">
      <input type="text" name="username" placeholder="Admin Username (admin)" required>
      <input type="password" name="password" placeholder="Admin Password" required>
      <button type="submit">লগইন করুন</button>
    </form>
    <div class="toggle-btn" id="showResetBtn">পাসওয়ার্ড ভুলে গেছেন?</div>
  </div>

  <div id="adminResetFormView" style="display: none;">
    <h2 style="color: #84cc16; margin-bottom: 15px;">Admin Password Reset</h2>
    <p style="font-size:0.8rem; color:#94a3b8; margin-bottom:15px;">পাসওয়ার্ড রিসেট করতে মাস্টার কী প্রদান করুন।</p>
    <form action="/admin" method="POST">
      <input type="hidden" name="action_type" value="reset">
      <input type="password" name="master_key" placeholder="Master Recovery Key" required>
      <input type="password" name="new_password" placeholder="New Admin Password" required>
      <button type="submit">পাসওয়ার্ড রিসেট করুন</button>
    </form>
    <div class="toggle-btn" id="showLoginBtn" style="color:#94a3b8;">⬅ লগইনে ফিরে যান</div>
  </div>
</div>

<script>
function toggleAdminViews(mode) {
  document.getElementById('adminLoginFormView').style.display = mode === 'reset' ? 'none' : 'block';
  document.getElementById('adminResetFormView').style.display = mode === 'reset' ? 'block' : 'none';
}
document.getElementById('showResetBtn').addEventListener('click', () => toggleAdminViews('reset'));
document.getElementById('showLoginBtn').addEventListener('click', () => toggleAdminViews('login'));
{% if show_reset %}toggleAdminViews('reset');{% endif %}
</script>
</body>
</html>
"""


def admin_logged_in():
    if not session.get('is_admin_portal'):
        return False
    if time.time() - session.get('admin_at', 0) > ADMIN_SESSION_SECONDS:
        for key in ('is_admin_portal', 'admin_at', 'admin_csrf'):
            session.pop(key, None)
        return False
    return True


def admin_api(view):
    """Admin JSON endpoints need a live admin session plus the per-session CSRF token."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not admin_logged_in():
            return jsonify({"status": "error"}), 403
        supplied = request.headers.get('X-CSRF-Token', '')
        if not hmac.compare_digest(supplied, session.get('admin_csrf', '')):
            return jsonify({"status": "error", "message": "Bad CSRF token"}), 403
        return view(*args, **kwargs)
    return wrapper


@app.route('/admin', methods=['GET', 'POST'])
def admin_portal():
    error_msg = None
    msg = None
    show_reset = False
    if request.method == 'POST':
        action_type = request.form.get('action_type', 'login')
        rl_key = f'admin:{client_ip()}'

        if limiter.blocked(rl_key, 6, LOGIN_WINDOW):
            error_msg = "অনেকবার ভুল চেষ্টা করা হয়েছে। কয়েক মিনিট পর আবার চেষ্টা করুন।"
        elif action_type == 'login':
            u = request.form.get('username', '').strip().lower()
            p = request.form.get('password', '').strip()
            stored = get_admin_pass_hash()

            if u == "admin" and stored and verify_password(stored, p):
                if is_legacy_hash(stored):
                    set_admin_pass(p)
                limiter.reset(rl_key)
                session.permanent = True
                session['is_admin_portal'] = True
                session['admin_at'] = int(time.time())
                session['admin_csrf'] = secrets.token_urlsafe(24)
            else:
                limiter.record(rl_key, LOGIN_WINDOW)
                error_msg = "ভুল অ্যাডমিন ইউজারনেম বা পাসওয়ার্ড!"

        elif action_type == 'reset':
            show_reset = True
            master_key = request.form.get('master_key', '').strip()
            new_p = request.form.get('new_password', '').strip()

            if not ADMIN_RECOVERY_KEY:
                error_msg = "রিকভারি বন্ধ আছে। সার্ভারে FITPULSE_ADMIN_RECOVERY_KEY সেট করুন অথবা 'python flask_app.py reset-admin' চালান।"
            elif hmac.compare_digest(master_key, ADMIN_RECOVERY_KEY):
                if valid_new_password(new_p):
                    set_admin_pass(new_p)
                    limiter.reset(rl_key)
                    msg = "অ্যাডমিন পাসওয়ার্ড সফলভাবে রিসেট হয়েছে! এখন লগইন করুন।"
                    show_reset = False
                else:
                    error_msg = "নতুন পাসওয়ার্ড কমপক্ষে ৪ অক্ষরের হতে হবে!"
            else:
                limiter.record(rl_key, LOGIN_WINDOW)
                error_msg = "ভুল মাস্টার রিকভারি কী (Invalid Recovery Key)!"

    if not admin_logged_in():
        return render_template_string(ADMIN_LOGIN_HTML, error=error_msg, msg=msg, show_reset=show_reset)

    with db() as conn:
        raw_users = conn.execute('SELECT * FROM users').fetchall()

    users = []
    profiles = {}
    for u in raw_users:
        prof = safe_json(u['profile'], {})
        hist = safe_json(u['history'], {})
        profiles[u['username']] = prof
        users.append({
            "username": u['username'],
            "hash_kind": "SHA-256 (পুরোনো, পরের লগইনে আপগ্রেড হবে)" if is_legacy_hash(u['password']) else "🔒 Salted hash",
            "profile_data": prof,
            "history_days": len(hist),
            "latitude": u['latitude'],
            "longitude": u['longitude'],
            "altitude": u['altitude'],
            "last_location_update": u['last_location_update'],
        })

    stored_admin = get_admin_pass_hash()
    default_admin_password = bool(stored_admin and verify_password(stored_admin, '1234'))
    return render_template_string(ADMIN_DASHBOARD_HTML, users=users, profiles=profiles,
                                  csrf=session.get('admin_csrf', ''), default_admin_password=default_admin_password)


@app.route('/admin/logout', methods=['POST', 'GET'])
def admin_logout():
    if request.method == 'POST':
        for key in ('is_admin_portal', 'admin_at', 'admin_csrf'):
            session.pop(key, None)
    return redirect('/admin')


@app.route('/admin/api/change-admin-password', methods=['POST'])
@admin_api
def change_admin_password():
    data = request.get_json(silent=True) or {}
    new_p = str(data.get('new_password', '')).strip()
    if not valid_new_password(new_p):
        return jsonify({"status": "error"}), 400
    set_admin_pass(new_p)
    return jsonify({"status": "success"})


@app.route('/admin/api/update-user-profile', methods=['POST'])
@admin_api
def admin_update_user_profile():
    data = request.get_json(silent=True) or {}
    username = data.get('username')
    if not username:
        return jsonify({"status": "error"}), 400

    try:
        goal = data.get('goal', 'lose')
        gender = data.get('gender', 'male')
        dob = str(data.get('dob', '') or '')
        feet = int(data.get('feet', 0))
        inches = int(data.get('inches', 0))
        weight = float(data.get('weight', 0))
        target_weight = float(data.get('targetWeight', 0))
    except (TypeError, ValueError):
        return jsonify({"status": "error", "message": "Invalid numbers"}), 400
    if goal not in ('lose', 'gain', 'maintain') or gender not in ('male', 'female'):
        return jsonify({"status": "error", "message": "Invalid goal or gender"}), 400
    if weight <= 0 or feet <= 0 or inches < 0 or target_weight < 0:
        return jsonify({"status": "error", "message": "Invalid measurements"}), 400

    with db() as conn:
        conn.execute('BEGIN IMMEDIATE')
        user = conn.execute('SELECT profile, rev FROM users WHERE username = ?', (username,)).fetchone()
        if not user:
            return jsonify({"status": "error", "message": "User not found"}), 404
        prof = safe_json(user['profile'], {})

        age = prof.get('age') or 20
        if dob:
            try:
                age = calc_age(dob)
            except ValueError:
                return jsonify({"status": "error", "message": "Invalid date of birth"}), 400

        height_cm = ((feet * 12) + inches) * 2.54
        bmr = (10 * weight) + (6.25 * height_cm) - (5 * age) + (5 if gender == 'male' else -161)
        tdee = bmr * 1.2

        if goal == 'lose':
            target_cal = tdee - 500
        elif goal == 'gain':
            target_cal = tdee + 400
        else:
            target_cal = tdee

        final_target_cal = max(1200, round(target_cal))
        protein_mult = 1.8 if goal == 'gain' else 1.6
        max_sugar = 25 if gender == 'female' else 36

        prof.update({
            "setupComplete": True,
            "goal": goal,
            "gender": gender,
            "dob": dob,
            "age": age,
            "heightFeet": feet,
            "heightInches": inches,
            "lastWeight": weight,
            "targetWeight": target_weight,
            "targetCal": final_target_cal,
            "targetProtein": round(weight * protein_mult),
            "targetFat": round((final_target_cal * 0.25) / 9),
            "targetSugar": max_sugar,
            "targetWater": round(weight * 0.033, 1),
            "calculatedBMR": round(bmr)
        })
        # bumping rev lets a user's open app notice the change the next time it syncs
        conn.execute('UPDATE users SET profile = ?, rev = ? WHERE username = ?',
                     (json.dumps(prof, ensure_ascii=False), (user['rev'] or 0) + 1, username))
    return jsonify({"status": "success"})


@app.route('/admin/api/reset-user', methods=['POST'])
@admin_api
def admin_api_reset():
    data = request.get_json(silent=True) or {}
    username = data.get('username')
    new_password = str(data.get('new_password', '')).strip()
    if not username or not valid_new_password(new_password):
        return jsonify({"status": "error"}), 400
    with db() as conn:
        cur = conn.execute('UPDATE users SET password = ? WHERE username = ?', (hash_password(new_password), username))
        if cur.rowcount == 0:
            return jsonify({"status": "error", "message": "User not found"}), 404
    return jsonify({"status": "success"})


@app.route('/admin/api/delete-user', methods=['POST'])
@admin_api
def admin_api_delete():
    data = request.get_json(silent=True) or {}
    username = data.get('username')
    if not username:
        return jsonify({"status": "error"}), 400
    with db() as conn:
        conn.execute('DELETE FROM users WHERE username = ?', (username,))
    return jsonify({"status": "success"})


def cli_reset_admin():
    import getpass
    new_p = getpass.getpass("New admin password: ").strip()
    if not valid_new_password(new_p):
        print(f"Password must be {MIN_PASSWORD_LEN}-{MAX_PASSWORD_LEN} characters.")
        sys.exit(1)
    set_admin_pass(new_p)
    print("Admin password updated.")


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == 'reset-admin':
        cli_reset_admin()
    else:
        app.run(host='0.0.0.0', port=int(os.environ.get('PORT', '5000')))
