from __future__ import annotations

import os
import secrets
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, redirect, render_template_string, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "vex_panel.db"
UPLOAD_DIR = BASE_DIR / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("VEX_SECRET_KEY", "change-this-in-production")
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024


def db_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS



def _generate_friend_code() -> str:
    return secrets.token_hex(3).upper()


def _unique_friend_code(conn: sqlite3.Connection) -> str:
    while True:
        code = _generate_friend_code()
        found = conn.execute("SELECT id FROM users WHERE friend_code = ?", (code,)).fetchone()
        if not found:
            return code

def init_db() -> None:
    with db_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                approved INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                approved_by INTEGER,
                approved_at TEXT,
                FOREIGN KEY (approved_by) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS screenshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                filename TEXT NOT NULL,
                uploaded_at TEXT NOT NULL,
                review_status TEXT NOT NULL DEFAULT 'pending',
                review_note TEXT,
                reviewed_by INTEGER,
                reviewed_at TEXT,
                FOREIGN KEY (user_id) REFERENCES users(id),
                FOREIGN KEY (reviewed_by) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS download_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                url TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'Pobieranie',
                subcategory TEXT NOT NULL DEFAULT 'Ogolne',
                created_at TEXT NOT NULL,
                created_by INTEGER,
                FOREIGN KEY (created_by) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS api_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token TEXT UNIQUE NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );
            """
        )
        try:
            conn.execute(
                "ALTER TABLE download_items ADD COLUMN subcategory TEXT NOT NULL DEFAULT 'Ogolne'"
            )
        except sqlite3.OperationalError:
            pass

        try:
            conn.execute("ALTER TABLE users ADD COLUMN friend_code TEXT")
        except sqlite3.OperationalError:
            pass

        conn.executescript(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_users_friend_code ON users(friend_code);

            CREATE TABLE IF NOT EXISTS friendships (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                friend_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(user_id, friend_id),
                FOREIGN KEY (user_id) REFERENCES users(id),
                FOREIGN KEY (friend_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS dm_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER NOT NULL,
                receiver_id INTEGER NOT NULL,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (sender_id) REFERENCES users(id),
                FOREIGN KEY (receiver_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS admin_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                topic TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                FOREIGN KEY (user_id) REFERENCES users(id)
            );
            """
        )

        admin_user = os.environ.get("VEX_ADMIN_USER", "admin")
        admin_pass = os.environ.get("VEX_ADMIN_PASS", "121koko9a")
        exists = conn.execute("SELECT id FROM users WHERE username = ?", (admin_user,)).fetchone()
        if not exists:
            conn.execute(
                """
                INSERT INTO users (username, password_hash, role, approved, created_at, approved_at)
                VALUES (?, ?, 'admin', 1, ?, ?)
                """,
                (admin_user, generate_password_hash(admin_pass), now_iso(), now_iso()),
            )



        missing_codes = conn.execute("SELECT id FROM users WHERE friend_code IS NULL OR friend_code = ''").fetchall()
        for row in missing_codes:
            conn.execute("UPDATE users SET friend_code = ? WHERE id = ?", (_unique_friend_code(conn), row["id"]))

def current_user() -> sqlite3.Row | None:
    uid = session.get("uid")
    if not uid:
        return None
    with db_conn() as conn:
        return conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


def user_access_ready(user_id: int) -> bool:
    with db_conn() as conn:
        user = conn.execute("SELECT approved, role FROM users WHERE id = ?", (user_id,)).fetchone()
        if not user:
            return False
        if user["role"] == "admin":
            return True
        if user["approved"] != 1:
            return False
        accepted = conn.execute(
            "SELECT COUNT(*) AS c FROM screenshots WHERE user_id = ? AND review_status = 'accepted'",
            (user_id,),
        ).fetchone()["c"]
        return accepted > 0


def require_login() -> sqlite3.Row | None:
    user = current_user()
    if not user:
        return None
    return user


def require_admin() -> sqlite3.Row | None:
    user = current_user()
    if not user or user["role"] != "admin":
        return None
    return user


def issue_token(user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    with db_conn() as conn:
        conn.execute(
            "INSERT INTO api_tokens (user_id, token, created_at) VALUES (?, ?, ?)",
            (user_id, token, now_iso()),
        )
    return token


def api_user_from_header() -> sqlite3.Row | None:
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth.replace("Bearer ", "", 1).strip()
    if not token:
        return None
    with db_conn() as conn:
        return conn.execute(
            """
            SELECT u.* FROM users u
            JOIN api_tokens t ON t.user_id = u.id
            WHERE t.token = ?
            """,
            (token,),
        ).fetchone()


BASE_HTML = """
<!doctype html>
<html lang="pl">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{{ title }}</title>
  <style>
    body { font-family: Segoe UI, sans-serif; background: #0f1419; color: #e6edf3; margin: 0; }
    .wrap { max-width: 1080px; margin: 24px auto; padding: 0 16px; }
    .card { background: #1a2129; border: 1px solid #2f3b4a; border-radius: 12px; padding: 16px; margin-bottom: 14px; }
    .tabs a { display: inline-block; margin-right: 8px; padding: 8px 12px; color: #d7e3f0; text-decoration: none; border: 1px solid #334155; border-radius: 8px; }
    .tabs a.active { background: #1f7a48; border-color: #2fa663; color: #fff; }
    input, select { width: 100%; box-sizing: border-box; padding: 10px; border-radius: 8px; border: 1px solid #475569; background: #0b1220; color: #e5e7eb; }
    label { display: block; margin: 8px 0 4px; }
    button, .btn { background: #16a34a; color: #fff; border: 0; border-radius: 8px; padding: 10px 14px; cursor: pointer; text-decoration: none; display: inline-block; }
    button.secondary { background: #334155; }
    .grid { display: grid; gap: 12px; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); }
    .msg { padding: 10px; border-radius: 8px; margin-bottom: 10px; }
    .ok { background: #14532d; }
    .err { background: #7f1d1d; }
    table { width: 100%; border-collapse: collapse; }
    th, td { border-bottom: 1px solid #334155; text-align: left; padding: 8px; vertical-align: top; }
    img { max-width: 200px; border-radius: 8px; }
    .top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }
    .muted { color: #94a3b8; }
  </style>
</head>
<body>
<div class="wrap">
  {{ body|safe }}
</div>
</body>
</html>
"""


def render_page(title: str, body: str, **ctx: Any):
    return render_template_string(BASE_HTML, title=title, body=render_template_string(body, **ctx))


@app.route("/")
def index():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    if user["role"] == "admin":
        return redirect(url_for("admin_panel"))
    if not user_access_ready(user["id"]):
        return redirect(url_for("pending"))
    return redirect(url_for("dashboard"))


@app.route("/register", methods=["GET", "POST"])
def register():
    msg = None
    err = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        screenshot = request.files.get("screenshot")

        if not username or not password:
            err = "Uzupelnij login i haslo."
        elif not screenshot or not screenshot.filename:
            err = "Dodaj screenshot."
        elif not allowed_file(screenshot.filename):
            err = "Dozwolone: png/jpg/jpeg/webp."
        else:
            with db_conn() as conn:
                exists = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
                if exists:
                    err = "Taki login juz istnieje."
                else:
                    conn.execute(
                        "INSERT INTO users (username, password_hash, role, approved, friend_code, created_at) VALUES (?, ?, 'user', 0, ?, ?)",
                        (username, generate_password_hash(password), _unique_friend_code(conn), now_iso()),
                    )
                    uid = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()["id"]
                    safe_name = f"{uid}_{int(datetime.now(UTC).timestamp())}_{secure_filename(screenshot.filename)}"
                    screenshot.save(UPLOAD_DIR / safe_name)
                    conn.execute(
                        "INSERT INTO screenshots (user_id, filename, uploaded_at) VALUES (?, ?, ?)",
                        (uid, safe_name, now_iso()),
                    )
                    msg = "Konto utworzone. Czekaj na akceptacje admina i sprawdzenie screena."

    body = """
    <div class="top"><h2>Rejestracja</h2><a class="btn secondary" href="{{ url_for('login') }}">Logowanie</a></div>
    {% if msg %}<div class="msg ok">{{ msg }}</div>{% endif %}
    {% if err %}<div class="msg err">{{ err }}</div>{% endif %}
    <div class="card">
      <form method="post" enctype="multipart/form-data">
        <label>Login</label><input name="username" required />
        <label>Haslo</label><input type="password" name="password" required />
        <label>Screenshot (jpg/png/webp)</label><input type="file" name="screenshot" accept=".png,.jpg,.jpeg,.webp" required />
        <br><br><button type="submit">Zarejestruj</button>
      </form>
    </div>
    """
    return render_page("Rejestracja", body, msg=msg, err=err)


@app.route("/login", methods=["GET", "POST"])
def login():
    err = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        with db_conn() as conn:
            user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if not user or not check_password_hash(user["password_hash"], password):
            err = "Bledny login lub haslo."
        else:
            session["uid"] = user["id"]
            if user["role"] == "admin":
                return redirect(url_for("admin_panel"))
            if not user_access_ready(user["id"]):
                return redirect(url_for("pending"))
            return redirect(url_for("dashboard"))

    body = """
    <div class="top"><h2>Logowanie</h2><a class="btn secondary" href="{{ url_for('register') }}">Rejestracja</a></div>
    {% if err %}<div class="msg err">{{ err }}</div>{% endif %}
    <div class="card">
      <form method="post">
        <label>Login</label><input name="username" required />
        <label>Haslo</label><input type="password" name="password" required />
        <br><br><button type="submit">Zaloguj</button>
      </form>
    </div>
    """
    return render_page("Logowanie", body, err=err)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/pending")
def pending():
    user = require_login()
    if not user:
        return redirect(url_for("login"))
    if user["role"] == "admin":
        return redirect(url_for("admin_panel"))
    if user_access_ready(user["id"]):
        return redirect(url_for("dashboard"))

    body = """
    <div class="top"><h2>Konto oczekuje na akceptacje</h2><a class="btn secondary" href="{{ url_for('logout') }}">Wyloguj</a></div>
    <div class="card">
      <p>Admin musi zaakceptowac konto oraz sprawdzic screenshoty.</p>
      <p class="muted">Po akceptacji zobaczysz zakladki: Pobieranie, Optymalizacja, Ustawienia.</p>
    </div>
    """
    return render_page("Oczekiwanie", body)


@app.route("/dashboard")
def dashboard():
    user = require_login()
    if not user:
        return redirect(url_for("login"))
    if user["role"] == "admin":
        return redirect(url_for("admin_panel"))
    if not user_access_ready(user["id"]):
        return redirect(url_for("pending"))

    tab = request.args.get("tab", "pobieranie")
    allowed_tabs = {"pobieranie", "optymalizacja", "ustawienia"}
    if tab not in allowed_tabs:
        tab = "pobieranie"

    with db_conn() as conn:
        downloads = conn.execute(
            "SELECT id, title, url, category, subcategory FROM download_items ORDER BY id DESC"
        ).fetchall()
        admin_messages = conn.execute(
            "SELECT m.id, m.topic, m.body, m.created_at, m.status, u.username FROM admin_messages m JOIN users u ON u.id = m.user_id ORDER BY m.id DESC LIMIT 100"
        ).fetchall()

    body = """
    <div class="top">
      <h2>Panel Uzytkownika: {{ user['username'] }}</h2>
      <a class="btn secondary" href="{{ url_for('logout') }}">Wyloguj</a>
    </div>
    <div class="tabs">
      <a class="{{ 'active' if tab == 'pobieranie' else '' }}" href="{{ url_for('dashboard', tab='pobieranie') }}">Pobieranie</a>
      <a class="{{ 'active' if tab == 'optymalizacja' else '' }}" href="{{ url_for('dashboard', tab='optymalizacja') }}">Optymalizacja</a>
      <a class="{{ 'active' if tab == 'ustawienia' else '' }}" href="{{ url_for('dashboard', tab='ustawienia') }}">Ustawienia</a>
    </div>

    {% if tab == 'pobieranie' %}
    <div class="card">
      <h3>Pliki do pobrania</h3>
      <div class="grid">
        {% for item in downloads %}
        <div class="card">
          <strong>{{ item['title'] }}</strong><br>
          <span class="muted">{{ item['category'] }} / {{ item['subcategory'] }}</span><br><br>
          <a class="btn" href="{{ item['url'] }}" target="_blank" rel="noopener">Pobierz</a>
        </div>
        {% else %}
          <p>Brak plikow.</p>
        {% endfor %}
      </div>
    </div>
    {% elif tab == 'optymalizacja' %}
    <div class="card">
      <h3>Optymalizacja</h3>
      <p>Tu mozesz dodac opisy profilow i ustawien pod konkretne gry.</p>
      <ul>
        <li>Profil FPS (niski input lag)</li>
        <li>Profil Balanced</li>
        <li>Profil Minecraft</li>
      </ul>
    </div>
    {% else %}
    <div class="card">
      <h3>Ustawienia</h3>
      <p>Zakladka na konfiguracje konta, preferencji i klucza API.</p>
      <p class="muted">API: /api/login, /api/register, /api/downloads, /api/upload-screenshot</p>
    </div>
    {% endif %}
    """
    return render_page("Panel", body, user=user, tab=tab, downloads=downloads)


@app.route("/admin", methods=["GET"])
def admin_panel():
    admin = require_admin()
    if not admin:
        return redirect(url_for("login"))

    with db_conn() as conn:
        users = conn.execute(
            """
            SELECT u.id, u.username, u.approved, u.created_at,
                   SUM(CASE WHEN s.review_status='pending' THEN 1 ELSE 0 END) AS pending_screens
            FROM users u
            LEFT JOIN screenshots s ON s.user_id = u.id
            WHERE u.role = 'user'
            GROUP BY u.id, u.username, u.approved, u.created_at
            ORDER BY u.id DESC
            """
        ).fetchall()
        screenshots = conn.execute(
            """
            SELECT s.id, s.user_id, s.filename, s.review_status, s.review_note, u.username
            FROM screenshots s
            JOIN users u ON u.id = s.user_id
            ORDER BY s.id DESC
            """
        ).fetchall()
        downloads = conn.execute(
            "SELECT id, title, url, category, subcategory FROM download_items ORDER BY id DESC"
        ).fetchall()
        admin_messages = conn.execute(
            "SELECT m.id, m.topic, m.body, m.created_at, m.status, u.username FROM admin_messages m JOIN users u ON u.id = m.user_id ORDER BY m.id DESC LIMIT 100"
        ).fetchall()

    body = """
    <div class="top">
      <h2>Panel Admina</h2>
      <a class="btn secondary" href="{{ url_for('logout') }}">Wyloguj</a>
    </div>

    <div class="card">
      <h3>Uzytkownicy (akceptacja kont)</h3>
      <table>
        <tr><th>ID</th><th>Login</th><th>Status</th><th>Pending screeny</th><th>Akcje</th></tr>
        {% for u in users %}
        <tr>
          <td>{{ u['id'] }}</td>
          <td>{{ u['username'] }}</td>
          <td>{{ 'zaakceptowany' if u['approved'] == 1 else 'oczekuje' }}</td>
          <td>{{ u['pending_screens'] or 0 }}</td>
          <td>
            <form method="post" action="{{ url_for('admin_user_action') }}" style="display:inline-block">
              <input type="hidden" name="user_id" value="{{ u['id'] }}">
              <button name="action" value="approve">Akceptuj konto</button>
              <button class="secondary" name="action" value="reject">Odrzuc konto</button>
            </form>
          </td>
        </tr>
        {% endfor %}
      </table>
    </div>

    <div class="card">
      <h3>Screeny (sprawdzenie)</h3>
      <table>
        <tr><th>ID</th><th>Login</th><th>Podglad</th><th>Status</th><th>Akcje</th></tr>
        {% for s in screenshots %}
        <tr>
          <td>{{ s['id'] }}</td>
          <td>{{ s['username'] }}</td>
          <td><img src="{{ url_for('uploaded_file', filename=s['filename']) }}" alt="screen"></td>
          <td>{{ s['review_status'] }}{% if s['review_note'] %}<br><small>{{ s['review_note'] }}</small>{% endif %}</td>
          <td>
            <form method="post" action="{{ url_for('admin_screen_action') }}">
              <input type="hidden" name="screen_id" value="{{ s['id'] }}">
              <input name="note" placeholder="Notatka" />
              <button name="action" value="accept">Akceptuj</button>
              <button class="secondary" name="action" value="reject">Odrzuc</button>
            </form>
          </td>
        </tr>
        {% endfor %}
      </table>
    </div>

    <div class="card">
      <h3>Pobieranie (dodawanie plikow po linkach)</h3>
      <form method="post" action="{{ url_for('admin_add_download') }}">
        <label>Nazwa</label><input name="title" required>
        <label>Link pliku</label><input name="url" required>
        <label>Kategoria</label><input name="category" value="Pobieranie" required>
        <label>Podkategoria</label><input name="subcategory" value="Ogolne" required>
        <br><br><button type="submit">Dodaj</button>
      </form>
      <br>
      <table>
        <tr><th>Nazwa</th><th>Kategoria</th><th>Podkategoria</th><th>Przycisk</th></tr>
        {% for d in downloads %}
        <tr>
          <td>{{ d['title'] }}</td>
          <td>{{ d['category'] }}</td>
          <td>{{ d['subcategory'] }}</td>
          <td><a class="btn" href="{{ d['url'] }}" target="_blank">Pobierz</a></td>
        </tr>
        {% endfor %}
      </table>
    </div>

    <div class="card">
      <h3>Wiadomosci z apki</h3>
      <table>
        <tr><th>ID</th><th>Uzytkownik</th><th>Temat</th><th>Wiadomosc</th><th>Status</th><th>Data</th></tr>
        {% for m in admin_messages %}
        <tr>
          <td>{{ m['id'] }}</td>
          <td>{{ m['username'] }}</td>
          <td>{{ m['topic'] }}</td>
          <td>{{ m['body'] }}</td>
          <td>{{ m['status'] }}</td>
          <td>{{ m['created_at'] }}</td>
        </tr>
        {% endfor %}
      </table>
    </div>
    """
    return render_page("Admin", body, users=users, screenshots=screenshots, downloads=downloads, admin_messages=admin_messages)


@app.route("/admin/user-action", methods=["POST"])
def admin_user_action():
    admin = require_admin()
    if not admin:
        return redirect(url_for("login"))
    user_id = int(request.form.get("user_id", "0"))
    action = request.form.get("action", "")
    approved = 1 if action == "approve" else 0
    with db_conn() as conn:
        conn.execute(
            "UPDATE users SET approved = ?, approved_by = ?, approved_at = ? WHERE id = ? AND role = 'user'",
            (approved, admin["id"], now_iso(), user_id),
        )
    return redirect(url_for("admin_panel"))


@app.route("/admin/screen-action", methods=["POST"])
def admin_screen_action():
    admin = require_admin()
    if not admin:
        return redirect(url_for("login"))
    screen_id = int(request.form.get("screen_id", "0"))
    action = request.form.get("action", "")
    note = request.form.get("note", "").strip()
    status = "accepted" if action == "accept" else "rejected"
    with db_conn() as conn:
        conn.execute(
            """
            UPDATE screenshots
            SET review_status = ?, review_note = ?, reviewed_by = ?, reviewed_at = ?
            WHERE id = ?
            """,
            (status, note, admin["id"], now_iso(), screen_id),
        )
    return redirect(url_for("admin_panel"))


@app.route("/admin/add-download", methods=["POST"])
def admin_add_download():
    admin = require_admin()
    if not admin:
        return redirect(url_for("login"))
    title = request.form.get("title", "").strip()
    url = request.form.get("url", "").strip()
    category = request.form.get("category", "Pobieranie").strip() or "Pobieranie"
    subcategory = request.form.get("subcategory", "Ogolne").strip() or "Ogolne"
    if title and url:
        with db_conn() as conn:
            conn.execute(
                "INSERT INTO download_items (title, url, category, subcategory, created_at, created_by) VALUES (?, ?, ?, ?, ?, ?)",
                (title, url, category, subcategory, now_iso(), admin["id"]),
            )
    return redirect(url_for("admin_panel"))


@app.route("/uploads/<path:filename>")
def uploaded_file(filename: str):
    from flask import send_from_directory

    return send_from_directory(UPLOAD_DIR, filename)


@app.route("/api/register", methods=["POST"])
def api_register():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    screenshot = request.files.get("screenshot")

    if not username or not password:
        return jsonify({"ok": False, "error": "missing_credentials"}), 400
    if not screenshot or not screenshot.filename:
        return jsonify({"ok": False, "error": "missing_screenshot"}), 400
    if not allowed_file(screenshot.filename):
        return jsonify({"ok": False, "error": "bad_file_type"}), 400

    with db_conn() as conn:
        exists = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if exists:
            return jsonify({"ok": False, "error": "username_taken"}), 409

        conn.execute(
            "INSERT INTO users (username, password_hash, role, approved, friend_code, created_at) VALUES (?, ?, 'user', 0, ?, ?)",
            (username, generate_password_hash(password), _unique_friend_code(conn), now_iso()),
        )
        uid = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()["id"]
        safe_name = f"{uid}_{int(datetime.now(UTC).timestamp())}_{secure_filename(screenshot.filename)}"
        screenshot.save(UPLOAD_DIR / safe_name)
        conn.execute(
            "INSERT INTO screenshots (user_id, filename, uploaded_at) VALUES (?, ?, ?)",
            (uid, safe_name, now_iso()),
        )

    return jsonify({"ok": True, "message": "created_waiting_for_admin"})


@app.route("/api/login", methods=["POST"])
def api_login():
    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username", "")).strip()
    password = str(payload.get("password", ""))
    if not username or not password:
        return jsonify({"ok": False, "error": "missing_credentials"}), 400

    with db_conn() as conn:
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"ok": False, "error": "invalid_credentials"}), 401

    token = issue_token(user["id"])
    return jsonify(
        {
            "ok": True,
            "token": token,
            "user_id": user["id"],
            "username": user["username"],
            "friend_code": user["friend_code"],
            "role": user["role"],
            "approved": bool(user_access_ready(user["id"])),
        }
    )


@app.route("/api/status", methods=["GET"])
def api_status():
    user = api_user_from_header()
    if not user:
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    return jsonify(
        {
            "ok": True,
            "user_id": user["id"],
            "friend_code": user["friend_code"],
            "username": user["username"],
            "role": user["role"],
            "approved": bool(user_access_ready(user["id"])),
        }
    )


@app.route("/api/upload-screenshot", methods=["POST"])
def api_upload_screenshot():
    user = api_user_from_header()
    if not user:
        return jsonify({"ok": False, "error": "unauthorized"}), 401

    screenshot = request.files.get("screenshot")
    if not screenshot or not screenshot.filename:
        return jsonify({"ok": False, "error": "missing_screenshot"}), 400
    if not allowed_file(screenshot.filename):
        return jsonify({"ok": False, "error": "bad_file_type"}), 400

    with db_conn() as conn:
        safe_name = f"{user['id']}_{int(datetime.now(UTC).timestamp())}_{secure_filename(screenshot.filename)}"
        screenshot.save(UPLOAD_DIR / safe_name)
        conn.execute(
            "INSERT INTO screenshots (user_id, filename, uploaded_at) VALUES (?, ?, ?)",
            (user["id"], safe_name, now_iso()),
        )

    return jsonify({"ok": True, "message": "uploaded_waiting_review"})


@app.route("/api/friends/add", methods=["POST"])
def api_friends_add():
    user = api_user_from_header()
    if not user:
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    if not user_access_ready(user["id"]):
        return jsonify({"ok": False, "error": "pending_approval"}), 403

    payload = request.get_json(silent=True) or {}
    code = str(payload.get("friend_code", "")).strip().upper()
    if not code:
        return jsonify({"ok": False, "error": "missing_friend_code"}), 400

    with db_conn() as conn:
        friend = conn.execute("SELECT id, username FROM users WHERE friend_code = ?", (code,)).fetchone()
        if not friend:
            return jsonify({"ok": False, "error": "friend_not_found"}), 404
        if friend["id"] == user["id"]:
            return jsonify({"ok": False, "error": "cannot_add_self"}), 400

        conn.execute("INSERT OR IGNORE INTO friendships (user_id, friend_id, created_at) VALUES (?, ?, ?)", (user["id"], friend["id"], now_iso()))
        conn.execute("INSERT OR IGNORE INTO friendships (user_id, friend_id, created_at) VALUES (?, ?, ?)", (friend["id"], user["id"], now_iso()))

    return jsonify({"ok": True, "message": "friend_added", "friend_username": friend["username"]})


@app.route("/api/friends", methods=["GET"])
def api_friends_list():
    user = api_user_from_header()
    if not user:
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    if not user_access_ready(user["id"]):
        return jsonify({"ok": False, "error": "pending_approval"}), 403

    with db_conn() as conn:
        rows = conn.execute("SELECT u.id, u.username, u.friend_code FROM friendships f JOIN users u ON u.id = f.friend_id WHERE f.user_id = ? ORDER BY u.username COLLATE NOCASE ASC", (user["id"],)).fetchall()

    return jsonify({"ok": True, "items": [{"id": r["id"], "username": r["username"], "friend_code": r["friend_code"]} for r in rows]})


@app.route("/api/dm/send", methods=["POST"])
def api_dm_send():
    user = api_user_from_header()
    if not user:
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    if not user_access_ready(user["id"]):
        return jsonify({"ok": False, "error": "pending_approval"}), 403

    payload = request.get_json(silent=True) or {}
    to_user_id = int(payload.get("to_user_id", 0))
    body = str(payload.get("message", "")).strip()
    if to_user_id <= 0 or not body:
        return jsonify({"ok": False, "error": "bad_payload"}), 400

    with db_conn() as conn:
        rel = conn.execute("SELECT 1 FROM friendships WHERE user_id = ? AND friend_id = ?", (user["id"], to_user_id)).fetchone()
        if not rel:
            return jsonify({"ok": False, "error": "not_friend"}), 403

        conn.execute("INSERT INTO dm_messages (sender_id, receiver_id, body, created_at) VALUES (?, ?, ?, ?)", (user["id"], to_user_id, body, now_iso()))

    return jsonify({"ok": True, "message": "sent"})


@app.route("/api/dm/<int:friend_id>", methods=["GET"])
def api_dm_thread(friend_id: int):
    user = api_user_from_header()
    if not user:
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    if not user_access_ready(user["id"]):
        return jsonify({"ok": False, "error": "pending_approval"}), 403

    with db_conn() as conn:
        rel = conn.execute("SELECT 1 FROM friendships WHERE user_id = ? AND friend_id = ?", (user["id"], friend_id)).fetchone()
        if not rel:
            return jsonify({"ok": False, "error": "not_friend"}), 403

        rows = conn.execute("SELECT id, sender_id, receiver_id, body, created_at FROM dm_messages WHERE (sender_id = ? AND receiver_id = ?) OR (sender_id = ? AND receiver_id = ?) ORDER BY id ASC", (user["id"], friend_id, friend_id, user["id"])).fetchall()

    return jsonify({"ok": True, "items": [{"id": r["id"], "sender_id": r["sender_id"], "receiver_id": r["receiver_id"], "body": r["body"], "created_at": r["created_at"]} for r in rows]})


@app.route("/api/admin/contact", methods=["POST"])
def api_admin_contact():
    user = api_user_from_header()
    if not user:
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    if not user_access_ready(user["id"]):
        return jsonify({"ok": False, "error": "pending_approval"}), 403

    payload = request.get_json(silent=True) or {}
    topic = str(payload.get("topic", "Inne")).strip() or "Inne"
    body = str(payload.get("message", "")).strip()
    if not body:
        return jsonify({"ok": False, "error": "missing_message"}), 400

    with db_conn() as conn:
        conn.execute("INSERT INTO admin_messages (user_id, topic, body, created_at, status) VALUES (?, ?, ?, ?, 'open')", (user["id"], topic, body, now_iso()))

    return jsonify({"ok": True, "message": "sent_to_admin"})


@app.route("/api/admin/inbox", methods=["GET"])
def api_admin_inbox():
    user = api_user_from_header()
    if not user:
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    if user["role"] != "admin":
        return jsonify({"ok": False, "error": "forbidden"}), 403

    with db_conn() as conn:
        rows = conn.execute("SELECT m.id, m.topic, m.body, m.created_at, m.status, u.username FROM admin_messages m JOIN users u ON u.id = m.user_id ORDER BY m.id DESC").fetchall()

    return jsonify({"ok": True, "items": [{"id": r["id"], "username": r["username"], "topic": r["topic"], "body": r["body"], "created_at": r["created_at"], "status": r["status"]} for r in rows]})
@app.route("/api/downloads", methods=["GET"])
def api_downloads():
    user = api_user_from_header()
    if not user:
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    if not user_access_ready(user["id"]):
        return jsonify({"ok": False, "error": "pending_approval"}), 403

    with db_conn() as conn:
        rows = conn.execute(
            "SELECT id, title, url, category, subcategory FROM download_items ORDER BY id DESC"
        ).fetchall()
    return jsonify(
        {
            "ok": True,
            "items": [
                {
                    "id": r["id"],
                    "title": r["title"],
                    "category": r["category"],
                    "subcategory": r["subcategory"],
                    "download_label": "Pobierz",
                    "url": r["url"],
                }
                for r in rows
            ],
        }
    )


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=True)






















