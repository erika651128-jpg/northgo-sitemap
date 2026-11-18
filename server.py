"""Local server for the Northgo sitemap, public inquiries, and admin."""

from __future__ import annotations

import hashlib
import json
import mimetypes
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
DB_PATH = DATA / "northgo.sqlite"
CREDENTIALS_PATH = DATA / "admin-password.txt"
HOST = "127.0.0.1"
PORT = 8787
SESSION_HOURS = 12
PBKDF2_ROUNDS = 200_000
MAX_BODY = 100_000
SERVICES = {"貨運物流", "專案物流", "倉儲物流", "船務代理", "其他"}
STATUSES = {"new", "processing", "replied", "closed"}
BLOCKED = {".git", "data", "__pycache__"}

db_lock = threading.Lock()
login_failures: dict[str, list[datetime]] = {}


def now() -> datetime:
    return datetime.now(timezone.utc)


def iso(value: datetime) -> str:
    return value.replace(microsecond=0).isoformat()


def connect() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def hash_password(password: str, salt: bytes) -> str:
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)
    return digest.hex()


def init_db() -> None:
    DATA.mkdir(exist_ok=True)
    with db_lock:
        with connect() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    expires_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS inquiries (
                    id INTEGER PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    first_name TEXT NOT NULL,
                    last_name TEXT NOT NULL,
                    company TEXT NOT NULL,
                    email TEXT NOT NULL,
                    phone TEXT NOT NULL,
                    country TEXT NOT NULL,
                    service TEXT NOT NULL,
                    message TEXT NOT NULL,
                    admin_note TEXT NOT NULL DEFAULT ''
                );
                """
            )
            existing = db.execute("SELECT id FROM users WHERE username = ?", ("admin",)).fetchone()
            if existing is None:
                password = secrets.token_urlsafe(9)
                salt = secrets.token_bytes(16)
                db.execute(
                    "INSERT INTO users (username, password_hash, salt) VALUES (?, ?, ?)",
                    ("admin", hash_password(password, salt), salt.hex()),
                )
                CREDENTIALS_PATH.write_text(
                    "username: admin\npassword: " + password + "\n",
                    encoding="utf-8",
                )
                print("Admin login created. See data/admin-password.txt")


def clean(value: object, limit: int, multiline: bool = False) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    if multiline:
        lines = [" ".join(line.split()) for line in text.split("\n")]
        text = "\n".join(line for line in lines if line)
    else:
        text = " ".join(text.split())
    return text[:limit]


def valid_email(value: str) -> bool:
    if len(value) < 6 or len(value) > 160 or value.count("@") != 1:
        return False
    local, domain = value.split("@")
    return bool(local) and "." in domain and " " not in value


def inquiry_from_row(row: sqlite3.Row) -> dict:
    return {key: row[key] for key in row.keys()}


def public_fields(payload: dict) -> tuple[dict | None, str]:
    fields = {
        "first_name": clean(payload.get("first_name"), 80),
        "last_name": clean(payload.get("last_name"), 80),
        "company": clean(payload.get("company"), 120),
        "email": clean(payload.get("email"), 160),
        "phone": clean(payload.get("phone"), 40),
        "country": clean(payload.get("country"), 80),
        "service": clean(payload.get("service"), 40),
        "message": clean(payload.get("message"), 4000, multiline=True),
    }
    required = ("first_name", "last_name", "company", "email", "message")
    if any(not fields[key] for key in required):
        return None, "missing"
    if not valid_email(fields["email"]):
        return None, "email"
    if fields["service"] not in SERVICES:
        return None, "service"
    return fields, ""


class App(BaseHTTPRequestHandler):
    server_version = "NorthgoAdmin/1.0"

    def log_message(self, fmt: str, *args) -> None:
        print("%s - %s" % (self.address_string(), fmt % args))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/admin/me":
            self.handle_me()
            return
        if parsed.path == "/api/admin/inquiries":
            self.handle_list(parsed.query)
            return
        if parsed.path.startswith("/api/admin/inquiries/"):
            self.handle_get_one(parsed.path.rsplit("/", 1)[-1])
            return
        self.serve_file(parsed.path)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        payload = self.read_payload()
        if payload is None:
            self.send_json({"error": "invalid"}, 400)
            return
        if parsed.path == "/api/inquiries":
            self.handle_create(payload)
            return
        if parsed.path == "/api/admin/inquiries":
            self.handle_admin_create(payload)
            return
        if parsed.path == "/api/admin/login":
            self.handle_login(payload)
            return
        if parsed.path == "/api/admin/logout":
            self.handle_logout()
            return
        self.send_json({"error": "not_found"}, 404)

    def do_PATCH(self) -> None:
        parsed = urlparse(self.path)
        if not parsed.path.startswith("/api/admin/inquiries/"):
            self.send_json({"error": "not_found"}, 404)
            return
        payload = self.read_payload()
        if payload is None:
            self.send_json({"error": "invalid"}, 400)
            return
        self.handle_update(parsed.path.rsplit("/", 1)[-1], payload)

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        if not parsed.path.startswith("/api/admin/inquiries/"):
            self.send_json({"error": "not_found"}, 404)
            return
        self.handle_delete(parsed.path.rsplit("/", 1)[-1])

    def read_payload(self) -> dict | None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length < 0 or length > MAX_BODY:
            return None
        raw = self.rfile.read(length) if length else b""
        ctype = self.headers.get("Content-Type", "")
        try:
            if "application/json" in ctype:
                data = json.loads(raw.decode("utf-8") or "{}")
                return data if isinstance(data, dict) else None
            parsed = parse_qs(raw.decode("utf-8"), keep_blank_values=True)
            return {key: values[0] for key, values in parsed.items()}
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None

    def wants_html(self) -> bool:
        return "application/json" not in self.headers.get("Accept", "") and "application/json" not in self.headers.get("Content-Type", "")

    def send_json(self, payload: dict | list, status: int = 200, cookie: str | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def redirect(self, location: str, cookie: str | None = None) -> None:
        self.send_response(303)
        self.send_header("Location", location)
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def current_user(self) -> sqlite3.Row | None:
        cookie = SimpleCookie(self.headers.get("Cookie"))
        morsel = cookie.get("session")
        if morsel is None or not morsel.value:
            return None
        with db_lock:
            with connect() as db:
                db.execute("DELETE FROM sessions WHERE expires_at <= ?", (iso(now()),))
                row = db.execute(
                    """
                    SELECT users.id, users.username
                    FROM sessions JOIN users ON users.id = sessions.user_id
                    WHERE sessions.token = ?
                    """,
                    (morsel.value,),
                ).fetchone()
        return row

    def require_user(self) -> sqlite3.Row | None:
        user = self.current_user()
        if user is None:
            self.send_json({"error": "unauthorized"}, 401)
        return user

    def handle_create(self, payload: dict) -> None:
        fields, error = public_fields(payload)
        if fields is None:
            if self.wants_html():
                self.redirect("/inquire.html?error=" + error)
            else:
                self.send_json({"error": error}, 400)
            return
        stamp = iso(now())
        with db_lock:
            with connect() as db:
                cursor = db.execute(
                    """
                    INSERT INTO inquiries (
                        created_at, updated_at, status, first_name, last_name, company,
                        email, phone, country, service, message, admin_note
                    ) VALUES (?, ?, 'new', ?, ?, ?, ?, ?, ?, ?, ?, '')
                    """,
                    (
                        stamp,
                        stamp,
                        fields["first_name"],
                        fields["last_name"],
                        fields["company"],
                        fields["email"],
                        fields["phone"],
                        fields["country"],
                        fields["service"],
                        fields["message"],
                    ),
                )
                inquiry_id = cursor.lastrowid
        if self.wants_html():
            self.redirect("/inquire.html?sent=1")
        else:
            self.send_json({"id": inquiry_id}, 201)

    def handle_admin_create(self, payload: dict) -> None:
        if self.require_user() is None:
            return
        fields, error = public_fields(payload)
        if fields is None:
            self.send_json({"error": error}, 400)
            return
        status = clean(payload.get("status") or "new", 20)
        if status not in STATUSES:
            self.send_json({"error": "status"}, 400)
            return
        note = clean(payload.get("admin_note"), 4000, multiline=True)
        stamp = iso(now())
        with db_lock:
            with connect() as db:
                cursor = db.execute(
                    """
                    INSERT INTO inquiries (
                        created_at, updated_at, status, first_name, last_name, company,
                        email, phone, country, service, message, admin_note
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        stamp,
                        stamp,
                        status,
                        fields["first_name"],
                        fields["last_name"],
                        fields["company"],
                        fields["email"],
                        fields["phone"],
                        fields["country"],
                        fields["service"],
                        fields["message"],
                        note,
                    ),
                )
                saved = db.execute("SELECT * FROM inquiries WHERE id = ?", (cursor.lastrowid,)).fetchone()
        self.send_json(inquiry_from_row(saved), 201)

    def too_many_attempts(self, username: str) -> bool:
        recent = [item for item in login_failures.get(username, []) if item > now() - timedelta(minutes=10)]
        login_failures[username] = recent
        return len(recent) >= 8

    def handle_login(self, payload: dict) -> None:
        username = clean(payload.get("username"), 80)
        password = "" if payload.get("password") is None else str(payload.get("password"))
        if self.too_many_attempts(username):
            if self.wants_html():
                self.redirect("/admin/login.html?error=locked")
            else:
                self.send_json({"error": "locked"}, 429)
            return
        with db_lock:
            with connect() as db:
                user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        salt = bytes.fromhex(user["salt"]) if user else b""
        matched = user is not None and secrets.compare_digest(user["password_hash"], hash_password(password, salt))
        if not matched:
            login_failures.setdefault(username, []).append(now())
            if self.wants_html():
                self.redirect("/admin/login.html?error=1")
            else:
                self.send_json({"error": "invalid"}, 401)
            return
        token = secrets.token_urlsafe(32)
        expires = now() + timedelta(hours=SESSION_HOURS)
        with db_lock:
            with connect() as db:
                db.execute(
                    "INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)",
                    (token, user["id"], iso(expires)),
                )
        cookie = f"session={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_HOURS * 3600}"
        if self.wants_html():
            self.redirect("/admin/", cookie)
        else:
            self.send_json({"username": user["username"]}, cookie=cookie)

    def handle_logout(self) -> None:
        cookie = SimpleCookie(self.headers.get("Cookie"))
        morsel = cookie.get("session")
        if morsel is not None and morsel.value:
            with db_lock:
                with connect() as db:
                    db.execute("DELETE FROM sessions WHERE token = ?", (morsel.value,))
        cleared = "session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
        if self.wants_html():
            self.redirect("/admin/login.html", cleared)
        else:
            self.send_json({"ok": True}, cookie=cleared)

    def handle_me(self) -> None:
        user = self.require_user()
        if user is not None:
            self.send_json({"username": user["username"]})

    def handle_list(self, query: str) -> None:
        if self.require_user() is None:
            return
        params = parse_qs(query)
        status = clean(params.get("status", [""])[0], 20)
        term = clean(params.get("q", [""])[0], 80).lower()
        sql = "SELECT * FROM inquiries"
        values: list[str] = []
        where = []
        if status in STATUSES:
            where.append("status = ?")
            values.append(status)
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id DESC"
        with db_lock:
            with connect() as db:
                rows = db.execute(sql, values).fetchall()
        items = [inquiry_from_row(row) for row in rows]
        if term:
            items = [
                item
                for item in items
                if term in " ".join(
                    [
                        item["first_name"],
                        item["last_name"],
                        item["company"],
                        item["email"],
                        item["country"],
                        item["service"],
                        item["message"],
                    ]
                ).lower()
            ]
        self.send_json({"items": items})

    def find_inquiry(self, raw_id: str) -> sqlite3.Row | None:
        if not raw_id.isdigit():
            return None
        with db_lock:
            with connect() as db:
                return db.execute("SELECT * FROM inquiries WHERE id = ?", (int(raw_id),)).fetchone()

    def handle_get_one(self, raw_id: str) -> None:
        if self.require_user() is None:
            return
        row = self.find_inquiry(raw_id)
        if row is None:
            self.send_json({"error": "not_found"}, 404)
            return
        self.send_json(inquiry_from_row(row))

    def handle_update(self, raw_id: str, payload: dict) -> None:
        if self.require_user() is None:
            return
        current = self.find_inquiry(raw_id)
        if current is None:
            self.send_json({"error": "not_found"}, 404)
            return
        merged = {key: current[key] for key in ("first_name", "last_name", "company", "email", "phone", "country", "service", "message")}
        for key in merged:
            if key in payload:
                merged[key] = payload.get(key)
        fields, error = public_fields(merged)
        if fields is None:
            self.send_json({"error": error}, 400)
            return
        status = clean(payload.get("status", current["status"]), 20)
        if status not in STATUSES:
            self.send_json({"error": "status"}, 400)
            return
        note = clean(payload.get("admin_note", current["admin_note"]), 4000, multiline=True)
        with db_lock:
            with connect() as db:
                db.execute(
                    """
                    UPDATE inquiries SET
                        updated_at = ?, status = ?, first_name = ?, last_name = ?, company = ?,
                        email = ?, phone = ?, country = ?, service = ?, message = ?, admin_note = ?
                    WHERE id = ?
                    """,
                    (
                        iso(now()),
                        status,
                        fields["first_name"],
                        fields["last_name"],
                        fields["company"],
                        fields["email"],
                        fields["phone"],
                        fields["country"],
                        fields["service"],
                        fields["message"],
                        note,
                        int(raw_id),
                    ),
                )
                saved = db.execute("SELECT * FROM inquiries WHERE id = ?", (int(raw_id),)).fetchone()
        self.send_json(inquiry_from_row(saved))

    def handle_delete(self, raw_id: str) -> None:
        if self.require_user() is None:
            return
        if self.find_inquiry(raw_id) is None:
            self.send_json({"error": "not_found"}, 404)
            return
        with db_lock:
            with connect() as db:
                db.execute("DELETE FROM inquiries WHERE id = ?", (int(raw_id),))
        self.send_json({"ok": True})

    def serve_file(self, url_path: str) -> None:
        if url_path == "/admin":
            self.redirect("/admin/")
            return
        rel = unquote(url_path).lstrip("/")
        if rel in {"", "admin/"}:
            rel = "index.html" if rel == "" else "admin/index.html"
        candidate = (ROOT / rel).resolve()
        if ROOT not in candidate.parents and candidate != ROOT:
            self.send_error(403)
            return
        try:
            relative_parts = candidate.relative_to(ROOT).parts
        except ValueError:
            self.send_error(403)
            return
        if BLOCKED.intersection(relative_parts) or candidate.name == "server.py":
            self.send_error(404)
            return
        if candidate.is_dir():
            candidate = candidate / "index.html"
        if not candidate.is_file():
            self.send_error(404)
            return
        body = candidate.read_bytes()
        mime = mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
        if mime.startswith("text/") or mime in {"application/javascript", "image/svg+xml"}:
            mime += "; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


def main() -> None:
    init_db()
    server = ThreadingHTTPServer((HOST, PORT), App)
    print(f"Northgo admin running at http://{HOST}:{PORT}")
    server.serve_forever()


if __name__ == "__main__":
    main()
