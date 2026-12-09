"""Local server for the Northgo sitemap, public inquiries, and admin."""

from __future__ import annotations

import hashlib
import re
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
SERVICES = {
    "貨運物流": "貨運物流",
    "專案物流": "專案物流",
    "倉儲物流": "倉儲物流",
    "船務代理": "船務代理",
    "其他": "其他",
    "freight": "貨運物流",
    "project": "專案物流",
    "warehouse": "倉儲物流",
    "agency": "船務代理",
    "other": "其他",
}
STATUSES = {"new", "processing", "replied"}
LIMITING_PERMISSIONS = {"inquiries.own", "inquiries.status_processing"}
LANGS = {"zh", "ja", "en"}
SECTIONS = {"home", "services", "company", "contact", "legal"}
PAGE_STATUSES = {"live", "anchor", "wait", "note"}
MENU_KEYS = {"", "dashboard", "inquiries", "users", "roles", "permissions", "menus", "pages"}
ACCOUNT_STATUSES = {"active", "disabled"}
PERMISSION_SEED = [
    ("dashboard.view", "查看儀表板", "儀表板"),
    ("inquiries.read", "查看詢問", "詢問案件"),
    ("inquiries.own", "只看指派給自己的詢問", "詢問案件"),
    ("inquiries.update", "改狀態和備註", "詢問案件"),
    ("inquiries.status_processing", "狀態只能改成處理中", "詢問案件"),
    ("inquiries.assign", "指派詢問負責人", "詢問案件"),
    ("inquiries.delete", "刪除詢問", "詢問案件"),
    ("inquiries.write", "新增與修改詢問內容", "詢問案件"),
    ("users.read", "查看使用者", "使用者"),
    ("users.write", "管理使用者", "使用者"),
    ("roles.read", "查看角色", "角色"),
    ("roles.write", "管理角色", "角色"),
    ("permissions.read", "查看權限", "權限"),
    ("permissions.write", "管理權限", "權限"),
    ("menus.read", "查看選單", "選單"),
    ("menus.write", "管理選單", "選單"),
    ("pages.read", "查看前台頁面", "前台頁面"),
    ("pages.write", "管理前台頁面", "前台頁面"),
]
MENU_SEED = [
    ("儀表板", "dashboard", "dashboard.view", 10),
    ("詢問案件", "inquiries", "inquiries.read", 20),
    ("使用者", "users", "users.read", 30),
    ("角色", "roles", "roles.read", 40),
    ("權限", "permissions", "permissions.read", 50),
    ("前台頁面", "pages", "pages.read", 70),
    ("系統設定", "", "", 80),
    ("選單管理", "menus", "menus.read", 10),
]
USER_SELECT = """
    SELECT users.id, users.username, users.display_name, users.created_at, users.last_login, users.status, users.role_id,
           roles.code AS role_code, roles.name AS role_name
    FROM users LEFT JOIN roles ON roles.id = users.role_id
"""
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
                CREATE TABLE IF NOT EXISTS pages (
                    id INTEGER PRIMARY KEY,
                    lang TEXT NOT NULL,
                    section TEXT NOT NULL,
                    slug TEXT NOT NULL,
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL DEFAULT '',
                    path TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'live',
                    points TEXT NOT NULL DEFAULT '',
                    sort_order INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(lang, slug)
                );
                """
            )
            columns = [row[1] for row in db.execute("PRAGMA table_info(users)")]
            if "created_at" not in columns:
                db.execute("ALTER TABLE users ADD COLUMN created_at TEXT NOT NULL DEFAULT ''")
            if "display_name" not in columns:
                db.execute("ALTER TABLE users ADD COLUMN display_name TEXT NOT NULL DEFAULT ''")
            inquiry_columns = [row[1] for row in db.execute("PRAGMA table_info(inquiries)")]
            if "locale" not in inquiry_columns:
                db.execute("ALTER TABLE inquiries ADD COLUMN locale TEXT NOT NULL DEFAULT 'zh'")
            if "assignee_id" not in inquiry_columns:
                db.execute("ALTER TABLE inquiries ADD COLUMN assignee_id INTEGER")
            if "role_id" not in columns:
                db.execute("ALTER TABLE users ADD COLUMN role_id INTEGER")
            if "status" not in columns:
                db.execute("ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'active'")
            if "last_login" not in columns:
                db.execute("ALTER TABLE users ADD COLUMN last_login TEXT")
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS roles (
                    id INTEGER PRIMARY KEY,
                    code TEXT UNIQUE NOT NULL,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    is_system INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS permissions (
                    id INTEGER PRIMARY KEY,
                    code TEXT UNIQUE NOT NULL,
                    name TEXT NOT NULL,
                    group_name TEXT NOT NULL DEFAULT '',
                    is_system INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS role_permissions (
                    role_id INTEGER NOT NULL,
                    permission_id INTEGER NOT NULL,
                    PRIMARY KEY (role_id, permission_id)
                );
                CREATE TABLE IF NOT EXISTS menus (
                    id INTEGER PRIMARY KEY,
                    parent_id INTEGER,
                    label TEXT NOT NULL,
                    menu_key TEXT NOT NULL DEFAULT '',
                    permission_code TEXT NOT NULL DEFAULT '',
                    sort_order INTEGER NOT NULL DEFAULT 0,
                    visible INTEGER NOT NULL DEFAULT 1,
                    is_system INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            seed_pages(db)
            db.execute("UPDATE users SET status = 'active' WHERE status IS NULL OR status = ''")
            seed_rbac(db)
            db.execute(
                "UPDATE users SET created_at = ? WHERE created_at IS NULL OR created_at = ''",
                (iso(now()),),
            )
            existing = db.execute("SELECT id FROM users WHERE username = ?", ("admin",)).fetchone()
            if existing is None:
                password = secrets.token_urlsafe(9)
                salt = secrets.token_bytes(16)
                db.execute(
                    "INSERT INTO users (username, password_hash, salt, created_at, status) VALUES (?, ?, ?, ?, 'active')",
                    ("admin", hash_password(password, salt), salt.hex(), iso(now())),
                )
                seed_rbac(db)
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


INQUIRY_SELECT = """
    SELECT inquiries.*, users.display_name AS assignee_name, users.username AS assignee_username
    FROM inquiries LEFT JOIN users ON users.id = inquiries.assignee_id
"""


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
        "service": SERVICES.get(clean(payload.get("service"), 40), ""),
        "message": clean(payload.get("message"), 4000, multiline=True),
    }
    required = ("first_name", "last_name", "company", "email", "message")
    if any(not fields[key] for key in required):
        return None, "missing"
    if not valid_email(fields["email"]):
        return None, "email"
    if not fields["service"]:
        return None, "service"
    return fields, ""


def normalize_lang(value: object) -> str:
    lang = clean(value, 8)
    return lang if lang in LANGS else "zh"


def seed_pages(db: sqlite3.Connection) -> None:
    total = db.execute("SELECT COUNT(*) AS total FROM pages").fetchone()["total"]
    if total:
        return
    seed_path = ROOT / "content" / "pages.json"
    if not seed_path.is_file():
        return
    seed = json.loads(seed_path.read_text(encoding="utf-8"))
    for item in seed:
        for lang in ("zh", "ja", "en"):
            copy = item.get(lang)
            if not copy:
                continue
            db.execute(
                """
                INSERT INTO pages (lang, section, slug, title, summary, path, status, points, sort_order)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    lang,
                    item["section"],
                    item["slug"],
                    copy["title"],
                    copy.get("summary") or "",
                    item.get("path") or "",
                    item.get("status") or "live",
                    copy.get("points") or "",
                    item.get("sort") or 0,
                ),
            )


def seed_rbac(db: sqlite3.Connection) -> None:
    for code, name, group_name in PERMISSION_SEED:
        db.execute(
            "INSERT INTO permissions (code, name, group_name, is_system) VALUES (?, ?, ?, 1) ON CONFLICT(code) DO NOTHING",
            (code, name, group_name),
        )
    for code, name, description in (
        ("admin", "管理員", "可看全部詢問、修改狀態與備註、刪除詢問，並管理帳號和角色。"),
        ("sales", "業務", "可看全部詢問，並修改狀態與備註。不能刪除，也不能管理帳號。"),
        ("support", "客服", "只能看指派給自己的詢問，狀態只能改成處理中。不能刪除，也不能管理帳號。"),
        ("editor", "內容編輯", "可處理詢問案件與前台頁面。"),
        ("viewer", "唯讀人員", "只能查看詢問案件與前台頁面。"),
    ):
        db.execute(
            """
            INSERT INTO roles (code, name, description, is_system) VALUES (?, ?, ?, 1)
            ON CONFLICT(code) DO UPDATE SET name = excluded.name, description = excluded.description
            """,
            (code, name, description),
        )
    permissions = {row["code"]: row["id"] for row in db.execute("SELECT id, code FROM permissions")}
    roles = {row["code"]: row["id"] for row in db.execute("SELECT id, code FROM roles WHERE is_system = 1")}
    grants = {
        "admin": [permissions[code] for code, _, _ in PERMISSION_SEED if code in permissions and code not in LIMITING_PERMISSIONS],
        "sales": [permissions[code] for code in ("dashboard.view", "inquiries.read", "inquiries.update", "inquiries.assign") if code in permissions],
        "support": [permissions[code] for code in ("dashboard.view", "inquiries.read", "inquiries.own", "inquiries.update", "inquiries.status_processing") if code in permissions],
        "editor": [permissions[code] for code in ("dashboard.view", "inquiries.read", "inquiries.write", "inquiries.update", "pages.read", "pages.write") if code in permissions],
        "viewer": [permissions[code] for code in ("dashboard.view", "inquiries.read", "pages.read") if code in permissions],
    }
    for code, role_id in roles.items():
        linked = db.execute("SELECT COUNT(*) AS total FROM role_permissions WHERE role_id = ?", (role_id,)).fetchone()["total"]
        if code == "admin":
            for permission_id in grants["admin"]:
                db.execute(
                    "INSERT INTO role_permissions (role_id, permission_id) VALUES (?, ?) ON CONFLICT(role_id, permission_id) DO NOTHING",
                    (role_id, permission_id),
                )
        elif not linked:
            for permission_id in grants.get(code, []):
                db.execute("INSERT INTO role_permissions (role_id, permission_id) VALUES (?, ?)", (role_id, permission_id))
    admin_id = roles.get("admin")
    if admin_id:
        db.execute("UPDATE users SET role_id = ? WHERE role_id IS NULL", (admin_id,))
    if db.execute("SELECT COUNT(*) AS total FROM menus").fetchone()["total"] == 0:
        db.executemany(
            "INSERT INTO menus (label, menu_key, permission_code, sort_order, visible, is_system) VALUES (?, ?, ?, ?, 1, 1)",
            [item for item in MENU_SEED if item[1] != "menus"],
        )
    ensure_settings_menu(db)


def ensure_settings_menu(db: sqlite3.Connection) -> None:
    folder = db.execute("SELECT id FROM menus WHERE menu_key = '' AND label = '系統設定'").fetchone()
    if folder is None:
        cursor = db.execute(
            "INSERT INTO menus (label, menu_key, permission_code, sort_order, visible, is_system) VALUES ('系統設定', '', '', 80, 1, 1)"
        )
        folder_id = cursor.lastrowid
    else:
        folder_id = folder["id"]
    menu_admin = db.execute("SELECT id FROM menus WHERE menu_key = 'menus'").fetchone()
    if menu_admin is None:
        db.execute(
            "INSERT INTO menus (parent_id, label, menu_key, permission_code, sort_order, visible, is_system) VALUES (?, '選單管理', 'menus', 'menus.read', 10, 1, 1)",
            (folder_id,),
        )
        return
    db.execute(
        "UPDATE menus SET parent_id = ? WHERE menu_key = 'menus' AND (parent_id IS NULL OR parent_id = 0)",
        (folder_id,),
    )


def id_list(value: object) -> list[int]:
    source = value if isinstance(value, list) else str(value or "").split(",")
    ids: list[int] = []
    for item in source:
        try:
            number = int(item)
        except (TypeError, ValueError):
            continue
        if number > 0 and number not in ids:
            ids.append(number)
    return ids


def page_fields(payload: dict, current: dict | None = None) -> tuple[dict | None, str]:
    current = current or {}
    lang = normalize_lang(payload.get("lang", current.get("lang")))
    section = clean(payload.get("section", current.get("section")), 20)
    slug = clean(payload.get("slug", current.get("slug")), 40).lower()
    title = clean(payload.get("title", current.get("title")), 120)
    summary = clean(payload.get("summary", current.get("summary")), 800, multiline=True)
    path = clean(payload.get("path", current.get("path")), 160)
    status = clean(payload.get("status", current.get("status") or "live"), 20)
    points = clean(payload.get("points", current.get("points")), 4000, multiline=True)
    try:
        sort = int(payload.get("sort_order", current.get("sort_order") or 0))
    except (TypeError, ValueError):
        return None, "invalid"
    if section not in SECTIONS or status not in PAGE_STATUSES:
        return None, "invalid"
    if not re.fullmatch(r"[a-z0-9-]{1,40}", slug) or not title:
        return None, "invalid"
    return {
        "lang": lang,
        "section": section,
        "slug": slug,
        "title": title,
        "summary": summary,
        "path": path,
        "status": status,
        "points": points,
        "sort_order": max(0, min(9999, sort)),
    }, ""


class App(BaseHTTPRequestHandler):
    server_version = "NorthgoAdmin/1.0"

    def log_message(self, fmt: str, *args) -> None:
        print("%s - %s" % (self.address_string(), fmt % args))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/pages":
            self.handle_public_pages(parsed.query)
            return
        if parsed.path == "/api/admin/me":
            self.handle_me()
            return
        if parsed.path == "/api/admin/dashboard":
            self.handle_dashboard()
            return
        if parsed.path == "/api/admin/users":
            self.handle_user_list()
            return
        if parsed.path == "/api/admin/roles":
            self.handle_role_list()
            return
        if parsed.path == "/api/admin/permissions":
            self.handle_permission_list()
            return
        if parsed.path == "/api/admin/menus":
            self.handle_menu_list()
            return
        if parsed.path.startswith("/api/admin/users/"):
            self.send_json({"error": "not_found"}, 404)
            return
        if parsed.path == "/api/admin/pages":
            self.handle_admin_pages(parsed.query)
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
        if parsed.path == "/api/admin/pages":
            self.handle_page_create(payload)
            return
        if parsed.path == "/api/admin/users":
            self.handle_user_create(payload)
            return
        if parsed.path == "/api/admin/roles":
            self.handle_role_create(payload)
            return
        if parsed.path == "/api/admin/permissions":
            self.handle_permission_create(payload)
            return
        if parsed.path == "/api/admin/menus":
            self.handle_menu_create(payload)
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
        payload = self.read_payload()
        if payload is None:
            self.send_json({"error": "invalid"}, 400)
            return
        if parsed.path.startswith("/api/admin/pages/"):
            self.handle_page_update(parsed.path.rsplit("/", 1)[-1], payload)
            return
        if parsed.path.startswith("/api/admin/roles/"):
            self.handle_role_update(parsed.path.rsplit("/", 1)[-1], payload)
            return
        if parsed.path.startswith("/api/admin/permissions/"):
            self.handle_permission_update(parsed.path.rsplit("/", 1)[-1], payload)
            return
        if parsed.path.startswith("/api/admin/menus/"):
            self.handle_menu_update(parsed.path.rsplit("/", 1)[-1], payload)
            return
        if parsed.path.startswith("/api/admin/users/"):
            self.handle_user_update(parsed.path.rsplit("/", 1)[-1], payload)
            return
        if not parsed.path.startswith("/api/admin/inquiries/"):
            self.send_json({"error": "not_found"}, 404)
            return
        self.handle_update(parsed.path.rsplit("/", 1)[-1], payload)

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/admin/pages/"):
            self.handle_page_delete(parsed.path.rsplit("/", 1)[-1])
            return
        if parsed.path.startswith("/api/admin/roles/"):
            self.handle_role_delete(parsed.path.rsplit("/", 1)[-1])
            return
        if parsed.path.startswith("/api/admin/permissions/"):
            self.handle_permission_delete(parsed.path.rsplit("/", 1)[-1])
            return
        if parsed.path.startswith("/api/admin/menus/"):
            self.handle_menu_delete(parsed.path.rsplit("/", 1)[-1])
            return
        if parsed.path.startswith("/api/admin/users/"):
            self.handle_user_delete(parsed.path.rsplit("/", 1)[-1])
            return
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
                    SELECT users.id, users.username, users.display_name, users.role_id, users.status,
                           roles.code AS role_code, roles.name AS role_name
                    FROM sessions JOIN users ON users.id = sessions.user_id
                    LEFT JOIN roles ON roles.id = users.role_id
                    WHERE sessions.token = ?
                    """,
                    (morsel.value,),
                ).fetchone()
                if row is None or row["status"] == "disabled":
                    return None
                codes = [
                    item["code"]
                    for item in db.execute(
                        """
                        SELECT permissions.code FROM role_permissions
                        JOIN permissions ON permissions.id = role_permissions.permission_id
                        WHERE role_permissions.role_id = ?
                        """,
                        (row["role_id"],),
                    )
                ] if row["role_id"] else []
        data = dict(row)
        data["permissions"] = codes
        return data

    def require_user(self) -> dict | None:
        user = self.current_user()
        if user is None:
            self.send_json({"error": "unauthorized"}, 401)
        return user

    def require_permission(self, code: str) -> dict | None:
        user = self.require_user()
        if user is None:
            return None
        if code not in user["permissions"]:
            self.send_json({"error": "forbidden"}, 403)
            return None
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
                        created_at, updated_at, status, locale, first_name, last_name, company,
                        email, phone, country, service, message, admin_note
                    ) VALUES (?, ?, 'new', ?, ?, ?, ?, ?, ?, ?, ?, ?, '')
                    """,
                    (
                        stamp,
                        stamp,
                        normalize_lang(payload.get("locale")),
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
        if self.require_permission("inquiries.write") is None:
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
                assignee, assignee_error = self.assignee_value(db, payload)
                if assignee_error:
                    self.send_json({"error": assignee_error}, 400)
                    return
                cursor = db.execute(
                    """
                    INSERT INTO inquiries (
                        created_at, updated_at, status, locale, first_name, last_name, company,
                        email, phone, country, service, message, admin_note, assignee_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        stamp,
                        stamp,
                        status,
                        normalize_lang(payload.get("locale")),
                        fields["first_name"],
                        fields["last_name"],
                        fields["company"],
                        fields["email"],
                        fields["phone"],
                        fields["country"],
                        fields["service"],
                        fields["message"],
                        note,
                        assignee,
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
        if matched and user["status"] == "disabled":
            if self.wants_html():
                self.redirect("/admin/login.html?error=disabled")
            else:
                self.send_json({"error": "disabled"}, 403)
            return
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
                db.execute("UPDATE users SET last_login = ? WHERE id = ?", (iso(now()), user["id"]))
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
        if user is None:
            return
        with db_lock:
            with connect() as db:
                menus = [
                    dict(row)
                    for row in db.execute(
                        "SELECT id, parent_id, label, menu_key, permission_code, sort_order FROM menus WHERE visible = 1 ORDER BY sort_order ASC, id ASC"
                    )
                ]
        visible = [row for row in menus if not row["permission_code"] or row["permission_code"] in user["permissions"]]
        self.send_json({
            "id": user["id"],
            "username": user["username"],
            "display_name": user["display_name"] or "",
            "status": user["status"] or "active",
            "role": {"id": user["role_id"], "code": user["role_code"], "name": user["role_name"]} if user["role_id"] else None,
            "permissions": user["permissions"],
            "menus": visible,
        })

    def valid_username(self, value: str) -> bool:
        return re.fullmatch(r"[A-Za-z0-9._-]{3,40}", value) is not None

    def public_user(self, row: sqlite3.Row | dict) -> dict:
        return {
            "id": row["id"],
            "username": row["username"],
            "display_name": row["display_name"] or "",
            "created_at": row["created_at"] or "",
            "last_login": row["last_login"] or "",
            "status": row["status"] or "active",
            "role_id": row["role_id"],
            "role_code": row["role_code"] or "",
            "role_name": row["role_name"] or "",
        }

    def loses_last_admin(self, db: sqlite3.Connection, current: sqlite3.Row, next_code: str, next_status: str) -> bool:
        admin = db.execute("SELECT id FROM roles WHERE code = 'admin'").fetchone()
        if admin is None or current["role_id"] != admin["id"] or current["status"] == "disabled":
            return False
        if next_code == "admin" and next_status == "active":
            return False
        others = db.execute(
            "SELECT COUNT(*) AS total FROM users WHERE role_id = ? AND status != 'disabled' AND id != ?",
            (admin["id"], current["id"]),
        ).fetchone()["total"]
        return others < 1

    def handle_user_list(self) -> None:
        actor = self.require_permission("users.read")
        if actor is None:
            return
        with db_lock:
            with connect() as db:
                rows = db.execute(USER_SELECT + " ORDER BY users.id ASC").fetchall()
        self.send_json({"items": [self.public_user(row) for row in rows], "current_id": actor["id"]})

    def handle_user_create(self, payload: dict) -> None:
        if self.require_permission("users.write") is None:
            return
        username = clean(payload.get("username"), 40)
        display_name = clean(payload.get("display_name"), 40)
        password = "" if payload.get("password") is None else str(payload.get("password"))
        status = clean(payload.get("status") or "active", 20)
        if not self.valid_username(username):
            self.send_json({"error": "username"}, 400)
            return
        if len(password) < 8:
            self.send_json({"error": "password"}, 400)
            return
        if status not in ACCOUNT_STATUSES:
            self.send_json({"error": "invalid"}, 400)
            return
        salt = secrets.token_bytes(16)
        try:
            with db_lock:
                with connect() as db:
                    role = db.execute("SELECT id FROM roles WHERE id = ?", (payload.get("role_id"),)).fetchone()
                    if role is None:
                        self.send_json({"error": "invalid"}, 400)
                        return
                    cursor = db.execute(
                        "INSERT INTO users (username, password_hash, salt, display_name, created_at, status, role_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (username, hash_password(password, salt), salt.hex(), display_name, iso(now()), status, role["id"]),
                    )
                    saved = db.execute(USER_SELECT + " WHERE users.id = ?", (cursor.lastrowid,)).fetchone()
            self.send_json(self.public_user(saved), 201)
        except sqlite3.IntegrityError:
            self.send_json({"error": "taken"}, 409)

    def handle_user_update(self, raw_id: str, payload: dict) -> None:
        actor = self.require_permission("users.write")
        if actor is None:
            return
        if not raw_id.isdigit():
            self.send_json({"error": "not_found"}, 404)
            return
        username_id = int(raw_id)
        with db_lock:
            with connect() as db:
                current = db.execute("SELECT * FROM users WHERE id = ?", (username_id,)).fetchone()
                if current is None:
                    self.send_json({"error": "not_found"}, 404)
                    return
                username = clean(payload.get("username", current["username"]), 40)
                display_name = clean(payload.get("display_name", current["display_name"]), 40)
                password = "" if payload.get("password") is None else str(payload.get("password"))
                status = clean(payload.get("status", current["status"] or "active"), 20)
                role = db.execute("SELECT id, code FROM roles WHERE id = ?", (payload.get("role_id", current["role_id"]),)).fetchone()
                if not self.valid_username(username):
                    self.send_json({"error": "username"}, 400)
                    return
                if password and len(password) < 8:
                    self.send_json({"error": "password"}, 400)
                    return
                if status not in ACCOUNT_STATUSES or role is None:
                    self.send_json({"error": "invalid"}, 400)
                    return
                if actor["id"] == username_id and status == "disabled":
                    self.send_json({"error": "self"}, 400)
                    return
                if self.loses_last_admin(db, current, role["code"], status):
                    self.send_json({"error": "last_admin"}, 400)
                    return
                salt = secrets.token_bytes(16) if password else bytes.fromhex(current["salt"])
                digest = hash_password(password, salt) if password else current["password_hash"]
                try:
                    db.execute(
                        "UPDATE users SET username = ?, display_name = ?, password_hash = ?, salt = ?, status = ?, role_id = ? WHERE id = ?",
                        (username, display_name, digest, salt.hex(), status, role["id"], username_id),
                    )
                except sqlite3.IntegrityError:
                    self.send_json({"error": "taken"}, 409)
                    return
                if password or status == "disabled":
                    db.execute("DELETE FROM sessions WHERE user_id = ?", (username_id,))
                saved = db.execute(USER_SELECT + " WHERE users.id = ?", (username_id,)).fetchone()
        self.send_json(self.public_user(saved))

    def handle_user_delete(self, raw_id: str) -> None:
        actor = self.require_permission("users.write")
        if actor is None:
            return
        if not raw_id.isdigit():
            self.send_json({"error": "not_found"}, 404)
            return
        if int(raw_id) == actor["id"]:
            self.send_json({"error": "self"}, 400)
            return
        with db_lock:
            with connect() as db:
                total = db.execute("SELECT COUNT(*) AS total FROM users").fetchone()["total"]
                if total <= 1:
                    self.send_json({"error": "last"}, 400)
                    return
                current = db.execute("SELECT * FROM users WHERE id = ?", (int(raw_id),)).fetchone()
                if current is None:
                    self.send_json({"error": "not_found"}, 404)
                    return
                if self.loses_last_admin(db, current, "", "disabled"):
                    self.send_json({"error": "last_admin"}, 400)
                    return
                db.execute("DELETE FROM sessions WHERE user_id = ?", (int(raw_id),))
                db.execute("DELETE FROM users WHERE id = ?", (int(raw_id),))
        self.send_json({"ok": True})

    def handle_dashboard(self) -> None:
        actor = self.require_permission("dashboard.view")
        if actor is None:
            return
        with db_lock:
            with connect() as db:
                own = "inquiries.own" in actor["permissions"]
                inquiry_count = (
                    db.execute("SELECT COUNT(*) AS total FROM inquiries WHERE assignee_id = ?", (actor["id"],)).fetchone()["total"]
                    if own
                    else db.execute("SELECT COUNT(*) AS total FROM inquiries").fetchone()["total"]
                )
                counts = {
                    "inquiries": inquiry_count,
                    "users": db.execute("SELECT COUNT(*) AS total FROM users").fetchone()["total"],
                    "roles": db.execute("SELECT COUNT(*) AS total FROM roles").fetchone()["total"],
                    "pages": db.execute("SELECT COUNT(*) AS total FROM pages").fetchone()["total"],
                }
                recent = []
                if "inquiries.read" in actor["permissions"]:
                    recent_sql = "SELECT id, created_at, first_name, last_name, company, status FROM inquiries"
                    recent_args: tuple = ()
                    if own:
                        recent_sql += " WHERE assignee_id = ?"
                        recent_args = (actor["id"],)
                    recent_sql += " ORDER BY id DESC LIMIT 5"
                    recent = [inquiry_from_row(row) for row in db.execute(recent_sql, recent_args)]
        self.send_json({**counts, "recent": recent})

    def handle_role_list(self) -> None:
        actor = self.require_user()
        if actor is None:
            return
        if "roles.read" not in actor["permissions"] and "users.read" not in actor["permissions"] and "users.write" not in actor["permissions"]:
            self.send_json({"error": "forbidden"}, 403)
            return
        manage = "roles.read" in actor["permissions"]
        with db_lock:
            with connect() as db:
                roles = db.execute("SELECT * FROM roles ORDER BY is_system DESC, id ASC").fetchall()
                links = db.execute("SELECT role_id, permission_id FROM role_permissions").fetchall()
                counts = db.execute("SELECT role_id, COUNT(*) AS total FROM users GROUP BY role_id").fetchall()
        count_map = {row["role_id"]: row["total"] for row in counts}
        items = []
        for role in roles:
            item = {
                "id": role["id"],
                "code": role["code"],
                "name": role["name"],
                "description": role["description"],
                "is_system": role["is_system"],
                "user_count": count_map.get(role["id"], 0),
            }
            if manage:
                item["permission_ids"] = [row["permission_id"] for row in links if row["role_id"] == role["id"]]
            items.append(item)
        self.send_json({"items": items})

    def role_fields(self, db: sqlite3.Connection, payload: dict, current: sqlite3.Row | None = None) -> tuple[dict | None, str]:
        current_code = "" if current is None else current["code"]
        current_name = "" if current is None else current["name"]
        current_description = "" if current is None else current["description"]
        code = clean(payload.get("code", current_code), 32).lower()
        name = clean(payload.get("name", current_name), 40)
        description = clean(payload.get("description", current_description), 200)
        permission_ids = id_list(payload.get("permission_ids"))
        if re.fullmatch(r"[a-z][a-z0-9_]{1,31}", code) is None or not name:
            return None, "invalid"
        if current is not None and current["is_system"] and code != current["code"]:
            return None, "system"
        if permission_ids:
            found = db.execute(
                f"SELECT id FROM permissions WHERE id IN ({','.join('?' for _ in permission_ids)})",
                permission_ids,
            ).fetchall()
            if len(found) != len(permission_ids):
                return None, "invalid"
        return {"code": code, "name": name, "description": description, "permission_ids": permission_ids}, ""

    def replace_role_permissions(self, db: sqlite3.Connection, role_id: int, permission_ids: list[int]) -> None:
        db.execute("DELETE FROM role_permissions WHERE role_id = ?", (role_id,))
        for permission_id in permission_ids:
            db.execute("INSERT INTO role_permissions (role_id, permission_id) VALUES (?, ?)", (role_id, permission_id))

    def role_detail(self, db: sqlite3.Connection, role_id: int) -> dict:
        role = db.execute("SELECT * FROM roles WHERE id = ?", (role_id,)).fetchone()
        links = db.execute("SELECT permission_id FROM role_permissions WHERE role_id = ?", (role_id,)).fetchall()
        users = db.execute("SELECT COUNT(*) AS total FROM users WHERE role_id = ?", (role_id,)).fetchone()["total"]
        return {
            "id": role["id"],
            "code": role["code"],
            "name": role["name"],
            "description": role["description"],
            "is_system": role["is_system"],
            "user_count": users,
            "permission_ids": [row["permission_id"] for row in links],
        }

    def handle_role_create(self, payload: dict) -> None:
        if self.require_permission("roles.write") is None:
            return
        try:
            with db_lock:
                with connect() as db:
                    fields, error = self.role_fields(db, payload)
                    if fields is None:
                        self.send_json({"error": error}, 400)
                        return
                    cursor = db.execute(
                        "INSERT INTO roles (code, name, description, is_system) VALUES (?, ?, ?, 0)",
                        (fields["code"], fields["name"], fields["description"]),
                    )
                    self.replace_role_permissions(db, cursor.lastrowid, fields["permission_ids"])
                    saved = self.role_detail(db, cursor.lastrowid)
            self.send_json(saved, 201)
        except sqlite3.IntegrityError:
            self.send_json({"error": "taken"}, 409)

    def handle_role_update(self, raw_id: str, payload: dict) -> None:
        if self.require_permission("roles.write") is None:
            return
        if not raw_id.isdigit():
            self.send_json({"error": "not_found"}, 404)
            return
        try:
            with db_lock:
                with connect() as db:
                    current = db.execute("SELECT * FROM roles WHERE id = ?", (int(raw_id),)).fetchone()
                    if current is None:
                        self.send_json({"error": "not_found"}, 404)
                        return
                    fields, error = self.role_fields(db, payload, current)
                    if fields is None:
                        self.send_json({"error": error}, 400)
                        return
                    if current["code"] == "admin":
                        required = [
                            row["id"]
                            for row in db.execute("SELECT id FROM permissions WHERE code IN ('users.write', 'roles.write', 'menus.write')")
                        ]
                        if any(permission_id not in fields["permission_ids"] for permission_id in required):
                            self.send_json({"error": "admin_lock"}, 400)
                            return
                    db.execute(
                        "UPDATE roles SET code = ?, name = ?, description = ? WHERE id = ?",
                        (fields["code"], fields["name"], fields["description"], int(raw_id)),
                    )
                    self.replace_role_permissions(db, int(raw_id), fields["permission_ids"])
                    saved = self.role_detail(db, int(raw_id))
            self.send_json(saved)
        except sqlite3.IntegrityError:
            self.send_json({"error": "taken"}, 409)

    def handle_role_delete(self, raw_id: str) -> None:
        if self.require_permission("roles.write") is None:
            return
        if not raw_id.isdigit():
            self.send_json({"error": "not_found"}, 404)
            return
        with db_lock:
            with connect() as db:
                current = db.execute("SELECT * FROM roles WHERE id = ?", (int(raw_id),)).fetchone()
                if current is None:
                    self.send_json({"error": "not_found"}, 404)
                    return
                if current["is_system"]:
                    self.send_json({"error": "system"}, 400)
                    return
                used = db.execute("SELECT COUNT(*) AS total FROM users WHERE role_id = ?", (int(raw_id),)).fetchone()["total"]
                if used:
                    self.send_json({"error": "in_use"}, 400)
                    return
                db.execute("DELETE FROM role_permissions WHERE role_id = ?", (int(raw_id),))
                db.execute("DELETE FROM roles WHERE id = ?", (int(raw_id),))
        self.send_json({"ok": True})

    def handle_permission_list(self) -> None:
        actor = self.require_user()
        if actor is None:
            return
        if not any(code in actor["permissions"] for code in ("permissions.read", "roles.read", "roles.write", "menus.read", "menus.write")):
            self.send_json({"error": "forbidden"}, 403)
            return
        with db_lock:
            with connect() as db:
                rows = db.execute("SELECT * FROM permissions ORDER BY group_name ASC, id ASC").fetchall()
        self.send_json({"items": [inquiry_from_row(row) for row in rows]})

    def permission_fields(self, payload: dict, current: sqlite3.Row | None = None) -> tuple[dict | None, str]:
        code = clean(payload.get("code", "" if current is None else current["code"]), 48).lower()
        name = clean(payload.get("name", "" if current is None else current["name"]), 40)
        group_name = clean(payload.get("group_name", "" if current is None else current["group_name"]), 40)
        if re.fullmatch(r"[a-z][a-z0-9_.]{1,47}", code) is None or not name:
            return None, "invalid"
        if current is not None and current["is_system"] and code != current["code"]:
            return None, "system"
        return {"code": code, "name": name, "group_name": group_name}, ""

    def handle_permission_create(self, payload: dict) -> None:
        if self.require_permission("permissions.write") is None:
            return
        fields, error = self.permission_fields(payload)
        if fields is None:
            self.send_json({"error": error}, 400)
            return
        try:
            with db_lock:
                with connect() as db:
                    cursor = db.execute(
                        "INSERT INTO permissions (code, name, group_name, is_system) VALUES (?, ?, ?, 0)",
                        (fields["code"], fields["name"], fields["group_name"]),
                    )
                    saved = db.execute("SELECT * FROM permissions WHERE id = ?", (cursor.lastrowid,)).fetchone()
            self.send_json(inquiry_from_row(saved), 201)
        except sqlite3.IntegrityError:
            self.send_json({"error": "taken"}, 409)

    def handle_permission_update(self, raw_id: str, payload: dict) -> None:
        if self.require_permission("permissions.write") is None:
            return
        if not raw_id.isdigit():
            self.send_json({"error": "not_found"}, 404)
            return
        try:
            with db_lock:
                with connect() as db:
                    current = db.execute("SELECT * FROM permissions WHERE id = ?", (int(raw_id),)).fetchone()
                    if current is None:
                        self.send_json({"error": "not_found"}, 404)
                        return
                    fields, error = self.permission_fields(payload, current)
                    if fields is None:
                        self.send_json({"error": error}, 400)
                        return
                    db.execute(
                        "UPDATE permissions SET code = ?, name = ?, group_name = ? WHERE id = ?",
                        (fields["code"], fields["name"], fields["group_name"], int(raw_id)),
                    )
                    if fields["code"] != current["code"]:
                        db.execute("UPDATE menus SET permission_code = ? WHERE permission_code = ?", (fields["code"], current["code"]))
                    saved = db.execute("SELECT * FROM permissions WHERE id = ?", (int(raw_id),)).fetchone()
            self.send_json(inquiry_from_row(saved))
        except sqlite3.IntegrityError:
            self.send_json({"error": "taken"}, 409)

    def handle_permission_delete(self, raw_id: str) -> None:
        if self.require_permission("permissions.write") is None:
            return
        if not raw_id.isdigit():
            self.send_json({"error": "not_found"}, 404)
            return
        with db_lock:
            with connect() as db:
                current = db.execute("SELECT * FROM permissions WHERE id = ?", (int(raw_id),)).fetchone()
                if current is None:
                    self.send_json({"error": "not_found"}, 404)
                    return
                if current["is_system"]:
                    self.send_json({"error": "system"}, 400)
                    return
                used = db.execute("SELECT COUNT(*) AS total FROM role_permissions WHERE permission_id = ?", (int(raw_id),)).fetchone()["total"]
                menus = db.execute("SELECT COUNT(*) AS total FROM menus WHERE permission_code = ?", (current["code"],)).fetchone()["total"]
                if used or menus:
                    self.send_json({"error": "in_use"}, 400)
                    return
                db.execute("DELETE FROM permissions WHERE id = ?", (int(raw_id),))
        self.send_json({"ok": True})

    def menu_fields(self, db: sqlite3.Connection, payload: dict, current: sqlite3.Row | None = None) -> tuple[dict | None, str]:
        label = clean(payload.get("label", "" if current is None else current["label"]), 40)
        menu_key = clean(payload.get("menu_key", "" if current is None else current["menu_key"]), 32)
        permission_code = clean(payload.get("permission_code", "" if current is None else current["permission_code"]), 48)
        parent_raw = payload.get("parent_id", None if current is None else current["parent_id"])
        parent_id = None if parent_raw in ("", None) else int(parent_raw) if str(parent_raw).isdigit() else -1
        try:
            sort = int(payload.get("sort_order", 0 if current is None else current["sort_order"]))
        except (TypeError, ValueError):
            return None, "invalid"
        visible_raw = payload.get("visible", 1 if current is None else current["visible"])
        visible = 1 if str(visible_raw) in {"1", "true", "True"} else 0
        if not label or menu_key not in MENU_KEYS:
            return None, "invalid"
        if permission_code and db.execute("SELECT id FROM permissions WHERE code = ?", (permission_code,)).fetchone() is None:
            return None, "invalid"
        if parent_id == -1:
            return None, "invalid"
        if parent_id is not None:
            if current is not None and parent_id == current["id"]:
                return None, "invalid"
            parent = db.execute("SELECT id, parent_id FROM menus WHERE id = ?", (parent_id,)).fetchone()
            if parent is None or parent["parent_id"]:
                return None, "invalid"
            if current is not None and db.execute("SELECT id FROM menus WHERE parent_id = ?", (current["id"],)).fetchone():
                return None, "invalid"
        return {
            "label": label,
            "menu_key": menu_key,
            "permission_code": permission_code,
            "parent_id": parent_id,
            "sort_order": max(0, min(9999, sort)),
            "visible": visible,
        }, ""

    def handle_menu_list(self) -> None:
        if self.require_permission("menus.read") is None:
            return
        with db_lock:
            with connect() as db:
                rows = db.execute("SELECT * FROM menus ORDER BY sort_order ASC, id ASC").fetchall()
        self.send_json({"items": [inquiry_from_row(row) for row in rows]})

    def handle_menu_create(self, payload: dict) -> None:
        if self.require_permission("menus.write") is None:
            return
        with db_lock:
            with connect() as db:
                fields, error = self.menu_fields(db, payload)
                if fields is None:
                    self.send_json({"error": error}, 400)
                    return
                cursor = db.execute(
                    "INSERT INTO menus (parent_id, label, menu_key, permission_code, sort_order, visible, is_system) VALUES (?, ?, ?, ?, ?, ?, 0)",
                    (fields["parent_id"], fields["label"], fields["menu_key"], fields["permission_code"], fields["sort_order"], fields["visible"]),
                )
                saved = db.execute("SELECT * FROM menus WHERE id = ?", (cursor.lastrowid,)).fetchone()
        self.send_json(inquiry_from_row(saved), 201)

    def handle_menu_update(self, raw_id: str, payload: dict) -> None:
        if self.require_permission("menus.write") is None:
            return
        if not raw_id.isdigit():
            self.send_json({"error": "not_found"}, 404)
            return
        with db_lock:
            with connect() as db:
                current = db.execute("SELECT * FROM menus WHERE id = ?", (int(raw_id),)).fetchone()
                if current is None:
                    self.send_json({"error": "not_found"}, 404)
                    return
                fields, error = self.menu_fields(db, payload, current)
                if fields is None:
                    self.send_json({"error": error}, 400)
                    return
                db.execute(
                    "UPDATE menus SET parent_id = ?, label = ?, menu_key = ?, permission_code = ?, sort_order = ?, visible = ? WHERE id = ?",
                    (fields["parent_id"], fields["label"], fields["menu_key"], fields["permission_code"], fields["sort_order"], fields["visible"], int(raw_id)),
                )
                saved = db.execute("SELECT * FROM menus WHERE id = ?", (int(raw_id),)).fetchone()
        self.send_json(inquiry_from_row(saved))

    def handle_menu_delete(self, raw_id: str) -> None:
        if self.require_permission("menus.write") is None:
            return
        if not raw_id.isdigit():
            self.send_json({"error": "not_found"}, 404)
            return
        with db_lock:
            with connect() as db:
                current = db.execute("SELECT * FROM menus WHERE id = ?", (int(raw_id),)).fetchone()
                if current is None:
                    self.send_json({"error": "not_found"}, 404)
                    return
                if current["is_system"]:
                    self.send_json({"error": "system"}, 400)
                    return
                children = db.execute("SELECT COUNT(*) AS total FROM menus WHERE parent_id = ?", (int(raw_id),)).fetchone()["total"]
                if children:
                    self.send_json({"error": "in_use"}, 400)
                    return
                db.execute("DELETE FROM menus WHERE id = ?", (int(raw_id),))
        self.send_json({"ok": True})

    def sees_own_inquiries(self, user: dict) -> bool:
        return "inquiries.own" in user["permissions"]

    def can_read_inquiry(self, user: dict, row: sqlite3.Row) -> bool:
        if "inquiries.read" not in user["permissions"]:
            return False
        if self.sees_own_inquiries(user) and row["assignee_id"] != user["id"]:
            return False
        return True

    def assignee_value(self, db: sqlite3.Connection, payload: dict) -> tuple[int | None, str]:
        if "assignee_id" not in payload:
            return None, ""
        raw = payload.get("assignee_id")
        if raw in ("", None):
            return None, ""
        if not str(raw).isdigit() or int(raw) <= 0:
            return None, "assignee"
        exists = db.execute("SELECT id FROM users WHERE id = ? AND status != 'disabled'", (int(raw),)).fetchone()
        if exists is None:
            return None, "assignee"
        return int(raw), ""

    def handle_list(self, query: str) -> None:
        actor = self.require_user()
        if actor is None:
            return
        if "inquiries.read" not in actor["permissions"]:
            self.send_json({"error": "forbidden"}, 403)
            return
        params = parse_qs(query)
        status = clean(params.get("status", [""])[0], 20)
        term = clean(params.get("q", [""])[0], 80).lower()
        sql = INQUIRY_SELECT
        values: list[object] = []
        where = []
        if self.sees_own_inquiries(actor):
            where.append("inquiries.assignee_id = ?")
            values.append(actor["id"])
        if status in STATUSES or status == "closed":
            where.append("inquiries.status = ?")
            values.append(status)
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY inquiries.id DESC"
        with db_lock:
            with connect() as db:
                rows = db.execute(sql, values).fetchall()
                assignees = []
                if "inquiries.assign" in actor["permissions"] or "inquiries.write" in actor["permissions"]:
                    assignees = [
                        dict(row)
                        for row in db.execute(
                            """
                            SELECT users.id, users.username, users.display_name, roles.name AS role_name
                            FROM users LEFT JOIN roles ON roles.id = users.role_id
                            WHERE users.status != 'disabled' ORDER BY users.id
                            """
                        )
                    ]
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
        self.send_json({"items": items, "assignees": assignees})

    def find_inquiry(self, raw_id: str) -> sqlite3.Row | None:
        if not raw_id.isdigit():
            return None
        with db_lock:
            with connect() as db:
                return db.execute(INQUIRY_SELECT + " WHERE inquiries.id = ?", (int(raw_id),)).fetchone()

    def handle_get_one(self, raw_id: str) -> None:
        actor = self.require_user()
        if actor is None:
            return
        if "inquiries.read" not in actor["permissions"]:
            self.send_json({"error": "forbidden"}, 403)
            return
        row = self.find_inquiry(raw_id)
        if row is None or not self.can_read_inquiry(actor, row):
            self.send_json({"error": "not_found"}, 404)
            return
        self.send_json(inquiry_from_row(row))

    def handle_update(self, raw_id: str, payload: dict) -> None:
        actor = self.require_user()
        if actor is None:
            return
        can_write = "inquiries.write" in actor["permissions"]
        can_update = can_write or "inquiries.update" in actor["permissions"]
        can_assign = can_write or "inquiries.assign" in actor["permissions"]
        if not can_update and not can_assign:
            self.send_json({"error": "forbidden"}, 403)
            return
        current = self.find_inquiry(raw_id)
        if current is None or not self.can_read_inquiry(actor, current):
            self.send_json({"error": "not_found"}, 404)
            return
        if can_write:
            merged = {key: current[key] for key in ("first_name", "last_name", "company", "email", "phone", "country", "service", "message")}
            for key in merged:
                if key in payload:
                    merged[key] = payload.get(key)
            fields, error = public_fields(merged)
            if fields is None:
                self.send_json({"error": error}, 400)
                return
        else:
            fields = {key: current[key] for key in ("first_name", "last_name", "company", "email", "phone", "country", "service", "message")}
        status = current["status"]
        note = current["admin_note"] or ""
        if can_update:
            status = clean(payload.get("status", current["status"]), 20)
            keep_closed = status == "closed" and current["status"] == "closed"
            if not keep_closed and status not in STATUSES:
                self.send_json({"error": "status"}, 400)
                return
            if "inquiries.status_processing" in actor["permissions"] and status != current["status"] and status != "processing":
                self.send_json({"error": "status_limited"}, 400)
                return
            note = clean(payload.get("admin_note", current["admin_note"]), 4000, multiline=True)
        assignee = current["assignee_id"]
        if can_assign and "assignee_id" in payload:
            with db_lock:
                with connect() as db:
                    assignee, assignee_error = self.assignee_value(db, payload)
            if assignee_error:
                self.send_json({"error": assignee_error}, 400)
                return
        with db_lock:
            with connect() as db:
                db.execute(
                    """
                    UPDATE inquiries SET
                        updated_at = ?, status = ?, first_name = ?, last_name = ?, company = ?,
                        email = ?, phone = ?, country = ?, service = ?, message = ?, admin_note = ?, assignee_id = ?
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
                        assignee,
                        int(raw_id),
                    ),
                )
                saved = db.execute(INQUIRY_SELECT + " WHERE inquiries.id = ?", (int(raw_id),)).fetchone()
        self.send_json(inquiry_from_row(saved))

    def handle_delete(self, raw_id: str) -> None:
        actor = self.require_user()
        if actor is None:
            return
        if "inquiries.delete" not in actor["permissions"]:
            self.send_json({"error": "forbidden"}, 403)
            return
        current = self.find_inquiry(raw_id)
        if current is None or not self.can_read_inquiry(actor, current):
            self.send_json({"error": "not_found"}, 404)
            return
        with db_lock:
            with connect() as db:
                db.execute("DELETE FROM inquiries WHERE id = ?", (int(raw_id),))
        self.send_json({"ok": True})

    def query_pages(self, query: str) -> list[sqlite3.Row]:
        params = parse_qs(query)
        lang = clean((params.get("lang") or [""])[0], 8)
        slug = clean((params.get("slug") or [""])[0], 40).lower()
        sql = "SELECT * FROM pages"
        where = []
        binds = []
        if lang in LANGS:
            where.append("lang = ?")
            binds.append(lang)
        if slug:
            where.append("slug = ?")
            binds.append(slug)
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY sort_order ASC, id ASC"
        with connect() as db:
            return db.execute(sql, binds).fetchall()

    def handle_public_pages(self, query: str) -> None:
        rows = self.query_pages(query)
        params = parse_qs(query)
        slug = clean((params.get("slug") or [""])[0], 40)
        if slug:
            self.send_json({"item": inquiry_from_row(rows[0]) if rows else None})
            return
        self.send_json({"items": [inquiry_from_row(row) for row in rows]})

    def handle_admin_pages(self, query: str) -> None:
        if self.require_permission("pages.read") is None:
            return
        self.handle_public_pages(query)

    def handle_page_create(self, payload: dict) -> None:
        if self.require_permission("pages.write") is None:
            return
        fields, error = page_fields(payload)
        if fields is None:
            self.send_json({"error": error}, 400)
            return
        try:
            with db_lock:
                with connect() as db:
                    cursor = db.execute(
                        """
                        INSERT INTO pages (lang, section, slug, title, summary, path, status, points, sort_order)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            fields["lang"], fields["section"], fields["slug"], fields["title"],
                            fields["summary"], fields["path"], fields["status"], fields["points"], fields["sort_order"],
                        ),
                    )
                    saved = db.execute("SELECT * FROM pages WHERE id = ?", (cursor.lastrowid,)).fetchone()
            self.send_json(inquiry_from_row(saved), 201)
        except sqlite3.IntegrityError:
            self.send_json({"error": "taken"}, 409)

    def handle_page_update(self, raw_id: str, payload: dict) -> None:
        if self.require_permission("pages.write") is None:
            return
        try:
            page_id = int(raw_id)
        except ValueError:
            self.send_json({"error": "not_found"}, 404)
            return
        with db_lock:
            with connect() as db:
                current = db.execute("SELECT * FROM pages WHERE id = ?", (page_id,)).fetchone()
                if current is None:
                    self.send_json({"error": "not_found"}, 404)
                    return
                fields, error = page_fields(payload, inquiry_from_row(current))
                if fields is None:
                    self.send_json({"error": error}, 400)
                    return
                try:
                    db.execute(
                        """
                        UPDATE pages SET lang = ?, section = ?, slug = ?, title = ?, summary = ?,
                        path = ?, status = ?, points = ?, sort_order = ? WHERE id = ?
                        """,
                        (
                            fields["lang"], fields["section"], fields["slug"], fields["title"],
                            fields["summary"], fields["path"], fields["status"], fields["points"],
                            fields["sort_order"], page_id,
                        ),
                    )
                except sqlite3.IntegrityError:
                    self.send_json({"error": "taken"}, 409)
                    return
                saved = db.execute("SELECT * FROM pages WHERE id = ?", (page_id,)).fetchone()
        self.send_json(inquiry_from_row(saved))

    def handle_page_delete(self, raw_id: str) -> None:
        if self.require_permission("pages.write") is None:
            return
        try:
            page_id = int(raw_id)
        except ValueError:
            self.send_json({"error": "not_found"}, 404)
            return
        with db_lock:
            with connect() as db:
                current = db.execute("SELECT id FROM pages WHERE id = ?", (page_id,)).fetchone()
                if current is None:
                    self.send_json({"error": "not_found"}, 404)
                    return
                db.execute("DELETE FROM pages WHERE id = ?", (page_id,))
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
