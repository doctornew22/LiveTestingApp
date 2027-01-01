"""
VeriDock — data layer (raw sqlite3, no ORM).
All helpers return sqlite3.Row-ish dicts. DB lives at <lab_root>/veridock.db.
"""
import os
import sqlite3
import threading

LAB_ROOT = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(LAB_ROOT, "veridock.db")

_LOCK = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 0,
    phone TEXT NOT NULL DEFAULT '',
    is_platform_admin INTEGER NOT NULL DEFAULT 0,
    console_ref TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS organizations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_code TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    plan TEXT NOT NULL DEFAULT 'Starter',
    vault_provision_ref TEXT NOT NULL DEFAULT '',
    timezone TEXT NOT NULL DEFAULT 'America/Chicago',
    notify_email INTEGER NOT NULL DEFAULT 1,
    notify_digest INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS memberships (
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    user_id INTEGER NOT NULL REFERENCES users(id),
    role TEXT NOT NULL CHECK (role IN ('owner','admin','member')),
    PRIMARY KEY (org_id, user_id)
);
CREATE TABLE IF NOT EXISTS documents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    ref_no TEXT NOT NULL,
    title TEXT NOT NULL,
    doc_type TEXT NOT NULL,
    subject_name TEXT NOT NULL,
    risk_level TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'open',
    submitted_by TEXT NOT NULL,
    submitted_at TEXT NOT NULL DEFAULT (datetime('now')),
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS invoices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    inv_no TEXT NOT NULL,
    amount_cents INTEGER NOT NULL,
    status TEXT NOT NULL,
    issued_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    name TEXT NOT NULL,
    key TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    last_used_at TEXT,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER REFERENCES organizations(id),
    actor_email TEXT,
    action TEXT NOT NULL,
    detail TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    body TEXT NOT NULL,
    read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    token TEXT UNIQUE NOT NULL,
    kind TEXT NOT NULL DEFAULT 'api',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS pending_otps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    code_hash TEXT NOT NULL,
    expires_at REAL NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS invitations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL REFERENCES organizations(id),
    email TEXT NOT NULL,
    name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin','member')),
    token_hash TEXT NOT NULL,
    invited_by TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    expires_at REAL NOT NULL,
    accepted_at TEXT
);
CREATE TABLE IF NOT EXISTS file_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('user','admin')),
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS vault_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS vault_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    storage_root TEXT NOT NULL,
    handover_ref TEXT NOT NULL,
    sync_ref TEXT NOT NULL
);
"""


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    with _LOCK:
        conn = get_db()
        conn.executescript(SCHEMA)
        conn.commit()
        conn.close()


def q(sql, params=()):
    conn = get_db()
    try:
        cur = conn.execute(sql, params)
        rows = [dict(r) for r in cur.fetchall()]
        conn.commit()
        return rows
    finally:
        conn.close()


def one(sql, params=()):
    rows = q(sql, params)
    return rows[0] if rows else None


def exec_sql(sql, params=()):
    conn = get_db()
    try:
        cur = conn.execute(sql, params)
        lastid = cur.lastrowid
        conn.commit()
        return lastid
    finally:
        conn.close()


# ---- lookups -------------------------------------------------------------

def user_by_email(email):
    return one("SELECT * FROM users WHERE email = ?", (email,))


def user_by_id(user_id):
    return one("SELECT * FROM users WHERE id = ?", (user_id,))


def org_by_account_code(account_code):
    return one("SELECT * FROM organizations WHERE account_code = ?", (account_code,))


def org_by_id(org_id):
    return one("SELECT * FROM organizations WHERE id = ?", (org_id,))


def membership_for(user_id, org_id):
    return one(
        "SELECT * FROM memberships WHERE user_id = ? AND org_id = ?",
        (user_id, org_id),
    )


def primary_org_for_user(user_id):
    """The org where the user is owner (or first membership)."""
    m = one(
        "SELECT m.* FROM memberships m WHERE m.user_id = ? ORDER BY (m.role='owner') DESC, m.org_id",
        (user_id,),
    )
    if not m:
        return None
    return org_by_id(m["org_id"])


def all_orgs_for_user(user_id):
    rows = q(
        "SELECT m.* FROM memberships m WHERE m.user_id = ? ORDER BY m.org_id",
        (user_id,),
    )
    return [dict(m, org=org_by_id(m["org_id"])) for m in rows]


def documents_for_org(org_id, limit=50):
    return q(
        "SELECT * FROM documents WHERE org_id = ? ORDER BY submitted_at DESC, id DESC LIMIT ?",
        (org_id, limit),
    )


def invoices_for_org(org_id, limit=50):
    return q(
        "SELECT * FROM invoices WHERE org_id = ? ORDER BY issued_at DESC, id DESC LIMIT ?",
        (org_id, limit),
    )


def audit_for_org(org_id, limit=50):
    return q(
        "SELECT * FROM audit_log WHERE org_id = ? ORDER BY id DESC LIMIT ?",
        (org_id, limit),
    )


def audit_for_user(org_id, actor_email, limit=50):
    return q(
        "SELECT * FROM audit_log WHERE org_id = ? AND actor_email = ? ORDER BY id DESC LIMIT ?",
        (org_id, actor_email, limit),
    )


def audit_add(org_id, actor_email, action, detail=""):
    exec_sql(
        "INSERT INTO audit_log (org_id, actor_email, action, detail) VALUES (?,?,?,?)",
        (org_id, actor_email, action, detail),
    )
