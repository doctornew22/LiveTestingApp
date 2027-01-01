"""
models.py — raw sqlite3 layer for the OrbitPay Business lab.

Schema: organizations, users, memberships (one row per user; the role lives
here), invoices, api_keys, activity_log, notifications.

All seeded data is fabricated. Never contact or copy real target data.
"""
import os
import random
import sqlite3
import string
from datetime import datetime, timezone

from werkzeug.security import generate_password_hash

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lab.db")


def configure(db_path: str) -> None:
    global DB_PATH
    DB_PATH = db_path


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _rand(digits: int) -> str:
    return "".join(random.choice(string.digits) for _ in range(digits))


def _letters(n: int) -> str:
    return "".join(random.choice(string.ascii_uppercase) for _ in range(n))


SCHEMA = """
CREATE TABLE IF NOT EXISTS organizations (
    id                       TEXT PRIMARY KEY,
    name                     TEXT NOT NULL,
    balance_kobo             INTEGER NOT NULL DEFAULT 0,
    payout_account_reference TEXT,
    created_at               TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id                        TEXT PRIMARY KEY,
    name                      TEXT NOT NULL,
    email                     TEXT NOT NULL UNIQUE,
    phone                     TEXT,
    password_hash             TEXT NOT NULL,
    support_verification_code TEXT,
    created_at                TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS memberships (
    user_id   TEXT PRIMARY KEY REFERENCES users(id),
    org_id    TEXT NOT NULL REFERENCES organizations(id),
    role      TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    joined_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS invoices (
    id          TEXT PRIMARY KEY,
    org_id      TEXT NOT NULL REFERENCES organizations(id),
    number      TEXT NOT NULL,
    customer    TEXT NOT NULL,
    amount_kobo INTEGER NOT NULL,
    status      TEXT NOT NULL,
    issued_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
    id           TEXT PRIMARY KEY,
    org_id       TEXT NOT NULL REFERENCES organizations(id),
    label        TEXT NOT NULL,
    key_prefix   TEXT NOT NULL,
    created_by   TEXT,
    created_at   TEXT NOT NULL,
    last_used_at TEXT
);

CREATE TABLE IF NOT EXISTS activity_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id     TEXT NOT NULL,
    user_id    TEXT,
    action     TEXT NOT NULL,
    detail     TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    TEXT NOT NULL,
    title      TEXT NOT NULL,
    body       TEXT,
    read       INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
"""


def init_db() -> None:
    conn = connect()
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()


# ------------------------------------------------------------- query API --

_USER_JOIN = """
    SELECT u.id, u.name, u.email, u.phone, u.password_hash,
           u.support_verification_code, u.created_at,
           m.org_id, m.role, o.name AS org_name
    FROM users u
    JOIN memberships m ON m.user_id = u.id
    JOIN organizations o ON o.id = m.org_id
"""


def get_user_by_id(user_id: str):
    conn = connect()
    row = conn.execute(_USER_JOIN + " WHERE u.id = ?", (user_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def get_user_by_email(email: str):
    conn = connect()
    row = conn.execute(_USER_JOIN + " WHERE u.email = ?", (email,)).fetchone()
    conn.close()
    return dict(row) if row else None


def get_org(org_id: str):
    conn = connect()
    row = conn.execute(
        "SELECT * FROM organizations WHERE id = ?", (org_id,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def _unique_user_id(conn) -> str:
    while True:
        candidate = "USR-" + _rand(4)
        if not conn.execute("SELECT 1 FROM users WHERE id = ?", (candidate,)).fetchone():
            return candidate


def _unique_org_id(conn) -> str:
    while True:
        candidate = "ORG-" + str(random.randint(2000, 8999))
        if not conn.execute("SELECT 1 FROM organizations WHERE id = ?", (candidate,)).fetchone():
            return candidate


def register_new_org_owner(org_name: str, name: str, email: str, password: str):
    """Create a fresh organization with this user as its owner."""
    conn = connect()
    try:
        org_id = _unique_org_id(conn)
        payout_ref = f"PAYREF-{_rand(5)}-{_letters(3)}"
        conn.execute(
            "INSERT INTO organizations (id, name, balance_kobo, payout_account_reference, created_at)"
            " VALUES (?, ?, 0, ?, ?)",
            (org_id, org_name, payout_ref, _now()),
        )
        user_id = _unique_user_id(conn)
        support_code = f"SVX-{_rand(6)}"
        conn.execute(
            "INSERT INTO users (id, name, email, phone, password_hash,"
            " support_verification_code, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (user_id, name, email, None, generate_password_hash(password), support_code, _now()),
        )
        conn.execute(
            "INSERT INTO memberships (user_id, org_id, role, joined_at) VALUES (?, ?, 'owner', ?)",
            (user_id, org_id, _now()),
        )
        conn.commit()
    finally:
        conn.close()
    return get_user_by_id(user_id)


def update_profile(user_id: str, fields: dict) -> bool:
    """Update whitelisted profile fields ONLY (name, phone).

    This whitelist is the correct behavior for stage 2. Stage 6 will
    surgically alter how client-supplied entries are applied.
    """
    allowed = {k: v for k, v in fields.items() if k in ("name", "phone")}
    if not allowed:
        return False
    sets = ", ".join(f"{k} = ?" for k in allowed)
    conn = connect()
    try:
        conn.execute(
            f"UPDATE users SET {sets} WHERE id = ?", [*allowed.values(), user_id]
        )
        conn.commit()
    finally:
        conn.close()
    return True


def log_activity(org_id: str, user_id, action: str, detail=None) -> None:
    conn = connect()
    try:
        conn.execute(
            "INSERT INTO activity_log (org_id, user_id, action, detail, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (org_id, user_id, action, detail, _now()),
        )
        conn.commit()
    finally:
        conn.close()


def list_invoices(org_id: str):
    conn = connect()
    rows = conn.execute(
        "SELECT * FROM invoices WHERE org_id = ? ORDER BY issued_at DESC", (org_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def list_api_keys(org_id: str):
    conn = connect()
    rows = conn.execute(
        "SELECT * FROM api_keys WHERE org_id = ? ORDER BY created_at DESC", (org_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def list_activity(org_id: str, user_id=None, limit: int = 50):
    conn = connect()
    if user_id is None:
        rows = conn.execute(
            "SELECT * FROM activity_log WHERE org_id = ? ORDER BY id DESC LIMIT ?",
            (org_id, limit),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM activity_log WHERE org_id = ? AND user_id = ?"
            " ORDER BY id DESC LIMIT ?",
            (org_id, user_id, limit),
        ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def list_notifications(user_id: str):
    conn = connect()
    rows = conn.execute(
        "SELECT * FROM notifications WHERE user_id = ? ORDER BY id DESC", (user_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def list_members(org_id: str):
    conn = connect()
    rows = conn.execute(
        "SELECT u.id, u.name, u.email, m.role, m.joined_at"
        " FROM memberships m JOIN users u ON u.id = m.user_id"
        " WHERE m.org_id = ? ORDER BY m.joined_at",
        (org_id,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def search_org(org_id: str, q: str):
    like = f"%{q}%"
    conn = connect()
    invoices = conn.execute(
        "SELECT number, customer, amount_kobo, status FROM invoices"
        " WHERE org_id = ? AND (number LIKE ? OR customer LIKE ?)",
        (org_id, like, like),
    ).fetchall()
    activity = conn.execute(
        "SELECT action, detail, created_at FROM activity_log"
        " WHERE org_id = ? AND (action LIKE ? OR detail LIKE ?)"
        " ORDER BY id DESC LIMIT 20",
        (org_id, like, like),
    ).fetchall()
    members = conn.execute(
        "SELECT u.name, u.email, m.role FROM memberships m"
        " JOIN users u ON u.id = m.user_id WHERE m.org_id = ?"
        " AND (u.name LIKE ? OR u.email LIKE ?)",
        (org_id, like, like),
    ).fetchall()
    conn.close()
    return {
        "invoices": [dict(r) for r in invoices],
        "activity": [dict(r) for r in activity],
        "members": [dict(r) for r in members],
    }


def list_activity_detailed(org_id, user_id=None, limit=100):
    """Activity log joined with actor names (LEFT JOIN: user may be gone)."""
    conn = connect()
    sql = ("SELECT a.id, a.action, a.detail, a.created_at,"
           " u.name AS user_name"
           " FROM activity_log a LEFT JOIN users u ON u.id = a.user_id"
           " WHERE a.org_id = ?")
    args = [org_id]
    if user_id is not None:
        sql += " AND a.user_id = ?"
        args.append(user_id)
    sql += " ORDER BY a.id DESC LIMIT ?"
    args.append(limit)
    rows = conn.execute(sql, args).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def update_org_name(org_id: str, name: str) -> bool:
    conn = connect()
    try:
        conn.execute("UPDATE organizations SET name = ? WHERE id = ?",
                     (name, org_id))
        conn.commit()
    finally:
        conn.close()
    return True


def create_member(org_id: str, name: str, email: str, password: str, role: str):
    """Insert a user + membership into org. Returns user_id, None if email taken."""
    conn = connect()
    try:
        if conn.execute("SELECT 1 FROM users WHERE email = ?",
                        (email,)).fetchone():
            return None
        user_id = _unique_user_id(conn)
        conn.execute(
            "INSERT INTO users (id, name, email, phone, password_hash,"
            " support_verification_code, created_at) VALUES (?, ?, ?, NULL, ?, ?, ?)",
            (user_id, name, email, generate_password_hash(password),
             f"SVX-{_rand(6)}", _now()),
        )
        conn.execute(
            "INSERT INTO memberships (user_id, org_id, role, joined_at)"
            " VALUES (?, ?, ?, ?)",
            (user_id, org_id, role, _now()),
        )
        conn.commit()
        return user_id
    finally:
        conn.close()


def remove_member(user_id: str) -> bool:
    conn = connect()
    try:
        conn.execute("DELETE FROM memberships WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
    finally:
        conn.close()
    return True


def set_member_role(user_id: str, role: str) -> bool:
    conn = connect()
    try:
        conn.execute("UPDATE memberships SET role = ? WHERE user_id = ?",
                     (role, user_id))
        conn.commit()
    finally:
        conn.close()
    return True


def transfer_ownership(org_id: str, new_owner_id: str) -> bool:
    """New owner gets owner role; the current owner is demoted to admin."""
    conn = connect()
    try:
        row = conn.execute(
            "SELECT user_id FROM memberships WHERE org_id = ? AND role = 'owner'",
            (org_id,)).fetchone()
        if row:
            conn.execute("UPDATE memberships SET role = 'admin' WHERE user_id = ?",
                         (row["user_id"],))
        conn.execute("UPDATE memberships SET role = 'owner' WHERE user_id = ?",
                     (new_owner_id,))
        conn.commit()
    finally:
        conn.close()
    return True


def _unique_key_id(conn) -> str:
    while True:
        candidate = "KEY-" + str(random.randint(1000, 9999))
        if not conn.execute("SELECT 1 FROM api_keys WHERE id = ?",
                            (candidate,)).fetchone():
            return candidate


def create_api_key(org_id: str, label: str, key_prefix: str, created_by: str):
    conn = connect()
    try:
        key_id = _unique_key_id(conn)
        conn.execute(
            "INSERT INTO api_keys (id, org_id, label, key_prefix, created_by,"
            " created_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?, NULL)",
            (key_id, org_id, label, key_prefix, created_by, _now()),
        )
        conn.commit()
        return key_id
    finally:
        conn.close()


def revoke_api_key(org_id: str, key_id: str) -> bool:
    conn = connect()
    try:
        conn.execute("DELETE FROM api_keys WHERE id = ? AND org_id = ?",
                     (key_id, org_id))
        conn.commit()
    finally:
        conn.close()
    return True


def mark_notifications_read(user_id: str, notification_id=None) -> bool:
    conn = connect()
    try:
        if notification_id is None:
            conn.execute("UPDATE notifications SET read = 1 WHERE user_id = ?",
                         (user_id,))
        else:
            conn.execute(
                "UPDATE notifications SET read = 1 WHERE user_id = ? AND id = ?",
                (user_id, notification_id))
        conn.commit()
    finally:
        conn.close()
    return True


# ------------------------------------------------------------------- seed --

def seed_if_empty() -> bool:
    """Seed fabricated demo data on first boot. Returns True if seeded."""
    conn = connect()
    try:
        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count:
            return False

        orgs = [
            ("ORG-2041", "Zenith Foods Ltd", 126500000, "PAYREF-88412-ZFL", "2026-03-14T09:12:00Z"),
            ("ORG-3117", "BrightFarm Co", 48200000, "PAYREF-41907-BFC", "2026-06-02T15:40:00Z"),
        ]
        for row in orgs:
            conn.execute(
                "INSERT INTO organizations (id, name, balance_kobo, payout_account_reference, created_at)"
                " VALUES (?, ?, ?, ?, ?)",
                row,
            )

        users = [
            ("USR-1001", "Adaeze Okafor", "ada.okafor@zenithfoods.example", "+234 803 555 0141",
             "Zenith#Owner26!", "ORG-2041", "owner", "2026-03-14T09:15:00Z"),
            ("USR-1002", "Chuka Balogun", "chuka.balogun@zenithfoods.example", "+234 805 555 0177",
             "Chuka#Member26!", "ORG-2041", "member", "2026-04-02T11:05:00Z"),
            ("USR-1003", "Grace Lawal", "grace.lawal@brightfarm.example", "+234 806 555 0122",
             "Bright#Owner26!", "ORG-3117", "owner", "2026-06-02T15:45:00Z"),
        ]
        for uid, name, email, phone, password, org_id, role, joined in users:
            conn.execute(
                "INSERT INTO users (id, name, email, phone, password_hash,"
                " support_verification_code, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (uid, name, email, phone, generate_password_hash(password),
                 f"SVX-{_rand(6)}", joined),
            )
            conn.execute(
                "INSERT INTO memberships (user_id, org_id, role, joined_at)"
                " VALUES (?, ?, ?, ?)",
                (uid, org_id, role, joined),
            )

        invoices = [
            ("INV-2041-118", "ORG-2041", "Harmonia Stores Ltd", 48500000, "paid", "2026-11-28T10:00:00Z"),
            ("INV-2041-119", "ORG-2041", "GreenCart Ltd", 12200000, "pending", "2026-12-05T14:30:00Z"),
            ("INV-2041-120", "ORG-2041", "SwiftMart NG", 76350000, "overdue", "2026-11-12T09:20:00Z"),
            ("INV-3117-042", "ORG-3117", "FreshHub Markets", 9800000, "paid", "2026-12-01T12:00:00Z"),
            ("INV-3117-043", "ORG-3117", "TableTwist Cafe", 4500000, "pending", "2026-12-14T16:10:00Z"),
        ]
        for inv_id, org_id, customer, amount, status, issued in invoices:
            conn.execute(
                "INSERT INTO invoices (id, org_id, number, customer, amount_kobo, status, issued_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (inv_id, org_id, inv_id, customer, amount, status, issued),
            )

        api_keys = [
            ("KEY-5001", "ORG-2041", "POS Terminal — Main", "opk_live_9f2c7a", "USR-1001",
             "2026-11-20T08:30:00Z", "2026-12-22T17:45:00Z"),
            ("KEY-5002", "ORG-3117", "Accounting Export", "opk_live_31b8e4", "USR-1003",
             "2026-11-30T10:15:00Z", None),
        ]
        for row in api_keys:
            conn.execute(
                "INSERT INTO api_keys (id, org_id, label, key_prefix, created_by, created_at, last_used_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                row,
            )

        activity = [
            ("ORG-2041", "USR-1001", "login", "ada.okafor@zenithfoods.example signed in", "2026-12-22T08:05:00Z"),
            ("ORG-2041", "USR-1001", "invoice.paid", "INV-2041-118 marked paid (Harmonia Stores Ltd)", "2026-12-20T13:41:00Z"),
            ("ORG-2041", "USR-1002", "login", "chuka.balogun@zenithfoods.example signed in", "2026-12-21T10:12:00Z"),
            ("ORG-2041", "USR-1001", "payout.settled", "Weekly payout settled to PAYREF-88412-ZFL", "2026-12-20T09:00:00Z"),
            ("ORG-3117", "USR-1003", "login", "grace.lawal@brightfarm.example signed in", "2026-12-22T07:50:00Z"),
            ("ORG-3117", "USR-1003", "invoice.paid", "INV-3117-042 marked paid (FreshHub Markets)", "2026-12-19T15:22:00Z"),
        ]
        for row in activity:
            conn.execute(
                "INSERT INTO activity_log (org_id, user_id, action, detail, created_at)"
                " VALUES (?, ?, ?, ?, ?)",
                row,
            )

        notifications = [
            ("USR-1001", "Payout settled",
             "Your weekly payout has settled to your settlement account.",
             "2026-12-20T09:05:00Z"),
            ("USR-1002", "Welcome to Zenith Foods Ltd",
             "You were added as a member. Billing and settings are managed by the org owner.",
             "2026-04-02T11:06:00Z"),
            ("USR-1003", "Welcome to BrightFarm Co",
             "Your organization is live. Invite teammates from the Team page.",
             "2026-06-02T15:46:00Z"),
        ]
        for row in notifications:
            conn.execute(
                "INSERT INTO notifications (user_id, title, body, read, created_at)"
                " VALUES (?, ?, ?, 0, ?)",
                row,
            )

        conn.commit()
        return True
    finally:
        conn.close()
