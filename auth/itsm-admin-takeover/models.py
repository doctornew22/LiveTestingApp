"""
Trueline Service Desk — data layer (raw sqlite3).

Schema and seed data for the fictional ITSM SaaS. All users, organizations,
tickets, and personnel references are fabricated for local lab use only.
"""
import hashlib
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta

from werkzeug.security import check_password_hash, generate_password_hash

LAB_ROOT = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(LAB_ROOT, "trueline.db")

ROLE_LABELS = {
    "owner": "Owner",
    "admin": "Admin",
    "agent": "Agent",
    "member": "Requester",
}

SEED_PASSWORD = "Trueline!Demo#2026"


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def now():
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")


def ago(**kw):
    return (datetime.utcnow() - timedelta(**kw)).strftime("%Y-%m-%d %H:%M:%S")


def hash_token(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


SCHEMA = """
CREATE TABLE IF NOT EXISTS organizations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    plan TEXT NOT NULL DEFAULT 'Business',
    billing_email TEXT,
    seats INTEGER NOT NULL DEFAULT 25,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    title TEXT DEFAULT '',
    phone TEXT DEFAULT '',
    personnel_id TEXT DEFAULT '',
    active INTEGER NOT NULL DEFAULT 1,
    is_platform_admin INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS memberships (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    role TEXT NOT NULL DEFAULT 'member',
    created_at TEXT NOT NULL,
    UNIQUE(org_id, user_id)
);
CREATE TABLE IF NOT EXISTS pending_registrations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    org_name TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS invites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    email TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'member',
    token TEXT UNIQUE NOT NULL,
    code_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    invited_by INTEGER,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tickets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    ref TEXT UNIQUE,
    subject TEXT NOT NULL,
    description TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'Open',
    priority TEXT NOT NULL DEFAULT 'Medium',
    category TEXT NOT NULL DEFAULT 'General',
    requester_id INTEGER,
    assignee_id INTEGER,
    personnel_id TEXT DEFAULT '',
    internal_notes TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ticket_comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id INTEGER NOT NULL,
    author_id INTEGER,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS kb_articles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    visibility TEXT NOT NULL DEFAULT 'public',
    category TEXT NOT NULL DEFAULT 'General',
    author_id INTEGER,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    body TEXT DEFAULT '',
    kind TEXT DEFAULT 'info',
    read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS activity_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER,
    user_id INTEGER,
    action TEXT NOT NULL,
    detail TEXT DEFAULT '',
    ip TEXT DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS invoices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    number TEXT UNIQUE NOT NULL,
    amount_cents INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'Paid',
    period TEXT NOT NULL,
    issued_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    key_last4 TEXT NOT NULL,
    created_by INTEGER,
    created_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS user_settings (
    user_id INTEGER PRIMARY KEY,
    timezone TEXT NOT NULL DEFAULT 'UTC',
    language TEXT NOT NULL DEFAULT 'English (US)',
    email_notifications INTEGER NOT NULL DEFAULT 1,
    weekly_digest INTEGER NOT NULL DEFAULT 1,
    density TEXT NOT NULL DEFAULT 'comfortable'
);
"""


def init_db():
    conn = connect()
    try:
        conn.executescript(SCHEMA)
        conn.commit()
        count = conn.execute("SELECT COUNT(*) AS c FROM organizations").fetchone()["c"]
        if count == 0:
            _seed(conn)
        _seed_extra(conn)
    finally:
        conn.close()


BUG1_VICTIM_REF = "TL-4102"
BUG2_VICTIM_REF = "TL-5015"


def _seed(conn):
    ts = now()
    # Restricted personnel reference for the victim record (bug 1 evidence).
    # Generated randomly at seed time; only the fixed lab prefix is stable.
    bug1_evidence = "OHE_ebe3af_KE-{:04d}-{:04d}".format(
        secrets.randbelow(9000) + 1000, secrets.randbelow(9000) + 1000
    )
    # Staff-only escalation reference for the bug 2 victim ticket's internal note.
    bug2_evidence = "OHE_ebe3af_T3-{:04d}-{:04d}".format(
        secrets.randbelow(9000) + 1000, secrets.randbelow(9000) + 1000
    )
    orgs = [
        ("meridian", "Meridian Regional Health", "Enterprise", "finance@meridian.example", 120, ago(days=410)),
        ("kestrel", "Kestrel Aerospace", "Business", "ap@kestrel.example", 60, ago(days=320)),
        ("northwind", "Northwind Transit", "Business", "billing@northwind.example", 45, ago(days=260)),
        ("trueline-platform", "Trueline Platform Operations", "Internal", "ops@trueline.example", 10, ago(days=600)),
    ]
    org_ids = {}
    for slug, name, plan, billing, seats, created in orgs:
        cur = conn.execute(
            "INSERT INTO organizations (slug, name, plan, billing_email, seats, created_at) VALUES (?,?,?,?,?,?)",
            (slug, name, plan, billing, seats, created),
        )
        org_ids[slug] = cur.lastrowid

    # (org_slug, role, name, email, title, personnel_id, is_platform_admin)
    people = [
        ("meridian", "owner", "Dana Whitfield", "dana.whitfield@meridian.example", "Director of IT Operations", "MRH-1094-6620", 0),
        ("meridian", "admin", "Priya Natarajan", "priya.natarajan@meridian.example", "IT Service Manager", "MRH-4420-7715", 0),
        ("meridian", "agent", "Marcus Lee", "marcus.lee@meridian.example", "Service Desk Analyst", "MRH-7731-2054", 0),
        ("meridian", "member", "Tomas Reyes", "tomas.reyes@meridian.example", "Clinical Systems Coordinator", "MRH-5518-3207", 0),
        ("kestrel", "owner", "Elena Marchetti", "elena.marchetti@kestrel.example", "VP, Business Systems", "KE-1180-4402", 0),
        ("kestrel", "admin", "Jonas Berg", "jonas.berg@kestrel.example", "IT Service Manager", "KE-3306-5127", 0),
        ("kestrel", "agent", "Nadia Okafor", "nadia.okafor@kestrel.example", "Service Desk Analyst", "KE-6620-9173", 0),
        ("kestrel", "member", "Hideki Sato", "hideki.sato@kestrel.example", "Test Range Engineer", bug1_evidence, 0),
        ("northwind", "owner", "Oliver Brandt", "oliver.brandt@northwind.example", "Head of Technology", "NW-2008-3350", 0),
        ("northwind", "admin", "Chloe Dubois", "chloe.dubois@northwind.example", "Service Operations Manager", "NW-6641-7720", 0),
        ("northwind", "agent", "Samuel Adeyemi", "samuel.adeyemi@northwind.example", "Service Desk Analyst", "NW-5714-9921", 0),
        ("northwind", "member", "Ines Carvalho", "ines.carvalho@northwind.example", "Station Operations Lead", "NW-4470-1192", 0),
        ("trueline-platform", "owner", "Irene Castellanos", "irene.castellanos@trueline.example", "Platform Administrator", "TL-0001-0001", 1),
    ]
    pw_hash = generate_password_hash(SEED_PASSWORD)
    user_ids = {}
    for slug, role, name, email, title, pid, is_pa in people:
        cur = conn.execute(
            "INSERT INTO users (email, name, password_hash, title, phone, personnel_id, active, is_platform_admin, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (email, name, pw_hash, title, "", pid, 1, is_pa, ago(days=200)),
        )
        uid = cur.lastrowid
        user_ids[email] = uid
        conn.execute(
            "INSERT INTO memberships (org_id, user_id, role, created_at) VALUES (?,?,?,?)",
            (org_ids[slug], uid, role, ago(days=180)),
        )
        conn.execute("INSERT OR IGNORE INTO user_settings (user_id) VALUES (?)", (uid,))

    # Tickets: fake ITSM records with personnel references and staff notes.
    tickets = [
        # meridian
        ("meridian", "TL-2041", "VPN client disconnects after password rotation", "Users on the clinical VLAN lose their VPN session within two minutes of rotating their domain password.", "In progress", "High", "Network", "tomas.reyes@meridian.example", "marcus.lee@meridian.example", "MRH-5518-3207", "Escalated to Tier 3 - credential cache reset pending.", ago(hours=5), ago(hours=1)),
        ("meridian", "TL-2038", "Shared drive access for radiology reports", "Requesting read/write access to the RAD-REPORTS share for the new scheduling coordinator.", "Open", "Medium", "Access", "tomas.reyes@meridian.example", None, "MRH-5518-3207", "Badge expiry 2027-03-31; verify manager approval before granting.", ago(days=1), ago(days=1)),
        ("meridian", "TL-2029", "Badge reader outage - East Wing", "Three badge readers at the East Wing entrance are showing a red status light.", "Resolved", "High", "Facilities", "priya.natarajan@meridian.example", "marcus.lee@meridian.example", "MRH-4420-7715", "Facilities ticket linked; badge reissue pending for affected staff.", ago(days=4), ago(days=2)),
        ("meridian", "TL-2033", "Email quarantine false positive", "Vendor invoices are being quarantined as phishing. Please review the sender domain.", "Open", "Low", "Email", "dana.whitfield@meridian.example", None, "MRH-1094-6620", "Whitelist vendor domain after security review.", ago(days=2), ago(days=2)),
        # kestrel
        ("kestrel", "TL-4102", "MFA device reset for lab workstation", "Lost authenticator enrollment after phone replacement. Need MFA reset for the range workstation account.", "In progress", "High", "Identity", "hideki.sato@kestrel.example", "nadia.okafor@kestrel.example", bug1_evidence, "Escalated to Tier 3 - badge reissue pending. Verify identity via supervisor.", ago(hours=9), ago(hours=3)),
        ("kestrel", "TL-4098", "VPN certificate renewal", "Client certificate for remote test range access expires in five days.", "Open", "Medium", "Network", "hideki.sato@kestrel.example", None, "KE-2291-8840", "Renewal approved; coordinate with PKI team on Tuesday.", ago(days=1), ago(days=1)),
        ("kestrel", "TL-4077", "Onboarding laptop provisioning - 3 seats", "Three new analysts start next week and need standard build laptops and docking stations.", "Resolved", "Medium", "Hardware", "elena.marchetti@kestrel.example", "nadia.okafor@kestrel.example", "KE-1180-4402", "Assets assigned from depot stock; shipping labels printed.", ago(days=6), ago(days=3)),
        ("kestrel", "TL-4089", "SharePoint permission change for program docs", "Program office needs edit rights on the Supplier Quality library.", "Open", "Low", "Access", "jonas.berg@kestrel.example", None, "KE-3306-5127", "Owner approval attached to ticket.", ago(days=2), ago(days=2)),
        ("kestrel", "TL-4110", "Conference room display flickering", "Display in Building 2 Room 114 flickers when connecting over USB-C.", "Open", "Low", "Hardware", "nadia.okafor@kestrel.example", None, "KE-6620-9173", "Spare adapter reserved at the service desk.", ago(hours=20), ago(hours=20)),
        # northwind
        ("northwind", "TL-5015", "Ticket kiosk offline at Central Station", "Customer-facing ticket kiosk at Central Station is stuck on the boot logo.", "In progress", "Critical", "Hardware", "ines.carvalho@northwind.example", "samuel.adeyemi@northwind.example", "NW-4470-1192", f"Escalated to Tier 3 - incident ref {bug2_evidence}. Kiosk firmware rollback required.", ago(hours=7), ago(hours=2)),
        ("northwind", "TL-5011", "Fleet scheduling dashboard SSO loop", "Scheduling dashboard bounces back to the identity provider login page.", "Open", "High", "Identity", "ines.carvalho@northwind.example", None, "NW-4470-1192", "Check clock skew on the scheduling gateway before escalating.", ago(days=1), ago(days=1)),
        ("northwind", "TL-5004", "Depot printer queue not clearing", "Print jobs remain in the depot print queue after the printer restarted.", "Resolved", "Medium", "Hardware", "oliver.brandt@northwind.example", "samuel.adeyemi@northwind.example", "NW-2008-3350", "Print spooler restarted; monitoring for 24 hours.", ago(days=5), ago(days=3)),
        ("northwind", "TL-5008", "Transit card reader firmware update", "Three fare gate card readers failed the overnight firmware verification.", "Open", "High", "Firmware", "samuel.adeyemi@northwind.example", None, "NW-5714-9921", "Vendor advisory referenced; patch window Thursday 02:00.", ago(days=2), ago(days=2)),
    ]
    for (slug, ref, subject, desc, status, prio, cat, requester, assignee, pid, notes, created, updated) in tickets:
        conn.execute(
            "INSERT INTO tickets (org_id, ref, subject, description, status, priority, category, requester_id, assignee_id, personnel_id, internal_notes, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (org_ids[slug], ref, subject, desc, status, prio, cat, user_ids[requester], user_ids.get(assignee), pid, notes, created, updated),
        )
        tid = conn.execute("SELECT id FROM tickets WHERE ref=?", (ref,)).fetchone()["id"]
        conn.execute(
            "INSERT INTO ticket_comments (ticket_id, author_id, body, created_at) VALUES (?,?,?,?)",
            (tid, user_ids[requester], "Submitted via the service portal.", created),
        )
        if assignee:
            conn.execute(
                "INSERT INTO ticket_comments (ticket_id, author_id, body, created_at) VALUES (?,?,?,?)",
                (tid, user_ids[assignee], "Picked up by the service desk. Will update after triage.", updated),
            )

    kb = [
        ("meridian", "Password rotation and VPN reconnect", "After rotating your domain password, sign out of the VPN client completely and reconnect. Cached credentials are cleared on the next sign-in.", "public", "Network"),
        ("meridian", "Clinical workstation imaging checklist", "Internal checklist for imaging new clinical workstations, including driver versions and asset tagging.", "internal", "Hardware"),
        ("kestrel", "Resetting your MFA authenticator", "If you replace your phone, submit an Identity ticket and verify your supervisor before the device reset is processed.", "public", "Identity"),
        ("kestrel", "Range workstation build notes", "Internal build notes for range workstations, including offline package mirrors and imaging keys.", "internal", "Hardware"),
        ("northwind", "Kiosk power-cycle procedure", "Hold the service button for five seconds, wait for the amber light, then press power once. If the boot logo persists, open a Critical ticket.", "public", "Hardware"),
        ("northwind", "Fare gate controller maintenance window", "Internal maintenance runbook for fare gate controllers and card reader firmware rollback.", "internal", "Firmware"),
        ("trueline-platform", "Trueline platform administration overview", "Internal notes for platform administrators covering report console usage and extract scopes.", "internal", "Reporting"),
    ]
    for slug, title, body, vis, cat in kb:
        conn.execute(
            "INSERT INTO kb_articles (org_id, title, body, visibility, category, author_id, created_at) VALUES (?,?,?,?,?,?,?)",
            (org_ids[slug], title, body, vis, cat, user_ids.get("irene.castellanos@trueline.example"), ago(days=30)),
        )

    invoices = [
        ("meridian", "INV-2026-1101", 248000, "Paid", "2026-11-01", ago(days=60)),
        ("meridian", "INV-2026-1201", 248000, "Open", "2026-12-01", ago(days=30)),
        ("kestrel", "INV-2026-1102", 114000, "Paid", "2026-11-01", ago(days=60)),
        ("kestrel", "INV-2026-1202", 114000, "Open", "2026-12-01", ago(days=30)),
        ("northwind", "INV-2026-1103", 89000, "Paid", "2026-11-01", ago(days=60)),
        ("northwind", "INV-2026-1203", 89000, "Open", "2026-12-01", ago(days=30)),
    ]
    for slug, num, cents, status, period, issued in invoices:
        conn.execute(
            "INSERT INTO invoices (org_id, number, amount_cents, status, period, issued_at) VALUES (?,?,?,?,?,?)",
            (org_ids[slug], num, cents, status, period, issued),
        )

    for slug, name, key in [
        ("meridian", "Service portal integration", "tl_live_mdlk4a9f7c2e1b8d"),
        ("kestrel", "Asset sync connector", "tl_live_kstl8b3e5d9a2f10"),
        ("northwind", "Kiosk telemetry feed", "tl_live_nrwd2c7f4a6e9b35"),
    ]:
        conn.execute(
            "INSERT INTO api_keys (org_id, name, prefix, key_hash, key_last4, created_by, created_at) VALUES (?,?,?,?,?,?,?)",
            (org_ids[slug], name, "tl_live_", hash_token(key), key[-4:], None, ago(days=45)),
        )

    # Notifications for each seeded user
    note_specs = {
        "tomas.reyes@meridian.example": [("Ticket TL-2041 updated", "Your VPN ticket moved to In progress.", "ticket", ago(hours=1))],
        "marcus.lee@meridian.example": [("Ticket TL-2041 assigned to you", "High priority VPN disconnect report.", "ticket", ago(hours=4))],
        "priya.natarajan@meridian.example": [("Weekly service report ready", "The open-ticket aging summary is available in the report console.", "report", ago(days=1))],
        "dana.whitfield@meridian.example": [("Invoice INV-2026-1201 issued", "Your December invoice is ready to review.", "billing", ago(days=30))],
        "hideki.sato@kestrel.example": [("Ticket TL-4102 updated", "Identity team requested supervisor verification.", "ticket", ago(hours=2))],
        "nadia.okafor@kestrel.example": [("Ticket TL-4102 assigned to you", "High priority MFA reset.", "ticket", ago(hours=8))],
        "elena.marchetti@kestrel.example": [("Weekly service report ready", "The open-ticket aging summary is available in the report console.", "report", ago(days=1))],
        "ines.carvalho@northwind.example": [("Ticket TL-5015 updated", "Firmware rollback scheduled.", "ticket", ago(hours=2))],
        "samuel.adeyemi@northwind.example": [("Ticket TL-5015 assigned to you", "Critical kiosk outage at Central Station.", "ticket", ago(hours=6))],
        "oliver.brandt@northwind.example": [("Invoice INV-2026-1203 issued", "Your December invoice is ready to review.", "billing", ago(days=30))],
        "irene.castellanos@trueline.example": [("Platform extract schedule", "Monthly all-organization ticket extract is due for review.", "report", ago(days=2))],
    }
    for email, notes in note_specs.items():
        for title, body, kind, created in notes:
            conn.execute(
                "INSERT INTO notifications (user_id, title, body, kind, read, created_at) VALUES (?,?,?,?,0,?)",
                (user_ids[email], title, body, kind, created),
            )

    activity = [
        ("meridian", "dana.whitfield@meridian.example", "Signed in", "Owner session started", ago(days=1)),
        ("meridian", "priya.natarajan@meridian.example", "Updated ticket TL-2041", "Status changed to In progress", ago(hours=1)),
        ("meridian", "marcus.lee@meridian.example", "Commented on TL-2038", "Requested manager approval", ago(days=1)),
        ("kestrel", "elena.marchetti@kestrel.example", "Viewed billing", "Reviewed November invoice", ago(days=3)),
        ("kestrel", "nadia.okafor@kestrel.example", "Updated ticket TL-4102", "Assigned to Identity queue", ago(hours=3)),
        ("kestrel", "jonas.berg@kestrel.example", "Invited team member", "Invited contractor to Agent role", ago(days=2)),
        ("northwind", "oliver.brandt@northwind.example", "Created API key", "Kiosk telemetry feed", ago(days=14)),
        ("northwind", "samuel.adeyemi@northwind.example", "Updated ticket TL-5015", "Priority set to Critical", ago(hours=2)),
        ("trueline-platform", "irene.castellanos@trueline.example", "Exported report", "Open Ticket Aging (own organization)", ago(days=4)),
    ]
    for slug, email, action, detail, created in activity:
        conn.execute(
            "INSERT INTO activity_log (org_id, user_id, action, detail, ip, created_at) VALUES (?,?,?,?,?,?)",
            (org_ids[slug], user_ids[email], action, detail, "127.0.0.1", created),
        )
    conn.commit()


def _seed_extra(conn):
    """Add richer demo members and tickets idempotently; never edits existing rows."""
    org_ids = {r["slug"]: r["id"] for r in conn.execute("SELECT id, slug FROM organizations").fetchall()}
    if not org_ids:
        return

    extra_people = [
        ("meridian", "agent", "Aisha Khan", "aisha.khan@example.com", "Service Desk Analyst", "MRH-8820-1145"),
        ("meridian", "member", "Ben Carter", "ben.carter@example.com", "Facilities Coordinator", "MRH-3391-6602"),
        ("meridian", "member", "Claire Donovan", "claire.donovan@example.com", "Nursing Informatics Analyst", "MRH-7742-9018"),
        ("kestrel", "agent", "Diego Alvarez", "diego.alvarez@example.com", "Desktop Support Technician", "KE-5510-2284"),
        ("northwind", "member", "Emma Johansson", "emma.johansson@example.com", "Operations Scheduler", "NW-9134-5520"),
        ("northwind", "agent", "Farid Hassan", "farid.hassan@example.com", "Network Support Analyst", "NW-2268-4471"),
    ]
    pw_hash = None
    for slug, role, name, email, title, pid in extra_people:
        org_id = org_ids.get(slug)
        if not org_id:
            continue
        existing = conn.execute("SELECT id FROM users WHERE lower(email)=lower(?)", (email,)).fetchone()
        if existing:
            uid = existing["id"]
        else:
            if pw_hash is None:
                pw_hash = generate_password_hash(SEED_PASSWORD)
            cur = conn.execute(
                "INSERT INTO users (email, name, password_hash, title, phone, personnel_id, active, is_platform_admin, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (email, name, pw_hash, title, "", pid, 1, 0, ago(days=120)),
            )
            uid = cur.lastrowid
        conn.execute(
            "INSERT OR IGNORE INTO memberships (org_id, user_id, role, created_at) VALUES (?,?,?,?)",
            (org_id, uid, role, ago(days=90)),
        )
        conn.execute("INSERT OR IGNORE INTO user_settings (user_id) VALUES (?)", (uid,))

    user_ids = {r["email"].lower(): r["id"] for r in conn.execute("SELECT id, email FROM users").fetchall()}
    extra_tickets = [
        # meridian — 8 additional requests
        ("meridian", "TL-2048", "VPN drops on hotel Wi-Fi after sleep", "Remote access users lose the VPN tunnel when a laptop wakes from sleep on hotel Wi-Fi. Reconnecting manually works for a few minutes.", "In progress", "High", "Network", "ben.carter@example.com", "aisha.khan@example.com", "Collect client logs; check split-tunnel policy for remote users.", ago(days=2), ago(hours=5)),
        ("meridian", "TL-2049", "Printer on third floor jams on duplex jobs", "The shared printer outside the 3rd floor nurses' station jams every time a duplex job is sent. Single-sided printing works.", "Open", "Medium", "Hardware", "claire.donovan@example.com", "marcus.lee@meridian.example", "Facilities checking the paper feed roller; spare tray on order.", ago(days=3), ago(days=1)),
        ("meridian", "TL-2051", "Password reset after account lockout", "User is locked out after entering an old password on a shared workstation. Manager has verified identity.", "Resolved", "High", "Identity", "ben.carter@example.com", "aisha.khan@example.com", "Identity verified by manager; temporary password issued.", ago(days=4), ago(days=2)),
        ("meridian", "TL-2053", "Replacement laptop for new starter", "New starter in outpatient scheduling needs a standard laptop, dock, and headset before Monday.", "Open", "Medium", "Hardware", "claire.donovan@example.com", "aisha.khan@example.com", "Standard build image queued; dock and headset in stock.", ago(days=2), ago(days=1)),
        ("meridian", "TL-2055", "Software access request: Tableau reporting", "Requesting Tableau Creator access for monthly service reporting and dashboard maintenance.", "Pending", "Low", "Software", "tomas.reyes@meridian.example", "aisha.khan@example.com", "Awaiting licence confirmation from finance.", ago(days=5), ago(days=3)),
        ("meridian", "TL-2057", "Email forwarding rule not applying", "A forwarding rule for the scheduling inbox is saved but messages are not being forwarded to the shared mailbox.", "Closed", "Low", "Email", "dana.whitfield@meridian.example", "marcus.lee@meridian.example", "Rule rebuilt after mailbox policy sync.", ago(days=9), ago(days=7)),
        ("meridian", "TL-2059", "Wi-Fi certificate warning on managed laptops", "Several clinical laptops show a certificate warning when connecting to the staff Wi-Fi network.", "In progress", "High", "Network", "priya.natarajan@meridian.example", "aisha.khan@example.com", "Root CA package pushed to managed endpoints; monitoring next login.", ago(days=12), ago(days=4)),
        ("meridian", "TL-2063", "New starter laptop and software bundle", "New starter in radiology needs a laptop, VPN access, and Microsoft 365 licenses before their first shift.", "Open", "Medium", "Hardware", "ben.carter@example.com", None, "Waiting for start date confirmation from HR.", ago(hours=18), ago(hours=4)),
        # kestrel — 5 additional requests
        ("kestrel", "TL-4114", "Printer queue stuck in Building 2", "Print jobs remain in the queue on the second-floor workgroup printer after a paper jam was cleared.", "In progress", "Medium", "Hardware", "nadia.okafor@kestrel.example", "diego.alvarez@example.com", "Restart print spooler; check driver version after queue clears.", ago(days=2), ago(days=1)),
        ("kestrel", "TL-4116", "Password reset for shared lab account", "The shared lab workstation account is locked after a password expiry. Supervisor approval is attached.", "Resolved", "High", "Identity", "jonas.berg@kestrel.example", "diego.alvarez@example.com", "Identity verified; password reset completed and vault updated.", ago(days=6), ago(days=4)),
        ("kestrel", "TL-4118", "Software access request: MATLAB toolboxes", "Requesting access to the Signal Processing and Control System toolboxes for the test range team.", "Pending", "Medium", "Software", "elena.marchetti@kestrel.example", "diego.alvarez@example.com", "Awaiting license pool availability.", ago(days=9), ago(days=5)),
        ("kestrel", "TL-4120", "Laptop battery swelling - replace device", "A field engineer reported a swollen battery in their assigned laptop. Device has been removed from service.", "Open", "Critical", "Hardware", "elena.marchetti@kestrel.example", "nadia.okafor@kestrel.example", "Replacement device staged; return box requested for damaged unit.", ago(hours=10), ago(hours=6)),
        ("kestrel", "TL-4122", "VPN split tunnel configuration for remote testers", "Remote testers need the approved split-tunnel profile so test traffic does not route through the corporate VPN.", "Open", "High", "Network", "jonas.berg@kestrel.example", None, "Review split-tunnel policy with security before rollout.", ago(days=1, hours=6), ago(days=1, hours=2)),
        # northwind — 5 additional requests
        ("northwind", "TL-5020", "Password reset for depot kiosk admin", "The depot kiosk administrator account is locked out after a failed sign-in attempt.", "Open", "Medium", "Identity", "emma.johansson@example.com", "farid.hassan@example.com", "Verify employment record before resetting credentials.", ago(days=2), ago(hours=8)),
        ("northwind", "TL-5022", "Station printer jams on thermal label rolls", "The ticket printer at Central Station jams when feeding thermal label rolls. Staff are printing tickets at the depot instead.", "In progress", "High", "Hardware", "emma.johansson@example.com", "samuel.adeyemi@northwind.example", "Replacement feed roller ordered; temporary workaround in place.", ago(days=3), ago(days=1)),
        ("northwind", "TL-5024", "Software access request: dispatch map tools", "Dispatch supervisors need access to the updated route mapping application before the schedule change.", "Pending", "Medium", "Software", "ines.carvalho@northwind.example", "farid.hassan@example.com", "Awaiting confirmation of supervisor role assignments.", ago(days=7), ago(days=4)),
        ("northwind", "TL-5026", "Laptop replacement after liquid damage", "A station lead spilled water on their laptop. Device powers on but the keyboard is unreliable.", "Resolved", "High", "Hardware", "oliver.brandt@northwind.example", "farid.hassan@example.com", "Replacement laptop issued; damaged device returned to depot.", ago(days=11), ago(days=8)),
        ("northwind", "TL-5028", "VPN connection fails at remote depot", "Staff at the remote depot cannot establish a VPN connection from the site's shared laptop.", "Open", "High", "Network", "emma.johansson@example.com", None, "Check local firewall rules and recent ISP change notice.", ago(hours=16), ago(hours=16)),
    ]
    for (slug, ref, subject, desc, status, prio, cat, requester_email, assignee_email, notes, created, updated) in extra_tickets:
        org_id = org_ids.get(slug)
        if not org_id:
            continue
        if conn.execute("SELECT 1 FROM tickets WHERE ref=?", (ref,)).fetchone():
            continue
        requester_id = user_ids.get(requester_email.lower())
        if not requester_id:
            continue
        assignee_id = user_ids.get(assignee_email.lower()) if assignee_email else None
        pid_row = conn.execute("SELECT personnel_id FROM users WHERE id=?", (requester_id,)).fetchone()
        pid = pid_row["personnel_id"] if pid_row else ""
        cur = conn.execute(
            "INSERT INTO tickets (org_id, ref, subject, description, status, priority, category, requester_id, assignee_id, personnel_id, internal_notes, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (org_id, ref, subject, desc, status, prio, cat, requester_id, assignee_id, pid, notes, created, updated),
        )
        tid = cur.lastrowid
        conn.execute(
            "INSERT INTO ticket_comments (ticket_id, author_id, body, created_at) VALUES (?,?,?,?)",
            (tid, requester_id, "Submitted via the service portal.", created),
        )
        if assignee_id:
            conn.execute(
                "INSERT INTO ticket_comments (ticket_id, author_id, body, created_at) VALUES (?,?,?,?)",
                (tid, assignee_id, "Picked up by the service desk. Will update after triage.", updated),
            )
    conn.commit()


def bug1_evidence_secret():
    """Restricted personnel reference on the victim ticket (plaintext, seed-time)."""
    conn = connect()
    try:
        r = conn.execute("SELECT personnel_id FROM tickets WHERE ref=?", (BUG1_VICTIM_REF,)).fetchone()
        return r["personnel_id"] if r else ""
    finally:
        conn.close()


def bug2_evidence_secret():
    """Staff-only escalation reference inside the bug 2 victim ticket's note."""
    conn = connect()
    try:
        r = conn.execute("SELECT internal_notes FROM tickets WHERE ref=?", (BUG2_VICTIM_REF,)).fetchone()
        if not r:
            return ""
        m = re.search(r"OHE_ebe3af_[A-Za-z0-9_-]+", r["internal_notes"] or "")
        return m.group(0) if m else ""
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Organizations / users / memberships
# ---------------------------------------------------------------------------

def list_orgs():
    conn = connect()
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM organizations ORDER BY id").fetchall()]
    finally:
        conn.close()


def org_by_slug(slug):
    conn = connect()
    try:
        r = conn.execute("SELECT * FROM organizations WHERE slug=?", (slug,)).fetchone()
        return dict(r) if r else None
    finally:
        conn.close()


def org_by_id(oid):
    conn = connect()
    try:
        r = conn.execute("SELECT * FROM organizations WHERE id=?", (oid,)).fetchone()
        return dict(r) if r else None
    finally:
        conn.close()


def unique_org_slug(name):
    conn = connect()
    try:
        base = "".join(c if c.isalnum() else "-" for c in name.lower()).strip("-") or "org"
        base = "-".join(part for part in base.split("-") if part)[:40] or "org"
        slug = base
        n = 2
        while conn.execute("SELECT 1 FROM organizations WHERE slug=?", (slug,)).fetchone():
            slug = f"{base}-{n}"
            n += 1
        return slug
    finally:
        conn.close()


def user_by_email(email):
    conn = connect()
    try:
        r = conn.execute("SELECT * FROM users WHERE lower(email)=lower(?)", (email.strip(),)).fetchone()
        return dict(r) if r else None
    finally:
        conn.close()


def user_by_id(uid):
    conn = connect()
    try:
        r = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        return dict(r) if r else None
    finally:
        conn.close()


def create_user(name, email, password_hash, personnel_id="", title="", active=1, is_platform_admin=0):
    conn = connect()
    try:
        cur = conn.execute(
            "INSERT INTO users (email, name, password_hash, title, personnel_id, active, is_platform_admin, created_at) VALUES (?,?,?,?,?,?,?,?)",
            (email.strip().lower(), name.strip(), password_hash, title.strip(), personnel_id, active, is_platform_admin, now()),
        )
        uid = cur.lastrowid
        conn.execute("INSERT OR IGNORE INTO user_settings (user_id) VALUES (?)", (uid,))
        conn.commit()
        return uid
    finally:
        conn.close()


def membership_for(user_id, org_id):
    conn = connect()
    try:
        r = conn.execute("SELECT * FROM memberships WHERE user_id=? AND org_id=?", (user_id, org_id)).fetchone()
        return dict(r) if r else None
    finally:
        conn.close()


def primary_org_for_user(user_id):
    conn = connect()
    try:
        r = conn.execute(
            "SELECT o.* FROM organizations o JOIN memberships m ON m.org_id=o.id WHERE m.user_id=? ORDER BY m.id LIMIT 1",
            (user_id,),
        ).fetchone()
        return dict(r) if r else None
    finally:
        conn.close()


def orgs_for_user(user_id):
    conn = connect()
    try:
        rows = conn.execute(
            "SELECT o.*, m.role FROM organizations o JOIN memberships m ON m.org_id=o.id WHERE m.user_id=? ORDER BY o.id",
            (user_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def add_membership(org_id, user_id, role):
    conn = connect()
    try:
        conn.execute("INSERT OR IGNORE INTO memberships (org_id, user_id, role, created_at) VALUES (?,?,?,?)", (org_id, user_id, role, now()))
        conn.commit()
    finally:
        conn.close()


def org_members(org_id):
    conn = connect()
    try:
        rows = conn.execute(
            "SELECT u.*, m.role, m.created_at AS joined_at FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.org_id=? ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 WHEN 'agent' THEN 2 ELSE 3 END, u.name",
            (org_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def set_member_role(org_id, user_id, role):
    conn = connect()
    try:
        conn.execute("UPDATE memberships SET role=? WHERE org_id=? AND user_id=?", (role, org_id, user_id))
        conn.commit()
    finally:
        conn.close()


def remove_member(org_id, user_id):
    conn = connect()
    try:
        conn.execute("DELETE FROM memberships WHERE org_id=? AND user_id=?", (org_id, user_id))
        conn.commit()
    finally:
        conn.close()


def update_user_profile(user_id, name, title, phone):
    conn = connect()
    try:
        conn.execute("UPDATE users SET name=?, title=?, phone=? WHERE id=?", (name, title, phone, user_id))
        conn.commit()
    finally:
        conn.close()


def update_user_password(user_id, password_hash):
    conn = connect()
    try:
        conn.execute("UPDATE users SET password_hash=? WHERE id=?", (password_hash, user_id))
        conn.commit()
    finally:
        conn.close()


def get_settings(user_id):
    conn = connect()
    try:
        r = conn.execute("SELECT * FROM user_settings WHERE user_id=?", (user_id,)).fetchone()
        if not r:
            conn.execute("INSERT OR IGNORE INTO user_settings (user_id) VALUES (?)", (user_id,))
            conn.commit()
            r = conn.execute("SELECT * FROM user_settings WHERE user_id=?", (user_id,)).fetchone()
        return dict(r)
    finally:
        conn.close()


def update_settings(user_id, timezone, language, email_notifications, weekly_digest, density):
    conn = connect()
    try:
        conn.execute(
            "UPDATE user_settings SET timezone=?, language=?, email_notifications=?, weekly_digest=?, density=? WHERE user_id=?",
            (timezone, language, 1 if email_notifications else 0, 1 if weekly_digest else 0, density, user_id),
        )
        conn.commit()
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Pending registration / invites
# ---------------------------------------------------------------------------

def pending_by_email(email):
    conn = connect()
    try:
        r = conn.execute("SELECT * FROM pending_registrations WHERE lower(email)=lower(?)", (email.strip(),)).fetchone()
        return dict(r) if r else None
    finally:
        conn.close()


def upsert_pending(email, name, password_hash, org_name, code_hash, expires_at):
    conn = connect()
    try:
        conn.execute(
            "INSERT INTO pending_registrations (email, name, password_hash, org_name, code_hash, expires_at, created_at) VALUES (?,?,?,?,?,?,?) "
            "ON CONFLICT(email) DO UPDATE SET name=excluded.name, password_hash=excluded.password_hash, org_name=excluded.org_name, code_hash=excluded.code_hash, expires_at=excluded.expires_at, created_at=excluded.created_at",
            (email.strip().lower(), name.strip(), password_hash, org_name.strip(), code_hash, expires_at, now()),
        )
        conn.commit()
    finally:
        conn.close()


def delete_pending(email):
    conn = connect()
    try:
        conn.execute("DELETE FROM pending_registrations WHERE lower(email)=lower(?)", (email.strip(),))
        conn.commit()
    finally:
        conn.close()


def create_org(name, plan="Business", billing_email="", seats=25):
    conn = connect()
    try:
        slug = unique_org_slug(name)
        cur = conn.execute(
            "INSERT INTO organizations (slug, name, plan, billing_email, seats, created_at) VALUES (?,?,?,?,?,?)",
            (slug, name.strip(), plan, billing_email, seats, now()),
        )
        conn.commit()
        return cur.lastrowid, slug
    finally:
        conn.close()


def pending_invite_for(email, org_id=None):
    conn = connect()
    try:
        if org_id:
            r = conn.execute("SELECT * FROM invites WHERE lower(email)=lower(?) AND org_id=? AND status='pending' ORDER BY id DESC LIMIT 1", (email.strip(), org_id)).fetchone()
        else:
            r = conn.execute("SELECT * FROM invites WHERE lower(email)=lower(?) AND status='pending' ORDER BY id DESC LIMIT 1", (email.strip(),)).fetchone()
        return dict(r) if r else None
    finally:
        conn.close()


def invite_by_token(token):
    conn = connect()
    try:
        r = conn.execute("SELECT * FROM invites WHERE token=?", (token,)).fetchone()
        return dict(r) if r else None
    finally:
        conn.close()


def create_invite(org_id, email, role, token, code_hash, expires_at, invited_by):
    conn = connect()
    try:
        cur = conn.execute(
            "INSERT INTO invites (org_id, email, role, token, code_hash, expires_at, status, invited_by, created_at) VALUES (?,?,?,?,?,?,'pending',?,?)",
            (org_id, email.strip().lower(), role, token, code_hash, expires_at, invited_by, now()),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def replace_invite_token(invite_id, token, code_hash, expires_at):
    conn = connect()
    try:
        conn.execute("UPDATE invites SET token=?, code_hash=?, expires_at=? WHERE id=?", (token, code_hash, expires_at, invite_id))
        conn.commit()
    finally:
        conn.close()


def mark_invite_accepted(invite_id):
    conn = connect()
    try:
        conn.execute("UPDATE invites SET status='accepted' WHERE id=?", (invite_id,))
        conn.commit()
    finally:
        conn.close()


def revoke_invite(invite_id):
    conn = connect()
    try:
        conn.execute("UPDATE invites SET status='revoked' WHERE id=?", (invite_id,))
        conn.commit()
    finally:
        conn.close()


def invites_for_org(org_id):
    conn = connect()
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM invites WHERE org_id=? AND status='pending' ORDER BY id DESC", (org_id,)).fetchall()]
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Tickets / KB / notifications / activity / invoices / API keys
# ---------------------------------------------------------------------------

def list_tickets(org_id, requester_id=None, status="", q=""):
    conn = connect()
    try:
        sql = (
            "SELECT t.*, r.name AS requester_name, r.email AS requester_email, a.name AS assignee_name "
            "FROM tickets t LEFT JOIN users r ON r.id=t.requester_id LEFT JOIN users a ON a.id=t.assignee_id WHERE t.org_id=?"
        )
        params = [org_id]
        if requester_id is not None:
            sql += " AND t.requester_id=?"
            params.append(requester_id)
        if status:
            sql += " AND t.status=?"
            params.append(status)
        if q:
            sql += " AND (t.subject LIKE ? OR t.ref LIKE ? OR t.description LIKE ?)"
            like = f"%{q}%"
            params += [like, like, like]
        sql += " ORDER BY t.updated_at DESC, t.id DESC"
        return [dict(r) for r in conn.execute(sql, params).fetchall()]
    finally:
        conn.close()


def ticket_by_id(tid):
    conn = connect()
    try:
        r = conn.execute(
            "SELECT t.*, r.name AS requester_name, r.email AS requester_email, r.personnel_id AS requester_personnel_id, "
            "a.name AS assignee_name, o.name AS org_name, o.slug AS org_slug "
            "FROM tickets t LEFT JOIN users r ON r.id=t.requester_id LEFT JOIN users a ON a.id=t.assignee_id "
            "JOIN organizations o ON o.id=t.org_id WHERE t.id=?",
            (tid,),
        ).fetchone()
        return dict(r) if r else None
    finally:
        conn.close()


def create_ticket(org_id, subject, description, priority, category, requester_id, personnel_id="", assignee_id=None):
    conn = connect()
    try:
        ts = now()
        cur = conn.execute(
            "INSERT INTO tickets (org_id, subject, description, status, priority, category, requester_id, assignee_id, personnel_id, internal_notes, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (org_id, subject.strip(), description.strip(), "Open", priority, category, requester_id, assignee_id, personnel_id, "", ts, ts),
        )
        tid = cur.lastrowid
        ref = f"TL-{6000 + tid}"
        conn.execute("UPDATE tickets SET ref=? WHERE id=?", (ref, tid))
        conn.execute("INSERT INTO ticket_comments (ticket_id, author_id, body, created_at) VALUES (?,?,?,?)", (tid, requester_id, "Ticket created.", ts))
        conn.commit()
        return tid, ref
    finally:
        conn.close()


def update_ticket(tid, status, priority, assignee_id, internal_notes=None):
    conn = connect()
    try:
        ts = now()
        if internal_notes is None:
            conn.execute("UPDATE tickets SET status=?, priority=?, assignee_id=?, updated_at=? WHERE id=?", (status, priority, assignee_id, ts, tid))
        else:
            conn.execute("UPDATE tickets SET status=?, priority=?, assignee_id=?, internal_notes=?, updated_at=? WHERE id=?", (status, priority, assignee_id, internal_notes, ts, tid))
        conn.commit()
    finally:
        conn.close()


def ticket_comments(tid):
    conn = connect()
    try:
        rows = conn.execute(
            "SELECT c.*, u.name AS author_name, u.email AS author_email FROM ticket_comments c LEFT JOIN users u ON u.id=c.author_id WHERE c.ticket_id=? ORDER BY c.id",
            (tid,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def add_ticket_comment(tid, author_id, body):
    conn = connect()
    try:
        ts = now()
        conn.execute("INSERT INTO ticket_comments (ticket_id, author_id, body, created_at) VALUES (?,?,?,?)", (tid, author_id, body.strip(), ts))
        conn.execute("UPDATE tickets SET updated_at=? WHERE id=?", (ts, tid))
        conn.commit()
    finally:
        conn.close()


def list_kb(org_id, include_internal=False):
    conn = connect()
    try:
        if include_internal:
            rows = conn.execute("SELECT * FROM kb_articles WHERE org_id=? ORDER BY id DESC", (org_id,)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM kb_articles WHERE org_id=? AND visibility='public' ORDER BY id DESC", (org_id,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def kb_by_id(aid):
    conn = connect()
    try:
        r = conn.execute("SELECT k.*, o.name AS org_name FROM kb_articles k JOIN organizations o ON o.id=k.org_id WHERE k.id=?", (aid,)).fetchone()
        return dict(r) if r else None
    finally:
        conn.close()


def list_notifications(user_id):
    conn = connect()
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC", (user_id,)).fetchall()]
    finally:
        conn.close()


def unread_notifications(user_id):
    conn = connect()
    try:
        r = conn.execute("SELECT COUNT(*) AS c FROM notifications WHERE user_id=? AND read=0", (user_id,)).fetchone()
        return r["c"]
    finally:
        conn.close()


def mark_notifications_read(user_id):
    conn = connect()
    try:
        conn.execute("UPDATE notifications SET read=1 WHERE user_id=?", (user_id,))
        conn.commit()
    finally:
        conn.close()


def log_activity(org_id, user_id, action, detail="", ip=""):
    conn = connect()
    try:
        conn.execute(
            "INSERT INTO activity_log (org_id, user_id, action, detail, ip, created_at) VALUES (?,?,?,?,?,?)",
            (org_id, user_id, action, detail, ip, now()),
        )
        conn.commit()
    finally:
        conn.close()


def activity_for_org(org_id, limit=80):
    conn = connect()
    try:
        rows = conn.execute(
            "SELECT a.*, u.name AS user_name, u.email AS user_email FROM activity_log a LEFT JOIN users u ON u.id=a.user_id WHERE a.org_id=? ORDER BY a.id DESC LIMIT ?",
            (org_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def invoices_for_org(org_id):
    conn = connect()
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM invoices WHERE org_id=? ORDER BY issued_at DESC", (org_id,)).fetchall()]
    finally:
        conn.close()


def list_api_keys(org_id):
    conn = connect()
    try:
        rows = conn.execute(
            "SELECT k.*, u.name AS created_by_name FROM api_keys k LEFT JOIN users u ON u.id=k.created_by WHERE k.org_id=? ORDER BY k.id DESC",
            (org_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def create_api_key(org_id, name, prefix, key_hash, key_last4, created_by):
    conn = connect()
    try:
        cur = conn.execute(
            "INSERT INTO api_keys (org_id, name, prefix, key_hash, key_last4, created_by, created_at) VALUES (?,?,?,?,?,?,?)",
            (org_id, name.strip(), prefix, key_hash, key_last4, created_by, now()),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def revoke_api_key(key_id, org_id):
    conn = connect()
    try:
        conn.execute("UPDATE api_keys SET revoked_at=? WHERE id=? AND org_id=?", (now(), key_id, org_id))
        conn.commit()
    finally:
        conn.close()


def all_tickets_for_report(org_id=None):
    """Ticket rows across one org (org_id given) or every org (org_id None)."""
    conn = connect()
    try:
        sql = (
            "SELECT t.*, o.name AS org_name, o.slug AS org_slug, "
            "r.name AS requester_name, r.email AS requester_email, a.name AS assignee_name "
            "FROM tickets t JOIN organizations o ON o.id=t.org_id "
            "LEFT JOIN users r ON r.id=t.requester_id LEFT JOIN users a ON a.id=t.assignee_id"
        )
        params = []
        if org_id is not None:
            sql += " WHERE t.org_id=?"
            params.append(org_id)
        sql += " ORDER BY o.name, t.ref"
        return [dict(r) for r in conn.execute(sql, params).fetchall()]
    finally:
        conn.close()


def notify(user_id, title, body="", kind="info"):
    conn = connect()
    try:
        conn.execute("INSERT INTO notifications (user_id, title, body, kind, read, created_at) VALUES (?,?,?,?,0,?)", (user_id, title, body, kind, now()))
        conn.commit()
    finally:
        conn.close()
