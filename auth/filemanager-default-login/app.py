"""
VeriDock — identity-document collection and verification SaaS
(stages 2-4 baseline: clean, correctly authorized). The two file-manager
bugs are implanted surgically in stages 5/6.
"""
import os
import re
import secrets
import time
from datetime import datetime, timedelta

from flask import (
    Flask, Response, abort, g, jsonify, redirect, render_template, request,
    session, url_for,
)

import auth
import models
import labstate

LAB_ROOT = os.path.dirname(os.path.abspath(__file__))


def _ago(**kw):
    return (datetime.utcnow() - timedelta(**kw)).strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------------------
# Seeding (all data fabricated)
# ---------------------------------------------------------------------------

def seed():
    conn = models.get_db()
    if conn.execute("SELECT 1 FROM organizations LIMIT 1").fetchone():
        conn.close()
        return
    from werkzeug.security import generate_password_hash

    def mk_org(code, name, plan, provision_ref, tz):
        return conn.execute(
            "INSERT INTO organizations (account_code, name, plan, vault_provision_ref, timezone) "
            "VALUES (?,?,?,?,?)",
            (code, name, plan, provision_ref, tz),
        ).lastrowid

    def mk_user(email, name, pw, phone="", platform=0, console_ref=""):
        return conn.execute(
            "INSERT INTO users (email, name, password_hash, active, phone, "
            "is_platform_admin, console_ref) VALUES (?,?,?,1,?,?,?)",
            (email, name, generate_password_hash(pw), phone, platform, console_ref),
        ).lastrowid

    def mk_member(org, user, role):
        conn.execute(
            "INSERT INTO memberships (org_id, user_id, role) VALUES (?,?,?)",
            (org, user, role),
        )

    def mk_documents(org, rows):
        for ref, title, doc_type, subject, risk, status, by, submitted, created in rows:
            conn.execute(
                "INSERT INTO documents (org_id, ref_no, title, doc_type, subject_name, "
                "risk_level, status, submitted_by, submitted_at, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (org, ref, title, doc_type, subject, risk, status, by, submitted, created),
            )

    def mk_invoices(org, rows):
        for inv_no, cents, status, issued in rows:
            conn.execute(
                "INSERT INTO invoices (org_id, inv_no, amount_cents, status, issued_at) "
                "VALUES (?,?,?,?,?)",
                (org, inv_no, cents, status, issued),
            )

    # ---- Harborline Freight ------------------------------------------------
    hf = mk_org("VD-4821", "Harborline Freight", "Team", "VPR-4821-NX7K", "America/Chicago")
    elena = mk_user("elena.marsh@harborline.example", "Elena Marsh", "demo1234", "(312) 555-0142")
    devon = mk_user("devon.cho@harborline.example", "Devon Cho", "demo1234", "(312) 555-0188")
    priya = mk_user("priya.nair@harborline.example", "Priya Nair", "demo1234", "(630) 555-0117")
    mk_member(hf, elena, "owner")
    mk_member(hf, devon, "admin")
    mk_member(hf, priya, "member")

    mk_documents(hf, [
        ("DOC-4821-101", "Passport scan — L. Moreno", "Passport", "L. Moreno", "medium", "under_review", "devon.cho@harborline.example", _ago(days=1, hours=3), _ago(days=1, hours=2)),
        ("DOC-4821-102", "National ID — A. Patel", "National ID", "A. Patel", "high", "open", "priya.nair@harborline.example", _ago(days=2, hours=5), _ago(days=2, hours=4)),
        ("DOC-4821-103", "Proof of address — J. Alvarez", "Utility bill", "J. Alvarez", "low", "closed", "elena.marsh@harborline.example", _ago(days=4), _ago(days=4)),
        ("DOC-4821-104", "Driver licence — K. Osei", "Driver licence", "K. Osei", "medium", "closed", "devon.cho@harborline.example", _ago(days=6), _ago(days=6)),
        ("DOC-4821-105", "Company registration extract", "Corporate", "Harborline Freight LLC", "medium", "open", "priya.nair@harborline.example", _ago(days=7, hours=6), _ago(days=7, hours=5)),
        ("DOC-4821-106", "Bank statement — M. Chen", "Bank statement", "M. Chen", "low", "under_review", "elena.marsh@harborline.example", _ago(days=9), _ago(days=9)),
        ("DOC-4821-107", "Passport scan — R. Singh", "Passport", "R. Singh", "high", "open", "devon.cho@harborline.example", _ago(days=11), _ago(days=11)),
        ("DOC-4821-108", "Tax certificate — Harborline", "Tax", "Harborline Freight LLC", "low", "closed", "priya.nair@harborline.example", _ago(days=14), _ago(days=14)),
        ("DOC-4821-109", "National ID — T. Novak", "National ID", "T. Novak", "medium", "under_review", "elena.marsh@harborline.example", _ago(days=18), _ago(days=18)),
    ])
    mk_invoices(hf, [
        ("INV-4821-102", 110000, "paid", _ago(days=61)),
        ("INV-4821-118", 124900, "paid", _ago(days=42)),
        ("INV-4821-124", 98250, "paid", _ago(days=28)),
        ("INV-4821-131", 131400, "due", _ago(days=9)),
        ("INV-4821-137", 75600, "due", _ago(days=3)),
        ("INV-4821-141", 45800, "sent", _ago(hours=20)),
    ])
    conn.execute("INSERT INTO api_keys (org_id, name, key, created_at, last_used_at) VALUES (?,?,?,?,?)",
                 (hf, "production", "vd_pk_live_9a7f2c41d3", _ago(days=52), _ago(hours=2)))
    conn.execute("INSERT INTO api_keys (org_id, name, key, created_at, last_used_at) VALUES (?,?,?,?,?)",
                 (hf, "staging", "vd_pk_test_3e5b8d02a1", _ago(days=30), _ago(days=1)))

    # ---- Cobalt Ridge Energy (isolation control org) -----------------------
    cr = mk_org("VD-5519", "Cobalt Ridge Energy", "Enterprise", "VPR-5519-QD3M", "America/Denver")
    marcus = mk_user("marcus.vale@cobaltridge.example", "Marcus Vale", "demo1234", "(303) 555-0163")
    sofia = mk_user("sofia.lind@cobaltridge.example", "Sofia Lind", "demo1234", "(303) 555-0199")
    mk_member(cr, marcus, "owner")
    mk_member(cr, sofia, "member")
    mk_documents(cr, [
        ("DOC-5519-201", "Passport scan — E. Duarte", "Passport", "E. Duarte", "medium", "under_review", "marcus.vale@cobaltridge.example", _ago(days=1), _ago(days=1)),
        ("DOC-5519-202", "National ID — H. Okafor", "National ID", "H. Okafor", "high", "open", "sofia.lind@cobaltridge.example", _ago(days=3), _ago(days=3)),
        ("DOC-5519-203", "Proof of address — N. Petrov", "Utility bill", "N. Petrov", "low", "closed", "sofia.lind@cobaltridge.example", _ago(days=5), _ago(days=5)),
        ("DOC-5519-204", "Bank statement — Cobalt Ridge", "Bank statement", "Cobalt Ridge Energy Inc", "low", "closed", "marcus.vale@cobaltridge.example", _ago(days=8), _ago(days=8)),
        ("DOC-5519-205", "Driver licence — P. Laurent", "Driver licence", "P. Laurent", "high", "under_review", "marcus.vale@cobaltridge.example", _ago(days=12), _ago(days=12)),
        ("DOC-5519-206", "Tax certificate — Cobalt Ridge", "Tax", "Cobalt Ridge Energy Inc", "medium", "open", "sofia.lind@cobaltridge.example", _ago(days=16), _ago(days=16)),
    ])
    mk_invoices(cr, [
        ("INV-5519-061", 248000, "paid", _ago(days=45)),
        ("INV-5519-068", 248000, "paid", _ago(days=30)),
        ("INV-5519-074", 184500, "due", _ago(days=10)),
        ("INV-5519-079", 92000, "due", _ago(days=2)),
        ("INV-5519-083", 310000, "sent", _ago(hours=9)),
    ])
    conn.execute("INSERT INTO api_keys (org_id, name, key, created_at, last_used_at) VALUES (?,?,?,?,?)",
                 (cr, "production", "vd_pk_live_4c1d9e77b2", _ago(days=40), _ago(hours=5)))
    conn.execute("INSERT INTO api_keys (org_id, name, key, created_at, last_used_at) VALUES (?,?,?,?,?)",
                 (cr, "meter-sync", "vd_pk_test_71c0a9f3e4", _ago(days=18), _ago(days=2)))

    # ---- VeriDock Platform Ops (platform operations org) -------------------
    ops = mk_org("VD-0001", "VeriDock Platform Ops", "Internal", "VPR-0000-OPS0", "UTC")
    tessa = mk_user("tessa.ward@veridock-ops.example", "Tessa Ward", "demo1234",
                    "(312) 555-0100", platform=1, console_ref="OPS-7Q4D-2M8X")
    jordan = mk_user("jordan.blake@veridock-ops.example", "Jordan Blake", "demo1234", "(312) 555-0101")
    mk_member(ops, tessa, "owner")
    mk_member(ops, jordan, "admin")
    mk_documents(ops, [
        ("DOC-0001-301", "Partner sandbox ID sample", "National ID", "Sandbox Partner", "low", "closed", "tessa.ward@veridock-ops.example", _ago(days=6), _ago(days=6)),
        ("DOC-0001-302", "Trial workspace import check", "Corporate", "VeriDock Platform Ops", "low", "closed", "jordan.blake@veridock-ops.example", _ago(days=10), _ago(days=10)),
        ("DOC-0001-303", "Vault retention test batch", "Bank statement", "VeriDock Platform Ops", "low", "under_review", "tessa.ward@veridock-ops.example", _ago(days=13), _ago(days=13)),
        ("DOC-0001-304", "Vendor onboarding extract", "Corporate", "VeriDock Platform Ops", "medium", "open", "jordan.blake@veridock-ops.example", _ago(days=16), _ago(days=16)),
    ])
    mk_invoices(ops, [
        ("INV-0001-011", 0, "paid", _ago(days=30)),
        ("INV-0001-012", 0, "paid", _ago(days=1)),
    ])
    conn.execute("INSERT INTO api_keys (org_id, name, key, created_at, last_used_at) VALUES (?,?,?,?,?)",
                 (ops, "operations", "vd_pk_live_ops_7f2a1c9b", _ago(days=60), _ago(hours=1)))

    # ---- Notifications -----------------------------------------------------
    for uid, body, read, when in [
        (elena, "3 documents are waiting for owner review.", 0, _ago(hours=2)),
        (elena, "Invoice INV-4821-131 is due in 5 days.", 0, _ago(days=1)),
        (elena, "Priya Nair submitted document DOC-4821-105.", 1, _ago(days=7)),
        (devon, "Document DOC-4821-107 was escalated to high risk.", 0, _ago(days=11)),
        (devon, "Weekly document digest is ready.", 1, _ago(days=5)),
        (priya, "Your document DOC-4821-102 is being reviewed.", 0, _ago(days=2)),
        (priya, "Your document DOC-4821-108 was closed.", 1, _ago(days=14)),
        (marcus, "Invoice INV-5519-083 has been sent.", 0, _ago(hours=9)),
        (marcus, "Document DOC-5519-205 is awaiting review.", 0, _ago(days=12)),
        (sofia, "Your document DOC-5519-202 is under review.", 0, _ago(days=3)),
        (sofia, "Meter-sync API key was last used 2 days ago.", 1, _ago(days=2)),
        (tessa, "Operations queue has 2 open items.", 0, _ago(hours=4)),
        (tessa, "Console credential rotation is due next month.", 0, _ago(days=8)),
        (jordan, "Trial workspace import completed.", 1, _ago(days=10)),
    ]:
        conn.execute(
            "INSERT INTO notifications (user_id, body, read, created_at) VALUES (?,?,?,?)",
            (uid, body, read, when),
        )

    # ---- Activity / audit texture -----------------------------------------
    for org, actor, action, detail, when in [
        (hf, "elena.marsh@harborline.example", "document.reviewed", "DOC-4821-101 assigned", _ago(days=1, hours=2)),
        (hf, "devon.cho@harborline.example", "document.created", "DOC-4821-101", _ago(days=1, hours=3)),
        (hf, "priya.nair@harborline.example", "document.created", "DOC-4821-102", _ago(days=2, hours=5)),
        (hf, "priya.nair@harborline.example", "document.created", "DOC-4821-105", _ago(days=7, hours=6)),
        (hf, "elena.marsh@harborline.example", "invoice.sent", "INV-4821-141", _ago(hours=20)),
        (hf, "devon.cho@harborline.example", "key.created", "staging", _ago(days=30)),
        (hf, "elena.marsh@harborline.example", "team.role_changed", "Devon Cho -> admin", _ago(days=40)),
        (hf, "elena.marsh@harborline.example", "settings.updated", "Notification preferences", _ago(days=44)),
        (cr, "marcus.vale@cobaltridge.example", "document.created", "DOC-5519-201", _ago(days=1)),
        (cr, "sofia.lind@cobaltridge.example", "document.created", "DOC-5519-202", _ago(days=3)),
        (cr, "sofia.lind@cobaltridge.example", "document.created", "DOC-5519-203", _ago(days=5)),
        (cr, "marcus.vale@cobaltridge.example", "invoice.sent", "INV-5519-083", _ago(hours=9)),
        (cr, "marcus.vale@cobaltridge.example", "key.created", "meter-sync", _ago(days=18)),
        (ops, "tessa.ward@veridock-ops.example", "document.reviewed", "DOC-0001-304", _ago(days=15)),
        (ops, "jordan.blake@veridock-ops.example", "document.created", "DOC-0001-304", _ago(days=16)),
        (ops, "jordan.blake@veridock-ops.example", "document.created", "DOC-0001-302", _ago(days=10)),
        (ops, "tessa.ward@veridock-ops.example", "console.checked", "Operations queue reviewed", _ago(hours=4)),
    ]:
        conn.execute(
            "INSERT INTO audit_log (org_id, actor_email, action, detail, created_at) VALUES (?,?,?,?,?)",
            (org, actor, action, detail, when),
        )

    # ---- Vault File Manager fixtures --------------------------------------
    handover_secret = "OHE_f461e0_vfm_" + secrets.token_hex(3).upper()
    sync_secret = "OHE_f461e0_vsync_" + secrets.token_hex(3).upper()
    conn.execute(
        "INSERT INTO vault_config (id, storage_root, handover_ref, sync_ref) VALUES (1,?,?,?)",
        ("/srv/veridock/vault", handover_secret, sync_secret),
    )
    for fname, content, when in [
        ("handover-notes.txt",
         "VeriDock Vault — Storage Handover Notes\n"
         "=======================================\n\n"
         "Vault node: vault-eu-02\n"
         "Prepared by: Platform Operations\n"
         "Legacy module: Vault File Manager (bundled)\n\n"
         f"Archive handover reference: {handover_secret}\n"
         "Retention window: 84 months\n\n"
         "Notes: keep the bundled file manager reachable only from the\n"
         "internal admin network until the legacy module is retired.\n",
         _ago(days=21)),
        ("kyc-intake-manifest.csv",
         "doc_ref,doc_type,subject,status\n"
         "DOC-4821-101,Passport,L. Moreno,under_review\n"
         "DOC-4821-102,National ID,A. Patel,open\n"
         "DOC-4821-105,Corporate,Harborline Freight LLC,open\n",
         _ago(days=2)),
        ("retention-policy.txt",
         "VeriDock Vault — Retention Policy\n"
         "---------------------------------\n"
         "Verified identity documents: 84 months\n"
         "Rejected submissions: 12 months\n"
         "Intake manifests: 24 months\n",
         _ago(days=35)),
        ("archive-index.txt",
         "Archive index\n"
         "-------------\n"
         "2025-Q4 / intake-a / 412 items\n"
         "2026-Q1 / intake-b / 388 items\n"
         "2026-Q2 / intake-c / 127 items\n",
         _ago(days=9)),
        ("intake-checklist.txt",
         "Intake checklist\n"
         "----------------\n"
         "[x] Document image legible\n"
         "[x] Name matches submission\n"
         "[ ] Expiry date within policy\n"
         "[ ] Liveness check attached\n",
         _ago(days=17)),
    ]:
        conn.execute(
            "INSERT INTO vault_files (name, content, updated_at) VALUES (?,?,?)",
            (fname, content, when),
        )
    for username, pw, role in [
        ("vault.ops", "VaultOps#2026", "user"),
        ("vault.admin", "VaultAdmin#2026", "admin"),
    ]:
        conn.execute(
            "INSERT INTO file_accounts (username, password_hash, role) VALUES (?,?,?)",
            (username, generate_password_hash(pw), role),
        )

    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Jinja filters
# ---------------------------------------------------------------------------

def _parse_ts(ts):
    if not ts:
        return None
    try:
        return datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
    except (ValueError, TypeError):
        return None


def relative_time(ts):
    dt = _parse_ts(ts)
    if not dt:
        return "—"
    delta = datetime.utcnow() - dt
    secs = int(delta.total_seconds())
    if secs < 60:
        return "just now"
    if secs < 3600:
        return f"{secs // 60}m ago"
    if secs < 86400:
        return f"{secs // 3600}h ago"
    if secs < 86400 * 30:
        return f"{secs // 86400}d ago"
    return dt.strftime("%b %d, %Y")


def money(cents):
    return f"${cents / 100:,.2f}"


def initials(name):
    parts = (name or "?").split()
    return "".join(p[0].upper() for p in parts[:2]) or "?"


def _fmt_bytes(text):
    n = len((text or "").encode("utf-8"))
    if n < 1024:
        return f"{n} B"
    return f"{n / 1024:.1f} KB"


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------

def create_app():
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["LAB_ROOT"] = LAB_ROOT
    app.secret_key = secrets.token_hex(32)
    app.permanent_session_lifetime = timedelta(hours=12)
    app.jinja_env.filters["relative_time"] = relative_time
    app.jinja_env.filters["money"] = money
    app.jinja_env.filters["initials"] = initials
    app.jinja_env.filters["fmt_bytes"] = _fmt_bytes

    models.init_db()
    seed()
    cfg = models.one("SELECT * FROM vault_config WHERE id = 1")
    if cfg:
        labstate.register_bug(LAB_ROOT, 1, cfg["handover_ref"])
        labstate.register_bug(LAB_ROOT, 2, cfg["sync_ref"])

    @app.context_processor
    def inject_globals():
        user = auth.session_user()
        org = models.primary_org_for_user(user["id"]) if user else None
        membership = models.membership_for(user["id"], org["id"]) if (user and org) else None
        unread = _unread_count(user["id"]) if user else 0
        return {
            "product_name": "VeriDock",
            "product_logo": "VD",
            "current_user": user,
            "current_org": org,
            "current_membership": membership,
            "unread_count": unread,
        }

    # ---- public auth pages ------------------------------------------------
    @app.route("/")
    def index():
        user = auth.session_user()
        return redirect(url_for("dashboard")) if user else redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            user = auth.login_user(email, password)
            if not user:
                return render_template(
                    "login.html",
                    error="Invalid email or password.",
                    email=email,
                )
            auth.set_session(user)
            audit_add_for_user(user, "login", "account sign-in")
            nxt = request.args.get("next") or ""
            if not nxt.startswith("/") or nxt.startswith("//"):
                nxt = url_for("dashboard")
            return redirect(nxt)
        return render_template("login.html", error=None, email="")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            org_name = request.form.get("org_name", "").strip()
            password = request.form.get("password", "")
            if not name or not email or not org_name or not password:
                return render_template(
                    "register.html",
                    error="All fields are required.",
                    name=name, email=email, org_name=org_name,
                )
            result = auth.create_pending_user(name, email, password)
            if not result["ok"]:
                return render_template(
                    "register.html", error=result["error"],
                    name=name, email=email, org_name=org_name,
                )
            session["pending_uid"] = result["user_id"]
            session["pending_org_name"] = org_name
            session["pending_email"] = email
            return render_template(
                "verify_email.html", email=email,
                notice="Check your inbox for the 6-digit code.",
            )
        return render_template("register.html", error=None)

    @app.route("/verify-email", methods=["GET", "POST"])
    def verify_email():
        pending_uid = session.get("pending_uid")
        if not pending_uid:
            return redirect(url_for("register"))
        email = session.get("pending_email", "")
        if request.method == "POST":
            code = request.form.get("code", "").strip()
            result = auth.verify_otp(pending_uid, code)
            if not result["ok"]:
                return render_template("verify_email.html", email=email,
                                       error=result["error"])
            uid = pending_uid
            org_name = session.pop("pending_org_name", None) or "My Organization"
            _activate_new_user(uid, org_name)
            session.pop("pending_uid", None)
            session.pop("pending_email", None)
            user = models.user_by_id(uid)
            auth.set_session(user)
            audit_add_for_user(user, "register", "account created")
            return redirect(url_for("dashboard"))
        return render_template("verify_email.html", email=email, error=None)

    @app.route("/accept-invite", methods=["GET", "POST"])
    def accept_invite():
        if request.method == "POST":
            token = request.form.get("token", "").strip()
            password = request.form.get("password", "")
            invitation = auth.invitation_by_token(token)
            if not invitation:
                return render_template(
                    "accept_invite.html", error="This invitation link is invalid or has already been used.",
                    invitation=None, org=None,
                ), 400
            org = models.org_by_id(invitation["org_id"])
            result = auth.accept_invitation(invitation, password)
            if not result["ok"]:
                return render_template(
                    "accept_invite.html", error=result["error"],
                    invitation=invitation, org=org,
                ), 400
            user = models.user_by_id(result["user_id"])
            auth.set_session(user)
            audit_add_for_user(user, "team.invite_accepted", f"Joined {org['name']} as {invitation['role']}")
            models.exec_sql(
                "INSERT INTO notifications (user_id, body) VALUES (?,?)",
                (user["id"], f"Welcome to {org['name']} on VeriDock."),
            )
            return redirect(url_for("dashboard"))
        token = request.args.get("token", "").strip()
        invitation = auth.invitation_by_token(token)
        if not invitation:
            return render_template(
                "accept_invite.html", error="This invitation link is invalid or has already been used.",
                invitation=None, org=None,
            ), 400
        org = models.org_by_id(invitation["org_id"])
        if time.time() > invitation["expires_at"]:
            return render_template(
                "accept_invite.html", error="This invitation has expired. Ask an owner or admin to resend it.",
                invitation=None, org=org,
            ), 400
        return render_template("accept_invite.html", error=None, invitation=invitation, org=org)

    @app.route("/logout", methods=["POST"])
    def logout():
        auth.logout_user()
        return redirect(url_for("login"))

    # ---- lab infra (the ONLY lab route inside the SaaS app) ---------------
    @app.route("/__lab/status")
    def lab_status():
        state = labstate.get_state(LAB_ROOT)
        solved = sum(1 for b in state.get("bugs", {}).values() if b.get("solved_server"))
        return jsonify({"solved_server": solved})

    @app.errorhandler(401)
    @app.errorhandler(403)
    def access_denied(e):
        code = getattr(e, "code", 403)
        user = auth.session_user()
        if code == 401:
            reason = (
                "Your session needs owner or admin rights to open this page. "
                "Sign in first, then try again."
            )
        else:
            reason = (
                "You are signed in, but your role does not have access to this page."
                if user else
                "Sign in as an owner or admin to access this page."
            )
        return render_template("error.html", code=code, reason=reason), code

    # ---- authenticated pages ---------------------------------------------
    @app.route("/dashboard")
    @auth.login_required
    def dashboard():
        if not g.org:
            return _render_no_org()
        documents = models.documents_for_org(g.org["id"], 5)
        all_docs = models.documents_for_org(g.org["id"], 500)
        open_count = sum(1 for d in all_docs if d["status"] != "closed")
        month_cutoff = (datetime.utcnow() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
        month_count = sum(1 for d in all_docs if (d["created_at"] or "") >= month_cutoff)
        team_count = models.one(
            "SELECT COUNT(*) AS c FROM memberships WHERE org_id = ?", (g.org["id"],)
        )["c"]
        unread = _unread_count(g.user["id"])
        return render_template(
            "dashboard.html", documents=documents, unread=unread,
            open_count=open_count, month_count=month_count,
            team_count=team_count, org=g.org,
        )

    @app.route("/profile")
    @auth.login_required
    def profile():
        if not g.org:
            return _render_no_org()
        token = _ensure_api_token(g.user["id"])
        return render_template(
            "profile.html", token=token, org=g.org,
            role=g.membership["role"], updated=request.args.get("updated") == "1",
        )

    @app.route("/profile/update", methods=["POST"])
    @auth.login_required
    def profile_update():
        """Clean baseline: a user may edit only their own name/phone.
        Changing role/accessLevel is rejected outright for non-owners."""
        if not g.org:
            return _render_no_org()
        full_name = request.form.get("fullName", "").strip()
        phone = request.form.get("phone", "").strip()
        access_level = request.form.get("accessLevel", "").strip()
        current_role = g.membership["role"] if g.membership else "member"
        if access_level and access_level != current_role:
            abort(403)
        if full_name:
            models.exec_sql("UPDATE users SET name = ? WHERE id = ?",
                            (full_name, g.user["id"]))
        models.exec_sql("UPDATE users SET phone = ? WHERE id = ?",
                        (phone, g.user["id"]))
        models.audit_add(g.org["id"], g.user["email"], "profile.updated", "Profile details")
        return redirect(url_for("profile", updated="1"))

    @app.route("/settings")
    @auth.role_required("owner", "admin")
    def settings():
        if not g.org:
            return _render_no_org()
        cats = models.q(
            "SELECT DISTINCT doc_type FROM documents WHERE org_id = ? ORDER BY doc_type",
            (g.org["id"],),
        )
        return render_template(
            "settings.html", org=g.org, categories=[c["doc_type"] for c in cats],
            role=g.membership["role"], saved=request.args.get("saved") == "1",
        )

    @app.route("/settings/update", methods=["POST"])
    @auth.role_required("owner", "admin")
    def settings_update():
        if not g.org:
            return _render_no_org()
        org_name = request.form.get("orgName", "").strip() or g.org["name"]
        tz = request.form.get("timezone", "").strip() or g.org["timezone"]
        notify_email = 1 if request.form.get("notifyEmail") else 0
        notify_digest = 1 if request.form.get("notifyDigest") else 0
        models.exec_sql(
            "UPDATE organizations SET name = ?, timezone = ?, notify_email = ?, "
            "notify_digest = ? WHERE id = ?",
            (org_name, tz, notify_email, notify_digest, g.org["id"]),
        )
        models.audit_add(g.org["id"], g.user["email"], "settings.updated",
                         "Organization settings")
        return redirect(url_for("settings", saved="1"))

    @app.route("/billing")
    @auth.role_required("owner")
    def billing():
        if not g.org:
            return _render_no_org()
        invoices = models.invoices_for_org(g.org["id"], 15)
        total = models.one(
            "SELECT COALESCE(SUM(amount_cents),0) AS t FROM invoices WHERE org_id = ?",
            (g.org["id"],),
        )["t"]
        return render_template("billing.html", org=g.org, invoices=invoices,
                               total_cents=total)

    @app.route("/team")
    @auth.login_required
    def team():
        if not g.org:
            return _render_no_org()
        members = models.q(
            "SELECT m.role, u.name, u.email, u.id AS user_id, m.org_id "
            "FROM memberships m JOIN users u ON u.id = m.user_id "
            "WHERE m.org_id = ? ORDER BY CASE m.role WHEN 'owner' THEN 0 "
            "WHEN 'admin' THEN 1 ELSE 2 END, u.name",
            (g.org["id"],),
        )
        pending = models.q(
            "SELECT * FROM invitations WHERE org_id = ? AND accepted_at IS NULL "
            "ORDER BY id DESC",
            (g.org["id"],),
        )
        for p in pending:
            p["expired"] = time.time() > p["expires_at"]
        return render_template(
            "team.html", members=members, org=g.org, pending=pending,
            role=g.membership["role"],
            notice=request.args.get("notice", ""),
            error=request.args.get("error", ""),
        )

    @app.route("/team/invite", methods=["POST"])
    @auth.role_required("owner", "admin")
    def team_invite():
        if not g.org:
            return _render_no_org()
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        role = request.form.get("role", "member").strip()
        if not name or not email or "@" not in email:
            return redirect(url_for("team", error="A valid name and email are required."))
        if role not in ("admin", "member"):
            return redirect(url_for("team", error="Invalid role for an invitation."))
        if models.user_by_email(email):
            return redirect(url_for("team", error="That email is already registered."))
        inv = auth.create_invitation(g.org["id"], email, name, role, g.user["email"])
        _send_invite_mail(inv["token"], email, name, g.org["name"], role)
        models.audit_add(g.org["id"], g.user["email"], "team.invited", f"{name} ({role})")
        return redirect(url_for(
            "team",
            notice=f"Invitation sent to {email}. They can accept it from the link in their email.",
        ))

    @app.route("/team/invite/resend", methods=["POST"])
    @auth.role_required("owner", "admin")
    def team_invite_resend():
        if not g.org:
            return _render_no_org()
        try:
            invite_id = int(request.form.get("invite_id", "0"))
        except ValueError:
            return redirect(url_for("team", error="Invalid invitation."))
        old = models.one(
            "SELECT * FROM invitations WHERE id = ? AND org_id = ? AND accepted_at IS NULL",
            (invite_id, g.org["id"]),
        )
        if not old:
            return redirect(url_for("team", error="Invitation not found or already accepted."))
        if models.user_by_email(old["email"]):
            return redirect(url_for("team", error="That email is already registered."))
        inv = auth.create_invitation(
            g.org["id"], old["email"], old["name"], old["role"], g.user["email"]
        )
        _send_invite_mail(inv["token"], old["email"], old["name"], g.org["name"], old["role"])
        models.audit_add(g.org["id"], g.user["email"], "team.invite_resent", old["email"])
        return redirect(url_for(
            "team",
            notice=f"Invitation resent to {old['email']}. The previous link is no longer valid.",
        ))

    @app.route("/team/role", methods=["POST"])
    @auth.role_required("owner")
    def team_role():
        if not g.org:
            return _render_no_org()
        try:
            user_id = int(request.form.get("user_id", "0"))
        except ValueError:
            return redirect(url_for("team", error="Invalid member."))
        role = request.form.get("role", "").strip()
        if role not in ("admin", "member"):
            return redirect(url_for("team", error="Invalid role."))
        target = models.membership_for(user_id, g.org["id"])
        if not target or target["role"] == "owner":
            return redirect(url_for("team", error="The organization owner's role cannot be changed."))
        models.exec_sql(
            "UPDATE memberships SET role = ? WHERE org_id = ? AND user_id = ?",
            (role, g.org["id"], user_id),
        )
        tuser = models.user_by_id(user_id)
        models.audit_add(g.org["id"], g.user["email"], "team.role_changed",
                         f"{tuser['name']} -> {role}")
        return redirect(url_for("team", notice=f"{tuser['name']} is now {role}."))

    @app.route("/team/remove", methods=["POST"])
    @auth.role_required("owner", "admin")
    def team_remove():
        if not g.org:
            return _render_no_org()
        try:
            user_id = int(request.form.get("user_id", "0"))
        except ValueError:
            return redirect(url_for("team", error="Invalid member."))
        target = models.membership_for(user_id, g.org["id"])
        if not target:
            return redirect(url_for("team", error="Member not found."))
        if target["role"] == "owner":
            return redirect(url_for("team", error="The organization owner cannot be removed."))
        if g.membership["role"] == "admin" and target["role"] != "member":
            return redirect(url_for("team", error="Admins can only remove members."))
        if user_id == g.user["id"]:
            return redirect(url_for("team", error="You cannot remove yourself."))
        tuser = models.user_by_id(user_id)
        models.exec_sql(
            "DELETE FROM memberships WHERE org_id = ? AND user_id = ?",
            (g.org["id"], user_id),
        )
        models.audit_add(g.org["id"], g.user["email"], "team.removed", tuser["email"])
        return redirect(url_for("team", notice=f"{tuser['name']} was removed from the team."))

    @app.route("/api-keys", methods=["GET", "POST"])
    @auth.role_required("owner", "admin")
    def api_keys():
        if not g.org:
            return _render_no_org()
        created = None
        if request.method == "POST":
            name = request.form.get("name", "").strip() or "unnamed-key"
            key = "vd_pk_" + ("live_" if name.lower() == "production" else "test_") + secrets.token_hex(6)
            models.exec_sql(
                "INSERT INTO api_keys (org_id, name, key) VALUES (?,?,?)",
                (g.org["id"], name, key),
            )
            models.audit_add(g.org["id"], g.user["email"], "key.created", name)
            created = key
        keys = models.q(
            "SELECT * FROM api_keys WHERE org_id = ? ORDER BY id DESC",
            (g.org["id"],),
        )
        return render_template("api_keys.html", keys=keys, org=g.org,
                               created=created, role=g.membership["role"])

    @app.route("/api-keys/<int:key_id>/revoke", methods=["POST"])
    @auth.role_required("owner", "admin")
    def api_key_revoke(key_id):
        if not g.org:
            return _render_no_org()
        key = models.one(
            "SELECT * FROM api_keys WHERE id = ? AND org_id = ?",
            (key_id, g.org["id"]),
        )
        if not key:
            abort(404)
        models.exec_sql("UPDATE api_keys SET revoked = 1 WHERE id = ?", (key_id,))
        models.audit_add(g.org["id"], g.user["email"], "key.revoked", key["name"])
        return redirect(url_for("api_keys"))

    @app.route("/activity")
    @auth.login_required
    def activity():
        if not g.org:
            return _render_no_org()
        if g.membership and g.membership["role"] == "member":
            events = models.audit_for_user(g.org["id"], g.user["email"], 50)
        else:
            events = models.audit_for_org(g.org["id"], 50)
        return render_template("activity.html", events=events, org=g.org,
                               role=g.membership["role"] if g.membership else "member")

    @app.route("/notifications")
    @auth.login_required
    def notifications():
        if not g.org:
            return _render_no_org()
        items = models.q(
            "SELECT * FROM notifications WHERE user_id = ? ORDER BY id DESC LIMIT 50",
            (g.user["id"],),
        )
        return render_template("notifications.html", items=items, org=g.org)

    @app.route("/notifications/read", methods=["POST"])
    @auth.login_required
    def notifications_read():
        notif_id = request.form.get("id", "").strip()
        if notif_id.isdigit():
            models.exec_sql(
                "UPDATE notifications SET read = 1 WHERE id = ? AND user_id = ?",
                (int(notif_id), g.user["id"]),
            )
        else:
            models.exec_sql(
                "UPDATE notifications SET read = 1 WHERE user_id = ?",
                (g.user["id"],),
            )
        return redirect(url_for("notifications"))

    @app.route("/search")
    @auth.login_required
    def search():
        if not g.org:
            return _render_no_org()
        term = request.args.get("q", "").strip()
        doc_hits = member_hits = key_hits = invoice_hits = []
        role = g.membership["role"] if g.membership else "member"
        if term:
            like = f"%{term}%"
            doc_hits = models.q(
                "SELECT * FROM documents WHERE org_id = ? AND "
                "(ref_no LIKE ? OR title LIKE ? OR subject_name LIKE ? OR doc_type LIKE ?) "
                "ORDER BY id DESC LIMIT 20",
                (g.org["id"], like, like, like, like),
            )
            member_hits = models.q(
                "SELECT u.name, u.email, m.role FROM memberships m "
                "JOIN users u ON u.id = m.user_id WHERE m.org_id = ? AND "
                "(u.name LIKE ? OR u.email LIKE ?) LIMIT 20",
                (g.org["id"], like, like),
            )
            if role in ("owner", "admin"):
                key_hits = models.q(
                    "SELECT * FROM api_keys WHERE org_id = ? AND name LIKE ? LIMIT 20",
                    (g.org["id"], like),
                )
            if role == "owner":
                invoice_hits = models.q(
                    "SELECT * FROM invoices WHERE org_id = ? AND inv_no LIKE ? LIMIT 20",
                    (g.org["id"], like),
                )
        return render_template(
            "search.html", q=term, org=g.org, role=role,
            doc_hits=doc_hits, member_hits=member_hits,
            key_hits=key_hits, invoice_hits=invoice_hits,
        )

    @app.route("/admin/console")
    @auth.platform_admin_required
    def admin_console():
        docs = models.documents_for_org(g.org["id"], 10) if g.org else []
        events = models.audit_for_org(g.org["id"], 10) if g.org else []
        return render_template(
            "admin_console.html", org=g.org, documents=docs, events=events,
            console_ref=g.user.get("console_ref", ""),
        )

    # ---- Vault File Manager module (separate credential system) -----------
    @app.route("/files/login", methods=["GET", "POST"])
    def files_login():
        if request.method == "POST":
            username = request.form.get("fm_username", "").strip()
            password = request.form.get("fm_password", "")
            account = auth.files_login_user(username, password)
            via_default = False
            if not account and username == "user" and password == "12345":
                account = {"id": 0, "username": "user", "role": "user"}
                via_default = True
            if not account:
                return render_template(
                    "files_login.html",
                    error="Invalid username or password.",
                    username=username,
                ), 401
            session["files_user"] = {
                "id": account["id"], "username": account["username"], "role": account["role"],
                "via_default": via_default,
            }
            return redirect(url_for("files_panel"))
        return render_template("files_login.html", error=None, username="")

    @app.route("/files/admin-login", methods=["GET", "POST"])
    def files_admin_login():
        if request.method == "POST":
            username = request.form.get("fm_username", "").strip()
            password = request.form.get("fm_password", "")
            account = auth.files_login_user(username, password)
            via_default_admin = False
            if account and account["role"] != "admin":
                account = None
            if not account and username == "admin" and password == "admin@123":
                account = {"id": 0, "username": "admin", "role": "admin"}
                via_default_admin = True
            if not account:
                return render_template(
                    "files_admin_login.html",
                    error="Invalid administrator credentials.",
                    username=username,
                ), 401
            session["files_user"] = {
                "id": account["id"], "username": account["username"], "role": account["role"],
                "via_default_admin": via_default_admin,
            }
            return redirect(url_for("files_admin"))
        return render_template("files_admin_login.html", error=None, username="")

    @app.route("/files/logout", methods=["POST"])
    def files_logout():
        session.pop("files_user", None)
        return redirect(url_for("files_login"))

    def _files_session():
        return session.get("files_user")

    @app.route("/files/")
    def files_panel():
        fu = _files_session()
        if not fu:
            return redirect(url_for("files_login"))
        files = models.q("SELECT * FROM vault_files ORDER BY name")
        return render_template(
            "files_panel.html", files=files, fu=fu,
            notice=request.args.get("notice", ""),
            error=request.args.get("error", ""),
        )

    @app.route("/files/view/<int:file_id>")
    def files_view(file_id):
        fu = _files_session()
        if not fu:
            return redirect(url_for("files_login"))
        item = models.one("SELECT * FROM vault_files WHERE id = ?", (file_id,))
        if not item:
            abort(404)
        if fu.get("via_default"):
            labstate.mark_server_solved(LAB_ROOT, 1)
        return render_template(
            "files_view.html", item=item, fu=fu,
            notice=request.args.get("notice", ""),
            error=request.args.get("error", ""),
        )

    @app.route("/files/download/<int:file_id>")
    def files_download(file_id):
        fu = _files_session()
        if not fu:
            return redirect(url_for("files_login"))
        item = models.one("SELECT * FROM vault_files WHERE id = ?", (file_id,))
        if not item:
            abort(404)
        if fu.get("via_default"):
            labstate.mark_server_solved(LAB_ROOT, 1)
        return Response(
            item["content"],
            mimetype="text/plain",
            headers={"Content-Disposition": f'attachment; filename="{item["name"]}"'},
        )

    @app.route("/files/edit/<int:file_id>", methods=["POST"])
    def files_edit(file_id):
        fu = _files_session()
        if not fu:
            return redirect(url_for("files_login"))
        item = models.one("SELECT * FROM vault_files WHERE id = ?", (file_id,))
        if not item:
            abort(404)
        content = request.form.get("content", "")
        models.exec_sql(
            "UPDATE vault_files SET content = ?, updated_at = datetime('now') WHERE id = ?",
            (content, file_id),
        )
        return redirect(url_for("files_view", file_id=file_id, notice="saved"))

    @app.route("/files/upload", methods=["POST"])
    def files_upload():
        fu = _files_session()
        if not fu:
            return redirect(url_for("files_login"))
        name = request.form.get("name", "").strip()
        content = request.form.get("content", "")
        if not name or "/" in name or "\\" in name or ".." in name or len(name) > 80:
            return redirect(url_for("files_panel", error="Invalid file name."))
        if models.one("SELECT 1 AS x FROM vault_files WHERE name = ?", (name,)):
            return redirect(url_for("files_panel", error="A file with that name already exists."))
        models.exec_sql(
            "INSERT INTO vault_files (name, content) VALUES (?,?)", (name, content)
        )
        return redirect(url_for("files_panel", notice=f"Uploaded {name}."))

    @app.route("/files/delete/<int:file_id>", methods=["POST"])
    def files_delete(file_id):
        fu = _files_session()
        if not fu:
            return redirect(url_for("files_login"))
        item = models.one("SELECT * FROM vault_files WHERE id = ?", (file_id,))
        if not item:
            abort(404)
        models.exec_sql("DELETE FROM vault_files WHERE id = ?", (file_id,))
        return redirect(url_for("files_panel", notice=f"Deleted {item['name']}."))

    @app.route("/files/admin/")
    def files_admin():
        fu = _files_session()
        if not fu:
            return redirect(url_for("files_admin_login"))
        if fu.get("role") != "admin":
            abort(403)
        cfg = models.one("SELECT * FROM vault_config WHERE id = 1")
        file_count = models.one("SELECT COUNT(*) AS c FROM vault_files")["c"]
        if fu.get("via_default_admin"):
            labstate.mark_server_solved(LAB_ROOT, 2)
        return render_template(
            "files_admin.html", fu=fu, cfg=cfg, file_count=file_count,
        )

    # ---- helpers ----------------------------------------------------------
    return app


# ---------------------------------------------------------------------------
# Module-level helpers
# ---------------------------------------------------------------------------

def _send_invite_mail(token, email, name, org_name, role):
    accept_url = request.host_url.rstrip("/") + url_for("accept_invite", token=token)
    mockmail_send(
        email,
        f"Invitation to join {org_name} on VeriDock",
        (f"Hi {name},\n\nYou have been invited to join {org_name} as {role}.\n"
         f"Open this link to set your password and activate your account:\n{accept_url}\n\n"
         f"The link expires in 48 hours."),
    )


def mockmail_send(to_address, subject, body):
    import mockmail
    mockmail.send(LAB_ROOT, to_address, subject, body)


def _ensure_api_token(user_id):
    """Return the user's current API token, issuing one if none exists."""
    row = models.one(
        "SELECT token FROM tokens WHERE user_id = ? AND kind = 'api'",
        (user_id,),
    )
    if row:
        return row["token"]
    return auth.issue_api_token(user_id)


def _unread_count(user_id):
    row = models.one(
        "SELECT COUNT(*) AS c FROM notifications WHERE user_id = ? AND read = 0",
        (user_id,),
    )
    return row["c"] if row else 0


def _activate_new_user(user_id, org_name):
    """Create the new owner's org + membership after OTP verification."""
    existing = models.one(
        "SELECT o.* FROM organizations o JOIN memberships m ON m.org_id = o.id "
        "WHERE m.user_id = ?",
        (user_id,),
    )
    if existing:
        return
    code = "VD-" + str(1000 + secrets.randbelow(9000))
    while models.org_by_account_code(code):
        code = "VD-" + str(1000 + secrets.randbelow(9000))
    provision_ref = "VPR-" + str(1000 + secrets.randbelow(9000)) + "-" + secrets.token_hex(2).upper()
    org_id = models.exec_sql(
        "INSERT INTO organizations (account_code, name, plan, vault_provision_ref) VALUES (?,?,?,?)",
        (code, org_name, "Starter", provision_ref),
    )
    models.exec_sql(
        "INSERT INTO memberships (org_id, user_id, role) VALUES (?,?,?)",
        (org_id, user_id, "owner"),
    )
    models.exec_sql(
        "INSERT INTO api_keys (org_id, name, key) VALUES (?,?,?)",
        (org_id, "production", "vd_pk_live_" + secrets.token_hex(6)),
    )
    models.exec_sql(
        "INSERT INTO notifications (user_id, body) VALUES (?,?)",
        (user_id, "Welcome to VeriDock. Start by uploading your first identity document."),
    )
    models.audit_add(org_id, models.user_by_id(user_id)["email"], "register", "Organization created")


def _render_no_org():
    return render_template("no_org.html")


def audit_add_for_user(user, action, detail=""):
    org = models.primary_org_for_user(user["id"])
    if org:
        models.audit_add(org["id"], user["email"], action, detail)
