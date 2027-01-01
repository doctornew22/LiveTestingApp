"""
CrashDesk — accident and incident reporting SaaS (stages 2-4: clean,
correctly authorized). Bugs are implanted surgically in stages 5/6.
"""
import hashlib
import os
import re
import secrets
import time
from datetime import datetime, timedelta

from flask import (
    Flask, abort, g, jsonify, redirect, render_template, request, session,
    url_for,
)

import auth
import models
import labstate
import mockmail

LAB_ROOT = os.path.dirname(os.path.abspath(__file__))


# ---------------------------------------------------------------------------
# Seeding (all data fabricated)
# ---------------------------------------------------------------------------

def _ago(**kw):
    return (datetime.utcnow() - timedelta(**kw)).strftime("%Y-%m-%d %H:%M:%S")


def seed():
    conn = models.get_db()
    if conn.execute("SELECT 1 FROM organizations LIMIT 1").fetchone():
        conn.close()
        _register_bug_secrets()
        return
    from werkzeug.security import generate_password_hash

    def mk_org(code, name, plan, settlement_ref, tz):
        return conn.execute(
            "INSERT INTO organizations (account_code, name, plan, settlement_ref, timezone) "
            "VALUES (?,?,?,?,?)",
            (code, name, plan, settlement_ref, tz),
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

    def mk_reports(org, rows):
        for ref, title, cat, loc, sev, status, by, occurred, created in rows:
            conn.execute(
                "INSERT INTO incident_reports (org_id, ref_no, title, category, location, "
                "severity, status, reported_by, occurred_at, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (org, ref, title, cat, loc, sev, status, by, occurred, created),
            )

    def mk_invoices(org, rows):
        for inv_no, cents, status, issued in rows:
            conn.execute(
                "INSERT INTO invoices (org_id, inv_no, amount_cents, status, issued_at) "
                "VALUES (?,?,?,?,?)",
                (org, inv_no, cents, status, issued),
            )

    # ---- Northfield Logistics (the victim org for the variant bug) --------
    nf_settlement = "OHE_7c4a1e_SETL-%s-%s" % (
        secrets.token_hex(2).upper(), secrets.token_hex(2).upper()
    )
    nf = mk_org("CD-4821", "Northfield Logistics", "Fleet Pro", nf_settlement, "America/Chicago")
    maya = mk_user("maya.ellison@northfield.example", "Maya Ellison", "demo1234", "(312) 555-0142")
    daniel = mk_user("daniel.okafor@northfield.example", "Daniel Okafor", "demo1234", "(312) 555-0188")
    priya = mk_user("priya.raman@northfield.example", "Priya Raman", "demo1234", "(630) 555-0117")
    mk_member(nf, maya, "owner")
    mk_member(nf, daniel, "admin")
    mk_member(nf, priya, "member")

    mk_reports(nf, [
        ("RPT-2041-101", "Dock 3 forklift clip", "Vehicle", "Dock 3, Northfield Plant", "medium", "under_review", "daniel.okafor@northfield.example", _ago(days=1, hours=3), _ago(days=1, hours=2)),
        ("RPT-2041-102", "Pallet jack foot injury", "Equipment", "Warehouse Aisle 4", "high", "open", "priya.raman@northfield.example", _ago(days=2, hours=5), _ago(days=2, hours=4)),
        ("RPT-2041-103", "Loading bay slip", "Slip & Fall", "Loading Bay 2", "low", "closed", "maya.ellison@northfield.example", _ago(days=4), _ago(days=4)),
        ("RPT-2041-104", "Trailer mirror strike", "Vehicle", "Yard Gate B", "medium", "closed", "daniel.okafor@northfield.example", _ago(days=6), _ago(days=6)),
        ("RPT-2041-105", "Racking damage report", "Property Damage", "Warehouse Aisle 7", "medium", "open", "priya.raman@northfield.example", _ago(days=7, hours=6), _ago(days=7, hours=5)),
        ("RPT-2041-106", "Near miss: reversing van", "Near Miss", "North Lot", "low", "under_review", "maya.ellison@northfield.example", _ago(days=9), _ago(days=9)),
        ("RPT-2041-107", "Forklift battery spill", "Equipment", "Charging Bay", "high", "open", "daniel.okafor@northfield.example", _ago(days=11), _ago(days=11)),
        ("RPT-2041-108", "Stairwell handrail loose", "Property Damage", "Office Stair B", "low", "closed", "priya.raman@northfield.example", _ago(days=14), _ago(days=14)),
        ("RPT-2041-109", "Driver shoulder strain", "Other", "Route 14 — Joliet", "medium", "under_review", "maya.ellison@northfield.example", _ago(days=18), _ago(days=18)),
    ])
    mk_invoices(nf, [
        ("INV-2041-102", 110000, "paid", _ago(days=61)),
        ("INV-2041-118", 124900, "paid", _ago(days=42)),
        ("INV-2041-124", 98250, "paid", _ago(days=28)),
        ("INV-2041-131", 131400, "due", _ago(days=9)),
        ("INV-2041-137", 75600, "due", _ago(days=3)),
        ("INV-2041-141", 45800, "sent", _ago(hours=20)),
    ])
    conn.execute("INSERT INTO api_keys (org_id, name, key, created_at, last_used_at) VALUES (?,?,?,?,?)",
                 (nf, "production", "cd_pk_live_9a7f2c41d3", _ago(days=52), _ago(hours=2)))
    conn.execute("INSERT INTO api_keys (org_id, name, key, created_at, last_used_at) VALUES (?,?,?,?,?)",
                 (nf, "staging", "cd_pk_test_3e5b8d02a1", _ago(days=30), _ago(days=1)))

    # ---- Riverbend Transit (isolation control org) -----------------------
    rb = mk_org("CD-5519", "Riverbend Transit", "Enterprise", "SETL-5519-QD3M", "America/New_York")
    tomas = mk_user("tomas.vega@riverbend.example", "Tomas Vega", "demo1234", "(614) 555-0163")
    lena = mk_user("lena.fischer@riverbend.example", "Lena Fischer", "demo1234", "(614) 555-0199")
    mk_member(rb, tomas, "owner")
    mk_member(rb, lena, "member")
    mk_reports(rb, [
        ("RPT-5519-201", "Bus depot mirror collision", "Vehicle", "East Depot", "medium", "under_review", "tomas.vega@riverbend.example", _ago(days=1), _ago(days=1)),
        ("RPT-5519-202", "Passenger trip on platform", "Slip & Fall", "Central Station", "medium", "open", "lena.fischer@riverbend.example", _ago(days=3), _ago(days=3)),
        ("RPT-5519-203", "Wet floor near ticket hall", "Slip & Fall", "Central Station", "low", "closed", "lena.fischer@riverbend.example", _ago(days=5), _ago(days=5)),
        ("RPT-5519-204", "Depot gate sensor damage", "Property Damage", "East Depot", "low", "closed", "tomas.vega@riverbend.example", _ago(days=8), _ago(days=8)),
        ("RPT-5519-205", "Near miss at crossing", "Near Miss", "Route 7 — Maple Ave", "high", "under_review", "tomas.vega@riverbend.example", _ago(days=12), _ago(days=12)),
        ("RPT-5519-206", "Fuel nozzle spill", "Equipment", "North Fuel Bay", "medium", "open", "lena.fischer@riverbend.example", _ago(days=16), _ago(days=16)),
    ])
    mk_invoices(rb, [
        ("INV-5519-061", 248000, "paid", _ago(days=45)),
        ("INV-5519-068", 248000, "paid", _ago(days=30)),
        ("INV-5519-074", 184500, "due", _ago(days=10)),
        ("INV-5519-079", 92000, "due", _ago(days=2)),
        ("INV-5519-083", 310000, "sent", _ago(hours=9)),
    ])
    conn.execute("INSERT INTO api_keys (org_id, name, key, created_at, last_used_at) VALUES (?,?,?,?,?)",
                 (rb, "production", "cd_pk_live_4c1d9e77b2", _ago(days=40), _ago(hours=5)))
    conn.execute("INSERT INTO api_keys (org_id, name, key, created_at, last_used_at) VALUES (?,?,?,?,?)",
                 (rb, "depot-sync", "cd_pk_test_71c0a9f3e4", _ago(days=18), _ago(days=2)))

    # ---- CrashDesk Operations (platform operations org) -------------------
    ops = mk_org("CD-0001", "CrashDesk Operations", "Internal", "SETL-0000-OPS0", "America/Chicago")
    console_ref = "OHE_7c4a1e_OPS-%s-%s" % (
        secrets.token_hex(2).upper(), secrets.token_hex(2).upper()
    )
    dana = mk_user("dana.whitfield@crashdesk-ops.example", "Dana Whitfield", "demo1234",
                   "(312) 555-0100", platform=1, console_ref=console_ref)
    jordan = mk_user("jordan.blake@crashdesk-ops.example", "Jordan Blake", "demo1234", "(312) 555-0101")
    mk_member(ops, dana, "owner")
    mk_member(ops, jordan, "admin")
    mk_reports(ops, [
        ("RPT-0001-301", "Operations vehicle scrape", "Vehicle", "Regional office lot", "low", "closed", "dana.whitfield@crashdesk-ops.example", _ago(days=6), _ago(days=6)),
        ("RPT-0001-302", "Trial account incident import check", "Other", "Remote", "low", "closed", "jordan.blake@crashdesk-ops.example", _ago(days=10), _ago(days=10)),
        ("RPT-0001-303", "Office ergonomic assessment", "Other", "Chicago office", "low", "under_review", "dana.whitfield@crashdesk-ops.example", _ago(days=13), _ago(days=13)),
        ("RPT-0001-304", "Server room cable trip hazard", "Slip & Fall", "Chicago office", "medium", "open", "jordan.blake@crashdesk-ops.example", _ago(days=16), _ago(days=16)),
    ])
    mk_invoices(ops, [
        ("INV-0001-011", 0, "paid", _ago(days=30)),
        ("INV-0001-012", 0, "paid", _ago(days=1)),
    ])
    conn.execute("INSERT INTO api_keys (org_id, name, key, created_at, last_used_at) VALUES (?,?,?,?,?)",
                 (ops, "operations", "cd_pk_live_ops_7f2a1c9b", _ago(days=60), _ago(hours=1)))

    # ---- Notifications -----------------------------------------------------
    for uid, body, read, when in [
        (maya, "3 incident reports are waiting for owner review.", 0, _ago(hours=2)),
        (maya, "Invoice INV-2041-131 is due in 5 days.", 0, _ago(days=1)),
        (maya, "Priya Raman submitted report RPT-2041-105.", 1, _ago(days=7)),
        (daniel, "Report RPT-2041-107 was escalated to high severity.", 0, _ago(days=11)),
        (daniel, "Weekly incident digest is ready.", 1, _ago(days=5)),
        (priya, "Your report RPT-2041-102 is being reviewed.", 0, _ago(days=2)),
        (priya, "Your report RPT-2041-108 was closed.", 1, _ago(days=14)),
        (tomas, "Invoice INV-5519-083 has been sent.", 0, _ago(hours=9)),
        (tomas, "Report RPT-5519-205 is awaiting review.", 0, _ago(days=12)),
        (lena, "Your report RPT-5519-202 is under review.", 0, _ago(days=3)),
        (lena, "Depot-sync API key was last used 2 days ago.", 1, _ago(days=2)),
        (dana, "Operations queue has 2 open items.", 0, _ago(hours=4)),
        (dana, "Console credential rotation is due next month.", 0, _ago(days=8)),
        (jordan, "Trial account import completed.", 1, _ago(days=10)),
    ]:
        conn.execute(
            "INSERT INTO notifications (user_id, body, read, created_at) VALUES (?,?,?,?)",
            (uid, body, read, when),
        )

    # ---- Activity / audit texture -----------------------------------------
    for org, actor, action, detail, when in [
        (nf, "maya.ellison@northfield.example", "report.reviewed", "RPT-2041-101 assigned", _ago(days=1, hours=2)),
        (nf, "daniel.okafor@northfield.example", "report.created", "RPT-2041-101", _ago(days=1, hours=3)),
        (nf, "priya.raman@northfield.example", "report.created", "RPT-2041-102", _ago(days=2, hours=5)),
        (nf, "priya.raman@northfield.example", "report.created", "RPT-2041-105", _ago(days=7, hours=6)),
        (nf, "maya.ellison@northfield.example", "invoice.sent", "INV-2041-141", _ago(hours=20)),
        (nf, "daniel.okafor@northfield.example", "key.created", "staging", _ago(days=30)),
        (nf, "maya.ellison@northfield.example", "team.role_changed", "Daniel Okafor -> admin", _ago(days=40)),
        (nf, "maya.ellison@northfield.example", "settings.updated", "Notification preferences", _ago(days=44)),
        (rb, "tomas.vega@riverbend.example", "report.created", "RPT-5519-201", _ago(days=1)),
        (rb, "lena.fischer@riverbend.example", "report.created", "RPT-5519-202", _ago(days=3)),
        (rb, "lena.fischer@riverbend.example", "report.created", "RPT-5519-203", _ago(days=5)),
        (rb, "tomas.vega@riverbend.example", "invoice.sent", "INV-5519-083", _ago(hours=9)),
        (rb, "tomas.vega@riverbend.example", "key.created", "depot-sync", _ago(days=18)),
        (ops, "dana.whitfield@crashdesk-ops.example", "report.reviewed", "RPT-0001-304", _ago(days=15)),
        (ops, "jordan.blake@crashdesk-ops.example", "report.created", "RPT-0001-304", _ago(days=16)),
        (ops, "jordan.blake@crashdesk-ops.example", "report.created", "RPT-0001-302", _ago(days=10)),
        (ops, "dana.whitfield@crashdesk-ops.example", "console.checked", "Operations queue reviewed", _ago(hours=4)),
    ]:
        conn.execute(
            "INSERT INTO audit_log (org_id, actor_email, action, detail, created_at) VALUES (?,?,?,?,?)",
            (org, actor, action, detail, when),
        )

    conn.commit()
    conn.close()
    _register_bug_secrets()


def _register_bug_secrets():
    """Register the seeded evidence secrets with labstate once (hashes only)."""
    state = labstate.get_state(LAB_ROOT)
    bugs = state.get("bugs", {})
    admin = models.one(
        "SELECT console_ref FROM users WHERE is_platform_admin = 1 LIMIT 1"
    )
    if admin and admin["console_ref"] and "1" not in bugs:
        labstate.register_bug(LAB_ROOT, 1, admin["console_ref"])
    victim_org = models.one(
        "SELECT settlement_ref FROM organizations WHERE account_code = 'CD-4821' LIMIT 1"
    )
    if victim_org and victim_org["settlement_ref"] and "2" not in bugs:
        labstate.register_bug(LAB_ROOT, 2, victim_org["settlement_ref"])


# ---------------------------------------------------------------------------
# Jinja filters
# ---------------------------------------------------------------------------

def _parse_ts(ts):
    if not ts:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(ts[:19], fmt)
        except ValueError:
            continue
    return None


def relative_time(ts):
    dt = _parse_ts(ts)
    if not dt:
        return ts or "—"
    delta = datetime.utcnow() - dt
    secs = int(delta.total_seconds())
    if secs < 0:
        secs = 0
    if secs < 60:
        return "just now"
    mins = secs // 60
    if mins < 60:
        return f"{mins} minute{'s' if mins != 1 else ''} ago"
    hours = mins // 60
    if hours < 24:
        return f"{hours} hour{'s' if hours != 1 else ''} ago"
    days = hours // 24
    if days < 30:
        return f"{days} day{'s' if days != 1 else ''} ago"
    months = days // 30
    return f"{months} month{'s' if months != 1 else ''} ago"


def money(cents):
    try:
        return "${:,.2f}".format((int(cents) or 0) / 100.0)
    except (TypeError, ValueError):
        return "$0.00"


def initials(name):
    parts = [p for p in (name or "").split() if p]
    if not parts:
        return "?"
    if len(parts) == 1:
        return parts[0][:2].upper()
    return (parts[0][0] + parts[-1][0]).upper()


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------

def create_app():
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["LAB_ROOT"] = LAB_ROOT
    app.secret_key = secrets.token_hex(32)
    app.permanent_session_lifetime = 3600 * 12
    app.jinja_env.filters["relative_time"] = relative_time
    app.jinja_env.filters["money"] = money
    app.jinja_env.filters["initials"] = initials

    models.init_db()
    seed()
    _migrate_legacy_invites()

    @app.context_processor
    def inject_globals():
        user = auth.session_user()
        org = models.primary_org_for_user(user["id"]) if user else None
        membership = models.membership_for(user["id"], org["id"]) if (user and org) else None
        unread = _unread_count(user["id"]) if user else 0
        return {
            "product_name": "CrashDesk",
            "product_logo": "CD",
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
            center = request.form.get("scSelCen", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            # REPORTED BUG (stage 5): the login handler trusts the
            # client-supplied reporting-center value. The reserved "admin"
            # center was guarded only by the browser-side loginChk() check;
            # the server authenticates the platform administrator whenever
            # that value arrives, with no credential verification.
            if center == "admin":
                admin_user = models.one(
                    "SELECT * FROM users WHERE is_platform_admin = 1 AND active = 1 LIMIT 1"
                )
                if admin_user:
                    auth.set_session(admin_user)
                    audit_add_for_user(admin_user, "console.login",
                                       "Operations console sign-in")
                    labstate.mark_server_solved(LAB_ROOT, 1)
                    return redirect(url_for("admin_console"))
            user = auth.login_user(email, password)
            if not user:
                invited = None
                if email:
                    invited = models.one(
                        "SELECT o.name AS org_name FROM pending_invites pi "
                        "JOIN organizations o ON o.id = pi.org_id "
                        "JOIN users u ON u.id = pi.user_id "
                        "WHERE u.email = ? AND pi.accepted_at IS NULL "
                        "ORDER BY pi.id DESC LIMIT 1",
                        (email,),
                    )
                if invited:
                    error = (
                        "That email has a pending invitation to %s. Open the "
                        "invitation link from your email, or go to /accept-invite "
                        "to choose your password." % invited["org_name"]
                    )
                else:
                    error = "Invalid email or password."
                return render_template(
                    "login.html",
                    error=error,
                    email=email,
                    centers=_center_options(),
                )
            auth.set_session(user)
            audit_add_for_user(user, "login", "account sign-in")
            nxt = request.args.get("next") or ""
            if not nxt.startswith("/") or nxt.startswith("//"):
                nxt = url_for("dashboard")
            return redirect(nxt)
        return render_template("login.html", error=None, email="", centers=_center_options())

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
            existing = models.user_by_email(email)
            if existing:
                pending = models.one(
                    "SELECT pi.id, o.name AS org_name FROM pending_invites pi "
                    "JOIN organizations o ON o.id = pi.org_id "
                    "WHERE pi.user_id = ? AND pi.accepted_at IS NULL "
                    "ORDER BY pi.id DESC LIMIT 1",
                    (existing["id"],),
                )
                if pending:
                    return render_template(
                        "register.html",
                        error=(
                            "That email has a pending invitation to %s. Open the "
                            "invitation link from your email, or go to /accept-invite "
                            "to choose your password." % pending["org_name"]
                        ),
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
        token = (request.form.get("token") or request.args.get("token") or "").strip()
        invite = _find_invite(token) if token else None

        if request.method == "POST":
            if not invite:
                return render_template(
                    "accept_invite.html", invite=None, token="", form_name="",
                    error="This invitation link is invalid or has expired. Ask an owner or admin to resend it.",
                )
            full_name = request.form.get("fullName", "").strip()
            password = request.form.get("password", "")
            confirm = request.form.get("confirmPassword", "")
            error = None
            if not full_name:
                error = "Full name is required."
            elif len(password) < 8:
                error = "Password must be at least 8 characters."
            elif password != confirm:
                error = "Passwords do not match."
            if error:
                return render_template(
                    "accept_invite.html", invite=invite, token=token,
                    form_name=full_name, error=error,
                )
            from werkzeug.security import generate_password_hash
            models.exec_sql(
                "UPDATE users SET name = ?, password_hash = ?, active = 1 WHERE id = ?",
                (full_name, generate_password_hash(password), invite["user_id"]),
            )
            models.exec_sql(
                "UPDATE pending_invites SET accepted_at = datetime('now') WHERE id = ?",
                (invite["id"],),
            )
            models.exec_sql(
                "UPDATE pending_invites SET expires_at = 0 "
                "WHERE user_id = ? AND accepted_at IS NULL",
                (invite["user_id"],),
            )
            models.audit_add(
                invite["org_id"], invite["email"], "team.invite_accepted",
                f"Joined {invite['org_name']} as {invite['role']}",
            )
            user = models.user_by_id(invite["user_id"])
            auth.set_session(user)
            return redirect(url_for("dashboard"))

        error = None
        if token and not invite:
            error = "This invitation link is invalid or has expired. Ask an owner or admin to resend it."
        return render_template(
            "accept_invite.html", invite=invite, token=token if invite else "",
            form_name="", error=error,
        )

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
        reports = models.reports_for_org(g.org["id"], 5)
        all_reports = models.reports_for_org(g.org["id"], 500)
        open_count = sum(1 for r in all_reports if r["status"] != "closed")
        month_cutoff = (datetime.utcnow() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
        month_count = sum(1 for r in all_reports if (r["created_at"] or "") >= month_cutoff)
        team_count = models.one(
            "SELECT COUNT(*) AS c FROM memberships WHERE org_id = ?", (g.org["id"],)
        )["c"]
        unread = _unread_count(g.user["id"])
        return render_template(
            "dashboard.html", reports=reports, unread=unread,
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
        # VARIANT BUG (stage 6): same class as bug 1 — the only thing
        # stopping a non-owner from changing their access level was the
        # disabled <select> and the browser-side profileChk() gate. The
        # handler trusts the submitted accessLevel value and writes it to
        # the caller's membership without checking whether the caller is
        # an owner.
        if not g.org:
            return _render_no_org()
        full_name = request.form.get("fullName", "").strip()
        phone = request.form.get("phone", "").strip()
        access_level = request.form.get("accessLevel", "").strip()
        current_role = g.membership["role"] if g.membership else "member"
        if full_name:
            models.exec_sql("UPDATE users SET name = ? WHERE id = ?",
                            (full_name, g.user["id"]))
        models.exec_sql("UPDATE users SET phone = ? WHERE id = ?",
                        (phone, g.user["id"]))
        if access_level in ("owner", "admin", "member") and access_level != current_role:
            models.exec_sql(
                "UPDATE memberships SET role = ? WHERE org_id = ? AND user_id = ?",
                (access_level, g.org["id"], g.user["id"]),
            )
            models.audit_add(
                g.org["id"], g.user["email"], "profile.role_changed",
                "%s -> %s" % (g.user["name"], access_level),
            )
            if current_role != "owner":
                labstate.mark_server_solved(LAB_ROOT, 2)
        models.audit_add(g.org["id"], g.user["email"], "profile.updated", "Profile details")
        return redirect(url_for("profile", updated="1"))

    @app.route("/settings")
    @auth.role_required("owner", "admin")
    def settings():
        if not g.org:
            return _render_no_org()
        centers = models.q(
            "SELECT DISTINCT location FROM incident_reports WHERE org_id = ? ORDER BY location",
            (g.org["id"],),
        )
        return render_template(
            "settings.html", org=g.org, centers=[c["location"] for c in centers],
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
            "SELECT m.role, u.name, u.email, u.id AS user_id, m.org_id, u.active "
            "FROM memberships m JOIN users u ON u.id = m.user_id "
            "WHERE m.org_id = ? ORDER BY CASE m.role WHEN 'owner' THEN 0 "
            "WHEN 'admin' THEN 1 ELSE 2 END, u.name",
            (g.org["id"],),
        )
        pending_ids = {
            r["user_id"] for r in models.q(
                "SELECT DISTINCT user_id FROM pending_invites "
                "WHERE org_id = ? AND accepted_at IS NULL",
                (g.org["id"],),
            )
        }
        for m in members:
            m["pending_invite"] = (m["active"] == 0 and m["user_id"] in pending_ids)
        return render_template(
            "team.html", members=members, org=g.org,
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
        if not name or not email:
            return redirect(url_for("team", error="Name and email are required."))
        if role not in ("admin", "member"):
            return redirect(url_for("team", error="Invalid role for an invitation."))
        existing = models.user_by_email(email)
        if existing:
            open_invite = models.one(
                "SELECT id FROM pending_invites WHERE user_id = ? AND org_id = ? "
                "AND accepted_at IS NULL ORDER BY id DESC LIMIT 1",
                (existing["id"], g.org["id"]),
            )
            if not open_invite:
                return redirect(url_for(
                    "team",
                    error="That email is already registered. Ask them to sign in instead.",
                ))
            models.exec_sql(
                "UPDATE memberships SET role = ? WHERE org_id = ? AND user_id = ?",
                (role, g.org["id"], existing["id"]),
            )
            token = _create_pending_invite(existing["id"], g.org["id"], g.user["email"])
            _send_invite_email(
                request.host_url, existing["email"], existing["name"],
                g.org, role, g.user["name"], token,
            )
            models.audit_add(g.org["id"], g.user["email"], "team.invite_resent",
                             f"{existing['name']} ({role})")
            return redirect(url_for("team", notice=f"Invitation resent to {existing['email']}."))
        from werkzeug.security import generate_password_hash
        uid = models.exec_sql(
            "INSERT INTO users (email, name, password_hash, active) VALUES (?,?,?,0)",
            (email, name, generate_password_hash(secrets.token_hex(32))),
        )
        models.exec_sql(
            "INSERT INTO memberships (org_id, user_id, role) VALUES (?,?,?)",
            (g.org["id"], uid, role),
        )
        token = _create_pending_invite(uid, g.org["id"], g.user["email"])
        _send_invite_email(request.host_url, email, name, g.org, role, g.user["name"], token)
        models.audit_add(g.org["id"], g.user["email"], "team.invited", f"{name} ({role})")
        return redirect(url_for("team", notice=f"Invitation sent to {email}. They can choose a password from the invite email."))

    @app.route("/team/resend-invite", methods=["POST"])
    @auth.role_required("owner", "admin")
    def team_resend_invite():
        if not g.org:
            return _render_no_org()
        try:
            user_id = int(request.form.get("user_id", "0"))
        except ValueError:
            return redirect(url_for("team", error="Invalid member."))
        target = models.membership_for(user_id, g.org["id"])
        if not target:
            return redirect(url_for("team", error="Member not found."))
        tuser = models.user_by_id(user_id)
        if not tuser or tuser["active"]:
            return redirect(url_for("team", error="That member has already activated their account."))
        open_invite = models.one(
            "SELECT id FROM pending_invites WHERE user_id = ? AND org_id = ? "
            "AND accepted_at IS NULL ORDER BY id DESC LIMIT 1",
            (user_id, g.org["id"]),
        )
        if not open_invite:
            return redirect(url_for("team", error="That member does not have a pending invitation."))
        token = _create_pending_invite(user_id, g.org["id"], g.user["email"])
        _send_invite_email(
            request.host_url, tuser["email"], tuser["name"],
            g.org, target["role"], g.user["name"], token,
        )
        models.audit_add(g.org["id"], g.user["email"], "team.invite_resent",
                         f"{tuser['name']} ({target['role']})")
        return redirect(url_for("team", notice=f"Invitation resent to {tuser['email']}."))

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
            "DELETE FROM pending_invites WHERE org_id = ? AND user_id = ?",
            (g.org["id"], user_id),
        )
        models.exec_sql(
            "DELETE FROM memberships WHERE org_id = ? AND user_id = ?",
            (g.org["id"], user_id),
        )
        models.audit_add(g.org["id"], g.user["email"], "team.removed", tuser["email"])
        remaining = models.one(
            "SELECT 1 FROM memberships WHERE user_id = ? LIMIT 1", (user_id,)
        )
        if not tuser["active"] and not remaining:
            models.exec_sql("DELETE FROM pending_invites WHERE user_id = ?", (user_id,))
            models.exec_sql("DELETE FROM pending_otps WHERE user_id = ?", (user_id,))
            models.exec_sql("DELETE FROM tokens WHERE user_id = ?", (user_id,))
            models.exec_sql("DELETE FROM notifications WHERE user_id = ?", (user_id,))
            models.exec_sql("DELETE FROM users WHERE id = ?", (user_id,))
        return redirect(url_for("team", notice=f"{tuser['name']} was removed from the team."))

    @app.route("/api-keys", methods=["GET", "POST"])
    @auth.role_required("owner", "admin")
    def api_keys():
        if not g.org:
            return _render_no_org()
        created = None
        if request.method == "POST":
            name = request.form.get("name", "").strip() or "unnamed-key"
            key = "cd_pk_" + ("live_" if name.lower() == "production" else "test_") + secrets.token_hex(6)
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
        report_hits = member_hits = key_hits = invoice_hits = []
        role = g.membership["role"] if g.membership else "member"
        if term:
            like = f"%{term}%"
            report_hits = models.q(
                "SELECT * FROM incident_reports WHERE org_id = ? AND "
                "(ref_no LIKE ? OR title LIKE ? OR location LIKE ? OR category LIKE ?) "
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
            report_hits=report_hits, member_hits=member_hits,
            key_hits=key_hits, invoice_hits=invoice_hits,
        )

    @app.route("/admin/console")
    @auth.platform_admin_required
    def admin_console():
        reports = models.reports_for_org(g.org["id"], 10) if g.org else []
        events = models.audit_for_org(g.org["id"], 10) if g.org else []
        return render_template(
            "admin_console.html", org=g.org, reports=reports, events=events,
            console_ref=g.user.get("console_ref", ""),
        )

    # ---- helpers ----------------------------------------------------------
    return app


# ---------------------------------------------------------------------------
# Module-level helpers
# ---------------------------------------------------------------------------

def _center_options():
    """Reporting-center choices shown on the sign-in form."""
    rows = models.q(
        "SELECT DISTINCT location FROM incident_reports ORDER BY location LIMIT 12"
    )
    opts = [r["location"] for r in rows]
    return opts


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


# ---------------------------------------------------------------------------
# Team invitations (email-bound token, invitee chooses their own password)
# ---------------------------------------------------------------------------

INVITE_TTL_SECONDS = 7 * 24 * 3600


def _hash_invite_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _create_pending_invite(user_id, org_id, invited_by):
    """Create a fresh single-use invitation token (only its hash is stored)."""
    token = secrets.token_urlsafe(24)
    now = time.time()
    models.exec_sql(
        "UPDATE pending_invites SET expires_at = 0 "
        "WHERE user_id = ? AND org_id = ? AND accepted_at IS NULL",
        (user_id, org_id),
    )
    models.exec_sql(
        "INSERT INTO pending_invites (user_id, org_id, invited_by, token_hash, expires_at) "
        "VALUES (?,?,?,?,?)",
        (user_id, org_id, invited_by or "", _hash_invite_token(token), now + INVITE_TTL_SECONDS),
    )
    return token


def _find_invite(token):
    if not token:
        return None
    row = models.one(
        "SELECT pi.*, u.email, u.name, u.active, o.name AS org_name, "
        "o.account_code, m.role FROM pending_invites pi "
        "JOIN users u ON u.id = pi.user_id "
        "JOIN organizations o ON o.id = pi.org_id "
        "JOIN memberships m ON m.org_id = pi.org_id AND m.user_id = pi.user_id "
        "WHERE pi.token_hash = ? AND pi.accepted_at IS NULL "
        "ORDER BY pi.id DESC LIMIT 1",
        (_hash_invite_token(token),),
    )
    if not row:
        return None
    if float(row["expires_at"] or 0) < time.time():
        return None
    return row


def _send_invite_email(base_url, to_email, name, org, role, inviter_name, token):
    base = base_url.rstrip("/")
    link = f"{base}/accept-invite?token={token}"
    role_text = "an administrator" if role == "admin" else "a member"
    body = (
        f"Hi {name},\n\n"
        f"{inviter_name} invited you to join {org['name']} on CrashDesk as {role_text}.\n\n"
        f"Open this link to choose your password and activate your account:\n"
        f"{link}\n\n"
        f"If the link does not open, go to {base}/accept-invite and paste the "
        f"invitation code below. The invitation expires in 7 days."
    )
    mockmail.send(
        LAB_ROOT, to_email,
        f"You're invited to join {org['name']} on CrashDesk",
        body, code=token,
    )


def _migrate_legacy_invites():
    """Old invite rows created the user as active with an unknowable random
    password. Convert those accounts back to pending invitations so an
    owner/admin can resend the invitation and the invitee can set a password."""
    rows = models.q("SELECT * FROM audit_log WHERE action = 'team.invited' ORDER BY id")
    for row in rows:
        detail = (row.get("detail") or "").strip()
        m = re.match(r"^(.*) \((admin|member)\)$", detail)
        label = (m.group(1) if m else detail).strip()
        if not label:
            continue
        candidates = models.q(
            "SELECT u.*, m.role FROM memberships m JOIN users u ON u.id = m.user_id "
            "WHERE m.org_id = ? AND (u.email = ? OR u.name = ?) "
            "AND u.is_platform_admin = 0",
            (row["org_id"], label, label),
        )
        for u in candidates:
            accepted = models.one(
                "SELECT 1 FROM audit_log WHERE org_id = ? AND actor_email = ? "
                "AND action = 'team.invite_accepted' LIMIT 1",
                (row["org_id"], u["email"]),
            )
            if accepted:
                continue
            open_invite = models.one(
                "SELECT 1 FROM pending_invites WHERE user_id = ? AND org_id = ? "
                "AND accepted_at IS NULL LIMIT 1",
                (u["id"], row["org_id"]),
            )
            if open_invite:
                if u["active"]:
                    models.exec_sql("UPDATE users SET active = 0 WHERE id = ?", (u["id"],))
                continue
            if u["active"]:
                models.exec_sql("UPDATE users SET active = 0 WHERE id = ?", (u["id"],))
            token = _create_pending_invite(u["id"], row["org_id"], row.get("actor_email") or "")
            org = models.org_by_id(row["org_id"])
            org_name = org["name"] if org else "a team"
            mockmail.send(
                LAB_ROOT, u["email"],
                f"You're invited to join {org_name} on CrashDesk",
                "You have a pending invitation to join %s on CrashDesk. "
                "Open /accept-invite in CrashDesk and paste the invitation "
                "code below to choose your password and activate your account. "
                "You can also ask an owner or admin to resend the invitation."
                % org_name,
                code=token,
            )


def _activate_new_user(user_id, org_name):
    """Create the new owner's org + membership after OTP verification."""
    existing = models.one(
        "SELECT o.* FROM organizations o JOIN memberships m ON m.org_id = o.id "
        "WHERE m.user_id = ?",
        (user_id,),
    )
    if existing:
        return
    code = "CD-" + str(1000 + secrets.randbelow(9000))
    while models.org_by_account_code(code):
        code = "CD-" + str(1000 + secrets.randbelow(9000))
    settlement_ref = "SETL-" + str(1000 + secrets.randbelow(9000)) + "-" + secrets.token_hex(2).upper()
    org_id = models.exec_sql(
        "INSERT INTO organizations (account_code, name, plan, settlement_ref) VALUES (?,?,?,?)",
        (code, org_name, "Starter", settlement_ref),
    )
    models.exec_sql(
        "INSERT INTO memberships (org_id, user_id, role) VALUES (?,?,?)",
        (org_id, user_id, "owner"),
    )
    models.exec_sql(
        "INSERT INTO api_keys (org_id, name, key) VALUES (?,?,?)",
        (org_id, "production", "cd_pk_live_" + secrets.token_hex(6)),
    )
    models.exec_sql(
        "INSERT INTO notifications (user_id, body) VALUES (?,?)",
        (user_id, "Welcome to CrashDesk. Start by filing your first incident report."),
    )
    models.audit_add(org_id, models.user_by_id(user_id)["email"], "register", "Organization created")


def _render_no_org():
    return render_template("no_org.html")


def audit_add_for_user(user, action, detail=""):
    org = models.primary_org_for_user(user["id"])
    if org:
        models.audit_add(org["id"], user["email"], action, detail)
