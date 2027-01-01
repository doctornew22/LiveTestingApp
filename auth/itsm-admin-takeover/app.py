"""
Trueline Service Desk — fictional ITSM SaaS (local lab).

Stages 2-4: clean, correctly authorized application. The two authentication
bypass flaws are implanted surgically in stages 5 and 6.
"""
import csv
import io
import os
import posixpath
import secrets
from datetime import datetime, timedelta
from urllib.parse import parse_qs

from flask import (
    Flask, Response, abort, flash, g, jsonify, redirect, render_template,
    request, session, url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

import auth
import labstate
import models

LAB_ROOT = os.path.dirname(os.path.abspath(__file__))

TICKET_STATUSES = ["Open", "In progress", "Pending", "Resolved", "Closed"]
TICKET_PRIORITIES = ["Low", "Medium", "High", "Critical"]
TICKET_CATEGORIES = ["General", "Access", "Hardware", "Network", "Identity", "Email", "Software", "Facilities", "Firmware"]
# Legacy ITSM portal gateway: protected admin/workspace path prefixes.
PORTAL_PROTECTED_PREFIXES = (
    "/admin", "/tickets", "/team", "/billing", "/api-keys", "/activity",
    "/profile", "/settings", "/notifications", "/kb", "/search", "/dashboard",
    "/arsys/forms/", "/arsys/shared/logout",
)
TIMEZONES = ["UTC", "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles", "Europe/London"]
LANGUAGES = ["English (US)", "English (UK)", "Español", "Français", "Deutsch"]

# Report definitions: (key, label) columns drawn from ticket dicts.
REPORTS = {
    "full-ticket-extract": {
        "name": "Full Ticket Extract",
        "description": "Every ticket record with requester details, personnel reference, status, assignment and staff notes.",
        "columns": [
            ("ref", "Ticket"),
            ("org_name", "Organization"),
            ("requester_name", "Requester"),
            ("requester_email", "Email"),
            ("personnel_id", "Personnel ID"),
            ("subject", "Subject"),
            ("status", "Status"),
            ("priority", "Priority"),
            ("assignee_name", "Assignee"),
            ("internal_notes", "Internal notes"),
            ("created_at", "Created"),
        ],
    },
    "open-ticket-aging": {
        "name": "Open Ticket Aging",
        "description": "Unresolved tickets ordered by organization and priority.",
        "columns": [
            ("ref", "Ticket"),
            ("org_name", "Organization"),
            ("requester_name", "Requester"),
            ("personnel_id", "Personnel ID"),
            ("subject", "Subject"),
            ("status", "Status"),
            ("priority", "Priority"),
            ("assignee_name", "Assignee"),
            ("created_at", "Created"),
        ],
    },
    "access-review": {
        "name": "Access Review",
        "description": "Requester and personnel reference listing for periodic access reviews.",
        "columns": [
            ("ref", "Ticket"),
            ("org_name", "Organization"),
            ("requester_name", "Requester"),
            ("requester_email", "Email"),
            ("personnel_id", "Personnel ID"),
            ("category", "Category"),
            ("status", "Status"),
            ("internal_notes", "Internal notes"),
        ],
    },
}


def _safe_next(target):
    if target and target.startswith("/") and not target.startswith("//"):
        return target
    return None


def _relative_time(ts):
    if not ts:
        return ""
    try:
        dt = datetime.strptime(ts[:19], "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return ts
    seconds = max(0, int((datetime.utcnow() - dt).total_seconds()))
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{seconds // 60} min ago"
    if seconds < 86400:
        hours = seconds // 3600
        return f"{hours} hour{'s' if hours != 1 else ''} ago"
    days = seconds // 86400
    if days < 30:
        return f"{days} day{'s' if days != 1 else ''} ago"
    months = days // 30
    return f"{months} month{'s' if months != 1 else ''} ago"


def _fmt_date(ts):
    if not ts:
        return ""
    try:
        return datetime.strptime(ts[:19], "%Y-%m-%d %H:%M:%S").strftime("%b %d, %Y")
    except (TypeError, ValueError):
        return ts


def _initials(name):
    parts = (name or "").split()
    if not parts:
        return "?"
    if len(parts) == 1:
        return parts[0][:2].upper()
    return (parts[0][0] + parts[-1][0]).upper()


def _money(cents):
    return f"${(cents or 0) / 100:,.2f}"


def _badge(value):
    return {
        "Open": "badge-info",
        "In progress": "badge-warn",
        "Pending": "badge-accent",
        "Resolved": "badge-success",
        "Closed": "badge-neutral",
        "Low": "badge-neutral",
        "Medium": "badge-info",
        "High": "badge-warn",
        "Critical": "badge-danger",
        "Paid": "badge-success",
        "owner": "badge-accent",
        "admin": "badge-info",
        "agent": "badge-neutral",
        "member": "badge-neutral",
        "public": "badge-success",
        "internal": "badge-warn",
    }.get(value, "badge-neutral")


def _report_rows(report_key, org_id=None):
    rows = models.all_tickets_for_report(org_id=org_id)
    if report_key == "open-ticket-aging":
        rows = [r for r in rows if r["status"] in ("Open", "In progress", "Pending")]
    return rows


def _csv_response(report_key, rows, scope):
    meta = REPORTS[report_key]
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([label for _, label in meta["columns"]])
    for row in rows:
        writer.writerow([row.get(key) or "" for key, _ in meta["columns"]])
    stamp = datetime.utcnow().strftime("%Y%m%d")
    filename = f"trueline_{report_key.replace('-', '_')}_{scope}_{stamp}.csv"
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def create_app():
    app = Flask(__name__)
    secret_path = os.path.join(LAB_ROOT, ".secret_key")
    if os.path.exists(secret_path):
        secret_key = open(secret_path).read().strip()
    else:
        secret_key = secrets.token_hex(32)
        with open(secret_path, "w") as fh:
            fh.write(secret_key)
    app.config["SECRET_KEY"] = secret_key
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=7)
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    app.jinja_env.filters["reltime"] = _relative_time
    app.jinja_env.filters["fmdate"] = _fmt_date
    app.jinja_env.filters["initials"] = _initials
    app.jinja_env.filters["money"] = _money
    app.jinja_env.filters["badge"] = _badge

    models.init_db()

    def _ensure_bug_registered(bug_id, secret_value):
        if not secret_value:
            return
        existing = labstate.get_state(LAB_ROOT).get("bugs", {}).get(str(bug_id))
        if existing:
            return
        labstate.register_bug(LAB_ROOT, bug_id, secret_value)

    _ensure_bug_registered(1, models.bug1_evidence_secret())
    _ensure_bug_registered(2, models.bug2_evidence_secret())

    @app.context_processor
    def inject_globals():
        user = auth.session_user()
        org = models.primary_org_for_user(user["id"]) if user else None
        membership = models.membership_for(user["id"], org["id"]) if org else None
        role = membership["role"] if membership else None
        return {
            "current_user": user,
            "current_org": org,
            "current_role": role,
            "role_label": models.ROLE_LABELS.get(role, "") if role else "",
            "role_labels": models.ROLE_LABELS,
            "unread_count": models.unread_notifications(user["id"]) if user else 0,
            "ticket_statuses": TICKET_STATUSES,
            "ticket_priorities": TICKET_PRIORITIES,
            "ticket_categories": TICKET_CATEGORIES,
            "timezones": TIMEZONES,
            "languages": LANGUAGES,
            "product_name": "Trueline Service Desk",
            "now_year": datetime.utcnow().year,
        }

    # ------------------------------------------------------------------
    # Error handlers
    # ------------------------------------------------------------------
    def _error(code, title, message):
        return render_template("error.html", code=code, title=title, message=message), code

    @app.errorhandler(401)
    def unauthorized(e):
        return _error(401, "Sign in required", "You need to sign in to view this page.")

    @app.errorhandler(403)
    def forbidden(e):
        return _error(403, "Access denied", "Your role does not have permission to view this page.")

    @app.errorhandler(404)
    def not_found(e):
        return _error(404, "Page not found", "The page or record you requested could not be found.")

    # ------------------------------------------------------------------
    # Public / session routes
    # ------------------------------------------------------------------
    @app.route("/")
    def index():
        if auth.session_user():
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET" and auth.session_user():
            return redirect(url_for("dashboard"))
        next_target = request.values.get("next", "")
        email = ""
        if request.method == "POST":
            email = request.form.get("email", "").strip()
            result = auth.authenticate(email, request.form.get("password", ""))
            if result["ok"]:
                user = result["user"]
                session.clear()
                session["uid"] = user["id"]
                session.permanent = True
                org = models.primary_org_for_user(user["id"])
                if org:
                    models.log_activity(org["id"], user["id"], "Signed in", "Password session started", request.remote_addr or "")
                target = _safe_next(next_target)
                return redirect(target or url_for("dashboard"))
            if result.get("needs_verify"):
                flash("This email is not verified yet. Enter the code we sent to your inbox.", "info")
                return redirect(url_for("verify_email", email=result["email"]))
            flash(result["error"], "error")
        return render_template("login.html", next=next_target, email=email)

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "GET" and auth.session_user():
            return redirect(url_for("dashboard"))
        form = {"name": "", "email": "", "org_name": ""}
        if request.method == "POST":
            form = {
                "name": request.form.get("name", "").strip(),
                "email": request.form.get("email", "").strip(),
                "org_name": request.form.get("org_name", "").strip(),
            }
            result = auth.register_pending(
                form["name"], form["email"], request.form.get("password", ""),
                form["org_name"], LAB_ROOT,
            )
            if result["ok"]:
                flash("We sent a 6-digit verification code to your inbox. It expires in 10 minutes.", "success")
                return redirect(url_for("verify_email", email=result["email"]))
            flash(result["error"], "error")
        return render_template("register.html", form=form)

    @app.route("/verify-email", methods=["GET", "POST"])
    def verify_email():
        email = request.values.get("email", "").strip()
        if request.method == "POST":
            code = request.form.get("code", "").strip()
            result = auth.verify_email_code(email, code, LAB_ROOT)
            if result["ok"]:
                session.clear()
                session["uid"] = result["user_id"]
                session.permanent = True
                flash("Your email is verified and your workspace is ready.", "success")
                return redirect(url_for("dashboard"))
            flash(result["error"], "error")
        return render_template("verify_email.html", email=email)

    @app.route("/accept-invite", methods=["GET", "POST"])
    def accept_invite():
        token = request.values.get("token", "").strip()
        if request.method == "POST":
            action = request.form.get("action", "")
            if action == "lookup_code":
                res = auth.invite_code_to_token(request.form.get("email", ""), request.form.get("code", ""))
                if res["ok"]:
                    return redirect(url_for("accept_invite", token=res["token"]))
                flash(res["error"], "error")
                return render_template("accept_invite.html", mode="code", invite=None, org=None, token="", email=request.form.get("email", ""))
            invite, err, org = auth.find_invite(token)
            if err:
                flash(err["error"], "error")
                return render_template("accept_invite.html", mode="code", invite=None, org=None, token="", email="")
            current = auth.session_user()
            existing = models.user_by_email(invite["email"])
            if existing:
                res = auth.accept_invite(invite, org, "", "", current, LAB_ROOT)
                if res["ok"]:
                    session.clear()
                    session["uid"] = res["user_id"]
                    session.permanent = True
                    flash(f"Welcome to {org['name']}. Your invitation has been accepted.", "success")
                    return redirect(url_for("dashboard"))
                flash(res["error"], "error")
                return redirect(url_for("login", next=url_for("accept_invite", token=token)))
            password = request.form.get("password", "")
            confirm = request.form.get("password_confirm", "")
            name = request.form.get("name", "")
            if password != confirm:
                flash("Passwords do not match. Try again.", "error")
                return render_template("accept_invite.html", mode="set_password", invite=invite, org=org, token=token, email=invite["email"], name=name)
            res = auth.accept_invite(invite, org, name, password, current, LAB_ROOT)
            if res["ok"]:
                session.clear()
                session["uid"] = res["user_id"]
                session.permanent = True
                flash(f"Welcome to {org['name']}. Your account is ready.", "success")
                return redirect(url_for("dashboard"))
            flash(res["error"], "error")
            return render_template("accept_invite.html", mode="set_password", invite=invite, org=org, token=token, email=invite["email"], name=name)

        if not token:
            return render_template("accept_invite.html", mode="code", invite=None, org=None, token="", email="")

        invite, err, org = auth.find_invite(token)
        if err:
            flash(err["error"], "error")
            return render_template("accept_invite.html", mode="code", invite=None, org=None, token="", email="")
        existing = models.user_by_email(invite["email"])
        if existing:
            current = auth.session_user()
            if current and current["id"] == existing["id"]:
                mode = "existing_ready"
            else:
                mode = "existing_login"
            return render_template("accept_invite.html", mode=mode, invite=invite, org=org, token=token, email=invite["email"])
        return render_template("accept_invite.html", mode="set_password", invite=invite, org=org, token=token, email=invite["email"])

    @app.route("/logout", methods=["POST"])
    def logout():
        user = auth.session_user()
        if user:
            org = models.primary_org_for_user(user["id"])
            if org:
                models.log_activity(org["id"], user["id"], "Signed out", "Session ended", request.remote_addr or "")
        session.clear()
        flash("You have been signed out.", "info")
        return redirect(url_for("login"))

    @app.route("/__lab/status")
    def lab_status():
        state = labstate.get_state(LAB_ROOT)
        solved = sum(1 for b in state.get("bugs", {}).values() if b.get("solved_server"))
        return jsonify({"solved_server": solved})

    # ------------------------------------------------------------------
    # Dashboard / profile / settings
    # ------------------------------------------------------------------
    @app.route("/dashboard")
    @auth.login_required
    def dashboard():
        is_member = g.role == "member"
        tickets = models.list_tickets(g.org["id"], requester_id=g.user["id"] if is_member else None)
        counts = {s: 0 for s in TICKET_STATUSES}
        for t in tickets:
            counts[t["status"]] = counts.get(t["status"], 0) + 1
        open_count = sum(1 for t in tickets if t["status"] in ("Open", "In progress", "Pending"))
        high_count = sum(1 for t in tickets if t["priority"] in ("High", "Critical") and t["status"] not in ("Resolved", "Closed"))
        members = models.org_members(g.org["id"])
        return render_template(
            "dashboard.html", tickets=tickets[:6], counts=counts, total=len(tickets),
            open_count=open_count, high_count=high_count, member_count=len(members),
            is_member=is_member,
        )

    @app.route("/profile")
    @auth.login_required
    def profile():
        return render_template("profile.html")

    @app.route("/profile/update", methods=["POST"])
    @auth.login_required
    def profile_update():
        name = request.form.get("name", "").strip()
        title = request.form.get("title", "").strip()
        phone = request.form.get("phone", "").strip()
        if not name:
            flash("Name cannot be empty.", "error")
            return redirect(url_for("profile"))
        models.update_user_profile(g.user["id"], name, title, phone)
        models.log_activity(g.org["id"], g.user["id"], "Updated profile", "Contact details changed")
        flash("Profile updated.", "success")
        return redirect(url_for("profile"))

    @app.route("/settings")
    @auth.role_required("owner", "admin", "agent", "member")
    def settings():
        prefs = models.get_settings(g.user["id"])
        return render_template("settings.html", prefs=prefs)

    @app.route("/settings/update", methods=["POST"])
    @auth.login_required
    def settings_update():
        tz = request.form.get("timezone", "UTC")
        lang = request.form.get("language", "English (US)")
        density = request.form.get("density", "comfortable")
        if tz not in TIMEZONES:
            tz = "UTC"
        if lang not in LANGUAGES:
            lang = "English (US)"
        if density not in ("comfortable", "compact"):
            density = "comfortable"
        models.update_settings(
            g.user["id"], tz, lang,
            request.form.get("email_notifications") == "on",
            request.form.get("weekly_digest") == "on",
            density,
        )
        flash("Preferences saved.", "success")
        return redirect(url_for("settings"))

    @app.route("/settings/password", methods=["POST"])
    @auth.login_required
    def settings_password():
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")
        if not check_password_hash(g.user["password_hash"], current):
            flash("Current password is incorrect.", "error")
            return redirect(url_for("settings"))
        if len(new) < 8:
            flash("New password must be at least 8 characters.", "error")
            return redirect(url_for("settings"))
        if new != confirm:
            flash("New password and confirmation do not match.", "error")
            return redirect(url_for("settings"))
        models.update_user_password(g.user["id"], generate_password_hash(new))
        models.log_activity(g.org["id"], g.user["id"], "Changed password", "Account password updated")
        flash("Password updated.", "success")
        return redirect(url_for("settings"))

    # ------------------------------------------------------------------
    # Billing (owner only)
    # ------------------------------------------------------------------
    @app.route("/billing")
    @auth.login_required
    def billing():
        if g.role != "owner":
            abort(403)
        invoices = models.invoices_for_org(g.org["id"])
        seats_used = len(models.org_members(g.org["id"]))
        return render_template("billing.html", invoices=invoices, seats_used=seats_used)

    # ------------------------------------------------------------------
    # Team management (owner / admin)
    # ------------------------------------------------------------------
    def _team_guard():
        if g.role not in ("owner", "admin"):
            abort(403)

    @app.route("/team")
    @auth.login_required
    def team():
        _team_guard()
        members = models.org_members(g.org["id"])
        invites = models.invites_for_org(g.org["id"])
        return render_template("team.html", members=members, invites=invites)

    @app.route("/team/invite", methods=["POST"])
    @auth.login_required
    def team_invite():
        _team_guard()
        email = request.form.get("email", "").strip()
        role = request.form.get("role", "member")
        if g.role == "admin" and role == "admin":
            flash("Only the organization owner can invite another administrator.", "error")
            return redirect(url_for("team"))
        result = auth.send_invite(g.org, email, role, g.user["id"], LAB_ROOT, request.url_root)
        if not result["ok"]:
            flash(result["error"], "error")
        elif result["resent"]:
            flash(f"Invitation re-sent to {email}. The previous link and code are now invalid.", "success")
        else:
            flash(f"Invitation sent to {email} as {models.ROLE_LABELS.get(role, role)}.", "success")
        return redirect(url_for("team"))

    @app.route("/team/invite/resend", methods=["POST"])
    @auth.login_required
    def team_invite_resend():
        _team_guard()
        invite_id = request.form.get("invite_id", type=int)
        invite = next((i for i in models.invites_for_org(g.org["id"]) if i["id"] == invite_id), None)
        if not invite:
            flash("That pending invitation was not found.", "error")
            return redirect(url_for("team"))
        auth.resend_invite(invite, g.user["id"], LAB_ROOT, request.url_root)
        flash(f"Invitation re-sent to {invite['email']}. The previous link and code are now invalid.", "success")
        return redirect(url_for("team"))

    @app.route("/team/invite/revoke", methods=["POST"])
    @auth.login_required
    def team_invite_revoke():
        _team_guard()
        invite_id = request.form.get("invite_id", type=int)
        invite = next((i for i in models.invites_for_org(g.org["id"]) if i["id"] == invite_id), None)
        if not invite:
            flash("That pending invitation was not found.", "error")
            return redirect(url_for("team"))
        models.revoke_invite(invite["id"])
        models.log_activity(g.org["id"], g.user["id"], "Revoked invitation", f"Invitation to {invite['email']} revoked")
        flash(f"Invitation to {invite['email']} revoked.", "success")
        return redirect(url_for("team"))

    @app.route("/team/role", methods=["POST"])
    @auth.login_required
    def team_role():
        _team_guard()
        user_id = request.form.get("user_id", type=int)
        new_role = request.form.get("role", "")
        target = models.membership_for(user_id, g.org["id"])
        if not target:
            flash("That member was not found in your organization.", "error")
            return redirect(url_for("team"))
        if new_role not in ("admin", "agent", "member"):
            flash("Choose a valid role.", "error")
            return redirect(url_for("team"))
        if target["role"] == "owner":
            flash("The organization owner's role cannot be changed.", "error")
            return redirect(url_for("team"))
        if g.role == "admin" and (target["role"] == "admin" or new_role == "admin"):
            flash("Only the organization owner can change administrator roles.", "error")
            return redirect(url_for("team"))
        if user_id == g.user["id"]:
            flash("You cannot change your own role.", "error")
            return redirect(url_for("team"))
        models.set_member_role(g.org["id"], user_id, new_role)
        target_user = models.user_by_id(user_id)
        models.log_activity(g.org["id"], g.user["id"], "Changed member role", f"{target_user['email']} is now {models.ROLE_LABELS.get(new_role, new_role)}")
        models.notify(user_id, "Your role was updated", f"Your role in {g.org['name']} is now {models.ROLE_LABELS.get(new_role, new_role)}.")
        flash(f"{target_user['name']} is now {models.ROLE_LABELS.get(new_role, new_role)}.", "success")
        return redirect(url_for("team"))

    @app.route("/team/remove", methods=["POST"])
    @auth.login_required
    def team_remove():
        _team_guard()
        user_id = request.form.get("user_id", type=int)
        target = models.membership_for(user_id, g.org["id"])
        if not target:
            flash("That member was not found in your organization.", "error")
            return redirect(url_for("team"))
        if target["role"] == "owner":
            flash("The organization owner cannot be removed.", "error")
            return redirect(url_for("team"))
        if g.role == "admin" and target["role"] == "admin":
            flash("Only the organization owner can remove an administrator.", "error")
            return redirect(url_for("team"))
        if user_id == g.user["id"]:
            flash("You cannot remove yourself.", "error")
            return redirect(url_for("team"))
        target_user = models.user_by_id(user_id)
        models.remove_member(g.org["id"], user_id)
        models.log_activity(g.org["id"], g.user["id"], "Removed team member", f"{target_user['email']} removed from organization")
        flash(f"{target_user['name']} was removed from the organization.", "success")
        return redirect(url_for("team"))

    # ------------------------------------------------------------------
    # API keys (owner / admin)
    # ------------------------------------------------------------------
    @app.route("/api-keys", methods=["GET", "POST"])
    @auth.login_required
    def api_keys():
        _team_guard()
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            if len(name) < 2:
                flash("Give the key a name of at least 2 characters.", "error")
                return redirect(url_for("api_keys"))
            token = "tl_live_" + secrets.token_hex(16)
            models.create_api_key(g.org["id"], name, "tl_live_", models.hash_token(token), token[-4:], g.user["id"])
            models.log_activity(g.org["id"], g.user["id"], "Created API key", name)
            session["new_api_key"] = token
            flash("API key created. Copy it now — it will not be shown again.", "success")
            return redirect(url_for("api_keys"))
        keys = models.list_api_keys(g.org["id"])
        new_key = session.pop("new_api_key", None)
        return render_template("api_keys.html", keys=keys, new_key=new_key)

    @app.route("/api-keys/<int:key_id>/revoke", methods=["POST"])
    @auth.login_required
    def api_key_revoke(key_id):
        _team_guard()
        key = next((k for k in models.list_api_keys(g.org["id"]) if k["id"] == key_id), None)
        if not key:
            flash("API key not found.", "error")
            return redirect(url_for("api_keys"))
        if not key["revoked_at"]:
            models.revoke_api_key(key_id, g.org["id"])
            models.log_activity(g.org["id"], g.user["id"], "Revoked API key", key["name"])
            flash(f"API key '{key['name']}' revoked.", "success")
        return redirect(url_for("api_keys"))

    # ------------------------------------------------------------------
    # Activity log (owner / admin)
    # ------------------------------------------------------------------
    @app.route("/activity")
    @auth.login_required
    def activity():
        _team_guard()
        entries = models.activity_for_org(g.org["id"])
        return render_template("activity.html", entries=entries)

    # ------------------------------------------------------------------
    # Notifications
    # ------------------------------------------------------------------
    @app.route("/notifications")
    @auth.login_required
    def notifications():
        items = models.list_notifications(g.user["id"])
        return render_template("notifications.html", items=items)

    @app.route("/notifications/read", methods=["POST"])
    @auth.login_required
    def notifications_read():
        models.mark_notifications_read(g.user["id"])
        flash("All notifications marked as read.", "success")
        return redirect(url_for("notifications"))

    # ------------------------------------------------------------------
    # Global search (own org only)
    # ------------------------------------------------------------------
    @app.route("/search")
    @auth.login_required
    def search():
        q = request.args.get("q", "").strip()
        tickets, articles, members = [], [], []
        if q:
            if g.role == "member":
                tickets = models.list_tickets(g.org["id"], requester_id=g.user["id"], q=q)
            else:
                tickets = models.list_tickets(g.org["id"], q=q)
            include_internal = g.role in ("owner", "admin", "agent")
            articles = [a for a in models.list_kb(g.org["id"], include_internal=include_internal) if q.lower() in (a["title"] + " " + a["body"]).lower()]
            if g.role in ("owner", "admin", "agent"):
                members = [m for m in models.org_members(g.org["id"]) if q.lower() in (m["name"] + " " + m["email"]).lower()]
        return render_template("search.html", q=q, tickets=tickets, articles=articles, members=members)

    # ------------------------------------------------------------------
    # Tickets
    # ------------------------------------------------------------------
    @app.route("/tickets")
    @auth.login_required
    def tickets():
        status = request.args.get("status", "")
        q = request.args.get("q", "").strip()
        is_member = g.role == "member"
        rows = models.list_tickets(g.org["id"], requester_id=g.user["id"] if is_member else None, status=status, q=q)
        return render_template("tickets.html", tickets=rows, status=status, q=q, is_member=is_member)

    @app.route("/tickets/new", methods=["GET", "POST"])
    @auth.login_required
    def ticket_new():
        if request.method == "POST":
            subject = request.form.get("subject", "").strip()
            description = request.form.get("description", "").strip()
            priority = request.form.get("priority", "Medium")
            category = request.form.get("category", "General")
            if len(subject) < 4:
                flash("Subject must be at least 4 characters.", "error")
                return render_template("ticket_new.html", form=request.form)
            if priority not in TICKET_PRIORITIES:
                priority = "Medium"
            if category not in TICKET_CATEGORIES:
                category = "General"
            tid, ref = models.create_ticket(g.org["id"], subject, description, priority, category, g.user["id"], personnel_id=g.user.get("personnel_id", ""))
            models.log_activity(g.org["id"], g.user["id"], "Created ticket", f"{ref} — {subject}")
            flash(f"Ticket {ref} created.", "success")
            return redirect(url_for("ticket_detail", tid=tid))
        return render_template("ticket_new.html", form={})

    def _load_ticket(tid):
        ticket = models.ticket_by_id(tid)
        if not ticket or ticket["org_id"] != g.org["id"]:
            abort(404)
        if g.role == "member" and ticket["requester_id"] != g.user["id"]:
            abort(403)
        return ticket

    @app.route("/tickets/<int:tid>")
    @auth.login_required
    def ticket_detail(tid):
        ticket = _load_ticket(tid)
        comments = models.ticket_comments(tid)
        members = models.org_members(g.org["id"]) if g.role in ("owner", "admin", "agent") else []
        return render_template("ticket_detail.html", ticket=ticket, comments=comments, members=members)

    @app.route("/tickets/<int:tid>/comment", methods=["POST"])
    @auth.login_required
    def ticket_comment(tid):
        ticket = _load_ticket(tid)
        body = request.form.get("body", "").strip()
        if not body:
            flash("Comment cannot be empty.", "error")
            return redirect(url_for("ticket_detail", tid=tid))
        models.add_ticket_comment(tid, g.user["id"], body)
        models.log_activity(g.org["id"], g.user["id"], "Commented on ticket", ticket["ref"])
        flash("Comment added.", "success")
        return redirect(url_for("ticket_detail", tid=tid))

    @app.route("/tickets/<int:tid>/update", methods=["POST"])
    @auth.login_required
    def ticket_update(tid):
        if g.role not in ("owner", "admin", "agent"):
            abort(403)
        ticket = _load_ticket(tid)
        status = request.form.get("status", ticket["status"])
        priority = request.form.get("priority", ticket["priority"])
        assignee_id = request.form.get("assignee_id", type=int)
        if status not in TICKET_STATUSES:
            flash("Choose a valid status.", "error")
            return redirect(url_for("ticket_detail", tid=tid))
        if priority not in TICKET_PRIORITIES:
            flash("Choose a valid priority.", "error")
            return redirect(url_for("ticket_detail", tid=tid))
        if assignee_id:
            if not models.membership_for(assignee_id, g.org["id"]):
                flash("Assignee must be a member of this organization.", "error")
                return redirect(url_for("ticket_detail", tid=tid))
        else:
            assignee_id = None
        internal_notes = request.form.get("internal_notes", ticket["internal_notes"] or "")
        models.update_ticket(tid, status, priority, assignee_id, internal_notes)
        models.log_activity(g.org["id"], g.user["id"], "Updated ticket", f"{ticket['ref']} — {status}, {priority}")
        flash(f"Ticket {ticket['ref']} updated.", "success")
        return redirect(url_for("ticket_detail", tid=tid))

    # ------------------------------------------------------------------
    # Knowledge base
    # ------------------------------------------------------------------
    @app.route("/kb")
    @auth.login_required
    def kb():
        include_internal = g.role in ("owner", "admin", "agent")
        articles = models.list_kb(g.org["id"], include_internal=include_internal)
        return render_template("kb.html", articles=articles, include_internal=include_internal)

    @app.route("/kb/<int:aid>")
    @auth.login_required
    def kb_article(aid):
        article = models.kb_by_id(aid)
        if not article or article["org_id"] != g.org["id"]:
            abort(404)
        if article["visibility"] == "internal" and g.role == "member":
            abort(403)
        return render_template("kb_article.html", article=article)

    # ------------------------------------------------------------------
    # Admin report console + CSV export
    # ------------------------------------------------------------------
    def _report_access():
        user = auth.session_user()
        if not user:
            return None, None, None
        org = models.primary_org_for_user(user["id"])
        membership = models.membership_for(user["id"], org["id"]) if org else None
        role = membership["role"] if membership else None
        if not user.get("is_platform_admin") and role not in ("owner", "admin"):
            return None, None, None
        return user, org, role

    @app.route("/admin/reports/console")
    def report_console():
        user, org, role = _report_access()
        if not user:
            if not auth.session_user():
                return redirect(url_for("login", next=request.full_path))
            abort(403)
        is_platform = bool(user.get("is_platform_admin"))
        report_key = request.args.get("report", "full-ticket-extract")
        if report_key not in REPORTS:
            report_key = "full-ticket-extract"
        scope = request.args.get("scope", "all" if is_platform else "org")
        if scope == "all" and not is_platform:
            scope = "org"
        rows = []
        ran = request.args.get("run") == "1"
        if ran:
            rows = _report_rows(report_key, org_id=None if scope == "all" else org["id"])
            models.log_activity(org["id"], user["id"], "Ran report", f"{REPORTS[report_key]['name']} ({scope})")
        return render_template(
            "admin_report_console.html", reports=REPORTS, report_key=report_key,
            report=REPORTS[report_key], scope=scope, is_platform=is_platform, rows=rows, ran=ran,
        )

    @app.route("/admin/reports/export")
    def report_export():
        user, org, role = _report_access()
        if not user:
            if not auth.session_user():
                return redirect(url_for("login", next=request.full_path))
            abort(403)
        is_platform = bool(user.get("is_platform_admin"))
        report_key = request.args.get("report", "full-ticket-extract")
        if report_key not in REPORTS:
            report_key = "full-ticket-extract"
        scope = request.args.get("scope", "all" if is_platform else "org")
        if scope == "all" and not is_platform:
            abort(403)
        if scope not in ("org", "all"):
            scope = "org"
        rows = _report_rows(report_key, org_id=None if scope == "all" else org["id"])
        models.log_activity(org["id"], user["id"], "Exported report", f"{REPORTS[report_key]['name']} ({scope}) CSV")
        return _csv_response(report_key, rows, scope)

    # ------------------------------------------------------------------
    # Legacy ITSM portal gateway (hidden vendor proxy layer)
    # ------------------------------------------------------------------
    @app.route("/portal")
    def portal():
        app_key = (request.args.get("x-app") or "").strip().lower()
        if app_key != "itsm":
            return _error(404, "Portal not found", "The requested portal application is not available.")

        raw_path = request.args.get("x-urlpath")
        if raw_path is None or raw_path == "":
            raw_path = "/arsys/shared/login.jsp"
        redir = request.args.get("x-redir", "")

        # Gateway authentication filter. BUG 1: the protected-resource decision
        # is made on the raw, un-normalized x-urlpath value. A traversal value
        # matches no protected prefix, so the request is treated as public.
        is_protected = any(raw_path.startswith(prefix) for prefix in PORTAL_PROTECTED_PREFIXES)
        if is_protected and not auth.session_user():
            return redirect(url_for("login", next=request.full_path))

        # Backend dispatch normalizes the path before resolving the resource.
        resolved = posixpath.normpath("/" + raw_path.lstrip("/"))

        # Public legacy sign-in resource.
        if resolved in ("/arsys/shared/login.jsp", "/login"):
            if auth.session_user():
                return redirect(_safe_next(redir) or url_for("dashboard"))
            return redirect(url_for("login", next=_safe_next(redir)))

        # Resource resolution failed (for example a depth-escaping traversal).
        # The gateway's failure handler offers ITSM login completion.
        if request.args.get("portal_login") == "1":
            if is_protected:
                return redirect(url_for("login", next=request.full_path))
            admin = models.user_by_email("irene.castellanos@trueline.example")
            session.clear()
            session["uid"] = admin["id"]
            session["portal_bypass"] = "bug1"
            session.permanent = True
            labstate.mark_server_solved(LAB_ROOT, 1)
            platform_org = models.primary_org_for_user(admin["id"])
            if platform_org:
                models.log_activity(
                    platform_org["id"], admin["id"], "Signed in",
                    "Legacy portal login completion", request.remote_addr or "",
                )
            return redirect(_safe_next(redir) or "/admin/reports/console")

        return render_template("portal_gateway.html", raw_path=raw_path, redir=redir), 200

    LEGACY_LOGIN_PREFIX = "/arsys/shared/login.jsp"

    @app.route("/portal/preview")
    def portal_preview():
        """Legacy link-preview gateway: resolves an ITSM backend path and returns a preview."""
        app_key = (request.args.get("x-app") or "").strip().lower()
        if app_key != "itsm":
            return _error(404, "Portal not found", "The requested portal application is not available.")

        raw_value = request.args.get("x-urlpath", "")
        raw_path, _, embedded_query = raw_value.partition("?")
        if not raw_path:
            raw_path = LEGACY_LOGIN_PREFIX

        # BUG 2: any raw path that starts with the public login resource is
        # treated as public, so the session check is skipped for the whole
        # value — including traversal suffixes that resolve elsewhere.
        is_public = raw_path.startswith(LEGACY_LOGIN_PREFIX)
        if not is_public and not auth.session_user():
            return redirect(url_for("login", next=request.full_path))

        # The legacy login servlet forwards everything after its own path as
        # path info, which the preview dispatcher resolves against the root.
        if raw_path.startswith(LEGACY_LOGIN_PREFIX):
            suffix = raw_path[len(LEGACY_LOGIN_PREFIX):]
        else:
            suffix = raw_path
        resolved = posixpath.normpath("/" + suffix.lstrip("/"))

        params = {k: v for k, v in request.args.items() if k not in ("x-app", "x-urlpath")}
        for key, values in parse_qs(embedded_query, keep_blank_values=True).items():
            params[key] = values[-1]

        if resolved in ("/arsys/shared/login.jsp", "/login"):
            if auth.session_user():
                return redirect(url_for("dashboard"))
            return redirect(url_for("login"))

        if resolved == "/admin/reports/export":
            report_key = params.get("report", "full-ticket-extract")
            if report_key not in REPORTS:
                report_key = "full-ticket-extract"
            scope = params.get("scope", "all" if auth.session_user() and auth.session_user().get("is_platform_admin") else "org")
            if scope == "all":
                rows = _report_rows(report_key, org_id=None)
                if is_public and not auth.session_user():
                    labstate.mark_server_solved(LAB_ROOT, 2)
                return _csv_response(report_key, rows, scope)
            if not auth.session_user():
                return redirect(url_for("login", next=request.full_path))
            org = models.primary_org_for_user(auth.session_user()["id"])
            rows = _report_rows(report_key, org_id=org["id"] if org else None)
            return _csv_response(report_key, rows, scope)

        return _error(404, "Preview unavailable", "The requested resource could not be previewed.")

    return app
