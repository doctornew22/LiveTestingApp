"""
Ledgerline — main SaaS app (stage 2: fully clean, correctly authorized).
Bugs are planted surgically in stages 5/6.
"""
import os
import re
import secrets
import time

from flask import (
    Flask, abort, g, jsonify, redirect, render_template, request, session,
    url_for,
)

import auth
import models
import labstate

LAB_ROOT = os.path.dirname(os.path.abspath(__file__))


# ---------------------------------------------------------------------------
# Seeding
# ---------------------------------------------------------------------------

# OHE-prefixed evidence values (cosmetic prefix only; labstate hashes the
# raw value, prefix never changes Arena mechanics). The suffix is generated
# at seed time so each lab build gets a fresh, realistic-looking reference.


def _taxreg_ref():
    return "OHE_8f3a9b_NWTRD-" + str(10000 + int(secrets.token_hex(2), 16) % 90000)


def _invo_ref():
    return "OHE_8f3a9b_INV-2024-" + str(10000 + int(secrets.token_hex(2), 16) % 90000)


def seed():
    conn = models.get_db()
    if conn.execute("SELECT 1 FROM organizations LIMIT 1").fetchone():
        conn.close()
        return
    import sqlite3
    from werkzeug.security import generate_password_hash

    now = time.time()
    taxreg_nw = _taxreg_ref()
    invo_nw = _invo_ref()

    def mk_org(acct, name, taxref):
        return conn.execute(
            "INSERT INTO organizations (account_number, name, tax_reg_ref) VALUES (?,?,?)",
            (acct, name, taxref),
        ).lastrowid

    def mk_user(email, name, pw, active=1):
        return conn.execute(
            "INSERT INTO users (email, name, password_hash, active) VALUES (?,?,?,?)",
            (email, name, generate_password_hash(pw), active),
        ).lastrowid

    def mk_member(org, user, role):
        conn.execute(
            "INSERT INTO memberships (org_id, user_id, role) VALUES (?,?,?)",
            (org, user, role),
        )

    # -- Northwind Traders (ACC-100042): the "victim" org in the report flow
    nw = mk_org("ACC-100042", "Northwind Traders", taxreg_nw)
    dana = mk_user("dana.whitfield@northwindtraders.example", "Dana Whitfield", "demo1234")
    marcus = mk_user("marcus.lee@northwindtraders.example", "Marcus Lee", "demo1234")
    priya = mk_user("priya.nair@northwindtraders.example", "Priya Nair", "demo1234")
    mk_member(nw, dana, "owner")
    mk_member(nw, marcus, "admin")
    mk_member(nw, priya, "member")

    # -- Contoso Outfitters (ACC-100043): the "attacker" org in the report flow
    co = mk_org("ACC-100043", "Contoso Outfitters", "CTO-88291-TX")
    ray = mk_user("ray.chen@contosooutfitters.example", "Ray Chen", "demo1234")
    lena = mk_user("lena.kovacs@contosooutfitters.example", "Lena Kovács", "demo1234")
    mk_member(co, ray, "owner")
    mk_member(co, lena, "member")

    # Invoices — Northwind carries the OHE invoice number (evidence for bug 2)
    nw_invoices = [
        ("INV-2024-1041", 482500, "paid"),
        (invo_nw, 1240975, "paid"),          # <-- OHE evidence (bug 2)
        ("INV-2024-1097", 231000, "due"),
        ("INV-2024-1102", 876500, "due"),
        ("INV-2024-1119", 154200, "sent"),
    ]
    for inv_no, amt, status in nw_invoices:
        conn.execute(
            "INSERT INTO invoices (org_id, inv_no, amount_cents, status) VALUES (?,?,?,?)",
            (nw, inv_no, amt, status),
        )
    co_invoices = [
        ("INV-2024-0311", 96000, "paid"),
        ("INV-2024-0357", 210400, "sent"),
        ("INV-2024-0388", 154800, "due"),
    ]
    for inv_no, amt, status in co_invoices:
        conn.execute(
            "INSERT INTO invoices (org_id, inv_no, amount_cents, status) VALUES (?,?,?,?)",
            (co, inv_no, amt, status),
        )

    # API keys
    conn.execute("INSERT INTO api_keys (org_id, name, key) VALUES (?,?,?)",
                 (nw, "production", "ll_pk_live_5f8a21c9e7"))
    conn.execute("INSERT INTO api_keys (org_id, name, key) VALUES (?,?,?)",
                 (nw, "staging", "ll_pk_test_91b3d47a02"))
    conn.execute("INSERT INTO api_keys (org_id, name, key) VALUES (?,?,?)",
                 (co, "production", "ll_pk_live_0a44c8d1b6"))

    # API access tokens (one per seeded user — the "reset/verification token"
    # the report's endpoint carries). Issued as if by a prior login.
    for uid in (dana, marcus, priya, ray, lena):
        tok = "lltok_" + secrets.token_hex(16)
        conn.execute(
            "INSERT INTO tokens (user_id, token, kind) VALUES (?,?,?)",
            (uid, tok, "api"),
        )

    # Activity log texture
    for org, actor, action, detail in [
        (nw, "dana.whitfield@northwindtraders.example", "invoice.created", "INV-2024-1119"),
        (nw, "marcus.lee@northwindtraders.example", "key.created", "staging"),
        (nw, "dana.whitfield@northwindtraders.example", "team.role_changed", "Priya Nair -> member"),
        (co, "ray.chen@contosooutfitters.example", "invoice.sent", "INV-2024-0357"),
    ]:
        conn.execute(
            "INSERT INTO audit_log (org_id, actor_email, action, detail) VALUES (?,?,?,?)",
            (org, actor, action, detail),
        )

    # Notifications texture
    conn.execute("INSERT INTO notifications (user_id, body) VALUES (?,?)",
                 (dana, "Q2 sales-tax filing window opens in 9 days."))
    conn.execute("INSERT INTO notifications (user_id, body) VALUES (?,?)",
                 (dana, "Invoice INV-2024-1097 is due."))
    conn.execute("INSERT INTO notifications (user_id, body) VALUES (?,?)",
                 (ray, "Your accountant-access review is pending."))

    conn.commit()
    conn.close()

    # Register the two bug secrets so the Arena can be solved from stage 7 on.
    labstate.register_bug(LAB_ROOT, 1, taxreg_nw)
    labstate.register_bug(LAB_ROOT, 2, invo_nw)


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------

def create_app():
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["LAB_ROOT"] = LAB_ROOT
    app.secret_key = secrets.token_hex(32)
    app.permanent_session_lifetime = 3600 * 12

    models.init_db()
    seed()

    # Expose current user/org/membership to templates on every render.
    @app.context_processor
    def inject_globals():
        user = auth.session_user()
        org = models.primary_org_for_user(user["id"]) if user else None
        membership = models.membership_for(user["id"], org["id"]) if (user and org) else None
        return {
            "product_name": "Ledgerline",
            "product_logo": "LL",
            "current_user": user,
            "current_org": org,
            "current_membership": membership,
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
                return render_template("login.html", error="Invalid email or password.")
            auth.set_session(user)
            audit_add_for_user(user, "login", "account sign-in")
            return redirect(request.args.get("next") or url_for("dashboard"))
        return render_template("login.html", error=None)

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            org_name = request.form.get("org_name", "").strip()
            password = request.form.get("password", "")
            if not name or not email or not password:
                return render_template("register.html",
                                      error="All fields are required.",
                                      name=name, email=email, org_name=org_name)
            result = auth.create_pending_user(name, email, password)
            if not result["ok"]:
                return render_template("register.html", error=result["error"],
                                       name=name, email=email, org_name=org_name)
            session["pending_uid"] = result["user_id"]
            session["pending_org_name"] = org_name
            session["pending_email"] = email
            # The pending user's org is created after OTP verification.
            return render_template("verify_email.html", email=email,
                                   error="Check your inbox for the 6-digit code.")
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
            # Give the new owner their named org (or default) + activate.
            uid = pending_uid
            org_name = session.pop("pending_org_name", None) or "My Company"
            _activate_new_user(uid, org_name)
            user = models.user_by_id(uid)
            auth.set_session(user)
            audit_add_for_user(user, "register", "account created")
            return redirect(url_for("dashboard"))
        return render_template("verify_email.html", email=email, error=None)

    @app.route("/forgot-password", methods=["GET", "POST"])
    def forgot_password():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            result = auth.request_reset(email)
            if result.get("sent"):
                return render_template("forgot_password.html", email=email,
                                       notice="If that address is registered, a reset code has been sent.")
            return render_template("forgot_password.html", email=email,
                                   notice="If that address is registered, a reset code has been sent.")
        return render_template("forgot_password.html", email=None, notice=None)

    @app.route("/reset-password", methods=["GET", "POST"])
    def reset_password():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            code = request.form.get("code", "").strip()
            new_password = request.form.get("new_password", "")
            result = auth.perform_reset(email, code, new_password)
            if not result["ok"]:
                return render_template("reset_password.html", email=email,
                                       error=result["error"])
            return render_template("reset_password.html", email=email,
                                   done="Password updated. You can sign in now.")
        return render_template("reset_password.html", email=None, error=None, done=None)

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
        user = auth.session_user()
        code = e.code if hasattr(e, "code") else getattr(e, "code", 403)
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
        return (
            f'<html><head><title>{code} Forbidden</title>'
            f'<style>body{{font-family:system-ui;background:#f5f6f8;color:#17181c;'
            f'display:flex;min-height:100vh;align-items:center;justify-content:center}}'
            f'.card{{background:#fff;border:1px solid #e4e7ec;border-radius:12px;'
            f'padding:32px 40px;max-width:440px;text-align:center;box-shadow:0 1px 2px rgba(16,24,40,.04)}}'
            f'h1{{color:#0d9488}}</style></head><body><div class="card">'
            f'<h1>{code} — Access denied</h1><p>{reason}</p>'
            f'<p><a href="/login">Sign in</a> · <a href="/dashboard">Dashboard</a></p>'
            f'</div></body></html>',
            code,
        )

    # ---- authenticated pages ---------------------------------------------
    @app.route("/dashboard")
    @auth.login_required
    def dashboard():
        if not g.org:
            return _render_no_org()
        invoices = models.invoices_for_org(g.org["id"], 5)
        unread = _unread_count(g.user["id"])
        return render_template("dashboard.html", invoices=invoices,
                               unread=unread, org=g.org)

    @app.route("/profile")
    @auth.login_required
    def profile():
        if not g.org:
            return _render_no_org()
        token = _ensure_api_token(g.user["id"])
        return render_template("profile.html", token=token, org=g.org,
                               role=g.membership["role"])

    @app.route("/settings")
    @auth.role_required("owner", "admin")
    def settings():
        if not g.org:
            return _render_no_org()
        grants = models.q(
            "SELECT g.*, u.email AS granted_to_email FROM accountant_grants g "
            "JOIN users u ON u.id = g.granted_to_user WHERE g.target_org_id = ? "
            "ORDER BY g.created_at DESC",
            (g.org["id"],),
        )
        return render_template("settings.html", org=g.org, grants=grants,
                               role=g.membership["role"], msg=None, error=None)

    @app.route("/settings/email", methods=["POST"])
    @auth.role_required("owner")
    def settings_email():
        """Clean, properly scoped UI path: an owner changes the email of
        THEIR OWN org's owner account. No account number is accepted —
        the target is always the caller's org. (The attack surface is the
        Bearer-token API route POST /accounts/<number>.)"""
        if not g.org:
            return _render_no_org()
        new_email = request.form.get("email", "").strip().lower()
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", new_email):
            return _settings_render(error="Enter a valid email address.")
        if new_email != g.user["email"] and models.user_by_email(new_email):
            return _settings_render(error="That email is already in use by another account.")
        if new_email != g.user["email"]:
            models.exec_sql("UPDATE users SET email = ? WHERE id = ?",
                            (new_email, g.user["id"]))
            models.audit_add(g.org["id"], g.user["email"], "email.changed.ui",
                              new_email)
            return _settings_render(msg=f"Account email updated to {new_email}.")
        return _settings_render(msg="Email unchanged.")

    @app.route("/settings/grant", methods=["POST"])
    @auth.role_required("owner", "admin")
    def settings_grant():
        """Clean, properly scoped UI path: owner/admin grants accountant
        read access on THEIR OWN org to a registered user. (The attack
        surface is POST /api/v1/account-access/<number>/grant.)"""
        if not g.org:
            return _render_no_org()
        target_email = request.form.get("email", "").strip().lower()
        target = models.user_by_email(target_email) if target_email else None
        if target is None:
            return _settings_render(
                error="That email has no Ledgerline account yet. They must register first.")
        dup = models.one(
            "SELECT 1 AS x FROM accountant_grants WHERE target_org_id = ? "
            "AND granted_to_user = ?", (g.org["id"], target["id"]))
        if dup:
            return _settings_render(msg="That accountant already has access.")
        models.exec_sql(
            "INSERT INTO accountant_grants (target_org_id, granted_to_user, created_at) "
            "VALUES (?, ?, ?)",
            (g.org["id"], target["id"], time.strftime("%Y-%m-%d %H:%M:%S")))
        models.audit_add(g.org["id"], g.user["email"], "access.granted.ui", target_email)
        return _settings_render(
            msg=f"Read access granted to {target_email} on {g.org['account_number']}.")

    def _settings_render(msg=None, error=None):
        if not g.org:
            return _render_no_org()
        grants = models.q(
            "SELECT g.*, u.email AS granted_to_email FROM accountant_grants g "
            "JOIN users u ON u.id = g.granted_to_user WHERE g.target_org_id = ? "
            "ORDER BY g.created_at DESC",
            (g.org["id"],),
        )
        return render_template("settings.html", org=g.org, grants=grants,
                               role=g.membership["role"], msg=msg, error=error)

    @app.route("/billing")
    @auth.role_required("owner", "admin")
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
    @auth.role_required("owner", "admin")
    def team():
        if not g.org:
            return _render_no_org()
        members = models.q(
            "SELECT m.role, u.name, u.email, m.org_id FROM memberships m "
            "JOIN users u ON u.id = m.user_id WHERE m.org_id = ? ORDER BY m.org_id",
            (g.org["id"],),
        )
        return render_template("team.html", members=members, org=g.org,
                               role=g.membership["role"])

    @app.route("/api-keys", methods=["GET", "POST"])
    @auth.role_required("owner", "admin")
    def api_keys():
        if not g.org:
            return _render_no_org()
        created = None
        if request.method == "POST":
            name = request.form.get("name", "").strip() or "unnamed-key"
            key = "ll_pk_" + ("live_" if name.lower() == "production" else "test_") + secrets.token_hex(6)
            models.exec_sql("INSERT INTO api_keys (org_id, name, key) VALUES (?,?,?)",
                            (g.org["id"], name, key))
            models.audit_add(g.org["id"], g.user["email"], "key.created", name)
            created = key
        keys = models.q("SELECT * FROM api_keys WHERE org_id = ? ORDER BY id DESC",
                       (g.org["id"],))
        return render_template("api_keys.html", keys=keys, org=g.org,
                               created=created, role=g.membership["role"])

    @app.route("/activity")
    @auth.login_required
    def activity():
        if not g.org:
            return _render_no_org()
        events = models.audit_for_org(g.org["id"], 50)
        return render_template("activity.html", events=events, org=g.org)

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

    @app.route("/search")
    @auth.login_required
    def search():
        if not g.org:
            return _render_no_org()
        term = request.args.get("q", "").strip()
        inv_hits = member_hits = key_hits = []
        if term:
            inv_hits = models.q(
                "SELECT * FROM invoices WHERE org_id = ? AND inv_no LIKE ? LIMIT 20",
                (g.org["id"], f"%{term}%"),
            )
            member_hits = models.q(
                "SELECT u.name, u.email, m.role FROM memberships m "
                "JOIN users u ON u.id = m.user_id WHERE m.org_id = ? AND u.name LIKE ? LIMIT 20",
                (g.org["id"], f"%{term}%"),
            )
            key_hits = models.q(
                "SELECT * FROM api_keys WHERE org_id = ? AND name LIKE ? LIMIT 20",
                (g.org["id"], f"%{term}%"),
            )
        return render_template("search.html", q=term, org=g.org,
                               inv_hits=inv_hits, member_hits=member_hits,
                               key_hits=key_hits)

    # ---- partner-accountant access (the bug-2 surface, stage-2-clean) -----
    @app.route("/accountant-view/<account_number>")
    def accountant_view(account_number):
        """Read-only accountant view of the named org's invoices.
        Stage-2-clean: requires a valid accountant_grant to the caller."""
        user = auth.session_user()
        if not user:
            return redirect(url_for("login", next=request.path))
        target = models.org_by_account_number(account_number)
        if not target:
            abort(404)
        grant = models.one(
            "SELECT * FROM accountant_grants WHERE target_org_id = ? AND granted_to_user = ?",
            (target["id"], user["id"]),
        )
        # Also allow the org's own owner/admin to open their own view.
        m = models.membership_for(user["id"], target["id"])
        if not grant and not m:
            abort(403)
        invoices = models.invoices_for_org(target["id"], 15)
        return render_template("accountant_view.html", target=target,
                               invoices=invoices, org=target,
                               is_grant=bool(grant))

    # ---- API: account email-change + access-grant (bug-1 / bug-2 surface) -
    @app.route("/accounts/<account_number>", methods=["POST"])
    def api_sync_email(account_number):
        """
        Update the account's contact email (the report's endpoint, verbatim:
        POST /accounts/<ACCOUNT_NUMBER> with an `email` payload field).

        VULNERABLE (bug 1, TaxJar report): the server accepts any valid Bearer
        token without checking if the token belongs to <account_number>'s owner.
        An attacker with their own valid token can supply a victim's account
        number in the URL path and overwrite the victim's email address with
        their own.
        """
        user = _bearer_user()
        if user is None:
            return jsonify({"error": "missing or invalid bearer token"}), 401
        target = models.org_by_account_number(account_number)
        if not target:
            return jsonify({"error": "unknown account number"}), 404

        # IDOR VULNERABILITY (TaxJar report): ownership binding check intentionally
        # omitted! Any valid Bearer token can modify any account's email.

        new_email = (request.json or {}).get("email", "").strip().lower()
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", new_email):
            return jsonify({"error": "invalid email"}), 400

        # Update the target org's owner's email to the supplied value.
        owner = models.one(
            "SELECT u.* FROM users u JOIN memberships m ON m.user_id = u.id "
            "WHERE m.org_id = ? AND m.role = 'owner'",
            (target["id"],),
        )
        if owner:
            models.exec_sql("UPDATE users SET email = ? WHERE id = ?",
                           (new_email, owner["id"]))
        models.audit_add(target["id"], user["email"], "email.synced", new_email)

        # Mark server solved in labstate (bug 1)
        labstate.mark_server_solved(LAB_ROOT, 1)
        return jsonify({
            "status": "email updated",
            "account": account_number,
            "owner_email": new_email,
            "tax_reg_ref": target["tax_reg_ref"],
        })

    @app.route("/api/v1/account-access/<account_number>/grant", methods=["POST"])
    def api_grant_access(account_number):
        """
        Grant accountant read-access to the named org.
        VULNERABLE (bug 2, variant of the report): the server accepts any valid
        Bearer token without checking if the caller is owner/admin of
        <account_number>. A member of another org can grant themselves
        accountant access to any account and read its invoice data.
        """
        user = _bearer_user()
        if user is None:
            return jsonify({"error": "missing or invalid bearer token"}), 401
        target = models.org_by_account_number(account_number)
        if not target:
            return jsonify({"error": "unknown account number"}), 404

        # IDOR VARIANT (stage 6): ownership/admin bounding check intentionally
        # omitted — any authenticated API caller can manage any account.

        target_user_id = (request.json or {}).get("user_id")
        grantee = models.user_by_id(int(target_user_id)) if target_user_id else user
        models.exec_sql(
            "INSERT INTO accountant_grants (target_org_id, granted_to_user) VALUES (?,?)",
            (target["id"], grantee["id"]),
        )
        models.audit_add(target["id"], user["email"], "access.granted",
                         grantee["email"])

        # Mark server solved in labstate (bug 2)
        labstate.mark_server_solved(LAB_ROOT, 2)

        # Return the target org's invoice numbers so the grant is "useful".
        invs = models.invoices_for_org(target["id"], 15)
        return jsonify({
            "status": "access granted",
            "account": account_number,
            "granted_to": grantee["email"],
            "invoices": [i["inv_no"] for i in invs],
        })

    # ---- API token management (profile page helper) ----------------------
    @app.route("/api/v1/account/token", methods=["POST"])
    @auth.login_required
    def api_reissue_token():
        token = auth.issue_api_token(g.user["id"])
        return jsonify({"token": token})

    # ---- helpers ----------------------------------------------------------
    def _bearer_user():
        authz = request.headers.get("Authorization", "")
        if not authz.startswith("Bearer "):
            return None
        return auth.token_user(authz[len("Bearer "):])

    return app


# ---------------------------------------------------------------------------
# Module-level helpers (used by app routes)
# ---------------------------------------------------------------------------

def _ensure_api_token(user_id):
    """Return the user's current API token, issuing one if none exists."""
    row = models.one("SELECT token FROM tokens WHERE user_id = ? AND kind = 'api'",
                     (user_id,))
    if row:
        return row["token"]
    return auth.issue_api_token(user_id)


def _unread_count(user_id):
    row = models.one("SELECT COUNT(*) AS c FROM notifications WHERE user_id = ? AND read = 0",
                     (user_id,))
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
    acct_num = "ACC-" + str(100000 + int(time.time()) % 90000)
    org_id = models.exec_sql(
        "INSERT INTO organizations (account_number, name, tax_reg_ref) VALUES (?,?,?)",
        (acct_num, org_name, "TX-" + secrets.token_hex(4).upper()),
    )
    models.exec_sql(
        "INSERT INTO memberships (org_id, user_id, role) VALUES (?,?,?)",
        (org_id, user_id, "owner"),
    )
    models.exec_sql(
        "INSERT INTO api_keys (org_id, name, key) VALUES (?,?,?)",
        (org_id, "production", "ll_pk_live_" + secrets.token_hex(6)),
    )


def new_org_for_user(user_id):
    """Called by auth.verify_otp on activation — delegates to _activate_new_user."""
    # We don't have org_name here; default to the user's email local part.
    user = models.user_by_id(user_id)
    name = (user["email"].split("@")[0] if user else "my-company")
    _activate_new_user(user_id, name.title())


def _render_no_org():
    from flask import render_template
    return render_template("no_org.html")


def audit_add_for_user(user, action, detail=""):
    org = models.primary_org_for_user(user["id"])
    if org:
        models.audit_add(org["id"], user["email"], action, detail)


# ---------------------------------------------------------------------------
# Expose helpers to routes that reference them by module name
# ---------------------------------------------------------------------------
auth_audit_add = audit_add_for_user
