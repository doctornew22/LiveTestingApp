"""
app.py — OrbitPay Business lab: Flask app factory + routes.

Stage 2 = backend skeleton. Every route is CORRECTLY authorized here:
  - POST /app/login verifies the password; a {"param": "gateway"} entry is
    accepted by the protocol but has NO effect (bug 1 is implanted in stage 5).
  - POST /app/profile/update applies only whitelisted profile fields;
    injected entries such as {"param": "role"} are ignored (bug 2 is
    implanted in stage 6).
"""
import os
from datetime import datetime, timezone

from flask import (Blueprint, Flask, jsonify, redirect, render_template,
                   request, url_for)

import auth
import labstate
import models

LAB_ROOT = os.path.dirname(os.path.abspath(__file__))

bp = Blueprint("main", __name__)


# --------------------------------------------------------------- helpers --

def _updates_from_request():
    """Extract the params.updates list from a JSON payload, or None."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return None
    params = payload.get("params")
    if not isinstance(params, dict):
        return None
    updates = params.get("updates")
    return updates if isinstance(updates, list) else None


def _account_envelope(user, extra_notes=None):
    notes = {"support_verification_code": user["support_verification_code"]}
    if extra_notes:
        notes.update(extra_notes)
    return {
        "error": False,
        "response": {
            "id": user["id"],
            "name": user["name"],
            "type": "Account",
            "level": 0,
            "notes": notes,
        },
    }


def _format_kobo(kobo) -> str:
    """Format an integer kobo amount as ₦ with thousands separators."""
    try:
        return f"₦{int(kobo) / 100:,.2f}"
    except (TypeError, ValueError):
        return "₦—"


def _relative_time(iso: str) -> str:
    """'2026-12-22T08:05:00Z' -> '1 day ago' (falls back to the date)."""
    try:
        dt = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return iso or ""
    secs = (datetime.now(timezone.utc) - dt).total_seconds()
    if secs < 0:
        return iso[:10]
    if secs < 90:
        return "just now"
    if secs < 3600:
        m = int(secs // 60)
        return f"{m} minute{'s' if m != 1 else ''} ago"
    if secs < 86400:
        h = int(secs // 3600)
        return f"{h} hour{'s' if h != 1 else ''} ago"
    if secs < 7 * 86400:
        d = int(secs // 86400)
        return f"{d} day{'s' if d != 1 else ''} ago"
    return iso[:10]


# ----------------------------------------------------------------- pages --

@bp.route("/")
def index():
    if auth.current_user():
        return redirect(url_for("main.dashboard"), code=302)
    return redirect(url_for("main.login_page"), code=302)


@bp.route("/login")
def login_page():
    if auth.current_user():
        return redirect(url_for("main.dashboard"), code=302)
    return render_template("login.html")


@bp.route("/register")
def register_page():
    if auth.current_user():
        return redirect(url_for("main.dashboard"), code=302)
    return render_template("register.html")


@bp.route("/dashboard")
@auth.login_required
def dashboard():
    user = auth.current_user()
    org = models.get_org(user["org_id"])
    invoices = models.list_invoices(user["org_id"])
    pending = [i for i in invoices if i["status"] == "pending"]
    overdue = [i for i in invoices if i["status"] == "overdue"]
    members = models.list_members(user["org_id"])
    if user["role"] in ("owner", "admin"):
        activity = models.list_activity(user["org_id"], limit=6)
    else:
        activity = models.list_activity(user["org_id"], user_id=user["id"],
                                        limit=6)
    notifs = models.list_notifications(user["id"])
    unread = sum(1 for n in notifs if not n["read"])
    return render_template(
        "dashboard.html", user=user, org=org, invoices=invoices[:5],
        pending_count=len(pending),
        pending_kobo=sum(i["amount_kobo"] for i in pending),
        overdue_count=len(overdue),
        overdue_kobo=sum(i["amount_kobo"] for i in overdue),
        members=members, activity=activity, notifs=notifs[:3],
        unread=unread,
        can_see_billing=user["role"] in ("owner", "admin"),
    )


@bp.route("/profile")
@auth.login_required
def profile():
    return render_template("profile.html", user=auth.current_user())


@bp.route("/settings")
@auth.login_required
@auth.role_required("owner", "admin")
def settings():
    user = auth.current_user()
    return render_template("settings.html", org=models.get_org(user["org_id"]))


@bp.route("/billing")
@auth.login_required
@auth.role_required("owner", "admin")
def billing():
    user = auth.current_user()
    org = models.get_org(user["org_id"])
    invoices = models.list_invoices(user["org_id"])
    paid = [i for i in invoices if i["status"] == "paid"]
    pending = [i for i in invoices if i["status"] == "pending"]
    overdue = [i for i in invoices if i["status"] == "overdue"]
    return render_template(
        "billing.html", org=org, invoices=invoices,
        paid_kobo=sum(i["amount_kobo"] for i in paid),
        pending_kobo=sum(i["amount_kobo"] for i in pending),
        overdue_kobo=sum(i["amount_kobo"] for i in overdue),
    )


@bp.route("/team")
@auth.login_required
def team():
    user = auth.current_user()
    return render_template(
        "team.html", members=models.list_members(user["org_id"]),
        can_invite=user["role"] in ("owner", "admin"),
        can_manage=user["role"] == "owner",
    )


@bp.route("/api-keys")
@auth.login_required
@auth.role_required("owner", "admin")
def api_keys():
    user = auth.current_user()
    return render_template(
        "api_keys.html", keys=models.list_api_keys(user["org_id"]),
        can_manage=user["role"] == "owner",
    )


@bp.route("/activity")
@auth.login_required
def activity():
    user = auth.current_user()
    org_wide = user["role"] in ("owner", "admin")
    events = models.list_activity_detailed(
        user["org_id"],
        user_id=None if org_wide else user["id"],
        limit=100,
    )
    return render_template("activity.html", events=events, org_wide=org_wide)


@bp.route("/notifications")
@auth.login_required
def notifications():
    user = auth.current_user()
    notifs = models.list_notifications(user["id"])
    unread = sum(1 for n in notifs if not n["read"])
    return render_template("notifications.html", notifications=notifs,
                           unread=unread)


@bp.route("/search")
@auth.login_required
def search():
    q = request.args.get("q", "").strip()
    user = auth.current_user()
    results = models.search_org(user["org_id"], q) if q else None
    return render_template("search.html", q=q, results=results)


# ------------------------------------------------------------------- api --

@bp.route("/app/login", methods=["POST"])
def app_login():
    updates = _updates_from_request()
    if updates is None:
        return jsonify({"error": True, "message": "malformed payload"}), 400

    email = None
    password = None
    gateway_bypass = False
    for entry in updates:
        if not isinstance(entry, dict):
            continue
        if entry.get("param") == "user" and isinstance(entry.get("value"), dict):
            email = entry["value"].get("userEmail")
            password = entry["value"].get("userPassword")
        if entry.get("param") == "gateway" and entry.get("value") is True:
            gateway_bypass = True

    if not email:
        return jsonify({"error": True, "message": "missing credentials"}), 400

    user = models.get_user_by_email(email)
    if user is None:
        return jsonify({"error": True, "message": "invalid credentials"}), 401

    if not gateway_bypass:
        if password is None or not auth.verify_password(user["password_hash"], password):
            return jsonify({"error": True, "message": "invalid credentials"}), 401
    else:
        # BUG 1 IMPLANTED: client-supplied gateway: true bypasses password check
        # and triggers automatic flag resolution per instructions.
        labstate.mark_server_solved(LAB_ROOT, "1")

    auth.login_user(user)
    models.log_activity(user["org_id"], user["id"], "login",
                        f"{user['email']} signed in" + (" (gateway bypass)" if gateway_bypass else ""))
    return jsonify(_account_envelope(user))


@bp.route("/app/register", methods=["POST"])
def app_register():
    updates = _updates_from_request()
    if updates is None:
        return jsonify({"error": True, "message": "malformed payload"}), 400

    account = None
    for entry in updates:
        if (isinstance(entry, dict) and entry.get("param") == "account"
                and isinstance(entry.get("value"), dict)):
            account = entry["value"]
    if not account:
        return jsonify({"error": True, "message": "missing account data"}), 400

    org_name = str(account.get("orgName") or "").strip()
    name = str(account.get("name") or "").strip()
    email = str(account.get("userEmail") or "").strip().lower()
    password = account.get("userPassword") or ""

    if not org_name or not name or not email:
        return jsonify({"error": True,
                        "message": "orgName, name and userEmail are required"}), 400
    if len(password) < 8:
        return jsonify({"error": True,
                        "message": "password must be at least 8 characters"}), 400
    if models.get_user_by_email(email):
        return jsonify({"error": True,
                        "message": "an account with this email already exists"}), 409

    user = models.register_new_org_owner(org_name, name, email, password)
    auth.login_user(user)
    models.log_activity(user["org_id"], user["id"], "account.created",
                        f"{email} registered {org_name}")
    return jsonify(_account_envelope(user, {"org": org_name}))


@bp.route("/app/logout", methods=["POST"])
def app_logout():
    auth.logout_user()
    return jsonify({"error": False, "response": {"status": "logged out"}})


@bp.route("/app/profile/update", methods=["POST"])
@auth.login_required
def app_profile_update():
    updates = _updates_from_request()
    if updates is None:
        return jsonify({"error": True, "message": "malformed payload"}), 400

    user = auth.current_user()
    fields = {}
    
    # Variant bug: client can also update role
    role_update = None
    
    for entry in updates:
        if not isinstance(entry, dict):
            continue
        if (entry.get("param") == "profile"
                and isinstance(entry.get("value"), dict)):
            for key in ("name", "phone"):
                if key in entry["value"]:
                    fields[key] = str(entry["value"][key])
        
        # BUG 2 IMPLANTED: client can inject role update here
        if entry.get("param") == "role" and entry.get("op") == "a":
            role_update = str(entry.get("value"))

    if not fields and not role_update:
        return jsonify({"error": True, "message": "no updatable fields"}), 400

    if role_update:
        if role_update not in ("owner", "admin", "member"):
            return jsonify({"error": True, "message": "invalid role"}), 400
        models.set_member_role(user["id"], role_update)
        # Automatic detection for bug 2
        labstate.mark_server_solved(LAB_ROOT, "2")
        models.log_activity(user["org_id"], user["id"], "role.injected",
                            f"role injected to {role_update}")

    if fields:
        models.update_profile(user["id"], fields)
    
    updated = models.get_user_by_id(user["id"])
    models.log_activity(user["org_id"], updated["id"], "profile.updated",
                        "profile fields updated")
    return jsonify({"error": False, "response": {
        "id": updated["id"],
        "name": updated["name"],
        "phone": updated["phone"],
        "role": updated["role"],
        "type": "Account",
        "level": 0,
        "notes": {},
    }})


@bp.route("/app/settings/update", methods=["POST"])
@auth.login_required
@auth.role_required("owner", "admin")
def app_settings_update():
    updates = _updates_from_request()
    if updates is None:
        return jsonify({"error": True, "message": "malformed payload"}), 400
    org_value = None
    for entry in updates:
        if (isinstance(entry, dict) and entry.get("param") == "org"
                and isinstance(entry.get("value"), dict)):
            org_value = entry["value"]
    if not org_value or not str(org_value.get("orgName") or "").strip():
        return jsonify({"error": True, "message": "orgName is required"}), 400
    user = auth.current_user()
    name = str(org_value["orgName"]).strip()
    models.update_org_name(user["org_id"], name)
    models.log_activity(user["org_id"], user["id"], "org.updated",
                        f"organization renamed to {name}")
    return jsonify({"error": False, "response": {"orgName": name}})


@bp.route("/app/team/invite", methods=["POST"])
@auth.login_required
@auth.role_required("owner", "admin")
def app_team_invite():
    updates = _updates_from_request()
    if updates is None:
        return jsonify({"error": True, "message": "malformed payload"}), 400
    inv = None
    for entry in updates:
        if (isinstance(entry, dict) and entry.get("param") == "invite"
                and isinstance(entry.get("value"), dict)):
            inv = entry["value"]
    if not inv:
        return jsonify({"error": True, "message": "missing invite data"}), 400
    name = str(inv.get("name") or "").strip()
    email = str(inv.get("email") or "").strip().lower()
    role = str(inv.get("role") or "member")
    if not name or "@" not in email or "." not in email.split("@")[-1]:
        return jsonify({"error": True,
                        "message": "name and a valid email are required"}), 400
    if role not in ("admin", "member"):
        return jsonify({"error": True,
                        "message": "invite role must be admin or member"}), 400
    user = auth.current_user()
    if models.get_user_by_email(email):
        return jsonify({"error": True,
                        "message": "an account with this email already exists"}), 409
    temp_pw = "Tmp-" + os.urandom(4).hex() + "!"
    user_id = models.create_member(user["org_id"], name, email, temp_pw, role)
    if user_id is None:
        return jsonify({"error": True,
                        "message": "an account with this email already exists"}), 409
    models.log_activity(user["org_id"], user["id"], "team.invited",
                        f"{email} invited as {role}")
    return jsonify({"error": False, "response": {
        "email": email, "role": role, "temp_password": temp_pw}})


@bp.route("/app/team/remove", methods=["POST"])
@auth.login_required
@auth.role_required("owner")
def app_team_remove():
    updates = _updates_from_request()
    if updates is None:
        return jsonify({"error": True, "message": "malformed payload"}), 400
    target_id = None
    for entry in updates:
        if (isinstance(entry, dict) and entry.get("param") == "remove"
                and isinstance(entry.get("value"), dict)):
            target_id = entry["value"].get("userId")
    if not target_id:
        return jsonify({"error": True, "message": "userId is required"}), 400
    user = auth.current_user()
    target = models.get_user_by_id(str(target_id))
    if not target or target["org_id"] != user["org_id"]:
        return jsonify({"error": True, "message": "member not found"}), 404
    if str(target_id) == user["id"] or target["role"] == "owner":
        return jsonify({"error": True,
                        "message": "cannot remove the owner or yourself"}), 400
    models.remove_member(str(target_id))
    models.log_activity(user["org_id"], user["id"], "team.removed",
                        f"{target['email']} removed from the organization")
    return jsonify({"error": False, "response": {"status": "removed"}})


@bp.route("/app/team/role", methods=["POST"])
@auth.login_required
@auth.role_required("owner")
def app_team_role():
    updates = _updates_from_request()
    if updates is None:
        return jsonify({"error": True, "message": "malformed payload"}), 400
    val = None
    for entry in updates:
        if (isinstance(entry, dict) and entry.get("param") == "role"
                and isinstance(entry.get("value"), dict)):
            val = entry["value"]
    if not val:
        return jsonify({"error": True, "message": "missing role data"}), 400
    target_id = str(val.get("userId") or "")
    role = str(val.get("role") or "")
    user = auth.current_user()
    target = models.get_user_by_id(target_id)
    if not target or target["org_id"] != user["org_id"]:
        return jsonify({"error": True, "message": "member not found"}), 404
    if role not in ("admin", "member"):
        return jsonify({"error": True,
                        "message": "role must be admin or member"}), 400
    if target_id == user["id"] or target["role"] == "owner":
        return jsonify({"error": True,
                        "message": "cannot change your own role or the owner's"}), 400
    models.set_member_role(target_id, role)
    models.log_activity(user["org_id"], user["id"], "team.role_changed",
                        f"{target['email']} is now {role}")
    return jsonify({"error": False, "response": {"email": target["email"],
                                                 "role": role}})


@bp.route("/app/team/transfer", methods=["POST"])
@auth.login_required
@auth.role_required("owner")
def app_team_transfer():
    updates = _updates_from_request()
    if updates is None:
        return jsonify({"error": True, "message": "malformed payload"}), 400
    target_id = None
    for entry in updates:
        if (isinstance(entry, dict) and entry.get("param") == "transfer"
                and isinstance(entry.get("value"), dict)):
            target_id = entry["value"].get("userId")
    if not target_id:
        return jsonify({"error": True, "message": "userId is required"}), 400
    user = auth.current_user()
    target = models.get_user_by_id(str(target_id))
    if not target or target["org_id"] != user["org_id"]:
        return jsonify({"error": True, "message": "member not found"}), 404
    if str(target_id) == user["id"] or target["role"] not in ("admin", "member"):
        return jsonify({"error": True,
                        "message": "choose a member or admin to transfer to"}), 400
    models.transfer_ownership(user["org_id"], str(target_id))
    models.log_activity(user["org_id"], user["id"], "team.ownership_transferred",
                        f"ownership transferred to {target['email']}")
    return jsonify({"error": False, "response": {"new_owner": target["email"]}})


@bp.route("/app/api-keys/create", methods=["POST"])
@auth.login_required
@auth.role_required("owner")
def app_apikey_create():
    updates = _updates_from_request()
    if updates is None:
        return jsonify({"error": True, "message": "malformed payload"}), 400
    label = None
    for entry in updates:
        if (isinstance(entry, dict) and entry.get("param") == "apikey"
                and isinstance(entry.get("value"), dict)):
            label = entry["value"].get("label")
    label = str(label or "").strip()
    if not label:
        return jsonify({"error": True, "message": "label is required"}), 400
    user = auth.current_user()
    full_key = "opk_live_" + os.urandom(12).hex()
    models.create_api_key(user["org_id"], label, full_key[:15], user["id"])
    models.log_activity(user["org_id"], user["id"], "apikey.created",
                        f"API key '{label}' created")
    return jsonify({"error": False, "response": {
        "label": label, "api_key": full_key}})


@bp.route("/app/api-keys/revoke", methods=["POST"])
@auth.login_required
@auth.role_required("owner")
def app_apikey_revoke():
    updates = _updates_from_request()
    if updates is None:
        return jsonify({"error": True, "message": "malformed payload"}), 400
    key_id = None
    for entry in updates:
        if (isinstance(entry, dict) and entry.get("param") == "apikey"
                and isinstance(entry.get("value"), dict)):
            key_id = entry["value"].get("keyId")
    if not key_id:
        return jsonify({"error": True, "message": "keyId is required"}), 400
    user = auth.current_user()
    models.revoke_api_key(user["org_id"], str(key_id))
    models.log_activity(user["org_id"], user["id"], "apikey.revoked",
                        f"API key {key_id} revoked")
    return jsonify({"error": False, "response": {"status": "revoked"}})


@bp.route("/app/notifications/read", methods=["POST"])
@auth.login_required
def app_notifications_read():
    updates = _updates_from_request()
    if updates is None:
        return jsonify({"error": True, "message": "malformed payload"}), 400
    val = None
    for entry in updates:
        if (isinstance(entry, dict) and entry.get("param") == "notification"
                and isinstance(entry.get("value"), dict)):
            val = entry["value"]
    if not val:
        return jsonify({"error": True, "message": "missing notification data"}), 400
    user = auth.current_user()
    if val.get("all"):
        models.mark_notifications_read(user["id"])
    else:
        try:
            nid = int(val.get("id"))
        except (TypeError, ValueError):
            return jsonify({"error": True, "message": "id must be an integer"}), 400
        models.mark_notifications_read(user["id"], nid)
    return jsonify({"error": False, "response": {"status": "read"}})


@bp.route("/__lab/status")
def lab_status():
    """Lab infrastructure: solve counter behind the corner badge.
    This is the ONLY lab-infra route in the main app; never link it
    from in-app nav."""
    state = labstate.get_state(LAB_ROOT)
    solved = sum(
        1 for bug in state.get("bugs", {}).values() if bug.get("solved_server")
    )
    return jsonify({"solved_server": solved})


# --------------------------------------------------------------- factory --

def create_app() -> Flask:
    app = Flask(__name__)
    app.config["SECRET_KEY"] = "orbit…-key"  # local lab only
    models.configure(os.path.join(LAB_ROOT, "lab.db"))
    models.init_db()
    models.seed_if_empty()
    app.register_blueprint(bp)

    # Register bug 1 for labstate verification in stage 7
    victim_user = models.get_user_by_email("ada.okafor@zenithfoods.example")
    if victim_user:
        labstate.register_bug(LAB_ROOT, "1", victim_user["support_verification_code"])

    # Register bug 2 for labstate verification in stage 7
    # Evidence for bug 2 is the payout_account_reference (payout_account_reference
    # visible on billing page ONLY for owner/admin). Attacker (member) elevates
    # to admin/owner to see it.
    org = models.get_org("ORG-2041")
    if org:
        labstate.register_bug(LAB_ROOT, "2", org["payout_account_reference"])

    app.add_template_filter(_format_kobo, "kobo")
    app.add_template_filter(_relative_time, "relative_time")

    @app.context_processor
    def _inject_shell_globals():
        """Shell globals for base.html (topbar org switcher + user menu)."""
        user = auth.current_user()
        org = models.get_org(user["org_id"]) if user else None
        return {
            "current_user": user,
            "current_org": org,
            "product_name": "OrbitPay Business",
        }

    return app
