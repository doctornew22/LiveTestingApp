"""
Trueline Service Desk — authentication, registration verification and
organization invitations.

Passwords are hashed with werkzeug.security. Email verification codes and
invite codes are stored only as sha256 hashes and expire after a fixed TTL.
"""
import functools
import re
import secrets
from datetime import datetime, timedelta

from flask import abort, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

import mockmail
import models

OTP_TTL_SECONDS = 600          # 10 minutes for email verification
INVITE_TTL_SECONDS = 60 * 60 * 48  # 48 hours for team invitations

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _now():
    return datetime.utcnow()


def _expiry(seconds):
    return (_now() + timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S")


def _expired(ts):
    try:
        return datetime.strptime(ts[:19], "%Y-%m-%d %H:%M:%S") < _now()
    except (TypeError, ValueError):
        return True


def generate_code():
    return f"{secrets.randbelow(1000000):06d}"


def valid_email(email):
    return bool(_EMAIL_RE.match((email or "").strip()))


# ---------------------------------------------------------------------------
# Decorators
# ---------------------------------------------------------------------------

def session_user():
    uid = session.get("uid")
    if uid is None:
        return None
    user = models.user_by_id(uid)
    if not user or not user["active"]:
        session.pop("uid", None)
        return None
    return user


def current_membership():
    user = session_user()
    if not user:
        return None, None
    org = models.primary_org_for_user(user["id"])
    if not org:
        return user, None
    membership = models.membership_for(user["id"], org["id"])
    return user, membership


def _attach_g(user):
    g.user = user
    org = models.primary_org_for_user(user["id"])
    g.org = org
    g.role = models.membership_for(user["id"], org["id"])["role"] if org else None


def login_required(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        user = session_user()
        if not user:
            return redirect(url_for("login", next=request.full_path if request.query_string else request.path))
        _attach_g(user)
        if not g.get("org"):
            return render_template("no_org.html"), 200
        return fn(*args, **kwargs)
    return wrapper


def role_required(*roles):
    """Allow only members holding one of the given roles in their primary org."""
    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            user = session_user()
            if not user:
                return abort(401)
            _attach_g(user)
            org = g.get("org")
            if not org:
                return abort(403)
            membership = models.membership_for(user["id"], org["id"])
            if not membership or membership["role"] not in roles:
                return abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def platform_admin_required(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        user = session_user()
        if not user:
            return abort(401)
        if not user.get("is_platform_admin"):
            return abort(403)
        _attach_g(user)
        return fn(*args, **kwargs)
    return wrapper


# ---------------------------------------------------------------------------
# Registration + email verification
# ---------------------------------------------------------------------------

def register_pending(name, email, password, org_name, lab_root):
    name = (name or "").strip()
    email = (email or "").strip().lower()
    org_name = (org_name or "").strip()
    if not name or not email or not password or not org_name:
        return {"ok": False, "error": "All fields are required."}
    if not valid_email(email):
        return {"ok": False, "error": "Enter a valid work email address."}
    if len(password) < 8:
        return {"ok": False, "error": "Password must be at least 8 characters."}
    if len(org_name) < 2:
        return {"ok": False, "error": "Organization name must be at least 2 characters."}
    if models.user_by_email(email):
        return {"ok": False, "error": "An account with this email already exists. Sign in instead."}
    pending_invite = models.pending_invite_for(email)
    if pending_invite:
        org = models.org_by_id(pending_invite["org_id"])
        return {
            "ok": False,
            "error": f"You have a pending invitation to join {org['name']}. Use the invitation link in your inbox or accept it from the Accept invitation page.",
            "has_invite": True,
        }
    code = generate_code()
    models.upsert_pending(email, name, generate_password_hash(password), org_name, models.hash_token(code), _expiry(OTP_TTL_SECONDS))
    mockmail.send(
        lab_root,
        email,
        "Verify your Trueline Service Desk account",
        "Welcome to Trueline Service Desk. Enter the verification code below to activate your workspace. It expires in 10 minutes.",
        code=code,
    )
    return {"ok": True, "email": email}


def verify_email_code(email, code, lab_root):
    email = (email or "").strip().lower()
    code = (code or "").strip()
    pending = models.pending_by_email(email)
    if not pending:
        return {"ok": False, "error": "No pending registration was found for that email. Please register again."}
    if _expired(pending["expires_at"]):
        models.delete_pending(email)
        return {"ok": False, "error": "That verification code has expired. Please register again to receive a new code."}
    if models.hash_token(code) != pending["code_hash"]:
        return {"ok": False, "error": "Incorrect verification code. Check the 6-digit code in your inbox and try again."}
    org_id, slug = models.create_org(pending["org_name"], plan="Business", billing_email=email, seats=25)
    personnel_id = f"TL-{secrets.randbelow(9000) + 1000}-{secrets.randbelow(9000) + 1000}"
    uid = models.create_user(pending["name"], email, pending["password_hash"], personnel_id=personnel_id, title="Workspace Owner", active=1)
    models.add_membership(org_id, uid, "owner")
    models.delete_pending(email)
    models.log_activity(org_id, uid, "Created organization", f"{pending['org_name']} registered on Trueline Service Desk")
    models.notify(uid, "Welcome to Trueline Service Desk", f"Your workspace {pending['org_name']} is ready. Start by logging a ticket or inviting your team.")
    return {"ok": True, "user_id": uid, "org_id": org_id}


# ---------------------------------------------------------------------------
# Login
# ---------------------------------------------------------------------------

def authenticate(email, password):
    email = (email or "").strip().lower()
    password = password or ""
    if not email or not password:
        return {"ok": False, "error": "Enter your email and password."}
    user = models.user_by_email(email)
    if not user:
        pending = models.pending_by_email(email)
        if pending:
            return {"ok": False, "error": "This email is not verified yet. Enter the code from your inbox on the verification page.", "needs_verify": True, "email": email}
        return {"ok": False, "error": "Invalid email or password."}
    if not user["active"]:
        return {"ok": False, "error": "This account is not active yet."}
    if not check_password_hash(user["password_hash"], password):
        return {"ok": False, "error": "Invalid email or password."}
    return {"ok": True, "user": user}


# ---------------------------------------------------------------------------
# Invitations
# ---------------------------------------------------------------------------

def _send_invite_mail(lab_root, base_url, org, email, role, token, code):
    link = base_url.rstrip("/") + url_for("accept_invite", token=token)
    role_label = models.ROLE_LABELS.get(role, role)
    mockmail.send(
        lab_root,
        email,
        f"You're invited to join {org['name']} on Trueline Service Desk",
        f"{org['name']} invited you to join as {role_label}.\n\nAccept your invitation: {link}\n\nOr open the Accept invitation page and enter this code:",
        code=code,
    )


def send_invite(org, email, role, invited_by, lab_root, base_url):
    email = (email or "").strip().lower()
    if not valid_email(email):
        return {"ok": False, "error": "Enter a valid email address."}
    if role not in ("admin", "agent", "member"):
        return {"ok": False, "error": "Choose a valid role (Admin, Agent, or Requester)."}
    existing = models.user_by_email(email)
    if existing and models.membership_for(existing["id"], org["id"]):
        return {"ok": False, "error": "That person is already a member of this organization."}
    token = secrets.token_urlsafe(24)
    code = generate_code()
    expires = _expiry(INVITE_TTL_SECONDS)
    pending = models.pending_invite_for(email, org.id if hasattr(org, "id") else org["id"])
    org_id = org["id"]
    if pending:
        models.replace_invite_token(pending["id"], token, models.hash_token(code), expires)
        resent = True
        invite_id = pending["id"]
    else:
        invite_id = models.create_invite(org_id, email, role, token, models.hash_token(code), expires, invited_by)
        resent = False
    _send_invite_mail(lab_root, base_url, org, email, role, token, code)
    models.log_activity(org_id, invited_by, "Invited team member", f"Invitation sent to {email} as {models.ROLE_LABELS.get(role, role)}")
    return {"ok": True, "resent": resent, "email": email, "role": role, "invite_id": invite_id}


def resend_invite(invite, invited_by, lab_root, base_url):
    org = models.org_by_id(invite["org_id"])
    token = secrets.token_urlsafe(24)
    code = generate_code()
    expires = _expiry(INVITE_TTL_SECONDS)
    models.replace_invite_token(invite["id"], token, models.hash_token(code), expires)
    _send_invite_mail(lab_root, base_url, org, invite["email"], invite["role"], token, code)
    models.log_activity(org["id"], invited_by, "Resent team invitation", f"Previous link and code invalidated for {invite['email']}")
    return {"ok": True}


def invite_code_to_token(email, code):
    email = (email or "").strip().lower()
    code = (code or "").strip()
    if not email or not code:
        return {"ok": False, "error": "Enter your email address and the invitation code from your inbox."}
    invite = models.pending_invite_for(email)
    if not invite:
        return {"ok": False, "error": "No pending invitation was found for that email."}
    if _expired(invite["expires_at"]):
        return {"ok": False, "error": "That invitation has expired. Ask your administrator to resend it."}
    if models.hash_token(code) != invite["code_hash"]:
        return {"ok": False, "error": "Incorrect email or invitation code. Check the latest message in your inbox and try again."}
    return {"ok": True, "token": invite["token"]}


def find_invite(token):
    invite = models.invite_by_token(token or "")
    if not invite:
        return None, {"ok": False, "error": "This invitation link is invalid or has been replaced by a newer one."}, None
    if invite["status"] != "pending":
        return None, {"ok": False, "error": "This invitation has already been used or revoked."}, None
    if _expired(invite["expires_at"]):
        return None, {"ok": False, "error": "This invitation has expired. Ask your administrator to resend it."}, None
    org = models.org_by_id(invite["org_id"])
    return invite, None, org


def accept_invite(invite, org, name, password, current_user, lab_root):
    existing = models.user_by_email(invite["email"])
    if existing:
        if not current_user or current_user["id"] != existing["id"]:
            return {"ok": False, "needs_login": True, "error": f"Sign in as {invite['email']} to accept this invitation."}
        if models.membership_for(existing["id"], org["id"]):
            models.mark_invite_accepted(invite["id"])
            return {"ok": False, "error": "You are already a member of this organization."}
        models.add_membership(org["id"], existing["id"], invite["role"])
        models.mark_invite_accepted(invite["id"])
        models.log_activity(org["id"], existing["id"], "Accepted invitation", f"Joined as {models.ROLE_LABELS.get(invite['role'], invite['role'])}")
        models.notify(existing["id"], f"You joined {org['name']}", f"Your role is {models.ROLE_LABELS.get(invite['role'], invite['role'])}.")
        return {"ok": True, "user_id": existing["id"], "org_id": org["id"], "joined_existing": True}
    name = (name or "").strip()
    password = password or ""
    if not name:
        return {"ok": False, "error": "Enter your full name to set up your account."}
    if len(password) < 8:
        return {"ok": False, "error": "Password must be at least 8 characters."}
    personnel_id = f"TL-{secrets.randbelow(9000) + 1000}-{secrets.randbelow(9000) + 1000}"
    uid = models.create_user(name, invite["email"], generate_password_hash(password), personnel_id=personnel_id, title="", active=1)
    models.add_membership(org["id"], uid, invite["role"])
    models.mark_invite_accepted(invite["id"])
    models.log_activity(org["id"], uid, "Accepted invitation", f"Joined as {models.ROLE_LABELS.get(invite['role'], invite['role'])}")
    models.notify(uid, f"Welcome to {org['name']}", f"You joined Trueline Service Desk as {models.ROLE_LABELS.get(invite['role'], invite['role'])}.")
    return {"ok": True, "user_id": uid, "org_id": org["id"], "joined_existing": False}
