"""
VeriDock — auth layer.
Register/login/logout with werkzeug password hashing, session cookies,
@login_required, @role_required and @platform_admin_required decorators.

Also holds the (separate) Vault File Manager credential check and the
team-invitation token helpers.
"""
import functools
import hashlib
import secrets
import time

from flask import abort, current_app, redirect, request, session, url_for

import models
import mockmail
from werkzeug.security import check_password_hash, generate_password_hash

OTP_TTL_SECONDS = 600  # 10 minutes
INVITE_TTL_SECONDS = 60 * 60 * 48  # 48 hours


# ---- decorators -----------------------------------------------------------

def login_required(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        user = session_user()
        if not user:
            return redirect(url_for("login", next=request.path))
        _attach_g(user)
        return fn(*args, **kwargs)
    return wrapper


def role_required(*roles):
    """Allow only users who hold one of the given roles in their primary org."""
    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            user = session_user()
            if not user:
                return abort(401)
            _attach_g(user)
            org = models.primary_org_for_user(user["id"])
            if not org:
                return abort(403)
            membership = models.membership_for(user["id"], org["id"])
            if not membership or membership["role"] not in roles:
                return abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def platform_admin_required(fn):
    """Allow only platform administrators (the operations console)."""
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


def session_user():
    uid = session.get("uid")
    if uid is None:
        return None
    user = models.user_by_id(uid)
    if not user or not user["active"]:
        session.pop("uid", None)
        return None
    return user


def _attach_g(user):
    from flask import g
    g.user = user
    g.org = models.primary_org_for_user(user["id"])
    g.membership = (
        models.membership_for(user["id"], g.org["id"]) if g.org else None
    )
    return g


def role_of(user):
    org = models.primary_org_for_user(user["id"])
    if not org:
        return None
    m = models.membership_for(user["id"], org["id"])
    return m["role"] if m else None


# ---- register / OTP -------------------------------------------------------

def create_pending_user(name, email, password):
    """Pending account + one-use 10-minute 6-digit numeric OTP delivered
    through mockmail. Account only activates on the correct code."""
    email = email.strip().lower()
    if models.user_by_email(email):
        return {"ok": False, "error": "An account with this email already exists."}
    if len(password) < 8:
        return {"ok": False, "error": "Password must be at least 8 characters."}
    user_id = models.exec_sql(
        "INSERT INTO users (email, name, password_hash, active) VALUES (?,?,?,0)",
        (email, name.strip(), generate_password_hash(password)),
    )
    code = f"{secrets.randbelow(1000000):06d}"
    code_hash = hashlib.sha256(code.encode()).hexdigest()
    models.exec_sql(
        "INSERT INTO pending_otps (user_id, code_hash, expires_at) VALUES (?,?,?)",
        (user_id, code_hash, time.time() + OTP_TTL_SECONDS),
    )
    mockmail.send(
        current_app.config["LAB_ROOT"],
        email,
        "Verify your email — VeriDock",
        "Your verification code is below. It expires in 10 minutes.",
        code=code,
    )
    return {"ok": True, "user_id": user_id}


def verify_otp(user_id, code):
    """Exact one-use match; wrong code is explicitly rejected and does not
    consume the attempt."""
    rows = models.q(
        "SELECT * FROM pending_otps WHERE user_id = ? AND consumed = 0 ORDER BY id DESC LIMIT 1",
        (user_id,),
    )
    if not rows:
        return {"ok": False, "error": "No pending verification for this account. Please register again."}
    row = rows[0]
    if time.time() > row["expires_at"]:
        return {"ok": False, "error": "Verification code expired. Please register again."}
    code_hash = hashlib.sha256(code.strip().encode()).hexdigest()
    if code_hash != row["code_hash"]:
        return {"ok": False, "error": "Incorrect code. Please try again."}
    models.exec_sql(
        "UPDATE pending_otps SET consumed = 1 WHERE id = ?", (row["id"],)
    )
    models.exec_sql("UPDATE users SET active = 1 WHERE id = ?", (user_id,))
    return {"ok": True}


# ---- login / logout -------------------------------------------------------

def login_user(email, password):
    user = models.user_by_email(email.strip().lower())
    if not user or not user["active"]:
        return None
    if not check_password_hash(user["password_hash"], password):
        return None
    return user


def set_session(user):
    session["uid"] = user["id"]
    session["csrf"] = secrets.token_hex(16)


def logout_user():
    session.clear()


def issue_api_token(user_id):
    """Per-user API token. One token per user; reissue replaces the previous."""
    token = "vd_" + secrets.token_hex(16)
    models.exec_sql("DELETE FROM tokens WHERE user_id = ?", (user_id,))
    models.exec_sql(
        "INSERT INTO tokens (user_id, token, kind) VALUES (?,?,?)",
        (user_id, token, "api"),
    )
    return token


def token_user(token):
    """Return the user owning this API token, or None."""
    if not token:
        return None
    row = models.one("SELECT * FROM tokens WHERE token = ?", (token,))
    if not row:
        return None
    return models.user_by_id(row["user_id"])


# ---- team invitations -----------------------------------------------------

def _hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create_invitation(org_id, email, name, role, invited_by):
    """Create (or replace) a pending invitation. Any earlier pending token
    for the same org+email is invalidated immediately. Returns the raw
    token — it is only ever shown via the mock mailbox link."""
    email = email.strip().lower()
    models.exec_sql(
        "DELETE FROM invitations WHERE org_id = ? AND email = ? AND accepted_at IS NULL",
        (org_id, email),
    )
    token = secrets.token_urlsafe(24)
    expires_at = time.time() + INVITE_TTL_SECONDS
    inv_id = models.exec_sql(
        "INSERT INTO invitations (org_id, email, name, role, token_hash, invited_by, expires_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (org_id, email, name.strip(), role, _hash_token(token), invited_by, expires_at),
    )
    return {"id": inv_id, "token": token, "expires_at": expires_at}


def invitation_by_token(token):
    if not token:
        return None
    return models.one(
        "SELECT * FROM invitations WHERE token_hash = ? AND accepted_at IS NULL",
        (_hash_token(token),),
    )


def accept_invitation(invitation, password):
    """Activate a pending invitation: creates the active user account with
    the chosen password and adds them to the inviting organization."""
    if len(password) < 8:
        return {"ok": False, "error": "Password must be at least 8 characters."}
    if time.time() > invitation["expires_at"]:
        return {"ok": False, "error": "This invitation has expired. Ask an owner or admin to resend it."}
    if models.user_by_email(invitation["email"]):
        return {"ok": False, "error": "An account with this email already exists. Please sign in instead."}
    user_id = models.exec_sql(
        "INSERT INTO users (email, name, password_hash, active) VALUES (?,?,?,1)",
        (invitation["email"], invitation["name"], generate_password_hash(password)),
    )
    models.exec_sql(
        "INSERT INTO memberships (org_id, user_id, role) VALUES (?,?,?)",
        (invitation["org_id"], user_id, invitation["role"]),
    )
    models.exec_sql(
        "UPDATE invitations SET accepted_at = datetime('now') WHERE id = ?",
        (invitation["id"],),
    )
    return {"ok": True, "user_id": user_id}


# ---- Vault File Manager (separate credential system) ----------------------

def files_login_user(username, password):
    """Check a configured Vault File Manager account (file_accounts)."""
    row = models.one(
        "SELECT * FROM file_accounts WHERE username = ? AND active = 1",
        (username.strip(),),
    )
    if not row:
        return None
    if not check_password_hash(row["password_hash"], password):
        return None
    return row
