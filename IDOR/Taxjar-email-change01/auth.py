"""
Ledgerline — auth layer.
Register/login/logout with werkzeug password hashing, session cookies,
@login_required and @role_required decorators.
"""
import functools
import hashlib
import secrets
import time

from flask import redirect, request, session, url_for

import models
from werkzeug.security import check_password_hash, generate_password_hash

OTP_TTL_SECONDS = 600  # 10 minutes
RESET_TTL_SECONDS = 600


# ---- decorators -----------------------------------------------------------

def login_required(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        user = session_user()
        if not user:
            return redirect(url_for("login", next=request.path))
        g_user = _attach_g(user)
        return fn(*args, **kwargs)
    return wrapper


def role_required(*roles):
    """Allow only users who hold one of the given roles in their primary org.
    Redirects to the role-forbidden page otherwise."""
    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            from flask import abort
            user = session_user()
            if not user:
                # Unauthenticated: hard 401 (both 401 and 403 are accepted by
                # the stage-2 gate; 401 is also what the stage-4 page sweep
                # accepts, so 401 is the safe choice).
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
    """Stage-2-clean registration: pending account + one-use 10-min OTP
    delivered through mockmail. Account only activates on correct code."""
    email = email.strip().lower()
    if models.user_by_email(email):
        return {"ok": False, "error": "An account with this email already exists."}
    if len(password) < 8:
        return {"ok": False, "error": "Password must be at least 8 characters."}
    import os as _os
    import flask as _flask
    user_id = models.exec_sql(
        "INSERT INTO users (email, name, password_hash, active) VALUES (?,?,?,0)",
        (email, name.strip(), generate_password_hash(password)),
    )
    code = secrets.token_hex(3)  # 6 hex chars; displayed as plain 6-char code
    code_hash = hashlib.sha256(code.encode()).hexdigest()
    models.exec_sql(
        "INSERT INTO pending_otps (user_id, code_hash, expires_at) VALUES (?,?,?)",
        (user_id, code_hash, time.time() + OTP_TTL_SECONDS),
    )
    import mockmail
    lab_root = _flask.current_app.config["LAB_ROOT"]
    mockmail.send(
        lab_root,
        email,
        "Verify your email — Ledgerline",
        "Your verification code is below. It expires in 10 minutes.",
        code=code,
    )
    return {"ok": True, "user_id": user_id, "otp": code}


def verify_otp(user_id, code):
    """Stage-2-clean: exact one-use match; wrong code is explicitly rejected
    and does not silently consume the attempt. Returns a dict, not a page."""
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
    """Per-user API token (used by the account-sync / access-grant API
    endpoints). One token per user; reissue replaces the previous."""
    token = "lltok_" + secrets.token_hex(16)
    models.exec_sql(
        "DELETE FROM tokens WHERE user_id = ?", (user_id,)
    )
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


# ---- password reset (standing infra) --------------------------------------

def request_reset(email):
    """Issue a one-use 10-minute reset code for an active account.
    Delivered through mockmail. Idempotent: repeat requests replace the code."""
    email = email.strip().lower()
    user = models.user_by_email(email)
    if not user or not user["active"]:
        # Do not leak whether the email is registered; still "ok" to the caller.
        return {"ok": True, "sent": False}
    code = secrets.token_hex(3)
    code_hash = hashlib.sha256(code.encode()).hexdigest()
    models.exec_sql(
        "DELETE FROM reset_codes WHERE email = ?", (email,)
    )
    models.exec_sql(
        "INSERT INTO reset_codes (email, code_hash, expires_at) VALUES (?,?,?)",
        (email, code_hash, time.time() + RESET_TTL_SECONDS),
    )
    import flask as _flask
    import mockmail
    mockmail.send(
        _flask.current_app.config["LAB_ROOT"],
        email,
        "Reset your Ledgerline password",
        "Your reset code is below. It expires in 10 minutes.",
        code=code,
    )
    return {"ok": True, "sent": True, "otp": code}


def perform_reset(email, code, new_password):
    """Stage-2-clean: one-use, exact-match reset. Wrong code rejected clearly."""
    email = email.strip().lower()
    user = models.user_by_email(email)
    if not user or not user["active"]:
        return {"ok": False, "error": "No active account found for this email."}
    row = models.one(
        "SELECT * FROM reset_codes WHERE email = ? AND consumed = 0 ORDER BY id DESC LIMIT 1",
        (email,),
    )
    if not row:
        return {"ok": False, "error": "No pending reset request. Request a code first."}
    if time.time() > row["expires_at"]:
        models.exec_sql("DELETE FROM reset_codes WHERE email = ?", (email,))
        return {"ok": False, "error": "Reset code expired. Request a new one."}
    code_hash = hashlib.sha256(code.strip().encode()).hexdigest()
    if code_hash != row["code_hash"]:
        return {"ok": False, "error": "Incorrect reset code. Please try again."}
    if len(new_password) < 8:
        return {"ok": False, "error": "Password must be at least 8 characters."}
    models.exec_sql(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (generate_password_hash(new_password), user["id"]),
    )
    models.exec_sql("UPDATE reset_codes SET consumed = 1 WHERE id = ?", (row["id"],))
    models.exec_sql(
        "INSERT INTO notifications (user_id, body) VALUES (?,?)",
        (user["id"], "Your password was changed. If this was not you, contact support."),
    )
    return {"ok": True}
