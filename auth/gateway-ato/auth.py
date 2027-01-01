"""
auth.py — password hashing, session helpers, and route decorators for the
OrbitPay Business lab.

Every non-public route uses @login_required or @role_required(...) correctly.
Unauthenticated requests get 401 (JSON for /app/* APIs, HTML for pages);
authenticated-but-under-privileged requests get 403. No security decision is
ever delegated to the client.
"""
from functools import wraps

from flask import jsonify, render_template, request, session
from werkzeug.security import check_password_hash, generate_password_hash

import models


def hash_password(password: str) -> str:
    return generate_password_hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return check_password_hash(password_hash, password)
    except Exception:
        return False


def current_user():
    user_id = session.get("uid")
    if not user_id:
        return None
    return models.get_user_by_id(user_id)


def login_user(user) -> None:
    session.clear()  # avoid session fixation
    session["uid"] = user["id"]


def logout_user() -> None:
    session.clear()


def _is_api_request() -> bool:
    return request.path.startswith("/app/")


def _deny(status: int, message: str):
    if _is_api_request():
        return jsonify({"error": True, "message": message}), status
    return render_template("auth_required.html", code=status, message=message), status


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if current_user() is None:
            return _deny(401, "Sign in required.")
        return fn(*args, **kwargs)
    return wrapper


def role_required(*roles):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = current_user()
            if user is None:
                return _deny(401, "Sign in required.")
            if user["role"] not in roles:
                return _deny(403, "Insufficient permissions for this page.")
            return fn(*args, **kwargs)
        return wrapper
    return decorator
