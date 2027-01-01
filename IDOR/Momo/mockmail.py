"""
Shared mock-mail module. Copy into every lab unmodified (same pattern as
labstate.py). Both the main app and the Mailbox app import this and point
at the same .mailbox.json file (same lab root).

No real SMTP, no network calls, no external library needed. "Sending" an
email just appends it to a local JSON store that the Mailbox app (its own
small Flask process, see mailbox_app.py) reads and displays — a
disposable test inbox for OTPs, verification links, password-reset codes,
anything the app would otherwise email out.
"""
import json
import os
import threading
import time
import uuid

_LOCK = threading.Lock()
_MAIL_FILENAME = ".mailbox.json"


def _mail_path(lab_root):
    return os.path.join(lab_root, _MAIL_FILENAME)


def _load(lab_root):
    path = _mail_path(lab_root)
    if not os.path.exists(path):
        return {"messages": []}
    with open(path, "r") as f:
        return json.load(f)


def _save(lab_root, data):
    path = _mail_path(lab_root)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


def send(lab_root, to_address: str, subject: str, body: str, code: str = None) -> str:
    """
    Call this instead of any real SMTP/email library, anywhere the app
    would send an email (registration verification, login OTP, password
    reset, 2FA, etc.). `code` is optional — pass it when the email's main
    point is a short code the user will type back in (OTP, reset code),
    so the Mailbox app can show it as a distinct, easy-to-read block
    instead of the user having to find it inside prose. Returns the new
    message's id.
    """
    with _LOCK:
        data = _load(lab_root)
        msg_id = uuid.uuid4().hex[:8]
        data["messages"].append({
            "id": msg_id,
            "to": to_address,
            "subject": subject,
            "body": body,
            "code": code,
            "sent_at": time.time(),
        })
        # Keep only the most recent 200 messages so the file doesn't grow
        # forever across a long testing session.
        data["messages"] = data["messages"][-200:]
        _save(lab_root, data)
        return msg_id


def inbox_for(lab_root, to_address: str) -> list:
    """Most-recent-first list of messages sent to this one address."""
    with _LOCK:
        data = _load(lab_root)
        return sorted(
            [m for m in data["messages"] if m["to"] == to_address],
            key=lambda m: m["sent_at"],
            reverse=True,
        )


def all_messages(lab_root) -> list:
    """Most-recent-first list of every message, for the Mailbox app's
    default inbox view (covers every seeded/registered address at once)."""
    with _LOCK:
        data = _load(lab_root)
        return sorted(data["messages"], key=lambda m: m["sent_at"], reverse=True)
