"""
Standalone Mock Mailbox. Runs as its OWN process, own dynamic port,
separate from the main SaaS app. Never linked from inside the SaaS app's
pages — the user opens it directly to read "emails" the app has sent
(registration OTP, login OTP, password reset code, 2FA code, etc.) without
any real SMTP ever being involved.

EDIT: set LAB_ROOT to this lab's folder (same one the main app writes
.mailbox.json into). Nothing else needs to change.
"""
import os
import socket

from flask import Flask, jsonify, render_template, request

import mockmail

LAB_ROOT = os.path.dirname(os.path.abspath(__file__))  # EDIT if mailbox_app.py lives elsewhere

app = Flask(__name__, template_folder="templates", static_folder="static")


@app.route("/")
def index():
    filter_address = request.args.get("to", "").strip()
    if filter_address:
        messages = mockmail.inbox_for(LAB_ROOT, filter_address)
    else:
        messages = mockmail.all_messages(LAB_ROOT)
    return render_template("mailbox.html", messages=messages, filter_address=filter_address)


@app.route("/api/messages")
def api_messages():
    filter_address = request.args.get("to", "").strip()
    if filter_address:
        messages = mockmail.inbox_for(LAB_ROOT, filter_address)
    else:
        messages = mockmail.all_messages(LAB_ROOT)
    return jsonify(messages)


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("0.0.0.0", 0))
    port = s.getsockname()[1]
    s.close()
    return port


if __name__ == "__main__":
    port = free_port()
    print(f"[lab] mailbox listening on http://127.0.0.1:{port}")
    app.run(host="0.0.0.0", port=port, debug=False)
