"""
Standalone Flag Arena. Runs as its OWN process, own dynamic port, separate
from the main SaaS app. Never linked from inside the SaaS app's pages.

EDIT: set LAB_ROOT to this lab's folder (same one the main app writes
.labstate.json into). Nothing else needs to change.
"""
import os
import socket

from flask import Flask, jsonify, render_template, request

import labstate

LAB_ROOT = os.path.dirname(os.path.abspath(__file__))  # EDIT if arena_app.py lives elsewhere

app = Flask(__name__, template_folder="templates", static_folder="static")


@app.route("/")
def index():
    state = labstate.get_state(LAB_ROOT)
    solved_flag = {
        int(k): v["solved_flag"] for k, v in state.get("bugs", {}).items()
    }
    return render_template("arena.html", solved_flag=solved_flag)


@app.route("/submit", methods=["POST"])
def submit():
    bug_id = int(request.form["bug_id"])
    value = request.form.get("evidence", "").strip()
    result = labstate.check_and_mark_flag(LAB_ROOT, bug_id, value)
    return jsonify(result)


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("0.0.0.0", 0))
    port = s.getsockname()[1]
    s.close()
    return port


if __name__ == "__main__":
    port = free_port()
    print(f"[lab] arena listening on http://127.0.0.1:{port}")
    app.run(host="0.0.0.0", port=port, debug=False, threaded=True)
