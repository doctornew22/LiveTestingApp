"""
Shared solve-state module. Copy into every lab unmodified.
Both the main app and the Arena app import this and point at the same
.labstate.json file (same lab root).

Never store plaintext secrets here — only their sha256 hash.
"""
import hashlib
import json
import os
import threading

_LOCK = threading.Lock()
_STATE_FILENAME = ".labstate.json"


def _state_path(lab_root):
    return os.path.join(lab_root, _STATE_FILENAME)


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _load(lab_root):
    path = _state_path(lab_root)
    if not os.path.exists(path):
        return {"bugs": {}}
    with open(path, "r") as f:
        return json.load(f)


def _save(lab_root, data):
    path = _state_path(lab_root)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


def register_bug(lab_root, bug_id: int, secret_value: str):
    """Call once at seed time. Stores only the hash."""
    with _LOCK:
        data = _load(lab_root)
        data["bugs"][str(bug_id)] = {
            "flag_hash": _hash(secret_value),
            "solved_server": False,
            "solved_flag": False,
        }
        _save(lab_root, data)


def mark_server_solved(lab_root, bug_id: int):
    """Call from inside the vulnerable endpoint once it is actually exploited."""
    with _LOCK:
        data = _load(lab_root)
        key = str(bug_id)
        if key in data["bugs"]:
            data["bugs"][key]["solved_server"] = True
            _save(lab_root, data)


def check_and_mark_flag(lab_root, bug_id: int, submitted_value: str) -> dict:
    """
    Called from the Arena on submit. Returns:
    {"correct": bool, "already_solved": bool, "total_flag_solves": int}
    """
    with _LOCK:
        data = _load(lab_root)
        key = str(bug_id)
        bug = data["bugs"].get(key)
        if bug is None:
            return {"correct": False, "already_solved": False, "total_flag_solves": 0}

        already = bug["solved_flag"]
        correct = _hash(submitted_value) == bug["flag_hash"]
        if correct and not already:
            bug["solved_flag"] = True
            _save(lab_root, data)

        total = sum(1 for b in data["bugs"].values() if b["solved_flag"])
        return {
            "correct": correct,
            "already_solved": already,
            "total_flag_solves": total,
        }


def get_state(lab_root) -> dict:
    with _LOCK:
        return _load(lab_root)
