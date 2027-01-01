#!/usr/bin/env python3
"""
One-command launcher for this lab.

Starts every server the lab needs together:
  - main app      (run.py)
  - mock mailbox  (mailbox_app.py, if the lab has one)
  - Flag Arena    (arena_app.py)

Each server chooses its own free port. This script reads the URL each one
prints, waits until it is accepting connections, prints a summary, and keeps
running until you press Ctrl+C -- then it stops all servers together.

Usage:
    python3 start.py
"""
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from urllib.parse import urlparse

LAB_DIR = os.path.dirname(os.path.abspath(__file__))
LAB_NAME = os.path.basename(LAB_DIR)
START_TIMEOUT = 25.0
URL_RE = re.compile(r"listening on (http://127\.0\.0\.1:\d+)")

# (display name, script filename, required?)
APPS = [
    ("main app", "run.py", True),
    ("mailbox", "mailbox_app.py", False),
    ("arena", "arena_app.py", True),
]


def log(message=""):
    print(message, flush=True)


class AppServer:
    def __init__(self, name, script):
        self.name = name
        self.script = script
        self.path = os.path.join(LAB_DIR, script)
        self.proc = None
        self.url = None
        self.ready = threading.Event()

    def start(self):
        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        self.proc = subprocess.Popen(
            [sys.executable, self.path],
            cwd=LAB_DIR,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            env=env,
        )
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        try:
            for raw in self.proc.stdout:
                line = raw.rstrip("\r\n")
                if line:
                    log(f"[{self.name}] {line}")
                match = URL_RE.search(line)
                if match and self.url is None:
                    self.url = match.group(1)
                    self.ready.set()
        except Exception:
            pass
        finally:
            self.ready.set()


def wait_reachable(url, deadline):
    """TCP-connect probe: the app prints its URL just before binding it."""
    parsed = urlparse(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def stop_all(servers):
    for srv in servers:
        if srv.proc and srv.proc.poll() is None:
            try:
                srv.proc.terminate()
            except Exception:
                pass
    deadline = time.time() + 5.0
    for srv in servers:
        if not srv.proc or srv.proc.poll() is not None:
            continue
        try:
            srv.proc.wait(timeout=max(0.0, deadline - time.time()))
        except subprocess.TimeoutExpired:
            try:
                srv.proc.kill()
            except Exception:
                pass
    for srv in servers:
        if srv.proc:
            try:
                srv.proc.wait(timeout=1)
            except Exception:
                pass


def main():
    servers = []
    for name, script, required in APPS:
        if not os.path.isfile(os.path.join(LAB_DIR, script)):
            if required:
                log(f"ERROR: required file missing: {script}")
                return 1
            continue
        servers.append(AppServer(name, script))

    def request_stop(signum, frame):
        raise KeyboardInterrupt

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, request_stop)
        except (ValueError, OSError):
            pass

    log(f"Starting {LAB_NAME} ...")
    started_at = time.time()
    deadline = started_at + START_TIMEOUT

    try:
        for srv in servers:
            srv.start()

        while True:
            for srv in servers:
                if srv.proc.poll() is not None and srv.url is None:
                    log(
                        f"\nERROR: {srv.name} exited during startup "
                        f"(exit code {srv.proc.returncode})."
                    )
                    return 1
            if all(srv.ready.is_set() for srv in servers):
                break
            if time.time() >= deadline:
                missing = [srv.name for srv in servers if not srv.ready.is_set()]
                log(f"\nERROR: timed out waiting for: {', '.join(missing)}")
                return 1
            time.sleep(0.05)

        missing_url = [srv.name for srv in servers if not srv.url]
        if missing_url:
            log(f"\nERROR: no listening URL reported by: {', '.join(missing_url)}")
            return 1

        for srv in servers:
            if not wait_reachable(srv.url, deadline):
                log(f"\nERROR: {srv.name} did not start accepting connections at {srv.url}")
                return 1

        width = max(len(srv.name) for srv in servers)
        log("")
        log("=" * 62)
        log(f"  {LAB_NAME} is running")
        log("=" * 62)
        for srv in servers:
            log(f"  {srv.name.ljust(width)} : {srv.url}")
        log("")
        log("  Press Ctrl+C to stop all servers.")
        log("=" * 62)

        while True:
            time.sleep(0.25)
            for srv in servers:
                code = srv.proc.poll()
                if code is not None:
                    log(f"\nERROR: {srv.name} stopped unexpectedly (exit code {code}).")
                    return 1
    except KeyboardInterrupt:
        log("\nStopping all servers ...")
        return 0
    finally:
        stop_all(servers)


if __name__ == "__main__":
    sys.exit(main())
