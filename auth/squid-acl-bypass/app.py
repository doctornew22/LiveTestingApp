"""
RelayDeck — managed forward-proxy fleet and egress policy SaaS.
Stages 2-4: clean, correctly authorized application. Bugs are implanted
surgically in stages 5 and 6.
"""
import os
import re
import secrets
import time
from datetime import datetime, timedelta
from urllib.parse import unquote, urlsplit

from flask import (
    Flask, abort, g, jsonify, redirect, render_template, request, session,
    url_for,
)

import auth
import models
import labstate
import mockmail

LAB_ROOT = os.path.dirname(os.path.abspath(__file__))


# ---------------------------------------------------------------------------
# Time / formatting helpers
# ---------------------------------------------------------------------------

def _ago(**kw):
    return (datetime.utcnow() - timedelta(**kw)).strftime("%Y-%m-%d %H:%M:%S")


def _parse_ts(ts):
    if not ts:
        return None
    try:
        return datetime.strptime(ts[:19], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def relative_time(ts):
    dt = _parse_ts(ts)
    if not dt:
        return ""
    delta = datetime.utcnow() - dt
    seconds = max(0, int(delta.total_seconds()))
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{seconds // 60}m ago"
    if seconds < 86400:
        return f"{seconds // 3600}h ago"
    return f"{seconds // 86400}d ago"


def money(cents):
    return f"${(cents or 0) / 100:,.2f}"


def initials(name):
    parts = [p for p in (name or "").split() if p]
    if not parts:
        return "?"
    if len(parts) == 1:
        return parts[0][:2].upper()
    return (parts[0][0] + parts[-1][0]).upper()


def mask_key(key):
    if not key:
        return "—"
    return key[:10] + "…" + key[-4:]


# ---------------------------------------------------------------------------
# Gateway request view / URL-regex ACL helpers
# ---------------------------------------------------------------------------
# The managed gateway reproduces the reported proxy behaviour in-process:
# the raw request target is parsed, userinfo is unescaped once, the effective
# absolute URI is rebuilt, and the URL-regex ACL matcher unescapes that
# reconstructed URI again.  The internal-request gate separately validates
# the parsed path, local host, and listener port.

LOCAL_INTERNAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
MANAGER_URL_ACL = re.compile(r"^https?://[^/]+/squid-internal-mgr/")
OPS_URL_ACL = re.compile(r"^https?://[^/]+/squid-internal-ops/")


def _split_netloc(netloc):
    """Split [userinfo@]host[:port] without decoding the userinfo."""
    userinfo = ""
    hostport = netloc or ""
    if "@" in hostport:
        userinfo, hostport = hostport.rsplit("@", 1)
    if hostport.startswith("["):
        end = hostport.find("]")
        host = hostport[1:end] if end != -1 else hostport
        tail = hostport[end + 1:] if end != -1 else ""
        port_text = tail[1:] if tail.startswith(":") else ""
    else:
        host, sep, port_text = hostport.rpartition(":")
        if not sep:
            host, port_text = hostport, ""
    try:
        port = int(port_text) if port_text else None
    except ValueError:
        port = None
    return userinfo, host.lower(), port, hostport


def _gateway_request_view():
    raw = (
        request.environ.get("RAW_URI")
        or request.environ.get("REQUEST_URI")
        or request.full_path
    )
    split = urlsplit(raw)
    path = split.path or "/"
    query = split.query or ""
    if split.scheme in ("http", "https") and split.netloc:
        scheme = split.scheme
        userinfo_raw, host, port, hostport = _split_netloc(split.netloc)
        # First decode: proxy URL parser unescapes the userinfo component.
        userinfo = unquote(userinfo_raw)
        if userinfo:
            effective = f"{scheme}://{userinfo}@{hostport}{path}"
        else:
            effective = f"{scheme}://{hostport}{path}"
    else:
        scheme = request.environ.get("wsgi.url_scheme", "http")
        host_header = (
            request.environ.get("HTTP_HOST")
            or request.environ.get("SERVER_NAME", "")
        )
        _ui, host, port, hostport = _split_netloc(host_header)
        effective = f"{scheme}://{hostport}{path}"
    if query:
        effective += "?" + query
    # Second decode: ACLUrlStrategy unescapes the reconstructed absolute URI.
    acl_uri = unquote(effective)
    return {
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": path,
        "query": query,
        "raw_target": raw,
        "effective_uri": effective,
        "acl_uri": acl_uri,
    }


def _internal_request_view(expected_path):
    """Return the parsed gateway view only for a local internal request."""
    view = _gateway_request_view()
    try:
        server_port = int(request.environ.get("SERVER_PORT", ""))
    except (TypeError, ValueError):
        server_port = None
    if view["path"] != expected_path:
        return None
    if view["host"] not in LOCAL_INTERNAL_HOSTS:
        return None
    if view["port"] != server_port:
        return None
    return view


def _manager_snapshot():
    """Fabricated in-memory diagnostic snapshot for the simulated gateway."""
    return {
        "generated_at": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        "active_requests": 42,
        "open_fds": 318,
        "memory_objects": 1284,
        "requests": [
            {
                "id": "0001A3F2",
                "client": "10.42.8.14",
                "user": "svc-payroll",
                "method": "GET",
                "host": "payroll.harborworks.example",
                "path": "/api/v2/statements",
                "status": "200",
                "bytes": 18432,
                "age": "00:00:04",
                "object": "0x7f3c9a2b1e40",
            },
            {
                "id": "0001A3F7",
                "client": "10.42.8.31",
                "user": "mira.chen",
                "method": "GET",
                "host": "status.harborworks.example",
                "path": "/incidents/current",
                "status": "200",
                "bytes": 4210,
                "age": "00:00:07",
                "object": "0x7f3c9a2b7a10",
            },
            {
                "id": "0001A401",
                "client": "10.42.9.22",
                "user": "svc-editorial",
                "method": "POST",
                "host": "cms.cedarline.example",
                "path": "/articles/publish",
                "status": "202",
                "bytes": 986,
                "age": "00:00:11",
                "object": "0x7f3c9a2c04b8",
            },
            {
                "id": "0001A40C",
                "client": "10.42.9.45",
                "user": "deploy-bot",
                "method": "GET",
                "host": "fileshare.example",
                "path": "/downloads/release-2026.12.zip",
                "status": "403",
                "bytes": 512,
                "age": "00:00:15",
                "object": "0x7f3c9a2c91f0",
            },
            {
                "id": "0001A418",
                "client": "10.42.10.7",
                "user": "analytics-ro",
                "method": "GET",
                "host": "metrics.internal.example",
                "path": "/egress/summary",
                "status": "200",
                "bytes": 7314,
                "age": "00:00:19",
                "object": "0x7f3c9a2d20c8",
            },
        ],
        "peers": [
            {"name": "hw-edge-us-east-2", "address": "10.42.16.21:3128", "state": "UP", "rtt": "8 ms", "requests": 412},
            {"name": "hw-edge-eu-central-1", "address": "10.42.17.9:3128", "state": "UP", "rtt": "94 ms", "requests": 188},
            {"name": "rd-gw-core-02", "address": "10.42.18.4:3128", "state": "UP", "rtt": "71 ms", "requests": 236},
            {"name": "cl-proxy-us-west-2", "address": "10.42.19.12:3128", "state": "DOWN", "rtt": "timeout", "requests": 0},
        ],
        "pool": {"hits": 184203, "misses": 44128, "storage_mb": 512, "objects": 9061},
    }


def _peer_export_snapshot():
    """Fabricated peer-export manifest for the simulated gateway runtime."""
    return {
        "generated_at": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        "manifest_id": "PXM-2026-1231-01",
        "format_version": "4.7",
        "peers": [
            {"name": "rd-gw-core-01", "region": "us-east", "address": "10.42.16.11:3128", "role": "origin", "state": "UP", "digest": "8f2c41d9a6b0", "objects": 3128},
            {"name": "rd-gw-core-02", "region": "eu-central", "address": "10.42.17.8:3128", "role": "sibling", "state": "UP", "digest": "c7a05e3b19d4", "objects": 2740},
            {"name": "rd-gw-core-03", "region": "ap-south", "address": "10.42.18.23:3128", "role": "sibling", "state": "UP", "digest": "1b6e9f4c02a7", "objects": 1984},
            {"name": "rd-gw-core-04", "region": "us-west", "address": "10.42.19.31:3128", "role": "backup", "state": "DEGRADED", "digest": "94d2c7e05f3a", "objects": 1209},
        ],
        "totals": {"peers": 4, "objects": 9061, "bytes": 536870912, "digest_algo": "sha256-128"},
    }


# ---------------------------------------------------------------------------
# Seeding (all data fabricated)
# ---------------------------------------------------------------------------

def seed():
    conn = models.get_db()
    if conn.execute("SELECT 1 FROM organizations LIMIT 1").fetchone():
        conn.close()
        return
    from werkzeug.security import generate_password_hash

    def mk_org(code, name, plan, billing_ref, region, tz):
        return conn.execute(
            "INSERT INTO organizations (account_code, name, plan, billing_ref, "
            "default_region, timezone) VALUES (?,?,?,?,?,?)",
            (code, name, plan, billing_ref, region, tz),
        ).lastrowid

    def mk_user(email, name, pw, phone="", platform=0):
        return conn.execute(
            "INSERT INTO users (email, name, password_hash, active, phone, "
            "is_platform_admin) VALUES (?,?,?,1,?,?)",
            (email, name, generate_password_hash(pw), phone, platform),
        ).lastrowid

    def mk_member(org, user, role):
        conn.execute(
            "INSERT INTO memberships (org_id, user_id, role) VALUES (?,?,?)",
            (org, user, role),
        )

    def mk_nodes(org, rows):
        for name, region, status, version, reqs in rows:
            conn.execute(
                "INSERT INTO gateway_nodes (org_id, name, region, status, version, "
                "requests_today) VALUES (?,?,?,?,?,?)",
                (org, name, region, status, version, reqs),
            )

    def mk_policies(org, rows):
        for name, mtype, pattern, action, enabled in rows:
            conn.execute(
                "INSERT INTO acl_policies (org_id, name, match_type, pattern, "
                "action, enabled) VALUES (?,?,?,?,?,?)",
                (org, name, mtype, pattern, action, enabled),
            )

    def mk_invoices(org, rows):
        for inv_no, cents, status, issued in rows:
            conn.execute(
                "INSERT INTO invoices (org_id, inv_no, amount_cents, status, issued_at) "
                "VALUES (?,?,?,?,?)",
                (org, inv_no, cents, status, issued),
            )

    def mk_keys(org, rows):
        for name, key, last_used in rows:
            conn.execute(
                "INSERT INTO api_keys (org_id, name, key, last_used_at) VALUES (?,?,?,?)",
                (org, name, key, last_used),
            )

    def mk_notifications(user, rows):
        for body, read, created in rows:
            conn.execute(
                "INSERT INTO notifications (user_id, body, read, created_at) VALUES (?,?,?,?)",
                (user, body, read, created),
            )

    def mk_audit(org, rows):
        for actor, action, detail, created in rows:
            conn.execute(
                "INSERT INTO audit_log (org_id, actor_email, action, detail, created_at) "
                "VALUES (?,?,?,?,?)",
                (org, actor, action, detail, created),
            )

    # ---- Harborworks Logistics (primary demo org) -------------------------
    hw = mk_org("RD-4821", "Harborworks Logistics", "Scale", "BILL-2841-HW",
                "us-east", "America/Chicago")
    nora = mk_user("nora.whitaker@harborworks.example", "Nora Whitaker", "demo1234",
                   "(312) 555-0142")
    samir = mk_user("samir.patel@harborworks.example", "Samir Patel", "demo1234",
                    "(312) 555-0188")
    elena = mk_user("elena.rossi@harborworks.example", "Elena Rossi", "demo1234",
                    "(630) 555-0117")
    mk_member(hw, nora, "owner")
    mk_member(hw, samir, "admin")
    mk_member(hw, elena, "member")

    mk_nodes(hw, [
        ("hw-edge-us-east-1", "us-east", "online", "4.7.2-rd", 184320),
        ("hw-edge-eu-west-1", "eu-west", "degraded", "4.7.2-rd", 97650),
        ("hw-edge-ap-south-1", "ap-south", "online", "4.7.2-rd", 43210),
        ("hw-edge-eu-central-1", "eu-central", "online", "4.7.2-rd", 82140),
        ("hw-edge-us-west-2", "us-west", "online", "4.7.2-rd", 65890),
        ("hw-edge-sa-east-1", "sa-east", "offline", "4.7.1-rd", 0),
    ])
    mk_policies(hw, [
        ("Block consumer social", "domain_regex",
         r"^https?://([^/]+\.)?(socialbook|chirper)\.example$", "deny", 1),
        ("Allow payroll portal", "url_regex",
         r"^https?://payroll\.harborworks\.example/", "allow", 1),
        ("Challenge archive downloads", "url_regex",
         r"^https?://[^/]+/downloads/.*\.(zip|exe)$", "challenge", 1),
        ("Block unapproved file hosts", "domain_regex",
         r"^https?://(dropbox|fileshare)\.example/", "deny", 0),
        ("Allow status page", "url_regex",
         r"^https?://status\.harborworks\.example/", "allow", 1),
        ("Block personal cloud storage", "domain_regex",
         r"^https?://([^/]+\.)?(clouddrive)\.example$", "deny", 1),
    ])
    mk_invoices(hw, [
        ("RD-INV-2003", 129000, "paid", "2026-09-01 09:00:00"),
        ("RD-INV-2041", 129000, "paid", "2026-10-01 09:00:00"),
        ("RD-INV-2088", 129000, "paid", "2026-11-01 09:00:00"),
        ("RD-INV-2132", 129000, "open", "2026-12-01 09:00:00"),
        ("RD-INV-2164", 129000, "due", "2026-12-20 09:00:00"),
    ])
    mk_keys(hw, [
        ("production", "rdk_live_7f3a9c2d5e8b1f4a6c0d", "2026-12-31 08:10:00"),
        ("staging", "rdk_test_2b8e4d9a1c7f3e6b0a5d", "2026-12-29 16:40:00"),
    ])
    mk_notifications(nora, [
        ("EU-West gateway reported degraded latency for 4 minutes.", 0, _ago(hours=2)),
        ("Invoice RD-INV-2132 is ready for your review.", 0, _ago(days=1)),
        ("Two policy changes were applied to Harborworks Logistics.", 1, _ago(days=3)),
    ])
    mk_notifications(samir, [
        ("Policy \"Allow payroll portal\" was updated by Nora Whitaker.", 0, _ago(hours=5)),
        ("Weekly egress digest is ready.", 1, _ago(days=2)),
    ])
    mk_notifications(elena, [
        ("Your RelayDeck seat is active.", 1, _ago(days=6)),
    ])
    mk_audit(hw, [
        ("nora.whitaker@harborworks.example", "account.signup",
         "Created Harborworks Logistics workspace", _ago(days=30)),
        ("nora.whitaker@harborworks.example", "gateway.policy_added",
         "Allow payroll portal", _ago(days=5)),
        ("samir.patel@harborworks.example", "gateway.node_reviewed",
         "Reviewed hw-edge-eu-west-1", _ago(days=4)),
        ("elena.rossi@harborworks.example", "profile.updated",
         "Profile details", _ago(days=3)),
        ("nora.whitaker@harborworks.example", "key.created",
         "production", _ago(days=2)),
        ("samir.patel@harborworks.example", "gateway.policy_toggled",
         "Block unapproved file hosts -> disabled", _ago(days=2)),
        ("nora.whitaker@harborworks.example", "team.invited",
         "Elena Rossi (member)", _ago(days=1)),
        ("samir.patel@harborworks.example", "settings.updated",
         "Organization settings", _ago(hours=18)),
        ("nora.whitaker@harborworks.example", "billing.reviewed",
         "Invoice RD-INV-2132", _ago(hours=12)),
        ("nora.whitaker@harborworks.example", "login",
         "account sign-in", _ago(hours=1)),
    ])

    # ---- Cedarline Media (second org, cross-tenant isolation) ------------
    cl = mk_org("RD-7193", "Cedarline Media", "Starter", "BILL-7193-CM",
                "us-west", "America/New_York")
    tomas = mk_user("tomas.vega@cedarline.example", "Tomas Vega", "demo1234",
                    "(206) 555-0134")
    lena = mk_user("lena.fischer@cedarline.example", "Lena Fischer", "demo1234",
                   "(206) 555-0195")
    mk_member(cl, tomas, "owner")
    mk_member(cl, lena, "member")

    mk_nodes(cl, [
        ("cl-proxy-us-west-1", "us-west", "online", "4.7.2-rd", 52210),
        ("cl-proxy-us-east-2", "us-east", "online", "4.7.2-rd", 21800),
        ("cl-proxy-eu-central-1", "eu-central", "degraded", "4.6.9-rd", 7350),
        ("cl-proxy-ap-southeast-1", "ap-southeast", "online", "4.7.2-rd", 18840),
        ("cl-proxy-sa-east-1", "sa-east", "offline", "4.6.9-rd", 0),
    ])
    mk_policies(cl, [
        ("Block streaming media", "domain_regex",
         r"^https?://([^/]+\.)?(streamhub|vidzone)\.example$", "deny", 1),
        ("Allow editorial CMS", "url_regex",
         r"^https?://cms\.cedarline\.example/", "allow", 1),
        ("Challenge large uploads", "url_regex",
         r"^https?://[^/]+/uploads/.*\.(mov|zip)$", "challenge", 1),
        ("Allow analytics endpoints", "path_regex",
         r"^/analytics/", "allow", 1),
    ])
    mk_invoices(cl, [
        ("RD-INV-1842", 39000, "paid", "2026-09-01 09:00:00"),
        ("RD-INV-1904", 39000, "paid", "2026-10-01 09:00:00"),
        ("RD-INV-1951", 39000, "paid", "2026-11-01 09:00:00"),
        ("RD-INV-1987", 39000, "paid", "2026-12-01 09:00:00"),
        ("RD-INV-2015", 39000, "due", "2026-12-18 09:00:00"),
    ])
    mk_keys(cl, [
        ("production", "rdk_live_9a1c3e5b7d2f4a6c8e0b", "2026-12-30 12:20:00"),
    ])
    mk_notifications(tomas, [
        ("Cedarline Media workspace is on the Starter plan.", 1, _ago(days=20)),
        ("Gateway cl-proxy-eu-central-1 needs attention.", 0, _ago(hours=8)),
    ])
    mk_notifications(lena, [
        ("Welcome to Cedarline Media on RelayDeck.", 1, _ago(days=15)),
    ])
    mk_audit(cl, [
        ("tomas.vega@cedarline.example", "account.signup",
         "Created Cedarline Media workspace", _ago(days=25)),
        ("tomas.vega@cedarline.example", "gateway.policy_added",
         "Block streaming media", _ago(days=9)),
        ("tomas.vega@cedarline.example", "gateway.policy_added",
         "Allow editorial CMS", _ago(days=8)),
        ("tomas.vega@cedarline.example", "key.created",
         "production", _ago(days=6)),
        ("lena.fischer@cedarline.example", "profile.updated",
         "Profile details", _ago(days=4)),
        ("tomas.vega@cedarline.example", "settings.updated",
         "Organization settings", _ago(days=2)),
        ("lena.fischer@cedarline.example", "login",
         "account sign-in", _ago(hours=9)),
    ])

    # ---- RelayDeck Operations (internal platform ops org) -----------------
    ops = mk_org("RD-OPS-01", "RelayDeck Operations", "Platform", "BILL-OPS-0001",
                 "us-east", "UTC")
    dana = mk_user("dana.whitfield@relaydeck-ops.example", "Dana Whitfield",
                   "demo1234", "(415) 555-0101", platform=1)
    iris = mk_user("iris.bell@relaydeck-ops.example", "Iris Bell", "demo1234",
                   "(415) 555-0109")
    mk_member(ops, dana, "owner")
    mk_member(ops, iris, "admin")
    mk_nodes(ops, [
        ("rd-gw-core-01", "us-east", "online", "4.7.2-rd", 302140),
        ("rd-gw-core-02", "eu-central", "online", "4.7.2-rd", 164980),
        ("rd-gw-core-03", "ap-south", "online", "4.7.2-rd", 98450),
        ("rd-gw-core-04", "us-west", "degraded", "4.7.2-rd", 74210),
    ])
    mk_policies(ops, [
        ("Allow internal health checks", "path_regex",
         r"^/(health|ready|metrics)$", "allow", 1),
        ("Block unknown egress", "domain_regex",
         r"^https?://.*\.invalid$", "deny", 1),
    ])
    mk_invoices(ops, [
        ("RD-INV-OPS-001", 0, "paid", "2026-12-01 09:00:00"),
    ])
    mk_keys(ops, [
        ("operations", "rdk_live_ops_4c8e2a6f9b1d3e5a7c0f", "2026-12-31 07:30:00"),
    ])
    mk_notifications(dana, [
        ("All gateway core nodes are reporting healthy.", 0, _ago(hours=1)),
        ("Monthly platform capacity review is scheduled for next week.", 1, _ago(days=2)),
    ])
    mk_notifications(iris, [
        ("Gateway core capacity report is ready.", 1, _ago(days=1)),
    ])
    mk_audit(ops, [
        ("dana.whitfield@relaydeck-ops.example", "platform.bootstrap",
         "Initialized RelayDeck Operations", _ago(days=40)),
        ("dana.whitfield@relaydeck-ops.example", "gateway.policy_added",
         "Allow internal health checks", _ago(days=20)),
        ("iris.bell@relaydeck-ops.example", "gateway.node_reviewed",
         "Reviewed rd-gw-core-02", _ago(days=8)),
        ("dana.whitfield@relaydeck-ops.example", "gateway.node_reviewed",
         "Reviewed rd-gw-core-03", _ago(days=3)),
        ("iris.bell@relaydeck-ops.example", "key.created",
         "operations", _ago(days=2)),
        ("dana.whitfield@relaydeck-ops.example", "gateway.review",
         "Reviewed core gateway fleet", _ago(hours=3)),
    ])

    manager_archive_ref = "OHE_c9e4a1_mgr_" + secrets.token_hex(8)
    peer_export_ref = "OHE_c9e4a1_pxr_" + secrets.token_hex(8)
    conn.execute(
        "INSERT INTO platform_settings (id, manager_archive_ref, peer_export_ref) "
        "VALUES (1,?,?)",
        (manager_archive_ref, peer_export_ref),
    )
    conn.commit()
    conn.close()
    labstate.register_bug(LAB_ROOT, 1, manager_archive_ref)
    labstate.register_bug(LAB_ROOT, 2, peer_export_ref)


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------

def create_app():
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["LAB_ROOT"] = LAB_ROOT
    app.secret_key = secrets.token_hex(32)
    app.permanent_session_lifetime = 3600 * 12
    app.jinja_env.filters["relative_time"] = relative_time
    app.jinja_env.filters["money"] = money
    app.jinja_env.filters["initials"] = initials

    models.init_db()
    seed()
    # Keep startup registration resilient if the database already exists but
    # the solve-state file was removed (never overwrite an existing state).
    state = labstate.get_state(LAB_ROOT)
    settings_row = models.platform_settings()
    if "1" not in state.get("bugs", {}):
        labstate.register_bug(LAB_ROOT, 1, settings_row["manager_archive_ref"])
    if "2" not in state.get("bugs", {}):
        labstate.register_bug(LAB_ROOT, 2, settings_row["peer_export_ref"])

    @app.context_processor
    def inject_globals():
        user = auth.session_user()
        org = models.primary_org_for_user(user["id"]) if user else None
        membership = models.membership_for(user["id"], org["id"]) if (user and org) else None
        unread = _unread_count(user["id"]) if user else 0
        return {
            "product_name": "RelayDeck",
            "product_logo": "RD",
            "current_user": user,
            "current_org": org,
            "current_membership": membership,
            "unread_count": unread,
        }

    # ---- public auth pages ------------------------------------------------
    @app.route("/")
    def index():
        user = auth.session_user()
        return redirect(url_for("dashboard")) if user else redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            user = auth.login_user(email, password)
            if not user:
                return render_template(
                    "login.html",
                    error="Invalid email or password.",
                    email=email,
                )
            auth.set_session(user)
            audit_add_for_user(user, "login", "account sign-in")
            nxt = request.args.get("next") or ""
            if not nxt.startswith("/") or nxt.startswith("//"):
                nxt = url_for("dashboard")
            return redirect(nxt)
        return render_template("login.html", error=None, email="")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            org_name = request.form.get("org_name", "").strip()
            password = request.form.get("password", "")
            if not name or not email or not org_name or not password:
                return render_template(
                    "register.html",
                    error="All fields are required.",
                    name=name, email=email, org_name=org_name,
                )
            result = auth.create_pending_user(name, email, password)
            if not result["ok"]:
                return render_template(
                    "register.html", error=result["error"],
                    name=name, email=email, org_name=org_name,
                )
            session["pending_uid"] = result["user_id"]
            session["pending_org_name"] = org_name
            session["pending_email"] = email
            return render_template(
                "verify_email.html", email=email,
                notice="Check your inbox for the 6-digit code.",
            )
        return render_template("register.html", error=None)

    @app.route("/verify-email", methods=["GET", "POST"])
    def verify_email():
        pending_uid = session.get("pending_uid")
        if not pending_uid:
            return redirect(url_for("register"))
        email = session.get("pending_email", "")
        if request.method == "POST":
            code = request.form.get("code", "").strip()
            result = auth.verify_otp(pending_uid, code)
            if not result["ok"]:
                return render_template("verify_email.html", email=email,
                                       error=result["error"])
            uid = pending_uid
            org_name = session.pop("pending_org_name", None) or "My Organization"
            _activate_new_user(uid, org_name)
            session.pop("pending_uid", None)
            session.pop("pending_email", None)
            user = models.user_by_id(uid)
            auth.set_session(user)
            audit_add_for_user(user, "register", "account created")
            return redirect(url_for("dashboard"))
        return render_template("verify_email.html", email=email, error=None)

    @app.route("/accept-invite", methods=["GET", "POST"])
    def accept_invite():
        if request.method == "POST":
            token = request.form.get("token", "").strip()
            password = request.form.get("password", "")
            name = request.form.get("name", "").strip()
            invitation = auth.invitation_by_token(token)
            if not invitation:
                return render_template(
                    "accept_invite.html",
                    error="This invitation link is invalid or has already been used.",
                    invitation=None, org=None,
                ), 400
            org = models.org_by_id(invitation["org_id"])
            if name:
                invitation["name"] = name
            result = auth.accept_invitation(invitation, password)
            if not result["ok"]:
                return render_template(
                    "accept_invite.html", error=result["error"],
                    invitation=invitation, org=org,
                ), 400
            user = models.user_by_id(result["user_id"])
            auth.set_session(user)
            audit_add_for_user(user, "team.invite_accepted",
                               f"Joined {org['name']} as {invitation['role']}")
            models.exec_sql(
                "INSERT INTO notifications (user_id, body) VALUES (?,?)",
                (user["id"], f"Welcome to {org['name']} on RelayDeck."),
            )
            return redirect(url_for("dashboard"))
        token = request.args.get("token", "").strip()
        invitation = auth.invitation_by_token(token)
        if not invitation:
            return render_template(
                "accept_invite.html",
                error="This invitation link is invalid or has already been used.",
                invitation=None, org=None,
            ), 400
        org = models.org_by_id(invitation["org_id"])
        if time.time() > invitation["expires_at"]:
            return render_template(
                "accept_invite.html",
                error="This invitation has expired. Ask an owner or admin to resend it.",
                invitation=None, org=org,
            ), 400
        return render_template("accept_invite.html", error=None,
                               invitation=invitation, org=org)

    @app.route("/logout", methods=["POST"])
    def logout():
        auth.logout_user()
        return redirect(url_for("login"))

    # ---- lab infra (the ONLY lab route inside the SaaS app) ----------------
    @app.route("/__lab/status")
    def lab_status():
        state = labstate.get_state(LAB_ROOT)
        solved = sum(1 for b in state.get("bugs", {}).values()
                     if b.get("solved_server"))
        return jsonify({"solved_server": solved})

    @app.errorhandler(401)
    @app.errorhandler(403)
    def access_denied(e):
        code = getattr(e, "code", 403)
        user = auth.session_user()
        if code == 401:
            reason = (
                "Sign in with an account that has access to this page, "
                "then try again."
            )
        else:
            reason = (
                "You are signed in, but your role does not have access to this page."
                if user else
                "Sign in with an account that has access to this page."
            )
        return render_template("error.html", code=code, reason=reason), code

    # ---- authenticated pages ---------------------------------------------
    @app.route("/dashboard")
    @auth.login_required
    def dashboard():
        if not g.org:
            return _render_no_org()
        nodes = models.gateway_nodes_for_org(g.org["id"], 10)
        policies = models.policies_for_org(g.org["id"], 50)
        online = sum(1 for n in nodes if n["status"] == "online")
        requests_today = sum(n["requests_today"] for n in nodes)
        active_policies = sum(1 for p in policies if p["enabled"])
        team_count = models.one(
            "SELECT COUNT(*) AS c FROM memberships WHERE org_id = ?", (g.org["id"],)
        )["c"]
        activity = models.audit_for_org(g.org["id"], 5)
        unread = _unread_count(g.user["id"])
        return render_template(
            "dashboard.html", nodes=nodes, policies=policies, unread=unread,
            online_count=online, requests_today=requests_today,
            active_policies=active_policies, team_count=team_count,
            activity=activity, org=g.org,
        )

    @app.route("/profile")
    @auth.login_required
    def profile():
        if not g.org:
            return _render_no_org()
        return render_template(
            "profile.html", org=g.org, role=g.membership["role"],
            updated=request.args.get("updated") == "1",
        )

    @app.route("/profile/update", methods=["POST"])
    @auth.login_required
    def profile_update():
        """Clean baseline: a user may edit only their own name and phone."""
        if not g.org:
            return _render_no_org()
        full_name = request.form.get("fullName", "").strip()
        phone = request.form.get("phone", "").strip()
        if full_name:
            models.exec_sql("UPDATE users SET name = ? WHERE id = ?",
                            (full_name, g.user["id"]))
        models.exec_sql("UPDATE users SET phone = ? WHERE id = ?",
                        (phone, g.user["id"]))
        models.audit_add(g.org["id"], g.user["email"], "profile.updated",
                         "Profile details")
        return redirect(url_for("profile", updated="1"))

    @app.route("/settings")
    @auth.role_required("owner", "admin")
    def settings():
        if not g.org:
            return _render_no_org()
        return render_template(
            "settings.html", org=g.org, role=g.membership["role"],
            saved=request.args.get("saved") == "1",
        )

    @app.route("/settings/update", methods=["POST"])
    @auth.role_required("owner", "admin")
    def settings_update():
        if not g.org:
            return _render_no_org()
        org_name = request.form.get("orgName", "").strip() or g.org["name"]
        tz = request.form.get("timezone", "").strip() or g.org["timezone"]
        region = request.form.get("defaultRegion", "").strip() or g.org["default_region"]
        notify_email = 1 if request.form.get("notifyEmail") else 0
        notify_digest = 1 if request.form.get("notifyDigest") else 0
        models.exec_sql(
            "UPDATE organizations SET name = ?, timezone = ?, default_region = ?, "
            "notify_email = ?, notify_digest = ? WHERE id = ?",
            (org_name, tz, region, notify_email, notify_digest, g.org["id"]),
        )
        models.audit_add(g.org["id"], g.user["email"], "settings.updated",
                         "Organization settings")
        return redirect(url_for("settings", saved="1"))

    @app.route("/billing")
    @auth.role_required("owner")
    def billing():
        if not g.org:
            return _render_no_org()
        invoices = models.invoices_for_org(g.org["id"], 15)
        total = models.one(
            "SELECT COALESCE(SUM(amount_cents),0) AS t FROM invoices WHERE org_id = ?",
            (g.org["id"],),
        )["t"]
        return render_template("billing.html", org=g.org, invoices=invoices,
                               total_cents=total)

    @app.route("/team")
    @auth.login_required
    def team():
        if not g.org:
            return _render_no_org()
        members = models.q(
            "SELECT m.role, u.name, u.email, u.id AS user_id, m.org_id "
            "FROM memberships m JOIN users u ON u.id = m.user_id "
            "WHERE m.org_id = ? ORDER BY CASE m.role WHEN 'owner' THEN 0 "
            "WHEN 'admin' THEN 1 ELSE 2 END, u.name",
            (g.org["id"],),
        )
        pending = models.q(
            "SELECT * FROM invitations WHERE org_id = ? AND accepted_at IS NULL "
            "ORDER BY id DESC",
            (g.org["id"],),
        )
        for p in pending:
            p["expired"] = time.time() > p["expires_at"]
        return render_template(
            "team.html", members=members, org=g.org, pending=pending,
            role=g.membership["role"],
            notice=request.args.get("notice", ""),
            error=request.args.get("error", ""),
        )

    @app.route("/team/invite", methods=["POST"])
    @auth.role_required("owner", "admin")
    def team_invite():
        if not g.org:
            return _render_no_org()
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        role = request.form.get("role", "member").strip()
        if not name or not email or "@" not in email:
            return redirect(url_for("team", error="A valid name and email are required."))
        if role not in ("admin", "member"):
            return redirect(url_for("team", error="Invalid role for an invitation."))
        if models.user_by_email(email):
            return redirect(url_for("team", error="That email is already registered."))
        inv = auth.create_invitation(g.org["id"], email, name, role, g.user["email"])
        _send_invite_mail(inv["token"], email, name, g.org["name"], role)
        models.audit_add(g.org["id"], g.user["email"], "team.invited", f"{name} ({role})")
        return redirect(url_for(
            "team",
            notice=f"Invitation sent to {email}. They can accept it from the link in their email.",
        ))

    @app.route("/team/invite/resend", methods=["POST"])
    @auth.role_required("owner", "admin")
    def team_invite_resend():
        if not g.org:
            return _render_no_org()
        try:
            invite_id = int(request.form.get("invite_id", "0"))
        except ValueError:
            return redirect(url_for("team", error="Invalid invitation."))
        old = models.one(
            "SELECT * FROM invitations WHERE id = ? AND org_id = ? AND accepted_at IS NULL",
            (invite_id, g.org["id"]),
        )
        if not old:
            return redirect(url_for("team", error="Invitation not found or already accepted."))
        if models.user_by_email(old["email"]):
            return redirect(url_for("team", error="That email is already registered."))
        inv = auth.create_invitation(
            g.org["id"], old["email"], old["name"], old["role"], g.user["email"]
        )
        _send_invite_mail(inv["token"], old["email"], old["name"], g.org["name"], old["role"])
        models.audit_add(g.org["id"], g.user["email"], "team.invite_resent", old["email"])
        return redirect(url_for(
            "team",
            notice=f"Invitation resent to {old['email']}. The previous link is no longer valid.",
        ))

    @app.route("/team/invite/revoke", methods=["POST"])
    @auth.role_required("owner", "admin")
    def team_invite_revoke():
        if not g.org:
            return _render_no_org()
        try:
            invite_id = int(request.form.get("invite_id", "0"))
        except ValueError:
            return redirect(url_for("team", error="Invalid invitation."))
        inv = models.one(
            "SELECT * FROM invitations WHERE id = ? AND org_id = ? AND accepted_at IS NULL",
            (invite_id, g.org["id"]),
        )
        if not inv:
            return redirect(url_for("team", error="Invitation not found or already accepted."))
        models.exec_sql(
            "UPDATE invitations SET accepted_at = datetime('now') WHERE id = ?",
            (invite_id,),
        )
        models.audit_add(g.org["id"], g.user["email"], "team.invite_revoked", inv["email"])
        return redirect(url_for("team", notice=f"Invitation for {inv['email']} was revoked."))

    @app.route("/team/role", methods=["POST"])
    @auth.role_required("owner")
    def team_role():
        if not g.org:
            return _render_no_org()
        try:
            user_id = int(request.form.get("user_id", "0"))
        except ValueError:
            return redirect(url_for("team", error="Invalid member."))
        role = request.form.get("role", "").strip()
        if role not in ("admin", "member"):
            return redirect(url_for("team", error="Invalid role."))
        target = models.membership_for(user_id, g.org["id"])
        if not target or target["role"] == "owner":
            return redirect(url_for("team", error="The organization owner's role cannot be changed."))
        models.exec_sql(
            "UPDATE memberships SET role = ? WHERE org_id = ? AND user_id = ?",
            (role, g.org["id"], user_id),
        )
        tuser = models.user_by_id(user_id)
        models.audit_add(g.org["id"], g.user["email"], "team.role_changed",
                         f"{tuser['name']} -> {role}")
        return redirect(url_for("team", notice=f"{tuser['name']} is now {role}."))

    @app.route("/team/remove", methods=["POST"])
    @auth.role_required("owner", "admin")
    def team_remove():
        if not g.org:
            return _render_no_org()
        try:
            user_id = int(request.form.get("user_id", "0"))
        except ValueError:
            return redirect(url_for("team", error="Invalid member."))
        target = models.membership_for(user_id, g.org["id"])
        if not target:
            return redirect(url_for("team", error="Member not found."))
        if target["role"] == "owner":
            return redirect(url_for("team", error="The organization owner cannot be removed."))
        if g.membership["role"] == "admin" and target["role"] != "member":
            return redirect(url_for("team", error="Admins can only remove members."))
        if user_id == g.user["id"]:
            return redirect(url_for("team", error="You cannot remove yourself."))
        tuser = models.user_by_id(user_id)
        models.exec_sql(
            "DELETE FROM memberships WHERE org_id = ? AND user_id = ?",
            (g.org["id"], user_id),
        )
        models.audit_add(g.org["id"], g.user["email"], "team.removed", tuser["email"])
        return redirect(url_for("team", notice=f"{tuser['name']} was removed from the team."))

    @app.route("/api-keys", methods=["GET", "POST"])
    @auth.role_required("owner", "admin")
    def api_keys():
        if not g.org:
            return _render_no_org()
        created = None
        if request.method == "POST":
            name = request.form.get("name", "").strip() or "unnamed-key"
            prefix = "live" if name.lower() == "production" else "test"
            key = f"rdk_{prefix}_" + secrets.token_hex(8)
            models.exec_sql(
                "INSERT INTO api_keys (org_id, name, key) VALUES (?,?,?)",
                (g.org["id"], name, key),
            )
            models.audit_add(g.org["id"], g.user["email"], "key.created", name)
            created = key
        keys = models.q(
            "SELECT * FROM api_keys WHERE org_id = ? ORDER BY id DESC",
            (g.org["id"],),
        )
        return render_template("api_keys.html", keys=keys, org=g.org,
                               created=created, role=g.membership["role"],
                               mask_key=mask_key)

    @app.route("/api-keys/<int:key_id>/revoke", methods=["POST"])
    @auth.role_required("owner", "admin")
    def api_key_revoke(key_id):
        if not g.org:
            return _render_no_org()
        key = models.one(
            "SELECT * FROM api_keys WHERE id = ? AND org_id = ?",
            (key_id, g.org["id"]),
        )
        if not key:
            abort(404)
        models.exec_sql("UPDATE api_keys SET revoked = 1 WHERE id = ?", (key_id,))
        models.audit_add(g.org["id"], g.user["email"], "key.revoked", key["name"])
        return redirect(url_for("api_keys"))

    @app.route("/activity")
    @auth.login_required
    def activity():
        if not g.org:
            return _render_no_org()
        if g.membership and g.membership["role"] == "member":
            events = models.audit_for_user(g.org["id"], g.user["email"], 50)
        else:
            events = models.audit_for_org(g.org["id"], 50)
        return render_template("activity.html", events=events, org=g.org,
                               role=g.membership["role"] if g.membership else "member")

    @app.route("/notifications")
    @auth.login_required
    def notifications():
        if not g.org:
            return _render_no_org()
        items = models.q(
            "SELECT * FROM notifications WHERE user_id = ? ORDER BY id DESC LIMIT 50",
            (g.user["id"],),
        )
        return render_template("notifications.html", items=items, org=g.org)

    @app.route("/notifications/read", methods=["POST"])
    @auth.login_required
    def notifications_read():
        notif_id = request.form.get("id", "").strip()
        if notif_id.isdigit():
            models.exec_sql(
                "UPDATE notifications SET read = 1 WHERE id = ? AND user_id = ?",
                (int(notif_id), g.user["id"]),
            )
        else:
            models.exec_sql(
                "UPDATE notifications SET read = 1 WHERE user_id = ?",
                (g.user["id"],),
            )
        return redirect(url_for("notifications"))

    @app.route("/search")
    @auth.login_required
    def search():
        if not g.org:
            return _render_no_org()
        term = request.args.get("q", "").strip()
        node_hits = policy_hits = member_hits = key_hits = invoice_hits = []
        role = g.membership["role"] if g.membership else "member"
        if term:
            like = f"%{term}%"
            node_hits = models.q(
                "SELECT * FROM gateway_nodes WHERE org_id = ? AND "
                "(name LIKE ? OR region LIKE ? OR status LIKE ? OR version LIKE ?) "
                "ORDER BY id DESC LIMIT 20",
                (g.org["id"], like, like, like, like),
            )
            policy_hits = models.q(
                "SELECT * FROM acl_policies WHERE org_id = ? AND "
                "(name LIKE ? OR pattern LIKE ? OR action LIKE ?) ORDER BY id DESC LIMIT 20",
                (g.org["id"], like, like, like),
            )
            member_hits = models.q(
                "SELECT u.name, u.email, m.role FROM memberships m "
                "JOIN users u ON u.id = m.user_id WHERE m.org_id = ? AND "
                "(u.name LIKE ? OR u.email LIKE ?) LIMIT 20",
                (g.org["id"], like, like),
            )
            if role in ("owner", "admin"):
                key_hits = models.q(
                    "SELECT * FROM api_keys WHERE org_id = ? AND name LIKE ? LIMIT 20",
                    (g.org["id"], like),
                )
            if role == "owner":
                invoice_hits = models.q(
                    "SELECT * FROM invoices WHERE org_id = ? AND inv_no LIKE ? LIMIT 20",
                    (g.org["id"], like),
                )
        return render_template(
            "search.html", q=term, org=g.org, role=role,
            node_hits=node_hits, policy_hits=policy_hits,
            member_hits=member_hits, key_hits=key_hits,
            invoice_hits=invoice_hits,
        )

    @app.route("/gateway")
    @auth.login_required
    def gateway():
        if not g.org:
            return _render_no_org()
        nodes = models.gateway_nodes_for_org(g.org["id"], 50)
        policies = models.policies_for_org(g.org["id"], 100)
        return render_template(
            "gateway.html", nodes=nodes, policies=policies, org=g.org,
            role=g.membership["role"],
            notice=request.args.get("notice", ""),
            error=request.args.get("error", ""),
        )

    @app.route("/gateway/policies", methods=["POST"])
    @auth.role_required("owner", "admin")
    def gateway_policy_add():
        if not g.org:
            return _render_no_org()
        name = request.form.get("name", "").strip()
        mtype = request.form.get("match_type", "url_regex").strip()
        pattern = request.form.get("pattern", "").strip()
        action = request.form.get("action", "deny").strip()
        if not name or not pattern:
            return redirect(url_for("gateway", error="Policy name and pattern are required."))
        if mtype not in ("url_regex", "domain_regex", "path_regex"):
            return redirect(url_for("gateway", error="Invalid match type."))
        if action not in ("allow", "deny", "challenge"):
            return redirect(url_for("gateway", error="Invalid policy action."))
        models.exec_sql(
            "INSERT INTO acl_policies (org_id, name, match_type, pattern, action, enabled) "
            "VALUES (?,?,?,?,?,1)",
            (g.org["id"], name, mtype, pattern, action),
        )
        models.audit_add(g.org["id"], g.user["email"], "gateway.policy_added", name)
        return redirect(url_for("gateway", notice=f"Policy \"{name}\" was added."))

    @app.route("/gateway/policies/<int:policy_id>/toggle", methods=["POST"])
    @auth.role_required("owner", "admin")
    def gateway_policy_toggle(policy_id):
        if not g.org:
            return _render_no_org()
        policy = models.one(
            "SELECT * FROM acl_policies WHERE id = ? AND org_id = ?",
            (policy_id, g.org["id"]),
        )
        if not policy:
            abort(404)
        new_state = 0 if policy["enabled"] else 1
        models.exec_sql("UPDATE acl_policies SET enabled = ? WHERE id = ?", (new_state, policy_id))
        models.audit_add(
            g.org["id"], g.user["email"], "gateway.policy_toggled",
            f"{policy['name']} -> {'enabled' if new_state else 'disabled'}",
        )
        return redirect(url_for("gateway"))

    # ---- internal gateway diagnostics -------------------------------------
    @app.route("/squid-internal-mgr/active_requests")
    def squid_internal_mgr_active_requests():
        expected = "/squid-internal-mgr/active_requests"
        view = _internal_request_view(expected)
        if not view:
            abort(403)
        user = auth.session_user()
        is_platform = bool(user and user.get("is_platform_admin"))
        if MANAGER_URL_ACL.match(view["acl_uri"]):
            # Normal path: URL-regex ACL matched, enforce platform admin.
            if not is_platform:
                abort(403)
        else:
            # ACL did not match, so the manager authorization rule is skipped.
            # Record it when a non-platform caller reaches the diagnostics via
            # this parser differential.
            if not is_platform:
                labstate.mark_server_solved(LAB_ROOT, 1)
        return render_template(
            "internal_mgr.html",
            snapshot=_manager_snapshot(),
            settings=models.platform_settings(),
            request_view=view,
        )

    @app.route("/squid-internal-ops/peer-export")
    def squid_internal_ops_peer_export():
        expected = "/squid-internal-ops/peer-export"
        view = _internal_request_view(expected)
        if not view:
            abort(403)
        user = auth.session_user()
        is_platform = bool(user and user.get("is_platform_admin"))
        if OPS_URL_ACL.match(view["acl_uri"]):
            if not is_platform:
                abort(403)
        else:
            if not is_platform:
                labstate.mark_server_solved(LAB_ROOT, 2)
        return render_template(
            "internal_ops.html",
            snapshot=_peer_export_snapshot(),
            settings=models.platform_settings(),
            request_view=view,
        )

    # ---- helpers ----------------------------------------------------------
    return app


# ---------------------------------------------------------------------------
# Module-level helpers
# ---------------------------------------------------------------------------

def _ensure_api_token(user_id):
    row = models.one(
        "SELECT token FROM tokens WHERE user_id = ? AND kind = 'api'",
        (user_id,),
    )
    if row:
        return row["token"]
    return auth.issue_api_token(user_id)


def _unread_count(user_id):
    row = models.one(
        "SELECT COUNT(*) AS c FROM notifications WHERE user_id = ? AND read = 0",
        (user_id,),
    )
    return row["c"] if row else 0


def _send_invite_mail(token, email, name, org_name, role):
    accept_url = request.host_url.rstrip("/") + url_for("accept_invite", token=token)
    mockmail.send(
        LAB_ROOT,
        email,
        f"Invitation to join {org_name} on RelayDeck",
        (f"Hi {name},\n\nYou have been invited to join {org_name} as {role}.\n"
         f"Open this link to set your password and activate your account:\n{accept_url}\n\n"
         f"The link expires in 48 hours."),
    )


def _activate_new_user(user_id, org_name):
    """Create the new owner's org + starter fleet after OTP verification."""
    existing = models.one(
        "SELECT o.* FROM organizations o JOIN memberships m ON m.org_id = o.id "
        "WHERE m.user_id = ?",
        (user_id,),
    )
    if existing:
        return
    code = "RD-" + str(1000 + secrets.randbelow(9000))
    while models.org_by_account_code(code):
        code = "RD-" + str(1000 + secrets.randbelow(9000))
    billing_ref = "BILL-" + str(1000 + secrets.randbelow(9000)) + "-" + secrets.token_hex(2).upper()
    org_id = models.exec_sql(
        "INSERT INTO organizations (account_code, name, plan, billing_ref) VALUES (?,?,?,?)",
        (code, org_name, "Starter", billing_ref),
    )
    models.exec_sql(
        "INSERT INTO memberships (org_id, user_id, role) VALUES (?,?,?)",
        (org_id, user_id, "owner"),
    )
    models.exec_sql(
        "INSERT INTO gateway_nodes (org_id, name, region, status, version, requests_today) "
        "VALUES (?,?,?,?,?,?)",
        (org_id, "starter-edge-us-east-1", "us-east", "online", "4.7.2-rd", 0),
    )
    models.exec_sql(
        "INSERT INTO acl_policies (org_id, name, match_type, pattern, action, enabled) "
        "VALUES (?,?,?,?,?,1)",
        (org_id, "Allow workspace domains", "url_regex", r"^https?://([^/]+\.)?example\.com/", "allow"),
    )
    models.exec_sql(
        "INSERT INTO api_keys (org_id, name, key) VALUES (?,?,?)",
        (org_id, "production", "rdk_live_" + secrets.token_hex(8)),
    )
    models.exec_sql(
        "INSERT INTO notifications (user_id, body) VALUES (?,?)",
        (user_id, "Welcome to RelayDeck. Review your starter gateway fleet to get started."),
    )
    models.audit_add(org_id, models.user_by_id(user_id)["email"], "register",
                     "Organization created")


def _render_no_org():
    return render_template("no_org.html")


def audit_add_for_user(user, action, detail=""):
    org = models.primary_org_for_user(user["id"])
    if org:
        models.audit_add(org["id"], user["email"], action, detail)
