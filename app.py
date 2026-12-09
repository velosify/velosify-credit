"""
VelosifyCredit credit restoration site + client portal.

Three surfaces in one Flask app:

  * the public landing page and order flow (Stripe Checkout, one-time fee)
  * the members area, where clients upload intake documents and follow
    their case
  * an admin area for reviewing those documents and moving cases along

Run locally:
    pip install -r requirements.txt
    python app.py            # http://127.0.0.1:5000

With no Stripe keys set the checkout step is simulated so the whole flow is
clickable offline. See config.py for every setting.
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import secrets
import shutil
import sys
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import (Flask, Response, abort, flash, g, jsonify, redirect,
                   render_template, request, send_file, session, url_for)
from markupsafe import Markup, escape
from werkzeug.exceptions import HTTPException

import config
import db as database
import mailer
from auth import (current_user, hash_password, is_admin, is_specialist,
                  is_staff, login_user, logout_user, normalize_email,
                  password_problem, require_admin, require_login,
                  require_staff, valid_email, verify_password)
import security
from security import (audit, client_ip, clear_failures, consume_token,
                      csrf_ok, csrf_token, issue_token, record_failure,
                      retry_after_minutes, sweep_failures, throttled)
from db import (CASE_STAGE_KEYS, CASE_STAGE_LABELS, CASE_STAGES, DOC_STATUSES,
                LEAD_STATUS_KEYS, LEAD_STATUS_LABELS, LEAD_STATUSES,
                DOCUMENT_TYPE_KEYS, DOCUMENT_TYPES, MESSAGE_MAX, add_event,
                document_status_for, get_db, mark_thread_read, post_message,
                row_to_dict, thread_for, unread_by_client, unread_for_client,
                utcnow, billing_for, record_payment)

try:
    import stripe
    HAS_STRIPE = True
except ImportError:  # pragma: no cover. the app still runs in dev mode
    stripe = None
    HAS_STRIPE = False

app = Flask(__name__)
app.secret_key = config.SECRET_KEY
app.permanent_session_lifetime = timedelta(days=30)
# Flask rejects the request body before our handler runs, which gives a
# clean 413 instead of a half-written file on disk.
app.config["MAX_CONTENT_LENGTH"] = config.MAX_UPLOAD_BYTES
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = config.APP_BASE_URL.startswith("https://")

# Fingerprinted asset URLs. Every /static reference gains a ?v=<hash of the
# file>, so a deploy changes the URL and no cache anywhere can serve a stale
# stylesheet. Without this, an intermediary that sets its own browser TTL
# (Cloudflare defaults to 4 hours) will keep handing visitors the previous
# CSS long after the origin has been updated, and purging the edge cache
# does not recall what browsers already stored.
#
# Because the URL now changes whenever the bytes do, the files themselves can
# be cached hard and forever.
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 60 * 60 * 24 * 365

_ASSET_HASHES: dict[str, tuple[float, str]] = {}


def asset_fingerprint(filename: str) -> str:
    """Short content hash for a file under /static, memoised on mtime so the
    digest is computed once per file per deploy rather than per request."""
    path = Path(app.static_folder or "static") / filename
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return "0"
    cached = _ASSET_HASHES.get(filename)
    if cached and cached[0] == mtime:
        return cached[1]
    digest = hashlib.md5(path.read_bytes()).hexdigest()[:10]
    _ASSET_HASHES[filename] = (mtime, digest)
    return digest


def absolute_url(path: str) -> str:
    """Build a fully-qualified URL for social metadata.

    Prefers APP_BASE_URL, but falls back to the live request host when that
    setting still points at localhost. Open Graph images must be absolute, so
    an unset APP_BASE_URL would otherwise publish link previews pointing at
    127.0.0.1 and every share would render blank.
    """
    base = config.APP_BASE_URL
    if not base or base.startswith(("http://127.0.0.1", "http://localhost")):
        base = request.url_root.rstrip("/") if request else base
    return f"{base}{path}"


@app.context_processor
def _social_meta() -> dict:
    return {"absolute_url": absolute_url}


@app.context_processor
def _fingerprinted_url_for() -> dict:
    def versioned(endpoint: str, **values):
        if endpoint == "static" and values.get("filename"):
            values["v"] = asset_fingerprint(values["filename"])
        return url_for(endpoint, **values)
    return {"url_for": versioned}


app.teardown_appcontext(database.close_db)
database.init_db()

import letters  # noqa: E402  e-signed letters; needs the tables init_db just made
app.register_blueprint(letters.bp)

import affiliates  # noqa: E402  referral links, sign-up and dashboards
app.register_blueprint(affiliates.bp)

import notify  # noqa: E402  push, texts and automatic reminders
app.register_blueprint(notify.bp)
notify.start_reminder_loop(app)

import casework  # noqa: E402  scores, dispute items, follow-ups, staff tools
app.register_blueprint(casework.bp)

import enroll  # noqa: E402  the private sign-up link and approving sign-ups
app.register_blueprint(enroll.bp)

import idiq  # noqa: E402  IdentityIQ sign-up, identity check and report pulls
app.register_blueprint(idiq.bp)

if config.STORAGE_AT_RISK:
    # Loud, and at boot, because the failure it describes is silent. The app
    # starts perfectly well on an empty database; the only symptom is that
    # everybody's clients are gone, and by then the previous container has
    # been destroyed and there is nothing to recover.
    print(
        "\n" + "!" * 72 +
        "\n  DATA IS ON EPHEMERAL STORAGE AND WILL BE LOST ON THE NEXT DEPLOY"
        f"\n  database: {config.DB_PATH}"
        f"\n  uploads:  {config.UPLOAD_DIR}"
        f"\n  mounts:   nearest mount point is {config.DB_MOUNT or 'unknown'}"
        "\n"
        f"\n  Why: {config.STORAGE_REASON}."
        "\n"
        "\n  Attach a volume in the host's dashboard, mount it at /data, and"
        "\n  set DATA_DIR=/data. Setting the variable without attaching the"
        "\n  volume changes nothing.\n"
        + "!" * 72 + "\n",
        flush=True,
    )

if config.BILLING_ENABLED and HAS_STRIPE:
    stripe.api_key = config.STRIPE_SECRET_KEY


# ---------------------------------------------------------------------------
# Template globals
# ---------------------------------------------------------------------------

@app.context_processor
def inject_globals() -> dict:
    return {
        "cfg": config,
        "user": current_user(),
        "is_admin": is_admin(),
        "is_staff": is_staff(),
        "is_specialist": is_specialist(),
        "unread": _nav_unread(),
        "current_year": datetime.now(timezone.utc).year,
        "CASE_STAGES": CASE_STAGES,
        "CASE_STAGE_LABELS": CASE_STAGE_LABELS,
    }


@app.context_processor
def _client_doc_status() -> dict:
    """The client's document checklist on every portal page, so the camera
    button in the tab bar can open straight to whatever is still missing."""
    try:
        user = current_user()
        if user and user["role"] == "client":
            return {"doc_status": document_status_for(get_db(), int(user["id"])),
                    "client_open": bool(_paid_order(user["id"]))}
    except Exception:  # pragma: no cover - a nav button must never break a page
        pass
    return {"doc_status": None, "client_open": True}


def _nav_unread() -> int:
    """The number on the Messages tab, for whoever is signed in.

    Runs on every rendered page, so it is one indexed count and nothing more,
    and it does not run at all for a visitor who is not signed in.
    """
    user = current_user()
    if not user:
        return 0
    conn = get_db()
    if user["role"] == "client":
        return unread_for_client(conn, user)
    if user["role"] == "specialist":
        return sum(unread_by_client(conn, specialist_id=int(user["id"])).values())
    if user["role"] == "admin":
        return sum(unread_by_client(conn).values())
    return 0


@app.template_filter("money")
def money_filter(cents: int) -> str:
    return f"${cents / 100:,.2f}".replace(".00", "")


@app.template_filter("filesize")
def filesize_filter(num: int) -> str:
    value = float(num or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GB"


try:
    from zoneinfo import ZoneInfo
    _DISPLAY_TZ = ZoneInfo(os.environ.get("DISPLAY_TIMEZONE")
                           or os.environ.get("LETTER_TIMEZONE") or "America/Detroit")
except Exception:  # missing tz database: fall back to showing UTC
    _DISPLAY_TZ = None


@app.template_filter("datetime")
def datetime_filter(iso: str | None, fmt: str = "%b %-d, %Y at %-I:%M %p") -> str:
    if not iso:
        return "n/a"
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        return iso
    # Stored timestamps are UTC with an offset. Show them in the business's own
    # time zone (DISPLAY_TIMEZONE, default America/Detroit). Date-only strings
    # carry no offset and are left exactly as written.
    if dt.tzinfo is not None and _DISPLAY_TZ is not None:
        dt = dt.astimezone(_DISPLAY_TZ)
    return dt.strftime(fmt)


@app.template_filter("date")
def date_filter(iso: str | None) -> str:
    return datetime_filter(iso, "%b %-d, %Y")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _client_ip() -> str:
    """Real client IP behind a proxy (Railway, Cloudflare). Takes the first
    hop in X-Forwarded-For, which is the client as far as we can tell."""
    fwd = request.headers.get("X-Forwarded-For", "")
    if fwd:
        return fwd.split(",")[0].strip()[:64]
    return (request.remote_addr or "")[:64]


def _paid_order(user_id: int) -> dict | None:
    return row_to_dict(get_db().execute(
        "SELECT * FROM orders WHERE user_id = ? AND status = 'paid' "
        "ORDER BY paid_at DESC, id DESC LIMIT 1",
        (user_id,),
    ).fetchone())


def _pending_order(user_id: int) -> dict | None:
    return row_to_dict(get_db().execute(
        "SELECT * FROM orders WHERE user_id = ? AND status = 'pending' "
        "ORDER BY created_at DESC, id DESC LIMIT 1",
        (user_id,),
    ).fetchone())


# ---------------------------------------------------------------------------
# Who may open whose file
#
# An administrator sees every client. A specialist sees the clients assigned
# to them and has no way to learn that any other client exists. That second
# half is why this returns 404 rather than 403: a 403 on /admin/clients/57
# and a 404 on /admin/clients/58 is a way of counting the customer list, and
# a specialist who has left for a competitor should not be able to do that.
#
# Every route that reads or writes a client's file goes through here. There is
# no second copy of this rule anywhere, because a second copy is the one that
# eventually disagrees.
# ---------------------------------------------------------------------------

def _visible_client(user_id: int) -> dict:
    row = row_to_dict(get_db().execute(
        "SELECT * FROM users WHERE id = ? AND role = 'client'", (user_id,)
    ).fetchone())
    if not row:
        abort(404)
    if is_admin():
        return row
    me = current_user()
    if is_specialist() and row.get("assigned_to") == int(me["id"]):
        return row
    abort(404)


def _can_see_client(user_id: int) -> bool:
    """Same rule, as a question rather than a gate. For the file download,
    where the client themselves is also a legitimate answer."""
    if is_admin():
        return True
    me = current_user()
    if not me or me["role"] != "specialist":
        return False
    row = get_db().execute("SELECT assigned_to FROM users WHERE id = ?",
                           (user_id,)).fetchone()
    return bool(row and row["assigned_to"] == int(me["id"]))


def _specialists() -> list[dict]:
    return [dict(r) for r in get_db().execute(
        "SELECT id, first_name, last_name, email, last_login_at FROM users "
        "WHERE role = 'specialist' ORDER BY first_name, last_name"
    ).fetchall()]


def _staff_name(user: dict) -> str:
    """What a client sees on a staff message. First name and last initial:
    enough to know who they are talking to, without publishing a directory."""
    first = (user.get("first_name") or "").strip()
    last = (user.get("last_name") or "").strip()
    if first and last:
        return f"{first} {last[0]}."
    return first or (user.get("email") or "").split("@")[0]


def _safe_ext(filename: str) -> str | None:
    """Return the lowercased extension if we accept it, else None."""
    ext = Path(filename or "").suffix.lower()
    return ext if ext in config.ALLOWED_UPLOAD_EXTS else None


_PHONE_NON_DIGIT = re.compile(r"\D+")


def phone_problem(phone: str) -> str | None:
    """Reason a phone number is unusable, or None if it's fine.

    Deliberately relaxed about formatting, since people type numbers with
    dashes, dots, parentheses and a leading +1, and rejecting those reads as
    the form being broken. What it does insist on is enough digits to be a
    real number. The case team has to be able to reach the client, which is
    why this is required rather than optional.
    """
    digits = _PHONE_NON_DIGIT.sub("", phone or "")
    if not digits:
        return "Please enter a phone number so we can reach you about your case."
    # A US number written with its country code is still ten digits.
    if len(digits) == 11 and digits.startswith("1"):
        digits = digits[1:]
    if len(digits) < 10:
        return "That phone number looks too short. Please include the area code."
    if len(digits) > 15:
        return "That phone number doesn't look right."
    return None


_UNSAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def _display_name(filename: str) -> str:
    """Sanitised version of the client's original filename, kept only for
    display. It never touches the filesystem. See _store_upload."""
    base = Path(filename or "file").name
    cleaned = _UNSAFE_NAME.sub("_", base).strip("._-") or "file"
    return cleaned[:120]


def _store_upload(file_storage, user_id: int) -> tuple[str, int, str]:
    """Write an uploaded file to disk under a random name.

    Returns (stored_name, size_bytes, mime_type). The name on disk is
    unguessable and derived from nothing the client controls, so a hostile
    filename can't traverse out of the upload directory or collide with
    another client's file.
    """
    ext = _safe_ext(file_storage.filename)
    stored_name = f"{user_id}_{secrets.token_hex(16)}{ext}"
    dest = config.UPLOAD_DIR / stored_name
    file_storage.save(str(dest))
    size = dest.stat().st_size
    # Derived from the extension we already allow-listed, never from the
    # browser's Content-Type. That header is set by whoever is uploading, and
    # storing it meant a file called report.pdf could be handed back as
    # text/html and run as script on our own origin.
    mime = mime_for_ext(ext)
    return stored_name, size, mime


# The only Content-Type any stored document is ever served with. Keyed on the
# extension allow-list in config, so adding an extension there without adding
# it here degrades to a download rather than to a guess.
_EXT_MIME = {
    ".pdf":  "application/pdf",
    ".png":  "image/png",
    ".jpg":  "image/jpeg",
    ".jpeg": "image/jpeg",
    ".heic": "image/heic",
    ".webp": "image/webp",
    ".doc":  "application/msword",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
}

# Types a browser may render in place. Anything else is sent as a download, so
# an unexpected type can never execute in our origin.
_INLINE_SAFE = {"application/pdf", "image/png", "image/jpeg", "image/webp"}


def mime_for_ext(ext: str) -> str:
    return _EXT_MIME.get((ext or "").lower(), "application/octet-stream")


def _cancellation_deadline(order: dict | None) -> str | None:
    """CROA gives the consumer three business days to cancel. Business days
    means skipping weekends, so we walk the calendar rather than adding a
    flat timedelta."""
    if not order or not order.get("paid_at"):
        return None
    try:
        dt = datetime.fromisoformat(order["paid_at"])
    except ValueError:
        return None
    remaining = config.CANCELLATION_DAYS
    while remaining > 0:
        dt += timedelta(days=1)
        if dt.weekday() < 5:
            remaining -= 1
    return dt.isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Public pages
# ---------------------------------------------------------------------------

@app.get("/")
def landing():
    return render_template("landing.html")


@app.get("/favicon.ico")
def favicon():
    """Browsers request this path directly regardless of the <link> tags, so
    serve it rather than logging a 404 on every first visit."""
    return send_file(str(Path(app.static_folder) / "img" / "favicon.ico"),
                     mimetype="image/x-icon")


@app.get("/site.webmanifest")
def site_webmanifest():
    """Lets Android use the large icons when the site is added to a home
    screen. Served from a route so it picks up the brand name and colours
    from config instead of duplicating them in a static file."""
    return jsonify({
        "name": config.BRAND_NAME,
        "short_name": config.BRAND_NAME,
        # Opened from a home screen, the portal is what people came for. A
        # visitor who is not signed in is sent to the sign-in page from there.
        "start_url": "/portal",
        "scope": "/",
        "display": "standalone",
        "background_color": "#f6f9fd",
        "theme_color": "#ffffff",
        "icons": [
            {"src": url_for("static", filename="img/favicon-192.png"),
             "sizes": "192x192", "type": "image/png"},
            {"src": url_for("static", filename="img/favicon-512.png"),
             "sizes": "512x512", "type": "image/png"},
        ],
    })


# ---------------------------------------------------------------------------
# Logging and error reporting
#
# Stdout is where the platform collects logs from, so that is where these go.
# Sentry is wired only if both the DSN and the package are present, so the
# app boots identically with neither.
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=getattr(logging, config.LOG_LEVEL, logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
    stream=sys.stdout,
)

if config.SENTRY_DSN:
    try:
        import sentry_sdk
        from sentry_sdk.integrations.flask import FlaskIntegration

        sentry_sdk.init(
            dsn=config.SENTRY_DSN,
            integrations=[FlaskIntegration()],
            # This application handles credit reports and Social Security
            # proofs. Never let the reporter attach request bodies, headers or
            # anything that could carry one.
            send_default_pii=False,
            max_request_body_size="never",
            traces_sample_rate=0.0,
        )
        app.logger.info("sentry enabled")
    except ImportError:
        app.logger.warning("SENTRY_DSN is set but sentry-sdk is not installed")


# Every outbound message lands in the audit log, delivered or not. Without
# this, "did Kevin ever get his invite?" had no answer inside the product: the
# only record was a line in a log nobody keeps, and a failure to one recipient
# looked identical to a success.
def _record_mail(to: str, subject: str, ok: bool, error: str) -> None:
    try:
        with app.app_context():
            conn = database.get_db()
            conn.execute(
                "INSERT INTO audit_log (created_at, actor_email, actor_role, "
                "action, detail, ip) VALUES (?, '', 'system', ?, ?, '')",
                (utcnow(), "mail.sent" if ok else "mail.failed",
                 f"{to} — {subject}" + ("" if ok else f" — {error}")),
            )
            conn.commit()
    except Exception:  # pragma: no cover - recording must never break a send
        pass


mailer.on_result = _record_mail


@app.before_request
def _request_id():
    """One short id per request, logged with any error and shown on the error
    page, so a client can quote it and it can actually be found."""
    g.request_id = secrets.token_hex(6)


@app.before_request
def _staff_out_of_the_portal():
    """The portal is the client's view of their own case.

    A staff account has no case, so every page there is either empty or
    confusing. Send them where their work is instead of rendering a portal
    for a client that does not exist.
    """
    if request.path.startswith("/portal") and is_staff():
        return redirect(url_for("admin_clients"))
    return None


_SETUP_OPEN_ENDPOINTS = {"finish_setup", "finish_setup_submit", "logout", "static",
                         "credit_file_rights", "agreement_preview", "terms",
                         "privacy", "esign", "notice_of_cancellation"}


@app.before_request
def _finish_setup_gate():
    """Hold a temporary-password client on the setup page.

    The temporary password only gets them in the door. Until they have chosen
    their own and signed the agreement (the same two things the emailed link
    asks for) nothing else in the portal is reachable.
    """
    user = current_user()
    if (user and user["role"] == "client" and user.get("needs_setup")
            and request.endpoint not in _SETUP_OPEN_ENDPOINTS):
        return redirect(url_for("finish_setup"))
    return None


@app.before_request
def _csrf_gate():
    """Reject any unsafe request that does not carry this session's token.

    Runs before every view, so a new form cannot be added without protection
    by forgetting to decorate it: the default is to refuse.
    """
    if request.method in security.SAFE_METHODS:
        return None
    if request.endpoint in security.CSRF_EXEMPT_ENDPOINTS:
        return None
    if csrf_ok():
        return None
    app.logger.warning("csrf rejected: endpoint=%s ip=%s",
                       request.endpoint, client_ip())
    if request.accept_mimetypes.best == "application/json":
        return jsonify({"error": "Session expired. Reload and try again."}), 400
    return render_template("error.html", code=400,
                           message="Your session expired while that form was "
                                   "open. Go back, reload the page and try "
                                   "again."), 400


@app.context_processor
def _csrf_field():
    """`{{ csrf_field() }}` in any form. A helper rather than a raw token so a
    template cannot half-implement it."""
    def field():
        return Markup(
            '<input type="hidden" name="csrf_token" value="%s">'
            % escape(csrf_token())
        )
    return {"csrf_field": field, "csrf_token": csrf_token}


@app.after_request
def _security_headers(resp):
    """Baseline headers on every response.

    The CSP is tight because it can be: there is not a single inline <script>
    in the templates, every script is a file under /static, and the only third
    party the pages touch is Google Fonts. Inline STYLE is allowed because a
    handful of templates use style attributes; inline script is not, which is
    the half that matters.
    """
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    resp.headers.setdefault("Permissions-Policy",
                            "geolocation=(), microphone=(), camera=(self), payment=()")
    resp.headers.setdefault("Content-Security-Policy", "; ".join([
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src 'self' https://fonts.gstatic.com",
        # blob: for the thumbnails of photos a client has just taken, shown
        # before they upload. Never a remote origin.
        "img-src 'self' data: blob:",
        "media-src 'self' blob:",
        "form-action 'self'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
        "object-src 'none'",
    ]))
    # Only meaningful over TLS, and only correct once the site really is
    # HTTPS-only, which APP_BASE_URL tells us.
    if config.APP_BASE_URL.startswith("https://"):
        resp.headers.setdefault("Strict-Transport-Security",
                                "max-age=31536000; includeSubDomains")
    return resp


@app.get("/robots.txt")
def robots():
    """Marketing pages are fair game. Anything behind a login, and anything
    that identifies a client, is not."""
    lines = [
        "User-agent: *",
        "Disallow: /portal",
        "Disallow: /admin",
        "Disallow: /files",
        "Disallow: /order/success",
        "Disallow: /forgot-password",
        "Disallow: /reset-password",
        "Disallow: /join",
        "Allow: /",
        "",
        f"Sitemap: {absolute_url(url_for('sitemap'))}",
        "",
    ]
    return Response("\n".join(lines), mimetype="text/plain")


@app.get("/sitemap.xml")
def sitemap():
    """Only pages a stranger can actually open, so search engines are never
    pointed at something that will bounce them to a login."""
    endpoints = [
        ("landing", "1.0"), ("consultation", "0.9"), ("legal_index", "0.4"),
        ("affiliates.signup", "0.5"),
        ("credit_file_rights", "0.5"), ("notice_of_cancellation", "0.5"),
        ("agreement_preview", "0.4"), ("terms", "0.3"), ("privacy", "0.3"),
        ("refunds", "0.3"), ("disclaimer", "0.3"), ("esign", "0.2"),
        ("cookies", "0.2"), ("accessibility", "0.3"), ("state_disclosures", "0.3"),
    ]
    urls = "".join(
        f"<url><loc>{escape(absolute_url(url_for(name)))}</loc>"
        f"<priority>{pri}</priority></url>"
        for name, pri in endpoints
    )
    xml = ('<?xml version="1.0" encoding="UTF-8"?>'
           '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
           f"{urls}</urlset>")
    return Response(xml, mimetype="application/xml")


@app.get("/healthz")
def healthz():
    return jsonify({"ok": True, "billing": config.BILLING_ENABLED})


@app.get("/privacy")
def privacy():
    return render_template("legal/privacy.html")


@app.get("/terms")
def terms():
    return render_template("legal/terms.html")


@app.get("/agreement")
def agreement_preview():
    """The service agreement, readable before anyone pays for anything."""
    return render_template("legal/agreement.html", signed=None)


@app.get("/legal")
def legal_index():
    return render_template("legal/index.html")


# The two documents below are not marketing pages. The Credit Repair
# Organizations Act requires the disclosure to be handed over as a SEPARATE
# written document before any contract is signed (15 U.S.C. 1679c), and the
# cancellation notice to accompany the contract in duplicate (1679e). They
# have their own URLs so that both can be linked, printed and acknowledged
# independently of the agreement.

@app.get("/legal/credit-file-rights")
def credit_file_rights():
    return render_template("legal/credit_file_rights.html")


@app.get("/legal/notice-of-cancellation")
def notice_of_cancellation():
    return render_template("legal/notice_of_cancellation.html")


@app.get("/refunds")
def refunds():
    return render_template("legal/refunds.html")


@app.get("/disclaimer")
def disclaimer():
    return render_template("legal/disclaimer.html")


@app.get("/legal/electronic-communications")
def esign():
    return render_template("legal/esign.html")


@app.get("/cookies")
def cookies():
    return render_template("legal/cookies.html")


@app.get("/accessibility")
def accessibility():
    return render_template("legal/accessibility.html")


@app.get("/legal/state-disclosures")
def state_disclosures():
    return render_template("legal/state_disclosures.html")


# ---------------------------------------------------------------------------
# Booking a call
#
# This site used to take $997 through Stripe before anyone had spoken to a
# human. It does not take money at all any more. Somebody asks for a call, we
# ring them, and an administrator creates the account afterwards through
# /admin/clients/new.
#
# That is also the end of a problem flagged repeatedly while the checkout
# existed: 15 U.S.C. 1679b(b) forbids a credit repair organization from
# charging for a service before it has been fully performed, and an online
# checkout that collected the whole fee on day one ran straight into it. A
# consultation collects nothing, so the question does not arise here.
# ---------------------------------------------------------------------------

BEST_TIMES = [
    ("morning",   "Morning (8am – 12pm)"),
    ("afternoon", "Afternoon (12pm – 5pm)"),
    ("evening",   "Evening (5pm – 8pm)"),
    ("any",       "Any time is fine"),
]
BEST_TIME_LABELS = dict(BEST_TIMES)


@app.get("/order")
@app.get("/enroll")
def order_page():
    """The old checkout. Kept as a redirect rather than a 404 because it is
    printed on things we do not control and linked from old emails."""
    return redirect(url_for("consultation"))


@app.get("/consultation")
def consultation():
    return render_template("consultation.html", form={}, error=None,
                           best_times=BEST_TIMES)


@app.post("/consultation")
def consultation_submit():
    form = {
        "full_name": (request.form.get("full_name") or "").strip()[:120],
        "email": normalize_email(request.form.get("email")),
        "phone": (request.form.get("phone") or "").strip()[:40],
        "goal": (request.form.get("goal") or "").strip()[:2000],
        "debt_amount": (request.form.get("debt_amount") or "").strip()[:60],
        "best_time": (request.form.get("best_time") or "any").strip(),
    }

    def fail(message: str):
        return render_template("consultation.html", form=form, error=message,
                               best_times=BEST_TIMES), 400

    # A field positioned off-screen and hidden from screen readers. A person
    # never sees it; the kind of bot that fills every input on a page does.
    # Answered with a thank-you rather than an error, so whatever is doing it
    # has nothing to learn and nothing to retry.
    if (request.form.get("company") or "").strip():
        app.logger.info("lead honeypot tripped from %s", client_ip())
        return render_template("consultation_thanks.html", form=form)

    conn = get_db()
    ip = client_ip()
    if security.throttled(conn, "lead:ip", ip):
        return fail("We have had several requests from this connection "
                    f"already. Call us on {config.SUPPORT_PHONE} and we will "
                    f"take your details over the phone.")

    if len(form["full_name"].split()) < 2:
        return fail("Please enter your first and last name.")
    if not valid_email(form["email"]):
        return fail("That email address doesn't look right.")
    problem = phone_problem(form["phone"])
    if problem:
        return fail(problem)
    if len(form["goal"]) < 10:
        return fail("Tell us a little about what you want removed, even "
                    "roughly. It is what makes the call useful.")
    if not form["debt_amount"]:
        return fail("Roughly how much is on the accounts you want removed? "
                    "An estimate is fine.")
    if form["best_time"] not in BEST_TIME_LABELS:
        form["best_time"] = "any"

    # Who sent them, if anyone: the cookie set when they arrived through an
    # affiliate's link. Gone or no longer valid simply means nobody.
    referrer = affiliates.referrer_for_request(conn)
    cur = conn.execute(
        "INSERT INTO leads (full_name, email, phone, goal, debt_amount, "
        "best_time, source_ip, created_at, affiliate_id) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (form["full_name"], form["email"], form["phone"], form["goal"],
         form["debt_amount"], form["best_time"], ip, utcnow(),
         referrer["id"] if referrer else None),
    )
    lead_id = int(cur.lastrowid)
    # Counted whether or not it was spam, so a flood cannot be turned into an
    # unlimited mailer by simply being well-formed.
    record_failure(conn, "lead:ip", ip)
    audit("lead.received", detail=f"{form['full_name']} <{form['email']}>"
          + (f" via affiliate {referrer['affiliate_code']}" if referrer else ""),
          conn=conn)
    conn.commit()

    # The row is already saved, so a mail failure costs us the alert and not
    # the lead. The inbox at /admin/leads is the record either way.
    if mailer.send_lead(dict(form, id=lead_id,
                             best_time_label=BEST_TIME_LABELS[form["best_time"]],
                             referrer=referrer)):
        conn.execute("UPDATE leads SET emailed_at = ? WHERE id = ?",
                     (utcnow(), lead_id))
        conn.commit()
    mailer.send_lead_confirmation(form)

    return render_template("consultation_thanks.html", form=form)


def _mark_order_paid(order_id: int, payment_intent: str = "") -> dict | None:
    """Flip an order to paid and kick off everything that follows.

    Idempotent, because Stripe will happily deliver the same webhook twice and the
    success page and the webhook race each other by design.
    """
    conn = get_db()
    order = row_to_dict(
        conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    )
    if not order:
        return None
    if order["status"] == "paid":
        return order

    conn.execute(
        "UPDATE orders SET status = 'paid', paid_at = ?, stripe_payment_intent = ? "
        "WHERE id = ?",
        (utcnow(), payment_intent or order.get("stripe_payment_intent") or "", order_id),
    )
    record_payment(conn, order["user_id"], order_id, order["amount_cents"],
                   method="Card (Stripe)", created_by="stripe")
    conn.execute("UPDATE users SET case_stage = 'documents' WHERE id = ?",
                 (order["user_id"],))
    add_event(
        conn, order["user_id"],
        title="Enrollment confirmed",
        body="Payment received. Your case is open. The next step is "
             "uploading your intake documents.",
        stage="documents",
    )
    conn.commit()

    user = row_to_dict(
        conn.execute("SELECT * FROM users WHERE id = ?", (order["user_id"],)).fetchone()
    )
    if user:
        mailer.send_welcome(user, money_filter(order["amount_cents"]))
        mailer.send_admin_new_client(user)
        # Sent once, on the way in. Not a gate: a paying client is never
        # locked out of their own file over an unread confirmation email.
        if not user.get("email_verified_at"):
            token = issue_token(conn, int(user["id"]), security.EMAIL_VERIFY)
            conn.commit()
            mailer.send_email_verification(
                user, absolute_url(url_for("verify_email", token=token)))
    return row_to_dict(
        conn.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    )


@app.get("/order/success")
def order_success():
    """Landing spot after Stripe. Verifies the session server-side rather
    than trusting the redirect, then signs the client in."""
    session_id = (request.args.get("session_id") or "").strip()
    conn = get_db()
    order = None

    if session_id and config.BILLING_ENABLED and HAS_STRIPE:
        try:
            cs = stripe.checkout.Session.retrieve(session_id)
        except Exception:  # pragma: no cover
            app.logger.exception("could not retrieve checkout session")
            cs = None
        if cs and cs.get("payment_status") == "paid":
            order_id = int((cs.get("metadata") or {}).get("order_id")
                           or cs.get("client_reference_id") or 0)
            if order_id:
                pi = cs.get("payment_intent")
                order = _mark_order_paid(order_id, payment_intent=str(pi or ""))
    elif request.args.get("dev") == "1" and config.DEV_FAKE_CHECKOUT:
        # Simulated checkout. The order id comes through the redirect. Never
        # infer it from "most recent", which silently signs you in as whoever
        # happened to pay last.
        try:
            dev_order_id = int(request.args.get("order_id") or 0)
        except ValueError:
            dev_order_id = 0
        if dev_order_id:
            order = row_to_dict(conn.execute(
                "SELECT * FROM orders WHERE id = ? AND status = 'paid'",
                (dev_order_id,),
            ).fetchone())

    if not order:
        return render_template("order_pending.html"), 202

    user = row_to_dict(
        conn.execute("SELECT * FROM users WHERE id = ?", (order["user_id"],)).fetchone()
    )
    if user:
        login_user(user["id"], user["email"], user["role"])
    return render_template("order_success.html", order=order)


@app.get("/order/cancel")
def order_cancel():
    return render_template("order_cancel.html")


@app.post("/webhook/stripe")
def stripe_webhook():
    """Source of truth for payment state. The success page is a convenience;
    this is what runs even when the client closes the tab mid-redirect."""
    if not (config.BILLING_ENABLED and HAS_STRIPE):
        return jsonify({"error": "Billing is not configured."}), 503

    payload = request.get_data()
    sig = request.headers.get("Stripe-Signature", "")
    if not config.STRIPE_WEBHOOK_SECRET:
        return jsonify({"error": "Webhook secret not configured."}), 503
    try:
        event = stripe.Webhook.construct_event(
            payload, sig, config.STRIPE_WEBHOOK_SECRET
        )
    except Exception:
        # Bad signature, or a payload we can't parse. Never process it.
        return jsonify({"error": "Invalid signature."}), 400

    kind = event.get("type")
    obj = (event.get("data") or {}).get("object") or {}

    if kind == "checkout.session.completed" and obj.get("payment_status") == "paid":
        order_id = int((obj.get("metadata") or {}).get("order_id")
                       or obj.get("client_reference_id") or 0)
        if order_id:
            _mark_order_paid(order_id, payment_intent=str(obj.get("payment_intent") or ""))

    elif kind == "charge.refunded":
        pi = str(obj.get("payment_intent") or "")
        if pi:
            conn = get_db()
            row = conn.execute(
                "SELECT * FROM orders WHERE stripe_payment_intent = ?", (pi,)
            ).fetchone()
            if row:
                conn.execute(
                    "UPDATE orders SET status = 'refunded', refunded_at = ? WHERE id = ?",
                    (utcnow(), row["id"]),
                )
                add_event(conn, row["user_id"], title="Refund issued",
                          body="Your payment was refunded in full.")
                conn.commit()

    return jsonify({"received": True})


# ---------------------------------------------------------------------------
# Sign in / out
# ---------------------------------------------------------------------------

@app.get("/login")
def login():
    if current_user():
        return redirect(url_for("portal"))
    return render_template("login.html", error=None, email="")


@app.post("/login")
def login_submit():
    email = normalize_email(request.form.get("email"))
    password = request.form.get("password") or ""
    conn = get_db()
    ip = client_ip()

    # Two counters, checked before the password is even looked at. The account
    # counter stops someone grinding one inbox; the address counter stops
    # someone spraying one password across many. Both are in the database, so
    # a container restart does not hand an attacker a fresh budget.
    for scope, key in (("login:email", email), ("login:ip", ip)):
        if throttled(conn, scope, key):
            sweep_failures(conn)
            conn.commit()
            audit("login.throttled", detail=f"{scope} {key}")
            conn.commit()
            wait = retry_after_minutes(scope)
            resp = render_template(
                "login.html", email=email,
                error=f"Too many sign-in attempts. Try again in {wait} minutes, "
                      f"or reset your password.",
            )
            return resp, 429

    row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()

    if not row or not verify_password(password, row["password_hash"]):
        record_failure(conn, "login:email", email)
        record_failure(conn, "login:ip", ip)
        audit("login.failed", detail=email, conn=conn)
        sweep_failures(conn)
        conn.commit()
        # Same message either way, so we don't confirm which emails have accounts.
        return render_template(
            "login.html", email=email,
            error="That email and password don't match an account.",
        ), 401

    # Checked after the password, not before, so this cannot be used to work
    # out which addresses have been closed.
    if row["archived_at"]:
        clear_failures(conn, "login:email", email)
        audit("login.archived", detail=email, conn=conn)
        conn.commit()
        return render_template(
            "login.html", email=email,
            error=f"This account has been closed. If that's a mistake, write "
                  f"to {config.SUPPORT_EMAIL} and we'll reopen it.",
        ), 403

    clear_failures(conn, "login:email", email)
    login_user(row["id"], row["email"], row["role"])
    # A fresh CSRF token on privilege change, so a token captured before
    # sign-in cannot be replayed against the session it becomes.
    session.pop("_csrf", None)
    audit("login.ok", actor=row_to_dict(row), conn=conn)
    conn.commit()

    nxt = request.form.get("next") or request.args.get("next") or ""
    # Only ever redirect within this site.
    if nxt.startswith("/") and not nxt.startswith("//"):
        return redirect(nxt)
    if row["role"] == "admin":
        return redirect(url_for("admin_dashboard"))
    if row["role"] == "specialist":
        return redirect(url_for("admin_clients"))
    if row["role"] == affiliates.ROLE:
        return redirect(url_for("affiliates.dashboard"))
    return redirect(url_for("portal"))


# ---------------------------------------------------------------------------
# Password reset
#
# Before this existed there was no recovery path at all: a client who forgot
# their password could not reach the documents they had already uploaded, and
# no admin tool could help them.
#
# The responses are deliberately identical whether or not the address has an
# account. A reset form that says "no such user" is an account enumerator, and
# on a credit repair site the mere fact that an address has an account is
# sensitive.
# ---------------------------------------------------------------------------

@app.get("/forgot-password")
def forgot_password():
    if current_user():
        return redirect(url_for("portal"))
    return render_template("forgot_password.html", sent=False, error=None, email="")


@app.post("/forgot-password")
def forgot_password_submit():
    email = normalize_email(request.form.get("email"))
    conn = get_db()
    ip = client_ip()

    def sent():
        # Identical page whatever happened, including on throttle, so timing
        # and content both stay uninformative.
        return render_template("forgot_password.html", sent=True, error=None,
                               email=email)

    if not valid_email(email):
        return render_template("forgot_password.html", sent=False, email=email,
                               error="That email address doesn't look right."), 400

    if throttled(conn, "reset:email", email) or throttled(conn, "reset:ip", ip):
        audit("reset.throttled", detail=email, conn=conn)
        conn.commit()
        return sent()

    record_failure(conn, "reset:email", email)
    record_failure(conn, "reset:ip", ip)

    row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if row:
        token = issue_token(conn, int(row["id"]), security.PASSWORD_RESET)
        link = absolute_url(url_for("reset_password", token=token))
        audit("reset.requested", target_user_id=int(row["id"]), conn=conn)
        conn.commit()
        mailer.send_password_reset(row_to_dict(row), link)
    else:
        conn.commit()
    return sent()


@app.get("/verify-email/<token>")
def verify_email(token: str):
    """Confirm the address is real and reachable.

    Deliberately not a gate. Someone who has paid must never be locked out of
    their own documents because a confirmation email went to spam; the point
    is to catch a typo early, and to know which addresses we can trust for
    case correspondence.
    """
    conn = get_db()
    user_id = consume_token(conn, token, security.EMAIL_VERIFY)
    if not user_id:
        flash("That confirmation link has expired or has already been used.", "error")
        return redirect(url_for("portal") if current_user() else url_for("login"))
    conn.execute("UPDATE users SET email_verified_at = ? WHERE id = ?",
                 (utcnow(), user_id))
    audit("email.verified", target_user_id=user_id, conn=conn)
    conn.commit()
    flash("Thanks, your email address is confirmed.", "success")
    return redirect(url_for("portal") if current_user() else url_for("login"))


@app.post("/portal/verify-email/resend")
@require_login
def resend_verification():
    user = current_user()
    conn = get_db()
    if not user.get("email_verified_at"):
        token = issue_token(conn, int(user["id"]), security.EMAIL_VERIFY)
        conn.commit()
        mailer.send_email_verification(
            user, absolute_url(url_for("verify_email", token=token)))
    flash("Confirmation email sent. Check your inbox.", "success")
    return redirect(url_for("portal"))


@app.get("/reset-password/<token>")
def reset_password(token: str):
    # Validity is not checked here, only on submit. Checking on GET would burn
    # the token when a mail client prefetches the link, which several do.
    return render_template("reset_password.html", token=token, error=None)


@app.post("/reset-password/<token>")
def reset_password_submit(token: str):
    password = request.form.get("password") or ""
    confirm = request.form.get("password_confirm") or ""
    conn = get_db()

    def fail(message: str, code: int = 400):
        return render_template("reset_password.html", token=token,
                               error=message), code

    if password != confirm:
        return fail("Those two passwords don't match.")
    problem = password_problem(password)
    if problem:
        return fail(problem)

    user_id = consume_token(conn, token, security.PASSWORD_RESET)
    if not user_id:
        return fail("That reset link has expired or has already been used. "
                    "Request a new one.", 410)

    conn.execute(
        "UPDATE users SET password_hash = ?, password_changed_at = ? WHERE id = ?",
        (hash_password(password), utcnow(), user_id),
    )
    # Anyone holding an old session for this account loses it, which is the
    # point of a reset when the reason for it is that someone else got in.
    add_event(conn, user_id, title="Password changed",
              body="Your portal password was reset from the emailed link.",
              created_by="client")
    audit("reset.completed", target_user_id=user_id, conn=conn)
    # Lift any lockout on the way out. Six wrong guesses bars the address for
    # fifteen minutes, and forgetting a password is exactly what produces
    # those guesses, so a reset that left the bar in place would look to the
    # client like the new password not working either.
    row = conn.execute("SELECT email FROM users WHERE id = ?",
                       (user_id,)).fetchone()
    if row:
        clear_failures(conn, "login:email", row["email"])
    conn.commit()
    session.clear()
    flash("Your password has been changed. Sign in with it now.", "success")
    return redirect(url_for("login"))


@app.get("/logout")
@app.post("/logout")
def logout():
    logout_user()
    return redirect(url_for("landing"))


# ---------------------------------------------------------------------------
# Members area
# ---------------------------------------------------------------------------

@app.get("/portal")
@require_login
def portal():
    user = current_user()
    conn = get_db()
    order = _paid_order(user["id"])
    if not order:
        # Paid for nothing yet, so the portal has nothing to show.
        return render_template("portal/unpaid.html",
                               pending=_pending_order(user["id"]))

    checklist = document_status_for(conn, user["id"])
    events = [dict(r) for r in conn.execute(
        "SELECT * FROM case_events WHERE user_id = ? ORDER BY created_at DESC, id DESC",
        (user["id"],),
    ).fetchall()]
    stage_index = (CASE_STAGE_KEYS.index(user["case_stage"])
                   if user["case_stage"] in CASE_STAGE_KEYS else 0)
    disputes = casework.dispute_summary(user["id"], conn)
    return render_template(
        "portal/dashboard.html",
        order=order,
        checklist=checklist,
        events=events,
        stage_index=stage_index,
        cancel_by=_cancellation_deadline(order),
        scores=casework.score_summary(user["id"], conn),
        disputes=disputes,
        referral=casework.referral_for(user, order.get("paid_at"), disputes, conn),
        billing=billing_for(conn, user["id"]),
        sms_enabled=config.SMS_ENABLED,
        sms_consent=notify.SMS_CONSENT_TEXT,
        push_available=notify.push_available(),
    )


@app.get("/portal/documents")
@require_login
def portal_documents():
    user = current_user()
    if not _paid_order(user["id"]):
        return redirect(url_for("portal"))
    return render_template(
        "portal/documents.html",
        checklist=document_status_for(get_db(), user["id"]),
    )


# --- One upload, one file ---------------------------------------------------
#
# A phone sends a multi-page letter as one photo per page. Kept as separate
# rows, a six-page TransUnion response became six files called
# bureau_letter-20261202-p1.jpg ... p6.jpg. Photos sent together are now
# bound into a single PDF, in the order they were taken, under the name the
# client gave it. PDFs and Word files are left alone: they are already
# documents.

_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".heic", ".webp"}
_TITLE_UNSAFE = re.compile(r"[^A-Za-z0-9 ._()&'#,-]+")


def _upload_title(raw: str | None) -> str:
    """The name the client typed for an upload, made safe for display and
    for a download filename. Empty if they left it blank."""
    t = _TITLE_UNSAFE.sub(" ", (raw or "")).strip(" ._-")
    t = re.sub(r"\s+", " ", t)
    return t[:80]


def _combine_images_to_pdf(files, user_id: int) -> tuple[str, int, str] | None:
    """Bind several uploaded photos into one PDF on disk.

    Returns (stored_name, size_bytes, mime_type), or None if any photo can't
    be read, in which case the caller saves them one by one instead rather
    than losing a page.
    """
    from PIL import Image, ImageOps
    pages = []
    try:
        for f in files:
            f.stream.seek(0)
            im = Image.open(f.stream)
            im = ImageOps.exif_transpose(im)
            if im.mode != "RGB":
                im = im.convert("RGB")
            pages.append(im)
        stored_name = f"{user_id}_{secrets.token_hex(16)}.pdf"
        dest = config.UPLOAD_DIR / stored_name
        # 200 dpi makes a 2200-pixel phone photo about 11 inches tall, so
        # pages print at roughly letter size.
        pages[0].save(str(dest), "PDF", save_all=True, append_images=pages[1:],
                      resolution=200.0, quality=88)
        return stored_name, dest.stat().st_size, mime_for_ext(".pdf")
    except Exception:
        app.logger.warning("Could not combine %d photos into a PDF", len(files), exc_info=True)
        return None
    finally:
        for im in pages:
            try:
                im.close()
            except Exception:
                pass
        for f in files:
            try:
                f.stream.seek(0)
            except Exception:
                pass


@app.post("/portal/documents/upload")
@require_login
def portal_upload():
    user = current_user()
    if not _paid_order(user["id"]):
        return redirect(url_for("portal"))

    def done():
        # The in-page uploader posts with fetch. Following a redirect there
        # would render the next page inside the request and use up the flash
        # messages before the client ever saw them, so it gets the address to
        # go to instead and the flashes wait in the session.
        target = url_for("portal_documents")
        if request.headers.get("X-Requested-With") == "fetch":
            return jsonify({"redirect": target})
        return redirect(target)

    doc_type = (request.form.get("doc_type") or "").strip()
    if doc_type not in DOCUMENT_TYPE_KEYS:
        flash("Pick which document you're uploading.", "error")
        return done()

    files = [f for f in request.files.getlist("files") if f and f.filename]
    if not files:
        flash("Choose at least one file to upload.", "error")
        return done()

    conn = get_db()
    saved = 0
    label = next((d["label"] for d in DOCUMENT_TYPES if d["key"] == doc_type), doc_type)
    title = _upload_title(request.form.get("title"))

    accepted = []
    for f in files:
        if not _safe_ext(f.filename):
            flash(f"{_display_name(f.filename)} isn't a file type we accept. "
                  f"Use PDF, JPG, PNG or Word.", "error")
            continue
        accepted.append(f)

    def record(display: str, stored_name: str, size: int, mime: str) -> None:
        conn.execute(
            "INSERT INTO documents (user_id, doc_type, original_name, stored_name, "
            "mime_type, size_bytes, status, uploaded_at) "
            "VALUES (?, ?, ?, ?, ?, ?, 'received', ?)",
            (user["id"], doc_type, display, stored_name, mime, size, utcnow()),
        )

    # Photos sent together become one PDF named after the upload.
    photos = [f for f in accepted if _safe_ext(f.filename) in _IMAGE_EXTS]
    if len(photos) > 1:
        combined = _combine_images_to_pdf(photos, user["id"])
        if combined:
            stored_name, size, mime = combined
            record(f"{title or _upload_title(label)}.pdf", stored_name, size, mime)
            saved += 1
            accepted = [f for f in accepted if f not in photos]

    # Anything left (PDFs, Word files, a single photo, or photos that could
    # not be combined) is kept as it came. A lone file takes the name given.
    for f in accepted:
        stored_name, size, mime = _store_upload(f, user["id"])
        if size == 0:
            (config.UPLOAD_DIR / stored_name).unlink(missing_ok=True)
            flash(f"{_display_name(f.filename)} appears to be empty.", "error")
            continue
        display = _display_name(f.filename)
        if title and len(accepted) == 1:
            display = title + (_safe_ext(f.filename) or "")
        record(display, stored_name, size, mime)
        saved += 1

    if saved:
        add_event(conn, user["id"],
                  title=f"Uploaded: {title or label}",
                  body=f"{saved} file{'s' if saved != 1 else ''} received.",
                  created_by="client")
        conn.commit()
        status = document_status_for(conn, user["id"])
        name = title or label
        got = f"{name} received." if saved == 1 else f"{name}: {saved} files received."
        if status["complete"]:
            flash(f"{got} That's everything we need. We'll take it from here.", "success")
        elif status["next"]:
            flash(f"{got} Next up: {status['next']['short']}.", "success")
        else:
            flash(got, "success")
        _advance_if_documents_complete(conn, user)

    return done()


def _advance_if_documents_complete(conn, client) -> None:
    """Move the case to report analysis the moment the required set is
    complete, whoever uploaded the last file."""
    status = document_status_for(conn, client["id"])
    if status["complete"] and client["case_stage"] == "documents":
        conn.execute("UPDATE users SET case_stage = 'analysis' WHERE id = ?",
                     (client["id"],))
        add_event(conn, client["id"],
                  title="All documents received",
                  body="Your file is complete and has moved to report analysis.",
                  stage="analysis")
        conn.commit()
        mailer.send_documents_complete(client)


@app.post("/admin/clients/<int:user_id>/documents/upload")
@require_staff
def admin_upload_document(user_id: int):
    """Staff upload a document on a client's behalf: a credit report pulled
    from the affiliate dashboard, or a photo of an ID the client texted over.

    Same storage, allow-list and serving rules as a client upload. The file is
    marked accepted, since a team member chose it, and the timeline and audit
    log both record who added it.
    """
    client = _visible_client(user_id)
    actor = current_user()
    back = redirect(url_for("admin_client_detail", user_id=user_id) + "#documents")

    doc_type = (request.form.get("doc_type") or "").strip()
    if doc_type not in DOCUMENT_TYPE_KEYS:
        flash("Pick which document you're uploading.", "error")
        return back
    files = [f for f in request.files.getlist("files") if f and f.filename]
    if not files:
        flash("Choose at least one file to upload.", "error")
        return back

    conn = get_db()
    saved = 0
    for f in files:
        if not _safe_ext(f.filename):
            flash(f"{_display_name(f.filename)} isn't a file type we accept. "
                  f"Use PDF, JPG, PNG, HEIC, WEBP or Word.", "error")
            continue
        stored_name, size, mime = _store_upload(f, user_id)
        if size == 0:
            (config.UPLOAD_DIR / stored_name).unlink(missing_ok=True)
            flash(f"{_display_name(f.filename)} appears to be empty.", "error")
            continue
        cur = conn.execute(
            "INSERT INTO documents (user_id, doc_type, original_name, stored_name, "
            "mime_type, size_bytes, status, uploaded_at, reviewed_at) "
            "VALUES (?, ?, ?, ?, ?, ?, 'accepted', ?, ?)",
            (user_id, doc_type, _display_name(f.filename), stored_name,
             mime, size, utcnow(), utcnow()),
        )
        audit("admin.document_uploaded", actor=actor, target_user_id=user_id,
              target_doc_id=cur.lastrowid, detail=f"{doc_type}: {_display_name(f.filename)}",
              conn=conn)
        saved += 1

    if saved:
        label = next((d["label"] for d in DOCUMENT_TYPES if d["key"] == doc_type), doc_type)
        add_event(conn, user_id,
                  title=f"Added by our team: {label}",
                  body=f"We added {saved} file{'s' if saved != 1 else ''} to your file for you.",
                  created_by=actor["email"])
        conn.commit()
        flash(f"{saved} file{'s' if saved != 1 else ''} added to "
              f"{client.get('first_name') or 'the client'}'s {label.lower()}.", "success")
        _advance_if_documents_complete(conn, client)
    return back


# Order and file-name prefix for the packet download. Anything not listed
# here (FTC report, bureau letters, other) follows, in upload order.
_PACKET_ORDER = {"credit_report": "01_Credit_Report", "photo_id": "02_Photo_ID",
                 "ssn_proof": "03_SSN_Proof", "proof_of_address": "04_Proof_of_Address"}


@app.get("/admin/clients/<int:user_id>/documents/packet.zip")
@require_staff
def admin_download_packet(user_id: int):
    """Every document a client has on file, in one zip, named by type.

    Built for the dispute workflow: one click saves the whole set into the
    client's working folder. Same visibility rule as a single file (staff who
    can see the client), rejected uploads left out, and one audit line per
    file so the log reads exactly as if each had been opened on its own.
    """
    client = _visible_client(user_id)
    actor = current_user()
    rows = get_db().execute(
        "SELECT * FROM documents WHERE user_id = ? AND status != 'rejected' "
        "ORDER BY uploaded_at, id", (user_id,)
    ).fetchall()

    def clean(v: str) -> str:
        return re.sub(r"[^A-Za-z0-9]+", "_", v or "").strip("_")

    first, last = clean(client.get("first_name")), clean(client.get("last_name"))
    who = "_".join(x for x in (first, last) if x) or f"client_{user_id}"

    ordered = sorted(rows, key=lambda r: (r["doc_type"] not in _PACKET_ORDER,
                                          list(_PACKET_ORDER).index(r["doc_type"])
                                          if r["doc_type"] in _PACKET_ORDER else 0))
    buf = tempfile.SpooledTemporaryFile(max_size=50 * 1024 * 1024)
    count, seen = 0, {}
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for r in ordered:
            path = config.UPLOAD_DIR / r["stored_name"]
            if not path.exists():
                continue
            base = _PACKET_ORDER.get(r["doc_type"]) or "05_" + clean(r["doc_type"]).title()
            seen[base] = seen.get(base, 0) + 1
            suffix = f"_{seen[base]}" if seen[base] > 1 else ""
            ext = os.path.splitext(r["stored_name"])[1].lower()
            zf.write(str(path), f"{base}_{who}{suffix}{ext}")
            audit("document.viewed", actor=actor, target_user_id=user_id,
                  target_doc_id=r["id"], detail=f"packet zip: {r['original_name']}")
            count += 1
    if not count:
        flash("This client has no documents on file to download yet.", "error")
        return redirect(url_for("admin_client_detail", user_id=user_id) + "#documents")

    buf.seek(0)
    resp = send_file(buf, mimetype="application/zip", as_attachment=True,
                     download_name=f"{who}_documents.zip", max_age=0)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "private, no-store"
    return resp


@app.post("/portal/documents/<int:doc_id>/delete")
@require_login
def portal_delete_document(doc_id: int):
    """A client can withdraw a file they uploaded, as long as we haven't
    accepted it yet. Once it's accepted it's part of the case record."""
    user = current_user()
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM documents WHERE id = ? AND user_id = ?", (doc_id, user["id"])
    ).fetchone()
    if not row:
        abort(404)
    if row["status"] == "accepted":
        flash("That document has already been accepted and can't be removed. "
              "Contact us if it needs to change.", "error")
        return redirect(url_for("portal_documents"))

    (config.UPLOAD_DIR / row["stored_name"]).unlink(missing_ok=True)
    conn.execute("DELETE FROM documents WHERE id = ?", (doc_id,))
    # The row is gone, so the audit line is the only remaining evidence the
    # file ever existed. That is exactly why it is written.
    audit("document.deleted", actor=user, target_user_id=int(user["id"]),
          target_doc_id=doc_id, detail=row["original_name"], conn=conn)
    conn.commit()
    flash("Document removed.", "success")
    return redirect(url_for("portal_documents"))


@app.get("/files/<int:doc_id>")
@require_login
def download_document(doc_id: int):
    """The only way an uploaded file is ever served.

    Three people may open a document: the client it belongs to, any
    administrator, and the specialist that client is assigned to. Nobody else,
    and nothing under the upload directory is reachable from /static.
    """
    user = current_user()
    row = get_db().execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
    if not row:
        abort(404)
    if row["user_id"] != user["id"] and not _can_see_client(int(row["user_id"])):
        abort(404)  # 404 rather than 403, so the id can't be confirmed

    path = config.UPLOAD_DIR / row["stored_name"]
    if not path.exists():
        abort(404)

    # Recomputed here rather than read from the row, so documents stored
    # before the upload path stopped trusting the browser are served safely
    # too. Anything we would not render in place is forced to download.
    mime = mime_for_ext(os.path.splitext(row["stored_name"])[1])
    resp = send_file(
        str(path),
        mimetype=mime,
        as_attachment=(request.args.get("download") == "1"
                       or mime not in _INLINE_SAFE),
        download_name=row["original_name"],
        max_age=0,
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    # A document is somebody's ID or credit file. It must never be cached by
    # a proxy, and it must never be framed by another site.
    resp.headers["Cache-Control"] = "private, no-store"
    if mime == "application/pdf" and request.args.get("embed") == "1":
        # Shown inside our own preview page. Chrome's PDF viewer refuses to
        # run under a sandbox or default-src 'none' policy, so the PDF gets
        # only what it needs: framed by this site and nobody else.
        resp.headers["Content-Security-Policy"] = "frame-ancestors 'self'"
        resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    else:
        resp.headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
    # These files are government IDs, Social Security proofs and full credit
    # reports. Who opened whose, and when, has to have an answer.
    audit("document.viewed", actor=user, target_user_id=int(row["user_id"]),
          target_doc_id=doc_id, detail=row["original_name"])
    get_db().commit()
    return resp


# What the preview page can show in place, by stored extension.
_PREVIEW_KIND = {".png": "image", ".jpg": "image", ".jpeg": "image",
                 ".webp": "image", ".heic": "heic", ".pdf": "pdf"}

try:
    from pillow_heif import register_heif_opener
    register_heif_opener()
    HAS_HEIF = True
except Exception:  # pragma: no cover. preview falls back to a download
    HAS_HEIF = False


def _document_for_viewer(doc_id: int) -> dict:
    """The document row, if the signed-in person may see it. Same rule, and
    the same 404, as the file route itself."""
    user = current_user()
    row = row_to_dict(get_db().execute(
        "SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone())
    if not row:
        abort(404)
    if row["user_id"] != user["id"] and not _can_see_client(int(row["user_id"])):
        abort(404)
    return row


@app.get("/files/<int:doc_id>/preview")
@require_login
def preview_document(doc_id: int):
    """Look at a document without downloading it.

    The page itself shows nothing sensitive beyond the filename; the file is
    fetched by the image or frame inside it, through the gated routes, which
    is where the view is recorded in the audit log.
    """
    row = _document_for_viewer(doc_id)
    kind = _PREVIEW_KIND.get(os.path.splitext(row["stored_name"])[1].lower(), "")
    if kind == "heic" and not HAS_HEIF:
        kind = ""
    client = row_to_dict(get_db().execute(
        "SELECT id, first_name, last_name FROM users WHERE id = ?",
        (row["user_id"],)).fetchone())
    label = next((d["label"] for d in DOCUMENT_TYPES if d["key"] == row["doc_type"]),
                 row["doc_type"])
    back = (url_for("admin_client_detail", user_id=row["user_id"])
            if is_staff() else url_for("portal_documents"))
    pages = 0
    if kind == "pdf":
        pages = _pdf_page_count(config.UPLOAD_DIR / row["stored_name"])
    return render_template("document_preview.html", doc=row, kind=kind,
                           client=client, label=label, back=back, pages=pages)


def _pdf_page_count(path) -> int:
    """Pages in a stored PDF, or 0 if it can't be read (the preview then falls
    back to the browser's own PDF frame)."""
    try:
        import pypdfium2 as pdfium
        pdf = pdfium.PdfDocument(str(path))
        try:
            return len(pdf)
        finally:
            pdf.close()
    except Exception:
        app.logger.warning("could not count pages of %s", path, exc_info=True)
        return 0


@app.get("/files/<int:doc_id>/page/<int:page>.jpg")
@require_login
def preview_pdf_page(doc_id: int, page: int):
    """One page of a PDF as a JPEG, for the preview page.

    Phone browsers only draw the first page of a PDF shown in a frame, so a
    40-page credit report looked like a one-page file. Each page is drawn on
    request and never stored, so no second copy of the report sits on disk.
    """
    row = _document_for_viewer(doc_id)
    if not row["stored_name"].lower().endswith(".pdf") or page < 1:
        abort(404)
    path = config.UPLOAD_DIR / row["stored_name"]
    if not path.exists():
        abort(404)
    from io import BytesIO
    try:
        import pypdfium2 as pdfium
        pdf = pdfium.PdfDocument(str(path))
        try:
            if page > len(pdf):
                abort(404)
            pg = pdf[page - 1]
            width_pts = pg.get_width() or 612
            # About 1400px wide: sharp on a phone when zoomed, still small.
            scale = max(0.5, min(3.0, 1400 / width_pts))
            im = pg.render(scale=scale).to_pil().convert("RGB")
            pg.close()
        finally:
            pdf.close()
        buf = BytesIO()
        im.save(buf, "JPEG", quality=85)
    except HTTPException:
        raise
    except Exception:
        app.logger.exception("could not render page %s of document %s", page, doc_id)
        abort(415)
    buf.seek(0)
    if page == 1:
        # One audit line per viewing, not one per page.
        audit("document.viewed", actor=current_user(), target_user_id=int(row["user_id"]),
              target_doc_id=doc_id, detail=f"{row['original_name']} (page preview)")
        get_db().commit()
    resp = send_file(buf, mimetype="image/jpeg", max_age=0)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "private, no-store"
    resp.headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
    return resp


@app.get("/files/<int:doc_id>/preview.jpg")
@require_login
def preview_document_image(doc_id: int):
    """A HEIC photo as a JPEG a browser can show. Made on the fly and never
    stored, so there is no second copy of anyone's ID sitting on disk."""
    row = _document_for_viewer(doc_id)
    if not HAS_HEIF or not row["stored_name"].lower().endswith(".heic"):
        abort(404)
    path = config.UPLOAD_DIR / row["stored_name"]
    if not path.exists():
        abort(404)
    from io import BytesIO
    from PIL import Image, ImageOps
    try:
        with Image.open(path) as im:
            im = ImageOps.exif_transpose(im).convert("RGB")
            im.thumbnail((2400, 2400))
            buf = BytesIO()
            im.save(buf, "JPEG", quality=88)
    except Exception:
        app.logger.exception("could not convert document %s for preview", doc_id)
        abort(415)
    buf.seek(0)
    audit("document.viewed", actor=current_user(), target_user_id=int(row["user_id"]),
          target_doc_id=doc_id, detail=f"{row['original_name']} (preview)")
    get_db().commit()
    resp = send_file(buf, mimetype="image/jpeg", max_age=0)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "private, no-store"
    resp.headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
    return resp


@app.context_processor
def _notification_settings() -> dict:
    """What the account page and home screen need to offer texts and push."""
    return {"sms_enabled": config.SMS_ENABLED, "sms_consent": notify.SMS_CONSENT_TEXT,
            "push_available": notify.push_available()}


@app.get("/portal/account")
@require_login
def portal_account():
    user = current_user()
    return render_template("portal/account.html", order=_paid_order(user["id"]))


@app.post("/portal/account")
@require_login
def portal_account_save():
    user = current_user()
    conn = get_db()
    first = (request.form.get("first_name") or "").strip()
    last = (request.form.get("last_name") or "").strip()
    phone = (request.form.get("phone") or "").strip()
    if not first or not last:
        flash("Name can't be blank.", "error")
        return redirect(url_for("portal_account"))
    problem = phone_problem(phone)
    if problem:
        flash(problem, "error")
        return redirect(url_for("portal_account"))
    conn.execute(
        "UPDATE users SET first_name = ?, last_name = ?, phone = ? WHERE id = ?",
        (first, last, phone, user["id"]),
    )
    conn.commit()
    flash("Details saved.", "success")
    return redirect(url_for("portal_account"))


@app.post("/portal/password")
@require_login
def portal_password():
    user = current_user()
    current = request.form.get("current_password") or ""
    new = request.form.get("new_password") or ""
    if not verify_password(current, user["password_hash"]):
        flash("Your current password isn't right.", "error")
        return redirect(url_for("portal_account"))
    problem = password_problem(new)
    if problem:
        flash(problem, "error")
        return redirect(url_for("portal_account"))
    conn = get_db()
    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                 (hash_password(new), user["id"]))
    conn.commit()
    flash("Password updated.", "success")
    return redirect(url_for("portal_account"))


@app.get("/portal/agreement")
@require_login
def portal_agreement():
    user = current_user()
    return render_template("legal/agreement.html", signed=user,
                           agreement_amount=_agreed_fee(int(user["id"])))


# ---------------------------------------------------------------------------
# Admin
# ---------------------------------------------------------------------------

@app.get("/admin")
@require_staff
def admin_home():
    if is_admin():
        return redirect(url_for("admin_dashboard"))
    return redirect(url_for("admin_clients"))


def _month_start_utc(months_back: int = 0) -> str:
    """Start of a calendar month in the business's own time zone, as the UTC
    ISO string the database stores, so "this month" means what it means in
    Detroit rather than in Greenwich."""
    now = datetime.now(_DISPLAY_TZ) if _DISPLAY_TZ else datetime.now(timezone.utc)
    year, month = now.year, now.month - months_back
    while month < 1:
        month += 12
        year -= 1
    start = now.replace(year=year, month=month, day=1, hour=0, minute=0,
                        second=0, microsecond=0)
    return start.astimezone(timezone.utc).isoformat(timespec="seconds")


# --- Payment calendar ---------------------------------------------------------
#
# Clients on a plan say "I get paid Friday". Each promise goes on a month
# calendar at the bottom of the dashboard, so following up is a matter of
# looking at today rather than remembering.

def _local_today():
    return (datetime.now(_DISPLAY_TZ) if _DISPLAY_TZ
            else datetime.now(timezone.utc)).date()


def _payment_calendar(conn, month_arg: str | None) -> dict:
    import calendar as _calendar
    from datetime import date as _date
    today = _local_today()
    year, month = today.year, today.month
    m = re.fullmatch(r"(\d{4})-(\d{2})", month_arg or "")
    if m and 1 <= int(m.group(2)) <= 12:
        year, month = int(m.group(1)), int(m.group(2))
    weeks = _calendar.Calendar(firstweekday=6).monthdatescalendar(year, month)
    first, last = weeks[0][0], weeks[-1][-1]

    rows = [dict(r) for r in conn.execute(
        "SELECT f.*, u.first_name, u.last_name, u.email FROM payment_followups f "
        "JOIN users u ON u.id = f.user_id "
        "WHERE f.due_on BETWEEN ? AND ? ORDER BY f.due_on, f.id",
        (first.isoformat(), last.isoformat())).fetchall()]
    by_day: dict[str, list] = {}
    for r in rows:
        r["name"] = ((r["first_name"] or "") + " " + (r["last_name"] or "")).strip() or r["email"]
        r["overdue"] = not r["done_at"] and r["due_on"] < today.isoformat()
        by_day.setdefault(r["due_on"], []).append(r)

    # Everything still open up to two weeks out, overdue first: the list a
    # phone shows under the grid, and the one to work from each morning.
    horizon = (today + timedelta(days=14)).isoformat()
    upcoming = [dict(r) for r in conn.execute(
        "SELECT f.*, u.first_name, u.last_name, u.email FROM payment_followups f "
        "JOIN users u ON u.id = f.user_id "
        "WHERE f.done_at IS NULL AND f.due_on <= ? ORDER BY f.due_on, f.id",
        (horizon,)).fetchall()]
    for r in upcoming:
        r["name"] = ((r["first_name"] or "") + " " + (r["last_name"] or "")).strip() or r["email"]
        r["overdue"] = r["due_on"] < today.isoformat()
        r["today"] = r["due_on"] == today.isoformat()
        d = datetime.strptime(r["due_on"], "%Y-%m-%d")
        # Under the day number: the weekday, or the month when it isn't this one.
        r["small"] = d.strftime("%a") if (d.year, d.month) == (today.year, today.month) else d.strftime("%b")

    clients = []
    for c in conn.execute(
            "SELECT id, first_name, last_name, email FROM users WHERE role = 'client' "
            "AND archived_at IS NULL AND EXISTS (SELECT 1 FROM orders o WHERE "
            "o.user_id = users.id AND o.status IN ('paid', 'pending')) "
            "ORDER BY first_name COLLATE NOCASE, last_name COLLATE NOCASE").fetchall():
        b = billing_for(conn, c["id"])
        clients.append({"id": c["id"],
                        "name": ((c["first_name"] or "") + " " + (c["last_name"] or "")).strip() or c["email"],
                        "balance": b["balance"] if b else 0})
    # Clients who still owe money first, since they are who this is for.
    clients.sort(key=lambda c: (c["balance"] <= 0, c["name"].lower()))

    prev_m = _date(year - (month == 1), 12 if month == 1 else month - 1, 1)
    next_m = _date(year + (month == 12), 1 if month == 12 else month + 1, 1)
    return {
        "label": _date(year, month, 1).strftime("%B %Y"),
        "month": month,
        "weeks": [[{"date": d, "iso": d.isoformat(), "in_month": d.month == month,
                    "today": d == today, "events": by_day.get(d.isoformat(), [])}
                   for d in w] for w in weeks],
        "prev": prev_m.strftime("%Y-%m"),
        "next": next_m.strftime("%Y-%m"),
        "is_current": (year, month) == (today.year, today.month),
        "today": today.isoformat(),
        "upcoming": upcoming,
        "clients": clients,
    }


def _back_to_calendar(due_on: str | None = None):
    month = (due_on or "")[:7]
    return redirect(url_for("admin_dashboard", cal=month or None) + "#calendar")


@app.post("/admin/payment-calendar")
@require_admin
def admin_pay_followup_create():
    conn = get_db()
    try:
        user_id = int(request.form.get("user_id") or 0)
    except ValueError:
        user_id = 0
    client = conn.execute("SELECT id FROM users WHERE id = ? AND role = 'client'",
                          (user_id,)).fetchone()
    due_on = (request.form.get("due_on") or "").strip()
    if not client:
        flash("Pick a client.", "error")
        return _back_to_calendar()
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", due_on):
        flash("Pick the date they said they'd pay.", "error")
        return _back_to_calendar()
    cents = _cents_from(request.form.get("amount")) or 0
    if cents < 0:
        cents = 0
    note = (request.form.get("note") or "").strip()[:200]
    actor = current_user()
    conn.execute(
        "INSERT INTO payment_followups (user_id, due_on, amount_cents, note, created_at, created_by) "
        "VALUES (?, ?, ?, ?, ?, ?)", (user_id, due_on, cents, note, utcnow(), actor["email"]))
    audit("payment_followup.created", actor=actor, target_user_id=user_id,
          detail=f"{due_on} {money_filter(cents)} {note}".strip(), conn=conn)
    conn.commit()
    flash(f"Added to your calendar for {datetime.strptime(due_on, '%Y-%m-%d').strftime('%a %b %-d')}.", "success")
    return _back_to_calendar(due_on)


@app.post("/admin/payment-calendar/<int:fid>/done")
@require_admin
def admin_pay_followup_done(fid: int):
    conn = get_db()
    row = conn.execute("SELECT * FROM payment_followups WHERE id = ?", (fid,)).fetchone()
    if not row:
        abort(404)
    done = None if row["done_at"] else utcnow()
    conn.execute("UPDATE payment_followups SET done_at = ? WHERE id = ?", (done, fid))
    conn.commit()
    return _back_to_calendar(row["due_on"] if request.form.get("stay_month") else None)


@app.post("/admin/payment-calendar/<int:fid>/delete")
@require_admin
def admin_pay_followup_delete(fid: int):
    conn = get_db()
    row = conn.execute("SELECT * FROM payment_followups WHERE id = ?", (fid,)).fetchone()
    if not row:
        abort(404)
    conn.execute("DELETE FROM payment_followups WHERE id = ?", (fid,))
    audit("payment_followup.deleted", actor=current_user(), target_user_id=int(row["user_id"]),
          detail=f"{row['due_on']} {money_filter(row['amount_cents'])}", conn=conn)
    conn.commit()
    return _back_to_calendar(row["due_on"] if request.form.get("stay_month") else None)


@app.get("/admin/dashboard")
@require_admin
def admin_dashboard():
    """The whole business on one screen: what came in, what was collected,
    who is being worked, and what is waiting on somebody here."""
    conn = get_db()
    this_month = _month_start_utc(0)
    last_month = _month_start_utc(1)

    def one(sql: str, *params) -> int:
        return int(conn.execute(sql, params).fetchone()[0] or 0)

    leads = {
        "total": one("SELECT COUNT(*) FROM leads"),
        "new": one("SELECT COUNT(*) FROM leads WHERE status = 'new'"),
        "month": one("SELECT COUNT(*) FROM leads WHERE created_at >= ?", this_month),
        "last_month": one("SELECT COUNT(*) FROM leads WHERE created_at >= ? "
                          "AND created_at < ?", last_month, this_month),
        "referred": one("SELECT COUNT(*) FROM leads WHERE affiliate_id IS NOT NULL"),
    }
    # Collected means paid and not since refunded. A refunded order changes
    # status, so it simply drops out of these sums.
    # Counted from payments, so a client on a plan adds to the month each
    # installment actually came in, not all at once when they enrolled.
    collected = ("FROM payments p LEFT JOIN orders o ON o.id = p.order_id "
                 "WHERE (o.id IS NULL OR o.status != 'refunded')")
    revenue = {
        "total": one(f"SELECT SUM(p.amount_cents) {collected}"),
        "month": one(f"SELECT SUM(p.amount_cents) {collected} AND p.paid_on >= ?",
                     this_month[:10]),
        "last_month": one(f"SELECT SUM(p.amount_cents) {collected} AND p.paid_on >= ? "
                          "AND p.paid_on < ?", last_month[:10], this_month[:10]),
        "payments": one(f"SELECT COUNT(*) {collected}"),
        "refunded": one("SELECT SUM(amount_cents) FROM orders WHERE status = 'refunded'"),
    }
    active_clients = ("FROM users WHERE role = 'client' AND archived_at IS NULL "
                      "AND EXISTS (SELECT 1 FROM orders o WHERE o.user_id = users.id "
                      "AND o.status = 'paid')")
    clients = {
        "active": one(f"SELECT COUNT(*) {active_clients} AND case_stage != 'complete'"),
        "complete": one(f"SELECT COUNT(*) {active_clients} AND case_stage = 'complete'"),
        "month": one("SELECT COUNT(DISTINCT user_id) FROM orders WHERE status = 'paid' "
                     "AND paid_at >= ?", this_month),
        "unassigned": one(f"SELECT COUNT(*) {active_clients} "
                          "AND case_stage != 'complete' AND assigned_to IS NULL"),
    }
    stage_counts = {k: 0 for k in CASE_STAGE_KEYS}
    for row in conn.execute(f"SELECT case_stage, COUNT(*) AS n {active_clients} "
                            "GROUP BY case_stage"):
        stage_counts[row["case_stage"]] = row["n"]
    affiliates_summary = {
        "active": one("SELECT COUNT(*) FROM users WHERE role = 'affiliate' "
                      "AND archived_at IS NULL AND email_verified_at IS NOT NULL"),
        "pending": one("SELECT COUNT(*) FROM users WHERE role = 'affiliate' "
                       "AND archived_at IS NULL AND email_verified_at IS NULL"),
        "visitors": one("SELECT COUNT(*) FROM affiliate_clicks"),
    }
    waiting = {
        "documents": one("SELECT COUNT(*) FROM documents d JOIN users u ON u.id = d.user_id "
                         "WHERE d.status = 'received' AND u.archived_at IS NULL"),
        "messages": sum(unread_by_client(conn).values()),
        "letters": one("SELECT COUNT(*) FROM letter_packets WHERE status = 'pending'"),
    }
    follow = casework.followups(conn)
    approvals = enroll.awaiting_approval(conn)
    recent_leads = [dict(r) for r in conn.execute(
        "SELECT l.id, l.full_name, l.debt_amount, l.status, l.created_at, "
        "a.first_name AS aff_first, a.last_name AS aff_last "
        "FROM leads l LEFT JOIN users a ON a.id = l.affiliate_id "
        "ORDER BY l.created_at DESC, l.id DESC LIMIT 5").fetchall()]
    recent_payments = [dict(r) for r in conn.execute(
        "SELECT p.amount_cents, p.paid_on AS paid_at, p.method, u.id AS user_id, "
        "u.first_name, u.last_name, u.email FROM payments p JOIN users u ON u.id = p.user_id "
        "LEFT JOIN orders o ON o.id = p.order_id "
        "WHERE (o.id IS NULL OR o.status != 'refunded') "
        "ORDER BY p.paid_on DESC, p.id DESC LIMIT 5").fetchall()]

    cal = _payment_calendar(conn, request.args.get("cal"))

    return render_template(
        "admin/dashboard.html", leads=leads, revenue=revenue, clients=clients, cal=cal,
        stage_counts=stage_counts, affiliates=affiliates_summary, waiting=waiting,
        recent_leads=recent_leads, recent_payments=recent_payments, follow=follow,
        approvals=approvals,
        month_label=(datetime.now(_DISPLAY_TZ) if _DISPLAY_TZ
                     else datetime.now(timezone.utc)).strftime("%B"),
        lead_status_labels=LEAD_STATUS_LABELS,
    )


@app.get("/admin/clients")
@require_staff
def admin_clients():
    q = (request.args.get("q") or "").strip()
    mine = (request.args.get("assigned") or "").strip()
    conn = get_db()
    me = current_user()
    sql = (
        "SELECT u.*, "
        "  (SELECT COUNT(*) FROM documents d WHERE d.user_id = u.id) AS doc_count, "
        "  (SELECT COUNT(*) FROM documents d WHERE d.user_id = u.id "
        "     AND d.status = 'received') AS unreviewed_count, "
        "  (SELECT status FROM orders o WHERE o.user_id = u.id "
        "     ORDER BY o.created_at DESC LIMIT 1) AS order_status, "
        "  s.first_name AS spec_first, s.last_name AS spec_last "
        "FROM users u LEFT JOIN users s ON s.id = u.assigned_to "
        "WHERE u.role = 'client' "
    )
    params: list = []
    # Closed accounts are out of the way by default and reachable on purpose.
    # They are not deleted, so a client who comes back is a click away.
    archived = (request.args.get("show") or "") == "archived"
    sql += "AND u.archived_at IS " + ("NOT NULL " if archived else "NULL ")
    # The filter a specialist gets is not a filter. It is applied in SQL
    # before anything reaches the page, and there is no query string that
    # widens it.
    if is_specialist():
        sql += "AND u.assigned_to = ? "
        params.append(int(me["id"]))
    elif mine == "me":
        sql += "AND u.assigned_to = ? "
        params.append(int(me["id"]))
    elif mine == "none":
        sql += "AND u.assigned_to IS NULL "
    elif mine.isdigit():
        sql += "AND u.assigned_to = ? "
        params.append(int(mine))
    if q:
        sql += "AND (u.email LIKE ? OR u.first_name LIKE ? OR u.last_name LIKE ?) "
        params += [f"%{q}%"] * 3
    sql += "ORDER BY u.created_at DESC"
    clients = [dict(r) for r in conn.execute(sql, params).fetchall()]
    unread = unread_by_client(
        conn, specialist_id=int(me["id"]) if is_specialist() else None)
    for row in clients:
        row["unread"] = unread.get(int(row["id"]), 0)
    archived_count = conn.execute(
        "SELECT COUNT(*) AS n FROM users WHERE role = 'client' "
        "AND archived_at IS NOT NULL" +
        (" AND assigned_to = ?" if is_specialist() else ""),
        (int(me["id"]),) if is_specialist() else (),
    ).fetchone()["n"]
    return render_template("admin/clients.html", clients=clients, q=q,
                           assigned=mine, specialists=_specialists(),
                           archived=archived, archived_count=archived_count)


@app.get("/admin/clients/<int:user_id>")
@require_staff
def admin_client_detail(user_id: int):
    return _client_detail_page(user_id)


def _client_detail_page(user_id: int, activation_link: str | None = None,
                        mail_error: str = "", temp_password: str | None = None):
    """One renderer for the client file.

    Takes the activation link as an argument for the same reason the team page
    does: when the email cannot be delivered the operator still needs the link,
    and it only exists in memory for the length of this request.
    """
    client = _visible_client(user_id)
    conn = get_db()
    orders = [dict(r) for r in conn.execute(
        "SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC", (user_id,)
    ).fetchall()]
    events = [dict(r) for r in conn.execute(
        "SELECT * FROM case_events WHERE user_id = ? ORDER BY created_at DESC, id DESC",
        (user_id,),
    ).fetchall()]
    messages = thread_for(conn, user_id)
    # Opening the file is reading the thread. Marking it here rather than on a
    # separate route means the badge tracks what has actually been seen.
    mark_thread_read(conn, user_id, staff=True)
    audit("admin.client_opened", actor=current_user(), target_user_id=user_id,
          conn=conn)
    conn.commit()
    return render_template(
        "admin/client_detail.html",
        client=client,
        orders=orders,
        billing=billing_for(conn, user_id),
        pay_methods=enroll.PAY_METHODS,
        events=events,
        messages=messages,
        assigned=row_to_dict(conn.execute(
            "SELECT id, first_name, last_name, email FROM users WHERE id = ?",
            (client.get("assigned_to") or 0,)).fetchone()),
        specialists=_specialists(),
        checklist=document_status_for(conn, user_id),
        letter_packets=letters.packets_for(user_id),
        scores=casework.score_summary(user_id, conn),
        idiq=idiq.file_summary(user_id, conn),
        disputes=casework.dispute_summary(user_id, conn),
        bureaus=casework.BUREAUS,
        item_types=casework.ITEM_TYPES,
        dispute_statuses=casework.DISPUTE_STATUSES,
        saved_replies=[dict(r, filled=casework.fill_reply(r["body"], client))
                       for r in casework.saved_replies(conn)],
        today=datetime.now(_DISPLAY_TZ).strftime("%Y-%m-%d") if _DISPLAY_TZ
              else datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        activation_link=activation_link,
        mail_error=mail_error,
        temp_password=temp_password,
    )


@app.post("/admin/clients/<int:user_id>/resend-activation")
@require_admin
def admin_client_resend_activation(user_id: int):
    """A fresh activation link for a client who never used the first one.

    Not literally a resend: only the hash of the original is stored, so this
    mints a new link and retires the old one.
    """
    actor = current_user()
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE id = ? AND role = 'client'",
                       (user_id,)).fetchone()
    if not row:
        abort(404)
    if row["agreement_signed_at"]:
        flash(f"{row['email']} has already signed and activated. If they can't "
              f"get in, send them to the password reset page instead.", "error")
        return redirect(url_for("admin_client_detail", user_id=user_id))

    token = issue_token(conn, user_id, security.CLIENT_ACTIVATE)
    audit("client.activation_resent", actor=actor, target_user_id=user_id,
          detail=row["email"], conn=conn)
    conn.commit()

    link = absolute_url(url_for("activate_client", token=token))
    if mailer.send_client_activation(row_to_dict(row), link):
        flash(f"A fresh activation link is on its way to {row['email']}.",
              "success")
        return redirect(url_for("admin_client_detail", user_id=user_id))
    return _client_detail_page(user_id, activation_link=link,
                               mail_error=mailer.last_error)


@app.post("/admin/clients/<int:user_id>/change-email")
@require_admin
def admin_client_change_email(user_id: int):
    """Point a pending client at a different inbox and send the link there.

    Only while they have not activated: after that the address is their
    sign-in, and changing it is an account-recovery decision, not a typo fix.
    Issuing the new link retires the one sent to the old address.
    """
    actor = current_user()
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE id = ? AND role = 'client'",
                       (user_id,)).fetchone()
    if not row:
        abort(404)
    if row["agreement_signed_at"]:
        flash(f"{row['email']} has already activated, so the address is their "
              f"sign-in and can't be changed from here.", "error")
        return redirect(url_for("admin_client_detail", user_id=user_id))

    old = row["email"]
    new = normalize_email(request.form.get("email", ""))
    if not valid_email(new):
        flash("That email address doesn't look right.", "error")
        return redirect(url_for("admin_client_detail", user_id=user_id))
    if new == old:
        flash("That is already the address on file. Use \"Send their link "
              "again\" to resend it.", "error")
        return redirect(url_for("admin_client_detail", user_id=user_id))
    if conn.execute("SELECT 1 FROM users WHERE email = ? AND id != ?",
                    (new, user_id)).fetchone():
        flash(f"{new} already belongs to another account.", "error")
        return redirect(url_for("admin_client_detail", user_id=user_id))

    conn.execute("UPDATE users SET email = ?, email_verified_at = NULL "
                 "WHERE id = ?", (new, user_id))
    token = issue_token(conn, user_id, security.CLIENT_ACTIVATE)
    audit("client.email_changed", actor=actor, target_user_id=user_id,
          detail=f"{old} -> {new}", conn=conn)
    conn.commit()

    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    link = absolute_url(url_for("activate_client", token=token))
    if mailer.send_client_activation(row_to_dict(row), link):
        flash(f"Email changed to {new}. A fresh activation link is on its way "
              f"there, and the one sent to {old} no longer works.", "success")
        return redirect(url_for("admin_client_detail", user_id=user_id))
    return _client_detail_page(user_id, activation_link=link,
                               mail_error=mailer.last_error)


@app.post("/admin/clients/<int:user_id>/name")
@require_admin
def admin_client_rename(user_id: int):
    """Fix a misspelled client name.

    Changes the name on the account only. The name typed on a signed
    agreement is part of that signed record and stays as it was signed.
    """
    actor = current_user()
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE id = ? AND role = 'client'",
                       (user_id,)).fetchone()
    if not row:
        abort(404)

    first = (request.form.get("first_name") or "").strip()[:60]
    last = (request.form.get("last_name") or "").strip()[:60]
    if not first or not last:
        flash("Enter both a first and last name.", "error")
        return redirect(url_for("admin_client_detail", user_id=user_id))

    old = f"{row['first_name']} {row['last_name']}"
    new = f"{first} {last}"
    if old == new:
        flash("That's already the name on file.", "error")
        return redirect(url_for("admin_client_detail", user_id=user_id))

    conn.execute("UPDATE users SET first_name = ?, last_name = ? WHERE id = ?",
                 (first, last, user_id))
    audit("client.name_changed", actor=actor, target_user_id=user_id,
          detail=f"{old} -> {new}", conn=conn)
    conn.commit()
    flash(f"Name changed to {new}.", "success")
    return redirect(url_for("admin_client_detail", user_id=user_id))


_TEMP_PW_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o, 1/l/i


def _temp_password() -> str:
    raw = "".join(secrets.choice(_TEMP_PW_ALPHABET) for _ in range(12))
    return "-".join(raw[i:i + 4] for i in range(0, 12, 4))


@app.post("/admin/clients/<int:user_id>/temp-password")
@require_admin
def admin_client_temp_password(user_id: int):
    """Give a client who never got the email a way in anyway.

    Sets a one-time-use style password shown once to the administrator. The
    client signs in with it and is held on the finish-setup page until they
    pick their own password and sign the agreement, so the contract and the
    credit-file-rights disclosure are not skipped.
    """
    actor = current_user()
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE id = ? AND role = 'client'",
                       (user_id,)).fetchone()
    if not row:
        abort(404)
    if row["agreement_signed_at"]:
        flash(f"{row['email']} has already signed and activated. Send them to "
              f"the password reset page instead.", "error")
        return redirect(url_for("admin_client_detail", user_id=user_id))

    temp = _temp_password()
    conn.execute("UPDATE users SET password_hash = ?, needs_setup = 1 "
                 "WHERE id = ?", (hash_password(temp), user_id))
    clear_failures(conn, "login:email", row["email"])
    audit("client.temp_password_set", actor=actor, target_user_id=user_id,
          detail=row["email"], conn=conn)
    conn.commit()
    return _client_detail_page(user_id, temp_password=temp)


@app.get("/finish-setup")
@require_login
def finish_setup():
    user = current_user()
    if user["role"] != "client" or not user.get("needs_setup"):
        return redirect(url_for("portal"))
    return render_template("activate.html", token="", error=None,
                           form_action=url_for("finish_setup_submit"),
                           temp_login=True,
                           agreement_amount=_agreed_fee(int(user["id"])))


@app.post("/finish-setup")
@require_login
def finish_setup_submit():
    user = current_user()
    if user["role"] != "client" or not user.get("needs_setup"):
        return redirect(url_for("portal"))
    user_id = int(user["id"])
    conn = get_db()
    password = request.form.get("password") or ""
    confirm = request.form.get("password_confirm") or ""
    signature = (request.form.get("signature") or "").strip()

    def fail(message: str):
        return render_template(
            "activate.html", token="", error=message, temp_login=True,
            form_action=url_for("finish_setup_submit"),
            agreement_amount=_agreed_fee(user_id)), 400

    if request.form.get("accept_disclosure") != "yes":
        return fail("Please confirm you have read your credit file rights. "
                    "Federal law requires that disclosure before you sign.")
    if request.form.get("accept_agreement") != "yes":
        return fail("You'll need to accept the service agreement to continue.")
    if password != confirm:
        return fail("Those two passwords don't match.")
    problem = password_problem(password)
    if problem:
        return fail(problem)
    if verify_password(password, user["password_hash"]):
        return fail("Choose a different password than the temporary one.")
    expected = f"{user['first_name']} {user['last_name']}".strip()
    if signature.lower() != expected.lower():
        return fail(f"Type your full name exactly as \u201c{expected}\u201d to sign.")

    conn.execute(
        "UPDATE users SET password_hash = ?, password_changed_at = ?, "
        "agreement_signed_at = ?, agreement_name = ?, agreement_ip = ?, "
        "disclosure_ack_at = ?, email_verified_at = ?, case_stage = 'documents', "
        "needs_setup = 0 WHERE id = ?",
        (hash_password(password), utcnow(), utcnow(), signature, client_ip(),
         utcnow(), utcnow(), user_id),
    )
    # Any emailed link that turns up later is now pointless, and should not be
    # able to reset the password this client just chose.
    conn.execute("UPDATE auth_tokens SET used_at = ? WHERE user_id = ? "
                 "AND kind = ? AND used_at IS NULL",
                 (utcnow(), user_id, security.CLIENT_ACTIVATE))
    add_event(conn, user_id, title="Agreement signed",
              body="Signed electronically after first sign-in with a temporary "
                   "password.",
              stage="documents", created_by="client")
    audit("client.activated", target_user_id=user_id,
          detail=f"{signature} (temporary password)", conn=conn)
    conn.commit()
    flash("You're all set. Upload your documents to get started.", "success")
    return redirect(url_for("portal"))


# ---------------------------------------------------------------------------
# Enrolling a client by hand
#
# For someone who paid by cheque, transfer or in person, for a comped account,
# and for staff testing. The paywall is skipped; the law is not. A client
# enrolled this way still has to be given the credit file rights disclosure
# and still has to sign the agreement, because neither obligation is about how
# the money arrived. They do that on the activation link, which is also where
# they choose their own password.
# ---------------------------------------------------------------------------

ENROLL_REASONS = [
    ("paid_other", "Paid by another method"),
    ("comped",     "Complimentary"),
    ("reenroll",   "Re-enrolling an earlier client"),
    ("staff_test", "Staff or testing account"),
]
ENROLL_REASON_LABELS = dict(ENROLL_REASONS)


@app.get("/admin/clients/new")
@require_admin
def admin_client_new():
    return render_template("admin/client_new.html", reasons=ENROLL_REASONS,
                           form={}, error=None, link=None)


@app.post("/admin/clients/new")
@require_admin
def admin_client_create():
    actor = current_user()
    form = {
        "first_name": (request.form.get("first_name") or "").strip()[:60],
        "last_name": (request.form.get("last_name") or "").strip()[:60],
        "email": normalize_email(request.form.get("email")),
        "phone": (request.form.get("phone") or "").strip()[:40],
        "reason": (request.form.get("reason") or "").strip(),
        "amount": (request.form.get("amount") or "").strip(),
        "note": (request.form.get("note") or "").strip()[:300],
    }
    conn = get_db()

    def fail(message: str):
        return render_template("admin/client_new.html", reasons=ENROLL_REASONS,
                               form=form, error=message, link=None), 400

    if not form["first_name"] or not form["last_name"]:
        return fail("Enter the client's first and last name.")
    if not valid_email(form["email"]):
        return fail("That email address doesn't look right.")
    if form["reason"] not in ENROLL_REASON_LABELS:
        return fail("Pick a reason. It goes in the record, and the record is "
                    "the point.")

    existing = conn.execute("SELECT * FROM users WHERE email = ?",
                            (form["email"],)).fetchone()
    if existing:
        if existing["role"] == "admin":
            return fail(f"{form['email']} is an administrator. Use a separate "
                        f"address so the two roles stay apart.")
        if _paid_order(existing["id"]):
            return fail(f"{form['email']} is already enrolled.")

    # Amount is recorded, not charged. Zero is a legitimate answer for a
    # comped account and is stored as such rather than as the list price.
    try:
        amount_cents = int(round(float(form["amount"] or 0) * 100))
    except ValueError:
        return fail("Enter the amount as a number, or 0 if nothing was paid.")
    if amount_cents < 0:
        return fail("The amount can't be negative.")

    if existing:
        user_id = int(existing["id"])
        conn.execute(
            "UPDATE users SET first_name = ?, last_name = ?, phone = ? WHERE id = ?",
            (form["first_name"], form["last_name"], form["phone"], user_id),
        )
    else:
        # Unknown to everyone, including us. The account cannot be signed into
        # until the client sets a password through the link.
        cur = conn.execute(
            "INSERT INTO users (email, password_hash, first_name, last_name, "
            "phone, role, case_stage, created_at) "
            "VALUES (?, ?, ?, ?, ?, 'client', 'intake', ?)",
            (form["email"], hash_password(secrets.token_urlsafe(48)),
             form["first_name"], form["last_name"], form["phone"], utcnow()),
        )
        user_id = int(cur.lastrowid)

    detail = ENROLL_REASON_LABELS[form["reason"]]
    if form["note"]:
        detail += f" — {form['note']}"
    cur = conn.execute(
        "INSERT INTO orders (user_id, amount_cents, currency, status, "
        "created_at, paid_at, source, note) "
        "VALUES (?, ?, ?, 'paid', ?, ?, 'admin', ?)",
        (user_id, amount_cents, config.CURRENCY, utcnow(), utcnow(), detail),
    )
    if amount_cents > 0:
        record_payment(conn, user_id, int(cur.lastrowid), amount_cents,
                       note="Collected at enrollment", created_by=actor["email"])
    add_event(conn, user_id,
              title="Enrollment created",
              body=f"Enrolled by {actor['email']}. {detail}",
              stage="intake", created_by=actor["email"])
    token = issue_token(conn, user_id, security.CLIENT_ACTIVATE)
    audit("client.enrolled_by_admin", actor=actor, target_user_id=user_id,
          detail=f"{form['email']} — {detail} — "
                 f"{money_filter(amount_cents)} recorded", conn=conn)
    conn.commit()

    client = row_to_dict(conn.execute("SELECT * FROM users WHERE id = ?",
                                      (user_id,)).fetchone())
    link = absolute_url(url_for("activate_client", token=token))
    sent = mailer.send_client_activation(client, link)
    if sent:
        flash(f"{form['email']} is enrolled. They have been emailed a link to "
              f"set a password and sign the agreement.", "success")
        return redirect(url_for("admin_client_detail", user_id=user_id))

    # Same fallback as an admin invite: the account exists either way, so give
    # the operator the link rather than leaving them to guess.
    return render_template("admin/client_new.html", reasons=ENROLL_REASONS,
                           form={}, error=None, link=link,
                           link_email=form["email"],
                           mail_error=mailer.last_error)


@app.post("/admin/orders/<int:order_id>/amount")
@require_admin
def admin_order_amount(order_id: int):
    """Correct the amount recorded on an order.

    Records only: nothing is charged or refunded here. The change, and what
    it was before, is written onto the order's note and into the audit log,
    because this figure is also the fee the client's agreement states.
    """
    conn = get_db()
    order = row_to_dict(conn.execute("SELECT * FROM orders WHERE id = ?",
                                     (order_id,)).fetchone())
    if not order:
        abort(404)
    _visible_client(int(order["user_id"]))
    back = redirect(url_for("admin_client_detail", user_id=order["user_id"]))
    raw = (request.form.get("amount") or "").replace("$", "").replace(",", "").strip()
    try:
        cents = int(round(float(raw) * 100))
    except ValueError:
        flash("Enter the amount as a number, like 1000.", "error")
        return back
    if cents < 0:
        flash("The amount can't be negative.", "error")
        return back
    if cents == order["amount_cents"]:
        return back

    actor = current_user()
    change = (f"Program fee changed from {money_filter(order['amount_cents'])} to "
              f"{money_filter(cents)} by {actor['email']} on {utcnow()[:10]}")
    note = f"{order['note']} · {change}" if order.get("note") else change
    conn.execute("UPDATE orders SET amount_cents = ?, note = ? WHERE id = ?",
                 (cents, note[:1000], order_id))
    audit("order.amount_changed", actor=actor,
          target_user_id=int(order["user_id"]), detail=change, conn=conn)
    conn.commit()
    flash(f"Program fee updated to {money_filter(cents)}.", "success")
    return back


def _cents_from(raw: str | None) -> int | None:
    raw = (raw or "").replace("$", "").replace(",", "").strip()
    try:
        return int(round(float(raw) * 100))
    except ValueError:
        return None


@app.post("/admin/clients/<int:user_id>/payments")
@require_admin
def admin_record_payment(user_id: int):
    """Log a payment that came in: an installment, a deposit, the rest of a
    balance. Records only; nothing is charged."""
    _visible_client(user_id)
    conn = get_db()
    back = redirect(url_for("admin_client_detail", user_id=user_id) + "#payment")
    billing = billing_for(conn, user_id)
    if not billing:
        flash("There's no enrollment on file to record a payment against.", "error")
        return back
    cents = _cents_from(request.form.get("amount"))
    if not cents or cents <= 0:
        flash("Enter the amount received, like 250.", "error")
        return back
    paid_on = (request.form.get("paid_on") or "").strip()
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", paid_on):
        paid_on = (datetime.now(_DISPLAY_TZ) if _DISPLAY_TZ
                   else datetime.now(timezone.utc)).strftime("%Y-%m-%d")
    method = (request.form.get("method") or "").strip()[:40]
    note = (request.form.get("note") or "").strip()[:300]
    actor = current_user()
    record_payment(conn, user_id, billing["order"]["id"], cents, method, paid_on, note,
                   created_by=actor["email"])
    audit("payment.recorded", actor=actor, target_user_id=user_id,
          detail=f"{money_filter(cents)} on {paid_on}{' by ' + method if method else ''}", conn=conn)
    conn.commit()
    after = billing_for(conn, user_id)
    if after and after["in_full"]:
        flash(f"{money_filter(cents)} recorded. Paid in full.", "success")
    else:
        flash(f"{money_filter(cents)} recorded. {money_filter(after['balance'])} left.", "success")
    return back


@app.post("/admin/payments/<int:payment_id>/edit")
@require_admin
def admin_edit_payment(payment_id: int):
    """Correct a payment already on file: how it was paid, when, the amount,
    or the note. What it said before goes in the audit log."""
    conn = get_db()
    row = row_to_dict(conn.execute("SELECT * FROM payments WHERE id = ?",
                                   (payment_id,)).fetchone())
    if not row:
        abort(404)
    _visible_client(int(row["user_id"]))
    back = redirect(url_for("admin_client_detail", user_id=row["user_id"]) + "#payment")
    cents = _cents_from(request.form.get("amount"))
    if not cents or cents <= 0:
        flash("Enter the amount received, like 250.", "error")
        return back
    paid_on = (request.form.get("paid_on") or "").strip()
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", paid_on):
        paid_on = row["paid_on"]
    method = (request.form.get("method") or "").strip()[:40]
    note = (request.form.get("note") or "").strip()[:300]
    new = {"amount_cents": cents, "method": method, "paid_on": paid_on, "note": note}
    changes = [f"{k}: {row[k]!r} -> {v!r}" for k, v in new.items() if row[k] != v]
    if not changes:
        return back
    conn.execute("UPDATE payments SET amount_cents = ?, method = ?, paid_on = ?, note = ? "
                 "WHERE id = ?", (cents, method, paid_on, note, payment_id))
    audit("payment.edited", actor=current_user(), target_user_id=int(row["user_id"]),
          detail=f"payment {payment_id}: " + "; ".join(changes), conn=conn)
    conn.commit()
    flash("Payment updated.", "success")
    return back


@app.post("/admin/payments/<int:payment_id>/delete")
@require_admin
def admin_delete_payment(payment_id: int):
    """Take back a payment entered by mistake. Kept in the audit log."""
    conn = get_db()
    row = row_to_dict(conn.execute("SELECT * FROM payments WHERE id = ?",
                                   (payment_id,)).fetchone())
    if not row:
        abort(404)
    _visible_client(int(row["user_id"]))
    conn.execute("DELETE FROM payments WHERE id = ?", (payment_id,))
    audit("payment.removed", actor=current_user(), target_user_id=int(row["user_id"]),
          detail=f"{money_filter(row['amount_cents'])} on {row['paid_on']} "
                 f"({row['method'] or 'no method'})", conn=conn)
    conn.commit()
    flash(f"Removed the {money_filter(row['amount_cents'])} payment.", "success")
    return redirect(url_for("admin_client_detail", user_id=row["user_id"]) + "#payment")


def _agreed_fee(user_id: int) -> str:
    """The amount actually recorded against this client, formatted.

    The contract has to state what they will pay (15 U.S.C. 1679d(b)(2)), and
    since the figure is agreed on a call it lives on their order rather than
    in a site-wide setting. Empty when there is nothing on file, which the
    agreement text handles rather than printing a number nobody agreed to.
    """
    row = get_db().execute(
        "SELECT amount_cents FROM orders WHERE user_id = ? "
        "ORDER BY created_at DESC LIMIT 1", (user_id,)).fetchone()
    return money_filter(row["amount_cents"]) if row else ""


@app.get("/activate/<token>")
def activate_client(token: str):
    """Set a password, read the disclosure, sign the agreement.

    Validity is not checked on GET, so a mail client prefetching the link
    cannot burn it before the client has read anything.
    """
    pending = security.peek_token(get_db(), token, security.CLIENT_ACTIVATE)
    return render_template("activate.html", token=token, error=None,
                           agreement_amount=_agreed_fee(pending) if pending else "")


@app.post("/activate/<token>")
def activate_client_submit(token: str):
    password = request.form.get("password") or ""
    confirm = request.form.get("password_confirm") or ""
    signature = (request.form.get("signature") or "").strip()
    conn = get_db()

    pending_for_form = security.peek_token(conn, token, security.CLIENT_ACTIVATE)

    def fail(message: str, code: int = 400):
        return render_template(
            "activate.html", token=token, error=message,
            agreement_amount=_agreed_fee(pending_for_form) if pending_for_form else "",
        ), code

    if request.form.get("accept_disclosure") != "yes":
        return fail("Please confirm you have read your credit file rights. "
                    "Federal law requires that disclosure before you sign.")
    if request.form.get("accept_agreement") != "yes":
        return fail("You'll need to accept the service agreement to continue.")
    if password != confirm:
        return fail("Those two passwords don't match.")
    problem = password_problem(password)
    if problem:
        return fail(problem)

    # Check the signature against THIS token's account before burning it, so a
    # typo does not cost the client their only link.
    pending = security.peek_token(conn, token, security.CLIENT_ACTIVATE)
    if pending:
        who = conn.execute("SELECT first_name, last_name FROM users WHERE id = ?",
                           (pending,)).fetchone()
        expected = f"{who['first_name']} {who['last_name']}".strip()
        if signature.lower() != expected.lower():
            return fail(f"Type your full name exactly as “{expected}” to sign.")

    user_id = consume_token(conn, token, security.CLIENT_ACTIVATE)
    if not user_id:
        return fail("That link has expired or has already been used. Ask us "
                    "for a new one.", 410)

    conn.execute(
        "UPDATE users SET password_hash = ?, password_changed_at = ?, "
        "agreement_signed_at = ?, agreement_name = ?, agreement_ip = ?, "
        "disclosure_ack_at = ?, email_verified_at = ?, case_stage = 'documents', "
        "needs_setup = 0 WHERE id = ?",
        (hash_password(password), utcnow(), utcnow(), signature, client_ip(),
         utcnow(), utcnow(), user_id),
    )
    add_event(conn, user_id, title="Agreement signed",
              body="Signed electronically when the account was activated.",
              stage="documents", created_by="client")
    audit("client.activated", target_user_id=user_id, detail=signature, conn=conn)
    # A client who was told their account was ready may well have tried to
    # sign in before opening the link, and six failures bars the address for
    # fifteen minutes. Clear that here, or activating would appear to have
    # done nothing.
    row = conn.execute("SELECT email FROM users WHERE id = ?",
                       (user_id,)).fetchone()
    if row:
        clear_failures(conn, "login:email", row["email"])
    conn.commit()

    session.clear()
    flash("You're all set. Sign in and upload your documents.", "success")
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Assigning a client to a specialist
#
# Assignment is what makes a specialist able to see a file at all, so it is an
# administrator's decision and nobody else's. A specialist cannot assign
# themselves work, cannot reassign their own client to someone else, and
# cannot see the list they would be picking from.
# ---------------------------------------------------------------------------

@app.post("/admin/clients/<int:user_id>/assign")
@require_admin
def admin_assign_client(user_id: int):
    client = _visible_client(user_id)
    raw = (request.form.get("specialist_id") or "").strip()
    conn = get_db()
    actor = current_user()

    if raw in ("", "0", "none"):
        previous = client.get("assigned_to")
        conn.execute("UPDATE users SET assigned_to = NULL, assigned_at = NULL "
                     "WHERE id = ?", (user_id,))
        audit("client.unassigned", actor=actor, target_user_id=user_id,
              detail=f"was {previous}", conn=conn)
        conn.commit()
        flash("Unassigned. Only administrators can see this file now.",
              "success")
        return redirect(url_for("admin_client_detail", user_id=user_id))

    if not raw.isdigit():
        abort(400)
    person = conn.execute(
        "SELECT * FROM users WHERE id = ? AND role = 'specialist'",
        (int(raw),)).fetchone()
    if not person:
        flash("That isn't a credit specialist account.", "error")
        return redirect(url_for("admin_client_detail", user_id=user_id))

    conn.execute("UPDATE users SET assigned_to = ?, assigned_at = ? WHERE id = ?",
                 (int(raw), utcnow(), user_id))
    name = f"{person['first_name']} {person['last_name']}".strip() or person["email"]
    # The client is told who is working their file. They are entitled to know
    # who is reading their Social Security proof.
    add_event(conn, user_id, title="Your case has a specialist",
              body=f"{name} is now working on your file. You can message them "
                   f"from your portal any time.",
              created_by=actor["email"])
    audit("client.assigned", actor=actor, target_user_id=user_id,
          detail=f"{person['email']}", conn=conn)
    conn.commit()

    mailer.send_case_assigned(row_to_dict(person), client)
    flash(f"Assigned to {name}.", "success")
    return redirect(url_for("admin_client_detail", user_id=user_id))


# ---------------------------------------------------------------------------
# Messages
#
# One thread per client, staff on one side and the client on the other. Who
# may open a thread is not a separate rule: it is the same _visible_client
# check the rest of the file uses, so a specialist can no more read a message
# on someone else's case than they can open that case.
# ---------------------------------------------------------------------------

def _message_body() -> str:
    return (request.form.get("body") or "").strip()[:MESSAGE_MAX]


@app.get("/portal/messages")
@require_login
def portal_messages():
    user = current_user()
    if not _paid_order(user["id"]):
        return redirect(url_for("portal"))
    conn = get_db()
    messages = thread_for(conn, int(user["id"]))
    mark_thread_read(conn, int(user["id"]), staff=False)
    conn.commit()
    specialist = row_to_dict(conn.execute(
        "SELECT first_name, last_name FROM users WHERE id = ?",
        (user.get("assigned_to") or 0,)).fetchone())
    return render_template("portal/messages.html", messages=messages,
                           specialist=specialist)


@app.post("/portal/messages")
@require_login
def portal_message_send():
    user = current_user()
    if not _paid_order(user["id"]):
        abort(403)
    body = _message_body()
    if not body:
        flash("Write a message first.", "error")
        return redirect(url_for("portal_messages"))

    conn = get_db()
    post_message(conn, int(user["id"]), body, sender_id=int(user["id"]),
                 sender_role="client",
                 sender_name=user.get("first_name") or "Client")
    # Sending is reading: a client should not come back to a badge counting
    # their own conversation.
    mark_thread_read(conn, int(user["id"]), staff=False)
    audit("message.sent", actor=user, target_user_id=int(user["id"]),
          detail=f"{len(body)} chars", conn=conn)
    conn.commit()

    # Whoever is responsible gets told. Unassigned means nobody has picked the
    # file up yet, so it goes to the office rather than into a void.
    if user.get("assigned_to"):
        to = row_to_dict(conn.execute("SELECT * FROM users WHERE id = ?",
                                      (user["assigned_to"],)).fetchone())
        if to:
            mailer.send_message_to_staff(to, user)
    else:
        mailer.send_message_unassigned(user)
    notify.push_to_case_team(user, f"Message from {user.get('first_name') or 'a client'}",
                             body[:120], url_for("admin_client_detail", user_id=user["id"]) + "#thread",
                             conn=conn)
    flash("Sent. We'll reply here.", "success")
    return redirect(url_for("portal_messages"))


@app.post("/admin/clients/<int:user_id>/message")
@require_staff
def admin_message_send(user_id: int):
    client = _visible_client(user_id)
    body = _message_body()
    if not body:
        flash("Write a message first.", "error")
        return redirect(url_for("admin_client_detail", user_id=user_id))

    me = current_user()
    conn = get_db()
    post_message(conn, user_id, body, sender_id=int(me["id"]),
                 sender_role=me["role"], sender_name=_staff_name(me))
    mark_thread_read(conn, user_id, staff=True)
    audit("message.sent_to_client", actor=me, target_user_id=user_id,
          detail=f"{len(body)} chars", conn=conn)
    conn.commit()

    mailer.send_message_to_client(client, _staff_name(me))
    notify.push_to_user(user_id, f"New message from {_staff_name(me)}", body[:120],
                        "/portal/messages", conn=conn)
    return redirect(url_for("admin_client_detail", user_id=user_id) + "#thread")


@app.get("/admin/messages")
@require_staff
def admin_messages():
    """Every thread the signed-in person is allowed to see, unread first."""
    conn = get_db()
    me = current_user()
    sql = (
        "SELECT u.id, u.first_name, u.last_name, u.email, u.assigned_to, "
        "  s.first_name AS spec_first, s.last_name AS spec_last, "
        "  (SELECT body FROM messages m WHERE m.client_id = u.id "
        "     ORDER BY m.created_at DESC, m.id DESC LIMIT 1) AS last_body, "
        "  (SELECT created_at FROM messages m WHERE m.client_id = u.id "
        "     ORDER BY m.created_at DESC, m.id DESC LIMIT 1) AS last_at, "
        "  (SELECT sender_role FROM messages m WHERE m.client_id = u.id "
        "     ORDER BY m.created_at DESC, m.id DESC LIMIT 1) AS last_role "
        "FROM users u LEFT JOIN users s ON s.id = u.assigned_to "
        "WHERE u.role = 'client' "
        "AND EXISTS (SELECT 1 FROM messages m WHERE m.client_id = u.id) "
    )
    params: list = []
    if is_specialist():
        sql += "AND u.assigned_to = ? "
        params.append(int(me["id"]))
    sql += "ORDER BY last_at DESC"
    threads = [dict(r) for r in conn.execute(sql, params).fetchall()]
    unread = unread_by_client(
        conn, specialist_id=int(me["id"]) if is_specialist() else None)
    for t in threads:
        t["unread"] = unread.get(int(t["id"]), 0)
    # Python's sort is stable, so this lifts the unread threads to the top
    # while leaving the newest-first order the query already produced.
    threads.sort(key=lambda t: -t["unread"])
    return render_template("admin/messages.html", threads=threads)


@app.get("/admin/audit")
@require_admin
def admin_audit():
    """The access trail, newest first.

    Read-only on purpose: there is no route that edits or deletes a row here,
    so an admin cannot quietly tidy up after themselves through the app.
    """
    conn = get_db()
    who = (request.args.get("client") or "").strip()
    sql = ("SELECT a.*, u.first_name, u.last_name, u.email AS target_email "
           "FROM audit_log a LEFT JOIN users u ON u.id = a.target_user_id ")
    params: list = []
    if who.isdigit():
        sql += "WHERE a.target_user_id = ? "
        params.append(int(who))
    sql += "ORDER BY a.created_at DESC, a.id DESC LIMIT 300"
    entries = [dict(r) for r in conn.execute(sql, params).fetchall()]
    return render_template("admin/audit.html", entries=entries, who=who)


# ---------------------------------------------------------------------------
# Admin team
#
# Until now the only way to create an admin was a pair of environment
# variables read at boot, which meant a second admin could not be added
# without a redeploy, and meant somebody had to choose and transmit another
# person's password.
#
# Nobody is ever sent a password here. An invite carries a single-use link,
# the recipient chooses their own, and it is known only to them. That is both
# safer and the only version that survives a "who knew this credential"
# question later.
# ---------------------------------------------------------------------------

STAFF_ROLE_LABELS = {"admin": "Administrator", "specialist": "Credit specialist"}


def _team_page(**extra):
    conn = get_db()
    admins = [dict(r) for r in conn.execute(
        "SELECT id, email, first_name, last_name, created_at, last_login_at, "
        "password_changed_at FROM users WHERE role = 'admin' ORDER BY created_at"
    ).fetchall()]
    # Caseload alongside the name, because "can I give Adam another file" is
    # the question this page gets asked.
    specialists = [dict(r) for r in conn.execute(
        "SELECT u.id, u.email, u.first_name, u.last_name, u.created_at, "
        "  u.last_login_at, u.password_changed_at, "
        "  (SELECT COUNT(*) FROM users c WHERE c.assigned_to = u.id) AS caseload "
        "FROM users u WHERE u.role = 'specialist' ORDER BY u.created_at"
    ).fetchall()]
    pending = [dict(r) for r in conn.execute(
        "SELECT t.user_id, t.expires_at, u.email, u.role FROM auth_tokens t "
        "JOIN users u ON u.id = t.user_id "
        "WHERE t.kind = ? AND t.used_at IS NULL AND t.expires_at > ? "
        "ORDER BY t.created_at DESC",
        (security.ADMIN_INVITE, utcnow()),
    ).fetchall()]
    context = {"admins": admins, "specialists": specialists, "pending": pending,
               "error": None, "invite_link": None, "invite_email": None,
               "invite_role": "specialist",
               "role_labels": STAFF_ROLE_LABELS,
               "mail_enabled": mailer.ENABLED,
               "mail_error": mailer.last_error}
    context.update(extra)
    return render_template("admin/team.html", **context)


@app.get("/admin/team")
@require_admin
def admin_team():
    return _team_page()


@app.get("/admin/system")
@require_admin
def admin_system():
    """A read-only look at whether this deployment is actually configured.

    Written because a missing setting had been failing silently: invites were
    reported as sent with no mail provider behind them. Every check here
    reports whether a value is present and whether it is sane. It never prints
    a secret, so the page is safe to screenshot.
    """
    checks: list[dict] = []

    def add(name, state, detail, fix=""):
        checks.append({"name": name, "state": state, "detail": detail, "fix": fix})

    live = not config.APP_BASE_URL.startswith(("http://127.0.0.1", "http://localhost"))

    # --- The ones that lose money or leak data ---------------------------
    if config.DEV_FAKE_CHECKOUT and live:
        add("Simulated checkout", "fail",
            "Enrollment is being handed out without payment.",
            "Remove DEV_FAKE_CHECKOUT, or set it to 0.")
    elif config.DEV_FAKE_CHECKOUT:
        add("Simulated checkout", "warn", "On, but this is not a live URL.", "")
    else:
        add("Simulated checkout", "ok", "Off. Payment is required to enroll.")

    if config.DEBUG and live:
        add("Flask debug", "fail",
            "Debug mode exposes an interactive console and full stack traces "
            "to anyone who triggers an error.",
            "Set FLASK_DEBUG=0 and redeploy.")
    else:
        add("Flask debug", "ok", "Off.")

    # First in the list on purpose: it is the only check here whose failure
    # destroys data that cannot be got back.
    if config.STORAGE_AT_RISK:
        add("Data storage", "fail",
            f"Database {config.DB_PATH}, uploads {config.UPLOAD_DIR}. "
            f"Every client, document and message is erased on each deploy, "
            f"with no error and nothing to restore from, because "
            f"{config.STORAGE_REASON}.",
            "Attach a volume in your host's dashboard, mount it at /data, "
            "then set DATA_DIR=/data and redeploy. Setting the variable "
            "without attaching the volume changes nothing.")
    elif config.STORAGE_EPHEMERAL:
        add("Data storage", "ok",
            f"{config.DB_PATH} — inside the project, which is normal for a "
            f"local machine.")
    else:
        add("Data storage", "ok",
            f"{config.DB_PATH}, on the volume mounted at {config.DB_MOUNT}, "
            f"so a deploy leaves it alone.")

    if not config.SECRET_KEY_PROVIDED:
        add("Session secret", "fail",
            "No SECRET_KEY is set, so one is generated per process. Everyone "
            "is signed out on every deploy, and sessions break entirely "
            "across more than one worker.",
            "Set SECRET_KEY to a long random string.")
    else:
        add("Session secret", "ok", "Set.")

    if live and not config.APP_BASE_URL.startswith("https://"):
        add("HTTPS", "fail",
            "APP_BASE_URL is not https, so session cookies are not marked "
            "Secure and HSTS is not sent.",
            "Set APP_BASE_URL to the https address.")
    else:
        add("HTTPS", "ok", config.APP_BASE_URL)

    # --- Payments ---------------------------------------------------------
    if not config.STRIPE_SECRET_KEY:
        add("Stripe key", "fail", "Not set, so the order page cannot take money.",
            "Set STRIPE_SECRET_KEY.")
    else:
        add("Stripe key", "ok", "Set.")

    if not config.STRIPE_WEBHOOK_SECRET:
        add("Stripe webhook", "fail",
            "Not set. The webhook refuses every call, so an order is only "
            "marked paid if the client returns to the success page. Close the "
            "tab after paying and the payment is never recorded.",
            "Add an endpoint at /webhook/stripe in the Stripe dashboard and "
            "put its signing secret in STRIPE_WEBHOOK_SECRET.")
    else:
        add("Stripe webhook", "ok", "Signing secret set.")

    # --- Email ------------------------------------------------------------
    if not mailer.ENABLED:
        add("Email", "fail",
            "No provider configured. Invites, password resets and case "
            "updates are written to the log instead of being sent.",
            "Set RESEND_API_KEY.")
    else:
        detail = "Provider configured."
        if mailer.last_error:
            detail += f" Last send failed: {mailer.last_error}"
        add("Email", "warn" if mailer.last_error else "ok", detail,
            "Verify the sending domain in Resend if sends are being rejected."
            if mailer.last_error else "")

    sender = config.MAIL_FROM.split("<")[-1].strip(">").strip()
    sender_domain = sender.rsplit("@", 1)[-1] if "@" in sender else ""
    if sender_domain and sender_domain != config.BRAND_DOMAIN:
        # Not an error. A different domain is fine as long as the provider has
        # verified THAT one; matching the site's domain is a trust and
        # deliverability preference, not a requirement.
        add("Sending address", "warn",
            f"Sending as {config.MAIL_FROM}, which is not {config.BRAND_DOMAIN}. "
            f"That works if {sender_domain} is verified with your provider, "
            f"but mail from the same domain as the site is trusted more and "
            f"filtered less.",
            f"Check {sender_domain} is verified, or verify "
            f"{config.BRAND_DOMAIN} and send from there.")
    else:
        add("Sending address", "ok",
            f"{config.MAIL_FROM} — confirm the domain is verified with your "
            f"provider, which is the one thing this cannot check from here.")

    # --- Compliance and storage ------------------------------------------
    add("Company address", "ok" if config.COMPANY_ADDRESS else "fail",
        config.COMPANY_ADDRESS or "Not set, and the contract has to carry it.",
        "" if config.COMPANY_ADDRESS else "Set COMPANY_ADDRESS.")

    # An unanswered question, not a misconfiguration. The portal recommends a
    # credit report provider, and whether that recommendation is paid for
    # changes what has to be printed next to it.
    if config.CREDIT_REPORT_URL and config.CREDIT_REPORT_AFFILIATE is None:
        add("Credit report referral", "warn",
            f"The portal points clients at {config.CREDIT_REPORT_PROVIDER}, "
            f"and nothing says whether you are paid for that referral. The "
            f"FTC requires a paid recommendation to disclose it where it is "
            f"made; claiming one you don't have would be just as wrong.",
            "Set CREDIT_REPORT_AFFILIATE=1 if you earn anything from the "
            "referral, or 0 if you don't.")
    elif config.CREDIT_REPORT_URL:
        add("Credit report referral", "ok",
            f"{config.CREDIT_REPORT_PROVIDER} — "
            + ("paid referral, disclosed in the portal."
               if config.CREDIT_REPORT_AFFILIATE else
               "recommended, no compensation, nothing to disclose."))

    writable = os.access(config.UPLOAD_DIR, os.W_OK)
    add("Upload directory", "ok" if writable else "fail",
        f"{config.UPLOAD_DIR} ({'writable' if writable else 'NOT writable'})",
        "" if writable else "Check the mounted volume.")

    # There used to be a second check here guessing at whether DB_PATH looked
    # like a volume, reported as a yellow "warn" among several other yellows.
    # It was right, and it was ignored, and the client list was wiped. "Data
    # storage" above replaces it: same question, asked from what the platform
    # actually does rather than from what the path looks like, and reported as
    # a failure because that is what it is.

    add("Error reporting", "ok" if config.SENTRY_DSN else "warn",
        "Sentry configured." if config.SENTRY_DSN else
        "Not configured, so failures only appear in the server log.",
        "" if config.SENTRY_DSN else "Optional: set SENTRY_DSN.")

    counts = {
        "fail": sum(1 for c in checks if c["state"] == "fail"),
        "warn": sum(1 for c in checks if c["state"] == "warn"),
    }
    return render_template("admin/system.html", checks=checks, counts=counts)


@app.post("/admin/system/test-email")
@require_admin
def admin_test_email():
    """Send a real message to the signed-in admin and report what happened.

    "Is email working?" was previously answerable only by inviting a colleague
    and waiting to hear whether anything arrived. This asks the provider
    directly and shows its own words back, which is how an unverified sending
    domain becomes a sentence instead of a mystery.
    """
    actor = current_user()
    ok = mailer.send_email(
        to=actor["email"],
        subject=f"{config.BRAND_NAME} test email",
        text=(
            "This is a test from your admin panel.\n\n"
            "If you are reading it, outbound email is working: invites, "
            "password resets and client case updates will all reach people.\n\n"
            f"Sent from {config.MAIL_FROM}\n"
            f"Requested by {actor['email']}\n"
        ),
    )
    audit("admin.test_email", actor=actor,
          detail="delivered to provider" if ok else mailer.last_error)
    get_db().commit()

    if ok:
        flash(f"Accepted by the mail provider, addressed to {actor['email']}. "
              f"If it does not arrive within a minute or two, check your spam "
              f"folder and then the provider's own logs.", "success")
    else:
        flash(f"The mail provider refused it: {mailer.last_error}", "error")
    return redirect(url_for("admin_system"))


# ---------------------------------------------------------------------------
# Closing and removing a client
#
# Two different things, deliberately kept apart.
#
# Archiving is the ordinary one: the account stops working and drops out of
# the working list, and every row stays exactly where it is. It is reversible,
# and it is what "delete this client" almost always means in practice.
#
# Deleting is real deletion, and it is the one with a legal edge. 15 U.S.C.
# 1679c(b) requires the signed acknowledgment of the credit file rights
# disclosure to be kept for two years from the date it was signed. Destroying
# a signed client's record inside that window removes evidence the business is
# required to be able to produce. So deletion is available, because test rows
# and mistyped enrollments are real, but a signed file makes you say so
# explicitly rather than making it one click.
# ---------------------------------------------------------------------------

def _client_row(user_id: int):
    row = get_db().execute(
        "SELECT * FROM users WHERE id = ? AND role = 'client'", (user_id,)
    ).fetchone()
    if not row:
        abort(404)
    return row


@app.post("/admin/clients/<int:user_id>/archive")
@require_admin
def admin_client_archive(user_id: int):
    actor = current_user()
    row = _client_row(user_id)
    conn = get_db()
    reason = (request.form.get("reason") or "").strip()[:200]

    if row["archived_at"]:
        conn.execute("UPDATE users SET archived_at = NULL, archived_reason = '' "
                     "WHERE id = ?", (user_id,))
        add_event(conn, user_id, title="Account reopened",
                  body="An administrator reopened this account.",
                  created_by=actor["email"])
        audit("client.unarchived", actor=actor, target_user_id=user_id,
              detail=row["email"], conn=conn)
        flash(f"{row['email']} can sign in again.", "success")
    else:
        conn.execute("UPDATE users SET archived_at = ?, archived_reason = ? "
                     "WHERE id = ?", (utcnow(), reason, user_id))
        add_event(conn, user_id, title="Account closed",
                  body=reason or "This account was closed by an administrator.",
                  created_by=actor["email"])
        audit("client.archived", actor=actor, target_user_id=user_id,
              detail=f"{row['email']}{' — ' + reason if reason else ''}",
              conn=conn)
        flash(f"{row['email']} is closed. Nothing was deleted, and you can "
              f"reopen the account at any time.", "success")
    conn.commit()
    return redirect(url_for("admin_client_detail", user_id=user_id))


@app.post("/admin/clients/<int:user_id>/delete")
@require_admin
def admin_client_delete(user_id: int):
    actor = current_user()
    row = _client_row(user_id)
    conn = get_db()

    def refuse(message: str):
        flash(message, "error")
        return redirect(url_for("admin_client_detail", user_id=user_id))

    # Typing the address is the confirmation. A checkbox is too easy to click
    # on the wrong row, and every row on this screen looks the same.
    if normalize_email(request.form.get("confirm_email")) != row["email"]:
        return refuse("The email you typed doesn't match this client, so "
                      "nothing was deleted. That is the check working.")

    signed = bool(row["agreement_signed_at"])
    if signed and request.form.get("accept_retention") != "yes":
        return refuse("This client signed an agreement. Federal law requires "
                      "the signed disclosure acknowledgment to be kept for "
                      "two years, so you have to confirm that separately.")

    documents = conn.execute(
        "SELECT stored_name FROM documents WHERE user_id = ?", (user_id,)
    ).fetchall()
    counts = {
        "documents": len(documents),
        "messages": conn.execute("SELECT COUNT(*) AS n FROM messages "
                                 "WHERE client_id = ?", (user_id,)).fetchone()["n"],
        "orders": conn.execute("SELECT COUNT(*) AS n FROM orders "
                               "WHERE user_id = ?", (user_id,)).fetchone()["n"],
        "events": conn.execute("SELECT COUNT(*) AS n FROM case_events "
                               "WHERE user_id = ?", (user_id,)).fetchone()["n"],
    }

    # Written before the deletion, and deliberately carrying the name, email
    # and what was destroyed in its own text. The audit row survives the
    # client, but its link to them does not, so anything not written down here
    # is not recoverable from anywhere.
    who = f"{row['first_name']} {row['last_name']}".strip() or row["email"]
    audit("client.deleted", actor=actor,
          detail=f"{who} <{row['email']}> — permanently deleted: "
                 f"{counts['documents']} documents, {counts['messages']} messages, "
                 f"{counts['orders']} orders, {counts['events']} case events; "
                 f"agreement signed {row['agreement_signed_at'] or 'never'}",
          conn=conn)

    # Explicitly rather than by cascade, so the files on disk go too and so
    # the counts above are the truth rather than an assumption.
    for doc in documents:
        try:
            (config.UPLOAD_DIR / doc["stored_name"]).unlink(missing_ok=True)
        except OSError:
            app.logger.warning("could not remove %s", doc["stored_name"])
    letters.purge_client(conn, user_id)
    casework.purge_client(conn, user_id)
    idiq.purge_client(conn, user_id)
    conn.execute("DELETE FROM documents WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM messages WHERE client_id = ?", (user_id,))
    conn.execute("DELETE FROM orders WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM case_events WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM auth_tokens WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM auth_failures WHERE scope = 'login:email' "
                 "AND key = ?", (row["email"],))
    conn.execute("DELETE FROM users WHERE id = ? AND role = 'client'", (user_id,))
    conn.commit()

    flash(f"{who} has been permanently deleted, along with "
          f"{counts['documents']} document(s) and {counts['messages']} "
          f"message(s). Only the audit entry remains.", "success")
    return redirect(url_for("admin_clients"))


@app.get("/admin/leads")
@require_admin
def admin_leads():
    """Everyone who asked for a call.

    Admin-only rather than staff-wide: a specialist works the files they are
    given, and new business is not one of them.
    """
    status = (request.args.get("status") or "new").strip()
    try:
        affiliate_id = int(request.args.get("affiliate") or 0)
    except ValueError:
        affiliate_id = 0
    conn = get_db()
    # The affiliate who sent each lead rides along, so the list can say so.
    sql = ("SELECT l.*, a.first_name AS aff_first, a.last_name AS aff_last, "
           "a.email AS aff_email, a.affiliate_code AS aff_code "
           "FROM leads l LEFT JOIN users a ON a.id = l.affiliate_id ")
    where: list[str] = []
    params: list = []
    if status in LEAD_STATUS_KEYS:
        where.append("l.status = ?")
        params.append(status)
    affiliate = None
    if affiliate_id:
        affiliate = row_to_dict(conn.execute(
            "SELECT id, first_name, last_name, email FROM users "
            "WHERE id = ? AND role = ?", (affiliate_id, affiliates.ROLE)).fetchone())
        where.append("l.affiliate_id = ?")
        params.append(affiliate_id)
    if where:
        sql += "WHERE " + " AND ".join(where) + " "
    sql += "ORDER BY l.created_at DESC, l.id DESC LIMIT 300"
    leads = [dict(r) for r in conn.execute(sql, params).fetchall()]
    counts = {k: 0 for k, _ in LEAD_STATUSES}
    for row in conn.execute("SELECT status, COUNT(*) AS n FROM leads "
                            "GROUP BY status"):
        counts[row["status"]] = row["n"]
    return render_template("admin/leads.html", leads=leads, status=status,
                           counts=counts, statuses=LEAD_STATUSES,
                           affiliate=affiliate,
                           time_labels=BEST_TIME_LABELS)


@app.post("/admin/leads/<int:lead_id>/status")
@require_admin
def admin_lead_status(lead_id: int):
    actor = current_user()
    new_status = (request.form.get("status") or "").strip()
    note = (request.form.get("note") or "").strip()[:500]
    if new_status not in LEAD_STATUS_KEYS:
        abort(400)
    conn = get_db()
    row = conn.execute("SELECT * FROM leads WHERE id = ?", (lead_id,)).fetchone()
    if not row:
        abort(404)
    conn.execute(
        "UPDATE leads SET status = ?, note = ?, handled_at = ?, handled_by = ? "
        "WHERE id = ?",
        (new_status, note or row["note"], utcnow(), actor["email"], lead_id),
    )
    audit("lead.updated", actor=actor,
          detail=f"{row['email']} → {LEAD_STATUS_LABELS[new_status]}", conn=conn)
    conn.commit()
    flash(f"{row['full_name']} marked {LEAD_STATUS_LABELS[new_status].lower()}.",
          "success")
    return redirect(url_for("admin_leads", status=request.form.get("return_to")
                            if request.form.get("return_to") in LEAD_STATUS_KEYS
                            else "new"))


@app.post("/admin/system/backup")
@require_admin
def admin_backup():
    """Download everything, right now, as one archive.

    The database is copied with SQLite's own online backup API rather than by
    reading the file, so the copy is a single consistent point in time even
    while people are using the app. The uploads ride along, because a
    database that references files nobody has is not a backup of anything.

    This archive is every client's government ID and Social Security proof in
    one file. Downloading it is recorded, and it belongs on an encrypted disk
    or nowhere.
    """
    import backup as backup_tool

    actor = current_user()
    work = Path(tempfile.mkdtemp(prefix="vc-backup-"))
    try:
        archive = backup_tool.create(work)
    except Exception as exc:                      # noqa: BLE001
        app.logger.exception("backup failed")
        audit("admin.backup_failed", actor=actor, detail=str(exc)[:200])
        get_db().commit()
        flash(f"The backup could not be made: {exc}", "error")
        return redirect(url_for("admin_system"))

    audit("admin.backup_downloaded", actor=actor,
          detail=f"{archive.name}, {archive.stat().st_size} bytes")
    get_db().commit()

    response = send_file(str(archive), as_attachment=True,
                         download_name=archive.name,
                         mimetype="application/gzip")

    # The file is streamed from a temporary directory, so it is removed once
    # the response has actually been written rather than on the way out of
    # this function.
    @response.call_on_close
    def _cleanup():
        shutil.rmtree(work, ignore_errors=True)

    return response


@app.post("/admin/team/invite")
@require_admin
def admin_team_invite():
    actor = current_user()
    email = normalize_email(request.form.get("email"))
    first = (request.form.get("first_name") or "").strip()[:60]
    last = (request.form.get("last_name") or "").strip()[:60]
    role = (request.form.get("role") or "specialist").strip()
    conn = get_db()

    def fail(message: str):
        return _team_page(error=message, invite_role=role), 400

    if role not in STAFF_ROLE_LABELS:
        return fail("Choose what kind of account this is.")
    if not valid_email(email):
        return fail("That email address doesn't look right.")

    row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if row and row["role"] == role:
        return fail(f"{email} already has a "
                    f"{STAFF_ROLE_LABELS[role].lower()} account.")
    if row and row["role"] in STAFF_ROLE_LABELS:
        # Changing someone between the two roles silently would move their
        # caseload out from under them, so it is refused and left to a person.
        return fail(f"{email} is already a {STAFF_ROLE_LABELS[row['role']].lower()}. "
                    f"Remove that access first if the role is changing.")
    if row and _paid_order(row["id"]):
        # Promoting a paying client would let them read other clients' files.
        # If that is genuinely wanted it needs a separate account.
        return fail(f"{email} is an enrolled client. Use a separate address "
                    f"for a staff account so the two roles stay apart.")

    if row:
        user_id = int(row["id"])
        conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
    else:
        # A password nobody knows, including us. The account cannot be signed
        # into until the invitee sets one through the link.
        unusable = hash_password(secrets.token_urlsafe(48))
        cur = conn.execute(
            "INSERT INTO users (email, password_hash, first_name, last_name, "
            "role, case_stage, created_at) "
            "VALUES (?, ?, ?, ?, ?, 'intake', ?)",
            (email, unusable, first or STAFF_ROLE_LABELS[role], last, role,
             utcnow()),
        )
        user_id = int(cur.lastrowid)

    token = issue_token(conn, user_id, security.ADMIN_INVITE)
    audit("staff.invited", actor=actor, target_user_id=user_id,
          detail=f"{email} as {role}", conn=conn)
    conn.commit()

    invited = row_to_dict(conn.execute("SELECT * FROM users WHERE id = ?",
                                       (user_id,)).fetchone())
    link = absolute_url(url_for("accept_invite", token=token))
    sent = mailer.send_admin_invite(
        invited, link,
        f"{actor.get('first_name') or 'An administrator'} ({actor['email']})",
        role=role,
    )
    if sent:
        flash(f"Invite sent to {email}. It expires in 72 hours.", "success")
        return redirect(url_for("admin_team"))

    # The mail did not go. Saying "invite sent" here would be a lie the
    # invitee discovers by waiting, so the link is handed over instead: it is
    # the same thing the email would have contained, and this is the only
    # moment it can be shown, because only its hash is stored.
    return _team_page(invite_link=link, invite_email=email)


@app.post("/admin/team/<int:user_id>/resend")
@require_admin
def admin_team_resend(user_id: int):
    """Issue a fresh invite for someone who never got the first one.

    Not literally a resend: the original token was stored as a hash and
    cannot be recovered, so this mints a new one and retires the old.
    """
    actor = current_user()
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM users WHERE id = ? AND role IN ('admin', 'specialist')",
        (user_id,)).fetchone()
    if not row:
        abort(404)
    if row["last_login_at"]:
        flash(f"{row['email']} has already signed in and does not need an "
              f"invite. Send them to the password reset page instead.", "error")
        return redirect(url_for("admin_team"))

    token = issue_token(conn, user_id, security.ADMIN_INVITE)
    audit("staff.invite_resent", actor=actor, target_user_id=user_id,
          detail=row["email"], conn=conn)
    conn.commit()

    link = absolute_url(url_for("accept_invite", token=token))
    sent = mailer.send_admin_invite(
        row_to_dict(row), link,
        f"{actor.get('first_name') or 'An administrator'} ({actor['email']})",
        role=row["role"],
    )
    if sent:
        flash(f"A fresh invite is on its way to {row['email']}.", "success")
        return redirect(url_for("admin_team"))
    return _team_page(invite_link=link, invite_email=row["email"])


@app.post("/admin/team/<int:user_id>/revoke")
@require_admin
def admin_team_revoke(user_id: int):
    actor = current_user()
    conn = get_db()

    if user_id == int(actor["id"]):
        flash("You can't remove your own admin access.", "error")
        return redirect(url_for("admin_team"))

    row = conn.execute(
        "SELECT * FROM users WHERE id = ? AND role IN ('admin', 'specialist')",
        (user_id,)).fetchone()
    if not row:
        abort(404)

    if row["role"] == "admin":
        remaining = conn.execute(
            "SELECT COUNT(*) AS n FROM users WHERE role = 'admin'"
        ).fetchone()["n"]
        if remaining <= 1:
            # Locking everyone out of the admin panel would need a redeploy to
            # undo, so it is refused rather than confirmed.
            flash("That's the last administrator. Add another before removing "
                  "this one.", "error")
            return redirect(url_for("admin_team"))

    conn.execute("UPDATE users SET role = 'client' WHERE id = ?", (user_id,))
    # Any invite they have not used yet dies with the access it was for.
    conn.execute(
        "UPDATE auth_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
        (utcnow(), user_id),
    )
    # Their caseload comes back to the administrators rather than pointing at
    # an account that is no longer staff. Left as it was, assigned_to would
    # name a client row, and a specialist re-invited on that same address
    # would silently inherit files nobody meant to give them.
    freed = conn.execute(
        "SELECT COUNT(*) AS n FROM users WHERE assigned_to = ?",
        (user_id,)).fetchone()["n"]
    conn.execute("UPDATE users SET assigned_to = NULL, assigned_at = NULL "
                 "WHERE assigned_to = ?", (user_id,))
    audit("staff.revoked", actor=actor, target_user_id=user_id,
          detail=f"{row['email']} ({row['role']}), {freed} client(s) unassigned",
          conn=conn)
    conn.commit()
    flash(f"Access removed from {row['email']}."
          + (f" {freed} client(s) are now unassigned." if freed else ""),
          "success")
    return redirect(url_for("admin_team"))


@app.get("/accept-invite/<token>")
def accept_invite(token: str):
    # Validity is checked on submit, not here: mail clients prefetch links,
    # and burning the token on a prefetch would strand the invitee.
    return render_template("accept_invite.html", token=token, error=None)


@app.post("/accept-invite/<token>")
def accept_invite_submit(token: str):
    password = request.form.get("password") or ""
    confirm = request.form.get("password_confirm") or ""
    conn = get_db()

    def fail(message: str, code: int = 400):
        return render_template("accept_invite.html", token=token,
                               error=message), code

    if password != confirm:
        return fail("Those two passwords don't match.")
    problem = password_problem(password, admin=True)
    if problem:
        return fail(problem)

    user_id = consume_token(conn, token, security.ADMIN_INVITE)
    if not user_id:
        return fail("That invite has expired or has already been used. Ask "
                    "whoever invited you to send another.", 410)

    conn.execute(
        "UPDATE users SET password_hash = ?, password_changed_at = ?, "
        "email_verified_at = ? WHERE id = ?",
        (hash_password(password), utcnow(), utcnow(), user_id),
    )
    audit("admin.invite_accepted", target_user_id=user_id, conn=conn)
    conn.commit()
    session.clear()
    flash("Your admin account is ready. Sign in with the password you just "
          "chose.", "success")
    return redirect(url_for("login"))


@app.post("/admin/clients/<int:user_id>/stage")
@require_staff
def admin_set_stage(user_id: int):
    _visible_client(user_id)
    stage = (request.form.get("stage") or "").strip()
    if stage not in CASE_STAGE_KEYS:
        abort(400)
    conn = get_db()
    conn.execute("UPDATE users SET case_stage = ? WHERE id = ?", (stage, user_id))
    add_event(conn, user_id,
              title=f"Case moved to {CASE_STAGE_LABELS[stage]}",
              stage=stage,
              created_by=current_user()["email"])
    audit("admin.stage_changed", actor=current_user(), target_user_id=user_id,
          detail=stage, conn=conn)
    conn.commit()
    flash("Stage updated.", "success")
    return redirect(url_for("admin_client_detail", user_id=user_id))


@app.post("/admin/clients/<int:user_id>/event")
@require_staff
def admin_add_event(user_id: int):
    _visible_client(user_id)
    title = (request.form.get("title") or "").strip()
    body = (request.form.get("body") or "").strip()
    if not title:
        flash("An update needs a title.", "error")
        return redirect(url_for("admin_client_detail", user_id=user_id))
    conn = get_db()
    add_event(conn, user_id, title=title, body=body,
              created_by=current_user()["email"])
    audit("admin.event_posted", actor=current_user(), target_user_id=user_id,
          detail=title, conn=conn)
    conn.commit()
    flash("Update posted to the client's timeline.", "success")
    return redirect(url_for("admin_client_detail", user_id=user_id))


@app.post("/admin/documents/<int:doc_id>/status")
@require_staff
def admin_document_status(doc_id: int):
    status = (request.form.get("status") or "").strip()
    note = (request.form.get("review_note") or "").strip()
    if status not in DOC_STATUSES:
        abort(400)
    conn = get_db()
    row = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
    if not row:
        abort(404)
    # The document id is the only thing in the URL, so the ownership check has
    # to happen after the lookup: a specialist must not be able to accept or
    # reject a file on someone else's case by guessing a number.
    _visible_client(int(row["user_id"]))
    conn.execute(
        "UPDATE documents SET status = ?, review_note = ?, reviewed_at = ? WHERE id = ?",
        (status, note, utcnow(), doc_id),
    )
    audit("admin.document_reviewed", actor=current_user(),
          target_user_id=int(row["user_id"]), target_doc_id=doc_id,
          detail=status, conn=conn)
    if status == "rejected":
        label = next((d["label"] for d in DOCUMENT_TYPES
                      if d["key"] == row["doc_type"]), row["doc_type"])
        add_event(conn, row["user_id"],
                  title=f"Action needed: {label}",
                  body=note or "We couldn't use the file you sent. "
                               "Please upload a replacement.",
                  created_by=current_user()["email"])
    conn.commit()
    if status == "rejected":
        notify.push_to_user(int(row["user_id"]), f"Please resend your {label.lower()}",
                            note or "We couldn't use the file you sent.",
                            f"/portal/documents#doc-{row['doc_type']}", conn=conn)
    flash("Document updated.", "success")
    return redirect(url_for("admin_client_detail", user_id=row["user_id"]))


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", code=404,
                           message="We couldn't find that page."), 404


@app.errorhandler(413)
def too_large(_e):
    return render_template(
        "error.html", code=413,
        message=f"That file is larger than the {config.MAX_UPLOAD_MB} MB limit. "
                "Try splitting it or reducing the scan quality."), 413


@app.errorhandler(500)
def server_error(_e):  # pragma: no cover
    # request_id is attached by the logging setup below, so the line the
    # operator finds in the logs and the line shown to the visitor can be
    # matched up without guessing.
    app.logger.exception("unhandled error rid=%s path=%s",
                         getattr(g, "request_id", "-"), request.path)
    return render_template("error.html", code=500,
                           message="Something went wrong on our end.",
                           request_id=getattr(g, "request_id", None)), 500


# ---------------------------------------------------------------------------
# First-boot admin bootstrap
# ---------------------------------------------------------------------------

def bootstrap_admin() -> None:
    """Create or promote the admin account named in the environment. Runs on
    every boot and is a no-op once the account exists with the right role."""
    email = normalize_email(config.ADMIN_BOOTSTRAP_EMAIL)
    if not email or not config.ADMIN_BOOTSTRAP_PASSWORD:
        return
    conn = database.get_db()
    row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if row:
        if row["role"] != "admin":
            conn.execute("UPDATE users SET role = 'admin' WHERE id = ?", (row["id"],))
            conn.commit()
        return
    conn.execute(
        "INSERT INTO users (email, password_hash, first_name, last_name, role, "
        "case_stage, created_at) VALUES (?, ?, 'Admin', '', 'admin', 'intake', ?)",
        (email, hash_password(config.ADMIN_BOOTSTRAP_PASSWORD), utcnow()),
    )
    conn.commit()
    print(f"[bootstrap] admin account created for {email}", flush=True)


with app.app_context():
    bootstrap_admin()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=config.DEBUG)
