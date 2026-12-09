"""
VelosifyCredit database layer.

SQLite via the stdlib. Schema is created idempotently at import time and
each additive change goes in as its own guarded migration, so deploying a
new version over an existing database is always safe.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from flask import g

import config

# ---------------------------------------------------------------------------
# The intake checklist. Order here is the order the client sees.
#
# `required` drives the "you're ready" gate on the dashboard. Optional docs
# still show up, they just don't block the case from moving forward.
# ---------------------------------------------------------------------------
DOCUMENT_TYPES = [
    {
        "key": "credit_report",
        # Whether the portal offers "Take a photo". A credit report is a
        # downloaded PDF, so pointing a camera at a screen is the wrong tool.
        "camera": False,
        "capture_tip": "Upload the PDF you downloaded from your report provider.",
        # Outline drawn in the camera view: "card" is ID-card shaped,
        # "page" is letter-paper shaped.
        "frame": "report",
        "label": "Credit report",
        "short": "Credit report",
        "required": True,
        # The provider is named on the documents page itself, where there is
        # room to say why and to carry the disclosure that goes with a
        # recommendation. This line stays about the document.
        "help": "All three bureaus in one report: Experian, Equifax and "
                "TransUnion, saved as a PDF. See below for where to get one.",
    },
    {
        "key": "photo_id",
        "camera": True,
        "capture_tip": "Front of your ID first. Lay it on a dark, flat surface and fit it inside the frame.",
        # Shots the camera walks the client through, in order. Both sides
        # are saved together as one PDF.
        "sides": ["Front", "Back"],
        "frame": "card",
        "label": "Government-issued photo ID",
        "short": "Photo ID",
        "required": True,
        "help": "Driver's license or state ID: the front and the back. "
                "Passport: just the photo page. Make sure all four corners "
                "are visible and the text is readable.",
    },
    {
        "key": "proof_of_address",
        "camera": True,
        "capture_tip": "Lay the page flat in good light so your name and address are readable.",
        "frame": "page",
        "label": "Proof of address",
        "short": "Proof of address",
        "required": True,
        "help": "A utility bill, bank statement or lease dated within the "
                "last 60 days showing your name and current address.",
    },
    {
        "key": "ssn_proof",
        "camera": True,
        "capture_tip": "Your Social Security card, W-2 or SSA letter, flat and in good light.",
        "frame": "card",
        "label": "Proof of Social Security number",
        "short": "Proof of SSN",
        "required": True,
        "help": "Social Security card, W-2 or SSA letter. Bureaus require "
                "this to process a dispute on your behalf.",
    },
    {
        "key": "ftc_report",
        "camera": False,
        "capture_tip": "Upload the PDF from identitytheft.gov.",
        "frame": "report",
        "label": "FTC identity theft report",
        "short": "FTC report",
        "required": False,
        "help": "Only if fraudulent accounts are on your report. File at "
                "identitytheft.gov and upload the PDF.",
    },
    {
        "key": "bureau_letter",
        "camera": True,
        "capture_tip": "Lay each page flat in good light. Take every page, including the back if there's printing on it.",
        "frame": "page",
        "label": "Letter from a credit bureau",
        "short": "Bureau letter",
        "name_hint": "e.g. TransUnion response",
        "required": False,
        "help": "Got mail from Experian, Equifax or TransUnion about your disputes? "
                "Snap every page here so we can act on it right away.",
    },
    {
        "key": "other",
        "camera": True,
        "capture_tip": "Photograph each page. You can take several before uploading.",
        "frame": "page",
        "label": "Anything else",
        "short": "Other documents",
        "name_hint": "e.g. Collection notice from Midland",
        "required": False,
        "help": "Bureau letters you've received, collection notices, court "
                "documents, or anything else you think we should see.",
    },
]

DOCUMENT_TYPE_KEYS = {d["key"] for d in DOCUMENT_TYPES}
REQUIRED_DOCUMENT_KEYS = [d["key"] for d in DOCUMENT_TYPES if d["required"]]

# Case pipeline. `key` is stored on the user row; the list drives the
# progress bar in the portal.
# Where a lead is in the only process it has: somebody rings them.
LEAD_STATUSES = [
    ("new",    "New"),
    ("called", "Called"),
    ("closed", "Closed"),
]
LEAD_STATUS_LABELS = dict(LEAD_STATUSES)
LEAD_STATUS_KEYS = {k for k, _ in LEAD_STATUSES}

CASE_STAGES = [
    ("intake", "Intake"),
    ("documents", "Collecting documents"),
    ("analysis", "Report analysis"),
    ("disputes", "Disputes filed"),
    ("responses", "Bureau responses"),
    ("complete", "Complete"),
]
CASE_STAGE_KEYS = [k for k, _ in CASE_STAGES]
CASE_STAGE_LABELS = dict(CASE_STAGES)

DOC_STATUSES = ("received", "accepted", "rejected")


def utcnow() -> str:
    """ISO-8601 UTC timestamp. Stored as text, because SQLite has no date type and
    ISO strings sort correctly, which is all we need."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_db() -> sqlite3.Connection:
    """Per-request connection, closed by close_db on teardown."""
    conn = getattr(g, "_db", None)
    if conn is None:
        conn = sqlite3.connect(str(config.DB_PATH))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        # WAL keeps reads from blocking on the write that happens during a
        # document upload. Worth it even on a single-process deploy.
        conn.execute("PRAGMA journal_mode = WAL")
        g._db = conn
    return conn


def close_db(_exc=None) -> None:
    conn = getattr(g, "_db", None)
    if conn is not None:
        conn.close()
        g._db = None


def row_to_dict(row: sqlite3.Row | None) -> dict | None:
    return dict(row) if row is not None else None


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    email               TEXT    NOT NULL UNIQUE,
    password_hash       TEXT    NOT NULL,
    first_name          TEXT    NOT NULL DEFAULT '',
    last_name           TEXT    NOT NULL DEFAULT '',
    phone               TEXT    NOT NULL DEFAULT '',
    role                TEXT    NOT NULL DEFAULT 'client',
    case_stage          TEXT    NOT NULL DEFAULT 'intake',
    created_at          TEXT    NOT NULL,
    last_login_at       TEXT,
    email_verified_at   TEXT,
    password_changed_at TEXT,
    -- Agreement acceptance is recorded at order time and never edited.
    -- These three columns together are the audit trail.
    agreement_signed_at TEXT,
    agreement_name      TEXT,
    agreement_ip        TEXT,
    -- Separate from the agreement: the Credit Repair Organizations Act wants
    -- a signed acknowledgment that the credit file rights disclosure was
    -- received BEFORE the contract was signed, kept for two years.
    disclosure_ack_at   TEXT,
    -- Set on a client row: the specialist working the file. Null means
    -- unassigned, which is a real state and not an error; a client can pay
    -- and message before anyone has picked them up.
    assigned_to         INTEGER REFERENCES users(id) ON DELETE SET NULL,
    assigned_at         TEXT,
    -- Two watermarks on the client's message thread, both stored on the
    -- client row because there is exactly one thread per client. Comparing a
    -- watermark against the newest message from the other side is what makes
    -- an unread count a single cheap query rather than a per-recipient table.
    --
    -- Message ids rather than timestamps, deliberately. Timestamps here are
    -- stored to the second, so a message written in the same second the
    -- thread was opened compares as "already read" and is never counted. An
    -- id is monotonic and has no such tie.
    client_read_id      INTEGER NOT NULL DEFAULT 0,
    staff_read_id       INTEGER NOT NULL DEFAULT 0,
    -- Set when a client is closed out. The row and everything hanging off it
    -- stays exactly where it is; the account simply stops working and drops
    -- out of the working list. This is the ordinary way to remove somebody,
    -- because the Credit Repair Organizations Act wants the signed disclosure
    -- acknowledgment kept for two years and a deleted row cannot produce it.
    archived_at         TEXT,
    archived_reason     TEXT    NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS orders (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id              INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    amount_cents         INTEGER NOT NULL,
    currency             TEXT    NOT NULL DEFAULT 'usd',
    status               TEXT    NOT NULL DEFAULT 'pending',
    stripe_session_id    TEXT,
    stripe_payment_intent TEXT,
    created_at           TEXT    NOT NULL,
    paid_at              TEXT,
    refunded_at          TEXT,
    -- 'stripe' for a real checkout, 'admin' for an enrollment created by
    -- hand. Kept because an order marked paid with no Stripe session behind
    -- it is a question somebody will eventually have to answer.
    source               TEXT    NOT NULL DEFAULT 'stripe',
    note                 TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id);
CREATE INDEX IF NOT EXISTS idx_orders_session ON orders(stripe_session_id);

CREATE TABLE IF NOT EXISTS documents (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    doc_type      TEXT    NOT NULL,
    original_name TEXT    NOT NULL,
    stored_name   TEXT    NOT NULL,
    mime_type     TEXT    NOT NULL DEFAULT '',
    size_bytes    INTEGER NOT NULL DEFAULT 0,
    status        TEXT    NOT NULL DEFAULT 'received',
    review_note   TEXT    NOT NULL DEFAULT '',
    uploaded_at   TEXT    NOT NULL,
    reviewed_at   TEXT
);
CREATE INDEX IF NOT EXISTS idx_documents_user ON documents(user_id, doc_type);

CREATE TABLE IF NOT EXISTS case_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title      TEXT    NOT NULL,
    body       TEXT    NOT NULL DEFAULT '',
    stage      TEXT    NOT NULL DEFAULT '',
    created_at TEXT    NOT NULL,
    created_by TEXT    NOT NULL DEFAULT 'system'
);
CREATE INDEX IF NOT EXISTS idx_events_user ON case_events(user_id, created_at);

-- One thread per client, staff on one side and the client on the other.
--
-- sender_id is kept as well as sender_role so a message still names the
-- person who wrote it after they leave the company, and so an admin reading
-- a thread can see which specialist said what. Deleting a staff account must
-- not delete what they said to a client, hence SET NULL rather than CASCADE
-- on that reference; the client's own deletion does cascade, because their
-- file going means their thread goes with it.
CREATE TABLE IF NOT EXISTS messages (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    sender_id   INTEGER          REFERENCES users(id) ON DELETE SET NULL,
    sender_role TEXT    NOT NULL,          -- 'client' | 'specialist' | 'admin'
    sender_name TEXT    NOT NULL DEFAULT '',
    body        TEXT    NOT NULL,
    created_at  TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_client ON messages(client_id, created_at);

-- Single-use, expiring tokens for password reset and email confirmation.
-- Only the SHA-256 of the token is stored: a stolen database backup must not
-- hand anyone a working reset link.
-- Someone who asked for a call. Not a user: no login, no password, no case.
-- Stored here as well as emailed, because an email that bounces is a lead
-- that never existed as far as anyone can tell, and a lead is the whole
-- business.
CREATE TABLE IF NOT EXISTS leads (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name     TEXT    NOT NULL,
    email         TEXT    NOT NULL,
    phone         TEXT    NOT NULL,
    goal          TEXT    NOT NULL DEFAULT '',   -- what they want removed
    debt_amount   TEXT    NOT NULL DEFAULT '',   -- as typed; it is an estimate
    best_time     TEXT    NOT NULL DEFAULT '',
    status        TEXT    NOT NULL DEFAULT 'new',  -- 'new' | 'called' | 'closed'
    note          TEXT    NOT NULL DEFAULT '',
    source_ip     TEXT    NOT NULL DEFAULT '',
    emailed_at    TEXT,
    created_at    TEXT    NOT NULL,
    handled_at    TEXT,
    handled_by    TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_leads_status ON leads(status, created_at);

CREATE TABLE IF NOT EXISTS auth_tokens (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind       TEXT    NOT NULL,          -- 'password_reset' | 'email_verify'
    token_hash TEXT    NOT NULL UNIQUE,
    created_at TEXT    NOT NULL,
    expires_at TEXT    NOT NULL,
    used_at    TEXT,
    request_ip TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_tokens_user ON auth_tokens(user_id, kind);

-- Failure counting for throttling. Rows are written for failures only, and
-- swept once they age out, so this stays small. It lives in the database
-- rather than in memory because a process restart must not reset a
-- brute-force counter to zero.
CREATE TABLE IF NOT EXISTS auth_failures (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    scope      TEXT    NOT NULL,          -- 'login:email' | 'login:ip' | 'reset:email' | 'reset:ip'
    key        TEXT    NOT NULL,
    created_at TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_failures ON auth_failures(scope, key, created_at);

-- Who did what, to whose file. Documents here are government IDs, Social
-- Security proofs and full credit reports, so "which admin opened this and
-- when" is a question that has to have an answer.
CREATE TABLE IF NOT EXISTS audit_log (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at     TEXT    NOT NULL,
    actor_user_id  INTEGER,              -- null for anonymous or system
    actor_email    TEXT    NOT NULL DEFAULT '',
    actor_role     TEXT    NOT NULL DEFAULT '',
    action         TEXT    NOT NULL,
    target_user_id INTEGER,
    target_doc_id  INTEGER,
    detail         TEXT    NOT NULL DEFAULT '',
    ip             TEXT    NOT NULL DEFAULT '',
    user_agent     TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);
CREATE INDEX IF NOT EXISTS idx_audit_target ON audit_log(target_user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor_user_id, created_at);

-- Money actually received, one row per payment. The order holds the agreed
-- program fee (what the agreement states); payments hold what came in and
-- when, so a client on a plan shows $500 paid, $497 left, rather than an
-- order amount that keeps being overwritten. Records only: nothing here
-- charges anyone.
CREATE TABLE IF NOT EXISTS payments (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    order_id      INTEGER REFERENCES orders(id) ON DELETE SET NULL,
    amount_cents  INTEGER NOT NULL,
    method        TEXT    NOT NULL DEFAULT '',
    paid_on       TEXT    NOT NULL,              -- YYYY-MM-DD
    note          TEXT    NOT NULL DEFAULT '',
    created_at    TEXT    NOT NULL,
    created_by    TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_payments_user ON payments(user_id, paid_on);
CREATE INDEX IF NOT EXISTS idx_payments_paid_on ON payments(paid_on);

-- "I get paid Friday, I'll send it then." Expected payments on the admin
-- dashboard's calendar, so somebody knows who to follow up with and when.
CREATE TABLE IF NOT EXISTS payment_followups (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    due_on        TEXT    NOT NULL,              -- YYYY-MM-DD
    amount_cents  INTEGER NOT NULL DEFAULT 0,
    note          TEXT    NOT NULL DEFAULT '',
    done_at       TEXT,
    created_at    TEXT    NOT NULL,
    created_by    TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_payment_followups_due ON payment_followups(due_on);
"""


# Columns added after the first release. CREATE TABLE IF NOT EXISTS will not
# add a column to a table that already exists, so each one is applied here as
# its own guarded ALTER. Adding to this list is the only thing a new additive
# column needs; the guard makes it a no-op on a database that already has it.
_ADDED_COLUMNS = [
    ("users", "disclosure_ack_at", "TEXT"),
    ("users", "email_verified_at", "TEXT"),
    ("users", "password_changed_at", "TEXT"),
    # Set when an administrator hands a client a temporary password. Such a
    # client can sign in but is held on the finish-setup page until they have
    # chosen their own password and signed the agreement.
    ("users", "needs_setup", "INTEGER NOT NULL DEFAULT 0"),
    ("orders", "source", "TEXT NOT NULL DEFAULT 'stripe'"),
    ("orders", "note", "TEXT NOT NULL DEFAULT ''"),
    # SQLite cannot add a column with a REFERENCES clause to an existing
    # table, so on an upgrade this is a plain integer. The constraint is only
    # ever enforced on a database created from SCHEMA; nothing writes to it
    # except the assignment route, which checks the specialist exists first.
    ("users", "assigned_to", "INTEGER"),
    ("users", "assigned_at", "TEXT"),
    ("users", "client_read_id", "INTEGER NOT NULL DEFAULT 0"),
    ("users", "staff_read_id", "INTEGER NOT NULL DEFAULT 0"),
    ("users", "archived_at", "TEXT"),
    ("users", "archived_reason", "TEXT NOT NULL DEFAULT ''"),
    # Affiliate program. The code is what goes in their link; affiliate_id on
    # a lead is who sent it. Plain integer for the same reason as assigned_to.
    ("users", "affiliate_code", "TEXT"),
    ("leads", "affiliate_id", "INTEGER"),
    # How far a client has got with a letter packet before signing it:
    # opened the page, how often, and whether they scrolled through every
    # letter to the signature box. Shown to staff as the packet's stage.
    ("letter_packets", "first_opened_at", "TEXT"),
    ("letter_packets", "last_opened_at", "TEXT"),
    ("letter_packets", "open_count", "INTEGER NOT NULL DEFAULT 0"),
    ("letter_packets", "read_through_at", "TEXT"),
    # Certified mail, per letter, once it has been signed and printed.
    ("letter_items", "tracking_number", "TEXT NOT NULL DEFAULT ''"),
    ("letter_items", "mailed_at", "TEXT"),
    ("letter_items", "delivered_at", "TEXT"),
    # Set only by the client switching reminder texts on; cleared when off.
    ("users", "sms_opt_in_at", "TEXT"),
    # Mailing address, collected by the private sign-up link. Dispute letters
    # are sent from it, so staff see it on the client file.
    ("users", "street", "TEXT NOT NULL DEFAULT ''"),
    ("users", "city", "TEXT NOT NULL DEFAULT ''"),
    ("users", "state", "TEXT NOT NULL DEFAULT ''"),
    ("users", "zip", "TEXT NOT NULL DEFAULT ''"),
    # Where a score came from. 'manual' is typed in by staff from a report;
    # 'idiq' is pulled from IdentityIQ, which is a TransUnion VantageScore 3.0
    # rather than the FICO a three-bureau report usually shows.
    ("credit_scores", "source", "TEXT NOT NULL DEFAULT 'manual'"),
    ("credit_scores", "model", "TEXT NOT NULL DEFAULT ''"),
]


# Indexes on columns that arrived after the first release. They cannot live in
# SCHEMA: that runs before the migrations, and indexing a column the table does
# not have yet is an error rather than a no-op.
LATE_INDEXES = """
CREATE INDEX IF NOT EXISTS idx_users_assigned ON users(assigned_to);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_affiliate_code
    ON users(affiliate_code) WHERE affiliate_code IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_leads_affiliate ON leads(affiliate_id, created_at);
"""


def _apply_added_columns(conn: sqlite3.Connection) -> None:
    for table, column, decl in _ADDED_COLUMNS:
        have = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        if not have:
            continue  # table isn't there yet; the schema will create it whole
        if column not in have:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")


def init_db() -> None:
    """Create the schema, then apply any additive migrations.

    Safe to call on every boot, and safe to run against a database created by
    an older version of this file.
    """
    conn = sqlite3.connect(str(config.DB_PATH))
    try:
        conn.executescript(SCHEMA)
        # Imported here, not at the top: letters.py imports this module.
        from letters import SCHEMA as _LETTERS_SCHEMA
        conn.executescript(_LETTERS_SCHEMA)
        from affiliates import SCHEMA as _AFFILIATES_SCHEMA
        conn.executescript(_AFFILIATES_SCHEMA)
        from notify import SCHEMA as _NOTIFY_SCHEMA
        conn.executescript(_NOTIFY_SCHEMA)
        from casework import SCHEMA as _CASEWORK_SCHEMA, seed_replies
        conn.executescript(_CASEWORK_SCHEMA)
        from idiq import SCHEMA as _IDIQ_SCHEMA
        conn.executescript(_IDIQ_SCHEMA)
        seed_replies(conn)
        _apply_added_columns(conn)
        conn.executescript(LATE_INDEXES)
        _backfill_payments(conn)
        conn.commit()
    finally:
        conn.close()


def _backfill_payments(conn: sqlite3.Connection) -> None:
    """Once only: every order already marked paid before payment tracking
    existed becomes a single payment of its full amount, so nobody's balance
    suddenly reads as unpaid. Flagged in app_settings so that deleting a
    payment later is never undone by a restart."""
    done = conn.execute("SELECT value FROM app_settings WHERE key = 'payments_backfilled'").fetchone()
    if done:
        return
    import re
    conn.row_factory = sqlite3.Row
    for o in conn.execute("SELECT * FROM orders WHERE status IN ('paid', 'refunded')").fetchall():
        m = re.search(r"paid by ([^·]+)", o["note"] or "")
        conn.execute(
            "INSERT INTO payments (user_id, order_id, amount_cents, method, paid_on, note, "
            "created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, 'system')",
            (o["user_id"], o["id"], o["amount_cents"], (m.group(1).strip() if m else "")[:40],
             (o["paid_at"] or o["created_at"])[:10], "Recorded before payment tracking",
             utcnow()))
    conn.execute("INSERT INTO app_settings (key, value) VALUES ('payments_backfilled', ?)",
                 (utcnow(),))


def record_payment(conn: sqlite3.Connection, user_id: int, order_id: int | None,
                   amount_cents: int, method: str = "", paid_on: str | None = None,
                   note: str = "", created_by: str = "") -> int:
    """Add one payment. Callers commit."""
    cur = conn.execute(
        "INSERT INTO payments (user_id, order_id, amount_cents, method, paid_on, note, "
        "created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (user_id, order_id, int(amount_cents), (method or "")[:40],
         (paid_on or utcnow())[:10], (note or "")[:300], utcnow(), created_by or ""))
    return int(cur.lastrowid)


def billing_for(conn: sqlite3.Connection, user_id: int) -> dict | None:
    """Program fee, what has been paid towards it, and what is left.

    The fee is the client's current order (not refunded). Payments are every
    payment on file for them that doesn't belong to a refunded order. None
    when there is no order at all.
    """
    order = conn.execute(
        "SELECT * FROM orders WHERE user_id = ? AND status != 'refunded' "
        "ORDER BY (status = 'paid') DESC, created_at DESC, id DESC LIMIT 1",
        (user_id,)).fetchone()
    if not order:
        return None
    payments = [dict(r) for r in conn.execute(
        "SELECT p.* FROM payments p LEFT JOIN orders o ON o.id = p.order_id "
        "WHERE p.user_id = ? AND (o.id IS NULL OR o.status != 'refunded') "
        "ORDER BY p.paid_on, p.id", (user_id,)).fetchall()]
    fee = int(order["amount_cents"])
    paid = sum(p["amount_cents"] for p in payments)
    balance = fee - paid
    return {
        "order": dict(order),
        "fee": fee,
        "paid": paid,
        "balance": max(0, balance),
        "over": max(0, -balance),
        "payments": payments,
        "in_full": balance <= 0,
        "percent": 100 if fee <= 0 else max(0, min(100, int(round(100 * paid / fee)))),
    }


def add_event(conn: sqlite3.Connection, user_id: int, title: str,
              body: str = "", stage: str = "", created_by: str = "system") -> None:
    """Append to a client's timeline. Callers commit, so an event and
    the state change it describes land in the same transaction."""
    conn.execute(
        "INSERT INTO case_events (user_id, title, body, stage, created_at, created_by) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (user_id, title, body, stage, utcnow(), created_by),
    )


# ---------------------------------------------------------------------------
# Messages
#
# One thread per client. Everyone on the staff side sees the same thread: the
# specialist assigned to the file, and any administrator. There is deliberately
# no private staff-only note in here. A single thread that everyone can read is
# a feature nobody can misuse; a thread with two kinds of message in it is one
# mis-click away from a client reading something never meant for them. Internal
# remarks belong on the case timeline, which is already marked as staff-written.
# ---------------------------------------------------------------------------

STAFF_ROLES = ("admin", "specialist")
MESSAGE_MAX = 4000


def post_message(conn: sqlite3.Connection, client_id: int, body: str, *,
                 sender_id: int | None, sender_role: str,
                 sender_name: str = "") -> int:
    """Append to a client's thread. The caller commits."""
    cur = conn.execute(
        "INSERT INTO messages (client_id, sender_id, sender_role, sender_name, "
        "body, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (client_id, sender_id, sender_role, sender_name,
         body.strip()[:MESSAGE_MAX], utcnow()),
    )
    return int(cur.lastrowid)


def thread_for(conn: sqlite3.Connection, client_id: int) -> list[dict]:
    return [dict(r) for r in conn.execute(
        "SELECT * FROM messages WHERE client_id = ? ORDER BY created_at, id",
        (client_id,),
    ).fetchall()]


def mark_thread_read(conn: sqlite3.Connection, client_id: int, *,
                     staff: bool) -> None:
    """Move one side's watermark to now. The caller commits.

    Staff share a single watermark on purpose. If an administrator has read
    the thread, it is read; the alternative is a per-person table whose only
    job is to keep a badge accurate.
    """
    column = "staff_read_id" if staff else "client_read_id"
    conn.execute(
        f"UPDATE users SET {column} = "
        f"  (SELECT COALESCE(MAX(id), 0) FROM messages WHERE client_id = ?) "
        f"WHERE id = ?",
        (client_id, client_id),
    )


def unread_for_client(conn: sqlite3.Connection, client: dict) -> int:
    """How many staff messages the client has not seen."""
    return int(conn.execute(
        "SELECT COUNT(*) AS n FROM messages "
        "WHERE client_id = ? AND sender_role != 'client' AND id > ?",
        (client["id"], client.get("client_read_id") or 0),
    ).fetchone()["n"])


def unread_by_client(conn: sqlite3.Connection,
                     specialist_id: int | None = None) -> dict[int, int]:
    """Client id -> number of their messages the staff side has not read.

    One query for the whole inbox rather than one per thread. Pass a
    specialist id to count only the files assigned to them.
    """
    sql = ("SELECT m.client_id AS cid, COUNT(*) AS n "
           "FROM messages m JOIN users u ON u.id = m.client_id "
           "WHERE m.sender_role = 'client' "
           "AND m.id > COALESCE(u.staff_read_id, 0) ")
    params: list = []
    if specialist_id is not None:
        sql += "AND u.assigned_to = ? "
        params.append(specialist_id)
    sql += "GROUP BY m.client_id"
    return {int(r["cid"]): int(r["n"]) for r in conn.execute(sql, params)}


def document_status_for(conn: sqlite3.Connection, user_id: int) -> dict:
    """Build the checklist view model: for each document type, the files the
    client has uploaded and whether that slot counts as satisfied.

    A slot is satisfied by any upload that hasn't been rejected. We don't
    make the client wait on review to see progress, but a rejection reopens
    the slot immediately.
    """
    rows = conn.execute(
        "SELECT * FROM documents WHERE user_id = ? ORDER BY uploaded_at DESC",
        (user_id,),
    ).fetchall()

    by_type: dict[str, list[dict]] = {}
    for r in rows:
        by_type.setdefault(r["doc_type"], []).append(dict(r))

    items = []
    for spec in DOCUMENT_TYPES:
        files = by_type.get(spec["key"], [])
        satisfied = any(f["status"] != "rejected" for f in files)
        items.append({**spec, "files": files, "satisfied": satisfied})

    required_done = sum(
        1 for i in items if i["required"] and i["satisfied"]
    )
    required_total = len(REQUIRED_DOCUMENT_KEYS)
    for i in items:
        # Something was sent and every copy was turned down: the client has
        # to act again, and the page says so in red rather than "needed".
        i["needs_fix"] = bool(i["files"]) and not i["satisfied"]
    todo = [i for i in items if i["required"] and not i["satisfied"]]
    return {
        "items": items,
        # The single thing the portal points the client at. Order follows
        # DOCUMENT_TYPES, so the credit report always comes first.
        "next": todo[0] if todo else None,
        # What the camera button in the tab bar opens to: the first missing
        # document that can sensibly be photographed.
        "next_scan": next((i for i in todo if i.get("camera")), None),
        "required_done": required_done,
        "required_total": required_total,
        "complete": required_done >= required_total,
        "percent": int(round(100 * required_done / max(1, required_total))),
    }
