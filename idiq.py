"""
IdentityIQ (IDIQ) Partner Integration.

What it does for the file:

  * Enrollment     a client signs up for IdentityIQ inside the portal and
                   answers the identity questions there, instead of leaving
                   for IdentityIQ's own site.
  * Pulls          staff press one button to bring the client's TransUnion
                   score, TransUnion report and Quick View summary into the
                   file. Only the free "get what's on file" calls are used.
                   The calls IDIQ charges for (refresh, a la carte) are not
                   wired up anywhere, on purpose.
  * Letter fill    the accounts in the latest report are offered on the new
                   letter page, so creditor names and account numbers are
                   ticked rather than retyped.

The API is token based (IDIQ Partner Integration Guide v2): the partner ID
and secret buy a partner token, the partner token and a client's membership
number buy a member token, and the member token reads that client's data.
Both last an hour and are cached here until a minute before they run out.

The Social Security number goes from the form straight to IDIQ over HTTPS.
It is never written to the database, the audit log or the application log.
Only the last four digits are kept, so staff can tell which SSN was used.

Linking and pulling need only IDIQ_PARTNER_ID and IDIQ_PARTNER_SECRET.
Client sign-up also needs IDIQ_OFFER_CODE, IDIQ_PLAN_CODE and
IDIQ_CLIENT_SIGNUP=1, because the API takes no card: whoever the offer bills,
it isn't the client.

IDIQ does not document the shape of the report JSON or of the identity
questions, so both are read defensively (find_accounts, normalize_questions)
and the raw report is kept, so a better parser can be run over old pulls
once a real stage response has been looked at.
"""
from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.request
from datetime import date, datetime

from flask import (Blueprint, abort, flash, redirect, render_template, request,
                   url_for)

import config
from auth import current_user, require_login, require_staff
from db import add_event, get_db, row_to_dict, utcnow
from security import audit, client_ip, record_failure, throttled

bp = Blueprint("idiq", __name__)

SCHEMA = """
-- One row per client who has an IdentityIQ membership we can read.
CREATE TABLE IF NOT EXISTS idiq_members (
    user_id           INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    membership_no     TEXT    NOT NULL,
    ssn_last4         TEXT    NOT NULL DEFAULT '',   -- never the full number
    source            TEXT    NOT NULL DEFAULT 'portal', -- portal | linked
    enrolled_at       TEXT    NOT NULL,
    -- pending: identity questions not passed yet; passed; failed: out of
    -- attempts; linked: staff typed the number in, state unknown until a pull.
    auth_status       TEXT    NOT NULL DEFAULT 'pending',
    auth_attempts     INTEGER NOT NULL DEFAULT 0,
    questions_json    TEXT    NOT NULL DEFAULT '',
    status_json       TEXT    NOT NULL DEFAULT '',   -- last member-status answer
    status_checked_at TEXT,
    last_pull_at      TEXT,
    last_error        TEXT    NOT NULL DEFAULT ''
);

-- Each pull. The raw report is kept so the account list can be re-read with
-- a better parser later without paying for anything again.
CREATE TABLE IF NOT EXISTS credit_reports (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    source          TEXT    NOT NULL DEFAULT 'idiq',
    bureau          TEXT    NOT NULL DEFAULT 'transunion',
    pulled_at       TEXT    NOT NULL,
    pulled_by       INTEGER,
    report_json     TEXT    NOT NULL DEFAULT '',
    accounts_json   TEXT    NOT NULL DEFAULT '[]',
    quick_view_json TEXT    NOT NULL DEFAULT '',
    metadata_json   TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_credit_reports_user ON credit_reports(user_id, pulled_at);
"""

SCORE_MODEL = "VantageScore 3.0"
MAX_AUTH_ATTEMPTS = 3

CONSENT_TEXT = (
    "I authorize {brand} to enroll me in {provider} using the information on "
    "this page, and to receive my TransUnion credit report and score through "
    "{provider} so {brand} can provide the services in my agreement. I "
    "understand {provider} will ask me questions to confirm my identity and "
    "may email me about my membership."
)


def enabled() -> bool:
    """Staff can link memberships and pull reports."""
    return bool(config.IDIQ_PARTNER_ID and config.IDIQ_PARTNER_SECRET)


def signup_enabled() -> bool:
    """Clients can enroll with IdentityIQ from the portal."""
    return bool(enabled() and config.IDIQ_CLIENT_SIGNUP
                and config.IDIQ_OFFER_CODE and config.IDIQ_PLAN_CODE)


def offered_to(user: dict) -> bool:
    """Whether this client sees the portal sign-up. IDIQ_ONLY_FOR narrows it
    to test accounts while the integration runs against stage."""
    if not signup_enabled():
        return False
    return not config.IDIQ_ONLY_FOR or (user.get("email") or "").lower() in config.IDIQ_ONLY_FOR


def purge_client(conn, user_id: int) -> None:
    conn.execute("DELETE FROM credit_reports WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM idiq_members WHERE user_id = ?", (user_id,))


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

class IDIQError(Exception):
    def __init__(self, message: str, status: int = 0, detail: str = ""):
        super().__init__(message)
        self.message = message
        self.status = status
        self.detail = detail


_NINE_DIGITS = re.compile(r"\b\d{3}-?\d{2}-?\d{4}\b")


def _scrub(text: str) -> str:
    """Anything that could be an SSN is blanked before it is stored or shown."""
    return _NINE_DIGITS.sub("•••-••-••••", text or "")


def _ci(d, *keys, default=None):
    """Case-insensitive dict lookup over several candidate keys."""
    if not isinstance(d, dict):
        return default
    low = {str(k).lower().lstrip("@"): v for k, v in d.items()}
    for k in keys:
        v = low.get(k.lower())
        if v not in (None, "", [], {}):
            return v
    return default


def _decode(raw: str):
    if not raw or not raw.strip():
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return raw
    # The report comes back as JSON inside a JSON string.
    if isinstance(data, str):
        try:
            return json.loads(data)
        except ValueError:
            return data
    return data


def _error_message(raw: str) -> str:
    data = _decode(raw)
    if isinstance(data, str):
        return data.strip()[:300]
    msg = _ci(data, "message", "error", "detail", "title", "reason")
    if isinstance(msg, (dict, list)):
        msg = json.dumps(msg)[:300]
    errors = _ci(data, "errors")
    if isinstance(errors, dict):
        parts = []
        for k, v in errors.items():
            parts.append(f"{k}: {', '.join(v) if isinstance(v, list) else v}")
        msg = (f"{msg}. " if msg else "") + "; ".join(parts)
    return str(msg or "").strip()[:300]


def _call(method: str, path: str, *, token: str | None = None, body=None,
          timeout: int = 30):
    url = config.IDIQ_BASE_URL + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Accept", "application/json")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        msg = _scrub(_error_message(raw)) or f"IdentityIQ answered {e.code}"
        raise IDIQError(msg, e.code, _scrub(raw[:500])) from None
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise IDIQError("Couldn't reach IdentityIQ. Try again in a minute.", 0,
                        str(e)[:200]) from None
    return _decode(raw)


# Tokens last an hour. One partner token for the process, one member token per
# membership. A lock because gunicorn threads can race to refresh.
_lock = threading.Lock()
_partner: dict = {"token": None, "exp": 0.0}
_members: dict[str, tuple[str, float]] = {}


def _fresh(exp: float) -> bool:
    return exp - 60 > time.time()


def partner_token(force: bool = False) -> str:
    with _lock:
        if not force and _partner["token"] and _fresh(_partner["exp"]):
            return _partner["token"]
    data = _call("POST", "/v1/partner-token",
                 body={"PartnerId": config.IDIQ_PARTNER_ID,
                       "PartnerSecret": config.IDIQ_PARTNER_SECRET})
    tok = _ci(data, "AccessToken")
    if not tok:
        raise IDIQError("IdentityIQ didn't return a partner token.")
    with _lock:
        _partner["token"] = tok
        _partner["exp"] = time.time() + int(_ci(data, "ExpiresIn", default=3600))
    return tok


def _stale_token(e: IDIQError) -> bool:
    return e.status in (401, 403) and "token" in e.message.lower()


def _as_partner(method: str, path: str, body=None):
    try:
        return _call(method, path, token=partner_token(), body=body)
    except IDIQError as e:
        if e.status == 503:
            time.sleep(2)
            return _call(method, path, token=partner_token(), body=body)
        if not _stale_token(e):
            raise
    return _call(method, path, token=partner_token(force=True), body=body)


def member_token(membership_no: str, force: bool = False) -> str:
    with _lock:
        hit = _members.get(membership_no)
        if not force and hit and _fresh(hit[1]):
            return hit[0]
    data = _as_partner("POST", "/v1/member-token", {"MembershipNo": membership_no})
    tok = _ci(data, "AccessToken")
    if not tok:
        raise IDIQError("IdentityIQ didn't return a member token.")
    with _lock:
        _members[membership_no] = (tok, time.time() + int(_ci(data, "ExpiresIn", default=3600)))
    return tok


def _as_member(membership_no: str, method: str, path: str, body=None):
    try:
        return _call(method, path, token=member_token(membership_no), body=body)
    except IDIQError as e:
        if not _stale_token(e):
            raise
    return _call(method, path, token=member_token(membership_no, force=True), body=body)


# ---------------------------------------------------------------------------
# API calls
# ---------------------------------------------------------------------------

def enroll(fields: dict) -> str:
    body = {
        "Email": fields["email"],
        "FirstName": fields["first_name"],
        "LastName": fields["last_name"],
        "Ssn": fields["ssn"],
        "BirthDate": fields["birth_date"],          # MM/DD/YYYY
        "OfferCode": config.IDIQ_OFFER_CODE,
        "PlanCode": config.IDIQ_PLAN_CODE,
        "Street": fields["street"],
        "City": fields["city"],
        "State": fields["state"],
        "Zip": fields["zip"],
    }
    if fields.get("middle_initial"):
        body["MiddleNameInitial"] = fields["middle_initial"]
    if fields.get("address2"):
        body["Address2"] = fields["address2"]
    if fields.get("phone"):
        body["Phone"] = fields["phone"]
    data = _as_partner("POST", "/v1/enrollment/enroll", body)
    no = _ci(data, "MembershipNo", "MemberId", "MembershipNumber")
    if not no:
        raise IDIQError("IdentityIQ accepted the sign-up but sent no membership number.")
    return str(no)


def get_questions(membership_no: str) -> list[dict]:
    return normalize_questions(_as_member(membership_no, "GET",
                                          "/v1/enrollment/verification-questions"))


def submit_answers(membership_no: str, answer_ids: list[str]) -> tuple[str, list[dict]]:
    data = _as_member(membership_no, "POST", "/v1/enrollment/verification-questions",
                      {"Answers": answer_ids})
    status = str(_ci(data, "Status", "Result", default="") or "")
    if not status and isinstance(data, str):
        status = data
    return status.strip(), normalize_questions(_ci(data, "Question", "Questions") or [])


def credit_score(no: str):
    return _as_member(no, "GET", "/v1/credit-score")


def credit_report(no: str):
    return _as_member(no, "GET", "/v1/credit-report")


def quick_view(no: str):
    return _as_member(no, "GET", "/v1/quick-view-report")


def report_metadata(no: str):
    return _as_member(no, "GET", "/v1/credit-report/metadata")


def member_status(no: str):
    return _as_member(no, "GET", "/v1/enrollment/member-status")


# ---------------------------------------------------------------------------
# Reading IDIQ's answers
# ---------------------------------------------------------------------------

def normalize_questions(data) -> list[dict]:
    """[{id, text, choices: [{id, text}]}] from whatever shape IDIQ sends."""
    if isinstance(data, dict):
        inner = _ci(data, "Questions", "VerificationQuestions", "Question")
        data = inner if inner is not None else [data]
    if isinstance(data, dict):
        data = [data]
    out = []
    for i, q in enumerate(data if isinstance(data, list) else []):
        if not isinstance(q, dict):
            continue
        text = _ci(q, "QuestionText", "Text", "Question", "Prompt", "Description")
        qid = _ci(q, "QuestionId", "Id", "Key", default=str(i + 1))
        raw = _ci(q, "Answers", "AnswerChoices", "Choices", "Options", "AnswerChoice") or []
        if isinstance(raw, dict):
            raw = [raw]
        choices = []
        for j, c in enumerate(raw):
            if isinstance(c, dict):
                cid = _ci(c, "AnswerId", "Id", "ChoiceId", "Key", "Value", default=str(j + 1))
                ctext = _ci(c, "AnswerText", "Text", "Answer", "Description", "Value", default="")
            else:
                cid, ctext = str(j + 1), c
            choices.append({"id": str(cid), "text": str(ctext)})
        if text and choices:
            out.append({"id": str(qid), "text": str(text), "choices": choices})
    return out


def _flat(node, depth: int = 0, out: dict | None = None, limit: int = 4) -> dict:
    """Normalized key -> text for a dict and the dicts under it, first wins.
    limit=0 reads only the dict's own fields."""
    out = {} if out is None else out
    if depth > limit:
        return out
    if isinstance(node, dict):
        for k, v in node.items():
            key = str(k).lower().lstrip("@").replace("_", "").replace("-", "")
            if isinstance(v, (dict, list)):
                txt = _text(v) if isinstance(v, dict) else ""
                if txt and key not in out:
                    out[key] = txt
                _flat(v, depth + 1, out, limit)
            elif v not in (None, "") and key not in out:
                out[key] = str(v).strip()
    elif isinstance(node, list):
        for v in node[:5]:
            _flat(v, depth + 1, out, limit)
    return out


def _text(v) -> str:
    if isinstance(v, dict):
        for k in ("@description", "description", "#text", "text", "value", "@abbreviation", "abbreviation"):
            for kk, vv in v.items():
                if str(kk).lower() == k and isinstance(vv, (str, int, float)) and str(vv).strip():
                    return str(vv).strip()
        return ""
    if isinstance(v, list):
        return ", ".join(t for t in (_text(x) for x in v) if t)
    return "" if v is None else str(v).strip()


def _pick(f: dict, *keys) -> str:
    for k in keys:
        if f.get(k):
            return f[k]
    return ""


_NEGATIVE = [
    ("collection", "collection"), ("charge off", "charge_off"), ("chargeoff", "charge_off"),
    ("charged off", "charge_off"), ("charge-off", "charge_off"), ("repossess", "repossession"),
    ("foreclos", "public_record"), ("bankrupt", "public_record"), ("judgment", "public_record"),
    ("lien", "public_record"), ("delinquen", "late_payment"), ("late", "late_payment"),
    ("past due", "late_payment"), ("30 days", "late_payment"), ("60 days", "late_payment"),
    ("90 days", "late_payment"), ("120 days", "late_payment"), ("derog", "other"),
    ("settled", "other"), ("transferred", "other"),
]


def _classify(*texts: str) -> str | None:
    blob = " ".join(t.lower() for t in texts if t)
    for word, kind in _NEGATIVE:
        if word in blob:
            return kind
    return None


def _money(v: str) -> int | None:
    try:
        return int(round(float(re.sub(r"[^\d.\-]", "", v))))
    except (TypeError, ValueError):
        return None


def find_accounts(report) -> list[dict]:
    """Accounts and inquiries from a credit report of unknown shape.

    A dict with both a creditor-ish name and an account-ish number is taken as
    one account; everything under it is read for status, balance and dates,
    and the walk does not go further into it. Dicts under a key with
    "inquir" in it are inquiries.
    """
    accounts: list[dict] = []
    seen: set = set()

    def walk(node, in_inquiries: bool, ctx: dict):
        if isinstance(node, list):
            for v in node:
                walk(v, in_inquiries, ctx)
            return
        if not isinstance(node, dict):
            return
        # Whether this dict IS an account is decided on its own fields only;
        # reading deeper would make the whole report look like one account.
        own = _flat(node, limit=0)
        f = {**ctx, **own}
        name = _pick(own, "creditorname", "subscribername", "furnishername", "creditor",
                     "accountname", "name")
        if in_inquiries and name and _pick(own, "inquirydate", "dateofinquiry", "date"):
            key = ("inq", name.lower(), _pick(f, "inquirydate", "dateofinquiry", "date"))
            if key not in seen:
                seen.add(key)
                accounts.append({"kind": "inquiry", "creditor": name, "account": "",
                                 "status": "Hard inquiry", "type": "inquiry",
                                 "opened": _pick(f, "inquirydate", "dateofinquiry", "date")[:10],
                                 "balance": None, "negative": True, "item_type": "inquiry",
                                 "bureau": _pick(f, "bureau", "source").lower()})
            return
        acct = _pick(own, "accountnumber", "accountno", "acctnumber", "accountnum")
        if name and acct and not in_inquiries:
            # Now read everything under it, with the wrapper's fields (an
            # account type on the partition, say) as a fallback.
            f = {**ctx, **_flat(node)}
            status = _pick(f, "paystatus", "accountstatus", "paymentstatus", "status",
                           "accountcondition", "condition", "rating")
            remarks = _pick(f, "remark", "remarks", "comment", "comments", "remarkcode")
            kind_txt = _pick(f, "accounttype", "accounttypedescription", "typeofaccount",
                             "accountdesignator", "industrycode", "creditortype", "type")
            past_due = _money(_pick(f, "amountpastdue", "pastdue", "pastdueamount"))
            item_type = _classify(status, remarks, kind_txt)
            if not item_type and past_due:
                item_type = "late_payment"
            key = ("acct", name.lower(), acct)
            if key not in seen:
                seen.add(key)
                accounts.append({
                    "kind": "account", "creditor": name, "account": acct,
                    "status": status or remarks, "remarks": remarks if status else "",
                    "type": kind_txt,
                    "balance": _money(_pick(f, "currentbalance", "balance", "balanceamount")),
                    "past_due": past_due,
                    "opened": _pick(f, "dateopened", "opendate", "opened")[:10],
                    "reported": _pick(f, "datereported", "reporteddate", "lastreported",
                                      "dateupdated")[:10],
                    "open_closed": _pick(f, "openclosed", "accountopenclosed"),
                    "negative": bool(item_type), "item_type": item_type or "other",
                    "bureau": _pick(f, "bureau", "source").lower(),
                })
            return
        for k, v in node.items():
            walk(v, in_inquiries or "inquir" in str(k).lower(), own)

    walk(report, False, {})
    accounts.sort(key=lambda a: (not a["negative"], a["kind"] == "inquiry", a["creditor"].lower()))
    return accounts


def parse_scores(data) -> list[dict]:
    rows = _ci(data, "Scores") if isinstance(data, dict) else data
    out = []
    for r in rows if isinstance(rows, list) else []:
        try:
            score = int(_ci(r, "Score"))
        except (TypeError, ValueError):
            continue
        if not 300 <= score <= 850:
            continue
        when = str(_ci(r, "Date", default="") or "")[:10]
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", when):
            when = utcnow()[:10]
        out.append({"score": score, "as_of": when,
                    "model": str(_ci(r, "Name", default=SCORE_MODEL))})
    return out


# ---------------------------------------------------------------------------
# File data
# ---------------------------------------------------------------------------

def member_for(user_id: int, conn=None) -> dict | None:
    conn = conn or get_db()
    return row_to_dict(conn.execute("SELECT * FROM idiq_members WHERE user_id = ?",
                                    (user_id,)).fetchone())


def latest_report(user_id: int, conn=None) -> dict | None:
    conn = conn or get_db()
    row = row_to_dict(conn.execute(
        "SELECT id, user_id, pulled_at, accounts_json, quick_view_json, metadata_json "
        "FROM credit_reports WHERE user_id = ? ORDER BY pulled_at DESC, id DESC LIMIT 1",
        (user_id,)).fetchone())
    if not row:
        return None
    row["accounts"] = _loads(row.pop("accounts_json"), [])
    row["quick_view"] = _loads(row.pop("quick_view_json"), None)
    row["metadata"] = _loads(row.pop("metadata_json"), None)
    return row


def _loads(text, default):
    try:
        return json.loads(text) if text else default
    except ValueError:
        return default


QUICK_VIEW_FIELDS = [
    ("Utilization", "Utilization", "%"), ("OnTimePaymentPercentage", "On-time payments", "%"),
    ("DerogatoryAccounts", "Negative accounts", ""), ("DelinquentAccounts", "Late accounts", ""),
    ("NumberOfInquiries", "Inquiries", ""), ("OpenAccounts", "Open accounts", ""),
    ("TotalBalances", "Total balances", "$"), ("AgeOfCredit", "Age of credit", " yrs"),
]


def quick_view_cards(qv) -> list[dict]:
    cards = []
    for key, label, unit in QUICK_VIEW_FIELDS:
        v = _ci(qv, key)
        if v is None:
            continue
        if unit == "$":
            n = _money(str(v))
            text = f"${n:,}" if n is not None else str(v)
        elif unit == "%":
            text = f"{str(v).rstrip('%')}%"
        else:
            text = f"{v}{unit}"
        cards.append({"label": label, "value": text})
    return cards


def file_summary(user_id: int, conn=None) -> dict:
    """Everything the admin card needs."""
    conn = conn or get_db()
    m = member_for(user_id, conn)
    rep = latest_report(user_id, conn) if m else None
    status = _loads(m["status_json"], None) if m else None
    accounts = rep["accounts"] if rep else []
    meta = rep["metadata"] if rep else None
    return {
        "enabled": enabled(),
        "member": m,
        "report": rep,
        "status": {"current": _ci(status, "CurrentStatus"), "billing": _ci(status, "BillingStatus"),
                   "effort": _ci(status, "EffortCode")} if status else None,
        "next_refresh": str(_ci(meta, "NextRefreshAt", default="") or "")[:10] if meta else "",
        "negatives": [a for a in accounts if a["negative"]],
        "account_count": sum(1 for a in accounts if a["kind"] == "account"),
        "quick_view": quick_view_cards(rep["quick_view"]) if rep and rep["quick_view"] else [],
    }


def pull(user_id: int, actor: dict | None = None) -> dict:
    """Fetch score, report, Quick View, report dates and membership status.

    Only free calls. Each is tried on its own, so one failing (no report on
    file yet, say) doesn't throw away the others.
    """
    conn = get_db()
    m = member_for(user_id, conn)
    if not m:
        raise IDIQError("This client isn't connected to IdentityIQ yet.")
    no = m["membership_no"]
    got: dict = {"errors": []}

    def attempt(label, fn):
        try:
            return fn(no)
        except IDIQError as e:
            got["errors"].append(f"{label}: {e.message}")
            return None

    scores = parse_scores(attempt("Score", credit_score))
    report = attempt("Report", credit_report)
    qv = attempt("Quick View", quick_view)
    meta = attempt("Report dates", report_metadata)
    status = attempt("Membership", member_status)

    now = utcnow()
    added = 0
    for s in scores:
        dup = conn.execute(
            "SELECT 1 FROM credit_scores WHERE user_id = ? AND bureau = 'transunion' "
            "AND as_of = ? AND score = ? AND source = 'idiq'",
            (user_id, s["as_of"], s["score"])).fetchone()
        if not dup:
            conn.execute(
                "INSERT INTO credit_scores (user_id, bureau, score, as_of, created_at, created_by, "
                "model, source) VALUES (?, 'transunion', ?, ?, ?, ?, ?, 'idiq')",
                (user_id, s["score"], s["as_of"], now, (actor or {}).get("id"), s["model"]))
            added += 1

    accounts = find_accounts(report) if isinstance(report, (dict, list)) else []
    if report is not None or qv is not None:
        conn.execute(
            "INSERT INTO credit_reports (user_id, pulled_at, pulled_by, report_json, accounts_json, "
            "quick_view_json, metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (user_id, now, (actor or {}).get("id"),
             json.dumps(report) if report is not None else "",
             json.dumps(accounts),
             json.dumps(qv) if qv is not None else "",
             json.dumps(meta) if meta is not None else ""))
    conn.execute("UPDATE idiq_members SET last_pull_at = ?, last_error = ? WHERE user_id = ?",
                 (now, "; ".join(got["errors"])[:500], user_id))
    if status is not None:
        conn.execute("UPDATE idiq_members SET status_json = ?, status_checked_at = ? "
                     "WHERE user_id = ?", (json.dumps(status), now, user_id))
    got.update(scores=scores, scores_added=added, accounts=len(accounts),
               negatives=sum(1 for a in accounts if a["negative"]),
               report=report is not None, quick_view=qv is not None)
    audit("idiq.pulled", actor=actor, target_user_id=user_id, conn=conn,
          detail=f"scores {len(scores)} (+{added}), accounts {len(accounts)}, "
                 f"errors {len(got['errors'])}")
    conn.commit()
    return got


def track_accounts(conn, user_id: int, picked: list[dict], rnd: int, actor: dict) -> int:
    """Put ticked report accounts on the client's dispute tracker as
    TransUnion items. Skips any already there for the same round."""
    n = 0
    now = utcnow()
    for a in picked:
        # Last four only when the report actually shows them; a masked
        # "517805XXXXXX" has no known last four.
        tail = re.search(r"(\d{4})\s*$", a.get("account") or "")
        ref = tail.group(1) if tail else ""
        dup = conn.execute(
            "SELECT 1 FROM dispute_items WHERE user_id = ? AND bureau = 'transunion' "
            "AND lower(creditor) = lower(?) AND account_ref = ? AND round = ?",
            (user_id, a["creditor"][:80], ref, rnd)).fetchone()
        if dup:
            continue
        conn.execute(
            "INSERT INTO dispute_items (user_id, creditor, account_ref, item_type, bureau, status, "
            "round, note, created_at, status_at, created_by) "
            "VALUES (?, ?, ?, ?, 'transunion', 'disputed', ?, '', ?, ?, ?)",
            (user_id, a["creditor"][:80], ref, a.get("item_type") or "other", rnd, now, now,
             actor["id"]))
        n += 1
    return n


# ---------------------------------------------------------------------------
# Client: sign up and identity questions
# ---------------------------------------------------------------------------

US_STATES = ("AL AK AZ AR CA CO CT DE DC FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH "
             "NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY").split()
_NAME = re.compile(r"[A-Za-z'\-]{1,15}")
THROTTLE = "idiq:user"


def _me_client() -> dict:
    me = current_user()
    if not me or me["role"] != "client" or not offered_to(me):
        abort(404)
    paid = get_db().execute("SELECT 1 FROM orders WHERE user_id = ? AND status = 'paid'",
                            (me["id"],)).fetchone()
    if not paid:
        abort(404)
    return me


def _consent() -> str:
    return CONSENT_TEXT.format(brand=config.BRAND_NAME, provider=config.CREDIT_REPORT_PROVIDER)


def _render(me, form=None, errors=None, notice=""):
    m = member_for(me["id"])
    questions = _loads(m["questions_json"], []) if m else []
    form = form or {
        "first_name": me.get("first_name", ""), "last_name": me.get("last_name", ""),
        "middle_initial": "", "street": me.get("street", ""), "address2": "",
        "city": me.get("city", ""), "state": me.get("state", ""), "zip": me.get("zip", ""),
        "phone": re.sub(r"\D", "", me.get("phone") or "")[-10:], "birth_date": "",
    }
    return render_template(
        "portal/credit_report.html", member=m, questions=questions, form=form,
        errors=errors or [], notice=notice, states=US_STATES, consent=_consent(),
        attempts_left=MAX_AUTH_ATTEMPTS - (m["auth_attempts"] if m else 0))


@bp.get("/portal/credit-report")
@require_login
def portal_page():
    return _render(_me_client())


def _validate(f: dict) -> list[str]:
    errs = []
    for key, label in (("first_name", "First name"), ("last_name", "Last name")):
        if not _NAME.fullmatch(f[key]):
            errs.append(f"{label}: IdentityIQ accepts up to 15 letters, plus ' and -. "
                        "Use a hyphen instead of a space.")
    if f["middle_initial"] and not re.fullmatch(r"[A-Za-z]", f["middle_initial"]):
        errs.append("Middle initial is one letter.")
    if not re.fullmatch(r"\d{9}", f["ssn"]):
        errs.append("Enter all 9 digits of your Social Security number.")
    try:
        dob = datetime.strptime(f["birth_date"], "%Y-%m-%d").date()
        today = date.today()
        age = today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))
        if age < 18 or age > 120:
            errs.append("Check your date of birth.")
    except ValueError:
        errs.append("Enter your date of birth.")
    if not 1 <= len(f["street"]) <= 50:
        errs.append("Street address: up to 50 characters.")
    if len(f["address2"]) > 50:
        errs.append("Apartment or unit: keep it short.")
    if not 1 <= len(f["city"]) <= 30:
        errs.append("City: up to 30 characters.")
    if f["state"] not in US_STATES:
        errs.append("Pick your state.")
    if not re.fullmatch(r"\d{5}", f["zip"]):
        errs.append("Enter your 5-digit ZIP code.")
    if f["phone"] and not re.fullmatch(r"\d{10}", f["phone"]):
        errs.append("Phone: 10 digits, or leave it blank.")
    if not f["consent"]:
        errs.append("Tick the box to give your permission.")
    return errs


@bp.post("/portal/credit-report/enroll")
@require_login
def portal_enroll():
    me = _me_client()
    conn = get_db()
    if member_for(me["id"], conn):
        return redirect(url_for("idiq.portal_page"))
    form = {k: (request.form.get(k) or "").strip() for k in
            ("first_name", "last_name", "middle_initial", "street", "address2", "city",
             "state", "zip", "phone", "birth_date")}
    form["state"] = form["state"].upper()
    form["phone"] = re.sub(r"\D", "", form["phone"])[-10:] if form["phone"] else ""
    ssn = re.sub(r"\D", "", request.form.get("ssn") or "")
    errors = _validate({**form, "ssn": ssn, "consent": request.form.get("consent") == "yes"})
    if errors:
        return _render(me, form, errors), 400
    key = str(me["id"])
    if throttled(conn, THROTTLE, key):
        return _render(me, form, ["Too many tries. Wait an hour, or message your case team."]), 429
    record_failure(conn, THROTTLE, key)   # counted per attempt
    conn.commit()
    last4 = ssn[-4:]
    try:
        no = enroll({**form, "ssn": ssn, "email": me["email"],
                     "birth_date": datetime.strptime(form["birth_date"], "%Y-%m-%d").strftime("%m/%d/%Y")})
    except IDIQError as e:
        audit("idiq.enroll_failed", actor=me, target_user_id=me["id"],
              detail=f"{e.status}: {e.message}"[:300], conn=conn)
        conn.commit()
        return _render(me, form, [
            f"{config.CREDIT_REPORT_PROVIDER} couldn't complete the sign-up: {e.message}",
            "Check the details above. If you already have an IdentityIQ account, "
            "message your case team instead of signing up again."]), 400
    ssn = ""  # nothing holds it past this request
    now = utcnow()
    conn.execute(
        "INSERT INTO idiq_members (user_id, membership_no, ssn_last4, source, enrolled_at) "
        "VALUES (?, ?, ?, 'portal', ?)",
        (me["id"], no, last4, now))
    add_event(conn, me["id"], title="Signed up for your credit report",
              body=f"Your {config.CREDIT_REPORT_PROVIDER} membership was created. "
                   "Next: answer a few questions to confirm it's you.", created_by="system")
    audit("idiq.enrolled", actor=me, target_user_id=me["id"], detail=f"membership {no}", conn=conn)
    conn.commit()
    _load_questions(me["id"], no)
    return redirect(url_for("idiq.portal_page"))


def _load_questions(user_id: int, no: str) -> None:
    conn = get_db()
    try:
        qs = get_questions(no)
    except IDIQError as e:
        conn.execute("UPDATE idiq_members SET last_error = ? WHERE user_id = ?",
                     (e.message[:300], user_id))
        conn.commit()
        return
    if qs:
        conn.execute("UPDATE idiq_members SET questions_json = ?, last_error = '' WHERE user_id = ?",
                     (json.dumps(qs), user_id))
        conn.commit()
    else:
        # No questions means IDIQ verified them at sign-up.
        _passed(user_id, conn)


def _passed(user_id: int, conn) -> None:
    conn.execute("UPDATE idiq_members SET auth_status = 'passed', questions_json = '', "
                 "last_error = '' WHERE user_id = ?", (user_id,))
    add_event(conn, user_id, title="Credit report connected",
              body=f"Your {config.CREDIT_REPORT_PROVIDER} report is connected to your file. "
                   "Your case team can now see it.", created_by="system")
    audit("idiq.verified", target_user_id=user_id, conn=conn)
    conn.commit()
    try:
        pull(user_id)
    except Exception:  # the first report may not be ready yet; staff can pull later
        pass
    try:
        import mailer
        u = conn.execute("SELECT first_name, last_name FROM users WHERE id = ?", (user_id,)).fetchone()
        mailer.send_email(config.ADMIN_ALERT_EMAIL,
                          f"{u['first_name']} {u['last_name']} connected {config.CREDIT_REPORT_PROVIDER}",
                          f"{u['first_name']} {u['last_name']} passed the identity questions. "
                          f"Their TransUnion report can be pulled from their file:\n\n"
                          f"{config.APP_BASE_URL}{url_for('admin_client_detail', user_id=user_id)}#idiq")
    except Exception:
        pass


@bp.post("/portal/credit-report/answers")
@require_login
def portal_answers():
    me = _me_client()
    conn = get_db()
    m = member_for(me["id"], conn)
    if not m or m["auth_status"] != "pending":
        return redirect(url_for("idiq.portal_page"))
    questions = _loads(m["questions_json"], [])
    answers = []
    for q in questions:
        a = request.form.get(f"q_{q['id']}") or ""
        if a not in {c["id"] for c in q["choices"]}:
            return _render(me, errors=["Answer every question."]), 400
        answers.append(a)
    try:
        status, more = submit_answers(m["membership_no"], answers)
    except IDIQError as e:
        conn.execute("UPDATE idiq_members SET last_error = ? WHERE user_id = ?",
                     (e.message[:300], me["id"]))
        conn.commit()
        return _render(me, errors=[f"Something went wrong checking your answers: {e.message}"]), 400
    s = status.lower()
    if s == "correct":
        _passed(me["id"], conn)
        flash("You're verified. Your credit report is connected.", "success")
        return redirect(url_for("idiq.portal_page"))
    if s == "morequestions" and more:
        conn.execute("UPDATE idiq_members SET questions_json = ? WHERE user_id = ?",
                     (json.dumps(more), me["id"]))
        conn.commit()
        return _render(me, notice="A few more questions to finish.")
    if s == "incorrect":
        tries = m["auth_attempts"] + 1
        failed = tries >= MAX_AUTH_ATTEMPTS
        conn.execute("UPDATE idiq_members SET auth_attempts = ?, auth_status = ?, questions_json = '' "
                     "WHERE user_id = ?", (tries, "failed" if failed else "pending", me["id"]))
        audit("idiq.verify_incorrect", actor=me, target_user_id=me["id"],
              detail=f"attempt {tries}", conn=conn)
        if failed:
            add_event(conn, me["id"], title="Identity check needs help",
                      body="The identity questions didn't match. Your case team will help you finish.",
                      created_by="system")
        conn.commit()
        if failed:
            return redirect(url_for("idiq.portal_page"))
        _load_questions(me["id"], m["membership_no"])
        return _render(me, errors=["Those answers didn't match. Here's a new set of questions."])
    conn.execute("UPDATE idiq_members SET last_error = ? WHERE user_id = ?",
                 (f"Verification answered {status or 'nothing'}"[:300], me["id"]))
    conn.commit()
    return _render(me, errors=["IdentityIQ couldn't finish the check. Message your case team "
                               "and we'll sort it out."]), 400


@bp.post("/portal/credit-report/questions")
@require_login
def portal_reload_questions():
    me = _me_client()
    m = member_for(me["id"])
    if m and m["auth_status"] == "pending":
        _load_questions(me["id"], m["membership_no"])
        m = member_for(me["id"])
        if m["auth_status"] == "pending" and not m["questions_json"]:
            flash(f"{config.CREDIT_REPORT_PROVIDER} still hasn't sent them. Try again in a few minutes, "
                  "or message your case team.", "error")
    return redirect(url_for("idiq.portal_page"))


@bp.app_context_processor
def _idiq_portal_state():
    """For the Home screen card. Cheap: one indexed row."""
    try:
        me = current_user()
        if not me or me["role"] != "client" or not offered_to(me):
            return {"idiq_state": None}
        m = member_for(me["id"])
        return {"idiq_state": (m["auth_status"] if m else "none")}
    except Exception:
        return {"idiq_state": None}


# ---------------------------------------------------------------------------
# Staff
# ---------------------------------------------------------------------------

def _staff_client(user_id: int) -> dict:
    from letters import _visible_client
    return _visible_client(user_id)


@bp.post("/admin/clients/<int:user_id>/idiq/pull")
@require_staff
def staff_pull(user_id: int):
    _staff_client(user_id)
    back = redirect(url_for("admin_client_detail", user_id=user_id) + "#idiq")
    if not enabled():
        flash("IdentityIQ isn't set up. Add the IDIQ_ variables first.", "error")
        return back
    try:
        got = pull(user_id, current_user())
    except IDIQError as e:
        flash(e.message, "error")
        return back
    bits = []
    if got["scores"]:
        bits.append("TransUnion " + ", ".join(str(s["score"]) for s in got["scores"]))
    if got["report"]:
        bits.append(f"{got['accounts']} accounts, {got['negatives']} negative")
    if got["quick_view"]:
        bits.append("Quick View")
    if bits:
        flash("Pulled: " + "; ".join(bits) + ".", "success")
    if got["errors"]:
        flash("Not available: " + "; ".join(got["errors"]), "error")
    return back


@bp.post("/admin/clients/<int:user_id>/idiq/link")
@require_staff
def staff_link(user_id: int):
    """For a client who already has an IdentityIQ membership tied to us."""
    _staff_client(user_id)
    back = redirect(url_for("admin_client_detail", user_id=user_id) + "#idiq")
    no = re.sub(r"\D", "", request.form.get("membership_no") or "")
    if not 6 <= len(no) <= 20:
        flash("Enter the client's IdentityIQ membership number.", "error")
        return back
    conn = get_db()
    me = current_user()
    conn.execute(
        "INSERT INTO idiq_members (user_id, membership_no, source, enrolled_at, auth_status) "
        "VALUES (?, ?, 'linked', ?, 'linked') ON CONFLICT(user_id) DO UPDATE SET "
        "membership_no = excluded.membership_no, source = 'linked', auth_status = 'linked', "
        "auth_attempts = 0, questions_json = '', last_error = ''",
        (user_id, no, utcnow()))
    audit("idiq.linked", actor=me, target_user_id=user_id, detail=f"membership {no}", conn=conn)
    conn.commit()
    flash("Membership linked. Pull to check IdentityIQ accepts it.", "success")
    return back


@bp.post("/admin/clients/<int:user_id>/idiq/unlink")
@require_staff
def staff_unlink(user_id: int):
    """Detaches the membership from the file. Doesn't cancel anything at
    IdentityIQ. Past pulls and scores stay."""
    _staff_client(user_id)
    conn = get_db()
    conn.execute("DELETE FROM idiq_members WHERE user_id = ?", (user_id,))
    audit("idiq.unlinked", actor=current_user(), target_user_id=user_id, conn=conn)
    conn.commit()
    flash("IdentityIQ membership removed from this file. The client can sign up again from their portal.",
          "success")
    return redirect(url_for("admin_client_detail", user_id=user_id) + "#idiq")
