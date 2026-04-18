"""EmailKit — Free email verification & finding tool.

Self-contained Flask app with bundled verification chain.
Deploy anywhere: Render, Railway, VPS, or localhost.
"""

import csv
import io
import json
import os
import time
import threading
import uuid
from datetime import datetime, timezone, timedelta
from pathlib import Path

from flask import Flask, request, jsonify, render_template, Response

from verifiers import VerifyResult, EmailVerification
from verifiers.chain import ChainVerifier
from verifiers.microsoft import MicrosoftVerifier, _check_o365_mx
from verifiers.google import GoogleVerifier, _check_google_mx
from verifiers.smtp_verifier import SmtpVerifier
from verifiers.pattern_db import PatternDB

app = Flask(__name__)


@app.after_request
def add_cors(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Headers"] = (
        "Content-Type, X-MTN-Key, X-MV-Key, X-BB-Key, X-Blitz-Key"
    )
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    return response


# --- Config (env vars for deployment, fallbacks for local) ---
VPS_BASE_URL = os.environ.get("VPS_BASE_URL", "http://108.165.12.5:8080")
VPS_AUTH_SECRET = os.environ.get("VPS_AUTH_SECRET", "aero_smtp_secret_2026")
PATTERN_DB_PATH = os.environ.get("PATTERN_DB_PATH",
    str(Path(__file__).parent / "data" / "pattern_db.json"))
RATE_LIMIT_VERIFY = 10
RATE_LIMIT_FIND = 5
MAX_BULK_VERIFY = 100
MAX_CSV_VERIFY = 500
MAX_BULK_FIND = 200
MAX_CONCURRENT_JOBS = 3

# --- Shared state ---
pattern_db = PatternDB(PATTERN_DB_PATH)
rate_limits = {}  # ip -> {"verify": count, "find": count, "reset": datetime}
jobs = {}         # job_id -> {type, status, total, processed, results, created_at}

STATUS_MAP = {
    VerifyResult.VALID: "valid",
    VerifyResult.INVALID: "invalid",
    VerifyResult.CATCH_ALL: "catch_all",
    VerifyResult.UNKNOWN: "unknown",
    VerifyResult.ERROR: "unknown",
}


# --- Permutation generator (from enrichment.py) ---
def generate_permutations(first_name: str, last_name: str, domain: str) -> list[str]:
    """Generate email permutations ordered by likelihood."""
    if not first_name or not last_name or not domain:
        return []
    first = first_name.lower().strip()
    last = last_name.lower().strip()
    f = first[0]
    return [
        f"{first}.{last}@{domain}",
        f"{f}{last}@{domain}",
        f"{first}@{domain}",
        f"{first}{last}@{domain}",
        f"{first}_{last}@{domain}",
        f"{f}.{last}@{domain}",
        f"{first}{last[0]}@{domain}",
        f"{last}.{first}@{domain}",
    ]


# --- Helpers ---
def _identify_email_pattern(email: str, domain: str) -> str:
    """Identify the email pattern from a verified email."""
    local = email.split("@")[0]
    if "." in local and local.count(".") == 1:
        parts = local.split(".")
        if len(parts[0]) == 1:
            return "f.last"
        if len(parts[1]) == 1:
            return "first.l"
        return "first.last"
    if "_" in local:
        return "first_last"
    return local


def detect_provider(domain: str) -> str:
    """Detect email provider from MX records."""
    if _check_o365_mx(domain):
        return "Microsoft 365"
    if _check_google_mx(domain):
        return "Google Workspace"
    return "Other"


def detect_catch_all(domain: str, smtp_verifier: SmtpVerifier | None) -> bool:
    """Probe domain for catch-all behavior via SMTP."""
    if not smtp_verifier:
        return False
    fake_email = f"zxqwv98765@{domain}"
    result = smtp_verifier.check(fake_email)
    return result.result in (VerifyResult.VALID, VerifyResult.CATCH_ALL)


def _cleanup_jobs():
    """Remove jobs older than 1 hour."""
    now = datetime.now(timezone.utc)
    expired = [jid for jid, j in jobs.items()
               if (now - j["created_at"]).total_seconds() > 3600]
    for jid in expired:
        del jobs[jid]


# --- Chain builder ---
def _build_chain(byok: dict | None = None) -> tuple[ChainVerifier, SmtpVerifier]:
    """Build verification chain. Uses BYOK keys from dict if provided."""
    if byok is None:
        byok = {}

    smtp_v = SmtpVerifier(
        base_url=VPS_BASE_URL,
        auth_secret=VPS_AUTH_SECRET,
        timeout=4.0,
    )
    google_v = GoogleVerifier(smtp_v, timeout=15.0)
    ms_v = MicrosoftVerifier(timeout=10.0)

    verifiers = [ms_v, google_v]

    mtn_key = byok.get("X-MTN-Key", "")
    if mtn_key:
        from verifiers.mailtesterninja import MailTesterNinjaVerifier
        verifiers.append(MailTesterNinjaVerifier(api_key=mtn_key, timeout=15.0))

    verifiers.append(smtp_v)

    mv_key = byok.get("X-MV-Key", "")
    if mv_key:
        from verifiers.millionverifier import MillionVerifierVerifier
        verifiers.append(MillionVerifierVerifier(api_key=mv_key, timeout=15.0))

    chain = ChainVerifier(verifiers, pattern_db=pattern_db)
    return chain, smtp_v


def _byok_from_request() -> dict:
    """Extract BYOK keys from current request headers."""
    return {h: request.headers.get(h, "")
            for h in ["X-MTN-Key", "X-MV-Key", "X-BB-Key", "X-Blitz-Key"]}


def _has_byok() -> bool:
    """Check if current request has any BYOK keys."""
    return any(request.headers.get(h) for h in
               ["X-MTN-Key", "X-MV-Key", "X-BB-Key", "X-Blitz-Key"])


# --- Rate limiting ---
def check_rate_limit(action: str) -> tuple[bool, int]:
    """Check if IP is within rate limits. Returns (allowed, remaining)."""
    if _has_byok():
        return True, 999

    ip = request.remote_addr or "unknown"
    now = datetime.now(timezone.utc)

    if ip not in rate_limits or rate_limits[ip]["reset"].date() < now.date():
        rate_limits[ip] = {"verify": 0, "find": 0, "reset": now}

    limit = RATE_LIMIT_VERIFY if action == "verify" else RATE_LIMIT_FIND
    current = rate_limits[ip][action]
    remaining = limit - current

    if remaining <= 0:
        return False, 0

    rate_limits[ip][action] += 1
    return True, remaining - 1


# --- Routes ---
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/verify", methods=["POST"])
def api_verify():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()

    if not email or "@" not in email:
        return jsonify({"error": "Invalid email"}), 400

    allowed, remaining = check_rate_limit("verify")
    if not allowed:
        return jsonify({"error": "Rate limit exceeded", "remaining": 0}), 429

    start = time.time()
    domain = email.split("@")[1]

    chain, smtp_v = _build_chain(_byok_from_request())
    result = chain.check(email)
    provider = detect_provider(domain)
    catch_all = detect_catch_all(domain, smtp_v)
    elapsed = round(time.time() - start, 2)

    return jsonify({
        "email": email,
        "status": STATUS_MAP.get(result.result, "unknown"),
        "provider": provider,
        "catch_all": catch_all,
        "time": elapsed,
        "remaining": remaining,
    })


@app.route("/api/find", methods=["POST"])
def api_find():
    data = request.get_json(silent=True) or {}
    first_name = (data.get("first_name") or "").strip()
    last_name = (data.get("last_name") or "").strip()
    domain = (data.get("domain") or "").strip().lower()

    if not first_name or not last_name or not domain:
        return jsonify({"error": "first_name, last_name, and domain are required"}), 400

    allowed, remaining = check_rate_limit("find")
    if not allowed:
        return jsonify({"error": "Rate limit exceeded", "remaining": 0}), 429

    start = time.time()
    chain, smtp_v = _build_chain(_byok_from_request())

    # Pattern DB lookup (instant, free)
    if pattern_db.is_confident(domain) and not pattern_db.is_catch_all(domain):
        email = pattern_db.generate_email(first_name, last_name, domain)
        if email:
            entry = pattern_db.get(domain)
            return jsonify({
                "email": email,
                "status": "valid",
                "pattern": entry.pattern if entry else "unknown",
                "time": round(time.time() - start, 2),
                "remaining": remaining,
            })

    # Permutation search
    permutations = generate_permutations(first_name, last_name, domain)
    for email in permutations:
        result = chain.check(email)
        if result.result in (VerifyResult.VALID, VerifyResult.CATCH_ALL):
            pattern_db.learn(domain, email)
            pattern_db.save()
            status = "valid" if result.result == VerifyResult.VALID else "catch_all"
            return jsonify({
                "email": email,
                "status": status,
                "pattern": _identify_email_pattern(email, domain),
                "time": round(time.time() - start, 2),
                "remaining": remaining,
            })

    return jsonify({
        "email": None,
        "status": "not_found",
        "pattern": None,
        "time": round(time.time() - start, 2),
        "remaining": remaining,
    })


# --- Bulk operations ---
def _run_bulk_verify(job_id: str, emails: list[str], byok: dict):
    """Run bulk verification in a background thread."""
    job = jobs[job_id]
    chain, smtp_v = _build_chain(byok)

    for email in emails:
        email = email.strip().lower()
        if not email or "@" not in email:
            job["results"].append({
                "email": email, "status": "invalid",
                "provider": "Unknown", "catch_all": False, "time": 0,
            })
            job["processed"] += 1
            continue

        start = time.time()
        domain = email.split("@")[1]
        result = chain.check(email)
        provider = detect_provider(domain)
        catch_all = result.result == VerifyResult.CATCH_ALL
        elapsed = round(time.time() - start, 2)

        job["results"].append({
            "email": email,
            "status": STATUS_MAP.get(result.result, "unknown"),
            "provider": provider,
            "catch_all": catch_all,
            "time": elapsed,
        })
        job["processed"] += 1

    job["status"] = "done"


def _run_bulk_find(job_id: str, contacts: list[dict], byok: dict):
    """Run bulk email finding in a background thread."""
    job = jobs[job_id]
    chain, smtp_v = _build_chain(byok)

    for contact in contacts:
        first_name = contact["first_name"]
        last_name = contact["last_name"]
        domain = contact["domain"]
        start = time.time()

        found_email = None
        found_status = "not_found"
        found_pattern = None

        # Pattern DB
        if pattern_db.is_confident(domain) and not pattern_db.is_catch_all(domain):
            email = pattern_db.generate_email(first_name, last_name, domain)
            if email:
                found_email = email
                found_status = "valid"
                entry = pattern_db.get(domain)
                found_pattern = entry.pattern if entry else None

        # Permutations
        if not found_email:
            permutations = generate_permutations(first_name, last_name, domain)
            for email in permutations:
                result = chain.check(email)
                if result.result in (VerifyResult.VALID, VerifyResult.CATCH_ALL):
                    found_email = email
                    found_status = "valid" if result.result == VerifyResult.VALID else "catch_all"
                    found_pattern = _identify_email_pattern(email, domain)
                    pattern_db.learn(domain, email)
                    break

        job["results"].append({
            "first_name": first_name,
            "last_name": last_name,
            "domain": domain,
            "email": found_email or "",
            "status": found_status,
            "pattern": found_pattern or "",
        })
        job["processed"] += 1

    pattern_db.save()
    job["status"] = "done"


@app.route("/api/verify/bulk", methods=["POST"])
def api_verify_bulk():
    _cleanup_jobs()
    running = sum(1 for j in jobs.values() if j["status"] == "running")
    if running >= MAX_CONCURRENT_JOBS:
        return jsonify({"error": "Too many concurrent jobs. Try again later."}), 429

    emails = []

    data = request.get_json(silent=True)
    if data and "emails" in data:
        raw = data["emails"]
        if isinstance(raw, str):
            emails = [e.strip() for e in raw.strip().split("\n") if e.strip()]
        elif isinstance(raw, list):
            emails = [str(e).strip() for e in raw if str(e).strip()]
    elif request.files.get("file"):
        f = request.files["file"]
        text = f.read().decode("utf-8-sig", errors="ignore")
        email_col = request.form.get("email_column", "email")
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            email = (row.get(email_col) or "").strip()
            if email:
                emails.append(email)

    if not emails:
        return jsonify({"error": "No emails provided"}), 400

    limit = MAX_CSV_VERIFY if request.files.get("file") else MAX_BULK_VERIFY
    if len(emails) > limit:
        return jsonify({"error": f"Max {limit} emails per request"}), 400

    if not _has_byok():
        ip = request.remote_addr or "unknown"
        now = datetime.now(timezone.utc)
        if ip not in rate_limits or rate_limits[ip]["reset"].date() < now.date():
            rate_limits[ip] = {"verify": 0, "find": 0, "reset": now}
        remaining = RATE_LIMIT_VERIFY - rate_limits[ip]["verify"]
        if remaining <= 0:
            return jsonify({"error": "Rate limit exceeded"}), 429
        emails = emails[:remaining]
        rate_limits[ip]["verify"] += len(emails)

    job_id = str(uuid.uuid4())[:8]
    jobs[job_id] = {
        "type": "verify", "status": "running",
        "total": len(emails), "processed": 0,
        "results": [], "created_at": datetime.now(timezone.utc),
    }

    byok = _byok_from_request()
    thread = threading.Thread(target=_run_bulk_verify, args=(job_id, emails, byok))
    thread.daemon = True
    thread.start()

    return jsonify({"job_id": job_id, "total": len(emails)})


@app.route("/api/find/bulk", methods=["POST"])
def api_find_bulk():
    _cleanup_jobs()
    running = sum(1 for j in jobs.values() if j["status"] == "running")
    if running >= MAX_CONCURRENT_JOBS:
        return jsonify({"error": "Too many concurrent jobs. Try again later."}), 429

    contacts = []

    if request.files.get("file"):
        f = request.files["file"]
        text = f.read().decode("utf-8-sig", errors="ignore")
        fn_col = request.form.get("first_name_column", "first_name")
        ln_col = request.form.get("last_name_column", "last_name")
        d_col = request.form.get("domain_column", "domain")
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            fn = (row.get(fn_col) or "").strip()
            ln = (row.get(ln_col) or "").strip()
            d = (row.get(d_col) or "").strip().lower()
            if fn and ln and d:
                contacts.append({"first_name": fn, "last_name": ln, "domain": d})
    else:
        data = request.get_json(silent=True) or {}
        fn = (data.get("first_name") or "").strip()
        ln = (data.get("last_name") or "").strip()
        d = (data.get("domain") or "").strip().lower()
        if fn and ln and d:
            contacts.append({"first_name": fn, "last_name": ln, "domain": d})

    if not contacts:
        return jsonify({"error": "No contacts provided"}), 400
    if len(contacts) > MAX_BULK_FIND:
        return jsonify({"error": f"Max {MAX_BULK_FIND} contacts per request"}), 400

    if not _has_byok():
        ip = request.remote_addr or "unknown"
        now = datetime.now(timezone.utc)
        if ip not in rate_limits or rate_limits[ip]["reset"].date() < now.date():
            rate_limits[ip] = {"verify": 0, "find": 0, "reset": now}
        remaining = RATE_LIMIT_FIND - rate_limits[ip]["find"]
        if remaining <= 0:
            return jsonify({"error": "Rate limit exceeded"}), 429
        contacts = contacts[:remaining]
        rate_limits[ip]["find"] += len(contacts)

    job_id = str(uuid.uuid4())[:8]
    jobs[job_id] = {
        "type": "find", "status": "running",
        "total": len(contacts), "processed": 0,
        "results": [], "created_at": datetime.now(timezone.utc),
    }

    byok = _byok_from_request()
    thread = threading.Thread(target=_run_bulk_find, args=(job_id, contacts, byok))
    thread.daemon = True
    thread.start()

    return jsonify({"job_id": job_id, "total": len(contacts)})


@app.route("/api/progress/<job_id>")
def api_progress(job_id):
    """SSE stream for bulk job progress."""
    if job_id not in jobs:
        return jsonify({"error": "Job not found"}), 404

    def generate():
        last_sent = 0
        while True:
            job = jobs.get(job_id)
            if not job:
                break

            if job["processed"] > last_sent or job["status"] == "done":
                new_results = job["results"][last_sent:]
                payload = {
                    "processed": job["processed"],
                    "total": job["total"],
                    "status": job["status"],
                    "results": new_results,
                }
                yield f"data: {json.dumps(payload)}\n\n"
                last_sent = job["processed"]

            if job["status"] == "done":
                break

            time.sleep(0.5)

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/api/download/<job_id>")
def api_download(job_id):
    """Download job results as CSV."""
    job = jobs.get(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404

    output = io.StringIO()
    if job["type"] == "verify":
        fields = ["email", "status", "provider", "catch_all", "time"]
    else:
        fields = ["first_name", "last_name", "domain", "email", "status", "pattern"]
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    for row in job["results"]:
        writer.writerow(row)

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename=emailkit-{job['type']}-{job_id}.csv"},
    )


@app.route("/api/limits", methods=["GET"])
def api_limits():
    ip = request.remote_addr or "unknown"
    now = datetime.now(timezone.utc)
    tomorrow = (now.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1))

    if ip not in rate_limits or rate_limits[ip]["reset"].date() < now.date():
        return jsonify({
            "verify_remaining": RATE_LIMIT_VERIFY,
            "find_remaining": RATE_LIMIT_FIND,
            "resets_at": tomorrow.isoformat(),
        })

    return jsonify({
        "verify_remaining": max(0, RATE_LIMIT_VERIFY - rate_limits[ip]["verify"]),
        "find_remaining": max(0, RATE_LIMIT_FIND - rate_limits[ip]["find"]),
        "resets_at": tomorrow.isoformat(),
    })


@app.route("/api/test-key", methods=["POST"])
def api_test_key():
    """Test if a BYOK API key is valid."""
    data = request.get_json(silent=True) or {}
    provider = data.get("provider", "")
    key = data.get("key", "")

    if not provider or not key:
        return jsonify({"valid": False, "error": "Provider and key required"}), 400

    try:
        if provider == "mailtesterninja":
            from verifiers.mailtesterninja import MailTesterNinjaVerifier
            v = MailTesterNinjaVerifier(api_key=key, timeout=10.0)
            result = v.check("test@gmail.com")
            v.close()
            return jsonify({"valid": result.result != VerifyResult.ERROR})

        elif provider == "millionverifier":
            from verifiers.millionverifier import MillionVerifierVerifier
            v = MillionVerifierVerifier(api_key=key, timeout=10.0)
            credits = v.check_credits()
            v.close()
            return jsonify({"valid": credits is not None, "credits": credits})

        elif provider == "bounceban":
            import httpx
            resp = httpx.get(
                "https://api.bounceban.com/v1/verify/single",
                params={"email": "test@gmail.com", "mode": "quick"},
                headers={"Authorization": key},
                timeout=10.0,
            )
            return jsonify({"valid": resp.status_code == 200})

        elif provider == "blitzapi":
            import httpx
            resp = httpx.get(
                "https://api.blitz-api.ai/v2/health",
                headers={"x-api-key": key},
                timeout=10.0,
            )
            return jsonify({"valid": resp.status_code == 200})

        else:
            return jsonify({"valid": False, "error": f"Unknown provider: {provider}"}), 400

    except Exception as e:
        return jsonify({"valid": False, "error": str(e)})


if __name__ == "__main__":
    print(f"  Pattern DB loaded: {pattern_db.domains_count} domains")
    app.run(host="0.0.0.0", port=5010, debug=True)
