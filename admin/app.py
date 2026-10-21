"""llm-gate admin dashboard: AWS Lambda behind an API Gateway HTTP API.

Login is OIDC authorization code + PKCE against any OpenID Connect provider (e.g. a Keycloak realm); only members of
ADMIN_GROUP (from the ID token's "groups" claim) get a session. The session is an HMAC-signed cookie. Every state change goes through ops (the same code as gatectl)
and is written to the function's log as an audit record. The dashboard never reads upstream keys or tokens."""

import base64
import datetime as dt
import hashlib
import hmac
import html
import json
import os
import secrets
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request

import boto3
from botocore.exceptions import ReadTimeoutError

from llmgate import DEV_RE, PROVIDERS, Ops, OpsError

ISSUER = os.environ["OIDC_ISSUER"].rstrip("/")
SECRET_ID = os.environ.get("OIDC_SECRET_ID", "llm-gate/admin-oidc")
ADMIN_GROUP = os.environ.get("ADMIN_GROUP", "llm-gate-admins")
BASE_URL = os.environ["BASE_URL"].rstrip("/")
REQUESTS_LOG_GROUP = os.environ.get("REQUESTS_LOG_GROUP", "/llm-gate/requests")
AUDIT_LOG_GROUP = os.environ.get("AWS_LAMBDA_LOG_GROUP_NAME", "/aws/lambda/llm-gate-admin")
SESSION_TTL = int(os.environ.get("SESSION_TTL_S", str(4 * 3600)))
SESSION_COOKIE = "__Host-lga_session"
LOGIN_COOKIE = "__Host-lga_login"
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/static/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/static/app.css": ("app.css", "text/css; charset=utf-8")}
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                               "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=31536000",
    "Cache-Control": "no-store",
}

# Allowed arguments per dashboard action; anything else is rejected before it reaches ops.
ACTIONS = {
    "add_dev": {"dev", "iam_user", "hcloud", "peers", "providers", "daily_usd", "rpm", "concurrency", "netbird_group",
                "email"},
    "grant": {"dev", "provider", "daily_usd"},
    "revoke_provider": {"dev", "provider"},
    "remove_dev": {"dev"},
    "set_dev": {"dev", "peers", "hcloud", "iam_user", "rpm", "concurrency", "provider", "daily_usd", "disabled",
                "netbird_group", "email"},
    "project_limit": {"usd"},
    "openrouter_budget": {"interval", "usd"},
    "block": {"dev", "provider", "reason", "hours"},
    "unblock": {"dev", "provider"},
    "reissue_token": {"dev", "grace_hours"},
    "rotate_key": {"dev", "provider"},
    "revoke_previous": {"dev", "provider"},
    "sync": set(),
    "reconcile": set(),
}

_cfg = None
_cfg_at = 0.0
_oidc = None
_ops = None
_logs = None


def cfg(refresh=False):
    """Client credentials and session key, cached per Lambda instance. refresh=True rereads them (at most every
    30 s): re-running the OIDC client setup rotates the session key while warm instances still hold the old one."""
    global _cfg, _cfg_at
    if _cfg is None or (refresh and time.time() - _cfg_at > 30):
        doc = json.loads(boto3.client("secretsmanager").get_secret_value(SecretId=SECRET_ID)["SecretString"])
        _cfg = {"client_id": doc["client_id"], "client_secret": doc["client_secret"],
                "session_key": bytes.fromhex(doc["session_key"])}
        _cfg_at = time.time()
    return _cfg


def oidc():
    global _oidc
    if _oidc is None:
        with urllib.request.urlopen(f"{ISSUER}/.well-known/openid-configuration", timeout=10) as r:
            _oidc = json.load(r)
        if _oidc.get("issuer") != ISSUER:
            raise RuntimeError("OIDC discovery issuer mismatch")
    return _oidc


def ops():
    global _ops
    if _ops is None:
        _ops = Ops(boto3.Session(), rotator_timeout=25)
    return _ops


def logs():
    global _logs
    if _logs is None:
        _logs = boto3.client("logs")
    return _logs


def audit(**kw):
    print(json.dumps({"audit": True, "ts": int(time.time()), **kw}, default=str, ensure_ascii=False))


# ---- signed cookies ----

def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def mac_of(body, key):
    return b64u(hmac.new(key, body.encode(), hashlib.sha256).digest())


def sign(obj):
    body = b64u(json.dumps(obj, separators=(",", ":")).encode())
    return f"{body}.{mac_of(body, cfg()['session_key'])}"


def unsign(value, typ):
    try:
        body, mac = value.split(".")
        if not hmac.compare_digest(mac, mac_of(body, cfg()["session_key"])):
            if not hmac.compare_digest(mac, mac_of(body, cfg(refresh=True)["session_key"])):
                return None
        obj = json.loads(unb64u(body))
    except (ValueError, TypeError):
        return None
    if obj.get("typ") != typ or obj.get("exp", 0) < time.time():
        return None
    return obj


def set_cookie(name, value, max_age):
    return f"{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age}"


# ---- HTTP plumbing ----

class Req:
    def __init__(self, event):
        http = event.get("requestContext", {}).get("http", {})
        self.method = http.get("method", "GET")
        self.path = event.get("rawPath", "/")
        self.query = {k: v[0] for k, v in urllib.parse.parse_qs(event.get("rawQueryString", "")).items()}
        self.headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
        self.cookies = {}
        for c in event.get("cookies") or []:
            k, _, v = c.partition("=")
            self.cookies[k.strip()] = v.strip()
        body = event.get("body") or ""
        self.body = base64.b64decode(body).decode() if event.get("isBase64Encoded") else body
        self.session = None


def resp(status, body="", ctype="application/json", headers=None, cookies=None):
    h = {**SECURITY_HEADERS, "Content-Type": ctype, **(headers or {})}
    if not isinstance(body, str):
        body = json.dumps(body, default=str, ensure_ascii=False)
    return {"statusCode": status, "headers": h, "cookies": cookies or [], "body": body}


def redirect(url, cookies=None):
    return resp(302, "", "text/plain", {"Location": url}, cookies)


def page(status, title, text, link=None):
    a = f'<p><a href="{html.escape(link[0])}">{html.escape(link[1])}</a></p>' if link else ""
    body = (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{html.escape(title)}</title>'
            f'<link rel="stylesheet" href="/static/app.css"></head><body class="plain"><main class="note">'
            f'<h1>{html.escape(title)}</h1><p>{html.escape(text)}</p>{a}</main></body></html>')
    return resp(status, body, "text/html; charset=utf-8")


def http_post_form(url, data, auth):
    req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode(), method="POST", headers={
        "Content-Type": "application/x-www-form-urlencoded",
        "Authorization": "Basic " + base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        raise PermissionError(f"token endpoint HTTP {e.code}") from None


# ---- auth ----

def safe_next(n):
    """Only same-site paths. Browsers strip tabs/newlines from URLs, so "/\t/evil" would become "//evil": reject every
    control character and space, then check the parsed result too."""
    if not isinstance(n, str) or len(n) > 512 or any(ord(c) < 0x21 or ord(c) == 0x7f or c == "\\" for c in n):
        return "/"
    if not n.startswith("/") or n.startswith("//"):
        return "/"
    p = urllib.parse.urlsplit(n)
    return n if not p.scheme and not p.netloc else "/"


def login(req):
    verifier = b64u(secrets.token_bytes(32))
    state, nonce = b64u(secrets.token_bytes(16)), b64u(secrets.token_bytes(16))
    c = cfg()
    lc = sign({"typ": "login", "state": state, "nonce": nonce, "v": verifier,
               "next": safe_next(req.query.get("next")), "exp": int(time.time()) + 600})
    q = urllib.parse.urlencode({
        "response_type": "code", "client_id": c["client_id"], "redirect_uri": f"{BASE_URL}/auth/callback",
        "scope": "openid profile email", "state": state, "nonce": nonce,
        "code_challenge": b64u(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256"})
    return redirect(f"{oidc()['authorization_endpoint']}?{q}", [set_cookie(LOGIN_COOKIE, lc, 600)])


def id_claims(id_token):
    # The ID token comes straight from the token endpoint over verified TLS with client authentication, so the
    # TLS server check stands in for the signature check (OpenID Connect Core 1.0, 3.1.3.7 step 6).
    try:
        return json.loads(unb64u(id_token.split(".")[1]))
    except (IndexError, ValueError):
        raise PermissionError("malformed id_token") from None


def callback(req):
    clear = set_cookie(LOGIN_COOKIE, "", 0)
    if "error" in req.query:
        return page(401, "Sign-in failed", f"The identity provider returned an error: {req.query.get('error')}", ("/auth/login", "Sign in again"))
    lc = unsign(req.cookies.get(LOGIN_COOKIE, ""), "login")
    if not lc or not hmac.compare_digest(req.query.get("state", ""), lc["state"]):
        return page(400, "Sign-in failed", "The sign-in session expired or did not match. Start again.", ("/auth/login", "Sign in"))
    c = cfg()
    try:
        tok = http_post_form(oidc()["token_endpoint"], {
            "grant_type": "authorization_code", "code": req.query.get("code", ""),
            "redirect_uri": f"{BASE_URL}/auth/callback", "code_verifier": lc["v"]}, (c["client_id"], c["client_secret"]))
        claims = id_claims(tok.get("id_token", ""))
        aud = claims.get("aud")
        auds = aud if isinstance(aud, list) else [aud]
        if (claims.get("iss") != oidc()["issuer"] or c["client_id"] not in auds
                or claims.get("azp", c["client_id"]) != c["client_id"]
                or claims.get("exp", 0) < time.time() or not hmac.compare_digest(str(claims.get("nonce", "")), lc["nonce"])):
            raise PermissionError("id_token claims rejected")
    except PermissionError as e:
        audit(event="login_failed", reason=str(e))
        return resp(401, page(401, "Sign-in failed", "Could not verify the identity provider's response.", ("/auth/login", "Sign in again"))["body"],
                    "text/html; charset=utf-8", cookies=[clear])
    user = claims.get("preferred_username") or claims.get("email") or claims.get("sub")
    groups = {g.strip("/") for g in claims.get("groups") or []}
    if ADMIN_GROUP not in groups:
        audit(event="login_denied", user=user)
        r = page(403, "Access denied", f"Account {user} is not a member of group {ADMIN_GROUP}.", ("/auth/logout", "Sign out"))
        r["cookies"] = [clear]
        return r
    session = sign({"typ": "session", "sub": claims.get("sub"), "user": user, "name": claims.get("name") or user,
                    "csrf": secrets.token_hex(16), "exp": int(time.time()) + SESSION_TTL})
    audit(event="login", user=user)
    return redirect(lc.get("next") or "/", [clear, set_cookie(SESSION_COOKIE, session, SESSION_TTL)])


def logout(req):
    s = unsign(req.cookies.get(SESSION_COOKIE, ""), "session")
    if s:
        audit(event="logout", user=s["user"])
    cookies = [set_cookie(SESSION_COOKIE, "", 0)]
    end = oidc().get("end_session_endpoint")
    if not end:
        return redirect("/auth/bye", cookies)
    q = urllib.parse.urlencode({"client_id": cfg()["client_id"], "post_logout_redirect_uri": f"{BASE_URL}/auth/bye"})
    return redirect(f"{end}?{q}", cookies)


# ---- API ----

def insights(group, where, minutes, limit):
    """Newest-first log events via CloudWatch Logs Insights (FilterLogEvents pages oldest-first)."""
    now = int(time.time())
    query = f"fields @timestamp, @message | filter {where} | sort @timestamp desc | limit {int(limit)}"
    try:
        qid = logs().start_query(logGroupName=group, startTime=now - minutes * 60, endTime=now + 60,
                                 queryString=query, limit=int(limit))["queryId"]
    except logs().exceptions.ResourceNotFoundException:
        return []
    deadline = time.time() + 20
    while True:
        r = logs().get_query_results(queryId=qid)
        if r["status"] == "Complete":
            break
        if r["status"] in ("Failed", "Cancelled", "Timeout", "Unknown") or time.time() > deadline:
            try:
                logs().stop_query(queryId=qid)
            except Exception:
                pass
            raise OpsError(f"log query did not complete ({r['status']})")
        time.sleep(0.4)
    out = []
    for row in r.get("results", []):
        f = {c["field"]: c.get("value") for c in row}
        try:
            doc = json.loads(f.get("@message") or "")
            ts = dt.datetime.strptime(f["@timestamp"], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=dt.timezone.utc)
        except (ValueError, KeyError, TypeError):
            continue
        if isinstance(doc, dict):
            doc["_ts"] = int(ts.timestamp() * 1000)
            out.append(doc)
    return out


def int_arg(req, name, default, lo, hi):
    try:
        v = int(req.query.get(name, default))
    except ValueError:
        raise OpsError(f"{name} must be an integer") from None
    return max(lo, min(hi, v))


def api_requests(req):
    minutes = int_arg(req, "minutes", 60, 1, 24 * 60)
    dev = req.query.get("dev") or ""
    if dev and not DEV_RE.match(dev):
        raise OpsError("bad dev")
    where = 'msg = "req"' + (f' and dev = "{dev}"' if dev else "")
    if req.query.get("denied") == "1":
        where += ' and deny != ""'
    return {"events": insights(REQUESTS_LOG_GROUP, where, minutes, 300)}


def api_events(req):
    minutes = int_arg(req, "minutes", 60, 1, 24 * 60)
    return {"events": insights(REQUESTS_LOG_GROUP, 'level = "WARN" or level = "ERROR"', minutes, 200)}


def api_health(req):
    ev = insights(REQUESTS_LOG_GROUP, 'msg = "health"', 15, 1)
    return {"health": ev[0] if ev else None}


def api_audit(req):
    days = int_arg(req, "days", 14, 1, 90)
    return {"events": insights(AUDIT_LOG_GROUP, "ispresent(audit)", days * 24 * 60, 200)}


def api_action(req):
    origin = req.headers.get("origin")
    if origin != BASE_URL or req.headers.get("sec-fetch-site", "same-origin") != "same-origin":
        return resp(403, {"ok": False, "error": "cross-origin request refused"})
    if not hmac.compare_digest(req.headers.get("x-csrf-token", ""), req.session["csrf"]):
        return resp(403, {"ok": False, "error": "bad CSRF token; reload the page"})
    try:
        body = json.loads(req.body or "{}")
    except ValueError:
        return resp(400, {"ok": False, "error": "body must be JSON"})
    action, args = body.get("action"), body.get("args") or {}
    if action not in ACTIONS or not isinstance(args, dict) or set(args) - ACTIONS[action]:
        return resp(400, {"ok": False, "error": f"unknown action or argument: {action}"})
    user = req.session["user"]
    kw = dict(args)
    if action == "block":
        kw["by"] = user
    # Written before the action runs, so a change is attributable even if this invocation dies midway.
    audit(event="action_started", user=user, action=action, args=args)
    try:
        result = getattr(ops(), action)(**kw)
    except (OpsError, TypeError) as e:
        audit(event="action", user=user, action=action, args=args, ok=False, error=str(e))
        return resp(400, {"ok": False, "error": str(e)})
    except ReadTimeoutError:
        msg = "the rotator did not answer within 25 s; the action may still complete — check the journal and reload"
        audit(event="action", user=user, action=action, args=args, ok=False, error="rotator timeout, outcome unknown")
        return resp(504, {"ok": False, "error": msg})
    except Exception as e:
        audit(event="action", user=user, action=action, args=args, ok=False, error=f"{type(e).__name__}: {e}"[:300])
        raise
    audit(event="action", user=user, action=action, args=args, ok=True)
    return resp(200, {"ok": True, "result": result})


GET_API = {
    "/api/state": lambda req: {"me": {"user": req.session["user"], "name": req.session["name"]},
                               "csrf": req.session["csrf"], **ops().overview(), "provider_names": list(PROVIDERS)},
    "/api/usage": lambda req: ops().usage(),
    "/api/openrouter-budget": lambda req: ops().openrouter_budget(),
    "/api/requests": api_requests,
    "/api/events": api_events,
    "/api/health": api_health,
    "/api/audit": api_audit,
}


def static(path):
    name, ctype = STATIC[path]
    with open(os.path.join(STATIC_DIR, name), encoding="utf-8") as f:
        return resp(200, f.read(), ctype)


def route(req):
    if req.method == "GET" and req.path in ("/static/app.js", "/static/app.css"):
        return static(req.path)
    if req.method == "GET" and req.path == "/auth/login":
        return login(req)
    if req.method == "GET" and req.path == "/auth/callback":
        return callback(req)
    if req.method == "GET" and req.path == "/auth/logout":
        return logout(req)
    if req.method == "GET" and req.path == "/auth/bye":
        return page(200, "Signed out", "Your llm-gate session has ended.", ("/auth/login", "Sign in again"))
    req.session = unsign(req.cookies.get(SESSION_COOKIE, ""), "session")
    if req.path.startswith("/api/"):
        if not req.session:
            return resp(401, {"error": "login required"})
        if req.method == "GET" and req.path in GET_API:
            try:
                return resp(200, GET_API[req.path](req))
            except OpsError as e:
                return resp(400, {"error": str(e)})
        if req.method == "POST" and req.path == "/api/action":
            return api_action(req)
        return resp(404, {"error": "not found"})
    if req.method == "GET" and req.path == "/":
        if not req.session:
            return redirect("/auth/login?next=/")
        return static("/")
    return page(404, "Not found", "There is no such page.", ("/", "Home"))


def handler(event, context=None):
    req = Req(event)
    try:
        return route(req)
    except Exception:
        print(json.dumps({"error": "unhandled", "path": req.path, "trace": traceback.format_exc()[-2000:]}))
        return resp(500, {"error": "internal error"}) if req.path.startswith("/api/") else \
            page(500, "Error", "Internal error; details are in the Lambda log.")
