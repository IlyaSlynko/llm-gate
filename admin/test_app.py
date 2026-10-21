import base64
import hashlib
import json
import os
import sys
import time
import unittest
import urllib.parse
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
os.environ.setdefault("BASE_URL", "https://admin.gate.example.com")
os.environ.setdefault("OIDC_ISSUER", "https://sso.example.com/realms/main")
import app  # noqa: E402
from llmgate import OpsError  # noqa: E402

BASE = os.environ["BASE_URL"]
ISS = os.environ["OIDC_ISSUER"]


class FakeOps:
    def __init__(self):
        self.calls = []

    def overview(self):
        return {"devs": [], "blocks": {}, "servers": {}, "providers": {"openai": False, "openrouter": False}}

    def __getattr__(self, name):
        def call(**kw):
            self.calls.append((name, kw))
            if kw.get("dev") == "boom":
                raise OpsError("no such developer boom")
            return {"done": name}
        return call


class FakeLogs:
    class exceptions:
        ResourceNotFoundException = KeyError

    def __init__(self):
        self.queries, self.polls = [], 0
        self.statuses = ["Running", "Complete"]

    def start_query(self, **kw):
        self.queries.append(kw)
        return {"queryId": "q1"}

    def get_query_results(self, queryId):
        st = self.statuses[min(self.polls, len(self.statuses) - 1)]
        self.polls += 1
        rows = [[{"field": "@timestamp", "value": "2026-10-19 14:00:03.000"}, {"field": "@message", "value": json.dumps({"msg": "req", "dev": "alice", "status": 200})}],
                [{"field": "@timestamp", "value": "2026-10-19 14:00:02.000"}, {"field": "@message", "value": "not json"}],
                [{"field": "@timestamp", "value": "2026-10-19 14:00:01.000"}, {"field": "@message", "value": json.dumps({"msg": "req", "dev": "alice"})}]]
        return {"status": st, "results": rows if st == "Complete" else []}

    def stop_query(self, queryId):
        self.stopped = queryId


def b64(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


def id_token(**claims):
    base = {"iss": ISS, "aud": "llm-gate-admin", "azp": "llm-gate-admin", "exp": time.time() + 300,
            "preferred_username": "alice@example.com", "name": "Alice", "sub": "u1",
            "groups": ["/llm-gate-admins", "developers"]}
    base.update(claims)
    return f"{b64({'alg': 'RS256'})}.{b64(base)}.sig"


def event(method, path, query="", cookies=(), headers=None, body=None):
    return {"rawPath": path, "rawQueryString": query, "cookies": list(cookies), "headers": headers or {},
            "requestContext": {"http": {"method": method}}, "body": body, "isBase64Encoded": False}


def cookie_value(resp, name):
    for c in resp.get("cookies", []):
        k, _, rest = c.partition("=")
        if k == name:
            return rest.split(";")[0]
    return None


class Base(unittest.TestCase):
    def setUp(self):
        app._cfg = {"client_id": "llm-gate-admin", "client_secret": "s3cr3t", "session_key": os.urandom(32)}
        app._cfg_at = time.time()  # fresh: forged cookies must not trigger a Secrets Manager reread in tests
        app._oidc = {"issuer": ISS, "authorization_endpoint": ISS + "/protocol/openid-connect/auth",
                     "token_endpoint": ISS + "/protocol/openid-connect/token",
                     "end_session_endpoint": ISS + "/protocol/openid-connect/logout"}
        app._ops, app._logs = FakeOps(), FakeLogs()
        self.audit = []
        for name, fake in (("audit", lambda **kw: self.audit.append(kw)), ("time", mock.Mock(wraps=time))):
            p = mock.patch.object(app, name, fake)
            p.start()
            self.addCleanup(p.stop)
        app.time.sleep = lambda s: None

    def login(self, claims=None, tamper_state=False):
        r = app.handler(event("GET", "/auth/login", "next=/x"))
        self.assertEqual(r["statusCode"], 302)
        loc = urllib.parse.urlparse(r["headers"]["Location"])
        q = dict(urllib.parse.parse_qsl(loc.query))
        lc = cookie_value(r, app.LOGIN_COOKIE)
        seen = {}

        def token_endpoint(url, data, auth):
            seen.update(data=data, auth=auth)
            return {"id_token": id_token(**{"nonce": q["nonce"], **(claims or {})})}
        with mock.patch.object(app, "http_post_form", token_endpoint):
            state = "x" + q["state"] if tamper_state else q["state"]
            cb = app.handler(event("GET", "/auth/callback", f"code=c1&state={state}",
                                   cookies=[f"{app.LOGIN_COOKIE}={lc}"]))
        return r, q, seen, cb

    def session(self):
        _, _, _, cb = self.login()
        return cookie_value(cb, app.SESSION_COOKIE)


class AuthTest(Base):
    def test_login_uses_pkce_and_safe_cookies(self):
        r, q, seen, cb = self.login()
        self.assertEqual((q["code_challenge_method"], q["response_type"], q["client_id"]), ("S256", "code", "llm-gate-admin"))
        self.assertEqual(q["redirect_uri"], BASE + "/auth/callback")
        lc_header = next(c for c in r["cookies"] if c.startswith(app.LOGIN_COOKIE))
        for attr in ("Secure", "HttpOnly", "SameSite=Lax", "Path=/"):
            self.assertIn(attr, lc_header)
        verifier = seen["data"]["code_verifier"]
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        self.assertEqual(challenge, q["code_challenge"])
        self.assertEqual(seen["auth"], ("llm-gate-admin", "s3cr3t"))
        self.assertEqual(cb["statusCode"], 302)
        self.assertEqual(cb["headers"]["Location"], "/x")
        self.assertTrue(cookie_value(cb, app.SESSION_COOKIE))
        self.assertEqual(self.audit[-1]["event"], "login")

    def test_rejected_logins(self):
        cases = {
            "group": ({"groups": ["/developers"]}, 403),
            "aud": ({"aud": "other-client"}, 401),
            "azp": ({"azp": "other-client"}, 401),
            "iss": ({"iss": "https://evil/realms/internal"}, 401),
            "exp": ({"exp": time.time() - 5}, 401),
            "nonce": ({"nonce": "forged"}, 401),
        }
        for name, (claims, status) in cases.items():
            with self.subTest(name):
                _, _, _, cb = self.login(claims)
                self.assertEqual(cb["statusCode"], status)
                self.assertFalse(cookie_value(cb, app.SESSION_COOKIE))
        _, _, _, cb = self.login(tamper_state=True)
        self.assertEqual(cb["statusCode"], 400)
        cb = app.handler(event("GET", "/auth/callback", "code=c&state=s"))
        self.assertEqual(cb["statusCode"], 400)

    def test_open_redirect_blocked(self):
        for nxt in ("//evil.com", "https://evil.com", "/\\evil.com", "/\t/evil.com", "/\n/evil.com", "/\r//evil.com",
                    "/ /evil.com", "/\x7f/evil.com", "/" + "a" * 600):
            r = app.handler(event("GET", "/auth/login", "next=" + urllib.parse.quote(nxt)))
            lc = app.unsign(cookie_value(r, app.LOGIN_COOKIE), "login")
            self.assertEqual(lc["next"], "/", repr(nxt))
        r = app.handler(event("GET", "/auth/login", "next=" + urllib.parse.quote("/#audit")))
        self.assertEqual(app.unsign(cookie_value(r, app.LOGIN_COOKIE), "login")["next"], "/#audit")

    def test_cookie_signing(self):
        s = self.session()
        self.assertTrue(app.unsign(s, "session"))
        body, mac = s.split(".")
        forged = b64({**json.loads(app.unb64u(body)), "user": "mallory"}) + "." + mac
        self.assertIsNone(app.unsign(forged, "session"))
        self.assertIsNone(app.unsign(s, "login"), "a session cookie must not pass as a login cookie")
        old = app.sign({"typ": "session", "exp": time.time() - 1})
        self.assertIsNone(app.unsign(old, "session"))
        self.assertIsNone(app.unsign("garbage", "session"))

    def test_rotated_session_key_is_picked_up(self):
        old = self.session()
        new_key = os.urandom(32)

        class SM:
            def get_secret_value(self, SecretId):
                return {"SecretString": json.dumps({"client_id": "llm-gate-admin", "client_secret": "s3cr3t",
                                                    "session_key": new_key.hex()})}
        app._cfg_at = 0
        with mock.patch.object(app.boto3, "client", lambda name: SM()):
            fresh = app.sign  # signed by an instance that already has the new key
            app._cfg = {**app._cfg, "session_key": new_key}
            cookie = fresh({"typ": "session", "user": "u", "csrf": "c", "exp": time.time() + 60})
            app._cfg = {**app._cfg, "session_key": b"stale-key-cached-in-a-warm-instance"}
            app._cfg_at = 0
            self.assertTrue(app.unsign(cookie, "session"), "warm instance must reload the rotated key")
            self.assertIsNone(app.unsign(old, "session"), "cookies signed with the old key stop working")

    def test_pages_need_session(self):
        r = app.handler(event("GET", "/"))
        self.assertEqual((r["statusCode"], r["headers"]["Location"]), (302, "/auth/login?next=/"))
        self.assertEqual(app.handler(event("GET", "/api/state"))["statusCode"], 401)
        s = self.session()
        r = app.handler(event("GET", "/", cookies=[f"{app.SESSION_COOKIE}={s}"]))
        self.assertEqual(r["statusCode"], 200)
        self.assertIn("llm-gate", r["body"])
        for h in ("Content-Security-Policy", "X-Frame-Options", "Strict-Transport-Security"):
            self.assertIn(h, r["headers"])

    def test_logout_clears_session(self):
        s = self.session()
        r = app.handler(event("GET", "/auth/logout", cookies=[f"{app.SESSION_COOKIE}={s}"]))
        self.assertEqual(r["statusCode"], 302)
        self.assertIn("client_id=llm-gate-admin", r["headers"]["Location"])
        self.assertIn("Max-Age=0", next(c for c in r["cookies"] if c.startswith(app.SESSION_COOKIE)))


class ApiTest(Base):
    def setUp(self):
        super().setUp()
        self.s = self.session()
        self.csrf = app.unsign(self.s, "session")["csrf"]

    def post(self, body, origin=BASE, csrf=None, site="same-origin"):
        h = {"Origin": origin, "X-CSRF-Token": self.csrf if csrf is None else csrf, "Sec-Fetch-Site": site}
        return app.handler(event("POST", "/api/action", cookies=[f"{app.SESSION_COOKIE}={self.s}"], headers=h,
                                 body=json.dumps(body)))

    def test_state_includes_csrf_and_user(self):
        r = app.handler(event("GET", "/api/state", cookies=[f"{app.SESSION_COOKIE}={self.s}"]))
        body = json.loads(r["body"])
        self.assertEqual(body["csrf"], self.csrf)
        self.assertEqual(body["me"]["user"], "alice@example.com")
        self.assertEqual(body["provider_names"], ["openai", "openrouter"])
        self.assertEqual(body["providers"], {"openai": False, "openrouter": False})

    def test_action_dispatch_and_audit(self):
        r = self.post({"action": "block", "args": {"dev": "alice", "reason": "test"}})
        self.assertEqual(r["statusCode"], 200)
        self.assertEqual(app._ops.calls[-1], ("block", {"dev": "alice", "reason": "test", "by": "alice@example.com"}))
        self.assertEqual([(a["event"], a.get("ok")) for a in self.audit[-2:]], [("action_started", None), ("action", True)])
        self.assertEqual(self.audit[-1]["action"], "block")

    def test_openrouter_budget_read_and_set(self):
        r = app.handler(event("GET", "/api/openrouter-budget", cookies=[f"{app.SESSION_COOKIE}={self.s}"]))
        self.assertEqual(r["statusCode"], 200)
        self.assertEqual(app._ops.calls[-1], ("openrouter_budget", {}))
        r = self.post({"action": "openrouter_budget", "args": {"interval": "monthly", "usd": 1500}})
        self.assertEqual(r["statusCode"], 200)
        self.assertEqual(app._ops.calls[-1], ("openrouter_budget", {"interval": "monthly", "usd": 1500}))
        r = self.post({"action": "openrouter_budget", "args": {"interval": "daily", "usd": 5, "workspace_id": "x"}})
        self.assertEqual(r["statusCode"], 400)

    def test_action_errors_are_reported_and_audited(self):
        r = self.post({"action": "remove_dev", "args": {"dev": "boom"}})
        self.assertEqual(r["statusCode"], 400)
        self.assertIn("no such developer", json.loads(r["body"])["error"])
        self.assertFalse(self.audit[-1]["ok"])

    def test_unexpected_failures_are_audited(self):
        from botocore.exceptions import ReadTimeoutError

        class Boom(FakeOps):
            def sync(self):
                raise ReadTimeoutError(endpoint_url="https://lambda")

            def reconcile(self):
                raise RuntimeError("socket closed")
        app._ops = Boom()
        r = self.post({"action": "sync"})
        self.assertEqual(r["statusCode"], 504)
        self.assertIn("may still complete", json.loads(r["body"])["error"])
        self.assertEqual(self.audit[-1]["error"], "rotator timeout, outcome unknown")
        r = self.post({"action": "reconcile"})
        self.assertEqual(r["statusCode"], 500)
        self.assertEqual([a["event"] for a in self.audit[-2:]], ["action_started", "action"])
        self.assertIn("RuntimeError", self.audit[-1]["error"])

    def test_csrf_origin_and_whitelist(self):
        n = len(app._ops.calls)
        self.assertEqual(self.post({"action": "sync"}, csrf="wrong")["statusCode"], 403)
        self.assertEqual(self.post({"action": "sync"}, csrf="")["statusCode"], 403)
        self.assertEqual(self.post({"action": "sync"}, origin="https://evil.example")["statusCode"], 403)
        self.assertEqual(self.post({"action": "sync"}, site="cross-site")["statusCode"], 403)
        self.assertEqual(self.post({"action": "__init__"})["statusCode"], 400)
        self.assertEqual(self.post({"action": "overview"})["statusCode"], 400)
        self.assertEqual(self.post({"action": "block", "args": {"dev": "alice", "reason": "x", "by": "someone"}})["statusCode"], 400)
        self.assertEqual(self.post({"action": "sync", "args": ["x"]})["statusCode"], 400)
        self.assertEqual(len(app._ops.calls), n, "rejected requests must not reach ops")
        self.assertEqual(self.post({"action": "sync"})["statusCode"], 200)

    def test_requests_filter_is_built_from_validated_input(self):
        r = app.handler(event("GET", "/api/requests", "dev=alice&minutes=99999&denied=1", cookies=[f"{app.SESSION_COOKIE}={self.s}"]))
        self.assertEqual(r["statusCode"], 200)
        q = app._logs.queries[-1]
        self.assertEqual(q["queryString"], 'fields @timestamp, @message | filter msg = "req" and dev = "alice" and deny != "" '
                                           '| sort @timestamp desc | limit 300')
        self.assertEqual(q["logGroupName"], "/llm-gate/requests")
        self.assertGreater(q["startTime"], time.time() - 24 * 3600 - 60, "window is capped at 24h")
        events = json.loads(r["body"])["events"]
        self.assertEqual([e["_ts"] % 10000 for e in events], [3000, 1000], "newest first, non-JSON lines skipped")
        app._logs.statuses = ["Running", "Failed"]
        app._logs.polls = 0
        r = app.handler(event("GET", "/api/requests", "", cookies=[f"{app.SESSION_COOKIE}={self.s}"]))
        self.assertEqual(r["statusCode"], 400)
        bad = app.handler(event("GET", "/api/requests", 'dev=x" || $.a = "', cookies=[f"{app.SESSION_COOKIE}={self.s}"]))
        self.assertEqual(bad["statusCode"], 400)

    def test_static_and_unknown_paths(self):
        self.assertEqual(app.handler(event("GET", "/static/app.js"))["statusCode"], 200)
        for p in ("/static/../app.py", "/static/app.py", "/../ops/llmgate.py", "/api/nope"):
            r = app.handler(event("GET", p, cookies=[f"{app.SESSION_COOKIE}={self.s}"]))
            self.assertEqual(r["statusCode"], 404, p)


if __name__ == "__main__":
    unittest.main()
