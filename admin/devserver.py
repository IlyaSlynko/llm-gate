"""Local preview of the dashboard UI with demo data: python3 admin/devserver.py, then open
http://127.0.0.1:18766/dev-login. Uses the real app.py routing, cookies and CSRF checks; AWS and the OIDC provider are faked.
Never deployed (not part of the Lambda package)."""

import copy
import datetime as dt
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 18766
os.environ["BASE_URL"] = f"http://127.0.0.1:{PORT}"
os.environ.setdefault("OIDC_ISSUER", "https://sso.example.com/realms/main")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import app  # noqa: E402
from llmgate import OpsError  # noqa: E402


def iso(minutes_ago):
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=minutes_ago)).isoformat()


def issued(days):
    return {"exists": True, "rotation": True, "pending": False, "issued": True, "last_rotated": iso(days * 1440), "current": "v1"}


class DemoOps:
    def __init__(self):
        self.state = {
            "devs": [
                {"dev": "bob", "iam_user": "bob", "email": "bob@example.com", "peers": [], "rpm": 60, "concurrency": 4, "disabled": False,
                 "machines": [{"name": "bob-dev", "ipv4": "203.0.113.21"}], "token": issued(0),
                 "providers": {"openai": {"daily_usd": 10, "key": {"exists": True, "rotation": True, "pending": True, "issued": False}}},
                 "blocks": {}},
                {"dev": "alice", "iam_user": "alice", "email": "alice@example.com", "peers": ["100.64.0.12"], "rpm": 120, "concurrency": 8, "disabled": False,
                 "machines": [{"name": "alice-dev", "ipv4": "203.0.113.11"}], "token": issued(2),
                 "providers": {"openai": {"daily_usd": 20, "key": issued(3)}, "openrouter": {"daily_usd": 5, "key": issued(1)}},
                 "blocks": {"alice:openrouter": {"reason": "manual: <script>alert(1)</script> escaping test", "manual": True, "by": "alice@example.com", "until": iso(-120)}}},
                {"dev": "carol", "iam_user": "carol", "peers": [], "rpm": 60, "concurrency": 4, "disabled": True,
                 "machines": [{"name": "carol-dev", "ipv4": "203.0.113.31"}, {"name": "old-box", "ipv4": None}], "token": issued(6),
                 "providers": {}, "blocks": {}},
            ],
            "servers": {"alice-dev": {"ipv4": "203.0.113.11"}, "bob-dev": {"ipv4": "203.0.113.21"},
                        "carol-dev": {"ipv4": "203.0.113.31"}, "dave-dev": {"ipv4": "198.51.100.41"},
                        "dave-gpu": {"ipv4": "198.51.100.42"}},
            "devmachines_synced_at": iso(3), "openai_project_daily_usd": 50.0,
            "providers": {"openai": True, "openrouter": True}, "hcloud_configured": True,
        }
        self.calls = []
        self.orb = {"daily": 100.0}

    def openrouter_budget(self, interval=None, usd=None):
        time.sleep(0.3)
        if interval is not None:
            order = ["daily", "weekly", "monthly", "lifetime"]
            nxt = {**self.orb, interval: float(usd)}
            vals = [nxt[i] for i in order if i in nxt]
            if any(a >= b for a, b in zip(vals, vals[1:])):
                raise OpsError("OpenRouter: Budget limits must strictly decrease as the interval narrows")
            self.orb = nxt
        return {"workspace_id": "00000000-0000-4000-8000-000000000001", "budgets_usd": dict(self.orb)}

    def overview(self):
        st = copy.deepcopy(self.state)
        st["blocks"] = {k: v for d in st["devs"] for k, v in d["blocks"].items()}
        return st

    def usage(self):
        time.sleep(0.4)
        return {"spend_usd": {"alice": {"openai": 3.2117, "openrouter": 0.41}, "bob": {"openai": 0, "openrouter": None}}}

    def __getattr__(self, name):
        def call(**kw):
            self.calls.append((name, kw))
            print("ACTION", name, kw, flush=True)
            if kw.get("dev") == "boom":
                raise OpsError("no such developer boom")
            if name == "reissue_token":
                return {"dev": kw["dev"], "prev_valid_until": iso(-60 * float(kw.get("grace_hours") or 0))}
            if name == "sync":
                return {"servers": 5, "missing": [], "bound": []}
            if name == "reconcile":
                return {"deleted_orphans": {}}
            if name == "revoke_previous":
                return {"deleted": {"openai": ["svc_1"]}}
            if name == "unblock":
                for d in self.state["devs"]:
                    d["blocks"].pop(f"{kw['dev']}:{kw['provider']}" if kw.get("provider") else kw["dev"], None)
            if name == "block":
                for d in self.state["devs"]:
                    if d["dev"] == kw["dev"]:
                        d["blocks"][f"{kw['dev']}:{kw['provider']}" if kw.get("provider") else kw["dev"]] = {"reason": "manual: " + kw["reason"], "manual": True, "by": kw["by"]}
            return {"ok": True}
        return call


class DemoLogs:
    class exceptions:
        ResourceNotFoundException = KeyError

    def start_query(self, logGroupName, queryString, **kw):
        self.last = queryString
        return {"queryId": "q"}

    def get_query_results(self, queryId):
        res = self.filter_log_events("", self.last)["events"][::-1]
        fmt = lambda ms: dt.datetime.fromtimestamp(ms / 1000, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.000")
        return {"status": "Complete", "results": [[{"field": "@timestamp", "value": fmt(e["timestamp"])},
                                                   {"field": "@message", "value": e["message"]}] for e in res]}

    def filter_log_events(self, logGroupName, filterPattern, **kw):
        now = int(time.time() * 1000)
        if "health" in filterPattern:
            ev = [{"msg": "health", "devs": 3, "config_age_s": 21, "token_fallbacks": 0, "devs_without_token": 0, "dev_machines": 5, "inflight": 2}]
        elif "audit" in filterPattern:
            ev = [{"audit": True, "event": "login", "user": "alice@example.com"},
                  {"audit": True, "event": "action", "user": "alice@example.com", "action": "block", "args": {"dev": "alice", "provider": "openrouter", "reason": "test"}, "ok": True},
                  {"audit": True, "event": "action", "user": "alice@example.com", "action": "remove_dev", "args": {"dev": "boom"}, "ok": False, "error": "no such developer boom"},
                  {"audit": True, "event": "login_denied", "user": "dave@example.com"}]
        elif "WARN" in filterPattern or "level" in filterPattern:
            ev = [{"level": "WARN", "msg": "public connection refused", "peer": "203.0.113.7:51122"},
                  {"level": "ERROR", "msg": "token unavailable too long, rejecting developer", "dev": "carol", "err": "AccessDenied"}]
        else:
            ev = [{"level": "INFO", "msg": "req", "dev": "alice", "provider": "openai", "method": "POST", "path": "/openai/v1/chat/completions",
                   "model": "gpt-5.2", "status": 200, "bytes": 18234, "dur_ms": 2210, "deny": "", "peer": "203.0.113.11:40112"},
                  {"level": "INFO", "msg": "req", "dev": "bob", "provider": "openai", "method": "GET", "path": "/openai/v1/models",
                   "model": "", "status": 503, "bytes": 96, "dur_ms": 1, "deny": "gate_no_key", "peer": "203.0.113.21:5521"},
                  {"level": "INFO", "msg": "req", "dev": "", "provider": "openai", "method": "POST", "path": "/openai/v1/files",
                   "model": "<img src=x onerror=alert(1)>", "status": 404, "bytes": 120, "dur_ms": 0, "deny": "gate_route_denied", "peer": "203.0.113.11:40113"},
                  {"level": "INFO", "msg": "req", "dev": "alice", "provider": "openrouter", "method": "POST", "path": "/openrouter/api/v1/chat/completions",
                   "model": "openai/gpt-4o-mini", "status": 429, "bytes": 140, "dur_ms": 3, "deny": "gate_blocked", "peer": "100.64.0.12:61002"}]
        return {"events": [{"timestamp": now - (len(ev) - i) * 37000, "message": json.dumps(e)} for i, e in enumerate(ev)]}


app._cfg = {"client_id": "llm-gate-admin", "client_secret": "demo", "session_key": os.urandom(32)}
app._oidc = {"issuer": app.ISSUER, "authorization_endpoint": "/dev-login", "token_endpoint": "", "end_session_endpoint": None}
app._ops, app._logs = DemoOps(), DemoLogs()
app.audit = lambda **kw: print("AUDIT", kw, flush=True)


class H(BaseHTTPRequestHandler):
    def handle_one(self, method):
        path, _, query = self.path.partition("?")
        if path == "/dev-login":
            s = app.sign({"typ": "session", "sub": "u1", "user": "alice@example.com", "name": "Alice Example",
                          "csrf": "demo-csrf-" + os.urandom(4).hex(), "exp": int(time.time()) + 3600})
            self.send_response(302)
            self.send_header("Location", "/")
            self.send_header("Set-Cookie", app.set_cookie(app.SESSION_COOKIE, s, 3600))
            self.end_headers()
            return
        n = int(self.headers.get("Content-Length") or 0)
        ev = {"rawPath": path, "rawQueryString": query, "headers": dict(self.headers.items()),
              "cookies": [c.strip() for c in (self.headers.get("Cookie") or "").split(";") if c.strip()],
              "requestContext": {"http": {"method": method}}, "body": self.rfile.read(n).decode() if n else None}
        r = app.handler(ev)
        self.send_response(r["statusCode"])
        for k, v in r["headers"].items():
            if k == "Strict-Transport-Security":
                continue
            self.send_header(k, v)
        for c in r.get("cookies", []):
            self.send_header("Set-Cookie", c)
        self.end_headers()
        self.wfile.write(r["body"].encode())

    def do_GET(self):
        self.handle_one("GET")

    def do_POST(self):
        self.handle_one("POST")

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    print(f"http://127.0.0.1:{PORT}/dev-login", flush=True)
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
