import io
import json
import os
import sys
import unittest
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import llmgate as L  # noqa: E402


class NotFound(Exception):
    pass


class FakeSM:
    """Versions with AWSCURRENT/AWSPREVIOUS like Secrets Manager. `before_put` lets a test slip in another writer."""
    class exceptions:
        ResourceNotFoundException = NotFound

    def __init__(self):
        self.s = {}
        self.before_put = None

    def set(self, name, doc):
        self.s[name] = {"versions": {}, "current": None, "previous": None}
        self._put(name, json.dumps(doc))

    def _put(self, name, value):
        s = self.s.setdefault(name, {"versions": {}, "current": None, "previous": None})
        vid = str(uuid.uuid4())
        s["versions"][vid] = value
        s["previous"], s["current"] = s["current"], vid
        return vid

    def get_secret_value(self, SecretId, VersionId=None):
        if SecretId not in self.s:
            raise NotFound(SecretId)
        s = self.s[SecretId]
        vid = VersionId or s["current"]
        return {"SecretString": s["versions"][vid], "VersionId": vid}

    def describe_secret(self, SecretId):
        s = self.s[SecretId]
        stages = {s["current"]: ["AWSCURRENT"]}
        if s["previous"]:
            stages[s["previous"]] = ["AWSPREVIOUS"]
        return {"VersionIdsToStages": stages}

    def put_secret_value(self, SecretId, SecretString):
        if self.before_put:
            hook, self.before_put = self.before_put, None
            hook()
        return {"VersionId": self._put(SecretId, SecretString)}

    def rotate_secret(self, SecretId):
        self.rotated = SecretId


class FakeLambda:
    def __init__(self):
        self.calls = []

    def invoke(self, FunctionName, Payload):
        p = json.loads(Payload)
        self.calls.append(p)
        if p.get("dev") == "fail":
            return {"FunctionError": "Unhandled", "Payload": io.BytesIO(b'{"errorMessage": "bad iam_user"}')}
        out = {"revoke": {"deleted": {}}, "deprovision": {"deleted_secrets": []}}.get(p["action"], {"ok": True})
        return {"Payload": io.BytesIO(json.dumps(out).encode())}


class Session:
    def __init__(self, sm, lam):
        self.m = {"secretsmanager": sm, "lambda": lam}

    def client(self, name, config=None):
        return self.m[name]


class OpsTest(unittest.TestCase):
    def setUp(self):
        self.sm, self.lam = FakeSM(), FakeLambda()
        self.sm.set("llm-gate/clients", {"devs": {"alice": {"iam_user": "alice.jones", "peers": [], "hcloud": ["alice-dev"],
                                                          "providers": {"openai": {"daily_usd": 10}}}}})
        self.sm.set("llm-gate/blocks", {"blocked": {}})
        self.o = L.Ops(Session(self.sm, self.lam))

    def clients(self):
        return json.loads(self.sm.get_secret_value("llm-gate/clients")["SecretString"])

    def blocks(self):
        return json.loads(self.sm.get_secret_value("llm-gate/blocks")["SecretString"])["blocked"]

    def test_openrouter_budget_validates_then_invokes(self):
        for bad in ({"interval": "daily"}, {"usd": 5}, {"interval": "hourly", "usd": 5}, {"interval": "daily", "usd": 0},
                    {"interval": "daily", "usd": float("inf")}, {"interval": "daily", "usd": True}):
            with self.assertRaises(L.OpsError, msg=bad):
                self.o.openrouter_budget(**bad)
        self.assertEqual(self.lam.calls, [])
        self.o.openrouter_budget()
        self.o.openrouter_budget("monthly", "1500")
        self.assertEqual(self.lam.calls, [{"action": "openrouter_budget"},
                                          {"action": "openrouter_budget", "interval": "monthly", "usd": 1500.0}])

    def test_openrouter_budget_error_fails_a_set_but_not_a_read(self):
        out = {"configured": True, "error": "OpenRouter: Budget limits must strictly decrease"}
        self.lam.invoke = lambda FunctionName, Payload: {"Payload": io.BytesIO(json.dumps(out).encode())}
        self.assertEqual(self.o.openrouter_budget(), out)
        with self.assertRaises(L.OpsError, msg="strictly decrease"):
            self.o.openrouter_budget("weekly", 50)

    def test_add_dev_validates_then_provisions(self):
        for bad in ({"dev": "Erin"}, {"iam_user": "a b"}, {"hcloud": None, "peers": None}, {"peers": "1.2.3"},
                    {"providers": ["anthropic"]}, {"rpm": 0}, {"hcloud": ["bad name"]}):
            kw = {"dev": "erin", "iam_user": "ErinSmith", "hcloud": ["erin-dev"], **bad}
            with self.assertRaises(L.OpsError, msg=bad):
                self.o.add_dev(**kw)
        self.assertEqual(self.lam.calls, [], "invalid input must not reach the rotator")
        r = self.o.add_dev("erin", "ErinSmith", hcloud=["erin-dev"], providers=["openai"], daily_usd=5)
        self.assertEqual(self.clients()["devs"]["erin"]["providers"], {"openai": {"daily_usd": 5.0}})
        self.assertEqual([c["action"] for c in self.lam.calls], ["provision", "sync_devmachines"])
        self.assertEqual(self.lam.calls[0], {"action": "provision", "dev": "erin", "iam_user": "ErinSmith", "providers": ["openai"]})
        self.assertEqual(r["dev"], "erin")
        with self.assertRaises(L.OpsError):
            self.o.add_dev("erin", "ErinSmith", hcloud=["erin-dev"])

    def test_writer_between_our_read_and_write_is_merged(self):
        def other_admin():
            self.sm._put("llm-gate/clients", json.dumps({**self.clients(), "openai_project_daily_usd": 77.0}))
        self.sm.before_put = other_admin
        self.o.set_dev("alice", rpm=99)
        cl = self.clients()
        self.assertEqual(cl["openai_project_daily_usd"], 77.0, "the other admin's change was lost")
        self.assertEqual(cl["devs"]["alice"]["rpm"], 99)

    def test_incident_block_survives_concurrent_block(self):
        self.sm.set("llm-gate/clients", {"devs": {"alice": {"iam_user": "a", "hcloud": ["x"], "providers": {}},
                                                  "carol": {"iam_user": "b", "hcloud": ["y"], "providers": {}}}})
        self.sm.before_put = lambda: self.sm._put("llm-gate/blocks", json.dumps(
            {"blocked": {"carol": {"reason": "manual: leak", "manual": True}}}))
        self.o.block("alice", reason="test")
        self.assertEqual(sorted(self.blocks()), ["alice", "carol"])

    def test_non_finite_numbers_rejected(self):
        for bad in ("nan", "NaN", "inf", "-inf", float("nan"), float("inf"), True, "1e999"):
            with self.assertRaises(L.OpsError, msg=repr(bad)):
                self.o.project_limit(bad)
        with self.assertRaises(ValueError):
            self.o.save("clients", {"x": float("nan")})
        self.assertEqual(self.o.project_limit("12.5"), {"openai_project_daily_usd": 12.5})

    def test_retrying_add_and_grant_repairs(self):
        self.o.add_dev("erin", "ErinSmith", hcloud=["erin-dev"], providers=["openai"])
        self.lam.calls.clear()
        r = self.o.add_dev("erin", "ErinSmith", hcloud=["erin-dev"], providers=["openai"])
        self.assertTrue(r["repaired"])
        self.assertEqual(self.lam.calls[0]["action"], "provision")
        with self.assertRaises(L.OpsError):
            self.o.add_dev("erin", "SomeoneElse", hcloud=["erin-dev"], providers=["openai"])
        r = self.o.grant("alice", "openai")
        self.assertTrue(r["repaired"])
        self.assertEqual(self.clients()["devs"]["alice"]["providers"]["openai"], {"daily_usd": 10})

    def test_netbird_group_binding(self):
        self.o.add_dev("carol", "CarolK", netbird_group="dev-carol", providers=[])
        self.assertEqual(self.clients()["devs"]["carol"]["netbird_group"], "dev-carol")
        self.assertIn("sync_devmachines", [c["action"] for c in self.lam.calls] + ["sync_devmachines"])
        with self.assertRaises(L.OpsError):
            self.o.add_dev("bad", "X", netbird_group="dev carol")
        with self.assertRaises(L.OpsError):
            self.o.set_dev("carol", netbird_group="")  # would leave her with no binding at all
        self.o.set_dev("carol", hcloud=["carol-dev"])
        self.o.set_dev("carol", netbird_group="")
        self.assertNotIn("netbird_group", self.clients()["devs"]["carol"])

    def test_rotator_client_does_not_retry(self):
        import boto3
        o = L.Ops(boto3.Session(region_name="us-east-1"), rotator_timeout=25)
        self.assertEqual(o.lam.meta.config.retries["total_max_attempts"], 1)
        self.assertEqual(o.lam.meta.config.read_timeout, 25)

    def test_set_dev(self):
        r = self.o.set_dev("alice", iam_user="new.user", rpm=100, provider="openai", daily_usd=3, disabled=True)
        d = self.clients()["devs"]["alice"]
        self.assertEqual((d["iam_user"], d["rpm"], d["providers"]["openai"]["daily_usd"], d["disabled"]), ("new.user", 100, 3.0, True))
        self.assertEqual(self.lam.calls[0], {"action": "set_token_reader", "dev": "alice", "iam_user": "new.user"})
        self.assertEqual(r["changed"]["rpm"], 100)
        self.o.set_dev("alice", disabled=False)
        self.assertNotIn("disabled", self.clients()["devs"]["alice"])
        with self.assertRaises(L.OpsError):
            self.o.set_dev("alice", hcloud=[], peers=[])
        with self.assertRaises(L.OpsError):
            self.o.set_dev("alice", provider="openrouter", daily_usd=3)
        with self.assertRaises(L.OpsError):
            self.o.set_dev("nobody", rpm=5)

    def test_block_needs_existing_dev_and_reason(self):
        with self.assertRaises(L.OpsError):
            self.o.block("nobody", reason="x")
        with self.assertRaises(L.OpsError):
            self.o.block("alice", reason="  ")
        self.o.block("alice", "openai", "leak", hours=2, by="admin@x")
        b = self.blocks()["alice:openai"]
        self.assertEqual((b["reason"], b["by"], b["manual"]), ("manual: leak", "admin@x", True))
        self.assertTrue(self.o.unblock("alice", "openai")["was_blocked"])

    def test_remove_dev_order(self):
        self.o.remove_dev("alice")
        self.assertNotIn("alice", self.clients()["devs"])
        self.assertEqual([c["action"] for c in self.lam.calls], ["revoke", "deprovision", "sync_devmachines", "sync_directory"])

    def test_email(self):
        with self.assertRaises(L.OpsError):
            self.o.add_dev("carol", "CarolK", hcloud=["carol-dev"], email="not-an-email")
        r = self.o.add_dev("carol", "CarolK", hcloud=["carol-dev"], email=" Carol@Example.com ")
        self.assertEqual(self.clients()["devs"]["carol"]["email"], "carol@example.com")
        self.assertEqual(self.lam.calls[-1], {"action": "sync_directory"})
        self.assertIn("directory", r)
        with self.assertRaises(L.OpsError, msg="email must be unique"):
            self.o.set_dev("alice", email="CAROL@example.com")
        with self.assertRaises(L.OpsError, msg="email must be unique"):
            self.o.add_dev("carol2", "Carol2", hcloud=["x"], email="carol@example.com")
        self.lam.calls.clear()
        self.o.set_dev("alice", email="alice@example.com")
        self.assertEqual(self.clients()["devs"]["alice"]["email"], "alice@example.com")
        self.assertEqual([c["action"] for c in self.lam.calls], ["sync_directory"])
        self.o.set_dev("alice", email="")
        self.assertNotIn("email", self.clients()["devs"]["alice"])
        self.lam.calls.clear()
        self.o.set_dev("alice", rpm=7)
        self.assertEqual(self.lam.calls, [], "unrelated changes do not touch the directory")

    def test_rotator_errors_surface(self):
        self.lam.calls.clear()
        self.sm.set("llm-gate/clients", {"devs": {"fail": {"iam_user": "x", "peers": ["100.1.1.1"], "providers": {}}}})
        with self.assertRaises(L.OpsError) as cm:
            self.o.reissue_token("fail", 0)
        self.assertIn("bad iam_user", str(cm.exception))
        with self.assertRaises(L.OpsError):
            self.o.reissue_token("fail", 500)


if __name__ == "__main__":
    unittest.main()
