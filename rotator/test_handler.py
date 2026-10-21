import datetime as dt
import json
import os
import sys
import unittest
import uuid
from unittest import mock

os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
sys.path.insert(0, os.path.dirname(__file__))
import handler as h  # noqa: E402

OAI = h.OpenAIDriver.API
ORT = h.OpenRouterDriver.API
WS_GATE, WS_DEFAULT = "ws-gate", "ws-default"


class NotFound(Exception):
    pass


class Exists(Exception):
    pass


class FakeSM:
    class exceptions:
        ResourceNotFoundException = NotFound
        ResourceExistsException = Exists

    def __init__(self):
        self.secrets = {}
        self.puts = []
        self.rotations = []

    def create(self, name, value=None, rotation=False):
        s = {"versions": {}, "stages": {}, "rotation": rotation}
        if value is not None:
            vid = str(uuid.uuid4())
            s["versions"][vid], s["stages"][vid] = value, ["AWSCURRENT"]
        self.secrets[name] = s

    def _s(self, sid):
        if sid not in self.secrets:
            raise NotFound(sid)
        return self.secrets[sid]

    def get_secret_value(self, SecretId, VersionId=None, VersionStage=None):
        s = self._s(SecretId)
        if VersionId:
            if VersionId not in s["versions"] or (VersionStage and VersionStage not in s["stages"].get(VersionId, [])):
                raise NotFound(VersionId)
            return {"SecretString": s["versions"][VersionId]}
        stage = VersionStage or "AWSCURRENT"
        for vid, st in s["stages"].items():
            if stage in st and vid in s["versions"]:
                return {"SecretString": s["versions"][vid]}
        raise NotFound(stage)

    def put_secret_value(self, SecretId, SecretString, ClientRequestToken=None, VersionStages=None):
        s = self._s(SecretId)
        vid = ClientRequestToken or str(uuid.uuid4())
        stages = VersionStages or ["AWSCURRENT"]
        if "AWSCURRENT" in stages:
            for v in s["stages"]:
                s["stages"][v] = [x for x in s["stages"][v] if x != "AWSPREVIOUS"]
                if "AWSCURRENT" in s["stages"][v]:
                    s["stages"][v].append("AWSPREVIOUS")
        for st in stages:
            for v in s["stages"]:
                if st in s["stages"][v]:
                    s["stages"][v].remove(st)
        s["versions"][vid] = SecretString
        s["stages"][vid] = list(stages)
        self.puts.append(SecretId)

    def create_secret(self, Name, SecretString, Tags=()):
        if Name in self.secrets:
            raise Exists(Name)
        self.create(Name, SecretString)
        self.secrets[Name]["tags"] = {t["Key"]: t["Value"] for t in Tags}

    def put_resource_policy(self, SecretId, ResourcePolicy, BlockPublicPolicy=False):
        self._s(SecretId)["policy"] = json.loads(ResourcePolicy)
        self.policy_puts = getattr(self, "policy_puts", 0) + 1

    def get_resource_policy(self, SecretId):
        s = self._s(SecretId)
        return {"Name": SecretId, **({"ResourcePolicy": json.dumps(s["policy"])} if "policy" in s else {})}

    def delete_resource_policy(self, SecretId):
        self._s(SecretId).pop("policy", None)

    def rotate_secret(self, SecretId, RotationLambdaARN=None, RotationRules=None, RotateImmediately=True):
        s = self._s(SecretId)
        s["rotation"], s["rotation_lambda"] = True, RotationLambdaARN
        self.rotations.append(SecretId)

    def delete_secret(self, SecretId, ForceDeleteWithoutRecovery=False):
        assert ForceDeleteWithoutRecovery
        self._s(SecretId)
        del self.secrets[SecretId]

    def describe_secret(self, SecretId):
        s = self._s(SecretId)
        return {"Name": SecretId, "RotationEnabled": s["rotation"],
                "VersionIdsToStages": {v: list(st) for v, st in s["stages"].items() if st}}

    def update_secret_version_stage(self, SecretId, VersionStage, MoveToVersionId=None, RemoveFromVersionId=None):
        s = self._s(SecretId)
        if VersionStage != "AWSCURRENT":
            if RemoveFromVersionId:
                s["stages"][RemoveFromVersionId] = [x for x in s["stages"][RemoveFromVersionId] if x != VersionStage]
            if MoveToVersionId:
                for v in s["stages"]:
                    s["stages"][v] = [x for x in s["stages"][v] if x != VersionStage]
                s["stages"][MoveToVersionId].append(VersionStage)
            return
        for v in s["stages"]:
            s["stages"][v] = [x for x in s["stages"][v] if x != "AWSPREVIOUS"]
        if RemoveFromVersionId:
            s["stages"][RemoveFromVersionId] = [x for x in s["stages"][RemoveFromVersionId] if x != "AWSCURRENT"] + ["AWSPREVIOUS"]
        s["stages"][MoveToVersionId] = [x for x in s["stages"][MoveToVersionId] if x != "AWSPENDING"] + ["AWSCURRENT"]

    def list_secrets(self, Filters, MaxResults, NextToken=None):
        pfx = Filters[0]["Values"][0]
        return {"SecretList": [{"Name": n} for n in self.secrets if n.startswith(pfx)]}

    def list_secret_version_ids(self, SecretId, IncludeDeprecated=False):
        s = self._s(SecretId)
        return {"Versions": [{"VersionId": v, "VersionStages": st} for v, st in s["stages"].items()]}


class FakeEC2:
    def __init__(self):
        self.entries, self.version, self.modifies = {"9.9.9.9/32"}, 3, []

    def describe_managed_prefix_lists(self, PrefixListIds):
        return {"PrefixLists": [{"PrefixListId": PrefixListIds[0], "Version": self.version}]}

    def get_managed_prefix_list_entries(self, PrefixListId):
        return {"Entries": [{"Cidr": c} for c in sorted(self.entries)]}

    def modify_managed_prefix_list(self, PrefixListId, CurrentVersion, AddEntries=(), RemoveEntries=()):
        assert CurrentVersion == self.version
        assert AddEntries or RemoveEntries
        self.entries |= {e["Cidr"] for e in AddEntries}
        self.entries -= {e["Cidr"] for e in RemoveEntries}
        self.version += 1
        self.modifies.append((sorted(e["Cidr"] for e in AddEntries), sorted(e["Cidr"] for e in RemoveEntries)))


class FakeAPI:
    def __init__(self):
        self.sas, self.or_keys = {}, {}
        self.n = 0
        self.costs = {"data": []}
        self.costs_group_ok = True
        self.allowlisted = True
        self.valid = set()
        self.calls = []
        self.hcloud = [[]]
        self.or_ignore_workspace = False
        self.or_mgmt_expires = "2027-01-18T16:13:02.619Z"
        self.or_mgmt_valid = True
        self.or_budgets = {"daily": 100}
        self.or_fail = False

    def __call__(self, method, url, key, body=None, query=None):
        self.calls.append((method, url))
        if url.startswith(h.HCLOUD_API):
            assert key == "hc-token" and method == "GET"
            page = int(query["page"])
            return {"servers": self.hcloud[page - 1],
                    "meta": {"pagination": {"next_page": page + 1 if page < len(self.hcloud) else None}}}
        if url.startswith(OAI):
            return self.openai(method, url[len(OAI):], key, body, query)
        if url.startswith(ORT):
            return self.openrouter(method, url[len(ORT):], key, body, query)
        raise AssertionError(url)

    def openai(self, method, path, key, body, query):
        if path.startswith("/organization/"):
            assert key == "sk-admin"
        if method == "POST" and path.endswith("/service_accounts"):
            self.n += 1
            sid, val = f"svc_{self.n}", f"sk-svcacct-{self.n}"
            self.sas[sid] = {"id": sid, "name": body["name"], "created_at": 0}
            self.valid.add(val)
            return {"id": sid, "name": body["name"], "api_key": {"id": f"key_{self.n}", "value": val}}
        if method == "DELETE" and "/service_accounts/" in path:
            sid = path.rsplit("/", 1)[1]
            if sid not in self.sas:
                raise h.APIError(404, "{}")
            del self.sas[sid]
            return {}
        if method == "GET" and path.endswith("/service_accounts"):
            return {"data": list(self.sas.values()), "has_more": False}
        if path == "/models":
            if key not in self.valid:
                raise h.APIError(401, json.dumps({"error": {"code": "invalid_api_key"}}))
            if self.allowlisted:
                raise h.APIError(401, json.dumps({"error": {"code": "ip_not_authorized"}}))
            return {}
        if path == "/organization/costs":
            if "group_by" in (query or {}) and not self.costs_group_ok:
                raise h.APIError(400, "unsupported")
            return self.costs
        raise AssertionError(path)

    def openrouter(self, method, path, key, body, query):
        if self.or_fail:
            raise h.APIError(500, "{}")
        if path.startswith("/keys") or path.startswith("/workspaces"):
            assert key == "sk-or-mgmt"
        if path.startswith(f"/workspaces/{WS_GATE}/budgets"):
            if method == "PUT":
                self.or_budgets[path.rsplit("/", 1)[1]] = body["limit_usd"]
                return {"data": {}}
            return {"data": [{"reset_interval": i, "limit_usd": v, "workspace_id": WS_GATE}
                             for i, v in self.or_budgets.items()]}
        if method == "POST" and path == "/keys":
            self.n += 1
            hsh, val = f"h{self.n}", f"sk-or-v1-{self.n}"
            ws = WS_DEFAULT if self.or_ignore_workspace else body.get("workspace_id", WS_DEFAULT)
            self.or_keys[hsh] = {"hash": hsh, "name": body["name"], "limit": body["limit"],
                                 "limit_reset": body["limit_reset"], "expires_at": body["expires_at"],
                                 "created_at": "2026-01-01T00:00:00Z", "usage_daily": 1.5, "workspace_id": ws}
            self.valid.add(val)
            return {"key": val, "data": dict(self.or_keys[hsh])}
        if method == "GET" and path == "/keys":
            ws = (query or {}).get("workspace_id", WS_DEFAULT)
            items = [k for k in self.or_keys.values() if k.get("workspace_id", WS_DEFAULT) == ws]
            off = int((query or {}).get("offset", 0))
            return {"data": items[off:off + 100]}
        if path.startswith("/keys/"):
            hsh = path.rsplit("/", 1)[1]
            if hsh not in self.or_keys:
                raise h.APIError(404, "{}")
            if method == "DELETE":
                del self.or_keys[hsh]
                return {}
            if method == "PATCH":
                self.or_keys[hsh].update(body)
                return {"data": self.or_keys[hsh]}
            return {"data": self.or_keys[hsh]}
        if path == "/key" and key == "sk-or-mgmt":
            if not self.or_mgmt_valid:
                raise h.APIError(401, "{}")
            return {"data": {"is_management_key": True, "expires_at": self.or_mgmt_expires}}
        if path == "/key":
            if key not in self.valid:
                raise h.APIError(401, "{}")
            return {"data": {}}
        raise AssertionError(path)


class Base(unittest.TestCase):
    def setUp(self):
        self.sm, self.api = FakeSM(), FakeAPI()
        self.sm.create("llm-gate/admin/openai", json.dumps({"admin_key": "sk-admin", "project_id": "proj_dev"}))
        self.sm.create("llm-gate/admin/openrouter", json.dumps({"management_key": "sk-or-mgmt", "workspace_id": WS_GATE}))
        self.sm.create("llm-gate/clients", json.dumps({"devs": {
            "erin": {"providers": {"openai": {"daily_usd": 5}, "openrouter": {"daily_usd": 3}}},
            "erin-2": {"providers": {"openai": {}}}}}))
        self.sm.create("llm-gate/blocks", json.dumps({"blocked": {}}))
        for p, d in (("openai", "erin"), ("openrouter", "erin"), ("openai", "erin-2")):
            self.sm.create(f"llm-gate/keys/{p}/{d}", json.dumps({"key": ""}), rotation=True)
        self.ec2, self.cw = FakeEC2(), mock.Mock()
        for name, fake in (("sm", self.sm), ("http_json", self.api), ("ec2", self.ec2), ("cw", self.cw),
                           ("PREFIX_LIST_ID", "pl-1"),
                           ("HOST_ROLE_ARN", "arn:aws:iam::123456789012:role/llm-gate-host"),
                           ("ROTATOR_ROLE_ARN", "arn:aws:iam::123456789012:role/llm-gate-rotator")):
            pt = mock.patch.object(h, name, fake)
            pt.start()
            self.addCleanup(pt.stop)

    def rotate(self, provider, dev):
        return self.rotate_name(f"llm-gate/keys/{provider}/{dev}")

    def rotate_name(self, name):
        token = str(uuid.uuid4())
        self.sm.secrets[name]["stages"][token] = ["AWSPENDING"]
        for step in ("createSecret", "setSecret", "testSecret", "finishSecret"):
            h.handler({"SecretId": name, "ClientRequestToken": token, "Step": step})
        return json.loads(self.sm.get_secret_value(SecretId=name)["SecretString"])


class RotationTest(Base):
    def test_rotation_waits_for_the_new_version_to_be_visible(self):
        real, lag = self.sm.describe_secret, {"n": 3}

        def eventually(SecretId):
            meta = real(SecretId)
            if lag["n"] > 0:
                lag["n"] -= 1
                meta["VersionIdsToStages"] = {v: st for v, st in meta["VersionIdsToStages"].items() if st != ["AWSPENDING"]}
            return meta
        with mock.patch.object(self.sm, "describe_secret", eventually), mock.patch.object(h.time, "sleep") as slept:
            k = self.rotate("openrouter", "erin")
        self.assertEqual(slept.call_count, 3)
        self.assertEqual(k["id"], "h1")
        token = str(uuid.uuid4())
        with mock.patch.object(h.time, "sleep") as slept, self.assertRaises(ValueError):
            h.handler({"SecretId": "llm-gate/keys/openrouter/erin", "ClientRequestToken": token, "Step": "createSecret"})
        self.assertEqual(slept.call_count, h.ROTATE_DESCRIBE_RETRIES)

    def test_openai_cycle_keeps_one_previous(self):
        self.rotate("openai", "erin")
        self.rotate("openai", "erin")
        self.assertEqual(set(self.api.sas), {"svc_1", "svc_2"})
        k3 = self.rotate("openai", "erin")
        self.assertEqual(set(self.api.sas), {"svc_2", "svc_3"})
        self.assertEqual((k3["provider"], k3["dev"], k3["key_id"]), ("openai", "erin", "key_3"))
        self.assertTrue(h.owned_by(k3["name"], "erin"))

    def test_openrouter_key_has_daily_limit_and_expiry(self):
        k = self.rotate("openrouter", "erin")
        meta = self.api.or_keys[k["id"]]
        self.assertEqual((meta["limit"], meta["limit_reset"]), (3.0, "daily"))
        exp = dt.datetime.fromisoformat(meta["expires_at"].replace("Z", "+00:00"))
        self.assertAlmostEqual((exp - h.now()).days, 14, delta=1)
        self.rotate("openrouter", "erin")
        self.rotate("openrouter", "erin")
        self.assertEqual(len(self.api.or_keys), 2)

    def test_create_idempotent(self):
        name = "llm-gate/keys/openai/erin"
        token = str(uuid.uuid4())
        self.sm.secrets[name]["stages"][token] = ["AWSPENDING"]
        ev = {"SecretId": name, "ClientRequestToken": token, "Step": "createSecret"}
        h.handler(ev)
        h.handler(ev)
        self.assertEqual(len(self.api.sas), 1)

    def test_allowlist_probe(self):
        self.api.allowlisted = False
        with self.assertLogs(level="ERROR") as cm:
            self.rotate("openai", "erin")
        self.assertIn("ALLOWLIST NOT ENFORCED", "".join(cm.output))
        name = "llm-gate/keys/openai/erin-2"
        token = str(uuid.uuid4())
        self.sm.secrets[name]["stages"][token] = ["AWSPENDING"]
        h.handler({"SecretId": name, "ClientRequestToken": token, "Step": "createSecret"})
        self.api.valid.clear()
        with self.assertRaises(h.APIError):
            h.handler({"SecretId": name, "ClientRequestToken": token, "Step": "testSecret"})

    def test_rejects_foreign_secret(self):
        for name in ("other/secret", "llm-gate/keys/anthropic/erin", "llm-gate/keys/openai/Bad",
                     "llm-gate/tokens/Bad", "llm-gate/tokens/erin/x"):
            self.sm.create(name, "{}", rotation=True)
            token = str(uuid.uuid4())
            self.sm.secrets[name]["stages"][token] = ["AWSPENDING"]
            with self.assertRaises(ValueError):
                h.handler({"SecretId": name, "ClientRequestToken": token, "Step": "createSecret"})


class ActionsTest(Base):
    def test_revoke_does_not_touch_similar_dev_names(self):
        self.rotate("openai", "erin")
        self.rotate("openai", "erin-2")
        self.rotate("openrouter", "erin")
        r = h.handler({"action": "revoke", "dev": "erin"})
        self.assertEqual(r["deleted"], {"openai": ["svc_1"], "openrouter": ["h3"]})
        self.assertEqual(set(self.api.sas), {"svc_2"})

    def test_revoke_previous_scoped_to_provider(self):
        self.rotate("openai", "erin")
        self.rotate("openai", "erin")
        self.rotate("openrouter", "erin")
        self.rotate("openrouter", "erin")
        r = h.handler({"action": "revoke_previous", "dev": "erin", "provider": "openrouter"})
        self.assertEqual(r["deleted"], {"openrouter": ["h3"]})
        self.assertEqual(set(self.api.sas), {"svc_1", "svc_2"})

    def test_reconcile_removes_keys_of_devs_dropped_from_clients(self):
        self.rotate("openai", "erin-2")
        self.sm.put_secret_value(SecretId="llm-gate/clients", SecretString=json.dumps({"devs": {}}))
        self.api.sas["svc_1"]["created_at"] = 0
        r = h.handler({"action": "reconcile"})
        self.assertEqual(r["deleted_orphans"]["openai"], ["svc_1"])

    def test_reconcile_only_old_owned_orphans(self):
        self.rotate("openai", "erin")
        self.rotate("openrouter", "erin")
        self.api.sas["svc_old"] = {"id": "svc_old", "name": "llm-gate-x-20260101000000", "created_at": 0}
        self.api.sas["svc_new"] = {"id": "svc_new", "name": "llm-gate-x-20260101000001", "created_at": h.now().timestamp()}
        self.api.sas["svc_human"] = {"id": "svc_human", "name": "prod-backend", "created_at": 0}
        self.api.or_keys["hx"] = {"hash": "hx", "name": "llm-gate-y-20260101000000", "created_at": "2026-01-01T00:00:00Z",
                                  "workspace_id": WS_GATE}
        self.api.or_keys["hprod"] = {"hash": "hprod", "name": "other-team-prod", "created_at": "2026-01-01T00:00:00Z",
                                     "workspace_id": WS_GATE}
        r = h.handler({"action": "reconcile"})
        self.assertEqual(r["deleted_orphans"], {"openai": ["svc_old"], "openrouter": ["hx"]})
        self.assertIn("svc_human", self.api.sas)
        self.assertIn("hprod", self.api.or_keys)

    def test_apply_limits_patches_openrouter_keys(self):
        self.rotate("openrouter", "erin")
        self.rotate("openrouter", "erin")
        clients = json.loads(self.sm.get_secret_value(SecretId="llm-gate/clients")["SecretString"])
        clients["devs"]["erin"]["providers"]["openrouter"]["daily_usd"] = 7
        self.sm.put_secret_value(SecretId="llm-gate/clients", SecretString=json.dumps(clients))
        r = h.handler({"action": "apply_limits", "dev": "erin", "provider": "openrouter"})
        self.assertEqual(r["keys"], ["h1", "h2"])
        self.assertTrue(all(k["limit"] == 7.0 for k in self.api.or_keys.values()))

    def foreign(self):
        # another team's key in the default workspace, named like a gate orphan of erin
        self.api.or_keys["hother"] = {"hash": "hother", "name": "llm-gate-erin-20250101000000",
                                      "created_at": "2025-01-01T00:00:00Z", "workspace_id": WS_DEFAULT, "limit": None}

    def test_openrouter_keys_land_in_gate_workspace(self):
        k = self.rotate("openrouter", "erin")
        self.assertEqual(self.api.or_keys[k["id"]]["workspace_id"], WS_GATE)

    def test_openrouter_never_touches_other_workspaces(self):
        self.rotate("openrouter", "erin")
        self.foreign()
        r = h.handler({"action": "reconcile"})
        self.assertEqual(r["deleted_orphans"]["openrouter"], [])
        r = h.handler({"action": "revoke", "dev": "erin", "provider": "openrouter"})
        self.assertEqual(r["deleted"], {"openrouter": ["h1"]})
        self.assertIn("hother", self.api.or_keys)
        d = h.driver("openrouter")
        with self.assertLogs(level="ERROR") as logs:
            self.assertFalse(d.delete("hother"))
            self.assertFalse(d.set_limit("hother", 1))
            self.assertIsNone(d.usage_daily("hother"))
        self.assertTrue(all("OPENROUTER FOREIGN KEY hother" in m for m in logs.output))
        self.assertIn("hother", self.api.or_keys)
        self.assertIsNone(self.api.or_keys["hother"]["limit"])
        self.assertFalse([c for c in self.api.calls if c[0] in ("DELETE", "PATCH") and c[1].endswith("/hother")])

    def test_rotation_proceeds_past_a_foreign_previous_key(self):
        self.rotate("openrouter", "erin")
        self.rotate("openrouter", "erin")
        self.api.or_keys["h1"]["workspace_id"] = WS_DEFAULT
        with self.assertLogs(level="ERROR"):
            k = self.rotate("openrouter", "erin")
        self.assertEqual(k["id"], "h3")
        self.assertIn("h1", self.api.or_keys)
        r = h.handler({"action": "revoke", "dev": "erin", "provider": "openrouter"})
        self.assertEqual(r["deleted"], {"openrouter": ["h2", "h3"]})
        self.assertIn("h1", self.api.or_keys)

    def test_usage_keeps_openai_blocks_when_openrouter_fails(self):
        self.rotate("openai", "erin")
        self.rotate("openrouter", "erin")
        self.costs([("key_1", 6.0)])
        self.api.or_keys["h2"]["workspace_id"] = WS_DEFAULT
        with self.assertLogs(level="ERROR"):
            r = h.handler({"action": "usage_check"})
        self.assertEqual(r["blocked"], ["erin:openai"])
        self.assertEqual(r["spend_usd"]["erin"], {"openai": 6.0, "openrouter": None})
        self.sm.put_secret_value(SecretId="llm-gate/blocks", SecretString=json.dumps({"blocked": {}}))
        self.api.or_keys["h2"]["workspace_id"] = WS_GATE
        real = self.api.openrouter

        def flaky(method, path, *a):
            if path.startswith("/keys/"):
                raise h.APIError(500, "{}")
            return real(method, path, *a)
        self.api.openrouter = flaky
        with self.assertLogs(level="ERROR"):
            r = h.handler({"action": "usage_check"})
        self.assertEqual(r["blocked"], ["erin:openai"])
        self.assertEqual(r["spend_usd"]["erin"], {"openai": 6.0, "openrouter": None})
        self.assertIn("erin:openai", json.loads(self.sm.get_secret_value(SecretId="llm-gate/blocks")["SecretString"])["blocked"])

    def test_openrouter_workspace_budget(self):
        self.assertEqual(h.handler({"action": "openrouter_budget"}),
                         {"configured": True, "workspace_id": WS_GATE, "budgets_usd": {"daily": 100}})
        r = h.handler({"action": "openrouter_budget", "interval": "monthly", "usd": 1500})
        self.assertEqual(r["budgets_usd"], {"daily": 100, "monthly": 1500})
        for bad in ({"interval": "hourly", "usd": 5}, {"interval": "daily", "usd": 0}, {"interval": "daily"},
                    {"interval": "daily", "usd": float("nan")}, {"interval": "daily", "usd": True}):
            with self.assertRaises(ValueError):
                h.handler({"action": "openrouter_budget", **bad})
        self.assertFalse([c for c in self.api.calls if c[0] == "PUT" and WS_DEFAULT in c[1]])

    def test_openrouter_budget_failures_are_data_not_lambda_errors(self):
        self.api.or_fail = True
        r = h.handler({"action": "openrouter_budget", "interval": "weekly", "usd": 50})
        self.assertEqual((r["configured"], r["error"]), (True, "OpenRouter: HTTP 500"))
        self.assertEqual(h.handler({"action": "openrouter_budget"})["error"], "OpenRouter: HTTP 500")
        self.api.or_fail = False
        self.sm.put_secret_value(SecretId="llm-gate/admin/openrouter", SecretString=json.dumps({"management_key": "sk-or-mgmt"}))
        self.assertFalse(h.handler({"action": "openrouter_budget"})["configured"])
        del self.sm.secrets["llm-gate/admin/openrouter"]
        self.assertFalse(h.handler({"action": "openrouter_budget", "interval": "daily", "usd": 5})["configured"])
        self.assertEqual(h.api_message(h.APIError(400, json.dumps({"error": {"message": "Budget limits must strictly decrease"}}))),
                         "Budget limits must strictly decrease")

    def test_openrouter_key_created_outside_workspace_is_removed(self):
        self.api.or_ignore_workspace = True
        with self.assertRaises(h.ForeignKeyError):
            self.rotate("openrouter", "erin")
        self.assertEqual(self.api.or_keys, {})

    def test_openrouter_without_workspace_is_refused(self):
        self.sm.put_secret_value(SecretId="llm-gate/admin/openrouter", SecretString=json.dumps({"management_key": "sk-or-mgmt"}))
        with self.assertRaises(h.ProviderConfigError):
            h.driver("openrouter")
        self.assertEqual(list(h.configured_drivers()), ["openai"])
        self.assertNotIn("openrouter", h.handler({"action": "reconcile"})["deleted_orphans"])

    def test_usage_fails_closed_on_broken_provider_config(self):
        self.rotate("openai", "erin")
        self.costs([("key_1", 6.0)])
        h.handler({"action": "usage_check"})
        self.sm.put_secret_value(SecretId="llm-gate/admin/openai", SecretString="{not json")
        with self.assertRaises(ValueError):
            h.handler({"action": "usage_check"})
        self.assertIn("erin:openai", json.loads(self.sm.get_secret_value(SecretId="llm-gate/blocks")["SecretString"])["blocked"])

    def test_apply_limits_skips_deleted_keys(self):
        self.rotate("openrouter", "erin")
        self.rotate("openrouter", "erin")
        del self.api.or_keys["h1"]
        r = h.handler({"action": "apply_limits", "dev": "erin", "provider": "openrouter"})
        self.assertEqual(r["keys"], ["h2"])

    def metric(self):
        (kw,) = [c.kwargs for c in self.cw.put_metric_data.call_args_list]
        self.cw.put_metric_data.reset_mock()
        (m,) = kw["MetricData"]
        self.assertEqual((kw["Namespace"], m["MetricName"], m["Dimensions"]),
                         ("llm-gate", "AdminKeyDaysLeft", [{"Name": "Provider", "Value": "openrouter"}]))
        return m["Value"]

    def test_check_credentials_publishes_days_left(self):
        self.api.or_mgmt_expires = h.rfc3339(h.now() + dt.timedelta(days=5, hours=1))
        r = h.handler({"action": "check_credentials"})
        self.assertEqual(list(r), ["openrouter"])
        self.assertAlmostEqual(self.metric(), 5.04, places=1)
        self.api.or_mgmt_expires = h.rfc3339(h.now() - dt.timedelta(days=2))
        h.handler({"action": "check_credentials"})
        self.assertEqual(self.metric(), 0)
        self.api.or_mgmt_expires = None
        h.handler({"action": "check_credentials"})
        self.assertEqual(self.metric(), h.NO_EXPIRY_DAYS)
        self.api.or_mgmt_valid = False
        r = h.handler({"action": "check_credentials"})
        self.assertEqual(self.metric(), 0)
        self.assertEqual(r["openrouter"]["days_left"], 0)

    def test_check_credentials_skips_unconfigured(self):
        del self.sm.secrets["llm-gate/admin/openrouter"]
        self.assertEqual(h.handler({"action": "check_credentials"}), {})
        self.cw.put_metric_data.assert_not_called()

    def costs(self, rows):
        self.api.costs = {"data": [{"results": [{"amount": {"value": v}, "api_key_id": k} for k, v in rows]}]}

    def test_usage_keeps_manual_block_written_during_the_run(self):
        self.rotate("openai", "erin")
        self.costs([("key_1", 9.0)])
        real = self.api.openai

        def costs_then_operator_blocks(method, path, key, body, query):
            out = real(method, path, key, body, query)
            if path == "/organization/costs":
                self.sm.put_secret_value("llm-gate/blocks", json.dumps(
                    {"blocked": {"erin-2": {"reason": "manual: incident", "manual": True}}}))
            return out
        self.api.openai = costs_then_operator_blocks
        r = h.handler({"action": "usage_check"})
        blocked = json.loads(self.sm.get_secret_value(SecretId="llm-gate/blocks")["SecretString"])["blocked"]
        self.assertIn("erin-2", blocked, "operator's incident block was overwritten")
        self.assertIn("erin:openai", blocked)
        self.assertTrue(r["changed"])

    def test_usage_blocks_openai_scope_only(self):
        self.rotate("openai", "erin")
        self.rotate("openai", "erin")
        self.rotate("openai", "erin-2")
        self.rotate("openrouter", "erin")
        self.costs([("key_1", 2.0), ("key_2", 3.5), ("key_3", 1.0)])
        r = h.handler({"action": "usage_check"})
        self.assertEqual(r["spend_usd"]["erin"], {"openai": 5.5, "openrouter": 1.5})
        self.assertEqual(r["blocked"], ["erin:openai"])
        n = self.sm.puts.count("llm-gate/blocks")
        h.handler({"action": "usage_check"})
        self.assertEqual(self.sm.puts.count("llm-gate/blocks"), n)

    def test_usage_project_fallback_and_manual_blocks(self):
        self.rotate("openai", "erin")
        until = (h.now() + dt.timedelta(hours=1)).isoformat()
        self.sm.put_secret_value(SecretId="llm-gate/blocks", SecretString=json.dumps({"blocked": {
            "erin": {"reason": "manual: laptop", "until": until, "manual": True},
            "ghost:openai": {"reason": "manual", "manual": True}}}))
        self.api.costs_group_ok = False
        self.api.costs = {"data": [{"results": [{"amount": {"value": 60.0}}]}]}
        r = h.handler({"action": "usage_check", "dry_run": True})
        self.assertEqual(r["blocked"], ["erin", "erin-2:openai"])
        self.assertFalse(r["spend_usd"]["_openai_per_key_supported"])

    def test_unconfigured_provider_is_skipped(self):
        del self.sm.secrets["llm-gate/admin/openrouter"]
        self.rotate("openai", "erin")
        self.costs([])
        r = h.handler({"action": "usage_check"})
        self.assertNotIn("openrouter", r["spend_usd"].get("erin", {}))
        self.assertEqual(h.handler({"action": "revoke", "dev": "erin"})["deleted"], {"openai": ["svc_1"]})

    def test_bad_input(self):
        for ev in ({"action": "revoke", "dev": "../x"}, {"action": "revoke", "dev": "erin", "provider": "x"},
                   {"action": "nope"}):
            with self.assertRaises(ValueError):
                h.handler(ev)


class TokenTest(Base):
    def setUp(self):
        super().setUp()
        self.sm.create("llm-gate/tokens/erin", json.dumps({"token": ""}), rotation=True)

    def test_rotation_issues_new_token_with_grace(self):
        t1 = self.rotate_name("llm-gate/tokens/erin")
        self.assertRegex(t1["token"], r"^lgt_erin_[0-9a-f]{64}$")
        until = dt.datetime.fromisoformat(t1["prev_valid_until"].replace("Z", "+00:00"))
        self.assertAlmostEqual((until - h.now()).total_seconds(), 24 * 3600, delta=60)
        self.assertRegex(t1["prev_valid_until"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        t2 = self.rotate_name("llm-gate/tokens/erin")
        self.assertNotEqual(t1["token"], t2["token"])
        prev = json.loads(self.sm.get_secret_value(SecretId="llm-gate/tokens/erin", VersionStage="AWSPREVIOUS")["SecretString"])
        self.assertEqual(prev["token"], t1["token"])
        self.assertEqual(self.api.calls, [], "token rotation must not call providers")

    def test_create_idempotent_and_test_rejects_malformed(self):
        name = "llm-gate/tokens/erin"
        token = str(uuid.uuid4())
        self.sm.secrets[name]["stages"][token] = ["AWSPENDING"]
        ev = {"SecretId": name, "ClientRequestToken": token, "Step": "createSecret"}
        h.handler(ev)
        first = self.sm.secrets[name]["versions"][token]
        h.handler(ev)
        self.assertEqual(self.sm.secrets[name]["versions"][token], first)
        self.sm.secrets[name]["versions"][token] = json.dumps({"token": "lgt_bob_" + "a" * 64})
        with self.assertRaises(ValueError):
            h.handler({**ev, "Step": "testSecret"})

    def test_reissue_without_grace(self):
        old = self.rotate_name("llm-gate/tokens/erin")
        r = h.handler({"action": "reissue_token", "dev": "erin"})
        cur = json.loads(self.sm.get_secret_value(SecretId="llm-gate/tokens/erin")["SecretString"])
        prev = json.loads(self.sm.get_secret_value(SecretId="llm-gate/tokens/erin", VersionStage="AWSPREVIOUS")["SecretString"])
        self.assertNotEqual(cur["token"], old["token"])
        self.assertEqual(prev["token"], old["token"])
        until = dt.datetime.fromisoformat(r["prev_valid_until"].replace("Z", "+00:00"))
        self.assertLessEqual(until, h.now())
        for ev in ({"action": "reissue_token", "dev": "erin", "grace_hours": 500},
                   {"action": "reissue_token", "dev": "../x"}):
            with self.assertRaises(ValueError):
                h.handler(ev)
        with self.assertRaises(NotFound):
            h.handler({"action": "reissue_token", "dev": "nobody"})

    def test_reissue_clears_leftover_pending(self):
        name = "llm-gate/tokens/erin"
        self.rotate_name(name)
        # Secrets Manager may leave AWSPENDING on the completed version; a late finishSecret retry targets it.
        cur = next(v for v, st in self.sm.secrets[name]["stages"].items() if "AWSCURRENT" in st)
        self.sm.secrets[name]["stages"][cur].append("AWSPENDING")
        revoked = json.loads(self.sm.get_secret_value(SecretId=name)["SecretString"])["token"]
        h.handler({"action": "reissue_token", "dev": "erin"})
        self.assertFalse(any("AWSPENDING" in st for st in self.sm.secrets[name]["stages"].values()))
        with self.assertRaises(ValueError):
            h.handler({"SecretId": name, "ClientRequestToken": cur, "Step": "finishSecret"})
        now_tok = json.loads(self.sm.get_secret_value(SecretId=name)["SecretString"])["token"]
        self.assertNotEqual(now_tok, revoked)
        self.assertNotEqual(self.rotate_name(name)["token"], now_tok, "next rotation must still work")


class DevMachinesTest(Base):
    def fail_hcloud(self):
        real = self.api.__call__

        def broken(method, url, key, body=None, query=None):
            if url.startswith(h.HCLOUD_API):
                raise h.APIError(503, "{}")
            return real(method, url, key, body, query)
        p = mock.patch.object(h, "http_json", broken)
        p.start()
        self.addCleanup(p.stop)

    def test_hcloud_outage_closes_prefix_list_only_when_stale(self):
        self.sm.create("llm-gate/hcloud", json.dumps({"token": "hc-token"}))
        h.handler({"action": "sync_devmachines"})
        self.fail_hcloud()
        with self.assertRaises(h.APIError):
            h.handler({"action": "sync_devmachines"})
        self.assertEqual(self.ec2.entries, {"5.6.7.8/32"}, "fresh sync: keep access through a short outage")
        old = (h.now() - dt.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.sm.create("llm-gate/devmachines", json.dumps({"servers": {"erin-dev": {"ipv4": "5.6.7.8", "id": 1}}, "synced_at": old}))
        with self.assertRaises(h.APIError):
            h.handler({"action": "sync_devmachines"})
        self.assertEqual(self.ec2.entries, set(), "stale sync: close the security group")

    def setUp(self):
        super().setUp()
        devs = json.loads(self.sm.get_secret_value(SecretId="llm-gate/clients")["SecretString"])
        devs["devs"]["erin"]["hcloud"] = ["erin-dev"]
        devs["devs"]["erin-2"]["hcloud"] = ["gone-dev"]
        self.sm.create("llm-gate/clients", json.dumps(devs))
        self.sm.create("llm-gate/devmachines", json.dumps({"servers": {}}))
        self.sm.create("llm-gate/netbird-peers", json.dumps({"groups": {}}))
        self.api.hcloud = [
            [{"id": 1, "name": "erin-dev", "public_net": {"ipv4": {"ip": "5.6.7.8"}}},
             {"id": 2, "name": "v6only", "public_net": {"ipv4": None}}],
            [{"id": 3, "name": "other-dev", "public_net": {"ipv4": {"ip": "5.6.7.9"}}}],
        ]

    def test_skipped_without_token(self):
        self.assertEqual(h.handler({"action": "sync_devmachines"}),
                         {"skipped": "hcloud token not configured", "netbird": {"skipped": "netbird token not configured"}})

    def test_netbird_groups_synced(self):
        devs = json.loads(self.sm.get_secret_value(SecretId="llm-gate/clients")["SecretString"])
        devs["devs"]["erin"]["netbird_group"] = "dev-erin"
        devs["devs"]["erin-2"]["netbird_group"] = "gone-group"
        self.sm.create("llm-gate/clients", json.dumps(devs))
        self.sm.create("llm-gate/netbird", json.dumps({"api": "https://nb.example/api", "token": "nbp_x"}))
        calls = []

        def nb(api, token, path):
            calls.append((api, token, path))
            if path == "/groups":
                return [{"name": "dev-erin", "peers": [{"id": "p1"}, {"id": "p2"}, {"id": "p9"}]},
                        {"name": "other", "peers": [{"id": "p3"}]}]
            return [{"id": "p1", "ip": "100.64.0.1"}, {"id": "p2", "ip": "100.64.0.2"}, {"id": "p3", "ip": "100.64.0.3"}]
        with mock.patch.object(h, "netbird_get", nb):
            r = h.handler({"action": "sync_devmachines"})
        doc = json.loads(self.sm.get_secret_value(SecretId="llm-gate/netbird-peers")["SecretString"])
        self.assertEqual(doc["groups"], {"dev-erin": ["100.64.0.1", "100.64.0.2"]}, "only bound groups, unknown peers skipped")
        self.assertRegex(doc["synced_at"], r"Z$")
        self.assertEqual(r["netbird"], {"groups": {"dev-erin": 2}, "missing": ["gone-group"]})
        self.assertEqual({c[1] for c in calls}, {"nbp_x"})

    def test_sync_writes_servers_and_prefix_list(self):
        self.sm.create("llm-gate/hcloud", json.dumps({"token": "hc-token"}))
        r = h.handler({"action": "sync_devmachines"})
        doc = json.loads(self.sm.get_secret_value(SecretId="llm-gate/devmachines")["SecretString"])
        self.assertRegex(doc["synced_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(doc["servers"], {"erin-dev": {"ipv4": "5.6.7.8", "id": 1}, "other-dev": {"ipv4": "5.6.7.9", "id": 3}})
        self.assertEqual(r["missing"], ["erin-2:gone-dev"])
        self.assertEqual(self.ec2.entries, {"5.6.7.8/32"}, "only bound machines, stale entries removed")
        self.assertEqual(self.ec2.modifies, [(["5.6.7.8/32"], ["9.9.9.9/32"])])

        r = h.handler({"action": "sync_devmachines"})
        self.assertFalse(r["changed"])
        self.assertEqual(len(self.ec2.modifies), 1)

        self.api.hcloud[0][0]["public_net"]["ipv4"]["ip"] = "5.6.7.10"
        h.handler({"action": "sync_devmachines"})
        self.assertEqual(self.ec2.entries, {"5.6.7.10/32"})


class DirectoryTest(Base):
    def set_devs(self, devs):
        self.sm.create("llm-gate/clients", json.dumps({"devs": devs}))

    def doc(self):
        return json.loads(self.sm.get_secret_value(SecretId="llm-gate/directory")["SecretString"])

    def policy(self):
        return {st["Sid"]: st for st in self.sm.secrets["llm-gate/directory"]["policy"]["Statement"]}

    def test_maps_emails_and_limits_readers(self):
        self.sm.create("llm-gate/directory")
        self.set_devs({"erin": {"iam_user": "erin.p", "email": "Erin@Example.com"},
                       "carol": {"iam_user": "CarolK", "email": "carol@example.com"},
                       "nomail": {"iam_user": "x"},
                       "dup": {"iam_user": "d", "email": "carol@example.com"},
                       "bad": {"iam_user": "b", "email": "not an email"}})
        r = h.handler({"action": "sync_directory"})
        self.assertEqual(self.doc(), {"devs": {"erin@example.com": {"dev": "erin", "iam_user": "erin.p"}}},
                         "a shared email maps to nobody")
        self.assertEqual(r, {"entries": 1, "changed": True, "policy_changed": True, "skipped": ["bad", "carol", "dup"]})
        pol = self.policy()
        self.assertEqual(sorted(pol), ["DevelopersReadDirectory", "OnlyNamedReaders"])
        self.assertEqual(pol["DevelopersReadDirectory"]["Principal"]["AWS"], ["arn:aws:iam::123456789012:user/erin.p"])
        self.assertEqual(pol["DevelopersReadDirectory"]["Action"], "secretsmanager:GetSecretValue")
        deny = pol["OnlyNamedReaders"]
        self.assertEqual((deny["Effect"], deny["Principal"], deny["Action"]), ("Deny", "*", "secretsmanager:GetSecretValue"))
        self.assertEqual(deny["Condition"]["ArnNotEquals"]["aws:PrincipalArn"],
                         ["arn:aws:iam::123456789012:role/llm-gate-rotator", "arn:aws:iam::123456789012:user/erin.p"])

        versions, puts = len(self.sm.secrets["llm-gate/directory"]["versions"]), self.sm.policy_puts
        r = h.handler({"action": "sync_directory"})
        self.assertEqual((r["changed"], r["policy_changed"]), (False, False), "no new version or policy when unchanged")
        self.assertEqual(len(self.sm.secrets["llm-gate/directory"]["versions"]), versions)
        self.assertEqual(self.sm.policy_puts, puts)

    def test_any_policy_edit_is_restored(self):
        self.sm.create("llm-gate/directory")
        self.set_devs({"erin": {"iam_user": "erin.p", "email": "erin@example.com"}})
        h.handler({"action": "sync_directory"})
        good = json.loads(json.dumps(self.sm.secrets["llm-gate/directory"]["policy"]))

        def tamper(fn):
            pol = json.loads(json.dumps(good))
            fn({st["Sid"]: st for st in pol["Statement"]})
            self.sm.secrets["llm-gate/directory"]["policy"] = pol
            return h.handler({"action": "sync_directory"})["policy_changed"]

        for name, fn in {
            "effect": lambda p: p["DevelopersReadDirectory"].update(Effect="Deny"),
            "action": lambda p: p["DevelopersReadDirectory"].update(Action=["secretsmanager:GetSecretValue", "secretsmanager:PutSecretValue"]),
            "principal": lambda p: p["DevelopersReadDirectory"]["Principal"].update(AWS="*"),
            "deny condition": lambda p: p["OnlyNamedReaders"]["Condition"]["ArnNotEquals"]["aws:PrincipalArn"].append("arn:aws:iam::123456789012:user/x"),
        }.items():
            self.assertTrue(tamper(fn), name)
            self.assertEqual(self.sm.secrets["llm-gate/directory"]["policy"], good, name)
        # AWS may hand back a one-element list as a plain string: that is the same policy, not a change.
        self.assertFalse(tamper(lambda p: p["DevelopersReadDirectory"]["Principal"].update(AWS="arn:aws:iam::123456789012:user/erin.p")))

    def test_empty_directory_still_denies_everyone(self):
        self.sm.create("llm-gate/directory")
        self.set_devs({"erin": {"iam_user": "erin.p"}})
        h.handler({"action": "sync_directory"})
        self.assertEqual(self.doc(), {"devs": {}})
        pol = self.policy()
        self.assertEqual(list(pol), ["OnlyNamedReaders"])
        self.assertEqual(pol["OnlyNamedReaders"]["Condition"]["ArnNotEquals"]["aws:PrincipalArn"],
                         ["arn:aws:iam::123456789012:role/llm-gate-rotator"])

    def test_missing_secret_fails_loudly(self):
        self.set_devs({"erin": {"iam_user": "erin.p", "email": "erin@example.com"}})
        with self.assertRaises(NotFound):
            h.handler({"action": "sync_directory"})


class Ctx:
    invoked_function_arn = "arn:aws:lambda:us-east-1:123456789012:function:llm-gate-rotator"


class ProvisionTest(Base):
    def test_provision_locks_and_starts_rotation(self):
        r = h.handler({"action": "provision", "dev": "carol", "iam_user": "CarolK", "providers": ["openai"]}, Ctx())
        self.assertEqual(r, {"dev": "carol", "token": True, "keys": {"openai": True}})
        tok = self.sm.secrets["llm-gate/tokens/carol"]
        stmts = {st["Sid"]: st for st in tok["policy"]["Statement"]}
        self.assertEqual(stmts["DeveloperReadsOwnToken"]["Principal"]["AWS"], "arn:aws:iam::123456789012:user/CarolK")
        self.assertEqual(stmts["OnlyNamedReaders"]["Condition"]["ArnNotEquals"]["aws:PrincipalArn"],
                         ["arn:aws:iam::123456789012:role/llm-gate-host", "arn:aws:iam::123456789012:role/llm-gate-rotator",
                          "arn:aws:iam::123456789012:user/CarolK"])
        key = self.sm.secrets["llm-gate/keys/openai/carol"]
        self.assertEqual([st["Sid"] for st in key["policy"]["Statement"]], ["OnlyNamedReaders"])
        self.assertNotIn("arn:aws:iam::123456789012:user/CarolK",
                         key["policy"]["Statement"][0]["Condition"]["ArnNotEquals"]["aws:PrincipalArn"])
        self.assertEqual(sorted(self.sm.rotations), ["llm-gate/keys/openai/carol", "llm-gate/tokens/carol"])
        self.assertEqual(tok["rotation_lambda"], Ctx.invoked_function_arn)
        # Idempotent: a second call adopts the secrets and does not restart rotation.
        r = h.handler({"action": "provision", "dev": "carol", "iam_user": "CarolK", "providers": ["openai", "openrouter"]}, Ctx())
        self.assertEqual(r["keys"], {"openai": False, "openrouter": True})
        self.assertEqual(len(self.sm.rotations), 3)

    def test_set_reader_and_deprovision(self):
        h.handler({"action": "provision", "dev": "carol", "iam_user": "CarolK", "providers": ["openai", "openrouter"]}, Ctx())
        before = json.loads(self.sm.get_secret_value(SecretId="llm-gate/tokens/carol")["SecretString"])
        r = h.handler({"action": "set_token_reader", "dev": "carol", "iam_user": "Carol.New"}, Ctx())
        st = self.sm.secrets["llm-gate/tokens/carol"]["policy"]["Statement"][0]
        self.assertEqual(st["Principal"]["AWS"], "arn:aws:iam::123456789012:user/Carol.New")
        after = json.loads(self.sm.get_secret_value(SecretId="llm-gate/tokens/carol")["SecretString"])
        self.assertNotEqual(before.get("token"), after["token"], "new reader must get a fresh token")
        self.assertTrue(r["token_reissued"])
        self.assertLessEqual(after["prev_valid_until"], h.rfc3339(h.now()), "no grace for the old token")
        r = h.handler({"action": "deprovision", "dev": "carol", "provider": "openrouter"}, Ctx())
        self.assertEqual(r["deleted_secrets"], ["llm-gate/keys/openrouter/carol"])
        r = h.handler({"action": "deprovision", "dev": "carol"}, Ctx())
        self.assertEqual(r["deleted_secrets"], ["llm-gate/keys/openai/carol", "llm-gate/tokens/carol"])
        self.assertNotIn("llm-gate/keys/openai/erin", r["deleted_secrets"])

    def test_bad_provision_input(self):
        for ev in ({"action": "provision", "dev": "carol", "iam_user": "x y", "providers": []},
                   {"action": "provision", "dev": "carol", "iam_user": "u", "providers": ["anthropic"]},
                   {"action": "provision", "dev": "../x", "iam_user": "u", "providers": []},
                   {"action": "set_token_reader", "dev": "carol", "iam_user": ""},
                   {"action": "deprovision", "dev": "carol", "provider": "x"}):
            with self.assertRaises(ValueError):
                h.handler(ev, Ctx())
        self.assertNotIn("llm-gate/tokens/carol", self.sm.secrets)


if __name__ == "__main__":
    unittest.main()
