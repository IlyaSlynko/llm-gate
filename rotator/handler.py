"""llm-gate rotator: per-developer upstream keys and gate tokens (Secrets Manager rotation), daily spend
blocks, orphan cleanup, revocation and the dev machine address sync from Hetzner Cloud. The only holder of
provider admin/management keys and of the hcloud token."""

import datetime as dt
import ipaddress
import json
import logging
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request

import boto3

PREFIX = os.environ.get("PREFIX", "llm-gate")
DEFAULT_DAILY_USD = 10.0
DEFAULT_OPENAI_PROJECT_DAILY_USD = 50.0
ORPHAN_GRACE_S = 3600
KEY_TTL = dt.timedelta(days=15)
TOKEN_GRACE = dt.timedelta(hours=float(os.environ.get("TOKEN_GRACE_HOURS", "24")))
PREFIX_LIST_ID = os.environ.get("PREFIX_LIST_ID", "")
HCLOUD_API = os.environ.get("HCLOUD_API", "https://api.hetzner.cloud/v1")
DEVMACHINES_MAX_AGE = dt.timedelta(minutes=float(os.environ.get("DEVMACHINES_MAX_AGE_MIN", "60")))
HOST_ROLE_ARN = os.environ.get("HOST_ROLE_ARN", "")
ROTATOR_ROLE_ARN = os.environ.get("ROTATOR_ROLE_ARN", "")
ROTATION_SCHEDULE = "rate(7 days)"
ROTATE_DESCRIBE_RETRIES, ROTATE_DESCRIBE_DELAY_S = 10, 2.0
IAM_USER_RE = re.compile(r"^[\w+=,.@-]{1,64}$")
EMAIL_RE = re.compile(r"^[a-z0-9._+-]{1,64}@[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$")
STAGES = ("AWSCURRENT", "AWSPREVIOUS", "AWSPENDING")
DEV_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")

log = logging.getLogger()
log.setLevel(logging.INFO)
sm = boto3.client("secretsmanager")
ec2 = boto3.client("ec2")
cw = boto3.client("cloudwatch")


class APIError(Exception):
    def __init__(self, status, body):
        super().__init__(f"HTTP {status}: {body}")
        self.status = status
        self.body = body

    @property
    def code(self):
        try:
            return json.loads(self.body)["error"]["code"]
        except Exception:
            return None


def now():
    return dt.datetime.now(dt.timezone.utc)


def http_json(method, url, key, body=None, query=None):
    if query:
        url += "?" + urllib.parse.urlencode(query, doseq=True)
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raise APIError(e.code, e.read()[:500].decode(errors="replace")) from None


def get_json(secret_id, **kw):
    return json.loads(sm.get_secret_value(SecretId=secret_id, **kw)["SecretString"])


def key_name(dev):
    return f"llm-gate-{dev}-{now():%Y%m%d%H%M%S}"


def rfc3339(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def owned_by(name, dev=None):
    pat = re.escape(dev) if dev else r"[a-z0-9][a-z0-9-]{0,31}"
    return re.fullmatch(rf"llm-gate-{pat}-\d{{14}}", name or "") is not None


# ---- provider drivers ----

class OpenAIDriver:
    name = "openai"
    API = os.environ.get("OPENAI_API", "https://api.openai.com/v1")

    def __init__(self, creds):
        self.akey, self.project = creds["admin_key"], creds["project_id"]

    def _sa(self, suffix=""):
        return f"{self.API}/organization/projects/{self.project}/service_accounts{suffix}"

    def create(self, dev, cfg):
        name = key_name(dev)
        sa = http_json("POST", self._sa(), self.akey, body={"name": name})
        return {"key": sa["api_key"]["value"], "id": sa["id"], "key_id": sa["api_key"]["id"], "name": name}

    def delete(self, kid):
        try:
            http_json("DELETE", self._sa(f"/{kid}"), self.akey)
            return True
        except APIError as e:
            if e.status != 404:
                raise
            return False

    def list_keys(self):
        out, after = [], None
        while True:
            q = {"limit": 100, **({"after": after} if after else {})}
            page = http_json("GET", self._sa(), self.akey, query=q)
            out += [{"id": s["id"], "name": s.get("name", ""), "created": s.get("created_at", 0)} for s in page.get("data", [])]
            if not page.get("has_more") or not page.get("data"):
                return out
            after = page.get("last_id") or page["data"][-1]["id"]

    def test(self, doc, dev):
        # Lambda egress is outside the allowlist: ip_not_authorized proves the key is valid and the allowlist is on.
        try:
            http_json("GET", f"{self.API}/models", doc["key"])
            log.error("ALLOWLIST NOT ENFORCED: openai key for %s works from Lambda egress", dev)
        except APIError as e:
            if e.status == 401 and e.code == "ip_not_authorized":
                return
            raise

    def daily_costs(self, start):
        q = {"start_time": int(start.timestamp()), "bucket_width": "1d", "project_ids": [self.project], "limit": 1}
        per_key, total, ok = {}, 0.0, True
        try:
            page = http_json("GET", f"{self.API}/organization/costs", self.akey, query={**q, "group_by": ["api_key_id"]})
        except APIError as e:
            if e.status != 400:
                raise
            log.warning("costs API rejected group_by=api_key_id, using project total: %s", e.body)
            ok = False
            page = http_json("GET", f"{self.API}/organization/costs", self.akey, query=q)
        for bucket in page.get("data", []):
            for r in bucket.get("results", []):
                v = float((r.get("amount") or {}).get("value") or 0)
                total += v
                if ok and r.get("api_key_id"):
                    per_key[r["api_key_id"]] = per_key.get(r["api_key_id"], 0.0) + v
        return per_key, total, ok


class ForeignKeyError(Exception):
    pass


class ProviderConfigError(Exception):
    pass


class OpenRouterDriver:
    """The management key is organization-wide and other teams' keys live in other workspaces: every change goes
    only to keys whose workspace_id is the gate's own, checked on the key itself right before the change. A key
    outside it is left alone and logged (alarm), so it can neither be touched nor stall rotation or budgets."""
    name = "openrouter"
    API = os.environ.get("OPENROUTER_API", "https://openrouter.ai/api/v1")

    def __init__(self, creds):
        self.mkey, self.workspace = creds["management_key"], creds.get("workspace_id")
        if not self.workspace:
            raise ProviderConfigError("openrouter: workspace_id is required")

    def _own(self, kid):
        """The key's metadata if it exists and is in the gate's workspace, else None."""
        try:
            k = http_json("GET", f"{self.API}/keys/{kid}", self.mkey).get("data") or {}
        except APIError as e:
            if e.status == 404:
                return None
            raise
        if k.get("workspace_id") != self.workspace:
            log.error("OPENROUTER FOREIGN KEY %s is outside workspace %s: left untouched", kid, self.workspace)
            return None
        return k

    def create(self, dev, cfg):
        name = key_name(dev)
        body = {"name": name, "limit": float(cfg.get("daily_usd") or DEFAULT_DAILY_USD), "limit_reset": "daily",
                "expires_at": (now() + KEY_TTL).strftime("%Y-%m-%dT%H:%M:%SZ"), "workspace_id": self.workspace}
        r = http_json("POST", f"{self.API}/keys", self.mkey, body=body)
        if r["data"].get("workspace_id") != self.workspace:
            http_json("DELETE", f"{self.API}/keys/{r['data']['hash']}", self.mkey)
            raise ForeignKeyError(f"openrouter created {name} outside workspace {self.workspace}; deleted it")
        return {"key": r["key"], "id": r["data"]["hash"], "name": name}

    def delete(self, kid):
        if self._own(kid) is None:
            return False
        try:
            http_json("DELETE", f"{self.API}/keys/{kid}", self.mkey)
            return True
        except APIError as e:
            if e.status != 404:
                raise
            return False

    def list_keys(self):
        out, seen, offset = [], set(), 0
        for _ in range(50):
            data = http_json("GET", f"{self.API}/keys", self.mkey,
                             query={"offset": offset, "workspace_id": self.workspace}).get("data", [])
            fresh = [k for k in data if k["hash"] not in seen]
            if not fresh:
                return out
            for k in fresh:
                seen.add(k["hash"])
                if k.get("workspace_id") != self.workspace:
                    continue
                created = k.get("created_at")
                ts = dt.datetime.fromisoformat(created.replace("Z", "+00:00")).timestamp() if created else 0
                out.append({"id": k["hash"], "name": k.get("name", ""), "created": ts})
            offset += len(data)
        return out

    def test(self, doc, dev):
        http_json("GET", f"{self.API}/key", doc["key"])

    def set_limit(self, kid, usd):
        if self._own(kid) is None:
            return False
        http_json("PATCH", f"{self.API}/keys/{kid}", self.mkey, body={"limit": float(usd), "limit_reset": "daily"})
        return True

    def usage_daily(self, kid):
        k = self._own(kid)
        return None if k is None else float(k.get("usage_daily") or 0)

    def workspace_budgets(self):
        r = http_json("GET", f"{self.API}/workspaces/{self.workspace}/budgets", self.mkey)
        return {b["reset_interval"]: b["limit_usd"] for b in r.get("data", [])}

    def set_workspace_budget(self, interval, usd):
        http_json("PUT", f"{self.API}/workspaces/{self.workspace}/budgets/{interval}", self.mkey,
                  body={"limit_usd": float(usd)})

    def credential_expires_at(self):
        return (http_json("GET", f"{self.API}/key", self.mkey).get("data") or {}).get("expires_at")


DRIVERS = {d.name: d for d in (OpenAIDriver, OpenRouterDriver)}


def driver(provider):
    if provider not in DRIVERS:
        raise ValueError(f"unknown provider {provider!r}")
    return DRIVERS[provider](get_json(f"{PREFIX}/admin/{provider}"))


def configured_drivers():
    out = {}
    for p in DRIVERS:
        try:
            out[p] = driver(p)
        except sm.exceptions.ResourceNotFoundException:
            log.info("provider %s not configured", p)
        except ProviderConfigError as e:
            log.error("PROVIDER MISCONFIGURED, skipping %s: %s", p, e)
    return out


# ---- secrets helpers ----

def parse_secret(name):
    """(provider, dev) for an upstream key secret, (None, dev) for a gate token secret."""
    m = re.fullmatch(rf"{re.escape(PREFIX)}/keys/([a-z]+)/([^/]+)", name)
    if m and m.group(1) in DRIVERS and DEV_RE.match(m.group(2)):
        return m.group(1), m.group(2)
    m = re.fullmatch(rf"{re.escape(PREFIX)}/tokens/([^/]+)", name)
    if m and DEV_RE.match(m.group(1)):
        return None, m.group(1)
    raise ValueError(f"not a gate key or token secret: {name}")


def version_doc(secret_id, stage):
    try:
        return get_json(secret_id, VersionStage=stage)
    except sm.exceptions.ResourceNotFoundException:
        return None


def staged_docs(secret_name):
    docs = {}
    for v in sm.list_secret_version_ids(SecretId=secret_name, IncludeDeprecated=False)["Versions"]:
        if set(v.get("VersionStages", [])) & set(STAGES):
            try:
                docs[v["VersionId"]] = get_json(secret_name, VersionId=v["VersionId"])
            except Exception as e:
                log.warning("cannot read %s %s: %s", secret_name, v["VersionId"], e)
    return docs


def key_secrets(provider):
    """Key secrets of developers that currently hold the provider; keys of anyone else count as orphans."""
    devs = get_json(f"{PREFIX}/clients").get("devs", {})
    return [f"{PREFIX}/keys/{provider}/{d}" for d, c in sorted(devs.items()) if provider in (c.get("providers") or {})]


def client_cfg(dev, provider):
    try:
        return get_json(f"{PREFIX}/clients").get("devs", {}).get(dev, {}).get("providers", {}).get(provider) or {}
    except sm.exceptions.ResourceNotFoundException:
        return {}


# ---- Secrets Manager rotation ----

def rotate(event):
    arn, token, step = event["SecretId"], event["ClientRequestToken"], event["Step"]
    meta = sm.describe_secret(SecretId=arn)
    # With RotateImmediately Secrets Manager can invoke us before DescribeSecret shows the new version (or that
    # rotation is enabled); failing then only produced a retry and a false rotator-errors alarm, so wait for it.
    for _ in range(ROTATE_DESCRIBE_RETRIES):
        if token in meta["VersionIdsToStages"]:
            break
        time.sleep(ROTATE_DESCRIBE_DELAY_S)
        meta = sm.describe_secret(SecretId=arn)
    provider, dev = parse_secret(meta["Name"])
    stages = meta["VersionIdsToStages"]
    if token not in stages:
        raise ValueError("unknown version token")
    if "AWSCURRENT" in stages[token]:
        return
    if "AWSPENDING" not in stages[token]:
        raise ValueError("version not pending")
    if step == "createSecret":
        if provider:
            create_secret(arn, token, provider, dev)
        else:
            create_token(arn, token, dev)
    elif step == "testSecret":
        doc = get_json(arn, VersionId=token, VersionStage="AWSPENDING")
        if provider:
            driver(provider).test(doc, dev)
            log.info("new %s key for %s passed test", provider, dev)
        else:
            check_token(doc, dev)
    elif step == "finishSecret":
        current = next((v for v, s in stages.items() if "AWSCURRENT" in s), None)
        sm.update_secret_version_stage(SecretId=arn, VersionStage="AWSCURRENT", MoveToVersionId=token,
                                       RemoveFromVersionId=current)
        log.info("rotation finished for %s/%s", provider or "token", dev)


def create_secret(arn, token, provider, dev):
    try:
        sm.get_secret_value(SecretId=arn, VersionId=token, VersionStage="AWSPENDING")
        return
    except sm.exceptions.ResourceNotFoundException:
        pass
    d = driver(provider)
    current = version_doc(arn, "AWSCURRENT") or {}
    previous = version_doc(arn, "AWSPREVIOUS") or {}
    # The key superseded one rotation ago has had a full period of grace; retire it now.
    if previous.get("id") and previous.get("id") != current.get("id"):
        d.delete(previous["id"])
    doc = d.create(dev, client_cfg(dev, provider))
    doc.update(provider=provider, dev=dev, created=now().isoformat())
    sm.put_secret_value(SecretId=arn, ClientRequestToken=token, SecretString=json.dumps(doc),
                        VersionStages=["AWSPENDING"])
    log.info("created %s key %s (%s) for %s", provider, doc["id"], doc["name"], dev)


def token_doc(dev, grace):
    t = now()
    return {"token": f"lgt_{dev}_{secrets.token_hex(32)}", "dev": dev, "created": rfc3339(t),
            "prev_valid_until": rfc3339(t + grace)}


def check_token(doc, dev):
    if not re.fullmatch(rf"lgt_{re.escape(dev)}_[0-9a-f]{{64}}", doc.get("token") or ""):
        raise ValueError(f"malformed gate token for {dev}")


def create_token(arn, token, dev):
    try:
        sm.get_secret_value(SecretId=arn, VersionId=token, VersionStage="AWSPENDING")
        return
    except sm.exceptions.ResourceNotFoundException:
        pass
    doc = token_doc(dev, TOKEN_GRACE)
    sm.put_secret_value(SecretId=arn, ClientRequestToken=token, SecretString=json.dumps(doc),
                        VersionStages=["AWSPENDING"])
    log.info("created gate token for %s, previous valid until %s", dev, doc["prev_valid_until"])


# ---- provisioning: only the rotator creates key/token secrets and their resource policies ----

def lock_policy(user_arn=None):
    """Deny reads to everyone but the gate roles (and the developer's IAM user for a token)."""
    if not HOST_ROLE_ARN or not ROTATOR_ROLE_ARN:
        raise RuntimeError("HOST_ROLE_ARN/ROTATOR_ROLE_ARN not configured")
    readers = [HOST_ROLE_ARN, ROTATOR_ROLE_ARN] + ([user_arn] if user_arn else [])
    stmts = [{"Sid": "OnlyNamedReaders", "Effect": "Deny", "Principal": "*",
              "Action": "secretsmanager:GetSecretValue", "Resource": "*",
              "Condition": {"ArnNotEquals": {"aws:PrincipalArn": readers}}}]
    if user_arn:
        stmts.insert(0, {"Sid": "DeveloperReadsOwnToken", "Effect": "Allow", "Principal": {"AWS": user_arn},
                         "Action": ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"],
                         "Resource": "*"})
    return json.dumps({"Version": "2012-10-17", "Statement": stmts})


def user_arn(iam_user):
    if not iam_user or not IAM_USER_RE.match(iam_user):
        raise ValueError("bad iam_user")
    return f"arn:aws:iam::{ROTATOR_ROLE_ARN.split(':')[4]}:user/{iam_user}"


def ensure_secret(name, placeholder, tags, function_arn, reader=None):
    """Create (or adopt) a rotated secret, lock it, and start its first rotation if it never had one."""
    try:
        sm.create_secret(Name=name, SecretString=json.dumps(placeholder),
                         Tags=[{"Key": "app", "Value": PREFIX}] + [{"Key": k, "Value": v} for k, v in tags.items()])
        created = True
    except sm.exceptions.ResourceExistsException:
        created = False
    sm.put_resource_policy(SecretId=name, ResourcePolicy=lock_policy(reader), BlockPublicPolicy=True)
    if not sm.describe_secret(SecretId=name).get("RotationEnabled"):
        sm.rotate_secret(SecretId=name, RotationLambdaARN=function_arn,
                         RotationRules={"ScheduleExpression": ROTATION_SCHEDULE}, RotateImmediately=True)
    return created


def provision(dev, iam_user, providers, function_arn):
    out = {"dev": dev, "token": ensure_secret(f"{PREFIX}/tokens/{dev}", {"token": ""}, {"dev": dev}, function_arn,
                                              reader=user_arn(iam_user)), "keys": {}}
    for p in providers:
        out["keys"][p] = ensure_secret(f"{PREFIX}/keys/{p}/{dev}", {"key": ""}, {"dev": dev, "provider": p},
                                       function_arn)
    log.info("provision %s", json.dumps(out))
    return out


def set_token_reader(dev, iam_user):
    """Hand the token secret to another IAM user. The token is reissued without grace at the same time, so the new
    reader never holds a token the previous owner was using (and the previous owner notices)."""
    sm.put_resource_policy(SecretId=f"{PREFIX}/tokens/{dev}", ResourcePolicy=lock_policy(user_arn(iam_user)),
                           BlockPublicPolicy=True)
    r = reissue_token(dev, 0)
    return {"dev": dev, "iam_user": iam_user, "token_reissued": True, "prev_valid_until": r["prev_valid_until"]}


def deprovision(dev, provider=None):
    names = [f"{PREFIX}/keys/{provider}/{dev}"] if provider else \
        [f"{PREFIX}/keys/{p}/{dev}" for p in DRIVERS] + [f"{PREFIX}/tokens/{dev}"]
    deleted = []
    for name in names:
        # A forced delete reports success even for a missing secret, so check existence first.
        try:
            sm.describe_secret(SecretId=name)
        except sm.exceptions.ResourceNotFoundException:
            continue
        sm.delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True)
        deleted.append(name)
    log.info("deprovision %s: %s", dev, deleted)
    return {"dev": dev, "deleted_secrets": deleted}


# ---- scheduled / operator actions ----

def reissue_token(dev, grace_hours):
    """Replace the gate token now; with grace 0 the old one stops working at the gate's next refresh."""
    name = f"{PREFIX}/tokens/{dev}"
    stages = sm.describe_secret(SecretId=name).get("VersionIdsToStages", {})
    # A leftover AWSPENDING would let a late finishSecret promote a pre-incident token or block the next rotation.
    for vid, st in stages.items():
        if "AWSPENDING" in st:
            sm.update_secret_version_stage(SecretId=name, VersionStage="AWSPENDING", RemoveFromVersionId=vid)
    doc = token_doc(dev, dt.timedelta(hours=grace_hours))
    sm.put_secret_value(SecretId=name, SecretString=json.dumps(doc))
    log.info("reissued gate token for %s, previous valid until %s", dev, doc["prev_valid_until"])
    return {"dev": dev, "prev_valid_until": doc["prev_valid_until"]}


def hcloud_servers(token):
    out, page = {}, 1
    for _ in range(20):
        r = http_json("GET", f"{HCLOUD_API}/servers", token, query={"page": page, "per_page": 50})
        for s in r.get("servers", []):
            ip = ((s.get("public_net") or {}).get("ipv4") or {}).get("ip")
            if ip:
                out[s["name"]] = {"ipv4": ip, "id": s["id"]}
        page = ((r.get("meta") or {}).get("pagination") or {}).get("next_page")
        if not page:
            return out
    raise RuntimeError("hcloud pagination did not end")


def sync_prefix_list(wanted):
    """Make the security group's prefix list hold exactly the bound dev machine addresses."""
    pl = ec2.describe_managed_prefix_lists(PrefixListIds=[PREFIX_LIST_ID])["PrefixLists"][0]
    have = {e["Cidr"] for e in ec2.get_managed_prefix_list_entries(PrefixListId=PREFIX_LIST_ID)["Entries"]}
    add, remove = sorted(set(wanted) - have), sorted(have - set(wanted))
    if add or remove:
        kw = {}
        if add:
            kw["AddEntries"] = [{"Cidr": c, "Description": wanted[c]} for c in add]
        if remove:
            kw["RemoveEntries"] = [{"Cidr": c} for c in remove]
        ec2.modify_managed_prefix_list(PrefixListId=PREFIX_LIST_ID, CurrentVersion=pl["Version"], **kw)
    return {"added": add, "removed": remove}


def netbird_get(api, token, path):
    req = urllib.request.Request(api.rstrip("/") + path, headers={"Authorization": f"Token {token}",
                                                                  "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        raise APIError(e.code, e.read()[:300].decode(errors="replace")) from None


def sync_netbird(devs):
    """Peer IPv4s of the NetBird device groups bound to developers (clients.devs[dev].netbird_group)."""
    try:
        cfg = get_json(f"{PREFIX}/netbird")
    except sm.exceptions.ResourceNotFoundException:
        return {"skipped": "netbird token not configured"}
    wanted = sorted({c["netbird_group"] for c in devs.values() if c.get("netbird_group")})
    groups = {g["name"]: g for g in netbird_get(cfg["api"], cfg["token"], "/groups")}
    peers = {p["id"]: p for p in netbird_get(cfg["api"], cfg["token"], "/peers")}
    out, missing = {}, []
    for name in wanted:
        if name not in groups:
            missing.append(name)
            continue
        ips = set()
        for ref in groups[name].get("peers") or []:
            ip = (peers.get(ref.get("id")) or {}).get("ip")
            if ip and ipaddress.ip_address(ip).version == 4:
                ips.add(ip)
        out[name] = sorted(ips)
    sm.put_secret_value(SecretId=f"{PREFIX}/netbird-peers", SecretString=json.dumps(
        {"groups": out, "synced_at": rfc3339(now())}, sort_keys=True))
    if missing:
        log.warning("netbird groups bound to developers not found: %s", ", ".join(missing))
    return {"groups": {k: len(v) for k, v in out.items()}, "missing": missing}


def sync_devmachines():
    devs = get_json(f"{PREFIX}/clients").get("devs", {})
    # NetBird first: an hcloud outage below must not stop the NetBird bindings from refreshing.
    nb = sync_netbird(devs)
    try:
        token = get_json(f"{PREFIX}/hcloud")["token"]
    except sm.exceptions.ResourceNotFoundException:
        return {"skipped": "hcloud token not configured", "netbird": nb}
    try:
        old_doc = get_json(f"{PREFIX}/devmachines")
    except sm.exceptions.ResourceNotFoundException:
        old_doc = {}
    try:
        servers = hcloud_servers(token)
    except Exception:
        synced = old_doc.get("synced_at")
        age = now() - dt.datetime.fromisoformat(synced.replace("Z", "+00:00")) if synced else None
        if PREFIX_LIST_ID and (age is None or age > DEVMACHINES_MAX_AGE):
            log.error("hcloud unreachable and last sync is %s old: closing the dev machine prefix list", age)
            sync_prefix_list({})
        raise
    changed = old_doc.get("servers") != servers
    # Written on every sync: the gate stops trusting the mapping once synced_at is too old.
    sm.put_secret_value(SecretId=f"{PREFIX}/devmachines", SecretString=json.dumps(
        {"servers": servers, "synced_at": rfc3339(now())}, sort_keys=True))
    wanted, missing = {}, []
    for dev, c in sorted(devs.items()):
        for name in c.get("hcloud") or []:
            if name in servers:
                wanted[f"{servers[name]['ipv4']}/32"] = f"{dev} {name}"[:255]
            else:
                missing.append(f"{dev}:{name}")
    if missing:
        log.warning("hcloud servers bound to developers not found: %s", ", ".join(missing))
    result = {"servers": len(servers), "changed": changed, "bound": sorted(wanted.values()), "missing": missing,
              "prefix_list": sync_prefix_list(wanted) if PREFIX_LIST_ID else {"skipped": "PREFIX_LIST_ID unset"},
              "netbird": nb}
    log.info("sync_devmachines %s", json.dumps(result))
    return result


def directory_policy(readers):
    """The developers' IAM users may read the directory; everyone else but the rotator is denied, even with broad
    identity-based Secrets Manager permissions."""
    if not ROTATOR_ROLE_ARN:
        raise RuntimeError("ROTATOR_ROLE_ARN not configured")
    stmts = [{"Sid": "OnlyNamedReaders", "Effect": "Deny", "Principal": "*",
              "Action": "secretsmanager:GetSecretValue", "Resource": "*",
              "Condition": {"ArnNotEquals": {"aws:PrincipalArn": [ROTATOR_ROLE_ARN] + sorted(readers)}}}]
    if readers:
        stmts.insert(0, {"Sid": "DevelopersReadDirectory", "Effect": "Allow", "Principal": {"AWS": sorted(readers)},
                         "Action": "secretsmanager:GetSecretValue", "Resource": "*"})
    return {"Version": "2012-10-17", "Statement": stmts}


def canonical_policy(doc):
    """Order-insensitive form of a policy: AWS may return a one-element list as a string and reorder entries."""
    def norm(v):
        if isinstance(v, dict):
            return {k: norm(x) for k, x in sorted(v.items())}
        if isinstance(v, list):
            return sorted((norm(x) for x in v), key=lambda x: json.dumps(x, sort_keys=True))
        return v

    def as_list(v):
        return v if isinstance(v, list) else [v]

    if not doc:
        return None
    doc = json.loads(doc) if isinstance(doc, str) else doc
    stmts = []
    for st in as_list(doc.get("Statement") or []):
        st = dict(st)
        for k in ("Action", "Resource"):
            if k in st:
                st[k] = as_list(st[k])
        if isinstance(st.get("Principal"), dict):
            st["Principal"] = {k: as_list(v) for k, v in st["Principal"].items()}
        if "Condition" in st:
            st["Condition"] = {op: {k: as_list(v) for k, v in kv.items()} for op, kv in st["Condition"].items()}
        stmts.append(st)
    return norm({"Version": doc.get("Version"), "Statement": stmts})


def sync_directory():
    """Email -> developer lookup for llm-gate-agent. Only the developers' IAM users may read it; a wrong entry
    can only point someone at a token secret their IAM user cannot read."""
    devs = get_json(f"{PREFIX}/clients").get("devs", {})
    name = f"{PREFIX}/directory"
    emails = {dev: (c.get("email") or "").lower() for dev, c in devs.items()}
    entries, skipped = {}, []
    for dev, c in sorted(devs.items()):
        email, iam_user = emails[dev], c.get("iam_user") or ""
        if not email:
            continue
        # An email shared by two developers is ambiguous: leave it out for both.
        if not EMAIL_RE.match(email) or not IAM_USER_RE.match(iam_user) or list(emails.values()).count(email) > 1:
            skipped.append(dev)
            continue
        entries[email] = {"dev": dev, "iam_user": iam_user}
    doc = json.dumps({"devs": entries}, sort_keys=True)
    try:
        changed = sm.get_secret_value(SecretId=name)["SecretString"] != doc
    except sm.exceptions.ResourceNotFoundException:
        changed = True
    if changed:
        sm.put_secret_value(SecretId=name, SecretString=doc)
    want = directory_policy({user_arn(e["iam_user"]) for e in entries.values()})
    # The whole policy is compared, so an edited Effect, Action or Condition is repaired too.
    have = sm.get_resource_policy(SecretId=name).get("ResourcePolicy")
    policy_changed = canonical_policy(have) != canonical_policy(want)
    if policy_changed:
        sm.put_resource_policy(SecretId=name, ResourcePolicy=json.dumps(want), BlockPublicPolicy=True)
    if skipped:
        log.warning("directory: skipped developers with a bad or duplicate email or iam_user: %s", ", ".join(skipped))
    result = {"entries": len(entries), "changed": changed, "policy_changed": policy_changed, "skipped": skipped}
    log.info("sync_directory %s", json.dumps(result))
    return result


def revoke(dev, provider=None, only_previous=False):
    out = {}
    for p, d in configured_drivers().items():
        if provider and p != provider:
            continue
        name = f"{PREFIX}/keys/{p}/{dev}"
        ids = set()
        if only_previous:
            prev, cur = version_doc(name, "AWSPREVIOUS") or {}, version_doc(name, "AWSCURRENT") or {}
            if prev.get("id") and prev.get("id") != cur.get("id"):
                ids.add(prev["id"])
        else:
            try:
                ids |= {doc["id"] for doc in staged_docs(name).values() if doc.get("id")}
            except sm.exceptions.ResourceNotFoundException:
                pass
            ids |= {k["id"] for k in d.list_keys() if owned_by(k["name"], dev)}
        out[p] = [kid for kid in sorted(ids) if d.delete(kid)]
    return {"dev": dev, "deleted": out}


def reconcile():
    out = {}
    cutoff = now().timestamp() - ORPHAN_GRACE_S
    for p, d in configured_drivers().items():
        known = set()
        for name in key_secrets(p):
            try:
                known |= {doc["id"] for doc in staged_docs(name).values() if doc.get("id")}
            except sm.exceptions.ResourceNotFoundException:
                pass
        deleted = []
        for k in d.list_keys():
            if owned_by(k["name"]) and k["id"] not in known and k["created"] < cutoff and d.delete(k["id"]):
                deleted.append(k["id"])
        out[p] = deleted
    return {"deleted_orphans": out}


def apply_limits(dev, provider):
    if provider != "openrouter":
        return {"skipped": "provider limits are enforced by usage_check"}
    d = driver(provider)
    usd = float(client_cfg(dev, provider).get("daily_usd") or DEFAULT_DAILY_USD)
    name = f"{PREFIX}/keys/{provider}/{dev}"
    ids = {doc["id"] for doc in staged_docs(name).values() if doc.get("id")}
    patched = [kid for kid in sorted(ids) if d.set_limit(kid, usd)]
    return {"dev": dev, "provider": provider, "daily_usd": usd, "keys": patched}


def usage_check(dry_run=False):
    drivers = configured_drivers()
    clients = get_json(f"{PREFIX}/clients")
    devs = clients.get("devs", {})
    t = now()
    start = t.replace(hour=0, minute=0, second=0, microsecond=0)
    until = (start + dt.timedelta(days=1)).isoformat()

    spend = {}
    old = get_json(f"{PREFIX}/blocks").get("blocked", {})
    blocked = {k: b for k, b in old.items()
               if b.get("manual") and k.split(":")[0] in devs and (not b.get("until") or b["until"] > t.isoformat())}

    if "openai" in drivers:
        per_key, total, per_key_ok = drivers["openai"].daily_costs(start)
        limit_p = float(clients.get("openai_project_daily_usd") or DEFAULT_OPENAI_PROJECT_DAILY_USD)
        for dev, c in devs.items():
            cfg = (c.get("providers") or {}).get("openai")
            if cfg is None:
                continue
            try:
                docs = staged_docs(f"{PREFIX}/keys/openai/{dev}").values()
            except sm.exceptions.ResourceNotFoundException:
                docs = []
            usd = round(sum(per_key.get(d.get("key_id"), 0.0) for d in docs), 4)
            spend.setdefault(dev, {})["openai"] = usd
            k = f"{dev}:openai"
            if k in blocked or dev in blocked:
                continue
            limit = float(cfg.get("daily_usd") or DEFAULT_DAILY_USD)
            if per_key_ok and usd >= limit:
                blocked[k] = {"reason": f"openai daily budget ${limit:g} reached", "until": until}
            elif total >= limit_p:
                blocked[k] = {"reason": f"openai project daily budget ${limit_p:g} reached", "until": until}
        spend["_openai_project_total"] = round(total, 4)
        spend["_openai_per_key_supported"] = per_key_ok

    if "openrouter" in drivers:
        for dev, c in devs.items():
            if "openrouter" not in (c.get("providers") or {}):
                continue
            # Display only (OpenRouter enforces the key limit and the workspace budget itself): a failure here must
            # not discard the OpenAI budget blocks computed above. None = spend unavailable, not zero.
            try:
                cur = version_doc(f"{PREFIX}/keys/openrouter/{dev}", "AWSCURRENT") or {}
                if not cur.get("id"):
                    continue
                usd = drivers["openrouter"].usage_daily(cur["id"])
            except Exception as e:
                log.error("openrouter usage for %s failed: %s", dev, e)
                usd = None
            spend.setdefault(dev, {})["openrouter"] = usd

    changed = blocked != old
    if not dry_run:
        # An operator may have blocked someone while costs were being fetched: keep the manual blocks of the
        # latest version and replace only the budget blocks this run computed.
        latest = get_json(f"{PREFIX}/blocks").get("blocked", {})
        manual = {k: b for k, b in latest.items()
                  if b.get("manual") and k.split(":")[0] in devs and (not b.get("until") or b["until"] > t.isoformat())}
        blocked = {**{k: b for k, b in blocked.items() if not b.get("manual")}, **manual}
        changed = blocked != latest
        if changed:
            sm.put_secret_value(SecretId=f"{PREFIX}/blocks", SecretString=json.dumps({"blocked": blocked}, sort_keys=True))
    result = {"date": start.date().isoformat(), "spend_usd": spend, "blocked": sorted(blocked),
              "changed": changed, "dry_run": dry_run}
    log.info("usage_check %s", json.dumps(result))
    return result


NO_EXPIRY_DAYS = 3650


def check_credentials():
    """Publishes days until each provider's admin/management key expires (metric AdminKeyDaysLeft); the alarms
    fire 7, 3 and 1 day before. A key the provider rejects counts as expired."""
    out, failed = {}, []
    for p in DRIVERS:
        try:
            d = driver(p)
        except sm.exceptions.ResourceNotFoundException:
            continue
        fn = getattr(d, "credential_expires_at", None)
        if fn is None:
            continue
        try:
            exp = fn()
            days = NO_EXPIRY_DAYS if not exp else \
                (dt.datetime.fromisoformat(exp.replace("Z", "+00:00")) - now()).total_seconds() / 86400
        except APIError as e:
            if e.status not in (401, 403):
                failed.append(f"{p}: {e}")
                continue
            exp, days = None, 0.0
        days = max(days, 0.0)
        cw.put_metric_data(Namespace="llm-gate", MetricData=[{
            "MetricName": "AdminKeyDaysLeft", "Dimensions": [{"Name": "Provider", "Value": p}],
            "Value": round(days, 3), "Unit": "None"}])
        out[p] = {"expires_at": exp, "days_left": round(days, 2)}
    log.info("check_credentials %s", json.dumps(out))
    if failed:
        raise RuntimeError("check_credentials failed: " + "; ".join(failed))
    return out


BUDGET_INTERVALS = ("daily", "weekly", "monthly", "lifetime")


def api_message(e):
    try:
        return str(json.loads(e.body)["error"]["message"])[:300]
    except Exception:
        return f"HTTP {e.status}"


def openrouter_budget(interval=None, usd=None):
    """The gate workspace's native OpenRouter budgets; sets one when interval and usd are given. Failures come back
    as data, not as a Lambda error: a dashboard typo or a missing provider must not trip the rotator-errors alarm."""
    try:
        d = driver("openrouter")
    except (sm.exceptions.ResourceNotFoundException, ProviderConfigError):
        return {"configured": False, "error": "openrouter is not configured (gatectl init-provider openrouter)"}
    try:
        if interval is not None:
            d.set_workspace_budget(interval, usd)
            log.info("openrouter workspace budget %s set to $%g", interval, usd)
        return {"configured": True, "workspace_id": d.workspace, "budgets_usd": d.workspace_budgets()}
    except APIError as e:
        log.warning("openrouter budget %s failed: %s", interval or "read", e)
        return {"configured": True, "workspace_id": d.workspace, "error": "OpenRouter: " + api_message(e)}


def handler(event, context=None):
    if "Step" in event:
        return rotate(event)
    action = event.get("action")
    if action in ("usage_check", "reconcile", "sync_devmachines", "sync_directory"):
        try:
            get_json(f"{PREFIX}/clients")
        except sm.exceptions.ResourceNotFoundException:
            return {"skipped": "clients not initialized"}
    if action == "usage_check":
        return usage_check(dry_run=bool(event.get("dry_run")))
    if action == "reconcile":
        return reconcile()
    if action == "sync_devmachines":
        return sync_devmachines()
    if action == "sync_directory":
        return sync_directory()
    if action == "check_credentials":
        return check_credentials()
    if action == "openrouter_budget":
        interval, usd = event.get("interval"), event.get("usd")
        if interval is not None:
            if interval not in BUDGET_INTERVALS or isinstance(usd, bool) or not isinstance(usd, (int, float)) \
                    or not 0 < usd <= 100000:
                raise ValueError("bad interval or usd")
        return openrouter_budget(interval, usd)
    dev, provider = event.get("dev"), event.get("provider")
    if action in ("provision", "set_token_reader", "deprovision"):
        if not dev or not DEV_RE.match(dev):
            raise ValueError("bad dev")
        if action == "provision":
            providers = event.get("providers") or []
            if not isinstance(providers, list) or any(p not in DRIVERS for p in providers):
                raise ValueError("bad providers")
            return provision(dev, event.get("iam_user"), providers, context.invoked_function_arn)
        if action == "set_token_reader":
            return set_token_reader(dev, event.get("iam_user"))
        if provider is not None and provider not in DRIVERS:
            raise ValueError("bad provider")
        return deprovision(dev, provider)
    if action == "reissue_token":
        grace = float(event.get("grace_hours") or 0)
        if not dev or not DEV_RE.match(dev) or not 0 <= grace <= 168:
            raise ValueError("bad dev or grace_hours")
        return reissue_token(dev, grace)
    if action in ("revoke", "revoke_previous", "apply_limits"):
        if not dev or not DEV_RE.match(dev):
            raise ValueError("bad dev")
        if provider is not None and provider not in DRIVERS:
            raise ValueError("bad provider")
        if action == "apply_limits":
            return apply_limits(dev, provider)
        return revoke(dev, provider, only_previous=action == "revoke_previous")
    raise ValueError(f"unknown action {action!r}")
