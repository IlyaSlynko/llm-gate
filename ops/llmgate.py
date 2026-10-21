"""Operator operations on llm-gate state, shared by gatectl and the admin dashboard.

Nothing here reads upstream keys or gate tokens: key/token secrets and their resource policies are created and
deleted by the rotator Lambda (actions provision / set_token_reader / deprovision)."""

import datetime as dt
import ipaddress
import json
import math
import re

from botocore.config import Config

PREFIX = "llm-gate"
FUNCTION = "llm-gate-rotator"
PROVIDERS = ("openai", "openrouter")
DEV_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
IAM_USER_RE = re.compile(r"^[\w+=,.@-]{1,64}$")
HCLOUD_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
NB_GROUP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
EMAIL_RE = re.compile(r"^[a-z0-9._+-]{1,64}@[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$")
DEFAULT_DAILY_USD = 10.0


class OpsError(Exception):
    pass


class Conflict(OpsError):
    pass


def now():
    return dt.datetime.now(dt.timezone.utc)


def check_dev(dev):
    if not isinstance(dev, str) or not DEV_RE.match(dev):
        raise OpsError(f"bad developer name {dev!r}: lowercase letters, digits, dashes, up to 32")


def check_provider(p):
    if p not in PROVIDERS:
        raise OpsError(f"unknown provider {p!r}; known: {', '.join(PROVIDERS)}")


def check_iam_user(u):
    if not isinstance(u, str) or not IAM_USER_RE.match(u):
        raise OpsError(f"bad IAM user name {u!r}")


def as_list(v):
    if v is None:
        return []
    if isinstance(v, str):
        return [x.strip() for x in v.split(",") if x.strip()]
    if isinstance(v, list) and all(isinstance(x, str) for x in v):
        return [x.strip() for x in v if x.strip()]
    raise OpsError("expected a list of strings")


def parse_peers(v):
    peers = as_list(v)
    for p in peers:
        try:
            ipaddress.ip_address(p)
        except ValueError:
            raise OpsError(f"bad NetBird peer address {p!r}") from None
    return peers


def parse_machines(v):
    names = as_list(v)
    for n in names:
        if not HCLOUD_NAME_RE.match(n):
            raise OpsError(f"bad hcloud server name {n!r}")
    return names


def parse_email(v):
    v = (v or "").strip().lower()
    if v and not EMAIL_RE.match(v):
        raise OpsError(f"bad email {v!r}")
    return v


def email_taken(cl, email, dev):
    """Another developer already uses this email (the agent finds the token by it, so it must be unique)."""
    if email:
        for other, d in cl.get("devs", {}).items():
            if other != dev and (d.get("email") or "").lower() == email:
                raise OpsError(f"email {email} already belongs to {other}")


def parse_nb_group(v):
    v = (v or "").strip()
    if v and not NB_GROUP_RE.match(v):
        raise OpsError(f"bad NetBird group name {v!r}")
    return v


def positive(v, name, cast=float, maximum=None):
    if isinstance(v, bool):
        raise OpsError(f"{name} must be a number")
    try:
        x = cast(v)
    except (TypeError, ValueError, OverflowError):
        raise OpsError(f"{name} must be a number") from None
    if not math.isfinite(x) or x <= 0 or (maximum is not None and x > maximum):
        raise OpsError(f"{name} out of range")
    return x


class Ops:
    def __init__(self, session, rotator_timeout=130):
        self.sm = session.client("secretsmanager")
        # No automatic retries: a timed-out invoke may still be running, and a retry would repeat the action.
        self.lam = session.client("lambda", config=Config(read_timeout=rotator_timeout, connect_timeout=5,
                                                          retries={"total_max_attempts": 1, "mode": "standard"}))

    # ---- secrets ----

    def load(self, name):
        r = self.sm.get_secret_value(SecretId=f"{PREFIX}/{name}")
        return json.loads(r["SecretString"]), r["VersionId"]

    def get(self, name):
        return self.load(name)[0]

    def save(self, name, doc):
        """Write `doc`; return (new version, version now AWSCURRENT, version it pushed to AWSPREVIOUS)."""
        sid = f"{PREFIX}/{name}"
        new = self.sm.put_secret_value(SecretId=sid, SecretString=json.dumps(doc, sort_keys=True, indent=1,
                                                                          allow_nan=False))["VersionId"]
        stages = self.sm.describe_secret(SecretId=sid).get("VersionIdsToStages", {})
        current = next((v for v, st in stages.items() if "AWSCURRENT" in st), None)
        previous = next((v for v, st in stages.items() if "AWSPREVIOUS" in st), None)
        return new, current, previous

    def edit(self, name, fn, attempts=4):
        """Read-modify-write. Secrets Manager has no compare-and-swap, so after writing we look at what we replaced.
        If another writer slipped in between our read and our write, their version is now AWSPREVIOUS: re-read it
        and re-apply our change on top. If someone wrote after us, they replaced our version and merge themselves."""
        doc, base = self.load(name)
        result = fn(doc)
        for _ in range(attempts):
            new, current, previous = self.save(name, doc)
            if current != new or previous == base:
                return result
            r = self.sm.get_secret_value(SecretId=f"{PREFIX}/{name}", VersionId=previous)
            doc, base = json.loads(r["SecretString"]), new
            result = fn(doc)
        raise Conflict(f"{PREFIX}/{name} keeps changing concurrently; reload and check the result")

    def invoke(self, payload):
        r = self.lam.invoke(FunctionName=FUNCTION, Payload=json.dumps(payload).encode())
        body = json.loads(r["Payload"].read() or b"null")
        if r.get("FunctionError"):
            msg = body.get("errorMessage") if isinstance(body, dict) else body
            raise OpsError(f"rotator {payload.get('action')}: {msg}")
        return body

    def describe(self, name):
        try:
            d = self.sm.describe_secret(SecretId=f"{PREFIX}/{name}")
        except self.sm.exceptions.ResourceNotFoundException:
            return {"exists": False}
        stages = d.get("VersionIdsToStages", {})
        pending = any("AWSPENDING" in st and "AWSCURRENT" not in st for st in stages.values())
        last = d.get("LastRotatedDate")
        return {"exists": True, "rotation": bool(d.get("RotationEnabled")), "pending": pending,
                "issued": last is not None,
                "last_rotated": last.isoformat() if last else None,
                "last_changed": d["LastChangedDate"].isoformat() if d.get("LastChangedDate") else None,
                "current": next((v for v, st in stages.items() if "AWSCURRENT" in st), None)}

    def configured(self, name):
        try:
            versions = self.sm.list_secret_version_ids(SecretId=f"{PREFIX}/{name}")["Versions"]
        except self.sm.exceptions.ResourceNotFoundException:
            return False
        return any("AWSCURRENT" in v.get("VersionStages", []) for v in versions)

    # ---- developers ----

    def _dev(self, cl, dev):
        check_dev(dev)
        d = cl.get("devs", {}).get(dev)
        if d is None:
            raise OpsError(f"no such developer {dev}")
        return d

    def add_dev(self, dev, iam_user, hcloud=None, peers=None, providers=(), daily_usd=DEFAULT_DAILY_USD,
                rpm=60, concurrency=4, netbird_group=None, email=None):
        check_dev(dev)
        check_iam_user(iam_user)
        providers = as_list(list(providers) if not isinstance(providers, str) else providers)
        for p in providers:
            check_provider(p)
        peers, machines, nb_group = parse_peers(peers), parse_machines(hcloud), parse_nb_group(netbird_group)
        email = parse_email(email)
        if not peers and not machines and not nb_group:
            raise OpsError("bind the developer to a NetBird device group, NetBird peers and/or hcloud dev machines")
        entry = {"iam_user": iam_user, "peers": peers, "hcloud": machines,
                 **({"netbird_group": nb_group} if nb_group else {}),
                 **({"email": email} if email else {}),
                 "rpm": int(positive(rpm, "rpm", int, 10000)),
                 "concurrency": int(positive(concurrency, "concurrency", int, 256)),
                 "providers": {p: {"daily_usd": positive(daily_usd, "daily_usd", float, 10000)} for p in providers}}

        def same(d):
            return (d.get("iam_user"), sorted(d.get("peers", [])), sorted(d.get("hcloud", [])),
                    d.get("netbird_group", ""), d.get("email", ""), sorted(d.get("providers", {})))

        def add(cl):
            email_taken(cl, email, dev)
            cur = cl.setdefault("devs", {}).get(dev)
            if cur is not None:
                # Retrying the same add after a failed provisioning repairs it instead of failing.
                if same(cur) != same(entry):
                    raise OpsError(f"{dev} already exists with other settings; use set_dev")
                return True
            cl["devs"][dev] = entry
            return False
        repaired = self.edit("clients", add)
        r = self.invoke({"action": "provision", "dev": dev, "iam_user": iam_user, "providers": providers})
        sync = self.invoke({"action": "sync_devmachines"}) if machines else None
        directory = self.invoke({"action": "sync_directory"}) if email else None
        return {"dev": dev, "repaired": repaired, "provision": r, "sync": sync, "directory": directory}

    def grant(self, dev, provider, daily_usd=DEFAULT_DAILY_USD):
        check_provider(provider)
        usd = positive(daily_usd, "daily_usd", float, 10000)

        def g(cl):
            d = self._dev(cl, dev)
            repaired = provider in d.setdefault("providers", {})
            if not repaired:
                d["providers"][provider] = {"daily_usd": usd}
            return d["iam_user"], repaired
        iam_user, repaired = self.edit("clients", g)
        r = self.invoke({"action": "provision", "dev": dev, "iam_user": iam_user, "providers": [provider]})
        return {"dev": dev, "provider": provider, "repaired": repaired, "provision": r}

    def revoke_provider(self, dev, provider):
        check_provider(provider)
        self.edit("clients", lambda cl: self._dev(cl, dev).get("providers", {}).pop(provider, None))
        r = self.invoke({"action": "revoke", "dev": dev, "provider": provider})
        d = self.invoke({"action": "deprovision", "dev": dev, "provider": provider})
        return {"dev": dev, "provider": provider, "deleted_keys": r["deleted"], **d}

    def remove_dev(self, dev):
        check_dev(dev)

        def rm(cl):
            return cl.get("devs", {}).pop(dev, None) is not None
        existed = self.edit("clients", rm)
        r = self.invoke({"action": "revoke", "dev": dev})
        d = self.invoke({"action": "deprovision", "dev": dev})
        s = self.invoke({"action": "sync_devmachines"})
        directory = self.invoke({"action": "sync_directory"})
        return {"dev": dev, "existed": existed, "deleted_keys": r["deleted"], **d, "sync": s, "directory": directory}

    def set_dev(self, dev, peers=None, hcloud=None, iam_user=None, rpm=None, concurrency=None, provider=None,
                daily_usd=None, disabled=None, netbird_group=None, email=None):
        if iam_user is not None:
            check_iam_user(iam_user)
        if email is not None:
            email = parse_email(email)
        if daily_usd is not None:
            check_provider(provider)
            daily_usd = positive(daily_usd, "daily_usd", float, 10000)
        changes = {}

        def s(cl):
            d = self._dev(cl, dev)
            if peers is not None:
                d["peers"] = changes["peers"] = parse_peers(peers)
            if hcloud is not None:
                d["hcloud"] = changes["hcloud"] = parse_machines(hcloud)
            if netbird_group is not None:
                g = changes["netbird_group"] = parse_nb_group(netbird_group)
                if g:
                    d["netbird_group"] = g
                else:
                    d.pop("netbird_group", None)
            if not d.get("peers") and not d.get("hcloud") and not d.get("netbird_group"):
                raise OpsError("a developer needs a NetBird device group, a NetBird peer or a dev machine")
            if rpm is not None:
                d["rpm"] = changes["rpm"] = int(positive(rpm, "rpm", int, 10000))
            if concurrency is not None:
                d["concurrency"] = changes["concurrency"] = int(positive(concurrency, "concurrency", int, 256))
            if daily_usd is not None:
                if provider not in d.get("providers", {}):
                    raise OpsError(f"{dev} has no {provider}; grant it first")
                d["providers"][provider]["daily_usd"] = changes["daily_usd"] = daily_usd
            if disabled is not None:
                if disabled:
                    d["disabled"] = True
                else:
                    d.pop("disabled", None)
                changes["disabled"] = bool(disabled)
            if iam_user is not None:
                d["iam_user"] = changes["iam_user"] = iam_user
            if email is not None:
                email_taken(cl, email, dev)
                changes["email"] = email
                if email:
                    d["email"] = email
                else:
                    d.pop("email", None)
        self.edit("clients", s)
        out = {"dev": dev, "changed": changes}
        if iam_user is not None:
            out["token_reader"] = self.invoke({"action": "set_token_reader", "dev": dev, "iam_user": iam_user})
        if daily_usd is not None and provider == "openrouter":
            out["limits"] = self.invoke({"action": "apply_limits", "dev": dev, "provider": "openrouter"})
        if hcloud is not None or netbird_group is not None:
            out["sync"] = self.invoke({"action": "sync_devmachines"})
        if email is not None or iam_user is not None:
            out["directory"] = self.invoke({"action": "sync_directory"})
        return out

    def project_limit(self, usd):
        usd = positive(usd, "usd", float, 100000)

        def s(cl):
            cl["openai_project_daily_usd"] = usd
        self.edit("clients", s)
        return {"openai_project_daily_usd": usd}

    def openrouter_budget(self, interval=None, usd=None):
        """Native budget of the gate's OpenRouter workspace: shows all, or sets one interval."""
        if (interval is None) != (usd is None):
            raise OpsError("give both interval and usd, or neither")
        payload = {"action": "openrouter_budget"}
        if interval is not None:
            if interval not in ("daily", "weekly", "monthly", "lifetime"):
                raise OpsError("interval is daily, weekly, monthly or lifetime")
            payload.update(interval=interval, usd=positive(usd, "usd", float, 100000))
        r = self.invoke(payload)
        if interval is not None and r.get("error"):
            raise OpsError(r["error"])
        return r

    # ---- blocks ----

    def block(self, dev, provider=None, reason="", hours=None, by=None):
        self._dev(self.get("clients"), dev)
        if provider:
            check_provider(provider)
        reason = (reason or "").strip()
        if not reason or len(reason) > 200:
            raise OpsError("a reason (up to 200 characters) is required")
        key = f"{dev}:{provider}" if provider else dev
        entry = {"reason": f"manual: {reason}", "manual": True}
        if by:
            entry["by"] = by
        if hours:
            entry["until"] = (now() + dt.timedelta(hours=positive(hours, "hours", float, 24 * 365))).isoformat()

        def b(doc):
            doc.setdefault("blocked", {})[key] = entry
        self.edit("blocks", b)
        return {"blocked": key, **entry}

    def unblock(self, dev, provider=None):
        check_dev(dev)
        if provider:
            check_provider(provider)
        key = f"{dev}:{provider}" if provider else dev
        return {"unblocked": key, "was_blocked": self.edit("blocks", lambda doc: doc.get("blocked", {}).pop(key, None) is not None)}

    # ---- tokens and keys ----

    def reissue_token(self, dev, grace_hours=0.0):
        check_dev(dev)
        self._dev(self.get("clients"), dev)
        g = float(grace_hours or 0)
        if not 0 <= g <= 168:
            raise OpsError("grace_hours must be within 0..168")
        return self.invoke({"action": "reissue_token", "dev": dev, "grace_hours": g})

    def rotate_key(self, dev, provider):
        check_dev(dev)
        check_provider(provider)
        name = f"{PREFIX}/keys/{provider}/{dev}"
        before = self.describe(f"keys/{provider}/{dev}")
        if not before["exists"]:
            raise OpsError(f"{dev} has no {provider} key")
        if before["pending"]:
            raise OpsError("a rotation is already in progress")
        self.sm.rotate_secret(SecretId=name)
        return {"dev": dev, "provider": provider, "previous_version": before["current"]}

    def revoke_previous(self, dev, provider):
        check_dev(dev)
        check_provider(provider)
        return self.invoke({"action": "revoke_previous", "dev": dev, "provider": provider})

    def sync(self):
        return self.invoke({"action": "sync_devmachines"})

    def reconcile(self):
        return self.invoke({"action": "reconcile"})

    def usage(self):
        return self.invoke({"action": "usage_check", "dry_run": True})

    # ---- overview ----

    def overview(self):
        cl = self.get("clients")
        blocked = self.get("blocks").get("blocked", {})
        try:
            dm = self.get("devmachines")
        except self.sm.exceptions.ResourceNotFoundException:
            dm = {}
        servers = dm.get("servers", {})
        try:
            nb = self.get("netbird-peers")
        except self.sm.exceptions.ResourceNotFoundException:
            nb = {}
        nb_groups = nb.get("groups", {})
        devs = []
        for dev, d in sorted(cl.get("devs", {}).items()):
            devs.append({
                "dev": dev, "iam_user": d.get("iam_user"), "email": d.get("email"), "peers": d.get("peers", []),
                "machines": [{"name": m, "ipv4": servers.get(m, {}).get("ipv4")} for m in d.get("hcloud", [])],
                "netbird_group": d.get("netbird_group"),
                "netbird_devices": len(nb_groups.get(d.get("netbird_group"), [])) if d.get("netbird_group") else None,
                "rpm": d.get("rpm", 60), "concurrency": d.get("concurrency", 4), "disabled": bool(d.get("disabled")),
                "token": self.describe(f"tokens/{dev}"),
                "providers": {p: {"daily_usd": cfg.get("daily_usd", DEFAULT_DAILY_USD),
                                  "key": self.describe(f"keys/{p}/{dev}")}
                              for p, cfg in sorted(d.get("providers", {}).items())},
                "blocks": {k: v for k, v in blocked.items() if k.split(":")[0] == dev},
            })
        return {"devs": devs, "blocks": blocked, "servers": servers, "devmachines_synced_at": dm.get("synced_at"),
                "netbird_synced_at": nb.get("synced_at"),
                "openai_project_daily_usd": cl.get("openai_project_daily_usd"),
                "providers": {p: self.configured(f"admin/{p}") for p in PROVIDERS},
                "hcloud_configured": self.configured("hcloud")}
