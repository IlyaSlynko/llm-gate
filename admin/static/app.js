"use strict";
(function () {
  const S = { csrf: "", ov: null, usage: null, health: null, providers: ["openai", "openrouter"], timer: null, orb: null, orbSeq: 0 };
  const ORB_PERIODS = { daily: "per day", weekly: "per week", monthly: "per month", lifetime: "lifetime" };
  const $ = (sel, root) => (root || document).querySelector(sel);

  // Every value from the server goes through textContent; nothing is parsed as HTML.
  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") n.className = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? "" : String(v));
    }
    for (const k of kids.flat()) {
      if (k === null || k === undefined || k === false) continue;
      n.append(k instanceof Node ? k : document.createTextNode(String(k)));
    }
    return n;
  }
  const closeMenus = () => document.querySelectorAll("details.menu[open]").forEach((m) => { m.open = false; });
  const chip = (text, kind) => el("span", { class: "chip" + (kind ? " " + kind : "") }, text);

  function toast(msg, bad) {
    const t = $("#toast");
    t.textContent = msg;
    t.className = "show" + (bad ? " bad" : "");
    clearTimeout(t._h);
    t._h = setTimeout(() => { t.className = ""; }, bad ? 7000 : 3500);
  }

  async function api(path, opts) {
    const r = await fetch(path, Object.assign({ credentials: "same-origin", headers: {} }, opts));
    if (r.status === 401) {
      location.href = "/auth/login?next=" + encodeURIComponent("/");
      throw new Error("login required");
    }
    let body = null;
    try { body = await r.json(); } catch (e) { /* non-JSON error */ }
    if (!r.ok) throw new Error((body && (body.error || body.message)) || ("HTTP " + r.status));
    return body;
  }

  async function act(action, args, okText) {
    const body = await api("/api/action", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": S.csrf },
      body: JSON.stringify({ action, args: args || {} }),
    });
    if (okText) toast(okText);
    return body.result;
  }

  // ---- time helpers ----
  function ago(iso) {
    if (!iso) return null;
    const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
    if (s < 90) return Math.round(s) + " s";
    if (s < 5400) return Math.round(s / 60) + " min";
    if (s < 172800) return Math.round(s / 3600) + " h";
    return Math.round(s / 86400) + " d";
  }
  const fmtTime = (ms) => new Date(ms).toLocaleTimeString("en-GB", { hour12: false });
  const fmtDateTime = (ms) => new Date(ms).toLocaleString("en-GB", { hour12: false, day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });

  function secretState(d, what) {
    if (!d || !d.exists) return chip(what + ": none", "bad");
    if (!d.issued) return chip(what + (d.pending ? ": issuing" : ": not issued"), "warn");
    return chip(what + ": " + ago(d.last_rotated), d.pending ? "warn" : "ok");
  }

  // ---- status strip ----
  function stat(k, v, s, kind) {
    return el("div", { class: "stat" + (kind ? " " + kind : "") }, el("div", { class: "k" }, k), el("div", { class: "v" }, v), s ? el("div", { class: "s" }, s) : null);
  }
  function renderStrip() {
    const ov = S.ov, h = S.health;
    const items = [];
    if (h) {
      const age = (Date.now() - h._ts) / 1000;
      items.push(stat("Gate", age < 180 ? "up" : "no heartbeat", "heartbeat " + ago(new Date(h._ts).toISOString()) + " ago · config " + h.config_age_s + " s old", age < 180 ? null : "bad"));
      items.push(stat("Without token", String(h.devs_without_token), "from cache: " + h.token_fallbacks, h.devs_without_token || h.token_fallbacks ? "warn" : null));
      items.push(stat("In flight", String(h.inflight ?? "—"), "concurrent requests"));
    } else {
      items.push(stat("Gate", "no data", "no health heartbeat in 15 minutes", "warn"));
    }
    const synced = ov.devmachines_synced_at;
    const syncAge = synced ? (Date.now() - new Date(synced).getTime()) / 1000 : Infinity;
    items.push(stat("Dev machines", Object.keys(ov.servers || {}).length + " in hcloud", synced ? "synced " + ago(synced) + " ago" : (ov.hcloud_configured ? "not synced yet" : "hcloud token not set"), syncAge > 3600 ? "bad" : null));
    const ready = S.providers.filter((p) => ov.providers[p]);
    items.push(stat("Providers", ready.length + " of " + S.providers.length,
      S.providers.map((p) => p + (ov.providers[p] ? " ✓" : " not set")).join(" · "), ready.length < S.providers.length ? "warn" : null));
    items.push(stat("OpenAI limit", "$" + (ov.openai_project_daily_usd || 50), "per day for the project"));
    $("#strip").replaceChildren(...items);
  }

  // ---- developers ----
  function spend(dev) {
    if (!S.usage) return el("span", { class: "muted" }, "—");
    const u = (S.usage.spend_usd || {})[dev] || {};
    const parts = Object.entries(u).map(([p, v]) => v == null ? p + ": no data" : p + " $" + Number(v).toFixed(2));
    return parts.length ? parts.join(", ") : el("span", { class: "muted" }, "$0");
  }

  function devRow(d) {
    const access = el("td", {},
      d.machines.map((m) => el("div", {}, m.name, " ", el("span", { class: m.ipv4 ? "sub mono" : "sub" }, m.ipv4 || "not in hcloud"))),
      d.netbird_group ? el("div", { class: "sub" }, "NetBird ", el("span", { class: "mono" }, d.netbird_group),
        " · " + (d.netbird_devices ?? 0) + " devices") : null,
      d.peers.map((p) => el("div", { class: "sub" }, "NetBird ", el("span", { class: "mono" }, p))));
    const provs = el("td", {}, Object.keys(d.providers).length ? Object.entries(d.providers).map(([p, c]) =>
      el("div", {}, p + " · $" + c.daily_usd + "/day ", secretState(c.key, "key"))) : el("span", { class: "muted" }, "none granted"));
    const status = [];
    if (d.disabled) status.push(chip("disabled", "bad"));
    for (const [k, b] of Object.entries(d.blocks)) status.push(chip((k.includes(":") ? k.split(":")[1] + ": " : "") + "blocked", "bad"));
    if (!status.length) status.push(chip("ok", "ok"));
    const blockTitle = Object.entries(d.blocks).map(([k, b]) => k + " — " + b.reason).join("\n");

    const menu = el("details", { class: "menu" }, el("summary", {}, "Actions"), el("div", {},
      el("button", { type: "button", onclick: () => openDev(d) }, "Edit"),
      el("button", { type: "button", onclick: () => openBlock(d) }, "Block…"),
      Object.keys(d.blocks).map((k) => el("button", { type: "button", onclick: () => unblock(k) }, "Unblock " + k)),
      el("button", { type: "button", onclick: () => reissue(d) }, "Reissue token…"),
      Object.keys(d.providers).map((p) => el("button", { type: "button", onclick: () => rotateKey(d.dev, p) }, "Rotate " + p + " key")),
      Object.keys(d.providers).map((p) => el("button", { type: "button", onclick: () => revokePrev(d.dev, p) }, "Delete previous " + p + " key…")),
      el("hr"),
      el("button", { type: "button", class: "bad", onclick: () => removeDev(d) }, "Remove developer…")));
    menu.addEventListener("toggle", () => {
      if (!menu.open) return;
      document.querySelectorAll("details.menu[open]").forEach((m) => { if (m !== menu) m.open = false; });
      // The table scrolls horizontally, so the menu is fixed-positioned next to its button instead of absolute.
      const box = menu.querySelector("div"), r = menu.querySelector("summary").getBoundingClientRect();
      const h = box.offsetHeight, w = box.offsetWidth;
      box.style.top = (r.bottom + 4 + h > innerHeight ? Math.max(8, r.top - h - 4) : r.bottom + 4) + "px";
      box.style.left = Math.max(8, Math.min(innerWidth - w - 8, r.right - w)) + "px";
    });

    return el("tr", { "data-dev": d.dev },
      el("td", {}, el("strong", {}, d.dev), el("div", { class: "sub" }, "IAM " + (d.iam_user || "—")),
        d.email ? el("div", { class: "sub" }, d.email) : null),
      access, provs,
      el("td", { class: "num" }, spend(d.dev)),
      el("td", { class: "num" }, d.rpm + " rpm", el("div", { class: "sub" }, d.concurrency + " concurrent")),
      el("td", {}, secretState(d.token, "token")),
      el("td", { title: blockTitle || null }, status),
      el("td", {}, menu));
  }

  function renderDevs() {
    const q = $("#dev-filter").value.trim().toLowerCase();
    const rows = S.ov.devs.filter((d) => !q || d.dev.includes(q) || (d.iam_user || "").toLowerCase().includes(q) || (d.email || "").includes(q)).map(devRow);
    $("#devs tbody").replaceChildren(...rows);
    $("#devs-empty").hidden = S.ov.devs.length > 0;
    const sel = $("#rq-dev"), cur = sel.value;
    sel.replaceChildren(el("option", { value: "" }, "all"), ...S.ov.devs.map((d) => el("option", { value: d.dev }, d.dev)));
    sel.value = cur;
  }

  function renderBlocks() {
    const rows = Object.entries(S.ov.blocks).map(([k, b]) => el("tr", {},
      el("td", { class: "mono" }, k), el("td", { class: "wrap" }, b.reason),
      el("td", {}, b.until ? new Date(b.until).toLocaleString("en-GB", { hour12: false }) : "indefinite"),
      el("td", {}, b.by || (b.manual ? "—" : "Lambda (budget)")),
      el("td", {}, el("button", { type: "button", onclick: () => unblock(k) }, "Unblock"))));
    $("#blocks tbody").replaceChildren(...rows);
    $("#blocks-empty").hidden = rows.length > 0;
  }

  function renderSettings() {
    $("#form-limit").usd.value = S.ov.openai_project_daily_usd || 50;
    $("#creds").replaceChildren(
      ...S.providers.map((p) => el("li", {}, p + ": ", S.ov.providers[p] ? chip("set", "ok") : chip("not set — gatectl init-provider " + p, "warn"))),
      el("li", {}, "hcloud: ", S.ov.hcloud_configured ? chip("set", "ok") : chip("not set — gatectl init-hcloud", "warn")));
  }

  function renderOrb() {
    const f = $("#form-orb");
    const b = S.orb && S.orb.budgets_usd;
    let items;
    if (!S.orb) items = [el("li", { class: "muted" }, "loading…")];
    else if (S.orb.error) items = [el("li", {}, chip("no data: " + S.orb.error, "warn"))];
    else if (!Object.keys(b).length) items = [el("li", { class: "muted" }, "no budget set")];
    else items = Object.keys(ORB_PERIODS).filter((k) => k in b).map((k) => el("li", {}, "$" + b[k] + " " + ORB_PERIODS[k]));
    $("#orb-current").replaceChildren(...items);
    f.querySelector("button").disabled = !b;
    if (b && f.interval.value in b) f.usd.value = b[f.interval.value];
  }
  async function loadOrb() {
    // A newer read or a save bumps orbSeq; an older response must not overwrite the newer state.
    const seq = ++S.orbSeq;
    if (!S.ov.providers.openrouter) {
      S.orb = { configured: false, error: "OpenRouter not set — gatectl init-provider openrouter" };
      renderOrb();
      return;
    }
    S.orb = null; renderOrb();
    let res;
    try { res = await api("/api/openrouter-budget"); } catch (e) { res = { error: e.message }; }
    if (seq !== S.orbSeq) return;
    S.orb = res;
    renderOrb();
  }

  async function loadState() {
    const st = await api("/api/state");
    S.csrf = st.csrf;
    S.providers = st.provider_names;
    S.ov = st;
    $("#me").textContent = st.me.name;
    renderDevs(); renderBlocks(); renderSettings(); renderStrip();
  }
  async function loadHealth() {
    try { S.health = (await api("/api/health")).health; } catch (e) { S.health = null; }
    if (S.ov) renderStrip();
  }
  async function loadUsage(btn) {
    if (btn) btn.disabled = true;
    try {
      S.usage = await api("/api/usage");
      renderDevs();
      if (btn) toast("Spend refreshed");
    } catch (e) { toast("Spend: " + e.message, true); }
    finally { if (btn) btn.disabled = false; }
  }

  // ---- requests, events, audit ----
  async function loadRequests() {
    const p = new URLSearchParams({ minutes: $("#rq-min").value });
    if ($("#rq-dev").value) p.set("dev", $("#rq-dev").value);
    if ($("#rq-denied").checked) p.set("denied", "1");
    try {
      const [rq, ev] = await Promise.all([api("/api/requests?" + p), api("/api/events?minutes=" + $("#rq-min").value)]);
      $("#requests tbody").replaceChildren(...rq.events.map((e) => el("tr", {},
        el("td", { class: "num" }, fmtTime(e._ts)), el("td", {}, e.dev || "—"), el("td", {}, e.provider || "—"),
        el("td", { class: "wrap mono" }, (e.method || "") + " " + (e.path || "")),
        el("td", { class: "wrap" }, e.model || ""),
        el("td", { class: "num s" + String(e.status || 0)[0] }, String(e.status || ""), e.deny ? el("div", { class: "sub" }, e.deny) : null),
        el("td", { class: "num" }, e.dur_ms ?? ""), el("td", { class: "num" }, e.bytes ?? ""),
        el("td", { class: "mono sub" }, String(e.peer || "").replace(/:\d+$/, "")))));
      $("#requests-empty").hidden = rq.events.length > 0;
      $("#events tbody").replaceChildren(...ev.events.map((e) => {
        const extra = Object.entries(e).filter(([k]) => !["time", "level", "msg", "_ts"].includes(k)).map(([k, v]) => k + "=" + (typeof v === "object" ? JSON.stringify(v) : v)).join("  ");
        return el("tr", {}, el("td", { class: "num" }, fmtDateTime(e._ts)), el("td", {}, chip(e.level, e.level === "ERROR" ? "bad" : "warn")), el("td", {}, e.msg), el("td", { class: "wrap mono sub" }, extra));
      }));
      $("#events-empty").hidden = ev.events.length > 0;
    } catch (e) { toast("Requests: " + e.message, true); }
  }

  async function loadAudit() {
    try {
      const a = await api("/api/audit");
      $("#audit tbody").replaceChildren(...a.events.map((e) => el("tr", {},
        el("td", { class: "num" }, fmtDateTime(e._ts)), el("td", {}, e.user || "—"),
        el("td", {}, (e.action || e.event) + (e.event === "action_started" ? " (started)" : "")),
        el("td", { class: "wrap mono sub" }, e.args ? JSON.stringify(e.args) : (e.reason || "")),
        el("td", {}, e.ok === false ? chip(e.error || "error", "bad") : e.event === "login_denied" || e.event === "login_failed" ? chip("denied", "bad") : e.event === "action_started" ? chip("…", "") : chip("ok", "ok")))));
      $("#audit-empty").hidden = a.events.length > 0;
    } catch (e) { toast("Audit log: " + e.message, true); }
  }

  // ---- dialogs ----
  function dialogSubmit(dlg, form, errEl, run) {
    form.onsubmit = async (ev) => {
      if (ev.submitter && ev.submitter.value === "cancel") return;
      ev.preventDefault();
      const btn = ev.submitter;
      btn.disabled = true;
      errEl.textContent = "";
      try {
        await run();
        dlg.close();
        await loadState();
      } catch (e) { errEl.textContent = e.message; }
      finally { btn.disabled = false; }
    };
  }

  function openDev(d) {
    closeMenus();
    const dlg = $("#dlg-dev"), f = $("#form-dev"), editing = !!d;
    f.reset();
    delete f.dataset.revokeOk;
    delete f.dataset.iamOk;
    $("#dev-err").textContent = "";
    $("#dev-title").textContent = editing ? "Edit " + d.dev : "New developer";
    f.dev.value = editing ? d.dev : "";
    f.dev.readOnly = editing;
    f.iam_user.value = editing ? d.iam_user || "" : "";
    f.email.value = editing ? d.email || "" : "";
    f.peers.value = editing ? d.peers.join(", ") : "";
    f.netbird_group.value = editing ? d.netbird_group || "" : "";
    f.rpm.value = editing ? d.rpm : 60;
    f.concurrency.value = editing ? d.concurrency : 4;
    $("#dev-disabled-wrap").hidden = !editing;
    f.disabled.checked = editing && d.disabled;
    const bound = new Set(editing ? d.machines.map((m) => m.name) : []);
    const names = Array.from(new Set([...Object.keys(S.ov.servers || {}), ...bound])).sort();
    $("#dev-machines").replaceChildren(...(names.length ? names.map((n) => el("label", { class: "check mach" },
      el("input", { type: "checkbox", name: "m", value: n, checked: bound.has(n) }),
      el("span", {}, n, el("span", { class: "sub mono" }, (S.ov.servers[n] || {}).ipv4 || "not in hcloud")))) : [el("span", { class: "muted" }, "no dev machines")]));
    $("#dev-providers").replaceChildren(...S.providers.map((p) => {
      const has = editing && d.providers[p];
      return el("div", { class: "p" }, el("label", { class: "check" }, el("input", { type: "checkbox", name: "prov", value: p, checked: !!has }), p),
        el("input", { type: "number", name: "usd_" + p, min: "0.5", step: "0.5", value: has ? has.daily_usd : 10, "aria-label": p + " $ per day" }));
    }));
    dialogSubmit(dlg, f, $("#dev-err"), async () => {
      const machines = Array.from(f.querySelectorAll('input[name="m"]:checked')).map((i) => i.value);
      const provs = Array.from(f.querySelectorAll('input[name="prov"]:checked')).map((i) => i.value);
      const usd = (p) => Number(f["usd_" + p].value);
      if (!editing) {
        const same = provs.length ? usd(provs[0]) : 10;
        await act("add_dev", { dev: f.dev.value.trim(), iam_user: f.iam_user.value.trim(), hcloud: machines, peers: f.peers.value,
          netbird_group: f.netbird_group.value.trim(), email: f.email.value.trim(),
          providers: provs, daily_usd: same, rpm: Number(f.rpm.value), concurrency: Number(f.concurrency.value) });
        for (const p of provs.slice(1)) if (usd(p) !== same) await act("set_dev", { dev: f.dev.value.trim(), provider: p, daily_usd: usd(p) });
        toast(f.dev.value + " added: the token and keys are being issued");
        return;
      }
      const dropped = S.providers.filter((p) => d.providers[p] && !provs.includes(p));
      if (dropped.length && f.dataset.revokeOk !== dropped.join(",")) {
        f.dataset.revokeOk = dropped.join(",");
        throw new Error("This revokes " + dropped.join(", ") + ": the keys will be deleted at the provider. Press Save again to confirm.");
      }
      const args = { dev: d.dev };
      if (f.iam_user.value.trim() !== (d.iam_user || "")) args.iam_user = f.iam_user.value.trim();
      if (f.peers.value.split(",").map((s) => s.trim()).filter(Boolean).join(",") !== d.peers.join(",")) args.peers = f.peers.value;
      if (machines.join(",") !== d.machines.map((m) => m.name).sort().join(",")) args.hcloud = machines;
      if (f.netbird_group.value.trim() !== (d.netbird_group || "")) args.netbird_group = f.netbird_group.value.trim();
      if (f.email.value.trim().toLowerCase() !== (d.email || "")) args.email = f.email.value.trim();
      if (Number(f.rpm.value) !== d.rpm) args.rpm = Number(f.rpm.value);
      if (Number(f.concurrency.value) !== d.concurrency) args.concurrency = Number(f.concurrency.value);
      if (f.disabled.checked !== d.disabled) args.disabled = f.disabled.checked;
      if (args.iam_user && f.dataset.iamOk !== args.iam_user) {
        f.dataset.iamOk = args.iam_user;
        throw new Error("Changing the IAM user reissues the token of " + d.dev + ": the old one stops working within a minute, and only " + args.iam_user + " can read the new one. Press Save again to confirm.");
      }
      if (Object.keys(args).length > 1) await act("set_dev", args);
      for (const p of S.providers) {
        const had = !!d.providers[p], want = provs.includes(p);
        if (want && !had) await act("grant", { dev: d.dev, provider: p, daily_usd: usd(p) });
        else if (!want && had) await act("revoke_provider", { dev: d.dev, provider: p });
        else if (want && had && usd(p) !== d.providers[p].daily_usd) await act("set_dev", { dev: d.dev, provider: p, daily_usd: usd(p) });
      }
      toast(d.dev + ": saved");
    });
    dlg.showModal();
    (editing ? f.iam_user : f.dev).focus();
  }

  function openBlock(d) {
    closeMenus();
    const dlg = $("#dlg-block"), f = $("#form-block");
    f.reset();
    $("#block-err").textContent = "";
    $("#block-dev").textContent = d.dev;
    f.provider.replaceChildren(el("option", { value: "" }, "all providers"), ...Object.keys(d.providers).map((p) => el("option", { value: p }, p + " only")));
    dialogSubmit(dlg, f, $("#block-err"), async () => {
      const args = { dev: d.dev, reason: f.reason.value.trim() };
      if (f.provider.value) args.provider = f.provider.value;
      if (f.hours.value) args.hours = Number(f.hours.value);
      await act("block", args, d.dev + " blocked");
    });
    dlg.showModal();
  }

  function confirmDlg(title, text, extra, run) {
    closeMenus();
    const dlg = $("#dlg-confirm"), f = $("#form-confirm");
    $("#confirm-title").textContent = title;
    $("#confirm-text").textContent = text;
    $("#confirm-extra").replaceChildren(...(extra ? [extra] : []));
    $("#confirm-err").textContent = "";
    dialogSubmit(dlg, f, $("#confirm-err"), run);
    dlg.showModal();
  }

  async function unblock(key) {
    const [dev, provider] = key.split(":");
    try {
      await act("unblock", provider ? { dev, provider } : { dev }, key + ": unblocked");
      await loadState();
    } catch (e) { toast(e.message, true); }
  }

  function reissue(d) {
    const sel = el("select", { name: "grace" }, el("option", { value: "0" }, "now: the old one stops working within a minute"), el("option", { value: "24" }, "gradually: the old one works for 24 more hours"));
    confirmDlg("Reissue token for " + d.dev, "The developer has to fetch the token again (llm-gate-agent does it automatically, or run llm-gate-env " + d.dev + ").", el("label", {}, "Old token", sel),
      async () => {
        const r = await act("reissue_token", { dev: d.dev, grace_hours: Number(sel.value) });
        toast("New token issued; the old one is valid until " + new Date(r.prev_valid_until).toLocaleString("en-GB", { hour12: false }));
      });
  }

  async function rotateKey(dev, provider) {
    try {
      await act("rotate_key", { dev, provider }, "Rotation of the " + provider + " key for " + dev + " started");
      await loadState();
    } catch (e) { toast(e.message, true); }
  }

  function revokePrev(dev, provider) {
    confirmDlg("Delete previous " + provider + " key", "Deletes at the provider the key of " + dev + " that the last rotation replaced. Do it at least 2 minutes after the rotation, once the gate has switched to the new key.", null,
      async () => { const r = await act("revoke_previous", { dev, provider }); toast("Deleted: " + JSON.stringify(r.deleted)); });
  }

  function removeDev(d) {
    const inp = el("input", { name: "confirm", autocomplete: "off", placeholder: d.dev });
    confirmDlg("Remove " + d.dev, "Deletes the token, the provider keys and the secrets. This cannot be undone. Type the developer name to confirm.", inp,
      async () => {
        if (inp.value.trim() !== d.dev) throw new Error("the name does not match");
        await act("remove_dev", { dev: d.dev }, d.dev + " removed");
      });
  }

  // ---- tabs and wiring ----
  function showTab(name) {
    document.querySelectorAll(".tabs button").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.tab === name)));
    document.querySelectorAll("[data-panel]").forEach((p) => { p.hidden = p.dataset.panel !== name; });
    history.replaceState(null, "", "#" + name);
    if (name === "requests") loadRequests();
    if (name === "audit") loadAudit();
    if (name === "settings") loadOrb();
  }

  function wire() {
    document.querySelectorAll(".tabs button").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));
    $("#btn-add").addEventListener("click", () => openDev(null));
    $("#btn-usage").addEventListener("click", (e) => loadUsage(e.currentTarget));
    $("#btn-sync").addEventListener("click", async (e) => {
      e.currentTarget.disabled = true;
      try { const r = await act("sync"); toast("Dev machines in hcloud: " + r.servers + (r.missing.length ? "; not found: " + r.missing.join(", ") : "")); await loadState(); }
      catch (err) { toast(err.message, true); } finally { e.target.disabled = false; }
    });
    $("#btn-reconcile").addEventListener("click", async (e) => {
      e.currentTarget.disabled = true;
      try { const r = await act("reconcile"); toast("Orphans deleted: " + JSON.stringify(r.deleted_orphans)); }
      catch (err) { toast(err.message, true); } finally { e.target.disabled = false; }
    });
    $("#form-limit").addEventListener("submit", async (e) => {
      e.preventDefault();
      try { await act("project_limit", { usd: Number(e.target.usd.value) }, "Limit saved"); await loadState(); }
      catch (err) { toast(err.message, true); }
    });
    $("#form-orb").interval.addEventListener("change", (e) => {
      const b = S.orb && S.orb.budgets_usd;
      e.target.form.usd.value = b && e.target.value in b ? b[e.target.value] : "";
    });
    $("#form-orb").addEventListener("submit", async (e) => {
      e.preventDefault();
      const f = e.target, btn = f.querySelector("button");
      btn.disabled = true;
      const seq = ++S.orbSeq;
      try {
        const res = await act("openrouter_budget", { interval: f.interval.value, usd: Number(f.usd.value) }, "OpenRouter budget saved");
        if (seq === S.orbSeq) S.orb = res;
      } catch (err) { toast(err.message, true); }
      finally { renderOrb(); }
    });
    $("#dev-filter").addEventListener("input", renderDevs);
    ["#rq-dev", "#rq-min", "#rq-denied"].forEach((s) => $(s).addEventListener("change", loadRequests));
    $("#rq-reload").addEventListener("click", loadRequests);
    $("#rq-auto").addEventListener("change", (e) => {
      clearInterval(S.timer);
      if (e.target.checked) S.timer = setInterval(() => { if (!$('[data-panel="requests"]').hidden) loadRequests(); }, 15000);
    });
    document.addEventListener("click", (e) => {
      document.querySelectorAll("details.menu[open]").forEach((m) => { if (!m.contains(e.target)) m.open = false; });
    });
    window.addEventListener("resize", closeMenus);
    document.addEventListener("scroll", (e) => { if (!(e.target.closest && e.target.closest("details.menu"))) closeMenus(); }, true);
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeMenus(); });
  }

  document.addEventListener("DOMContentLoaded", async () => {
    wire();
    try {
      await loadState();
    } catch (e) {
      toast("Could not load state: " + e.message, true);
      return;
    }
    const tab = location.hash.slice(1);
    showTab(["devs", "requests", "blocks", "audit", "settings"].includes(tab) ? tab : "devs");
    loadHealth();
    loadUsage(null);
    setInterval(loadHealth, 60000);
  });
})();
