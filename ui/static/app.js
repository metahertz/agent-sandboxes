"use strict";

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

const POOL_HASH = "#~keys";
const SETTINGS_HASH = "#~settings";
const IMPORT_HASH = "#~import";
const HOST_HASH = "#~host";
const WORKERS_HASH = "#~workers";
const GUIDE_HASH = "#~hermes-setup";
const OVERVIEW_HASH = "#~overview";
const VIEW_OF_HASH = { [OVERVIEW_HASH]: "fleet", [POOL_HASH]: "pool", [SETTINGS_HASH]: "settings", [IMPORT_HASH]: "import", [HOST_HASH]: "host", [WORKERS_HASH]: "workers",
  [GUIDE_HASH]: "guide" };
const PAGES = { fleet: "#fleet", pool: "#pool", import: "#import", host: "#host", workers: "#workers", settings: "#settings", guide: "#guide" };   // view -> section
const state = {
  workspaces: [],
  view: VIEW_OF_HASH[location.hash] || (location.hash ? "ws" : "fleet"),   // no hash -> fleet overview is the landing
  selected: VIEW_OF_HASH[location.hash] ? null : decodeURIComponent(location.hash.slice(1)) || null,
  tab: "claude",
  filesPath: {},          // per-workspace current folder in the Files tab
  frameFor: {},           // tab -> workspace its sandbox iframe is showing
};
const shareSeen = { guests: "" };   // the Share tab reloads when its workspace's guests change

// ------------------------------------------------------------------ API

class NetError extends Error {}     // the host didn't answer (vs. answered with an error)

async function api(method, path, body, { timeout = 0 } = {}) {
  const opts = { method, headers: { "X-Requested-With": "sbui" } };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const ctl = timeout ? new AbortController() : null;
  const timer = ctl && setTimeout(() => ctl.abort(), timeout);
  if (ctl) opts.signal = ctl.signal;
  let res;
  try {
    res = await fetch(`/api/${path}`, opts);
  } catch (e) {
    const err = new NetError(e.name === "AbortError" ? `The host didn't answer in ${timeout / 1000} s`
      : navigator.onLine === false ? "You're offline" : "Can't reach the host");
    if (!timeout) setTimeout(refresh, 0);    // an action failed: the poll checks now, and says so up top
    throw err;
  } finally {
    clearTimeout(timer);
  }
  noteVersion(res.headers.get("x-aio-ui"));
  if (res.status === 401) { location.reload(); throw new Error("Signed out"); }
  const data = res.headers.get("content-type")?.includes("json") ? await res.json() : { error: await res.text() };
  if (!res.ok || data.ok === false) {
    const err = new Error(data.error || data.log || `HTTP ${res.status}`);
    err.data = data;
    err.status = res.status;
    throw err;
  }
  return data;
}

// Edits that widen what an agent can reach (ui/netpolicy.py lint): shown, and
// the risky ones need a second yes. Resolves true to go ahead.
function confirmWarnings(warnings, what = "This change") {
  return new Promise((resolve) => {
    const dlg = el("dialog", { className: "lint-dialog" });
    const yes = el("button", { className: "btn danger", type: "button", textContent: "Save anyway" });
    const no = el("button", { className: "btn ghost", type: "button", textContent: "Go back" });
    dlg.append(el("h3", { textContent: `${what} widens what the agent can reach` }),
      ...warnings.map((x) => el("p", { className: `lint ${x.level}` }, el("strong", { className: "mono", textContent: x.entry }),
        document.createTextNode(` — ${x.why}`))),
      el("p", { className: "hint", textContent: "Prompt injection (a web page, an email, an issue) can make an agent use whatever it can reach. Allow the narrowest thing that does the job." }),
      el("div", { className: "row" }, yes, no));
    const done = (v) => { dlg.close(); dlg.remove(); resolve(v); };
    yes.addEventListener("click", () => done(true));
    no.addEventListener("click", () => done(false));
    dlg.addEventListener("cancel", (ev) => { ev.preventDefault(); done(false); });
    document.body.append(dlg);
    dlg.showModal();
    no.focus();
  });
}
const warnText = (ws) => (ws || []).filter((x) => x.level === "warn").map((x) => `Note: ${x.entry}: ${x.why}.`).join(" ");

const current = () => state.workspaces.find((w) => w.name === state.selected) || null;
const wsPath = (name, rest = "") => `workspaces/${encodeURIComponent(name)}${rest}`;

// ------------------------------------------------------------------ status

const CONTAINER_TONE = { running: "ok", restarting: "warn", created: "warn", paused: "warn", exited: "bad", dead: "bad" };
const CLAUDE_TONE = { running: "ok", exited: "warn" };
const GATEWAY_TONE = { running: "ok", failed: "bad" };
const AGENT_NAME = { claude: "Claude", hermes: "Hermes" };
const agentName = (w) => AGENT_NAME[w?.agent] || "Claude";

// ------------------------------------------------------------------ connection
// The status poll doubles as the connection check: a notice (#conn) says
// when the host stops answering, counts down to the next try, and says when
// it's back (and whether the UI was updated meanwhile, e.g. by update-host).

const POLL_MS = 4000;
const conn = { loaded: false, fails: 0, since: 0, err: "", next: 0, timer: null, tick: null,
  busy: false, again: false, version: null, updated: false, okTimer: null };

function noteVersion(v) {
  if (!v) return;
  if (conn.version && v !== conn.version) conn.updated = true;
  conn.version ||= v;
}

function schedulePoll(ms) {
  clearTimeout(conn.timer);
  conn.next = Date.now() + ms;
  conn.timer = setTimeout(refresh, ms);
}

function connLost(e) {
  if (!conn.fails) conn.since = Date.now();
  conn.fails += 1;
  conn.err = e instanceof NetError ? e.message : `The host answered with an error (${e.message})`;
  document.body.classList.add("stale");
  renderConn();
}

function connOk() {
  const was = conn.fails > 0;
  conn.fails = 0;
  conn.loaded = true;
  document.body.classList.remove("stale");
  if (was) {
    clearTimeout(conn.okTimer);
    conn.okTimer = setTimeout(() => { conn.okTimer = null; renderConn(); }, 3000);
  }
  renderConn();
}

const hhmm = (t) => new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

function renderConn() {
  const box = $("#conn");
  let tone = "", text = "", retry = false;
  if (conn.updated) {
    tone = "ok"; text = "This page was updated on the host.";
  } else if (conn.fails && (conn.fails >= 3 || navigator.onLine === false || !conn.loaded)) {
    const secs = Math.max(0, Math.ceil((conn.next - Date.now()) / 1000));
    tone = "bad"; retry = true;
    text = `${navigator.onLine === false ? "You're offline" : conn.err}${conn.loaded ? ` (since ${hhmm(conn.since)})` : ""}. `
      + (conn.busy ? "Trying…" : `Trying again in ${secs} s.`);
  } else if (conn.fails) {
    tone = "warn"; text = "Connection to the host lost. Reconnecting…";
  } else if (conn.okTimer) {
    tone = "ok"; text = "Connected again.";
  }
  box.hidden = !text;
  box.className = `conn ${tone}`;
  $("#conn-msg").textContent = text;
  $("#conn-retry").hidden = !retry;
  $("#conn-reload").hidden = !conn.updated;
  // the countdown ticks while the host is down
  if (retry && !conn.tick) conn.tick = setInterval(renderConn, 1000);
  if (!retry && conn.tick) { clearInterval(conn.tick); conn.tick = null; }
  if (!conn.loaded && conn.fails) $("#ws-list").replaceChildren(el("p", { className: "ws-empty", textContent: "Waiting for the host…" }));
}

async function refresh() {
  if (conn.busy) { conn.again = true; return; }     // one at a time; an action's refresh runs after
  conn.busy = true;
  clearTimeout(conn.timer);
  let list;
  try {
    list = await api("GET", "workspaces", undefined, { timeout: 15000 });
  } catch (e) {
    connLost(e);
  } finally {
    conn.busy = false;
  }
  if (!list) {
    conn.again = false;
    // back off while it's down: 2, 4, 8, then every 15 s
    schedulePoll(Math.min(2000 * 2 ** (conn.fails - 1), 15000));
    return renderConn();
  }
  schedulePoll(conn.again ? 0 : POLL_MS);
  conn.again = false;
  state.workspaces = list;
  connOk();
  if (state.selected && !current()) state.selected = null;
  noteSeen();
  renderList();
  renderDetail();
  if (state.view === "fleet") renderFleet();
  updateApprovals();
}

// ------------------------------------------------------------------ live approvals (nono asks; the proxy service holds it)

let approvalsTotal = 0, approvalsTick = null;
function updateApprovals() {
  const total = state.workspaces.reduce((n, w) => n + (w.waiting || 0), 0);
  const pill = $("#approvals-pill");
  pill.hidden = !total;
  pill.textContent = `${total} waiting for you`;
  if (total > approvalsTotal && document.hidden && "Notification" in window && Notification.permission === "granted") {
    const who = state.workspaces.filter((w) => w.waiting).map((w) => w.name).join(", ");
    try { new Notification("Agent Sandboxes", { body: `${who}: a request is waiting for you`, tag: "aio-approvals" }); } catch { /* not allowed here */ }
  }
  approvalsTotal = total;
  if ($("#approvals-tray").open) loadApprovals();
}
const secsLeft = (deadline, skew) => Math.max(0, Math.round(deadline - (Date.now() / 1000 - skew)));
async function loadApprovals() {
  let res;
  try { res = await api("GET", "approvals"); } catch (e) { $("#approvals-msg").textContent = e.message; return; }
  const skew = Date.now() / 1000 - res.now;
  const list = $("#approvals-list");
  if (!res.approvals.length) {
    list.replaceChildren(el("p", { className: "muted", textContent: res.error || "Nothing is waiting." }));
    return;
  }
  list.replaceChildren(...res.approvals.map((x) => {
    const net = x.type === "network";
    const what = net ? `${x.host}:${x.port}` : `${x.method} ${x.upstream}${x.path}`;
    const left = el("span", { className: "muted", textContent: `${secsLeft(x.deadline, skew)} s left` });
    left.dataset.deadline = String(x.deadline);
    const btn = (label, cls, body) => {
      const b = el("button", { className: `btn ${cls}`, type: "button", textContent: label });
      b.addEventListener("click", () => answerApproval(x, body));
      return b;
    };
    const parts = [
      el("div", {}, el("strong", { textContent: x.workspace }), " ",
        el("span", { className: "muted", textContent: net ? "wants to reach" : `wants to call, with token ${x.credential_route || x.route_id}` })),
      el("div", { className: "mono what", textContent: what })];
    if (x.rule_label) parts.push(el("div", { className: "muted", textContent: `rule: ${x.rule_label}` }));
    if (x.reason) parts.push(el("div", { className: "muted", textContent: x.reason }));
    for (const wn of x.warnings || []) parts.push(el("p", { className: `lint ${wn.level}`, textContent: wn.why }));
    parts.push(el("div", { className: "row" }, btn("Allow once", "primary", { decision: "grant" }),
      btn(net ? `Always allow ${x.host}` : "Allow for this session", "", { decision: "grant", always: true }),
      btn("Refuse", "ghost danger", { decision: "deny" }), left));
    return el("div", { className: "approval" }, ...parts);
  }));
  clearInterval(approvalsTick);
  approvalsTick = setInterval(() => {
    if (!$("#approvals-tray").open) return clearInterval(approvalsTick);
    $$("#approvals-list [data-deadline]").forEach((x) => {
      x.textContent = `${secsLeft(Number(x.dataset.deadline), skew)} s left`;
    });
  }, 1000);
}
async function answerApproval(x, body) {
  const msg = $("#approvals-msg");
  msg.textContent = "";
  try {
    let res;
    try {
      res = await api("POST", `approvals/${encodeURIComponent(x.id)}`, body);
    } catch (e) {
      if (!e.data?.needsConfirm) throw e;
      if (!await confirmWarnings(e.data.warnings, `Always allowing ${x.host}`)) return;
      res = await api("POST", `approvals/${encodeURIComponent(x.id)}`, { ...body, confirm: true });
    }
    msg.textContent = (res.notes || []).join(" ");
  } catch (e) {
    msg.textContent = e.message;
  }
  await loadApprovals();
  refresh();
}
$("#approvals-pill").addEventListener("click", () => { $("#approvals-tray").showModal(); loadApprovals(); });
$("#approvals-close").addEventListener("click", () => $("#approvals-tray").close());

// ------------------------------------------------------------------ sidebar: activity, filter, sort, groups

// Per-browser preferences (localStorage can be blocked: then they last until reload).
const prefs = {
  read(k, dflt) {
    try { const v = JSON.parse(localStorage.getItem(`aio-${k}`)); return v ?? dflt; } catch { return dflt; }
  },
  write(k, v) {
    try { localStorage.setItem(`aio-${k}`, JSON.stringify(v)); } catch { /* private mode */ }
  },
};
const side = {
  filter: "",
  sort: prefs.read("sort", "name") === "activity" ? "activity" : "name",
  compact: prefs.read("compact", false) === true,
  pinned: new Set(prefs.read("pinned", [])),
  collapsed: new Set(prefs.read("collapsed", [])),
  // workspace -> the newest tmux activity / bell time you've seen (the host's clock, so no skew)
  seen: prefs.read("seen", {}),
};
const WORKING_SECS = 8;     // output this recent: Claude is working (it redraws while it does)
const lastTime = (w) => Math.max(w.term?.activity || 0, w.term?.bell || 0);
const viewing = (name) => state.view === "ws" && state.selected === name && !document.hidden;

// What the sidebar shows for a workspace's Claude terminal:
//   waiting: it rang the bell (finished, or needs you) since you last looked
//   working: printing right now;  unread: printed since you last looked
function termState(w) {
  const t = w.term;
  if (!t || w.claude !== "running") return "";
  const busy = t.idle !== null && t.idle < WORKING_SECS && t.activity > t.bell + 3;
  if (busy) return "working";
  if (viewing(w.name)) return "";
  const seen = side.seen[w.name] || 0;
  if (t.bell > seen) return "waiting";
  if (t.activity > seen) return "unread";
  return "";
}

function noteSeen() {
  let changed = false;
  for (const w of state.workspaces) {
    if (!w.term) continue;
    // first sight, or looking at it now: everything so far counts as seen
    if (side.seen[w.name] === undefined || viewing(w.name)) {
      if (side.seen[w.name] !== lastTime(w)) { side.seen[w.name] = lastTime(w); changed = true; }
    }
  }
  const names = new Set(state.workspaces.map((w) => w.name));
  for (const n of Object.keys(side.seen)) if (!names.has(n)) { delete side.seen[n]; changed = true; }
  if (changed) prefs.write("seen", side.seen);
}

function matches(w, words) {
  return words.every((q) => q.startsWith("#")
    ? (w.tags || []).some((t) => t.startsWith(q.slice(1)))
    : w.name.includes(q) || (w.dir || "").toLowerCase().includes(q) || (w.tags || []).includes(q));
}

function wsRow(w, act) {
  const b = el("button", { className: `ws-item${side.compact ? " compact" : ""}${act ? ` ${act}` : ""}${w.archived || w.hermesOff ? " archived" : ""}`, type: "button" });
  b.setAttribute("aria-current", String(state.view === "ws" && w.name === state.selected));
  const ACT_TITLE = { working: `${agentName(w)} is working`, waiting: `${agentName(w)} finished or needs you`, unread: "New output since you looked" };
  const mark = el("span", { className: `act ${act}`, title: ACT_TITLE[act] || "" });
  mark.hidden = !act;
  b.append(el("span", { className: "n" }, mark, el("span", { className: "label", textContent: w.name })));
  if (w.waiting) {
    b.querySelector(".n").append(el("span", { className: "waiting", textContent: `⏳${w.waiting}`,
      title: `${w.waiting} request${w.waiting === 1 ? "" : "s"} waiting for you (the pill at the bottom)` }));
  }
  if ((w.guests || []).length) {
    b.querySelector(".n").append(el("span", { className: "guests", textContent: `👥${w.guests.length}`,
      title: `Guests in the terminal: ${w.guests.join(", ")}` }));
  }
  const dots = el("span", { className: "dots" });
  const dc = el("span", { className: `dot ${CONTAINER_TONE[w.container] || "none"}`,
    title: `${w.kind === "microvm" ? "VM" : "Container"}: ${w.container}` });
  const dl = el("span", { className: `dot ${CLAUDE_TONE[w.claude] || "none"}`, title: `${agentName(w)}: ${w.claude}` });
  dots.append(dc, dl);
  if (w.updateAvailable) dots.append(el("span", { className: "dot warn", title: "New sandbox image: restart to apply" }));
  if (w.mailboxUnread) dots.append(el("span", { className: "dot ok", title: `${w.mailboxUnread} unread message(s) from other workspaces` }));
  dots.hidden = !!(w.archived || w.hermesOff);
  b.append(dots);
  const sub = w.dir.replace(/^\/home\/[^/]+/, "~") + (w.kind === "microvm" ? " · microVM" : "")
    + (w.agent === "hermes" ? " · Hermes" : "") + ((w.tags || []).length ? ` · ${w.tags.map((t) => `#${t}`).join(" ")}` : "");
  b.append(el("span", { className: "sub", textContent: sub }));
  if (side.compact) b.title = sub;
  b.addEventListener("click", () => select(w.name));
  return b;
}

const ARCHIVED = "￿￿archived";    // sorts after "￿other"
const HERMES_OFF = "￿￿hermes";     // Hermes switched off: after the archived

function renderList() {
  const list = $("#ws-list");
  const all = state.workspaces;
  const acts = new Map(all.map((w) => [w.name, termState(w)]));
  const waiting = all.filter((w) => acts.get(w.name) === "waiting").length;
  document.title = `${waiting ? `(${waiting}) ` : ""}Agent Sandboxes`;
  $("#nav-wait").hidden = !waiting;
  $("#nav-wait").textContent = `${waiting} waiting`;
  if (!all.length) {
    list.replaceChildren(el("p", { className: "ws-empty", textContent: "No workspaces yet." }));
    return;
  }
  const words = side.filter.toLowerCase().split(/\s+/).filter(Boolean);
  const shown = all.filter((w) => matches(w, words));
  shown.sort(side.sort === "activity"
    ? (a, b) => lastTime(b) - lastTime(a) || a.name.localeCompare(b.name)
    : (a, b) => a.name.localeCompare(b.name));
  // groups: Pinned, then each first tag (A–Z), then the rest; no headings while nothing is grouped
  const groups = new Map();
  const add = (key, w) => (groups.get(key) || groups.set(key, []).get(key)).push(w);
  // archived ones last, folded away unless opened (for that group, being in side.collapsed means open)
  for (const w of shown) {
    add(w.archived ? ARCHIVED : w.hermesOff ? HERMES_OFF : side.pinned.has(w.name) ? "\u0000pinned" : (w.tags || [])[0] || "￿other", w);
  }
  const keys = [...groups.keys()].sort();
  const flat = keys.length === 1 && keys[0] === "￿other";
  const out = [];
  for (const key of keys) {
    const items = groups.get(key);
    if (!flat) {
      const label = key === "\u0000pinned" ? "Pinned" : key === "￿other" ? "Other" : key === ARCHIVED ? "Archived" : key === HERMES_OFF ? "Hermes (switched off)" : `#${key}`;
      const open = words.length > 0 || side.collapsed.has(key) === (key === ARCHIVED || key === HERMES_OFF);
      const head = el("button", { className: "ws-group", type: "button" },
        el("span", { className: "caret", textContent: "▾" }), el("span", { textContent: label }),
        el("span", { className: "count", textContent: `${items.length}` }));
      head.setAttribute("aria-expanded", String(open));
      const wait = items.filter((w) => acts.get(w.name) === "waiting").length;
      if (!open && wait) head.append(el("span", { className: "waiting-count", textContent: `${wait} waiting` }));
      head.addEventListener("click", () => {
        if (side.collapsed.has(key)) side.collapsed.delete(key); else side.collapsed.add(key);
        prefs.write("collapsed", [...side.collapsed]);
        renderList();
      });
      out.push(head);
      if (!open) continue;
    }
    for (const w of items) out.push(wsRow(w, acts.get(w.name)));
  }
  if (!shown.length) out.push(el("p", { className: "ws-empty", textContent: "No workspace matches." }));
  list.replaceChildren(...out);
}

$("#ws-filter").addEventListener("input", (ev) => { side.filter = ev.target.value; renderList(); });
$("#ws-filter").addEventListener("keydown", (ev) => {
  if (ev.key === "Escape") { ev.target.value = ""; side.filter = ""; renderList(); ev.target.blur(); }
  if (ev.key === "Enter") {         // open the first match
    const first = $("#ws-list .ws-item");
    if (first) first.click();
  }
});
$("#ws-sort").value = side.sort;
$("#ws-sort").addEventListener("change", (ev) => { side.sort = ev.target.value; prefs.write("sort", side.sort); renderList(); });
$("#ws-compact").setAttribute("aria-pressed", String(side.compact));
$("#ws-compact").addEventListener("click", (ev) => {
  side.compact = !side.compact;
  prefs.write("compact", side.compact);
  ev.currentTarget.setAttribute("aria-pressed", String(side.compact));
  renderList();
});
// "/" focuses the filter, unless you're typing somewhere (the terminals included)
document.addEventListener("keydown", (ev) => {
  if (ev.key !== "/" || ev.ctrlKey || ev.metaKey || ev.altKey) return;
  const a = document.activeElement;
  if (a && (a.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(a.tagName) || a.closest?.(".xterm"))) return;
  ev.preventDefault();
  $("#ws-filter").focus();
});
document.addEventListener("visibilitychange", () => { if (!document.hidden) { noteSeen(); renderList(); } });

// ---- the workspace header: pin (this browser) and tags (saved with the workspace)

$("#d-pin").addEventListener("click", () => {
  const w = current();
  if (!w) return;
  if (side.pinned.has(w.name)) side.pinned.delete(w.name); else side.pinned.add(w.name);
  prefs.write("pinned", [...side.pinned]);
  renderPin(w);
  renderList();
});

function renderPin(w) {
  const on = side.pinned.has(w.name);
  $("#d-pin").textContent = on ? "★" : "☆";
  $("#d-pin").setAttribute("aria-pressed", String(on));
}

let tagsEditing = null;     // the workspace whose tags are being edited
function renderTags(w) {
  const box = $("#d-tags");
  if (tagsEditing === w.name) return;
  tagsEditing = null;
  const tags = w.tags || [];
  const edit = el("button", { className: "btn ghost", type: "button", textContent: tags.length ? "Edit tags" : "+ Tag",
    title: "Tags group the sidebar (by the first one) and match #tag in its filter" });
  edit.addEventListener("click", () => editTags(w));
  box.replaceChildren(...tags.map((t) => el("span", { className: "tag", textContent: `#${t}` })), edit);
}

function editTags(w) {
  tagsEditing = w.name;
  const known = [...new Set(state.workspaces.flatMap((x) => x.tags || []))].sort();
  const input = el("input", { value: (w.tags || []).join(", "), placeholder: "client-a, ios, experiments",
    title: `Comma or space separated; the first one is the sidebar group.${known.length ? ` In use: ${known.join(", ")}` : ""}`,
    autocomplete: "off", spellcheck: false });
  input.setAttribute("list", "tag-suggestions");
  const dl = el("datalist", { id: "tag-suggestions" }, ...known.map((t) => el("option", { value: t })));
  const save = el("button", { className: "btn", type: "button", textContent: "Save" });
  const cancel = el("button", { className: "btn ghost", type: "button", textContent: "Cancel" });
  const done = () => { tagsEditing = null; const cur = current(); if (cur) renderTags(cur); };
  const submit = async () => {
    const tags = input.value.split(/[\s,]+/).map((t) => t.replace(/^#/, "").toLowerCase()).filter(Boolean);
    try {
      const r = await api("PUT", wsPath(w.name, "/tags"), { tags });
      const x = state.workspaces.find((y) => y.name === w.name);
      if (x) x.tags = r.tags;
      done();
      renderList();
    } catch (e) {
      msg(e.message, true);
      input.focus();
    }
  };
  save.addEventListener("click", submit);
  cancel.addEventListener("click", done);
  input.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") { ev.preventDefault(); submit(); }
    if (ev.key === "Escape") done();
  });
  $("#d-tags").replaceChildren(input, dl, save, cancel);
  input.focus();
}

// ---- theme: Auto (the system's), Light or Dark, per browser; theme.js applies it before first paint

function setTheme(t) {
  try { if (t) localStorage.setItem("aio-theme", t); else localStorage.removeItem("aio-theme"); } catch { /* this page only */ }
  if (t) document.documentElement.dataset.theme = t; else delete document.documentElement.dataset.theme;
  $$("[data-theme-set]").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.themeSet === t)));
  applyTermThemes();
}
$$("[data-theme-set]").forEach((b) => b.addEventListener("click", () => setTheme(b.dataset.themeSet)));

// The resolved light/dark the page is showing: the chosen theme, or (Auto) the system's.
function darkMode() {
  const t = document.documentElement.dataset.theme;
  if (t === "light") return false;
  if (t === "dark") return true;
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false;
}

// xterm palettes that track the UI theme. Background/foreground come from the
// same CSS vars the surrounding chrome uses (--term-bg/--term-fg); the 16 ANSI
// colours are tuned per mode so programs' own colours stay legible on either.
const TERM_ANSI = {
  dark: { black: "#1b1b19", red: "#f87171", green: "#4ade80", yellow: "#fbbf24", blue: "#60a5fa",
          magenta: "#e879f9", cyan: "#22d3ee", white: "#d6d6d0",
          brightBlack: "#6b6b66", brightRed: "#fca5a5", brightGreen: "#86efac", brightYellow: "#fde68a",
          brightBlue: "#93c5fd", brightMagenta: "#f0abfc", brightCyan: "#67e8f9", brightWhite: "#f5f5f0" },
  light: { black: "#2a2723", red: "#b91c1c", green: "#15803d", yellow: "#b45309", blue: "#1d4ed8",
           magenta: "#a21caf", cyan: "#0e7490", white: "#d6d6d0",
           brightBlack: "#6b6b66", brightRed: "#dc2626", brightGreen: "#16a34a", brightYellow: "#d97706",
           brightBlue: "#2563eb", brightMagenta: "#c026d3", brightCyan: "#0891b2", brightWhite: "#1d1d1b" },
};

function termTheme() {
  const css = getComputedStyle(document.documentElement);
  const dark = darkMode();
  const bg = css.getPropertyValue("--term-bg").trim() || (dark ? "#111110" : "#fbfbf9");
  const fg = css.getPropertyValue("--term-fg").trim() || (dark ? "#d6d6d0" : "#2a2723");
  // Selection: a translucent tint of the foreground, so it reads on either background.
  const sel = dark ? "rgba(255,255,255,0.22)" : "rgba(0,0,0,0.16)";
  return { background: bg, foreground: fg, cursor: fg, cursorAccent: bg,
           selectionBackground: sel, ...(dark ? TERM_ANSI.dark : TERM_ANSI.light) };
}

// Repaint both live xterms (Claude terminal, Host shell) when the theme changes.
// The `term`/`host` holders are declared further down, so the bootstrap call
// (before they exist) is a no-op; by the time a terminal is open this repaints it.
function applyTermThemes() {
  const theme = termTheme();
  try { if (term.xterm) term.xterm.options.theme = theme; } catch { /* holders not initialised yet */ }
  try { if (sterm.xterm) sterm.xterm.options.theme = theme; } catch { /* holders not initialised yet */ }
  try { if (host.xterm) host.xterm.options.theme = theme; } catch { /* holders not initialised yet */ }
}

// Auto mode follows the OS; repaint when the OS flips while Auto is in effect.
window.matchMedia?.("(prefers-color-scheme: dark)").addEventListener?.("change", () => {
  if (!document.documentElement.dataset.theme) applyTermThemes();
});

setTheme(document.documentElement.dataset.theme || "");

function setPill(el, label, value, tone) {
  el.className = `pill ${tone || ""}`;
  el.textContent = `${label}: ${value}`;
}

function fmtTokens(n) {
  n = n || 0;
  if (n >= 1e9) return (n / 1e9).toFixed(1) + "B";
  if (n >= 1e6) return (n / 1e6).toFixed(1) + "M";
  if (n >= 1e3) return (n / 1e3).toFixed(1) + "k";
  return String(n);
}

function renderUsage(el, u, vm) {
  if (!u || !(u.costUSD > 0 || u.tokens > 0)) { el.hidden = true; return; }
  el.hidden = false;
  el.textContent = `usage: $${u.costUSD.toFixed(2)} · ${fmtTokens(u.tokens)} tok`;
  const models = Object.entries(u.byModel || {})
    .sort((a, b) => b[1].costUSD - a[1].costUSD)
    .map(([m, v]) => `  ${m}: $${v.costUSD.toFixed(2)} · ${fmtTokens(v.tokens)} tok`).join("\n");
  el.title = "Cumulative Claude token usage and cost for this workspace — Claude Code's own figures, "
    + "across all retained transcripts.\n"
    + `input ${fmtTokens(u.input)} · output ${fmtTokens(u.output)} · `
    + `cache read ${fmtTokens(u.cacheRead)} · cache write ${fmtTokens(u.cacheWrite)}`
    + (models ? `\n\n${models}` : "")
    + (vm ? "\n\nA VM's usage is read over SSH while it runs; it may lag while the VM is stopped." : "");
}

function renderDetail() {
  const page = state.view in PAGES;
  renderNav(page);
  for (const [view, sel] of Object.entries(PAGES)) {
    $(sel).hidden = state.view !== view;
    $(`${sel}-btn`).setAttribute("aria-current", String(state.view === view));
  }
  if (state.view !== "host") disconnectHost();
  const w = page ? null : current();
  $("#empty").hidden = !!w || page;
  $("#detail").hidden = !w;
  if (!w) { disconnectTerm(); disconnectSterm(); return; }

  $("#d-name").textContent = w.name;
  renderPin(w);
  renderTags(w);
  $("#d-dir").textContent = w.dir;
  $$(".d-dir-inline").forEach((el) => (el.textContent = w.dir));
  const vm = w.kind === "microvm";
  const agent = agentName(w);
  $("#detail").classList.toggle("is-vm", vm);
  $("#detail").classList.toggle("is-hermes", w.agent === "hermes");
  $$("#detail .agent-name").forEach((e) => (e.textContent = agent));
  $("#d-port-label").textContent = vm ? "microVM, slot" : "sandbox port";
  $("#d-port").textContent = w.port;
  $("#d-runtime").textContent = vm ? "VM" : "Container";
  setPill($("#d-container"), vm ? "VM" : "container", w.container, CONTAINER_TONE[w.container]);
  $("#d-update").hidden = !w.updateAvailable;
  $("#d-update").title = vm
    ? "A newer sandbox image is available; Reload image (or restart the VM) to run it"
    : "A newer sandbox image has been pulled; restart this workspace's container to run it";
  $("#d-reload-img").hidden = !(vm && w.updateAvailable && w.container === "running");
  $("#d-reload-img").disabled = vmReloading.has(w.name);
  $("#d-mailbox").hidden = !w.mailboxUnread;
  $("#d-mailbox").textContent = w.mailboxUnread ? `${w.mailboxUnread} unread` : "";
  renderUsage($("#d-usage"), w.usage, vm);
  // a microVM without the browser container: no sandbox views, no container files
  const views = !vm || w.browser;
  for (const tab of VM_HIDDEN_TABS) $(`.tabs [data-tab="${tab}"]`).hidden = !views;
  if (!views && VM_HIDDEN_TABS.includes(state.tab)) selectTab("claude");
  $("#builds-tab").hidden = !w.builds;
  if (!w.builds && state.tab === "builds") selectTab("claude");
  setPill($("#d-claude"), agent, w.claude, CLAUDE_TONE[w.claude]);
  $("#d-pending").hidden = !w.policyPending;
  $("#d-model").hidden = !w.model;
  $("#d-model").textContent = w.model ? `model: ${w.model}` : "";
  $("#d-model").title = w.model ? "Claude uses this endpoint instead of your subscription (Access → Claude's model)" : "";
  // Hermes' gateway (a VM's state comes from GET .../gateway: an ssh round trip)
  const gw = w.gateway === "unknown" ? gatewayState[w.name] : w.gateway;
  $("#d-gateway").hidden = w.agent !== "hermes" || !!w.archived || !!w.hermesOff;
  if (w.agent === "hermes") {
    setPill($("#d-gateway"), "gateway", gw || "…", GATEWAY_TONE[gw]);
    if (w.gateway === "unknown" && !(w.name in gatewayState)) fetchGateway(w);
    $('[data-act="gateway/start"]').disabled = gw === "running";
    $('[data-act="gateway/stop"]').disabled = gw === "stopped";
  }
  const canPromote = w.canPromote && !w.archived && !w.hermesOff;
  $("#promote-btn").hidden = !canPromote;
  if (!canPromote) $("#promote-confirm").hidden = true;
  if (renderArchived(w, vm)) { renderSetup(null); return; }
  const guests = w.guests || [];
  $("#d-guests").hidden = !guests.length;
  $("#d-guests").textContent = guests.length === 1 ? `guest: ${guests[0]}` : `${guests.length} guests`;
  $("#d-guests").title = guests.length ? `In the terminal now: ${guests.join(", ")}` : "";
  if (state.tab === "share" && guests.join() !== shareSeen.guests) loadShares();
  renderSetup(w);

  const up = w.container === "running";
  for (const b of $$('[data-act="container/start"]')) b.disabled = up;
  $('[data-act="container/stop"]').disabled = !up && w.container !== "restarting";
  $$('.toolbar [data-act="claude/start"]')[0].disabled = w.claude === "running";
  $('[data-act="claude/restart"]').disabled = w.claude === "stopped";
  $('[data-act="claude/stop"]').disabled = w.claude === "stopped";
  $('#term-overlay [data-act]').disabled = false;

  // Claude tab
  const overlay = $("#term-overlay");
  overlay.hidden = w.claude !== "stopped";
  $("#term-overlay-msg").textContent = up
    ? `${agent} isn't running in this workspace.`
    : vm ? `${agent} isn't running. Start the VM first: ${agent} runs inside it.`
      : `${agent} isn't running. Start the container first so it can use the browser.`;
  if (state.tab === "claude" && w.claude !== "stopped") ensureTerm(w);
  if (w.claude === "stopped" && term.for === w.name) disconnectTerm();

  // Terminal tab (our own shell in the same sandbox as the agent)
  if (state.tab === "shell") ensureSterm(w);

  // Sandbox-backed tabs (browser, VS Code) in an iframe
  for (const tab of Object.keys(FRAMES)) {
    $(`[data-panel="${tab}"] .overlay`).hidden = up && views;
    if ((!up || !views) && state.frameFor[tab]) clearFrame(tab);
  }
  if (up && views && FRAMES[state.tab] && state.frameFor[state.tab] !== w.name) loadFrame(state.tab, w);
}

// An archived workspace: just the note (Unarchive, Remove); nothing to attach to
function renderArchived(w, vm) {
  const off = !w.archived && !!w.hermesOff, on = !!w.archived || off;   // off: Hermes switched off in Settings
  $("#detail").classList.toggle("archived", on);
  $("#archived-note").hidden = !w.archived;
  $("#hermes-off-note").hidden = !off;
  $("#d-claude").hidden = on;
  if (!on) return false;
  if (off) {
    setPill($("#d-container"), "Hermes", "switched off", "");
    $("#ho-dir").textContent = w.dir;
  } else {
    setPill($("#d-container"), "archived", new Date(w.archived * 1000).toLocaleDateString(), "");
    $("#an-when").textContent = `since ${new Date(w.archived * 1000).toLocaleString()}`;
    $("#an-dir").textContent = w.dir;
    $("#an-vm").textContent = vm ? "; the VM's disk is kept too (not in the backups)" : "; the stopped container is kept too";
  }
  $("#archive-confirm").hidden = true;
  disconnectTerm();
  disconnectSterm();
  Object.keys(FRAMES).forEach(clearFrame);
  return true;
}

// Phones: the sidebar is folded into a toggle naming what's open; picking
// something folds it again. Open while nothing is picked.
function setNav(open) {
  $(".sidebar").classList.toggle("open", open);
  $("#nav-toggle").setAttribute("aria-expanded", String(open));
}
$("#nav-toggle").addEventListener("click", () => setNav(!$(".sidebar").classList.contains("open")));
function renderNav(page) {
  const w = page ? null : current();
  const label = page ? $(`${PAGES[state.view]}-btn .n`)?.textContent : w?.name;
  $("#nav-current").textContent = label || "Workspaces";
  $(".sidebar").classList.toggle("has-current", !!label);
  if (!label) setNav(true);
}

function select(name) {
  setNav(false);
  if (state.selected !== name || state.view !== "ws") {
    state.view = "ws";
    state.selected = name;
    history.replaceState(null, "", `#${encodeURIComponent(name)}`);
    hideConfirm();
    msg("");
    disconnectTerm();
    disconnectSterm();
    Object.keys(FRAMES).forEach(clearFrame);
  }
  renderList();
  renderDetail();
  if (state.tab === "files") loadFiles();
  if (state.tab === "logs") loadLogs();
  if (state.tab === "access") loadAccess();
  if (state.tab === "builds") loadBuilds(true);
}

const PAGE_LOAD = { fleet: () => loadFleet(), pool: () => loadPool(), import: () => loadImport(), host: () => loadHost(), workers: () => loadBuildHost(),
  settings: () => loadSettings(), guide: () => loadGuide() };

function showPage(view) {
  setNav(false);
  state.view = view;
  history.replaceState(null, "", Object.keys(VIEW_OF_HASH).find((h) => VIEW_OF_HASH[h] === view));
  disconnectTerm();
  disconnectSterm();
  Object.keys(FRAMES).forEach(clearFrame);
  renderList();
  renderDetail();
  PAGE_LOAD[view]();
}
for (const view of Object.keys(PAGES)) $(`${PAGES[view]}-btn`).addEventListener("click", () => showPage(view));

// ------------------------------------------------------------------ actions

function msg(text, isErr = false) {
  const el = $("#action-msg");
  el.textContent = text;
  el.classList.toggle("err", isErr);
}

const VM_HIDDEN_TABS = ["browser", "vscode", "files"];

const ACT_LABEL = {
  "container/start": "Starting container…", "container/stop": "Stopping container…",
  "claude/start": "Starting {}…", "claude/restart": "Restarting {}…", "claude/stop": "Stopping {}…",
  "gateway/start": "Starting the gateway (in a VM, the first start installs Hermes: minutes)…",
  "gateway/stop": "Stopping the gateway…",
};

// microVM workspaces whose sandbox image is being reloaded (bin/microvm load-image)
const vmReloading = new Set();
async function pollVmReload(name) {
  let st = null;
  try { st = (await api("GET", wsPath(name, "/reload-image"))).reload; } catch (e) { /* keep polling */ }
  if (st && st.running) { setTimeout(() => pollVmReload(name), 2000); return; }
  vmReloading.delete(name);
  if (current()?.name === name) {
    if (st && st.ok) msg(`${name}: sandbox image reloaded and the browser container restarted.`);
    else msg(`${name}: image reload failed${st && st.log ? " — " + st.log.split("\n").filter(Boolean).slice(-1)[0] : ""}.`, true);
  }
  await refresh();
}
$("#d-reload-img").addEventListener("click", async () => {
  const w = current();
  if (!w || vmReloading.has(w.name)) return;
  if (!confirm(`Copy the current sandbox image into ${w.name} and restart its browser container? This copies several GB into the VM and can take a few minutes.`)) return;
  vmReloading.add(w.name);
  $("#d-reload-img").disabled = true;
  msg(`Reloading ${w.name}'s sandbox image (copying into the VM: this can take minutes)…`);
  try {
    await api("POST", wsPath(w.name, "/reload-image"));
  } catch (e) {
    vmReloading.delete(w.name);
    msg(e.message, true);
    renderDetail();
    return;
  }
  pollVmReload(w.name);
});

// microVM workspaces' gateway states, fetched on demand
const gatewayState = {};
async function fetchGateway(w) {
  gatewayState[w.name] = "…";
  try {
    gatewayState[w.name] = (await api("GET", wsPath(w.name, "/gateway"))).state;
  } catch (e) {
    gatewayState[w.name] = "unknown";
  }
  if (current()?.name === w.name) renderDetail();
}

document.addEventListener("click", async (ev) => {
  const btn = ev.target.closest("[data-act]");
  if (!btn) return;
  const w = current();
  if (!w) return;
  const act = btn.dataset.act;
  $$("[data-act]").forEach((b) => (b.disabled = true));
  msg(w.kind === "microvm" && act.startsWith("container/")
    ? (act === "container/start" ? "Starting VM…" : "Stopping VM…") : (ACT_LABEL[act] || "Working…").replace("{}", agentName(w)));
  try {
    await api("POST", wsPath(w.name, `/${act}`));
    msg(act === "gateway/start" ? "Gateway started; its output is in the Logs tab." : "");
    if (act.startsWith("gateway/") || act.startsWith("container/")) delete gatewayState[w.name];
    if (act.startsWith("claude/")) disconnectTerm();
    if (act !== "claude/stop" && act.startsWith("claude/")) selectTab("claude");
  } catch (e) {
    msg(e.message, true);
  }
  await refresh();
});

$("#remove-btn").addEventListener("click", () => {
  const w = current();
  $("#archive-confirm").hidden = true;
  $("#rm-name").textContent = w.name;
  $("#rm-dir").textContent = w.dir;
  $("#rm-what").textContent = w.kind === "microvm"
    ? `VM and its disk (${agentName(w)}'s login there, Docker images, anything outside /project)` : "container and its key";
  $("#remove-confirm").hidden = false;
});
const hideConfirm = () => { $("#remove-confirm").hidden = true; $("#archive-confirm").hidden = true; $("#promote-confirm").hidden = true; };
$("#an-remove").addEventListener("click", () => $("#remove-btn").click());
$("#ho-remove").addEventListener("click", () => $("#remove-btn").click());
$("#ho-settings").addEventListener("click", () => showPage("settings"));

$("#archive-btn").addEventListener("click", () => {
  const w = current();
  $("#ar-name").textContent = w.name;
  $("#ar-dir").textContent = w.dir;
  $("#ar-what").textContent = w.kind === "microvm" ? "VM" : "container";
  $("#remove-confirm").hidden = true;
  $("#archive-confirm").hidden = false;
});
$("#ar-no").addEventListener("click", hideConfirm);

$("#promote-btn").addEventListener("click", () => {
  const w = current();
  $("#pr-name").textContent = w.name;
  $("#pr-dir").textContent = w.dir;
  $("#archive-confirm").hidden = true;
  $("#remove-confirm").hidden = true;
  $("#promote-confirm").hidden = false;
});
$("#pr-no").addEventListener("click", hideConfirm);
$("#pr-yes").addEventListener("click", async () => {
  const w = current();
  $("#pr-yes").disabled = true;
  msg(`Promoting ${w.name} to a microVM (stopping the container, then first VM boot: this can take minutes)…`);
  try {
    const r = await api("POST", wsPath(w.name, "/promote"));
    hideConfirm();
    const notes = r.notes || [];
    msg(notes.length ? notes.join(" ") : `Promoted ${w.name} to a microVM — it's running now, with root and Docker. Start ${agentName(w)} when you're ready.`, notes.length > 0);
    disconnectTerm();
    disconnectSterm();
  } catch (e) {
    const notes = e.data?.notes || [];
    msg(notes.length ? notes.join(" ") : e.message, true);
  }
  $("#pr-yes").disabled = false;
  await refresh();
});
async function setArchived(on) {
  const w = current();
  const btn = on ? $("#ar-yes") : $("#unarchive-btn");
  btn.disabled = true;
  msg(on ? `Archiving ${w.name}…` : `Unarchiving ${w.name}…`);
  try {
    const r = await api("POST", wsPath(w.name, on ? "/archive" : "/unarchive"));
    hideConfirm();
    const notes = r.notes || [];
    msg(notes.length ? notes.join(" ") : on ? (r.revoked ? `Archived; revoked ${r.revoked} share link(s).` : "Archived.")
      : `Unarchived: start the ${w.kind === "microvm" ? "VM" : "container"} and ${agentName(w)} when you need them.`, notes.length > 0);
  } catch (e) {
    msg(e.message, true);
  }
  btn.disabled = false;
  await refresh();
}
$("#ar-yes").addEventListener("click", () => setArchived(true));
$("#unarchive-btn").addEventListener("click", () => setArchived(false));
$("#rm-no").addEventListener("click", hideConfirm);
$("#rm-yes").addEventListener("click", async () => {
  const w = current();
  $("#rm-yes").disabled = true;
  msg(`Removing ${w.name}…`);
  try {
    await api("DELETE", wsPath(w.name));
    hideConfirm();
    msg("");
    disconnectTerm();
    disconnectSterm();
    state.selected = null;
    history.replaceState(null, "", location.pathname);
  } catch (e) {
    msg(e.message, true);
  }
  $("#rm-yes").disabled = false;
  await refresh();
});

// new workspace
const newForm = $("#new-form");
$("#new-toggle").addEventListener("click", () => {
  newForm.hidden = false;
  $("#new-toggle").hidden = true;
  newForm.elements.name.focus();
});
newForm.elements.kind.addEventListener("change", () => {
  $("#new-kind-hint").hidden = newForm.elements.kind.value !== "microvm";
});
newForm.elements.agent.addEventListener("change", () => {
  $("#new-agent-hint").hidden = newForm.elements.agent.value !== "hermes";
});
$("#new-cancel").addEventListener("click", () => {
  newForm.hidden = true;
  $("#new-toggle").hidden = false;
  $("#new-msg").textContent = "";
});
newForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const name = newForm.elements.name.value.trim();
  const dir = newForm.elements.dir.value.trim();
  const kind = newForm.elements.kind.value;
  const agent = newForm.elements.agent.value;
  const out = $("#new-msg");
  out.classList.remove("err");
  out.textContent = kind === "microvm"
    ? "Creating workspace and starting its VM (the first start copies the image)…"
    : "Creating workspace and starting its container…";
  $$("button", newForm).forEach((b) => (b.disabled = true));
  try {
    const res = await api("POST", "workspaces", { name, dir: dir || undefined, kind, agent });
    newForm.reset();
    $("#new-kind-hint").hidden = true;
    $("#new-agent-hint").hidden = true;
    newForm.hidden = true;
    $("#new-toggle").hidden = false;
    out.textContent = "";
    await refresh();
    select(res.name);
    msg(res.notes?.length ? res.notes.join(" · ") : agent === "hermes"
      ? `Created ${res.name}. Pick its model provider in the Access tab, then start Hermes.`
      : `Created ${res.name}. Start Claude when you're ready.`);
  } catch (e) {
    out.classList.add("err");
    out.textContent = e.message;
  }
  $$("button", newForm).forEach((b) => (b.disabled = false));
});

// ------------------------------------------------------------------ tabs

function selectTab(tab) {
  state.tab = tab;
  for (const b of $$(".tabs [role=tab]")) b.setAttribute("aria-selected", String(b.dataset.tab === tab));
  for (const p of $$(".panel")) p.hidden = p.dataset.panel !== tab;
  const w = current();
  if (!w) return;
  if (tab === "claude") { if (w.claude !== "stopped") ensureTerm(w); requestAnimationFrame(fitTerm); }
  if (tab === "shell") { if (!w.archived && !w.hermesOff) ensureSterm(w); requestAnimationFrame(fitSterm); }
  if (FRAMES[tab] && w.container === "running" && state.frameFor[tab] !== w.name) loadFrame(tab, w);
  if (tab === "files") loadFiles();
  if (tab === "logs") loadLogs();
  if (tab === "access") loadAccess();
  if (tab === "share") loadShares();
  if (tab === "builds") loadBuilds(true);
}
$$(".tabs [role=tab]").forEach((b) => b.addEventListener("click", () => selectTab(b.dataset.tab)));

// ------------------------------------------------------------------ terminal

const term = { xterm: null, fit: null, sock: null, for: null, retry: 0, timer: null, slow: null };

function initXterm() {
  if (term.xterm) return;
  const css = getComputedStyle(document.documentElement);
  term.xterm = new Terminal({
    cursorBlink: true,
    fontFamily: css.getPropertyValue("--mono"),
    fontSize: 13,
    scrollback: 5000,
    macOptionClickForcesSelection: true,   // tmux takes the mouse (wheel scrollback); Shift-drag elsewhere
    theme: termTheme(),
  });
  term.fit = new FitAddon.FitAddon();
  term.xterm.loadAddon(term.fit);
  term.xterm.open($("#term"));
  term.xterm.onData((d) => send({ t: "i", d }));
  new ResizeObserver(() => fitTerm()).observe($("#term"));
}

// The key bar under the terminal (touch screens): keys phone keyboards lack.
// Scrolling sends mouse-wheel events, which tmux (ui/tmux.conf) turns into
// scrollback, 5 lines each; holding a scroll key repeats it.
const TERM_KEYS = { tab: "\t", "shift-tab": "\x1b[Z", esc: "\x1b", up: "\x1b[A", down: "\x1b[B", "ctrl-c": "\x03",
                    "scroll-up": "\x1b[<64;2;2M".repeat(2), "scroll-down": "\x1b[<65;2;2M".repeat(2) };
// Wire a touch key bar (#...-keys) to a terminal's send function. Both the
// Claude terminal and the Terminal tab have one; each keeps its own repeat timer.
function bindTermKeys(sel, sendFn) {
  const bar = $(sel);
  if (!bar) return;
  let rep = null;
  const stop = () => { clearTimeout(rep); clearInterval(rep); rep = null; };
  bar.addEventListener("pointerdown", (ev) => {
    const b = ev.target.closest("[data-key]");
    if (!b) return;
    ev.preventDefault();             // keep the focus (and the phone's keyboard) on the terminal
    const d = TERM_KEYS[b.dataset.key];
    sendFn({ t: "i", d });
    stop();
    if (b.dataset.key.startsWith("scroll-")) rep = setTimeout(() => (rep = setInterval(() => sendFn({ t: "i", d }), 120)), 400);
  });
  for (const ev of ["pointerup", "pointercancel", "pointerleave"]) bar.addEventListener(ev, stop);
  bar.addEventListener("click", (ev) => ev.preventDefault());
}
bindTermKeys("#term-keys", send);
bindTermKeys("#sterm-keys", sSend);
// iOS overlays the keyboard on the page instead of shrinking it: lift the key bar by its height
if (window.visualViewport) {
  const vv = window.visualViewport;
  const lift = () => document.documentElement.style.setProperty("--kb",
    `${Math.max(0, Math.round(window.innerHeight - vv.height - vv.offsetTop))}px`);
  vv.addEventListener("resize", lift);
  vv.addEventListener("scroll", lift);
}

function send(obj) {
  if (term.sock?.readyState === WebSocket.OPEN) term.sock.send(JSON.stringify(obj));
}

function fitTerm() {
  if (!term.xterm || $('[data-panel="claude"]').hidden) return;
  try { term.fit.fit(); } catch { return; }
  send({ t: "r", c: term.xterm.cols, r: term.xterm.rows });
}

function ensureTerm(w) {
  initXterm();
  if (term.for === w.name && term.sock && term.sock.readyState <= WebSocket.OPEN) return;
  disconnectTerm();
  term.for = w.name;
  term.xterm.reset();
  fitTerm();
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const q = `cols=${term.xterm.cols}&rows=${term.xterm.rows}`;
  const sock = new WebSocket(`${proto}://${location.host}/ws/term/${encodeURIComponent(w.name)}?${q}`);
  sock.binaryType = "arraybuffer";
  clearTimeout(term.slow);
  term.slow = setTimeout(() => { if (term.sock === sock && sock.readyState === WebSocket.CONNECTING) termConn("Connecting to the terminal…"); }, 700);
  sock.onopen = () => { term.retry = 0; termConn(""); fitTerm(); term.xterm.focus(); };
  sock.onmessage = (ev) => term.xterm.write(typeof ev.data === "string" ? ev.data : new Uint8Array(ev.data));
  sock.onclose = () => {
    if (term.sock !== sock) return;
    term.sock = null;
    termConn("Lost the connection to the terminal. Reconnecting…");
    const cur = current();
    // Reconnect if the session still exists (e.g. network blip), with backoff.
    if (cur && cur.name === term.for && cur.claude !== "stopped" && state.tab === "claude" && term.retry < 5) {
      term.retry += 1;
      term.timer = setTimeout(() => { term.for = null; refresh(); }, 1000 * term.retry);
    }
  };
  term.sock = sock;
}

// Over the terminal while its socket is down (the agent's own state: #term-overlay)
function termConn(text) {
  clearTimeout(term.slow);
  $("#term-conn").hidden = !text;
  $("#term-conn-msg").textContent = text;
}

function disconnectTerm() {
  termConn("");
  clearTimeout(term.timer);
  const s = term.sock;
  term.sock = null;
  term.for = null;
  if (s) s.close();
}

// ------------------------------------------------------------------ Terminal tab
// A login shell in the same sandbox as the agent (under nono on the host for a
// container workspace, or inside the VM for a microVM), in its own tmux session
// (sh-<name>) so it survives tab switches and reconnects. Our own themed xterm,
// not the container's web terminal in an iframe.

const sterm = { xterm: null, fit: null, sock: null, for: null, retry: 0, timer: null, slow: null };

function initSterm() {
  if (sterm.xterm) return;
  const css = getComputedStyle(document.documentElement);
  sterm.xterm = new Terminal({
    cursorBlink: true,
    fontFamily: css.getPropertyValue("--mono"),
    fontSize: 13,
    scrollback: 5000,
    macOptionClickForcesSelection: true,
    theme: termTheme(),
  });
  sterm.fit = new FitAddon.FitAddon();
  sterm.xterm.loadAddon(sterm.fit);
  sterm.xterm.open($("#sterm"));
  sterm.xterm.onData((d) => sSend({ t: "i", d }));
  new ResizeObserver(() => fitSterm()).observe($("#sterm"));
}

function sSend(obj) {
  if (sterm.sock?.readyState === WebSocket.OPEN) sterm.sock.send(JSON.stringify(obj));
}

function fitSterm() {
  if (!sterm.xterm || $('[data-panel="shell"]').hidden) return;
  try { sterm.fit.fit(); } catch { return; }
  sSend({ t: "r", c: sterm.xterm.cols, r: sterm.xterm.rows });
}

function ensureSterm(w) {
  initSterm();
  if (sterm.for === w.name && sterm.sock && sterm.sock.readyState <= WebSocket.OPEN) return;
  disconnectSterm();
  sterm.for = w.name;
  sterm.xterm.reset();
  fitSterm();
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const q = `cols=${sterm.xterm.cols}&rows=${sterm.xterm.rows}`;
  const sock = new WebSocket(`${proto}://${location.host}/ws/shell/${encodeURIComponent(w.name)}?${q}`);
  sock.binaryType = "arraybuffer";
  clearTimeout(sterm.slow);
  sterm.slow = setTimeout(() => { if (sterm.sock === sock && sock.readyState === WebSocket.CONNECTING) stermConn("Connecting to the shell…"); }, 700);
  sock.onopen = () => { sterm.retry = 0; stermConn(""); fitSterm(); sterm.xterm.focus(); };
  sock.onmessage = (ev) => sterm.xterm.write(typeof ev.data === "string" ? ev.data : new Uint8Array(ev.data));
  sock.onclose = () => {
    if (sterm.sock !== sock) return;
    sterm.sock = null;
    stermConn("Lost the connection to the shell. Reconnecting…");
    const cur = current();
    // Reconnect while the Terminal tab is still open on this workspace, with backoff.
    if (cur && cur.name === sterm.for && state.tab === "shell" && sterm.retry < 5) {
      sterm.retry += 1;
      sterm.timer = setTimeout(() => { sterm.for = null; const c = current(); if (c) ensureSterm(c); }, 1000 * sterm.retry);
    }
  };
  sterm.sock = sock;
}

function stermConn(text) {
  clearTimeout(sterm.slow);
  $("#sterm-conn").hidden = !text;
  $("#sterm-conn-msg").textContent = text;
}

function disconnectSterm() {
  stermConn("");
  clearTimeout(sterm.timer);
  const s = sterm.sock;
  sterm.sock = null;
  sterm.for = null;
  if (s) s.close();
}

$("#sterm-conn-retry").addEventListener("click", () => { sterm.retry = 0; sterm.for = null; const w = current(); if (w) ensureSterm(w); });

// ------------------------------------------------------------------ host shell

// The Host page: a login shell on this host (its own tmux session, which
// outlasts the page and UI restarts). Separate from the Claude terminal.
const host = { xterm: null, fit: null, sock: null, retry: 0, timer: null, info: null };

const HOST_CMDS = {
  update: () => `${host.info?.root || "~/agent-sandboxes"}/bin/update-host`,
  "restart-ui": () => "sudo systemctl restart agent-sandboxes-ui",
  "restart-proxy": () => "sudo systemctl restart agent-sandboxes-proxy",
  status: () => "systemctl --no-pager status agent-sandboxes-ui agent-sandboxes-proxy",
};

function initHostXterm() {
  if (host.xterm) return;
  const css = getComputedStyle(document.documentElement);
  host.xterm = new Terminal({
    cursorBlink: true,
    fontFamily: css.getPropertyValue("--mono"),
    fontSize: 13,
    scrollback: 5000,
    macOptionClickForcesSelection: true,
    theme: termTheme(),
  });
  host.fit = new FitAddon.FitAddon();
  host.xterm.loadAddon(host.fit);
  host.xterm.open($("#host-term"));
  host.xterm.onData((d) => hostSend({ t: "i", d }));
  new ResizeObserver(() => fitHost()).observe($("#host-term"));
}

function hostSend(obj) {
  if (host.sock?.readyState === WebSocket.OPEN) { host.sock.send(JSON.stringify(obj)); return true; }
  return false;
}

function fitHost() {
  if (!host.xterm || $("#host").hidden) return;
  try { host.fit.fit(); } catch { return; }
  hostSend({ t: "r", c: host.xterm.cols, r: host.xterm.rows });
}

function hostOverlay(text) {
  $("#host-overlay").hidden = !text;
  $("#host-overlay-msg").textContent = text || "";
}

function connectHost() {
  initHostXterm();
  if (host.sock && host.sock.readyState <= WebSocket.OPEN) return;
  clearTimeout(host.timer);
  hostOverlay("");
  host.xterm.reset();
  fitHost();
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const sock = new WebSocket(`${proto}://${location.host}/ws/host?cols=${host.xterm.cols}&rows=${host.xterm.rows}`);
  sock.binaryType = "arraybuffer";
  sock.onopen = () => { host.retry = 0; fitHost(); host.xterm.focus(); };
  sock.onmessage = (ev) => host.xterm.write(typeof ev.data === "string" ? ev.data : new Uint8Array(ev.data));
  sock.onclose = async () => {
    if (host.sock !== sock) return;      // closed on purpose
    host.sock = null;
    if (state.view !== "host") return;
    // The shell exited, or the UI restarted (an update): reconnect while the
    // session is there, with backoff; the UI may take a few seconds to return.
    let info = null;
    try { info = await api("GET", "host"); } catch { /* UI restarting */ }
    if (state.view !== "host") return;
    if (info) renderHostInfo(info);
    if (info && !info.running) return hostOverlay("The shell ended.");
    if (host.retry >= 10) return hostOverlay("Disconnected from the host shell.");
    host.retry += 1;
    hostOverlay("Reconnecting…");
    host.timer = setTimeout(connectHost, Math.min(1000 * host.retry, 5000));
  };
  host.sock = sock;
}

function disconnectHost() {
  clearTimeout(host.timer);
  const s = host.sock;
  host.sock = null;
  if (s) s.close();
}

function renderHostInfo(info) {
  host.info = info;
  const g = info.git || {};
  $("#host-meta").textContent = `A login shell as ${info.user} in ${info.root}`
    + (g.commit ? ` · ${g.branch} at ${g.commit} (${g.when}): ${g.subject}` : "");
  const pill = (cls, text, title = "") => el("span", { className: `pill ${cls}`, textContent: text, title });
  const pills = [];
  if (g.dirty) pills.push(pill("warn", "local changes", "Tracked files differ from the last commit: a pull may refuse to run"));
  if (info.uiStale) pills.push(pill("warn", "UI runs older code", "ui/server.py or ui/common.py changed since the UI started: Restart UI"));
  if (info.proxyStale) pills.push(pill("warn", "proxy runs older code", "ui/proxyd.py or ui/common.py changed since the proxy started: Restart proxy"));
  if (info.proxyError) pills.push(pill("bad", "proxy not answering", info.proxyError));
  if (!info.sudo) pills.push(pill("bad", "no sudo here", `No systemd --user instance, so the shell runs under the UI's service, which forbids sudo: sudo loginctl enable-linger ${info.user}`));
  if (!pills.length) pills.push(pill("ok", "running the code on disk"));
  $("#host-pills").replaceChildren(...pills);
  $$("[data-host-cmd]").forEach((b) => (b.disabled = !info.enabled));
  // HTTPS certificate card: download the host CA + verify its fingerprint
  $("#ca-card").hidden = !info.caFingerprint;
  $("#ca-fp").textContent = info.caFingerprint || "";
  // a CA made in the last 30 days (e.g. remade for the key policy): devices need it again
  const fresh = info.caMade && Date.now() / 1000 - info.caMade < 30 * 86400;
  $("#ca-new").hidden = !fresh;
  if (fresh) $("#ca-new").textContent = `This CA was made on ${new Date(info.caMade * 1000).toLocaleDateString()}: devices that trusted an earlier one need this one imported again (the old one can be removed).`;
}

async function loadHost() {
  let info;
  try {
    info = await api("GET", "host");
  } catch (e) {
    return hostOverlay(e.message);
  }
  renderHostInfo(info);
  if (!info.enabled) {
    initHostXterm();
    $("#host-reconnect").hidden = true;
    return hostOverlay("The host shell is turned off on this server (AIO_HOST_SHELL=0).");
  }
  connectHost();
}

$("#host-reconnect").addEventListener("click", () => { host.retry = 0; connectHost(); });
$$("[data-host-cmd]").forEach((b) => b.addEventListener("click", () => {
  const cmd = HOST_CMDS[b.dataset.hostCmd]();
  if (!hostSend({ t: "i", d: `${cmd}\r` })) {
    host.retry = 0;
    connectHost();
    return;
  }
  host.xterm.focus();
}));

// ------------------------------------------------------------------ browser (VNC via proxy)

// Each sandbox needs its own origin. Over an SSH tunnel (UI on localhost) use
// <name>.localhost, which browsers resolve to loopback; when the UI is opened
// by IP or hostname, the server listens on a dedicated port per workspace.
function sandboxOrigin(w, link) {
  if (["localhost", "127.0.0.1"].includes(location.hostname)) {
    const port = location.port ? `:${location.port}` : "";
    return `${location.protocol}//${w.name}.localhost${port}`;
  }
  return `${location.protocol}//${location.hostname}:${link.port}`;
}

// The server hands out a per-workspace capability prefix (/__s/<secret>);
// everything under it is proxied to that workspace's sandbox.
async function sandboxUrl(w, page) {
  const link = await api("GET", wsPath(w.name, "/sandbox-link"));
  return `${sandboxOrigin(w, link)}${link.prefix}${page(link.prefix)}`;
}

const VNC_PATH = (prefix) =>
  `/vnc/index.html?autoconnect=true&resize=scale&reconnect=true&path=${encodeURIComponent(prefix.slice(1) + "/websockify")}`;
const HOME_PATH = () => "/";

// Tabs that embed a page served by the workspace's sandbox container.
const FRAMES = {
  browser: VNC_PATH,
  vscode: () => "/code-server/?folder=/home/gem/workspace",
};
const frameEl = (tab) => $(`[data-panel="${tab}"] iframe`);

function clearFrame(tab) {
  frameEl(tab).src = "about:blank";
  state.frameFor[tab] = null;
}

async function loadFrame(tab, w) {
  state.frameFor[tab] = w.name;
  try {
    frameEl(tab).src = await sandboxUrl(w, FRAMES[tab]);
  } catch (e) {
    state.frameFor[tab] = null;
    msg(e.message, true);
  }
}

document.addEventListener("click", (ev) => {
  const btn = ev.target.closest("[data-frame-reload], [data-frame-open]");
  const w = current();
  if (!btn || !w) return;
  const tab = btn.closest("[data-panel]").dataset.panel;
  if (btn.hasAttribute("data-frame-reload")) loadFrame(tab, w);
  else openInTab(FRAMES[tab]);
});

async function openInTab(next) {
  const w = current();
  if (!w) return;
  const win = window.open("about:blank", "_blank");   // open synchronously so it isn't popup-blocked
  try {
    const url = await sandboxUrl(w, next);
    if (win) { win.opener = null; win.location = url; } else location.assign(url);
  } catch (e) {
    win?.close();
    msg(e.message, true);
  }
}
$("#open-sandbox").addEventListener("click", () => openInTab(HOME_PATH));

// ------------------------------------------------------------------ files

const fmtSize = (n) => n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : n < 1073741824 ? `${(n / 1048576).toFixed(1)} MB` : `${(n / 1073741824).toFixed(2)} GB`;
const fmtTime = (t) => new Date(t * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
const joinPath = (a, b) => (a.endsWith("/") ? a : a + "/") + b;
const parentPath = (p) => p.replace(/\/[^/]+\/?$/, "") || "/";
const downloadHref = (w, p) => `/api/${wsPath(w.name, "/download")}?path=${encodeURIComponent(p)}`;

function noteRow(text) {
  const tr = document.createElement("tr");
  const td = document.createElement("td");
  td.colSpan = 4;
  td.className = "note";
  td.textContent = text;
  tr.append(td);
  return tr;
}

async function loadFiles(path) {
  const w = current();
  if (!w) return;
  path = path || state.filesPath[w.name] || "/home/gem/workspace";
  $("#f-path").value = path;
  const body = $("#f-body");
  if (w.container !== "running") {
    body.replaceChildren(noteRow("Start the container to browse its files."));
    return;
  }
  body.replaceChildren(noteRow("Loading…"));
  try {
    const res = await api("GET", `${wsPath(w.name, "/files")}?path=${encodeURIComponent(path)}`);
    state.filesPath[w.name] = res.path;
    $("#f-path").value = res.path;
    body.replaceChildren();
    if (!res.entries.length) body.append(noteRow("Empty folder."));
    for (const e of res.entries) {
      const full = joinPath(res.path, e.name);
      const tr = document.createElement("tr");
      const name = document.createElement("td");
      const a = document.createElement("a");
      a.textContent = e.name;
      if (e.type === "dir") {
        a.href = "#";
        a.className = "dir";
        a.addEventListener("click", (ev) => { ev.preventDefault(); loadFiles(full); });
      } else {
        a.href = downloadHref(w, full);
        a.setAttribute("download", "");
      }
      name.append(a);
      const size = document.createElement("td");
      size.className = "num";
      size.textContent = e.type === "dir" ? "—" : fmtSize(e.size);
      const mod = document.createElement("td");
      mod.textContent = fmtTime(e.mtime);
      const act = document.createElement("td");
      const dl = document.createElement("a");
      dl.className = "dl";
      dl.href = downloadHref(w, full);
      dl.setAttribute("download", "");
      dl.textContent = e.type === "dir" ? "Download .tar" : "Download";
      act.append(dl);
      tr.append(name, size, mod, act);
      body.append(tr);
    }
  } catch (e) {
    body.replaceChildren(noteRow(e.message));
  }
}

$("#f-form").addEventListener("submit", (ev) => { ev.preventDefault(); loadFiles($("#f-path").value.trim()); });
$("#f-up").addEventListener("click", () => loadFiles(parentPath($("#f-path").value)));
$$("[data-jump]").forEach((b) => b.addEventListener("click", () => loadFiles(b.dataset.jump)));
$("#f-zip").addEventListener("click", () => {
  const w = current();
  const p = $("#f-path").value.trim();
  if (!w || !p || p === "/") return;
  const a = document.createElement("a");
  a.href = downloadHref(w, p);
  a.setAttribute("download", "");
  a.click();
});

// Uploads: one request per file, streamed into the container (PUT
// .../upload?path=<folder>&name=<file or relative path>). XHR, not fetch,
// for upload progress.
const upload = { xhr: null, cancelled: false };

function putFile(w, folder, rel, file, overwrite, onProgress) {
  return new Promise((resolve, reject) => {
    const q = `path=${encodeURIComponent(folder)}&name=${encodeURIComponent(rel)}${overwrite ? "&overwrite=1" : ""}`;
    const xhr = new XMLHttpRequest();
    upload.xhr = xhr;
    xhr.open("PUT", `/api/${wsPath(w.name, "/upload")}?${q}`);
    xhr.setRequestHeader("X-Requested-With", "sbui");
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.upload.onprogress = (ev) => onProgress(ev.loaded);
    xhr.onload = () => {
      if (xhr.status === 401) { location.reload(); return reject(new Error("Signed out")); }
      let data = {};
      try { data = JSON.parse(xhr.responseText); } catch { data = { error: xhr.responseText || `HTTP ${xhr.status}` }; }
      if (xhr.status >= 200 && xhr.status < 300) resolve(data);
      else reject(Object.assign(new Error(data.error || `HTTP ${xhr.status}`), { exists: !!data.exists }));
    };
    xhr.onerror = () => reject(new Error("Upload failed (connection lost)"));
    xhr.onabort = () => reject(Object.assign(new Error("Cancelled"), { cancelled: true }));
    xhr.send(file);
  });
}

// items: [{ file, rel }] (rel: the name, or a path inside an uploaded folder)
async function uploadFiles(items) {
  const w = current();
  if (!w || !items.length) return;
  if (w.container !== "running") return alert("Start the container first.");
  const folder = state.filesPath[w.name] || $("#f-path").value.trim();
  // Ask about names already in this folder before sending anything
  const res = await api("GET", `${wsPath(w.name, "/files")}?path=${encodeURIComponent(folder)}`).catch(() => ({ entries: [] }));
  const here = new Set(res.entries.map((e) => e.name));
  const clash = [...new Set(items.map((i) => i.rel.split("/")[0]).filter((n) => here.has(n)))];
  let overwrite = false;
  if (clash.length) {
    const list = clash.slice(0, 8).join(", ") + (clash.length > 8 ? ` and ${clash.length - 8} more` : "");
    if (!confirm(`Already in ${folder}: ${list}.\n\nReplace ${clash.length === 1 ? "it" : "them"}?`)) return;
    overwrite = true;
  }
  const total = items.reduce((n, i) => n + i.file.size, 0);
  let done = 0, sent = 0;
  const failed = [];
  upload.cancelled = false;
  $("#f-progress").hidden = false;
  const bar = $("#f-progress-bar");
  for (const [n, { file, rel }] of items.entries()) {
    if (upload.cancelled) break;
    const show = (loaded) => {
      $("#f-progress-text").textContent = `Uploading ${n + 1} of ${items.length}: ${rel} (${fmtSize(sent + loaded)} of ${fmtSize(total)})`;
      bar.value = total ? (sent + loaded) / total : (n + 1) / items.length;
    };
    show(0);
    try {
      await putFile(w, folder, rel, file, overwrite, show);
      done += 1;
    } catch (e) {
      if (e.cancelled) break;
      failed.push(`${rel}: ${e.message}`);
    }
    sent += file.size;
  }
  upload.xhr = null;
  $("#f-progress").hidden = true;
  msg(failed.length
    ? `Uploaded ${done} of ${items.length}. Failed: ${failed.slice(0, 3).join("; ")}${failed.length > 3 ? "…" : ""}`
    : upload.cancelled ? `Cancelled after ${done} of ${items.length}.` : `Uploaded ${done} file${done === 1 ? "" : "s"} to ${folder}.`,
  failed.length > 0);
  if (state.tab === "files" && current()?.name === w.name) loadFiles(folder);
}

$("#f-upload").addEventListener("click", () => $("#f-pick").click());
$("#f-upload-dir").addEventListener("click", () => $("#f-pick-dir").click());
$("#f-pick").addEventListener("change", (ev) => {
  uploadFiles([...ev.target.files].map((file) => ({ file, rel: file.name })));
  ev.target.value = "";
});
$("#f-pick-dir").addEventListener("change", (ev) => {
  uploadFiles([...ev.target.files].map((file) => ({ file, rel: file.webkitRelativePath || file.name })));
  ev.target.value = "";
});
$("#f-cancel").addEventListener("click", () => {
  upload.cancelled = true;
  upload.xhr?.abort();
});

// Drag and drop: files, and folders (walked with the entries API)
async function droppedItems(dt) {
  const entries = [...dt.items].map((i) => i.webkitGetAsEntry?.()).filter(Boolean);
  if (!entries.length) return [...dt.files].map((file) => ({ file, rel: file.name }));
  const out = [];
  const walk = async (entry, prefix) => {
    if (entry.isFile) {
      out.push({ file: await new Promise((ok, bad) => entry.file(ok, bad)), rel: prefix + entry.name });
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      for (;;) {                          // readEntries returns them in batches
        const batch = await new Promise((ok, bad) => reader.readEntries(ok, bad));
        if (!batch.length) break;
        for (const e of batch) await walk(e, `${prefix}${entry.name}/`);
      }
    }
  };
  for (const e of entries) await walk(e, "");
  return out;
}
const drop = $("#f-drop");
drop.addEventListener("dragover", (ev) => {
  if (![...ev.dataTransfer.types].includes("Files")) return;
  ev.preventDefault();
  drop.classList.add("dropping");
});
drop.addEventListener("dragleave", (ev) => { if (!drop.contains(ev.relatedTarget)) drop.classList.remove("dropping"); });
drop.addEventListener("drop", async (ev) => {
  if (![...ev.dataTransfer.types].includes("Files")) return;
  ev.preventDefault();
  drop.classList.remove("dropping");
  try {
    uploadFiles(await droppedItems(ev.dataTransfer));
  } catch (e) {
    msg(`Couldn't read the dropped files: ${e.message}`, true);
  }
});

// ------------------------------------------------------------------ logs

async function loadLogs() {
  const w = current();
  if (!w) return;
  $("#logs").textContent = "Loading…";
  try {
    const { log } = await api("GET", wsPath(w.name, "/logs"));
    let text = log || "(no output)";
    if (w.agent === "hermes") {
      try {
        const g = await api("GET", wsPath(w.name, "/gateway"));
        gatewayState[w.name] = g.state;
        text += `\n\n──── Hermes gateway (${g.state}) ────\n${g.log || "(no output)"}`;
      } catch (e) { text += `\n\n──── Hermes gateway ────\n${e.message}`; }
    }
    const el = $("#logs");
    el.textContent = text;
    el.scrollTop = el.scrollHeight;
  } catch (e) {
    $("#logs").textContent = e.message;
  }
}
$("#logs-refresh").addEventListener("click", loadLogs);

// ------------------------------------------------------------------ Apple builds (per workspace)

const BUILD_TONE = { passed: "ok", running: "warn", queued: "warn", failed: "bad", error: "bad", timeout: "bad",
  stale: "warn" };
const ACTIVE = ["queued", "running", "stale"];
const bstate = { for: null, sel: null, offset: 0, timer: null, jobs: [] };
const dur = (s) => (s == null ? "" : s < 90 ? `${s} s` : `${Math.round(s / 60)} min`);
function bMsg(text, isErr = false) { const e = $("#b-msg"); e.textContent = text; e.classList.toggle("err", isErr); }

async function loadBuilds(fresh = false) {
  clearTimeout(bstate.timer);
  const w = current();
  if (!w || state.view !== "ws" || state.tab !== "builds") return;
  if (bstate.for !== w.name) {
    Object.assign(bstate, { for: w.name, sel: null, offset: 0, jobs: [] });
    $("#b-detail").hidden = true;
    bMsg("");
  }
  let r;
  try { r = await api("GET", wsPath(w.name, "/builds")); }
  catch (e) { $("#b-status").textContent = e.message; bstate.timer = setTimeout(loadBuilds, 10000); return; }
  const online = r.workers.filter((x) => x.online);
  bstate.signing = r.signing || [];
  $("#b-status").textContent = !r.host ? "No build host set up yet: Build workers → Apple builds."
    : !r.connected ? `Build host ${r.host}: not connected${r.error ? ` (${r.error})` : ""}`
      : `Build host ${r.host} · Mac workers: ${r.workers.map((x) => `${x.name} (${x.online ? "online" : "offline"}${x.xcode ? `, Xcode ${x.xcode}` : ""})`).join(", ") || "none yet"}`
        + (online.length ? "" : " · jobs wait in the queue until a worker is online");
  bstate.jobs = r.jobs;
  const head = el("tr", {}, ...["Build", "Action", "Scheme", "Commit", "State", "Time", "Worker"].map((h) => el("th", { textContent: h })));
  const rows = r.jobs.map((j) => {
    const pill = el("span", { className: `pill ${BUILD_TONE[j.state] || ""}`, textContent: j.state });
    const tr = el("tr", { className: j.id === bstate.sel ? "sel" : "" },
      el("td", { className: "mono", textContent: j.id }), el("td", { textContent: j.spec?.action || "" }),
      el("td", { textContent: j.spec?.scheme || "" }), el("td", { className: "mono", textContent: (j.commit || "").slice(0, 10) }),
      el("td", {}, pill), el("td", { textContent: dur(j.summary?.seconds) }), el("td", { textContent: j.worker || "" }));
    tr.dataset.id = j.id;
    tr.addEventListener("click", () => openBuild(j.id));
    return tr;
  });
  if (!rows.length) rows.push(el("tr", {}, el("td", { colSpan: 7, className: "note muted",
    textContent: "No builds yet. Queue one above, or ask the agent (its aio-builds MCP tools)." })));
  $("#b-jobs").replaceChildren(head, ...rows);
  if (bstate.sel) await showBuild(fresh);
  const busy = r.jobs.some((j) => ACTIVE.includes(j.state));
  bstate.timer = setTimeout(loadBuilds, busy ? 3000 : 15000);
}

function openBuild(id) {
  Object.assign(bstate, { sel: id, offset: 0 });
  $("#b-log").textContent = "";
  $("#b-shots").replaceChildren();
  $("#b-arts").replaceChildren();
  $("#b-detail").hidden = false;
  $$("#b-jobs tr[data-id]").forEach((tr) => tr.classList.toggle("sel", tr.dataset.id === id));
  showBuild(true);
}

async function showBuild(full) {
  const w = current();
  const j = bstate.jobs.find((x) => x.id === bstate.sel);
  if (!w) return;
  if (!j) {     // just queued: the build host's next snapshot brings it
    $("#b-d-title").textContent = `${bstate.sel} · queued`;
    $("#b-d-meta").textContent = "Waiting for the build host…";
    $("#b-cancel").hidden = $("#b-abandon").hidden = true;
    return;
  }
  const base = `/api/${wsPath(w.name, `/builds/${j.id}`)}`;
  $("#b-d-title").textContent = `${j.spec?.action} ${j.spec?.scheme} · ${j.state}`;
  const s = j.summary || {};
  $("#b-d-meta").textContent = [`commit ${j.commit?.slice(0, 12)}`, j.spec?.project, j.spec?.destination,
    j.spec?.configuration, `queued ${j.spec?.submitted || ""} by ${j.spec?.by === "agent" ? "the agent" : "you"}`,
    j.worker && `worker ${j.worker}`, s.xcode, s.seconds != null && dur(s.seconds), s.error && `error: ${s.error}`]
    .filter(Boolean).join(" · ");
  $("#b-cancel").hidden = !["queued", "running"].includes(j.state);
  $("#b-abandon").hidden = j.state !== "stale";
  const exp = $("#b-export");
  const canExport = j.spec?.action === "archive" && j.state === "passed" && (j.artifacts || []).includes("build.xcarchive.zip");
  if (exp.dataset.job !== j.id) {
    exp.dataset.job = j.id;
    exp.hidden = !canExport;
    if (canExport) {
      const idents = bstate.signing || [];
      exp.elements.identity.replaceChildren(...idents.map((s) => el("option", { value: s.id, textContent: `${s.id} (${s.name})` })));
      if (!idents.length) exp.elements.identity.append(el("option", { value: "", textContent: "none assigned (Access tab)" }));
    }
  }
  // the log, from where we got to
  if (full || ACTIVE.includes(j.state) || j.log_size > bstate.offset) {
    try {
      const res = await fetch(`${base}/log?offset=${bstate.offset}`, { headers: { "X-Requested-With": "sbui" } });
      const t = await res.text();
      if (res.ok && t) {
        const pre = $("#b-log");
        const atEnd = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 20;
        pre.textContent += t;
        bstate.offset += new TextEncoder().encode(t).length;
        if (atEnd) pre.scrollTop = pre.scrollHeight;
      }
    } catch { /* next time */ }
  }
  if (!j.summary || !full) return;
  const files = s.files || [];
  const shots = files.filter((f) => /^screenshots\/[^/]+\.png$/.test(f));
  $("#b-shots").replaceChildren(...shots.map((f) => {
    const name = f.slice("screenshots/".length), thumb = `screenshots/thumbs/${name}`;
    const src = (p) => `${base}/file?path=${encodeURIComponent(p)}`;
    return el("a", { href: src(f), target: "_blank", rel: "noopener", title: name },
      el("img", { src: src(files.includes(thumb) ? thumb : f), alt: name, loading: "lazy" }),
      el("span", { className: "muted", textContent: name }));
  }));
  $("#b-save").hidden = !shots.length;
  $("#b-save-btn").onclick = async () => {
    const btn = $("#b-save-btn");
    btn.disabled = true;
    try {
      const r = await api("POST", wsPath(w.name, `/builds/${j.id}/screenshots`), { folder: $("#b-save input").value.trim() });
      bMsg(`Saved ${r.paths.length} screenshot(s) into the project: ${r.paths.length > 3 ? r.paths.slice(0, 3).join(", ") + ", …" : r.paths.join(", ")}`);
    } catch (e) { bMsg(e.message, true); }
    btn.disabled = false;
  };
  const arts = j.artifacts || [];
  $("#b-arts").replaceChildren(...(arts.length ? [el("span", { className: "muted", textContent: "Artifacts: " })] : []),
    ...arts.flatMap((a) => {
      const copy = el("button", { className: "btn", type: "button", textContent: "Copy into workspace",
        title: `To .aio-builds/${j.id}/${a} in the project folder` });
      copy.addEventListener("click", async () => {
        copy.disabled = true;
        try { const r = await api("POST", wsPath(w.name, `/builds/${j.id}/fetch?name=${encodeURIComponent(a)}`)); bMsg(`Copied to ${r.path} in the project folder.`); }
        catch (e) { bMsg(e.message, true); }
        copy.disabled = false;
      });
      return [el("a", { className: "btn", href: `${base}/artifact?name=${encodeURIComponent(a)}`, textContent: `⬇ ${a}` }), copy];
    }));
}

$("#b-export").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const w = current(), f = ev.currentTarget.elements;
  try {
    const r = await api("POST", wsPath(w.name, "/builds/export"), { from: bstate.sel, identity: f.identity.value,
      method: f.method.value, upload: f.upload.checked });
    bMsg(`Queued export ${r.id}, sealed for ${r.workers.join(", ")}.`);
    openBuild(r.id);
  } catch (e) { bMsg(e.message, true); }
  loadBuilds();
});

async function buildAction(what) {
  const w = current();
  if (!w || !bstate.sel) return;
  if (what === "abandon" && !confirm("Mark this build abandoned? Do it when its worker is gone for good.")) return;
  try { await api("POST", wsPath(w.name, `/builds/${bstate.sel}/${what}`)); bMsg(what === "cancel" ? "Cancel requested." : "Marked abandoned."); }
  catch (e) { bMsg(e.message, true); }
  loadBuilds();
}
$("#b-cancel").addEventListener("click", () => buildAction("cancel"));
$("#b-abandon").addEventListener("click", () => buildAction("abandon"));
$("#b-close").addEventListener("click", () => { bstate.sel = null; $("#b-detail").hidden = true; loadBuilds(); });
$("#b-refresh").addEventListener("click", () => loadBuilds(true));
function bActionChanged() {
  const a = $("#b-form").elements.action.value;
  $("#b-shot-opts").hidden = !["run", "screenshots"].includes(a);
  $$("#b-shot-opts [data-for]").forEach((x) => { x.hidden = x.dataset.for !== a; });
}
$("#b-form").elements.action.addEventListener("change", bActionChanged);

$("#b-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const w = current();
  const f = ev.currentTarget.elements;
  const body = Object.fromEntries(["action", "scheme", "project", "destination", "configuration", "ref"].map((k) => [k, f[k].value.trim()]));
  if (["run", "screenshots"].includes(body.action)) {
    Object.assign(body, { devices: f.devices.value, locales: f.locales.value, appearance: f.appearance.value,
      status_bar: f.status_bar.checked, grant_permissions: f.grant_permissions.checked });
    if (body.action === "run" && f.shots.value.trim()) body.shots = f.shots.value;
    if (body.action === "screenshots") body.only_testing = f.only_testing.value;
  }
  bMsg("Sending the commit to the build host…");
  try {
    const j = await api("POST", wsPath(w.name, "/builds"), body);
    bMsg(`Queued ${j.id} (${j.commit.slice(0, 10)}).`);
    await loadBuilds();
    openBuild(j.id);
  } catch (e) { bMsg(e.message, true); }
});

// ------------------------------------------------------------------ Apple builds (Build workers page: build host, Mac workers)

function bhMsg(text, isErr = false) { const e = $("#bh-msg"); e.textContent = text; e.classList.toggle("err", isErr); }

async function loadBuildHost() {
  let r;
  try { r = await api("GET", "builds"); } catch (e) { return bhMsg(e.message, true); }
  const f = $("#bh-form").elements;
  if (document.activeElement?.form !== $("#bh-form")) { f.host.value = r.host; f.port.value = r.port; }
  $("#bh-key").textContent = r.publicKey;
  $("#bh-cmd-host").textContent = `tar xzf aio-buildhost.tar.gz && aio-buildhost/bin/install-buildhost --ui-key '${r.publicKey}'`;
  // The Mac reaches the build host from outside: a loopback address means this machine
  const [user, at] = r.host.includes("@") ? r.host.split("@") : ["aiogit", r.host];
  const host = !at || /^(127\.|localhost$|::1$)/.test(at) ? location.hostname : at;
  // the hosts' keys go with the command, so the Mac doesn't trust them on first contact
  const known = (lines) => ` --known-hosts ${btoa(lines.join("\n") + "\n")}`;
  const hostLabel = (h, p) => (Number(p) === 22 ? h : `[${h}]:${p}`);
  $("#bh-cmd-mac").textContent = `tar xzf aio-build-worker.tar.gz && aio-build-worker/buildhost/install-worker --host ${user}@${host}`
    + (Number(r.port) && Number(r.port) !== 22 ? ` --port ${r.port}` : "")
    + (r.hostKey ? known([`${hostLabel(host, r.port || 22)} ${r.hostKey}`]) : "");
  renderBuildRemote(r, user, known, hostLabel);
  if (!r.host || !r.workers.length) $("#bh-setup").open = true;
  setPill($("#bh-state"), "build host", !r.host ? "not set up" : r.connected ? "connected" : "not connected",
    !r.host ? "" : r.connected ? "ok" : "bad");
  if (r.error) bhMsg(r.error, true);
  let keys = [];
  if (r.connected) { try { keys = (await api("GET", "builds/worker-keys")).workers; } catch { /* shown above */ } }
  const names = [...new Set([...keys.map((k) => k.name), ...r.workers.map((x) => x.name)])];
  const rows = names.map((n) => {
    const hb = r.workers.find((x) => x.name === n) || {};
    const del = el("button", { className: "btn ghost danger", type: "button", textContent: "Remove" });
    del.addEventListener("click", async () => {
      if (!confirm(`Remove worker ${n}? Its key stops working on the build host.`)) return;
      try { await api("DELETE", `builds/workers/${encodeURIComponent(n)}`); bhMsg(`Removed ${n}.`); } catch (e) { bhMsg(e.message, true); }
      loadBuildHost();
    });
    const facts = [hb.online ? "online" : hb.seen ? `offline, last seen ${when(hb.seen)}` : "never connected",
      hb.xcode ? `Xcode ${hb.xcode}` : hb.probing ? "probing Xcode…" : hb.seen && "Xcode unknown",
      hb.macos && `macOS ${hb.macos}`, hb.tart, hb.max_vms && `up to ${hb.max_vms} VM(s)`,
      hb.running?.length && `running ${hb.running.length}`, hb.image].filter(Boolean).join(" · ");
    // ask the worker to read its image's Xcode version again (new-enough workers auto-probe)
    const reprobe = el("button", { className: "btn ghost", type: "button", textContent: "Re-probe" });
    reprobe.addEventListener("click", async () => {
      try {
        await api("POST", `builds/workers/${encodeURIComponent(n)}/reprobe`);
        bhMsg(hb.online ? `Asked ${n} to re-probe its Xcode version; it updates when a VM is free.`
          : `${n} will re-probe when it next connects.`);
      } catch (e) { bhMsg(e.message, true); }
    });
    const jc = r.jumpCerts?.[n];
    let certBox = null;
    if (jc) {
      // the Mac's VPS certificate: public, run once on the Mac (renewals come through the build host)
      // next to the worker's key: worker_key (RSA, the key policy) or, from before it, worker_ed25519
      const file = jc.cert.startsWith("ssh-rsa-") ? "worker_key" : "worker_ed25519";
      const cmd = `printf '%s\\n' '${jc.cert}' > ~/.aio-build/${file}-cert.pub && launchctl kickstart -k gui/$(id -u)/dev.agent-sandboxes.build-worker`;
      const copy = el("button", { className: "btn", type: "button", textContent: "Copy" });
      const code = el("code", { textContent: cmd });
      copy.addEventListener("click", async () => {
        try { await navigator.clipboard.writeText(cmd); bhMsg("Copied."); }
        catch { getSelection().selectAllChildren(code); bhMsg("Selected: copy it with Ctrl+C / ⌘C."); }
      });
      certBox = el("details", { className: "bh-cert", open: !hb.seen },
        el("summary", { textContent: `On a Mac elsewhere: its VPS certificate (until ${new Date(jc.expires * 1000).toLocaleDateString()})` }),
        el("p", { className: "hint", textContent: "Run this once on the Mac. Later renewals reach it on their own." }),
        el("div", { className: "bh-cmd" }, code, copy));
    }
    // a new key for the same worker (install-worker made one): the add form, with the name filled in
    const replace = el("button", { className: "btn ghost", type: "button", textContent: "Replace key" });
    replace.addEventListener("click", () => {
      const f = $("#bh-add").elements;
      f.name.value = n; f.key.value = ""; f.key.focus();
      bhMsg(`Paste ${n}'s new key (the one install-worker printed) and press Add worker: it replaces the old one.`);
    });
    const weak = keys.find((k) => k.name === n && !/^ssh-rsa |^ecdsa-sha2-nistp(384|521) /.test(k.key));
    return el("div", { className: "keyrow" },
      el("div", { className: "bh-worker" }, el("strong", { textContent: n }), el("div", { className: "muted", textContent: facts }),
        weak ? el("div", { className: "policy-weak", textContent: "Its key is below the key policy: install the worker again on the Mac (same command), then Replace key." }) : "",
        certBox), el("div", { className: "row" }, reprobe, replace, del));
  });
  if (!rows.length) rows.push(el("p", { className: "muted", textContent: r.connected ? "No workers yet: add one below." : "Connect to the build host to see its workers." }));
  $("#bh-workers").replaceChildren(...rows);
}
// Macs on other networks: through the sharing relay's VPS (a jump account and a second tunnel)
const REMOTE_TUNNEL = { up: ["ok", "tunnel up"], connecting: ["warn", "connecting"], down: ["bad", "tunnel down"], off: ["", "off"] };

function renderBuildRemote(r, user, known, hostLabel) {
  const x = r.remote || {};
  const box = $("#bh-remote");
  box.checked = !!x.on;
  box.disabled = !x.on && !x.relayReady;
  $("#bh-remote-why").hidden = !!(x.on || x.relayReady);
  $("#bh-remote-why").textContent = "It needs the sharing relay first: set up the VPS in Settings → Sharing relay.";
  $("#bh-remote-steps").hidden = !x.on;
  const st = $("#bh-remote-state");
  st.hidden = !x.on;
  const [tone, word] = REMOTE_TUNNEL[x.tunnel?.state] || ["", x.tunnel?.state || ""];
  st.className = `pill ${tone}`;
  st.textContent = word;
  st.title = x.tunnel?.error ? `${x.tunnel.error}${/forward/i.test(x.tunnel.error) ? " (run the VPS script again?)" : ""}` : "";
  if (!x.on) return;
  const cmd = `tar xzf aio-build-worker.tar.gz && aio-build-worker/buildhost/install-worker --host ${user}@127.0.0.1`
    + ` --port ${x.buildPort} --jump ${x.jumpUser}@${x.vps}` + (x.sshPort !== 22 ? ` --jump-port ${x.sshPort}` : "");
  // both keys pinned, or neither (a missing one would make the Mac refuse that host)
  $("#bh-cmd-remote").textContent = r.hostKey && x.vpsKnown
    ? cmd + known([`${hostLabel("127.0.0.1", x.buildPort)} ${r.hostKey}`, x.vpsKnown])
    : cmd;
  if (!r.hostKey) bhMsg("Test the connection to the build host first, so its key can be pinned on the Mac.", true);
  else if (x.vpsKnown && !/ ssh-rsa /.test(` ${x.vpsKnown} `))
    bhMsg("The VPS's pinned host key isn't its RSA key yet (the key policy): run the VPS script, then Settings → Sharing relay → Re-check host key, before installing a Mac.", true);
}

$("#bh-remote").addEventListener("change", async (ev) => {
  const box = ev.currentTarget, f = $("#bh-form").elements;
  box.disabled = true;
  try {
    await api("PUT", "builds/config", { host: f.host.value.trim(), port: Number(f.port.value || 22), remote: box.checked });
    bhMsg(box.checked ? "On: run the VPS script again, once (Settings → Sharing relay), then install the Mac with the command below."
      : "Off: the build tunnel is closed. The VPS's jump account stays until you run the script again.");
  } catch (e) { box.checked = !box.checked; bhMsg(e.message, true); }
  box.disabled = false;
  setTimeout(loadBuildHost, 1500);
});

$("#bh-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.currentTarget.elements;
  try { await api("PUT", "builds/config", { host: f.host.value.trim(), port: Number(f.port.value || 22) }); bhMsg("Saved; connecting…"); }
  catch (e) { return bhMsg(e.message, true); }
  setTimeout(loadBuildHost, 2500);
});
$("#bh-test").addEventListener("click", async () => {
  bhMsg("Testing…");
  try { const r = await api("POST", "builds/test"); bhMsg(`Connected: aio-buildd ${r.version}.`); }
  catch (e) { bhMsg(e.message, true); }
  loadBuildHost();
});
$("#bh-add").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.currentTarget.elements;
  try {
    await api("POST", "builds/workers", { name: f.name.value.trim(), key: f.key.value.trim() });
    bhMsg(`Added ${f.name.value.trim()}. Start the worker on the Mac.`
      + ($("#bh-remote").checked ? " For a Mac elsewhere, run its certificate command (under the worker) on the Mac." : ""));
    f.name.value = ""; f.key.value = "";
  } catch (e) { bhMsg(e.message, true); }
  loadBuildHost();
});
for (const b of document.querySelectorAll(".bh-cmd [data-copy]")) {
  b.addEventListener("click", async () => {
    const code = b.previousElementSibling;
    try { await navigator.clipboard.writeText(code.textContent); bhMsg("Copied."); }
    catch { getSelection().selectAllChildren(code); bhMsg("Selected: copy it with Ctrl+C / ⌘C."); }
  });
}
$("#bh-copy").addEventListener("click", async () => {
  try { await navigator.clipboard.writeText($("#bh-key").textContent); bhMsg("Copied."); }
  catch { getSelection().selectAllChildren($("#bh-key")); bhMsg("Selected: copy it with Ctrl+C / ⌘C."); }
});

// ------------------------------------------------------------------ access (per-workspace policy)

function el(tag, props = {}, ...kids) {
  const n = Object.assign(document.createElement(tag), props);
  n.append(...kids);
  return n;
}

function checkItem(name, value, checked, title, sub) {
  const input = el("input", { type: "checkbox", name, value, checked });
  return el("label", { className: "check" }, input,
    el("span", {}, el("strong", { textContent: title }), " ", el("span", { className: "muted", textContent: sub })));
}

const lines = (text) => text.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
// The allowlist: one entry per line; a line with a path (a rule: [METHOD] https://host/path) is kept whole
const allowLines = (text) => text.split("\n").map((x) => x.trim()).filter(Boolean)
  .flatMap((x) => (x.includes("/") ? [x] : lines(x)));

let poolTokenIds = [];
async function loadAccess() {
  const w = current();
  if (!w) return;
  const form = $("#access-form");
  $("#acc-msg").textContent = "";
  $("#acc-msg").classList.remove("err");
  $("#acc-port").textContent = `(127.0.0.1:${w.port})`;
  try {
    const [{ policy, chatShares, ask }, pool] = await Promise.all([api("GET", wsPath(w.name, "/policy")), api("GET", "pool")]);
    if (current()?.name !== w.name) return;
    const ssh = $("#acc-ssh");
    ssh.replaceChildren(...pool.ssh.map((k) =>
      checkItem("ssh", k.id, policy.ssh_keys.includes(k.id), k.id, `${k.type} ${k.fingerprint}`)));
    if (!pool.ssh.length) ssh.append(el("p", { className: "muted", textContent: "No SSH keys in the pool yet — add one under Keys & tokens." }));
    poolTokenIds = pool.tokens.map((t) => t.id);
    const tok = $("#acc-tokens");
    tok.replaceChildren(...pool.tokens.filter((t) => t.service !== "anthropic").map((t) =>
      checkItem("token", t.id, policy.tokens.includes(t.id), t.id, `${t.label} → $${t.env_var}`)));
    if (!pool.tokens.length) tok.append(el("p", { className: "muted", textContent: "No API tokens in the pool yet — add one under Keys & tokens." }));
    const sig = $("#acc-signing");
    sig.replaceChildren(...(pool.signing || []).map((s) =>
      checkItem("signing", s.id, (policy.signing || []).includes(s.id), s.id,
        `${s.name} · ${s.profiles.map((p) => `${p.bundle_id} (${p.type})`).join(", ") || "no profiles"}`)));
    if (!(pool.signing || []).length) sig.append(el("p", { className: "muted", textContent: "No signing identities yet — add one under Keys & tokens." }));
    $("#acc-net").replaceChildren(...Object.entries(pool.netModes).map(([mode, desc]) =>
      el("label", { className: "check" }, el("input", { type: "radio", name: "mode", value: mode, checked: policy.network.mode === mode }),
        el("span", {}, el("strong", { textContent: mode }), " ", el("span", { className: "muted", textContent: desc })))));
    form.elements.allow.value = policy.network.allow.join("\n");
    form.elements.ask.checked = !!policy.network.ask;
    renderAskWhy(ask, policy);
    loadBlocked(w.name);
    form.elements.deny.value = policy.network.deny.join("\n");
    form.elements.listen.value = (policy.network.listen || []).join(", ");
    form.elements.memory.value = policy.limits.memory;
    form.elements.pids.value = policy.limits.pids || "";
    form.elements.cpus.value = policy.limits.cpus || "";
    form.elements.cpus.placeholder = w.kind === "microvm" ? "default: 2" : "0 = no limit";
    form.elements.disk.value = policy.limits.disk || "";
    form.elements.browser_memory.value = policy.limits.browser_memory || "";
    form.elements.browser_cpus.value = policy.limits.browser_cpus || "";
    form.elements.claude_md.checked = policy.claude_md;
    const ce = $("#acc-claude-endpoint"), cm = policy.claude_model || {};
    const known = pool.tokens.filter((t) => t.claudeModel);
    ce.replaceChildren(
      el("option", { value: "", textContent: "Your Claude subscription (default)" }),
      ...known.map((t) => el("option", { value: t.id,
        textContent: `${t.id} (${t.service === "anthropic" ? "Anthropic API key" : t.label})` })),
      ...(cm.endpoint && !known.some((t) => t.id === cm.endpoint)
        ? [el("option", { value: cm.endpoint, textContent: `${cm.endpoint} (no longer in the pool)` })] : []),
      el("option", { value: CLAUDE_KEYLESS, textContent: "A server that needs no key" }));
    ce.value = cm.endpoint || (cm.base_url ? CLAUDE_KEYLESS : "");
    form.elements.claude_base_url.value = cm.base_url || "";
    form.elements.claude_model.value = cm.model || "";
    form.elements.claude_fast_model.value = cm.fast_model || "";
    claudeEndpointChanged();
    const llm = $("#acc-hermes-llm");
    const llmTokens = pool.tokens.filter((t) => LLM_SERVICES.includes(t.service));
    llm.replaceChildren(
      ...llmTokens.map((t) => el("option", { value: t.id, textContent: `${t.id} (${t.label})` })),
      el("option", { value: NEW_LLM, textContent: "Add an API key…" }),
      el("option", { value: "", textContent: "A server that needs no key" }));
    // Nothing set yet: offer the first pool key, or adding one
    llm.value = policy.hermes?.llm || (policy.hermes?.base_url ? "" : llmTokens[0]?.id || NEW_LLM);
    form.elements.hermes_model.value = policy.hermes?.model || "";
    form.elements.hermes_base_url.value = policy.hermes?.base_url || "";
    for (const p of ["telegram", "discord", "slack"]) form.elements[`users_${p}`].value = policy.hermes?.allowed_users?.[p] || "";
    const guests = chatShares || [];
    $("#h-chat-guests").hidden = !guests.length;
    $("#h-chat-guests").textContent = guests.length ? "Also allowed, by shares (Share tab): "
      + guests.map((c) => `${c.platform} ${c.user} (${c.label}, ${fmtLeft(c.expires)})`).join("; ") + "." : "";
    for (const n of ["hermes_new_id", "hermes_new_url", "hermes_new_key"]) form.elements[n].value = "";
    hermesLlmChanged();
    form.elements.vm_browser.checked = !!policy.vm_browser;
    form.elements.builds.checked = !!policy.builds;
    form.elements.container.value = policy.network.container;
    $("#acc-restart").hidden = w.claude === "stopped";
    loadWsSshAccess(w);
  } catch (e) {
    $("#acc-msg").textContent = e.message;
    $("#acc-msg").classList.add("err");
  }
}

async function saveAccess(restart) {
  const w = current();
  const form = $("#access-form");
  const out = $("#acc-msg");
  out.classList.remove("err");
  let llm = w.agent === "hermes" ? form.elements.hermes_llm.value : "";
  if (llm === NEW_LLM) {
    // Add the key to the pool first; the policy below then ticks and uses it
    const service = form.elements.hermes_new_service.value;
    const url = form.elements.hermes_new_url.value.trim();
    const id = form.elements.hermes_new_id.value.trim() || defaultLlmId(service, url);
    const key = form.elements.hermes_new_key.value.trim();
    if (!key) {
      out.textContent = service === "custom"
        ? "Hermes model: paste the server's API key, or pick “A server that needs no key”."
        : "Hermes model: paste the API key.";
      out.classList.add("err");
      return;
    }
    out.textContent = "Adding the key to the pool…";
    try {
      await api("POST", "pool/tokens", { id, service, secret: key,
        custom: service === "custom" ? { upstream: url, header: "Authorization", format: "Bearer {}",
          env_var: `${id.toUpperCase().replace(/-/g, "_").replace(/^(\d)/, "LLM_$1")}_API_KEY` } : undefined });
    } catch (e) {
      out.textContent = `Hermes model: ${e.message}`;
      out.classList.add("err");
      return;
    }
    llm = id;
    // It's in the pool now: a retry (if the policy below fails) picks it, not adds it again
    poolTokenIds.push(id);
    const sel = form.elements.hermes_llm;
    sel.insertBefore(el("option", { value: id, textContent: id }), sel.querySelector(`option[value="${NEW_LLM}"]`));
    sel.value = id;
    hermesLlmChanged();
  }
  const tokens = $$('input[name="token"]:checked', form).map((i) => i.value);
  if (llm && !tokens.includes(llm)) tokens.push(llm);     // the provider's key comes with it
  const body = {
    ssh_keys: $$('input[name="ssh"]:checked', form).map((i) => i.value),
    tokens,
    signing: $$('input[name="signing"]:checked', form).map((i) => i.value),
    network: { mode: form.elements.mode?.value || "claude-code", allow: allowLines(form.elements.allow.value), deny: lines(form.elements.deny.value),
      container: form.elements.container.value || "open", listen: lines(form.elements.listen.value),
      ask: form.elements.ask.checked },
    limits: { memory: form.elements.memory.value.trim(), pids: Number(form.elements.pids.value || 0),
      cpus: Number(form.elements.cpus.value || 0), disk: form.elements.disk.value.trim(),
      browser_memory: form.elements.browser_memory.value.trim(), browser_cpus: Number(form.elements.browser_cpus.value || 0) },
    claude_md: form.elements.claude_md.checked,
    vm_browser: form.elements.vm_browser.checked,
    builds: form.elements.builds.checked,
    claude_model: claudeModelBody(form),
    hermes: { llm, model: form.elements.hermes_model.value.trim(),
      base_url: form.elements.hermes_base_url.value.trim(),
      allowed_users: Object.fromEntries(["telegram", "discord", "slack"].map((p) =>
        [p, lines(form.elements[`users_${p}`].value).join(",")])) },
  };
  out.textContent = "Saving…";
  try {
    let res;
    try {
      res = await api("PUT", wsPath(w.name, "/policy"), body);
    } catch (e) {
      if (!e.data?.needsConfirm) throw e;
      if (!await confirmWarnings(e.data.warnings, "Saving this")) {
        out.textContent = "Not saved.";
        return;
      }
      res = await api("PUT", wsPath(w.name, "/policy"), { ...body, confirm: true });
    }
    if (restart) {
      out.textContent = `Saved.${res.notes?.length ? ` ${res.notes.join(" ")}` : ""} Restarting ${agentName(w)}…`;
      await api("POST", wsPath(w.name, "/claude/restart"));
      disconnectTerm();
      out.textContent = `Saved and ${agentName(w)} restarted with the new policy.`
        + (w.gateway === "running" ? " Restart the gateway too (Stop, Start) for it." : "");
    } else {
      out.textContent = (res.pending
        ? `Saved. SSH key changes are live; restart ${agentName(w)} for the rest.`
        : w.claude === "stopped" ? `Saved. Applies when ${agentName(w)} starts.` : "Saved and applied.")
        + (res.notes?.length ? ` ${res.notes.join(" ")}` : "") + (warnText(res.warnings) ? ` ${warnText(res.warnings)}` : "");
    }
  } catch (e) {
    out.textContent = e.message;
    out.classList.add("err");
  }
  await refresh();
}
$("#access-form").addEventListener("submit", (ev) => { ev.preventDefault(); saveAccess(false); });

function renderAskWhy(ask, policy) {
  const why = $("#acc-ask-why"), box = $("#access-form").elements.ask, notes = [];
  if (ask && !ask.nono.approvals) notes.push(`Needs nono ${ask.nono.need} or later (this host has ${ask.nono.version || "none"}): run bin/update-host.`);
  if (ask?.portFilter) notes.push("This workspace's connections go through the port filter (host:port entries, or Discord/Slack tokens), so nono can't ask about hosts off the allowlist; tokens' Ask me rules still ask.");
  if (policy.network.mode === "open") notes.push("With Unfiltered internet there's nothing to ask about.");
  box.disabled = !box.checked && (!ask?.nono.approvals || policy.network.mode === "open");
  why.hidden = !notes.length;
  why.textContent = notes.join(" ");
}
$("#access-form").elements.ask.addEventListener("change", (ev) => {
  // a notification when a request waits while this tab is in the background
  if (ev.target.checked && "Notification" in window && Notification.permission === "default") Notification.requestPermission();
});

// ---- Recently blocked: what nono and the port filter refused, with one-click Allow
const ago = (t) => {
  const s = Math.max(0, Date.now() / 1000 - t);
  return s < 90 ? "just now" : s < 5400 ? `${Math.round(s / 60)} min ago` : s < 129600 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} d ago`;
};
const BLOCK_WHY = { host: "not on the allowlist", port: "port not allowed", path: "path not allowed" };
const ignoredKey = (name) => `aio-blocked-ignored:${name}`;
function ignoredBlocks(name) {
  try { return new Set(JSON.parse(localStorage.getItem(ignoredKey(name)) || "[]")); } catch { return new Set(); }
}
async function loadBlocked(name) {
  const box = $("#acc-blocked");
  let res;
  try { res = await api("GET", wsPath(name, "/blocked")); } catch (e) { box.replaceChildren(); return; }
  if (current()?.name !== name) return;
  const ignored = ignoredBlocks(name);
  const rows = res.blocked.filter((r) => !ignored.has(`${r.host}:${r.port}:${r.why}`));
  const head = el("h3", {}, "Recently blocked ", el("span", { className: "muted", textContent: `(last ${res.days} days)` }));
  if (!rows.length) {
    box.replaceChildren(head, el("p", { className: "hint", textContent: "Nothing was refused lately." }));
    return;
  }
  const form = $("#access-form");
  box.replaceChildren(head, ...rows.map((r) => {
    const acts = el("div", { className: "acts" });
    for (const entry of r.suggest) {
      const b = el("button", { className: "btn", type: "button", textContent: `Allow ${entry}` });
      const warn = r.warnings.filter((x) => x.entry === entry);
      if (warn.length) b.title = warn.map((x) => x.why).join("; ");
      if (warn.some((x) => x.level === "danger")) b.classList.add("danger");
      b.addEventListener("click", () => {
        const have = allowLines(form.elements.allow.value);
        if (!have.includes(entry)) form.elements.allow.value = [...have, entry].join("\n");
        saveAccess(false).then(() => loadBlocked(name));
      });
      acts.append(b);
    }
    const ig = el("button", { className: "btn ghost", type: "button", textContent: "Ignore" });
    ig.addEventListener("click", () => {
      const s = ignoredBlocks(name);
      s.add(`${r.host}:${r.port}:${r.why}`);
      try { localStorage.setItem(ignoredKey(name), JSON.stringify([...s].slice(-500))); } catch { /* private mode */ }
      loadBlocked(name);
    });
    acts.append(ig);
    return el("div", { className: "blocked-row" },
      el("div", {}, el("strong", { className: "mono", textContent: r.port && r.why !== "host" ? `${r.host}:${r.port}` : r.host }),
        el("div", { className: "muted", textContent: [BLOCK_WHY[r.why] || r.why, `${r.count}×`, ago(r.last), r.sources.join(", "),
          r.why === "path" ? r.detail : ""].filter(Boolean).join(" · ") })),
      acts);
  }));
}
// Access → Claude's model: your subscription, a pool key, or a keyless server
const CLAUDE_KEYLESS = "+url";
function claudeEndpointChanged() {
  const v = $("#acc-claude-endpoint").value;
  $("#acc-claude-url").hidden = v !== CLAUDE_KEYLESS;
  $("#acc-claude-models").hidden = v === "";
}
function claudeModelBody(form) {
  const v = form.elements.claude_endpoint.value;
  if (!v) return { endpoint: "", base_url: "", model: "", fast_model: "" };
  return { endpoint: v === CLAUDE_KEYLESS ? "" : v, base_url: v === CLAUDE_KEYLESS ? form.elements.claude_base_url.value.trim() : "",
    model: form.elements.claude_model.value.trim(), fast_model: form.elements.claude_fast_model.value.trim() };
}
$("#acc-claude-endpoint").addEventListener("change", claudeEndpointChanged);
// Pool token services Hermes can use as its model provider
const LLM_SERVICES = ["openrouter", "openai", "custom"];
const NEW_LLM = "+new";
function hermesLlmChanged() {
  const v = $("#acc-hermes-llm").value;
  $("#acc-hermes-url").hidden = v !== "";
  $("#acc-hermes-new").hidden = v !== NEW_LLM;
  $("#acc-hermes-new-url").hidden = $("#acc-hermes-new-service").value !== "custom";
}
// A free pool name for a new provider key: openrouter, openai, llm-<host>
function defaultLlmId(service, url) {
  let host = "";
  try { host = new URL(url).hostname; } catch { /* the server says what's wrong with the URL */ }
  const clean = (s) => s.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 36);
  const base = clean(service === "custom" ? `llm-${host || "server"}` : service) || "llm";
  const taken = new Set(poolTokenIds);
  let id = base;
  for (let i = 2; taken.has(id); i++) id = `${base}-${i}`;
  return id;
}
$("#acc-hermes-llm").addEventListener("change", hermesLlmChanged);
$("#acc-hermes-new-service").addEventListener("change", hermesLlmChanged);
$("#acc-restart").addEventListener("click", () => saveAccess(true));

// ------------------------------------------------------------------ keys & tokens pool

let poolData = null;

function poolMsg(text, isErr = false) {
  $("#pool-msg").textContent = text;
  $("#pool-msg").classList.toggle("err", isErr);
}

function renderMatrix(container, kind, items, describe) {
  const rows = items.map((it) => {
    const main = el("div", { className: "assign-main" },
      el("strong", { textContent: it.id }),
      el("div", { className: "assign-desc muted", textContent: describe(it) }));
    if (kind === "signing") main.append(signingProfiles(it));
    if (kind === "ssh" && it.policy === "weak")
      main.append(el("div", { className: "policy-weak", textContent: `${it.keyLabel}: below the key policy. Edit → Generate a new key (RSA-4096), then update where it's registered.` }));

    // The assignment control: a tag box of workspace names, except Claude's
    // model token (anthropic), which is chosen per workspace elsewhere.
    const assigned = (kind === "tokens" && it.service === "anthropic") ? modelForTags(it) : wsTagBox(it, kind);

    const actions = el("div", { className: "assign-acts" });
    if (kind === "ssh" || kind === "tokens") {
      const edit = el("button", { className: "btn ghost", type: "button", textContent: "Edit" });
      edit.addEventListener("click", () => (kind === "ssh" ? editSsh(it) : editToken(it)));
      actions.append(edit);
    }
    if (kind === "ssh") {
      const copy = el("button", { className: "btn ghost", type: "button", textContent: "Copy public key" });
      copy.addEventListener("click", async () => {
        try { await navigator.clipboard.writeText(it.public); poolMsg(`Copied ${it.id}.pub — add it as a deploy key or to your account.`); }
        catch { window.prompt("Public key:", it.public); }
      });
      actions.append(copy);
    }
    if (kind === "signing") {
      const pick = el("input", { type: "file", accept: ".mobileprovision,.provisionprofile", hidden: true, multiple: true });
      const add = el("button", { className: "btn ghost", type: "button", textContent: "+ Profile" });
      add.addEventListener("click", () => pick.click());
      pick.addEventListener("change", async () => {
        try {
          for (const f of pick.files) await api("POST", `pool/signing/${encodeURIComponent(it.id)}/profiles`, { profile: await fileB64(f) });
          poolMsg(`${it.id}: profile added.`);
        } catch (e) { poolMsg(e.message, true); }
        loadPool();
      });
      actions.append(add, pick);
    }
    const del = el("button", { className: "btn ghost danger", type: "button", textContent: "Delete" });
    del.addEventListener("click", async () => {
      if (!confirm(`Delete ${it.id}? It is removed from ${it.workspaces.length || "no"} workspace(s) and from disk.`)) return;
      try { await api("DELETE", `pool/${kind}/${encodeURIComponent(it.id)}`); poolMsg(`Deleted ${it.id}.`); }
      catch (e) { poolMsg(e.message, true); }
      loadPool();
      refresh();
    });
    actions.append(del);
    return el("div", { className: "assign-row" }, main, el("div", { className: "assign-ws" }, assigned), actions);
  });
  if (!items.length) rows.push(el("div", { className: "muted note assign-empty", textContent: "None yet." }));
  container.replaceChildren(...rows);
}

// Read-only tags for Claude's model token: set per workspace under Access.
function modelForTags(it) {
  const box = el("div", { className: "tagbox readonly" });
  const chips = el("div", { className: "tagchips" });
  if (it.modelFor.length) for (const n of it.modelFor) chips.append(el("span", { className: "tagchip", textContent: n }));
  else chips.append(el("span", { className: "tag-none muted", textContent: "no workspaces" }));
  box.append(el("div", { className: "tagfield" }, chips),
    el("div", { className: "assign-hint muted", textContent: "Set per workspace under Access → Claude's model." }));
  return box;
}

// An autosuggesting tag box: add/remove workspaces from the fixed set
// (poolData.workspaces) that this key/token is assigned to; each change PUTs.
function wsTagBox(it, kind) {
  const box = el("div", { className: "tagbox" });
  const chips = el("div", { className: "tagchips" });
  const input = el("input", { className: "taginput", type: "text", autocomplete: "off", spellcheck: false });
  input.ariaLabel = `Add a workspace to ${it.id}`;
  const menu = el("div", { className: "tagmenu", hidden: true });
  const field = el("div", { className: "tagfield" }, chips, input);
  box.append(field, menu);
  const selected = it.workspaces.slice();
  let filtered = [], hi = -1, open = false;

  const put = async (next) => {
    input.disabled = true;
    try {
      await api("PUT", `pool/${kind}/${encodeURIComponent(it.id)}/workspaces`, { workspaces: next });
      selected.splice(0, selected.length, ...next);
      renderChips();
      poolMsg(kind === "tokens" ? `${it.id}: restart the agent in the affected workspace(s) to apply.` : `${it.id}: applied.`);
      refresh();
    } catch (e) { poolMsg(e.message, true); }
    input.disabled = false;
  };
  const add = (n) => { input.value = ""; closeMenu(); if (!selected.includes(n)) put([...selected, n]); else input.focus(); };
  const remove = (n) => put(selected.filter((x) => x !== n));

  function renderChips() {
    chips.replaceChildren(...selected.map((n) => {
      const x = el("button", { className: "tagchip-x", type: "button", textContent: "×", title: `Remove ${n}` });
      x.ariaLabel = `Remove ${n}`;
      x.addEventListener("click", (e) => { e.stopPropagation(); remove(n); });
      return el("span", { className: "tagchip" }, n, x);
    }));
    input.placeholder = selected.length ? "" : "add a workspace…";
  }
  function compute() {
    const q = input.value.trim().toLowerCase();
    filtered = poolData.workspaces.filter((n) => !selected.includes(n) && n.toLowerCase().includes(q));
    hi = filtered.length ? 0 : -1;
  }
  function paintHi() { [...menu.children].forEach((c, i) => c.classList.toggle("hi", i === hi)); }
  function renderMenu() {
    if (!filtered.length) {
      const all = selected.length >= poolData.workspaces.length && poolData.workspaces.length;
      menu.replaceChildren(el("div", { className: "tagmenu-empty muted", textContent: all ? "all workspaces added" : "no match" }));
      return;
    }
    menu.replaceChildren(...filtered.map((n, i) => {
      const o = el("div", { className: "tagopt" + (i === hi ? " hi" : ""), textContent: n });
      o.addEventListener("mousedown", (e) => { e.preventDefault(); add(n); });
      o.addEventListener("mousemove", () => { hi = i; paintHi(); });
      return o;
    }));
  }
  function openMenu() { open = true; compute(); renderMenu(); menu.hidden = false; }
  function closeMenu() { open = false; menu.hidden = true; }

  input.addEventListener("focus", openMenu);
  input.addEventListener("input", openMenu);
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { e.preventDefault(); if (!open) return openMenu(); hi = Math.min(hi + 1, filtered.length - 1); paintHi(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); hi = Math.max(hi - 1, 0); paintHi(); }
    else if (e.key === "Enter") { e.preventDefault(); if (open && hi >= 0 && filtered[hi]) add(filtered[hi]); }
    else if (e.key === "Escape") { if (open) { e.stopPropagation(); closeMenu(); } }
    else if (e.key === "Backspace" && !input.value && selected.length) { e.preventDefault(); remove(selected[selected.length - 1]); }
  });
  input.addEventListener("blur", () => setTimeout(closeMenu, 150));
  field.addEventListener("mousedown", (e) => { if (e.target === field || e.target === chips) { e.preventDefault(); input.focus(); } });

  renderChips();
  return box;
}

const fileB64 = async (file) => {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
};
const day = (iso) => (iso || "").slice(0, 10);

function signingProfiles(it) {
  const list = el("ul", { className: "sign-profiles" });
  for (const p of it.profiles) {
    const gone = new Date(p.expires) < new Date();
    const del = el("button", { className: "btn ghost danger small", type: "button", textContent: "×", title: `Remove ${p.name}` });
    del.addEventListener("click", async () => {
      if (!confirm(`Remove the profile ${p.name}?`)) return;
      try { await api("DELETE", `pool/signing/${encodeURIComponent(it.id)}/profiles/${p.uuid}`); } catch (e) { poolMsg(e.message, true); }
      loadPool();
    });
    list.append(el("li", { className: gone ? "bad" : "" }, `${p.name} · ${p.bundle_id} · ${p.type}${p.devices ? ` (${p.devices} devices)` : ""} · `,
      el("span", { textContent: gone ? `expired ${day(p.expires)}` : `until ${day(p.expires)}` }), " ", del));
  }
  if (!it.profiles.length) list.append(el("li", { className: "muted", textContent: "No provisioning profiles yet: add one (+ Profile)." }));
  return list;
}

async function loadPool() {
  try {
    poolData = await api("GET", "pool");
  } catch (e) {
    return poolMsg(e.message, true);
  }
  loadGoogle();
  renderMatrix($("#m-ssh"), "ssh", poolData.ssh, (k) => `${k.keyLabel || k.type} ${k.fingerprint} · ${k.comment}`);
  renderMatrix($("#m-signing"), "signing", poolData.signing || [], (s) =>
    `${s.name} · team ${s.team} · ${new Date(s.expires) < new Date() ? "EXPIRED " : "until "}${day(s.expires)}`);
  renderMatrix($("#m-tokens"), "tokens", poolData.tokens, (t) => t.service === "google" ? `${t.label} → $${baseUrlVar(t.id)} · ${t.detail}`
    : t.service === "plain" ? `${t.label} → $${t.env_var} · ${t.sent_as}`
    : `${t.label} (${t.upstream}) → $${t.env_var}${t.sent_as ? ` · ${t.sent_as}` : ""}`
    + (t.upstream.startsWith("http://") ? ` · call it via $${baseUrlVar(t.id)}` : ""));
  const sel = $("#tok-service");
  if (!sel.options.length) {
    for (const [k, v] of Object.entries(poolData.services)) sel.append(el("option", { value: k, textContent: `${v.label} → $${v.env_var}` }));
    sel.append(el("option", { value: "custom", textContent: "Custom API, client ID or other value…" }));
    sel.append(el("option", { value: "plain", textContent: "Plain value, visible to the agent (env var)…" }));
    sel.append(el("option", { value: "google", textContent: "Google (Gmail, Calendar): a grant on a connected account…" }));
    for (const [k, v] of Object.entries(poolData.ascPresets || {})) $("#tok-asc-preset").append(el("option", { value: k, textContent: v }));
    $("#tok-asc-preset").value = "testflight";
  }
}

// ---- Google grants in the token form

let googleData = null;

async function showGoogleFields(on) {
  $("#tok-google").hidden = !on;
  if (!on) return;
  try {
    googleData = await api("GET", "google");
  } catch (e) {
    $("#tok-g-detail").textContent = e.message;
    return;
  }
  const acc = $("#tok-g-account");
  acc.replaceChildren(...googleData.accounts.map((a) => el("option", { value: a.id, textContent: `${a.email} (${a.scopes.join(", ")})` })));
  if (!googleData.accounts.length) acc.append(el("option", { value: "", textContent: "None yet: connect one in Google accounts below" }));
  const pre = $("#tok-g-preset");
  if (!pre.options.length) {
    for (const [k, v] of Object.entries(googleData.presets)) pre.append(el("option", { value: k, textContent: v.label }));
  }
  googlePresetChanged();
}

async function googlePresetChanged() {
  const p = googleData?.presets[$("#tok-g-preset").value];
  if (!p) return;
  $("#tok-g-detail").textContent = `${p.detail} Needs the account connected with ${p.scope}.`;
  $("#tok-g-label-wrap").hidden = !p.needsLabel;
  const aid = $("#tok-g-account").value;
  if (!p.needsLabel || !aid) return;
  const sel = $("#tok-g-label");
  sel.replaceChildren(el("option", { value: "", textContent: "Loading labels…" }));
  try {
    const { labels } = await api("GET", `google/accounts/${encodeURIComponent(aid)}/labels`);
    sel.replaceChildren(...labels.sort((a, b) => a.name.localeCompare(b.name))
      .map((l) => el("option", { value: l.id, textContent: l.name === l.id ? l.name : `${l.name} (${l.id})` })));
  } catch (e) {
    sel.replaceChildren(el("option", { value: "", textContent: e.message }));
  }
}
$("#tok-g-preset").addEventListener("change", googlePresetChanged);
$("#tok-g-account").addEventListener("change", googlePresetChanged);


// The add forms double as edit forms: the name is fixed, and a token's value
// (never sent to the page) is kept unless a new one is typed
const poolEditing = { ssh: null, tokens: null };

function setPoolMode(kind, item) {
  const f = $(`#add-${kind}`);
  f.reset();
  poolEditing[kind] = item ? item.id : null;
  f.elements.id.readOnly = !!item;
  $("[data-submit]", f).textContent = item ? "Save" : "Add";
  $(".form-msg", f).textContent = "";
  if (kind === "ssh") {
    $$("[data-edit-only]", f).forEach((x) => (x.hidden = !item));
    f.elements.how.value = item ? "keep" : "generate";
    sshHowChanged();
  } else {
    $("#tok-edit-hint").hidden = !item;
    tokServiceChanged();
  }
}
function openPoolForm(kind, item) {
  setPoolMode(kind, item);
  const f = $(`#add-${kind}`);
  f.hidden = false;
  f.scrollIntoView({ block: "nearest" });
  (item ? f.querySelector("select, input:not([readonly])") : f.elements.id).focus();
  return f.elements;
}
function editSsh(k) {
  const f = openPoolForm("ssh", k);
  f.id.value = k.id;
  f.comment.value = k.comment;
}
function editToken(t) {
  const f = openPoolForm("tokens", t);
  const st = t.settings || {};
  f.id.value = t.id;
  f.service.value = t.service;
  if (t.service === "custom") {
    f.upstream.value = t.upstream;
    f.env_var.value = t.env_var;
    f.mode.value = st.inject_mode || "header";
    f.header.value = st.inject_header || "";
    f.format.value = st.credential_format || "";
    f.param.value = st.query_param_name || "";
    f.path.value = st.path_pattern || "";
    f.token_url.value = st.oauth2?.token_url || "";
    f.client_id.value = st.oauth2?.client_id || "";
    f.scope.value = st.oauth2?.scope || "";
  } else if (t.service === "plain") {
    f.plain_env.value = t.env_var;
    f.plain_note.value = t.label === "Plain value" ? "" : t.label;
  } else if (t.service === "github-app") {
    f.gh_app_id.value = st.app_id || "";
    f.gh_installation_id.value = st.installation_id || "";
    f.gh_repositories.value = (st.repositories || []).join(", ");
    f.gh_permissions.value = Object.entries(st.permissions || {}).map(([k, v]) => `${k}:${v}`).join(", ");
  } else if (t.service === "appstoreconnect") {
    f.asc_key_id.value = st.key_id || "";
    f.asc_issuer_id.value = st.issuer_id || "";
    f.asc_preset.value = st.preset || "testflight";
  }
  const r = st.rules || {};
  f.rules_mode.value = r.mode || "off";
  f.rules_allow.value = (r.allow || []).join("\n");
  f.rules_ask.value = (r.ask || []).join("\n");
  f.rules_deny.value = (r.deny || []).join("\n");
  tokRulesPresets(t.service, r.preset || "");
  f.programs.value = (st.programs || []).join("\n");
  if (t.service === "google") {
    // the account's presets and labels load first
    showGoogleFields(true).then(() => {
      f.g_account.value = st.account || "";
      f.g_preset.value = st.preset || "";
      return googlePresetChanged();
    }).then(() => { if (st.gmail_label) f.g_label.value = st.gmail_label; });
  }
  tokServiceChanged();
}

$$("[data-add]").forEach((b) => b.addEventListener("click", () => openPoolForm(b.dataset.add, null)));
$$(".add-form [data-cancel]").forEach((b) => b.addEventListener("click", () => {
  const f = b.closest("form");
  if (f.id === "add-ssh") setPoolMode("ssh", null);
  else if (f.id === "add-tokens") setPoolMode("tokens", null);
  else f.reset();
  f.hidden = true;
  $(".form-msg", f).textContent = "";
}));
function sshHowChanged() {
  const f = $("#add-ssh").elements, how = f.how.value;
  f.private_key.hidden = how !== "import";
  f.type.closest("label").hidden = how !== "generate";
  $("#ssh-replace-hint").hidden = !poolEditing.ssh || how === "keep";
}
$("#add-ssh").addEventListener("change", (ev) => { if (ev.target.name === "how") sshHowChanged(); });
// nono's route for a pool token; http:// APIs can only be reached through it
const baseUrlVar = (id) => `POOL_${id.replace(/-/g, "_").toUpperCase()}_BASE_URL`;

function tokServiceChanged() {
  const v = $("#tok-service").value, asc = v === "appstoreconnect", ghapp = v === "github-app";
  $("#tok-ghapp").hidden = !ghapp;
  $("#tok-custom").hidden = v !== "custom";
  $("#tok-plain").hidden = v !== "plain";
  $("#tok-asc").hidden = !asc;
  const google = v === "google";
  if (google !== !$("#tok-google").hidden) showGoogleFields(google);
  $("#tok-edit-hint").hidden = !poolEditing.tokens || google;
  $("#tok-secret").hidden = asc || google || ghapp;
  if (ghapp) $("#add-tokens").elements.secret.required = false;
  if (!poolEditing.tokens) tokRulesPresets(v, "");
  tokRulesChanged();
  tokProgramsChanged();
  $("#add-tokens").elements.secret.required = !asc && !google && !ghapp && !poolEditing.tokens;
  tokModeChanged();
}
function tokModeChanged() {
  const mode = $("#tok-mode").value;
  $$("#tok-custom [data-mode]").forEach((x) => { x.hidden = x.dataset.mode !== mode; });
  const basic = $("#tok-service").value === "custom" && mode === "basic_auth";
  const oauth2 = $("#tok-service").value === "custom" && mode === "oauth2";
  const plain = $("#tok-service").value === "plain";
  $("#tok-secret-label").textContent = basic ? "Value (username:password)" : oauth2 ? "Client secret" : plain ? "Value" : "Token";
  $("#add-tokens").elements.secret.type = plain ? "text" : "password";
  $("#add-tokens").elements.secret.placeholder = poolEditing.tokens ? "(unchanged)" : basic ? "client_id:client_secret" : "";
  $("#add-tokens").elements.asc_p8.placeholder = poolEditing.tokens ? "(unchanged: pick a new .p8 to replace it)"
    : "-----BEGIN PRIVATE KEY----- … (or pick the file above)";
  $("#add-tokens").elements.gh_pem.placeholder = poolEditing.tokens ? "(unchanged: pick a new .pem to replace it)"
    : "-----BEGIN RSA PRIVATE KEY----- … (or pick the file above)";
}
$("#tok-mode").addEventListener("change", tokModeChanged);

// ---- a token's method/path rules (ui/netpolicy.py), with what they'd do to its recent requests
const NO_RULES_UI = new Set(["plain", "google", "appstoreconnect", "anthropic"]);   // App Store Connect: its Access preset
const SUBST = new Set(["discord", "slack-bot", "slack-app"]);           // checked by the proxy service, not nono
let rulesTimer = null, rulesSeq = 0;
const NO_PROGRAMS_UI = new Set(["plain", "anthropic", ...SUBST]);    // no nono route to limit

// ---- "Only these programs": nono's process rules on the token's route
function tokProgramsChanged() {
  const service = $("#tok-service").value, f = $("#add-tokens").elements;
  const shown = !NO_PROGRAMS_UI.has(service);
  $("#tok-programs").hidden = !shown;
  if (!shown) return;
  const caps = poolData?.nono || {}, ps = (poolData?.programPresets || {})[service] || {};
  const sel = $("#tok-programs-preset");
  sel.replaceChildren(el("option", { value: "", textContent: "A preset…" }),
    ...Object.entries(ps).map(([k, p]) => el("option", { value: k, textContent: p.label })));
  sel.closest("label").hidden = !Object.keys(ps).length || !caps.processes;
  $("#tok-programs-nono").hidden = !!caps.processes;
  f.programs.disabled = !caps.processes && !f.programs.value.trim();
}
$("#tok-programs-preset").addEventListener("change", (ev) => {
  const p = ((poolData?.programPresets || {})[$("#tok-service").value] || {})[ev.target.value];
  if (p) $("#add-tokens").elements.programs.value = p.programs.join("\n");
  ev.target.value = "";
});

function tokRulesPresets(service, value) {
  const sel = $("#tok-rules-preset"), ps = (poolData?.rulePresets || {})[service] || {};
  sel.replaceChildren(el("option", { value: "", textContent: "None: only the rules below" }),
    ...Object.entries(ps).map(([k, p]) => el("option", { value: k, textContent: p.label })));
  sel.value = value in ps ? value : "";
  sel.closest("label").hidden = !Object.keys(ps).length;
}
function tokRulesBody() {
  const f = $("#add-tokens").elements;
  const lines = (x) => x.value.split("\n").map((l) => l.trim()).filter(Boolean);
  const body = { mode: f.rules_mode.value, preset: f.rules_preset.value,
    allow: lines(f.rules_allow), ask: lines(f.rules_ask), deny: lines(f.rules_deny) };
  return body.mode === "off" && !body.preset && !body.allow.length && !body.ask.length && !body.deny.length ? null : body;
}
function tokRulesChanged() {
  const service = $("#tok-service").value, f = $("#add-tokens").elements;
  const shown = !NO_RULES_UI.has(service);
  $("#tok-rules").hidden = !shown;
  if (!shown) return;
  const caps = poolData?.nono || {};
  const needNono = !SUBST.has(service) && !caps.rules;
  $("#tok-rules-nono").hidden = !needNono;
  $("#tok-rules-nono").textContent = `Enforcing Deny and Ask me rules needs nono ${caps.need || "0.82"} or later (this host has ${caps.version || "none"}): run bin/update-host. Allow rules work with it as it is.`;
  $("#tok-rules-subst").hidden = !SUBST.has(service);
  $("#tok-rules-body").hidden = f.rules_mode.value === "off" && !tokRulesBody();
  const p = ((poolData?.rulePresets || {})[service] || {})[f.rules_preset.value];
  $("#tok-rules-preset-detail").hidden = !p;
  if (p) $("#tok-rules-preset-detail").textContent = [["Allows", p.allow], ["Asks about", p.ask], ["Denies", p.deny]]
    .filter(([, l]) => l.length).map(([w, l]) => `${w}: ${l.slice(0, 12).join(", ")}${l.length > 12 ? `, and ${l.length - 12} more` : ""}`).join(". ") + ".";
  clearTimeout(rulesTimer);
  rulesTimer = setTimeout(tokRulesTest, 400);
}
async function tokRulesTest() {
  const box = $("#tok-traffic"), id = poolEditing.tokens;
  if ($("#tok-rules").hidden || $("#tok-rules-body").hidden) return;
  if (!id) {
    box.replaceChildren(el("p", { className: "hint", textContent: "Once the token is added and used, its recent requests show here with what these rules would do to them. Start with Audit to see before you enforce." }));
    return;
  }
  const seq = ++rulesSeq, rules = tokRulesBody();
  let res;
  try {
    res = rules ? await api("POST", `pool/tokens/${encodeURIComponent(id)}/rules/test`, { rules: { ...rules, mode: "audit" } })
      : await api("GET", `pool/tokens/${encodeURIComponent(id)}/traffic`);
  } catch (e) {
    if (seq === rulesSeq) box.replaceChildren(el("p", { className: "form-msg err", textContent: e.message }));
    return;
  }
  if (seq !== rulesSeq) return;
  const s = res.summary, out = [];
  for (const wn of res.warnings || []) out.push(el("p", { className: `lint ${wn.level}`, textContent: `${wn.entry}: ${wn.why}` }));
  out.push(el("p", { className: "hint", textContent: !s.requests ? `No requests with this token in the last ${res.days} days.`
    : `Last ${res.days} days: ${s.requests} request${s.requests === 1 ? "" : "s"}; these rules would refuse ${s.deny}`
      + (s.ask ? ` and ask about ${s.ask}` : "") + "." }));
  if (res.groups.length) {
    const add = (kind, rule) => {
      const ta = $("#add-tokens").elements[`rules_${kind}`];
      if (!ta.value.split("\n").map((l) => l.trim()).includes(rule)) ta.value = (ta.value.trim() ? ta.value.trim() + "\n" : "") + rule;
      tokRulesChanged();
    };
    const rows = res.groups.map((g) => {
      const rule = `${g.method} ${g.shape}`;
      const ab = el("button", { className: "btn ghost", type: "button", textContent: "+ allow" });
      const db = el("button", { className: "btn ghost", type: "button", textContent: "+ deny" });
      ab.addEventListener("click", () => add("allow", rule));
      db.addEventListener("click", () => add("deny", rule));
      return el("tr", { className: `would-${g.would}` },
        el("td", { className: "mono", textContent: rule, title: `e.g. ${g.path}` }),
        el("td", { textContent: String(g.count), title: g.denied ? `${g.denied} refused at the time` : "" }),
        el("td", {}, el("span", { className: `pill ${g.would === "allow" ? "ok" : g.would === "ask" ? "warn" : "bad"}`,
          textContent: g.would === "allow" ? "allowed" : g.would === "ask" ? "asks" : "refused" })),
        el("td", { className: "muted mono", textContent: g.rule === "default" ? "no rule matches" : g.rule }),
        el("td", { className: "acts" }, ab, db));
    });
    out.push(el("div", { className: "matrix-wrap" }, el("table", { className: "matrix traffic" },
      el("thead", {}, el("tr", {}, ...["Request", "Count", "Would be", "Rule", ""].map((x) => el("th", { textContent: x })))),
      el("tbody", {}, ...rows))));
  }
  box.replaceChildren(...out);
}
$("#tok-rules").addEventListener("input", tokRulesChanged);
$("#tok-rules").addEventListener("change", tokRulesChanged);
$("#tok-service").addEventListener("change", tokServiceChanged);
$("#add-tokens").elements.gh_file.addEventListener("change", async (ev) => {
  const file = ev.target.files[0];
  if (file) $("#add-tokens").elements.gh_pem.value = await file.text();
});
$("#add-tokens").elements.asc_file.addEventListener("change", async (ev) => {
  const file = ev.target.files[0];
  if (file) $("#add-tokens").elements.asc_p8.value = await file.text();
});

async function submitAdd(form, path, body, editing = null) {
  const out = $(".form-msg", form);
  out.classList.remove("err");
  out.textContent = editing ? "Saving…" : "Adding…";
  try {
    const res = await api(editing ? "PUT" : "POST", editing ? `${path}/${encodeURIComponent(editing)}` : path, body);
    if (form.id === "add-ssh") setPoolMode("ssh", null);
    else if (form.id === "add-tokens") setPoolMode("tokens", null);
    else form.reset();
    form.hidden = true;
    out.textContent = "";
    const verb = editing ? "Saved" : "Added";
    const after = (res.restart || []).length ? ` Restart Claude in ${res.restart.join(", ")} to apply.` : "";
    poolMsg((res.public ? `${verb} ${res.id}. Public key: ${res.public}` : `${verb} ${res.id}.`) + after
      + ((res.notes || []).length ? ` ${res.notes.join(" ")}` : ""));
    loadPool();
  } catch (e) {
    out.textContent = e.message;
    out.classList.add("err");
  }
}
$("#add-ssh").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const f = ev.currentTarget.elements;
  const generate = f.how.value === "generate", imp = f.how.value === "import";
  submitAdd(ev.currentTarget, "pool/ssh", { id: f.id.value.trim(), comment: f.comment.value.trim() || undefined,
    generate, type: generate ? f.type.value : undefined, private_key: imp ? f.private_key.value : undefined }, poolEditing.ssh);
});
$("#add-signing").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const form = ev.currentTarget, f = form.elements;
  try {
    submitAdd(form, "pool/signing", { id: f.id.value.trim(), password: f.password.value,
      p12: await fileB64(f.p12.files[0]), profiles: await Promise.all([...f.profiles.files].map(fileB64)) });
  } catch (e) { $(".form-msg", form).textContent = e.message; }
});
$("#add-tokens").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const f = ev.currentTarget.elements;
  const service = f.service.value;
  const asc = service === "appstoreconnect", ghapp = service === "github-app";
  const label = $("#tok-g-label");
  submitAdd(ev.currentTarget, "pool/tokens", { id: f.id.value.trim(), service,
    secret: asc ? f.asc_p8.value : ghapp ? f.gh_pem.value : f.secret.value,
    github_app: ghapp ? { app_id: f.gh_app_id.value.trim(), installation_id: f.gh_installation_id.value.trim(),
      repositories: f.gh_repositories.value, permissions: f.gh_permissions.value } : undefined,
    plain: service === "plain" ? { env_var: f.plain_env.value.trim(), note: f.plain_note.value.trim() } : undefined,
    google: service === "google" ? { account: f.g_account.value, preset: f.g_preset.value,
      label: label.value, label_name: label.selectedOptions[0]?.textContent || "" } : undefined,
    asc: asc ? { key_id: f.asc_key_id.value.trim(), issuer_id: f.asc_issuer_id.value.trim(), preset: f.asc_preset.value } : undefined,
    custom: service === "custom" ? { upstream: f.upstream.value.trim(), env_var: f.env_var.value.trim(), mode: f.mode.value,
      header: f.header.value.trim(), format: f.format.value.trim(), param: f.param.value.trim(), path: f.path.value.trim(),
      token_url: f.token_url.value.trim(), client_id: f.client_id.value.trim(), scope: f.scope.value.trim() } : undefined,
    rules: NO_RULES_UI.has(service) ? undefined : tokRulesBody(),
    programs: NO_PROGRAMS_UI.has(service) || f.programs.disabled ? undefined : f.programs.value },
    poolEditing.tokens);
});

// ------------------------------------------------------------------ SSH access keys (shared widget)

const sshHost = () => location.hostname;

function renderKeyList(box, scope, keys, onChange) {
  const rows = keys.map((k) => {
    const del = el("button", { className: "btn ghost danger", type: "button", textContent: "Remove" });
    del.addEventListener("click", async () => {
      if (!confirm(`Remove ${k.comment || k.fingerprint}? It stops working immediately.`)) return;
      try { await api("DELETE", `access/${k.id}`); } catch (e) { alert(e.message); }
      onChange();
    });
    return el("div", { className: "keyrow" },
      el("div", {}, el("strong", { textContent: k.comment || "(no comment)" }),
        el("div", { className: "muted mono", textContent: `${k.type} ${k.fingerprint}` })), del);
  });
  if (!keys.length) rows.push(el("p", { className: "muted", textContent: "No keys yet." }));
  const ta = el("textarea", { rows: 2, spellcheck: false, placeholder: "ssh-rsa AAAA… you@laptop  (contents of the .pub file, RSA-4096)" });
  const add = el("button", { className: "btn", type: "button", textContent: "Add key" });
  const out = el("p", { className: "form-msg", role: "status" });
  add.addEventListener("click", async () => {
    out.classList.remove("err");
    try {
      const r = await api("POST", "access", { scope, key: ta.value });
      ta.value = "";
      out.textContent = `Added ${r.fingerprint}.`;
      onChange();
    } catch (e) {
      out.textContent = e.message;
      out.classList.add("err");
    }
  });
  box.replaceChildren(...rows, el("div", { className: "keyadd" }, ta, add), out);
}

async function loadWsSshAccess(w) {
  try {
    const acc = await api("GET", "access");
    if (current()?.name !== w.name) return;
    renderKeyList($("#acc-ssh-access"), w.name, acc.workspaces[w.name] || [], () => loadWsSshAccess(w));
    const t = `${acc.user}@${sshHost()}`, k = "-i ~/.ssh/<this key>";
    $("#acc-ssh-snippet").textContent =
      `ssh -t ${k} ${t}               # Claude session (C-b d detaches)\n` +
      `ssh -t ${k} ${t} shell         # shell in the sandbox\n` +
      `ssh ${k} ${t} 'git status'     # any command, in the sandbox\n` +
      `rsync -a -e "ssh ${k}" ./src/ ${t}:src/    # files (scp / sftp work too)`;
  } catch (e) {
    $("#acc-ssh-access").replaceChildren(el("p", { className: "form-msg err", textContent: e.message }));
  }
}

// ------------------------------------------------------------------ import

function fmtBytes(n) {
  if (n == null) return "";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i && n < 10 ? 1 : 0)} ${u[i]}`;
}

function importMsg(text, isErr = false) {
  $("#import-msg").textContent = text;
  $("#import-msg").classList.toggle("err", isErr);
}

function renderDrop(d) {
  const chips = [];
  if (d.history) chips.push(`${d.history.sessions} Claude session${d.history.sessions === 1 ? "" : "s"} from ${d.history.sourceHost}:${d.history.sourcePath}`);
  else if (!d.incomplete) chips.push("no Claude history");
  if (d.git) chips.push("git");
  if (d.claudeDir) chips.push(".claude/");
  if (d.claudeMd) chips.push("CLAUDE.md");
  if (d.size != null) chips.push(fmtBytes(d.size));
  const name = el("input", { value: d.suggested, required: true, pattern: "[a-z0-9][a-z0-9\\-]{0,29}", autocomplete: "off" });
  const dir = el("input", { placeholder: `~/projects/${d.suggested}`, autocomplete: "off" });
  name.addEventListener("input", () => (dir.placeholder = `~/projects/${name.value || "<name>"}`));
  const go = el("button", { className: "btn primary", type: "submit", textContent: "Import", disabled: d.incomplete });
  const del = el("button", { className: "btn ghost danger", type: "button", textContent: "Delete upload" });
  const out = el("p", { className: "form-msg", role: "status" });
  const form = el("form", { className: "drop" },
    el("div", { className: "drop-head" }, el("strong", { textContent: d.drop }),
      el("span", { className: "muted", textContent: ` · uploaded ${new Date(d.modified * 1000).toLocaleString()}` })),
    el("div", { className: "chips" }, ...chips.map((c) => el("span", { className: "chip", textContent: c })),
      ...(d.incomplete ? [el("span", { className: "pill warn", textContent: "upload incomplete — no manifest yet" })] : [])),
    el("div", { className: "row" },
      el("label", {}, "Workspace name", name), el("label", {}, el("span", {}, "Folder ", el("span", { className: "muted", textContent: "(optional)" })), dir),
      go, del),
    out);
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    go.disabled = del.disabled = true;
    out.classList.remove("err");
    out.textContent = "Importing… (moving files, starting the sandbox)";
    try {
      const r = await api("POST", `inbox/${encodeURIComponent(d.drop)}/import`, { name: name.value.trim(), dir: dir.value.trim() || undefined });
      const h = r.history;
      importMsg(`Imported ${d.drop} as ${r.name} (${r.dir})` +
        (h ? `, with ${h.sessions} Claude session${h.sessions === 1 ? "" : "s"}${h.prompts ? ` and ${h.prompts} prompts` : ""}` : "") +
        (r.notes.length ? `. ${r.notes.join(". ")}` : "") + ". Use /resume in its Claude tab to pick a conversation up.");
      await refresh();
      loadImport();
    } catch (e) {
      out.textContent = e.message;
      out.classList.add("err");
      go.disabled = del.disabled = false;
    }
  });
  del.addEventListener("click", async () => {
    if (!confirm(`Delete the upload ${d.drop} from the inbox? Its files are removed.`)) return;
    try { await api("DELETE", `inbox/${encodeURIComponent(d.drop)}`); importMsg(`Deleted ${d.drop}.`); }
    catch (e) { importMsg(e.message, true); }
    loadImport();
  });
  return form;
}

async function loadImport() {
  try {
    const [inbox, acc] = await Promise.all([api("GET", "inbox"), api("GET", "access")]);
    const list = $("#inbox-list");
    list.replaceChildren(...inbox.drops.map(renderDrop));
    if (!inbox.drops.length) list.append(el("p", { className: "muted", textContent: "Nothing in the inbox. Send a project with the steps below." }));
    renderKeyList($("#upload-keys"), "upload", acc.upload, loadImport);
    $("#import-snippet").textContent =
      `python3 export-claude-project . --to ${acc.user}@${sshHost()} -i ~/.ssh/sandboxes-upload`;
  } catch (e) {
    importMsg(e.message, true);
  }
}
$("#inbox-refresh").addEventListener("click", () => { importMsg(""); loadImport(); });

// ------------------------------------------------------------------ settings (monitoring)

const MON_SERVICES = { alloy: "Alloy", prometheus: "Prometheus", loki: "Loki", grafana: "Grafana" };

function monMsg(text, isErr = false) {
  $("#mon-msg").textContent = text;
  $("#mon-msg").classList.toggle("err", isErr);
}

function showMonLog(log) {
  $("#mon-log-wrap").hidden = !log;
  $("#mon-log").textContent = log || "";
}

function syncStackFields() {
  const stack = $("#mon-form").elements.MON_STACK.value;
  $$("[data-when-stack]").forEach((n) => (n.hidden = n.dataset.whenStack !== stack));
}

function renderMonStatus(st) {
  const box = $("#mon-status");
  box.replaceChildren();
  if (!st.configured) {
    box.append(el("span", { className: "pill", textContent: "Not set up — Save & apply starts it" }));
  } else {
    const local = st.settings.MON_STACK !== "0";
    const want = local ? Object.keys(MON_SERVICES) : ["alloy"];
    for (const svc of want) {
      const s = st.services.find((x) => x.name === svc);
      const state_ = s ? s.state : "absent";
      box.append(el("span", { className: `pill ${state_ === "running" ? "ok" : "bad"}`,
        title: s ? s.detail : "not created", textContent: `${MON_SERVICES[svc]} ${state_}` }));
    }
    const age = st.exporterAge;
    const fresh = age !== null && age < 90;
    box.append(el("span", { className: `pill ${fresh ? "ok" : "bad"}`,
      textContent: `exporter ${age === null ? "not running" : `updated ${age}s ago`}` }));
    box.append(el("span", { className: `pill ${st.telemetry ? "ok" : ""}`, textContent: `telemetry ${st.telemetry ? "on" : "off"}` }));
  }
  const url = st.settings.MONITORING_URL;
  const open = $("#mon-open");
  open.hidden = !url;
  if (url) open.href = url;
}

function fillMonForm(st) {
  const f = $("#mon-form").elements;
  for (const [k, v] of Object.entries(st.settings)) {
    if (k === "CLAUDE_TELEMETRY") f[k].checked = v !== "0";
    else if (k === "MON_STACK") f[k].value = v === "0" ? "0" : "1";
    else if (f[k]) f[k].value = v;
  }
  syncStackFields();
}

// ------------------------------------------------------------------ sign-in (Settings)

const b64u = {
  enc: (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
  dec: (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0)),
};
const METHOD_LABEL = { password: "your password", passkey: "a passkey", token: "the login token" };
const when = (t) => (t ? new Date(t * 1000).toLocaleString() : "never");

function authMsg(sel, text, isErr = false) {
  $(sel).textContent = text;
  $(sel).classList.toggle("err", isErr);
}

async function loadAuth() {
  let a;
  try {
    a = await api("GET", "auth");
  } catch (e) {
    return authMsg("#auth-msg", e.message, true);
  }
  $("#auth-summary").textContent = `Signed in as ${a.user} with ${METHOD_LABEL[a.method] || a.method} since ${when(a.since)}. `
    + `${a.sessions} signed-in session${a.sessions === 1 ? "" : "s"} in all. `
    + (a.tokenLogin ? "The login token link also works (turn it off with AIO_TOKEN_LOGIN=0)." : "Token sign-in is off.");
  $("#auth-rp").textContent = a.rpId || "a hostname";
  $("#pk-pw").hidden = a.fresh;
  const rows = a.passkeys.map((p) => {
    const ren = el("button", { className: "btn ghost", type: "button", textContent: "Rename" });
    ren.addEventListener("click", async () => {
      const name = prompt("Passkey name", p.name);
      if (!name) return;
      try { await api("PATCH", `auth/passkeys/${encodeURIComponent(p.id)}`, { name }); } catch (e) { alert(e.message); }
      loadAuth();
    });
    const del = el("button", { className: "btn ghost danger", type: "button", textContent: "Remove" });
    del.addEventListener("click", async () => {
      if (!confirm(`Remove the passkey "${p.name}"? It stops working here at once (delete it from the device too).`)) return;
      try { await api("DELETE", `auth/passkeys/${encodeURIComponent(p.id)}`); } catch (e) { alert(e.message); }
      loadAuth();
    });
    const other = p.rp_id !== a.rpId ? ` · for ${p.rp_id}` : "";
    return el("div", { className: "keyrow" },
      el("div", {}, el("strong", { textContent: p.name }),
        el("div", { className: "muted", textContent: `Added ${when(p.created)} · last used ${when(p.last_used)}${other}` })),
      el("div", { className: "row" }, ren, del));
  });
  if (!rows.length) rows.push(el("p", { className: "muted", textContent: "No passkeys yet." }));
  $("#auth-passkeys").replaceChildren(...rows);
  const form = $("#pk-form");
  form.querySelector("button").disabled = !a.rpId || !window.PublicKeyCredential;
  if (a.rpError) authMsg("#pk-msg", a.rpError, true);
  else if (!window.PublicKeyCredential) authMsg("#pk-msg", "This browser can't create passkeys (or the page isn't on HTTPS).", true);
}

// The options call needs a recent password check: on 403 needPassword, ask for it
async function passkeyOptions(password) {
  const res = await fetch("/api/auth/passkeys/options", {
    method: "POST",
    headers: { "X-Requested-With": "sbui", "Content-Type": "application/json" },
    body: JSON.stringify(password ? { password } : {}),
  });
  if (res.status === 401) { location.reload(); throw new Error("Signed out"); }
  const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
  if (!res.ok) throw Object.assign(new Error(data.error || `HTTP ${res.status}`), { needPassword: !!data.needPassword });
  return data;
}

$("#pk-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const form = ev.target;
  const btn = form.querySelector("button");
  btn.disabled = true;
  authMsg("#pk-msg", "Follow your browser's prompt…");
  try {
    const opts = await passkeyOptions(form.elements.password.value);
    form.elements.password.value = "";
    $("#pk-pw").hidden = true;
    const pk = opts.publicKey;
    const cred = await navigator.credentials.create({ publicKey: {
      ...pk,
      challenge: b64u.dec(pk.challenge),
      user: { ...pk.user, id: b64u.dec(pk.user.id) },
      excludeCredentials: pk.excludeCredentials.map((c) => ({ ...c, id: b64u.dec(c.id) })),
    } });
    const r = cred.response;
    const res = await api("POST", "auth/passkeys", {
      challengeId: opts.challengeId,
      name: form.elements.name.value,
      credential: { id: cred.id, response: {
        clientDataJSON: b64u.enc(r.clientDataJSON),
        attestationObject: b64u.enc(r.attestationObject),
        transports: r.getTransports?.() || [],
      } },
    });
    form.elements.name.value = "";
    authMsg("#pk-msg", `Added "${res.passkey.name}". Sign in with it from the sign-in page on ${res.passkey.rp_id}.`);
  } catch (e) {
    if (e.needPassword) {
      $("#pk-pw").hidden = false;
      form.elements.password.focus();
    }
    const cancelled = e.name === "NotAllowedError" || e.name === "AbortError";
    const exists = e.name === "InvalidStateError";
    authMsg("#pk-msg", cancelled ? "Cancelled." : exists ? "This device already has a passkey here." : e.message, !cancelled);
  }
  btn.disabled = false;
  loadAuth();
});

$("#auth-logout").addEventListener("click", async () => {
  try { await api("POST", "auth/logout"); } catch { /* signed out anyway */ }
  location.reload();
});
$("#auth-logout-others").addEventListener("click", async () => {
  try {
    const r = await api("POST", "auth/logout-others");
    authMsg("#auth-msg", `Signed out ${r.ended} other session${r.ended === 1 ? "" : "s"}.`);
  } catch (e) { authMsg("#auth-msg", e.message, true); }
  loadAuth();
});

// ---- Keys & tokens: Google accounts (OAuth client, connected accounts)

function gMsg(text, isErr = false) {
  $("#g-msg").textContent = text;
  $("#g-msg").classList.toggle("err", isErr);
}

let googleState = null;      // the last GET google
async function loadGoogle() {
  let g;
  try { g = await api("GET", "google"); } catch (e) { return gMsg(e.message, true); }
  googleState = g;
  const kind = { web: "Web application", desktop: "Desktop app" }[g.clientType];
  $("#g-client-state").textContent = g.client ? `${kind} client ${g.clientId}` : "none yet: set one up first";
  $("#g-setup").open = !g.client;
  const cf = $("#g-client-form").elements;
  cf.client_id.value = g.clientId || "";
  if (!g.client) cf.type.value = g.callbackProblem ? "desktop" : "web";
  $("#g-callback").textContent = g.callback;
  $("#g-callback-problem").textContent = g.callbackProblem;
  $("#g-step-web").hidden = !!g.callbackProblem;
  $("#g-step-desktop").hidden = !g.callbackProblem;
  $("#g-redirect").textContent = g.redirect;

  // Connect: straight back here with a Web client (when Google allows this
  // page's name), else the paste-back way (a Desktop client)
  $("#g-connect-form").hidden = !g.client;
  const redirect = g.clientType === "web" && !g.callbackProblem;
  $("#g-signin").textContent = redirect ? "Sign in with Google" : "Open Google consent ↗";
  const hint = $("#g-connect-hint");
  hint.textContent = g.clientType === "web" && g.callbackProblem
    ? `${g.callbackProblem} A Web application client can only send you back to a page Google accepts; for this address, set up a Desktop app client instead.`
    : redirect && g.callbackListed === false
      ? `Your client's JSON doesn't list ${g.callback} as an authorized redirect URI: add it in Google Cloud Console (then save the client again), or Google will refuse the sign-in.`
      : "";
  hint.hidden = !hint.textContent;
  $("#g-signin").disabled = g.clientType === "web" && !!g.callbackProblem;

  const rows = g.accounts.map((a) => {
    const del = el("button", { className: "btn ghost danger", type: "button", textContent: "Disconnect" });
    del.addEventListener("click", async () => {
      if (!confirm(`Disconnect ${a.email}? Google revokes this app's access, and its grants are removed from every workspace.`)) return;
      try { await api("DELETE", `google/accounts/${encodeURIComponent(a.id)}`); gMsg(`Disconnected ${a.email}.`); }
      catch (e) { gMsg(e.message, true); }
      loadGoogle();
    });
    return el("div", { className: "keyrow" },
      el("div", {}, el("strong", { textContent: a.email || a.id }),
        el("div", { className: "muted mono", textContent: `${a.id} · ${a.scopes.join(", ") || "no API scopes"}` })), del);
  });
  if (!rows.length) rows.push(el("p", { className: "muted", textContent: "No Google accounts connected." }));
  $("#g-accounts").replaceChildren(...rows);
  const box = $("#g-scopes");
  if (!box.children.length) {
    box.append(...g.scopes.map((sc) => el("label", { className: "check" },
      el("input", { type: "checkbox", name: "scope", value: sc, checked: sc === "gmail.readonly" }),
      el("span", { textContent: sc }))));
  }
}

let googleConnectState = "";
$("#g-client-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.currentTarget.elements;
  try {
    const r = await api("PUT", "google/client", { json: f.json.value.trim() || undefined, client_id: f.client_id.value.trim(),
      client_secret: f.client_secret.value.trim(), type: f.type.value });
    f.client_secret.value = "";
    f.json.value = "";
    gMsg(`OAuth client saved (${r.type === "web" ? "Web application" : "Desktop app"}). Now connect an account.`);
  } catch (e) { gMsg(e.message, true); }
  loadGoogle();
});
$("#g-copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("#g-callback").textContent);
    gMsg("Copied the redirect URI.");
  } catch {
    getSelection().selectAllChildren($("#g-callback"));     // no clipboard over plain HTTP: select it
    gMsg("Selected: copy it with Ctrl+C / ⌘C.");
  }
});
async function googleConnect(redirect) {
  const scopes = $$('#g-scopes input:checked').map((i) => i.value);
  try {
    const r = await api("POST", "google/connect", { scopes, redirect });
    if (redirect) {
      gMsg("Taking you to Google…");
      location.assign(r.url);        // Google sends you back to this page
      return;
    }
    googleConnectState = r.state;
    window.open(r.url, "_blank", "noopener");
    $("#g-finish").hidden = false;
    gMsg("Allow access in the Google tab, then paste the address it ends on below.");
  } catch (e) { gMsg(e.message, true); }
}
$("#g-connect-form").addEventListener("submit", (ev) => {
  ev.preventDefault();
  googleConnect(googleState?.clientType === "web" && !googleState.callbackProblem);
});
$("#g-finish-btn").addEventListener("click", async () => {
  const f = $("#g-connect-form").elements;
  try {
    const r = await api("POST", "google/finish", { url: f.url.value.trim() });
    f.url.value = "";
    $("#g-finish").hidden = true;
    gMsg(`Connected ${r.email} (${r.scopes.join(", ") || "no API scopes granted"}). Create grants for it with + Add token (service Google).`);
    if (!$("#tok-google").hidden) showGoogleFields(true);
  } catch (e) { gMsg(e.message, true); }
  loadGoogle();
});
// Back from Google's sign-in (GET /oauth/google/callback sends you here)
function googleReturn() {
  const q = new URLSearchParams(location.search);
  if (!q.has("google") && !q.has("google_error")) return;
  if (q.has("google")) gMsg(`Connected ${q.get("google")}. Create grants for it with + Add token (service Google).`);
  else gMsg(q.get("google_error"), true);
  history.replaceState(null, "", location.pathname + location.hash);
  $("#google-card").scrollIntoView({ block: "center" });
}

async function loadKeyAudit() {
  let r;
  try { r = await api("GET", "pool/audit"); } catch (e) { $("#keys-audit").replaceChildren(el("p", { className: "form-msg err", textContent: e.message })); return; }
  const c = r.counts;
  setPill($("#keys-audit-state"), "key policy", c.weak ? `${c.weak} to rotate` : "all keys meet it", c.weak ? "warn" : "ok");
  const word = { ok: "ok", weak: "rotate", exception: "exception", info: "provider" };
  const groups = [...new Set(r.items.map((x) => x.group))];
  $("#keys-audit").replaceChildren(...groups.map((g) => {
    const rows = r.items.filter((x) => x.group === g);
    const bad = rows.filter((x) => x.verdict === "weak").length;
    return el("details", { className: "audit-group", open: bad > 0 },
      el("summary", { textContent: `${g} (${rows.length}${bad ? `, ${bad} to rotate` : ""})` }),
      ...rows.map((x) => el("div", { className: `audit-row ${x.verdict}` },
        el("div", {}, el("strong", { textContent: x.what }), el("span", { className: "muted", textContent: ` · ${x.key}` }),
          x.how ? el("div", { className: "muted", textContent: x.how }) : ""),
        el("span", { className: `audit-tag ${x.verdict}`, textContent: word[x.verdict] }))));
  }));
}

async function loadSettings() {
  loadAuth();
  loadKeyAudit();
  loadFeatures();
  loadImageUpdate();
  loadMailbox();
  loadBuildHost();
  try {
    const st = await api("GET", "settings/monitoring");
    loadClaudeMd();
    loadBackup(true);
    loadSharing();
    renderMonStatus(st);
    fillMonForm(st);
  } catch (e) {
    monMsg(e.message, true);
  }
  if (!settingsNavBuilt) buildSettingsNav();
  showSettingsGroup(settingsGroup);
}

// settings sub-navigation: group the existing cards into panes, show one at a time.
const SETTINGS_GROUPS = [
  ["account", "Account & sign-in"], ["agents", "Agents"], ["image", "Image & updates"],
  ["mailbox", "Mailbox"], ["sharing", "Sharing relay"], ["security", "Security & keys"],
  ["monitoring", "Monitoring"], ["backups", "Backups"],
];
const SETTINGS_TITLE_GROUP = {
  "Sign-in": "account", "Hermes agents": "agents", "Sandbox notes for CLAUDE.md": "agents",
  "Sandbox image updates": "image", "Workspace mailbox": "mailbox", "Sharing relay": "sharing",
  "Key policy": "security", "Monitoring": "monitoring", "Where data goes": "monitoring",
  "Local Grafana": "monitoring", "Claude Code telemetry": "monitoring", "Backup to a NAS": "backups",
  "What to back up": "backups", "Schedule and retention": "backups", "Backups on the NAS": "backups",
};
let settingsGroup = "account";
let settingsNavBuilt = false;

function settingsBody() { return $("#settings .pool-body"); }

function buildSettingsNav() {
  const body = settingsBody(), nav = $("#settings-nav");
  if (!body || !nav) return;
  for (const card of body.querySelectorAll(".card")) {
    const h2 = card.querySelector("h2");
    card.dataset.sgroup = (h2 && SETTINGS_TITLE_GROUP[h2.textContent.trim()]) || "account";
  }
  const present = SETTINGS_GROUPS.filter(([k]) => body.querySelector(`.card[data-sgroup="${k}"]`));
  nav.replaceChildren(...present.map(([k, label]) => {
    const b = el("button", { className: "settings-navitem", type: "button", textContent: label });
    b.dataset.sgroup = k;
    b.addEventListener("click", () => showSettingsGroup(k));
    return b;
  }));
  if (!present.some(([k]) => k === settingsGroup)) settingsGroup = present.length ? present[0][0] : "account";
  settingsNavBuilt = true;
}

function showSettingsGroup(k) {
  settingsGroup = k;
  const body = settingsBody(), nav = $("#settings-nav");
  if (!body || !nav) return;
  for (const card of body.querySelectorAll(".card")) card.hidden = card.dataset.sgroup !== k;
  // collapse the container groups (.settings-form) that have no visible card this view
  for (const form of body.querySelectorAll(".settings-form")) {
    form.hidden = !form.querySelector(".card:not([hidden])");
  }
  for (const b of nav.children) b.setAttribute("aria-current", String(b.dataset.sgroup === k));
}

// sandbox notes appended to workspaces' CLAUDE.md
function showClaudeMd(res, msg) {
  $("#md-text").value = res.text;
  $("#md-state").textContent = res.custom ? "edited" : "default";
  $("#md-reset").disabled = !res.custom;
  $("#md-enabled").textContent = res.enabled.length
    ? `In the CLAUDE.md of: ${res.enabled.join(", ")}.` : "No workspace has Notes for Claude ticked yet.";
  $("#md-msg").textContent = res.errors?.length ? `${msg} Not updated: ${res.errors.join("; ")}` : msg;
  $("#md-msg").classList.toggle("err", !!res.errors?.length);
}

async function loadClaudeMd() {
  try { showClaudeMd(await api("GET", "settings/claude-md"), ""); } catch (e) { $("#md-msg").textContent = e.message; }
}

async function saveClaudeMd(reset) {
  if (reset && !confirm("Replace your edited notes with the default?")) return;
  $("#md-msg").classList.remove("err");
  $("#md-msg").textContent = "Saving…";
  try {
    const res = reset ? await api("DELETE", "settings/claude-md")
      : await api("PUT", "settings/claude-md", { text: $("#md-text").value });
    showClaudeMd(res, res.enabled.length ? "Saved; those workspaces' CLAUDE.md updated." : "Saved.");
  } catch (e) {
    $("#md-msg").textContent = e.message;
    $("#md-msg").classList.add("err");
  }
}
$("#md-form").addEventListener("submit", (ev) => { ev.preventDefault(); saveClaudeMd(false); });
$("#md-reset").addEventListener("click", () => saveClaudeMd(true));

function monValues() {
  const f = $("#mon-form").elements;
  const out = {};
  for (const n of ["MONITORING_URL", "PROM_WRITE_URL", "LOKI_URL", "GRAFANA_BIND", "GRAFANA_PORT",
    "GRAFANA_DOMAIN", "PROM_RETENTION", "PROM_RETENTION_SIZE", "LOKI_RETENTION"]) out[n] = f[n].value.trim();
  out.MON_STACK = f.MON_STACK.value;
  out.CLAUDE_TELEMETRY = f.CLAUDE_TELEMETRY.checked ? "1" : "0";
  return out;
}

async function monAction(kind) {
  const buttons = $$("#mon-form .sticky-save .btn");
  buttons.forEach((b) => (b.disabled = true));
  showMonLog("");
  try {
    if (kind !== "stop") {
      monMsg("Saving…");
      renderMonStatus(await api("PUT", "settings/monitoring", monValues()));
    }
    if (kind === "save") {
      monMsg("Saved. Apply to restart monitoring with these settings; telemetry changes apply when Claude restarts.");
    } else {
      monMsg(kind === "apply" ? "Applying… (pulling images can take a few minutes)" : "Stopping…");
      const res = await api("POST", `settings/monitoring/${kind}`);
      renderMonStatus(res);
      showMonLog(res.log);
      monMsg(kind === "apply" ? "Applied." : "Monitoring stopped. Data is kept.");
    }
  } catch (e) {
    monMsg(e.message.split("\n").slice(-3).join(" "), true);
    showMonLog(e.message);
  }
  buttons.forEach((b) => (b.disabled = false));
  refresh();
}

$("#mon-form").addEventListener("submit", (ev) => { ev.preventDefault(); monAction("save"); });
$("#mon-apply").addEventListener("click", () => monAction("apply"));
$("#mon-stop").addEventListener("click", () => {
  if (confirm("Stop monitoring? Collection stops; stored metrics and logs are kept.")) monAction("stop");
});
$("#mon-form").addEventListener("change", (ev) => { if (ev.target.name === "MON_STACK") syncStackFields(); });
$("#mon-pw").addEventListener("click", async () => {
  const out = $("#mon-pw-val");
  try {
    out.textContent = (await api("GET", "settings/monitoring/password")).password;
    out.hidden = false;
    $("#mon-pw").hidden = true;
  } catch (e) {
    monMsg(e.message, true);
  }
});

// ------------------------------------------------------------------ settings (backup)

let bkPoll = null;

function bkMsg(text, isErr = false) {
  $("#bk-msg").textContent = text;
  $("#bk-msg").classList.toggle("err", isErr);
}

function syncSchedFields() {
  const v = $("#bk-form").elements.schedule.value;
  $$("[data-when-sched]").forEach((n) => (n.hidden = !n.dataset.whenSched.split(" ").includes(v)));
}

function renderBackupStatus(st) {
  const box = $("#bk-status");
  box.replaceChildren();
  if (!st.smbclient) box.append(el("span", { className: "pill bad", textContent: "smbclient not installed — sudo apt install smbclient" }));
  if (st.running) box.append(el("span", { className: "pill warn", textContent: `backing up: ${st.running}…` }));
  const last = st.runs[0];
  if (last) {
    box.append(el("span", { className: `pill ${last.ok ? "ok" : "bad"}`, title: last.error || "",
      textContent: `last backup ${last.ok ? "ok" : "failed"} ${fmtTime(last.finished)}` }));
  }
  box.append(el("span", { className: `pill ${st.next ? "ok" : ""}`,
    textContent: st.next ? `next ${fmtTime(st.next)}` : "not scheduled" }));
  $("#bk-run").disabled = !!st.running;

  const runs = $("#bk-runs");
  runs.replaceChildren();
  if (!st.runs.length) {
    runs.append(el("tr", {}, el("td", { className: "note muted", textContent: "No backups yet." })));
  } else {
    runs.append(el("tr", {}, ...["Started", "", "Size", "Result"].map((t) => el("th", { textContent: t }))));
    for (const r of st.runs) {
      const notes = [r.ok ? `uploaded ${r.file}` : r.error];
      if (r.pruned?.length) notes.push(`pruned ${r.pruned.length}`);
      if (r.warnings?.length) notes.push(`${r.warnings.length} warning${r.warnings.length === 1 ? "" : "s"}`);
      runs.append(el("tr", { title: (r.warnings || []).join("\n") },
        el("td", { textContent: fmtTime(r.started) }),
        el("td", { className: "muted", textContent: r.trigger }),
        el("td", { className: "num", textContent: fmtBytes(r.size) }),
        el("td", {}, el("span", { className: `pill ${r.ok ? "ok" : "bad"}`, textContent: r.ok ? "ok" : "failed" }),
          " ", el("span", { className: "muted", textContent: notes.join(" · ") }))));
    }
  }
  clearInterval(bkPoll);
  bkPoll = st.running ? setInterval(async () => {
    if (state.view !== "settings") return clearInterval(bkPoll);
    try {
      const s2 = await api("GET", "settings/backup");
      renderBackupStatus(s2);
      if (!s2.running) {
        const r = s2.runs[0];
        if (r) bkMsg(r.ok ? `Backed up ${fmtBytes(r.size)} as ${r.file}.` : `Backup failed: ${r.error}`, !r.ok);
        loadRemote();
      }
    } catch (e) { /* keep polling */ }
  }, 2000) : null;
}

function fillBackupForm(st) {
  const f = $("#bk-form").elements, c = st.config;
  for (const k of ["server", "share", "dir", "domain", "username", "time", "keep_days"]) f[k].value = c[k];
  f.password.value = "";
  f.password.placeholder = c.password_set ? "saved — type to change" : "";
  $("#bk-forget").hidden = !c.password_set;
  for (const k of ["projects", "config", "claude"]) f[`inc-${k}`].checked = c.include[k];
  f.skip_rebuildable.checked = c.skip_rebuildable;
  f.schedule.value = c.schedule;
  f.weekday.value = String(c.weekday);
  const src = st.sources;
  const tilde = (ps) => ps.map((p) => p.replace(st.home, "~")).join(", ");
  $("#bk-src-projects").textContent = src.projects.length ? `(${src.projects.length}: ${tilde(src.projects)})` : "(none yet)";
  $("#bk-src-config").textContent = `(${tilde(src.config)})`;
  $("#bk-src-claude").textContent = `(${tilde(src.claude)})`;
  $("#bk-tz").textContent = ` (${st.tz})`;
  syncSchedFields();
}

async function loadBackup(fill) {
  try {
    const st = await api("GET", "settings/backup");
    if (fill) fillBackupForm(st);
    renderBackupStatus(st);
    if (st.config.server) loadRemote();
    else $("#bk-files").replaceChildren(el("tr", {}, el("td", { className: "note muted", textContent: "Set up the NAS above first." })));
  } catch (e) {
    bkMsg(e.message, true);
  }
}

function renderRemote(r) {
  $("#bk-free").textContent = r.free == null ? "" : `${fmtBytes(r.free)} free of ${fmtBytes(r.total)} on the share.`;
  const t = $("#bk-files");
  t.replaceChildren();
  if (!r.files.length) {
    t.append(el("tr", {}, el("td", { className: "note muted", textContent: "No backups in this folder yet." })));
    return;
  }
  t.append(el("tr", {}, ...["Backup", "Host", "Taken", "Size", ""].map((x) => el("th", { textContent: x }))));
  for (const f of r.files) {
    const del = el("button", { className: "btn ghost danger", type: "button", textContent: "Delete" });
    del.addEventListener("click", async () => {
      if (!confirm(`Delete ${f.name} from the NAS? This can't be undone.`)) return;
      try { renderRemote(await api("DELETE", `settings/backup/remote/${encodeURIComponent(f.name)}`)); bkMsg(`Deleted ${f.name}.`); }
      catch (e) { bkMsg(e.message, true); }
    });
    t.append(el("tr", {},
      el("td", { className: "item" }, el("span", { className: "mono", textContent: f.name }),
        ...(f.partial ? [" ", el("span", { className: "pill warn", textContent: "incomplete" })] : [])),
      el("td", { className: f.mine ? "" : "muted", textContent: f.host }),
      el("td", { textContent: fmtTime(f.at) }),
      el("td", { className: "num", textContent: fmtBytes(f.size) }),
      el("td", { className: "acts" }, del)));
  }
}

async function loadRemote() {
  $("#bk-free").textContent = "Listing the NAS folder…";
  try { renderRemote(await api("GET", "settings/backup/remote")); }
  catch (e) {
    $("#bk-free").textContent = "";
    $("#bk-files").replaceChildren(el("tr", {}, el("td", { className: "note err", textContent: e.message })));
  }
}

function backupValues() {
  const f = $("#bk-form").elements;
  const out = { include: {} };
  for (const k of ["server", "share", "dir", "domain", "username", "time", "schedule"]) out[k] = f[k].value.trim();
  if (f.password.value) out.password = f.password.value;
  for (const k of ["projects", "config", "claude"]) out.include[k] = f[`inc-${k}`].checked;
  out.skip_rebuildable = f.skip_rebuildable.checked;
  out.weekday = Number(f.weekday.value);
  out.keep_days = Number(f.keep_days.value);
  return out;
}

async function saveBackup(extra = {}) {
  const st = await api("PUT", "settings/backup", { ...backupValues(), ...extra });
  fillBackupForm(st);
  renderBackupStatus(st);
  return st;
}

async function backupAction(kind) {
  const buttons = $$("#bk-form .sticky-save .btn");
  buttons.forEach((b) => (b.disabled = true));
  bkMsg("Saving…");
  try {
    await saveBackup();
    if (kind === "save") bkMsg("Saved.");
    if (kind === "test") {
      bkMsg("Connecting to the NAS…");
      const r = await api("POST", "settings/backup/test");
      bkMsg(`Connected; the folder is ready${r.free == null ? "" : ` (${fmtBytes(r.free)} free)`}.`);
      renderRemote(r);
    }
    if (kind === "run") {
      renderBackupStatus(await api("POST", "settings/backup/run"));
      bkMsg("Backing up… you can leave this page; it carries on.");
    }
  } catch (e) {
    bkMsg(e.message, true);
  }
  buttons.forEach((b) => (b.disabled = false));
  loadBackup(false);
}

$("#bk-form").addEventListener("submit", (ev) => { ev.preventDefault(); backupAction("save"); });
$("#bk-test").addEventListener("click", () => backupAction("test"));
$("#bk-run").addEventListener("click", () => backupAction("run"));
$("#bk-form").addEventListener("change", (ev) => { if (ev.target.name === "schedule") syncSchedFields(); });
$("#bk-list").addEventListener("click", loadRemote);
$("#bk-forget").addEventListener("click", async () => {
  if (!confirm("Forget the saved NAS password?")) return;
  try { await saveBackup({ forget_password: true }); bkMsg("Password forgotten."); } catch (e) { bkMsg(e.message, true); }
});
$("#bk-prune").addEventListener("click", async () => {
  try {
    const r = await api("POST", "settings/backup/prune");
    renderRemote(r);
    bkMsg(r.pruned.length ? `Deleted ${r.pruned.length}: ${r.pruned.join(", ")}.` : "Nothing old enough to prune.");
  } catch (e) { bkMsg(e.message, true); }
});

// ------------------------------------------------------------------ guided Hermes setup

const GUIDE_STEPS = ["where", "model", "chat", "google", "network", "review"];
const CHAT_SERVICES = { telegram: ["telegram"], discord: ["discord"], slack: ["slack-bot", "slack-app"] };
const SERVICE_NAME = { openrouter: "OpenRouter", openai: "OpenAI", custom: "server", telegram: "Telegram bot",
  discord: "Discord bot", "slack-bot": "Slack bot", "slack-app": "Slack app" };
const MODEL_HINT = {
  pool: ["", "The model name that provider serves."],
  openrouter: ["e.g. anthropic/claude-sonnet-4.5", "OpenRouter's model ID, provider/model, as listed on openrouter.ai/models."],
  openai: ["e.g. gpt-4.1", "An OpenAI model name."],
  custom: ["e.g. qwen3-32b", "A model your server serves (its /v1/models list)."],
  keyless: ["e.g. llama3.1:8b", "A model your server serves (for Ollama, as `ollama list` shows it)."],
};
// guide.run: what the Create step has done so far, so a retry carries on from there
const guide = { step: 0, status: null, pool: null, run: null };
const gf = $("#guide-form");
const gEl = gf.elements;

function guideMsg(text, isErr = false) {
  $("#guide-msg").textContent = text;
  $("#guide-msg").classList.toggle("err", isErr);
}

// A pool token id that isn't taken: <workspace>-<what>
function freeTokenId(base, taken) {
  base = base.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 36) || "token";
  let id = base;
  for (let i = 2; taken.has(id); i++) id = `${base}-${i}`;
  taken.add(id);
  return id;
}
const envFromId = (id) => `${id.toUpperCase().replace(/-/g, "_").replace(/^(\d)/, "LLM_$1")}_API_KEY`;

async function loadGuide() {
  if (guide.run?.done) resetGuide();
  showGuideStep(guide.step);
  try {
    [guide.status, guide.pool] = await Promise.all([api("GET", "setup/hermes"), api("GET", "pool")]);
  } catch (e) {
    guideMsg(/not found/i.test(e.message)
      ? "The web UI service is running older code than these pages: restart it (Host page, or sudo systemctl restart agent-sandboxes-ui), then reload."
      : `Couldn't load this host's status: ${e.message}`, true);
    $("#guide-next").disabled = true;
    return;
  }
  const st = guide.status;
  for (const kind of ["sandbox", "microvm"]) {
    const problems = st[kind];
    const box = $(`[data-ready="${kind}"]`);
    const radio = $(`#guide-kinds input[value="${kind}"]`);
    radio.disabled = problems.length > 0;
    box.className = `guide-ready ${problems.length ? "warn" : "ok"}`;
    box.replaceChildren(problems.length ? `Not ready: ${problems.join("; ")}.` : "Ready on this host.");
    if (problems.length && kind === "sandbox") {
      const b = el("button", { type: "button", className: "linkish", textContent: "Open the Host page to run it" });
      b.addEventListener("click", () => showPage("host"));
      box.append(" ", b);
    }
  }
  if (!gf.querySelector('input[name="kind"]:checked:not(:disabled)')) {
    const first = gf.querySelector('input[name="kind"]:not(:disabled)');
    if (first) first.checked = true;
  }
  guideDirPlaceholder();

  // Model: keys already in the pool
  const llms = guide.pool.tokens.filter((t) => LLM_SERVICES.includes(t.service));
  const sel = $("#guide-llm-pool");
  const was = sel.value;
  sel.replaceChildren(...llms.map((t) => el("option", { value: t.id, textContent: `${t.id} (${t.label})` })));
  if (was) sel.value = was;
  $("#guide-llm-pool-wrap").hidden = !llms.length;
  if (!gf.querySelector('input[name="llm_kind"]:checked'))
    gf.querySelector(`input[name="llm_kind"][value="${llms.length ? "pool" : "openrouter"}"]`).checked = true;

  // Chat: an existing token of that kind, or a new one
  for (const span of $$(".guide-tok", gf)) {
    const service = span.dataset.service;
    const have = guide.pool.tokens.filter((t) => t.service === service);
    const prev = gEl[`tok_${service}`]?.value;
    const typed = gEl[`tok_${service}_new`]?.value || "";
    const pick = el("select", { name: `tok_${service}` },
      ...have.map((t) => el("option", { value: t.id, textContent: `${t.id} (in the pool)` })),
      el("option", { value: "", textContent: "A new token…" }));
    pick.hidden = !have.length;
    pick.value = prev ?? (have[0]?.id || "");
    const input = el("input", { name: `tok_${service}_new`, type: "password", spellcheck: false, value: typed,
      placeholder: service === "slack-bot" ? "xoxb-…" : service === "slack-app" ? "xapp-…" : "" });
    const sync = () => (input.hidden = !!pick.value);
    pick.addEventListener("change", sync);
    sync();
    span.replaceChildren(pick, input);
  }

  // Google grants already made
  const box = $("#guide-google");
  const grants = guide.pool.tokens.filter((t) => t.service === "google");
  const ticked = new Set($$('input[name="google"]:checked', gf).map((i) => i.value));
  box.replaceChildren(...grants.map((t) => checkItem("google", t.id, ticked.has(t.id), t.id, t.detail || t.label)));
  if (!grants.length) {
    const g = st.google;
    const p = el("p", { className: "hint" }, !g.client
      ? "No Google OAuth client yet: add yours under Keys & tokens → Google accounts, connect an account, then make a grant there (+ Add token, service Google). "
      : !g.accounts ? "No Google account connected yet: connect one under Keys & tokens → Google accounts, then make a grant there (+ Add token, service Google). "
        : "No grants yet: make one under Keys & tokens (Add token → Google grant). ");
    const toPool = el("button", { type: "button", className: "btn", textContent: "Keys & tokens" });
    toPool.addEventListener("click", () => showPage("pool"));
    box.append(p, el("div", { className: "row" }, toPool),
      el("p", { className: "hint", textContent: "Your answers here are kept while you do that; come back with the guided setup button. Or skip this: grants can be added in the Access tab later." }));
  }
  guideModelChanged();
  guideChatChanged();
  showGuideStep(guide.step);
}

function guideDirPlaceholder() {
  const name = gEl.name.value.trim() || "<name>";
  $("#guide-dir").placeholder = `${guide.status?.projects || "~/projects"}/${name}`.replace(/^\/home\/[^/]+/, "~");
}
gEl.name.addEventListener("input", guideDirPlaceholder);

function guideModelChanged() {
  const kind = gEl.llm_kind.value;
  for (const lab of $$("[data-llm]", gf)) lab.hidden = !lab.dataset.llm.split(" ").includes(kind);
  const [ph, hint] = MODEL_HINT[kind] || ["", ""];
  $("#guide-model").placeholder = ph;
  $("#guide-model-hint").textContent = hint;
}
$$('input[name="llm_kind"]', gf).forEach((r) => r.addEventListener("change", guideModelChanged));
$("#guide-llm-pool").addEventListener("change", () => (gEl.llm_kind.value = "pool"));

const chatPicked = () => Object.keys(CHAT_SERVICES).filter((p) => gEl[`chat_${p}`].checked);
function guideChatChanged() {
  for (const box of $$(".guide-chat", gf)) $(".guide-chat-body", box).hidden = !gEl[`chat_${box.dataset.platform}`].checked;
  $("#guide-gw-wrap").hidden = !chatPicked().length;
}
$$('.guide-chat input[type="checkbox"]', gf).forEach((c) => c.addEventListener("change", guideChatChanged));

function showGuideStep(i) {
  guide.step = i;
  const step = GUIDE_STEPS[i];
  for (const sec of $$(".guide-step", gf)) sec.hidden = sec.dataset.step !== step;
  $("#guide-steps").replaceChildren(...GUIDE_STEPS.map((s, j) => {
    const title = $(`.guide-step[data-step="${s}"]`).dataset.title;
    const b = el("button", { type: "button", textContent: `${j + 1}. ${title}`, disabled: j > i || !!guide.run?.done });
    b.addEventListener("click", () => { guideMsg(""); showGuideStep(j); });
    return el("li", { className: j < i ? "done" : j === i ? "current" : "" }, b);
  }));
  const running = !!guide.run?.busy;
  $("#guide-back").hidden = i === 0 || !!guide.run?.done;
  $("#guide-back").disabled = running;
  $("#guide-next").hidden = !!guide.run?.done;
  $("#guide-next").disabled = running;
  $("#guide-next").textContent = step !== "review" ? "Next" : guide.run?.failed ? "Try again" : "Create";
  $("#guide-open").hidden = !guide.run?.done;
  if (step === "network") guidePrefillAllow();
  if (step === "review") guideSummary();
}

// The keyless server (and an https:// one with a key) must be on the allowlist;
// an http:// one with a key goes through the bridge instead
function guidePrefillAllow() {
  const kind = gEl.llm_kind.value;
  const url = gEl.llm_url.value.trim();
  if (!(kind === "keyless" || (kind === "custom" && url.startsWith("https://")))) return;
  let entry;
  try {
    const u = new URL(url);
    entry = u.port ? `${u.hostname}:${u.port}` : u.hostname;
  } catch { return; }
  const have = lines(gEl.allow.value);
  if (!have.includes(entry)) gEl.allow.value = [...have, entry].join("\n");
}

function guideValidate(step) {
  const v = (n) => gEl[n].value.trim();
  if (step === "where") {
    const name = v("name");
    if (!/^[a-z0-9][a-z0-9-]{0,29}$/.test(name)) return "Name: lowercase letters, digits and dashes (up to 30).";
    if (state.workspaces.some((w) => w.name === name) && guide.run?.name !== name) return `There's already a workspace called ${name}.`;
    if (!gf.querySelector('input[name="kind"]:checked:not(:disabled)'))
      return "Neither kind can run on this host yet: see what's missing above.";
  }
  if (step === "model") {
    const kind = gEl.llm_kind.value;
    if (kind === "pool" && !v("llm_pool")) return "Pick a key from the pool.";
    if (["custom", "keyless"].includes(kind)) {
      try {
        if (!/^https?:$/.test(new URL(v("llm_url")).protocol)) throw new Error();
      } catch { return "Server URL: http:// or https://, e.g. http://192.168.1.20:11434/v1"; }
    }
    if (["openrouter", "openai", "custom"].includes(kind) && !v("llm_key")) return "Paste the API key.";
    if (!v("model")) return "Model: the model name to use (see the hint below it).";
  }
  if (step === "chat") {
    for (const p of chatPicked()) {
      for (const service of CHAT_SERVICES[p]) {
        if (!gEl[`tok_${service}`].value && !gEl[`tok_${service}_new`].value.trim())
          return `${SERVICE_NAME[service]}: paste its token.`;
      }
      if (!lines(v(`users_${p}`)).length)
        return `${p[0].toUpperCase() + p.slice(1)}: list at least one user ID. Hermes refuses everyone not listed.`;
    }
  }
  return "";
}

function guideSummary() {
  const v = (n) => gEl[n].value.trim();
  const kind = gEl.kind.value;
  const llm = gEl.llm_kind.value;
  const provider = llm === "pool" ? `${v("llm_pool")} (from the pool)` : llm === "keyless" ? `${v("llm_url")} (no key)`
    : llm === "custom" ? `${v("llm_url")}, with its key` : SERVICE_NAME[llm];
  const chats = chatPicked();
  const google = $$('input[name="google"]:checked', gf).map((i) => i.value);
  const allow = lines(v("allow"));
  const item = (k, val) => el("li", {}, el("strong", { textContent: `${k}: ` }), val);
  $("#guide-summary").replaceChildren(
    item("Workspace", `${v("name")}, ${kind === "microvm" ? "microVM" : "sandbox"}, folder ${v("dir") || $("#guide-dir").placeholder}`),
    item("Model", `${v("model")} via ${provider}`),
    item("Chat", chats.length ? chats.map((p) => `${p} (users ${lines(v(`users_${p}`)).join(", ")})`).join("; ") : "none (terminal only)"),
    item("Google", google.length ? google.join(", ") : "none"),
    item("Network", `LLM provider APIs${chats.length ? ", the chat platforms" : ""}${allow.length ? `, ${allow.join(", ")}` : ""}`));
  guideChatChanged();
}

gf.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const step = GUIDE_STEPS[guide.step];
  const problem = guideValidate(step);
  if (problem) { guideMsg(problem, true); return; }
  guideMsg("");
  if (step !== "review") { showGuideStep(guide.step + 1); return; }
  await guideCreate();
});
$("#guide-back").addEventListener("click", () => { guideMsg(""); showGuideStep(Math.max(0, guide.step - 1)); });
$("#guide-open").addEventListener("click", () => {
  const name = guide.run.name;
  resetGuide();
  select(name);
  selectTab("claude");
});
$("#empty-guide").addEventListener("click", () => showPage("guide"));

function resetGuide() {
  gf.reset();
  guide.run = null;
  guide.step = 0;
  $("#guide-progress").replaceChildren();
  guideMsg("");
}

async function guideCreate() {
  const v = (n) => gEl[n].value.trim();
  const name = v("name");
  if (guide.run && guide.run.name !== name) guide.run = null;      // renamed after a failed try: start over
  const run = guide.run ||= { name, tokens: {}, done: false };
  run.busy = true;
  run.failed = false;
  const kind = gEl.kind.value;
  const llmKind = gEl.llm_kind.value;
  const chats = chatPicked();
  const taken = new Set([...guide.pool.tokens.map((t) => t.id), ...Object.values(run.tokens)]);

  // New keys and tokens for the pool: [what, service, secret, extra]
  const newTokens = [];
  if (["openrouter", "openai", "custom"].includes(llmKind)) newTokens.push(["llm", llmKind, v("llm_key")]);
  for (const p of chats) {
    for (const service of CHAT_SERVICES[p]) {
      if (!gEl[`tok_${service}`].value) newTokens.push([service, service, v(`tok_${service}_new`)]);
    }
  }
  const tasks = [[`Create the workspace and start its ${kind === "microvm" ? "VM (the first start copies its image: minutes)" : "container"}`,
    async () => { if (!run.ws) { await api("POST", "workspaces", { name, dir: v("dir") || undefined, kind, agent: "hermes" }); run.ws = true; } }]];
  for (const [what, service, secret] of newTokens) {
    tasks.push([`Add the ${SERVICE_NAME[service]} ${what === "llm" ? "key" : "token"} to the pool`, async () => {
      if (run.tokens[what]) return;
      const id = freeTokenId(`${name}-${what === "llm" ? (service === "custom" ? "llm" : service) : service}`, taken);
      await api("POST", "pool/tokens", { id, service, secret,
        custom: service === "custom" ? { upstream: v("llm_url"), header: "Authorization", format: "Bearer {}", env_var: envFromId(id) } : undefined });
      run.tokens[what] = id;
    }]);
  }
  tasks.push(["Give it the model, chat and Google access, and the network allowlist", async () => {
    const { policy: pol } = await api("GET", wsPath(name, "/policy"));
    const llm = llmKind === "pool" ? v("llm_pool") : llmKind === "keyless" ? "" : run.tokens.llm;
    const tokens = new Set(pol.tokens);
    if (llm) tokens.add(llm);
    for (const p of chats) for (const service of CHAT_SERVICES[p]) tokens.add(gEl[`tok_${service}`].value || run.tokens[service]);
    for (const i of $$('input[name="google"]:checked', gf)) tokens.add(i.value);
    pol.tokens = [...tokens];
    pol.hermes = { llm, base_url: llmKind === "keyless" ? v("llm_url") : "", model: v("model"),
      allowed_users: Object.fromEntries(Object.keys(CHAT_SERVICES).map((p) => [p, chats.includes(p) ? lines(v(`users_${p}`)).join(",") : ""])) };
    pol.network.allow = [...new Set([...pol.network.allow, ...lines(v("allow"))])];
    await api("PUT", wsPath(name, "/policy"), pol);
  }]);
  if (gEl.start.checked) {
    tasks.push([kind === "microvm" ? "Start Hermes (in a new VM it installs first: a few minutes)" : "Start Hermes",
      async () => { if (!run.started) { await api("POST", wsPath(name, "/claude/start")); run.started = true; } }]);
  }
  if (chats.length && gEl.gateway.checked) {
    tasks.push(["Start the chat gateway",
      async () => { if (!run.gateway) { await api("POST", wsPath(name, "/gateway/start")); run.gateway = true; } }]);
  }

  const items = tasks.map(([label]) => el("li", { textContent: label }));
  $("#guide-progress").replaceChildren(...items);
  showGuideStep(guide.step);
  guideMsg("Working…");
  for (const [i, [, fn]] of tasks.entries()) {
    items[i].className = "busy";
    try {
      await fn();
      items[i].className = "ok";
    } catch (e) {
      items[i].className = "bad";
      items[i].append(el("div", { className: "muted", textContent: e.message }));
      run.busy = false;
      run.failed = true;
      guideMsg("That step failed: fix it (Back changes your answers), then Try again; done steps aren't repeated.", true);
      showGuideStep(guide.step);
      await refresh();
      return;
    }
  }
  run.busy = false;
  run.done = true;
  showGuideStep(guide.step);
  guideMsg(`${name} is set up.${chats.length ? " Message your bot to try it." : ""}`);
  await refresh();
}

// ------------------------------------------------------------------ a Hermes workspace's setup checklist

const setupHidden = (name) => { try { return localStorage.getItem(`setup-hidden:${name}`) === "1"; } catch { return false; } };

function renderSetup(w) {
  const box = $("#d-setup");
  const s = w?.setup;
  if (!w || w.agent !== "hermes" || !s || setupHidden(w.name)) { box.hidden = true; return; }
  const gw = w.gateway === "unknown" ? gatewayState[w.name] : w.gateway;
  const access = () => selectTab("access");
  // [done, text, action label, action]
  const items = [
    [s.model && !!s.modelName, s.model && s.modelName ? `Model: ${s.modelName}` : "Choose its model provider and model", "Access tab", access],
    [w.claude === "running", "Start Hermes", "Start", "claude/start"],
    ...s.chat.map((p) => {
      const name = p[0].toUpperCase() + p.slice(1);
      return s.allowed.includes(p) ? [true, `${name}: allowed users set`]
        : [false, `${name}: list who may talk to the bot (Hermes refuses everyone until you do)`, "Access tab", access];
    }),
  ];
  if (s.chat.length) items.push([gw === "running", `Start the chat gateway (${s.chat.join(", ")})`, "Start", "gateway/start"]);
  if (items.every(([done]) => done)) { box.hidden = true; return; }
  box.hidden = false;
  const hide = el("button", { type: "button", className: "btn ghost", textContent: "Hide" });
  hide.addEventListener("click", () => {
    try { localStorage.setItem(`setup-hidden:${w.name}`, "1"); } catch { /* shown again next time */ }
    box.hidden = true;
  });
  box.replaceChildren(
    el("div", { className: "setup-head" }, el("strong", { textContent: "Finish setting up Hermes" }), hide),
    el("ul", {}, ...items.map(([done, text, label, action]) => {
      const li = el("li", { className: done ? "ok" : "" }, el("span", { textContent: text }));
      if (!done) {
        const b = el("button", { type: "button", className: "btn", textContent: label });
        if (typeof action === "string") b.dataset.act = action;
        else b.addEventListener("click", action);
        li.append(b);
      }
      return li;
    })));
}

// ------------------------------------------------------------------ sharing

const fmtLeft = (t) => {
  const s = t - Date.now() / 1000;
  return s <= 0 ? "ended" : s > 86400 ? `${Math.floor(s / 86400)} d left` : s > 3600 ? `${Math.floor(s / 3600)} h left` : `${Math.ceil(s / 60)} min left`;
};

function shMsg(text, bad = false) {
  $("#sh-msg").textContent = text;
  $("#sh-msg").classList.toggle("err", bad);
}

function showLink(r) {
  $("#sh-link").hidden = false;
  $("#sh-link-who").textContent = r.share.label;
  $("#sh-link-url").value = r.link;
  $("#sh-link-url").select();
}

async function loadShares() {
  const w = current();
  if (!w) return;
  shareSeen.guests = (w.guests || []).join();
  try {
    const r = await api("GET", wsPath(w.name, "/shares"));
    if (current()?.name !== w.name) return;
    shareInfo = r;
    $("#sh-off").hidden = r.enabled;
    $("#sh-desktop-wrap").hidden = !r.desktop;
    const plat = $("#sh-form").chat_platform;
    if (plat.dataset.for !== r.chat.join()) {
      plat.dataset.for = r.chat.join();
      plat.replaceChildren(...r.chat.map((p) => el("option", { value: p, textContent: p[0].toUpperCase() + p.slice(1) })));
    }
    shFormChanged();
    $("#sh-list").replaceChildren(...r.shares.map((x) => {
      const scope = [!x.link ? "" : x.terminal === "drive" ? "types" : "watches", x.files !== "none" ? `files: ${x.files}` : "",
        x.desktop ? "desktop" : "", x.chat ? `chats on ${x.chat.platform} as ${x.chat.user}` : ""].filter(Boolean).join(" · ");
      const status = x.revoked ? "revoked" : x.active ? fmtLeft(x.expires) : "expired";
      const info = el("div", {}, el("strong", { textContent: x.label }), " ",
        el("span", { className: "muted", textContent: `${scope} · ${status}${x.connected ? ` · connected now (${x.connected})` : ""}` }));
      const row = el("div", { className: `keyrow${x.active ? "" : " ended"}` }, info);
      if (x.active) {
        const btns = el("div", { className: "row" });
        const again = el("button", { className: "btn", type: "button", textContent: "New link" });
        again.hidden = !x.link;
        again.title = "Replace the link (the old one stops working, and the guest is disconnected)";
        again.addEventListener("click", async () => {
          try { showLink(await api("POST", `shares/${x.id}/link`)); loadShares(); } catch (e) { shMsg(e.message, true); }
        });
        const rev = el("button", { className: "btn danger ghost", type: "button", textContent: "Revoke" });
        rev.addEventListener("click", async () => {
          try { await api("DELETE", `shares/${x.id}`); shMsg(`Revoked ${x.label}'s share.`); loadShares(); refresh(); } catch (e) { shMsg(e.message, true); }
        });
        btns.append(again, rev);
        row.append(btns);
      }
      return row;
    }));
    if (!r.shares.length) $("#sh-list").append(el("p", { className: "muted", textContent: "No shares yet." }));
  } catch (e) { shMsg(e.message, true); }
}

let shareInfo = null;      // the Share tab's last GET: relay on?, chat platforms

function shFormChanged() {
  const f = $("#sh-form");
  const hermes = current()?.agent === "hermes", chats = shareInfo?.chat || [];
  if (!hermes) { f.link.checked = true; f.chat.checked = false; }
  const link = f.link.checked, chat = f.chat.checked && chats.length > 0;
  $("#sh-link-opts").hidden = !link;
  $("#sh-chat-opts").hidden = !f.chat.checked || !chats.length;
  $("#sh-chat-none").hidden = !f.chat.checked || chats.length > 0;
  $("#sh-chat-warn").hidden = !chat;
  const drive = link && f.terminal.value === "drive";
  f.desktop.disabled = !drive;
  if (!drive) f.desktop.checked = false;
  $("#sh-desktop-wrap").hidden = !link || !shareInfo?.desktop;
  $("#sh-drive-warn").hidden = !drive;
  $("#sh-submit").textContent = link ? "Create link" : "Share";
  // a link needs the relay; chat alone doesn't
  $("#sh-submit").disabled = link ? !shareInfo?.enabled : !chat;
}
$("#sh-form").addEventListener("change", shFormChanged);

$("#sh-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const w = current();
  const f = ev.target;
  if (!w) return;
  try {
    const chat = f.chat.checked ? { platform: f.chat_platform.value, user: f.chat_user.value.trim() } : undefined;
    const r = await api("POST", wsPath(w.name, "/shares"), { label: f.label.value.trim(), terminal: f.terminal.value,
      files: f.files.value, desktop: f.desktop.checked, expires: f.expires.value, link: f.link.checked, chat });
    if (r.link) showLink(r);
    shMsg(chat ? `${r.share.label} may chat with the agent on ${chat.platform} (as ${chat.user}) until the share ends; `
      + "a running gateway restarts to let them in." : "");
    f.chat_user.value = "";
    f.label.value = "";
    loadShares();
  } catch (e) { shMsg(e.message, true); }
});

$("#sh-copy").addEventListener("click", async () => {
  try { await navigator.clipboard.writeText($("#sh-link-url").value); shMsg("Link copied."); }
  catch { $("#sh-link-url").select(); shMsg("Select the link and copy it."); }
});

let srPending = null;      // the form waiting for its host key to be confirmed
let srTimer = 0;

function srMsg(text, bad = false) {
  $("#sr-msg").textContent = text;
  $("#sr-msg").classList.toggle("err", bad);
}

async function loadSharing(fill = true) {
  clearTimeout(srTimer);
  try {
    const r = await api("GET", "settings/sharing");
    const f = $("#sr-form"), set = r.settings, t = r.tunnel;
    if (fill && !srPending) {
      f.shareHost.value = set.shareHost; f.desktopHost.value = set.desktopHost;
      f.vps.value = set.vps; f.sshPort.value = set.sshPort; f.cloudflare.checked = set.cloudflare;
    }
    const st = $("#sr-state");
    st.textContent = !r.enabled ? "not set up" : !r.listening ? "listener down" : !set.tunnel ? "tunnel stopped" : `tunnel ${t.state}`;
    st.className = `pill ${!r.enabled ? "" : r.listening && t.state === "up" ? "ok" : t.state === "connecting" ? "" : "warn"}`;
    const parts = [];
    if (r.enabled) parts.push(`Guests open ${r.origin}${r.desktop ? ` (browser desktop: ${r.desktop})` : ""}. ${r.active} active link(s).`);
    if (r.hostKey.fingerprint) parts.push(`VPS host key ${r.hostKey.fingerprint} (pinned).`);
    if (r.tunnelKey) parts.push(`Tunnel key ${r.tunnelKey}.`);
    if (set.tunnel && t.state === "down") {
      parts.push(`Tunnel down, retrying: ${t.error}`);
      if (/Permission denied/.test(t.error)) parts.push("The VPS refused this host's tunnel key: run the VPS setup script below on it again. It ends by checking sshd's settings for the relay user and printing the key it installed, which should match the tunnel key above.");
      else if (/Host key verification failed/.test(t.error)) parts.push("The VPS's SSH host key changed (reinstalled?): Re-check host key.");
    }
    if (t.state === "up") parts.push(`Tunnel up since ${new Date(t.since * 1000).toLocaleTimeString()}.`);
    $("#sr-summary").textContent = parts.join(" ");
    $("#sr-steps").hidden = r.enabled && t.state === "up";
    $("#sr-script-wrap").hidden = !r.vpsScript;
    $("#sr-script").textContent = r.vpsScript || "";
    if (r.vpsScript && t.state !== "up") $("#sr-script-wrap").open = true;
    $("#sr-check").disabled = !r.enabled;
    $("#sr-tunnel").hidden = $("#sr-repin").hidden = $("#sr-off").hidden = !r.enabled;
    $("#sr-tunnel").textContent = set.tunnel ? "Stop tunnel" : "Start tunnel";
    $("#sr-tunnel").dataset.on = set.tunnel ? "" : "1";
    $("#sr-save").textContent = r.enabled ? "Save" : "Save & set up";
    if (!$("#settings").hidden && t.state === "connecting") srTimer = setTimeout(() => loadSharing(false), 4000);
  } catch (e) { srMsg(e.message, true); }
}

async function srSave(extra = {}) {
  const f = $("#sr-form");
  const body = { shareHost: f.shareHost.value.trim(), desktopHost: f.desktopHost.value.trim(),
                 vps: f.vps.value.trim(), sshPort: Number(f.sshPort.value),
                 cloudflare: f.cloudflare.checked, ...extra };
  srMsg(extra.fingerprint ? "Saving…" : "Fetching the VPS's host key…");
  $("#sr-save").disabled = true;
  try {
    const res = await fetch("/api/settings/sharing", { method: "PUT", body: JSON.stringify(body),
      headers: { "Content-Type": "application/json", "X-Requested-With": "sbui" } });
    const data = await res.json();
    if (res.ok && data.confirm) {
      srPending = body;
      $("#sr-confirm-host").textContent = data.confirm.host;
      $("#sr-confirm-fp").textContent = data.confirm.fingerprint;
      $("#sr-confirm").hidden = false;
      $("#sr-confirm-yes").dataset.fp = data.confirm.fingerprint;
      srMsg("Confirm the VPS's host key to save.");
      return;
    }
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    srPending = null;
    $("#sr-confirm").hidden = true;
    srMsg("Saved. Run the VPS setup script on the VPS if you haven't (or the names changed), then check from the internet.");
    loadSharing();
  } catch (e) { srMsg(e.message, true); }
  finally { $("#sr-save").disabled = false; }
}

$("#sr-form").addEventListener("submit", (ev) => { ev.preventDefault(); srSave(); });
$("#sr-repin").addEventListener("click", () => srSave({ repin: true }));
$("#sr-confirm-yes").addEventListener("click", () => {
  const { repin, ...form } = srPending || {};
  if (srPending) srSave({ ...form, repin, fingerprint: $("#sr-confirm-yes").dataset.fp });
});
$("#sr-confirm-no").addEventListener("click", () => {
  srPending = null;
  $("#sr-confirm").hidden = true;
  srMsg("Not saved: the host key wasn't confirmed.");
});
$("#sr-tunnel").addEventListener("click", async () => {
  try {
    await api("POST", "settings/sharing/tunnel", { on: !!$("#sr-tunnel").dataset.on });
    srMsg("");
    loadSharing(false);
  } catch (e) { srMsg(e.message, true); }
});
$("#sr-off").addEventListener("click", async () => {
  if (!confirm("Turn off sharing? The tunnel stops and the relay settings are removed here. Share links stay, but nobody can reach them until it's set up again. (The VPS is left as it is.)")) return;
  try { await api("DELETE", "settings/sharing"); srMsg("Sharing is off."); loadSharing(); }
  catch (e) { srMsg(e.message, true); }
});
$("#sr-copy").addEventListener("click", async () => {
  try { await navigator.clipboard.writeText($("#sr-script").textContent); srMsg("Script copied."); }
  catch { srMsg("Select the script and copy it."); }
});
$("#sr-check").addEventListener("click", async () => {
  srMsg("Checking…");
  try {
    const r = await api("POST", "settings/sharing/check");
    srMsg(r.ok ? `Works: ${r.url} reached this host through the relay.` : r.error, !r.ok);
  } catch (e) { srMsg(e.message, true); }
});

// ------------------------------------------------------------------ Settings → Hermes agents

function featMsg(text, isErr = false) { const e = $("#feat-msg"); e.textContent = text; e.classList.toggle("err", isErr); }

function applyFeatures(f) {
  document.body.classList.toggle("no-hermes", !f.hermes);
  if (!f.hermes) {
    newForm.elements.agent.value = "claude";
    $("#new-agent-hint").hidden = true;
  }
  $("#feat-hermes").checked = f.hermes;
  const n = f.workspaces.length;
  $("#feat-hermes-ws").textContent = !n ? "No Hermes workspaces yet."
    : `Hermes workspaces: ${f.workspaces.join(", ")}${f.hermes ? "" : " (stopped while this is off)"}.`;
}

async function loadFeatures() {
  try { applyFeatures(await api("GET", "settings/features")); } catch { /* an older server: leave everything shown */ }
}

$("#feat-hermes").addEventListener("change", async (ev) => {
  const box = ev.currentTarget, on = box.checked;
  if (!on) {
    const n = state.workspaces.filter((w) => w.agent === "hermes" && !w.archived).length;
    if (n && !confirm(`Switch Hermes off? ${n === 1 ? "Its workspace stops" : `Its ${n} workspaces stop`} `
      + "(Hermes, gateway, container or VM, share links); everything is kept for when it's on again.")) {
      box.checked = true;
      return;
    }
  }
  box.disabled = true;
  featMsg(on ? "Switching Hermes on…" : "Stopping the Hermes workspaces…");
  try {
    const r = await api("PUT", "settings/features", { hermes: on });
    applyFeatures(r);
    featMsg((on ? "Hermes is on: start its workspaces when you need them." : "Hermes is off.")
      + (r.revoked ? ` Share links ended: ${r.revoked}.` : "")
      + (r.notes?.length ? ` ${r.notes.join(" ")}` : ""), (r.notes || []).length > 0);
    refresh();
  } catch (e) {
    box.checked = !on;
    featMsg(e.message, true);
  }
  box.disabled = false;
});

// ------------------------------------------------------------------ sandbox image updates (GHCR)

let imageState = null;
let iuPullTimer = null;
function iuMsg(text, isErr = false) { const e = $("#iu-msg"); e.textContent = text; e.classList.toggle("err", isErr); }
const shortId = (d) => (d || "").replace(/^sha256:/, "").slice(0, 12);

function renderImageUpdate(s) {
  imageState = s;
  for (const r of $$('input[name="iu-mode"]')) r.checked = r.value === s.mode;
  $("#iu-auto").hidden = s.mode !== "auto";
  $("#iu-pinned").hidden = s.mode !== "pinned";
  const c = s.check || {}, st = $("#iu-state");
  if (s.running) setPill(st, "image", "pulling…", "warn");
  else if (s.mode === "pinned") setPill(st, "image", s.pin ? `pinned ${shortId(s.pin)}` : "pin not set", s.pin ? "ok" : "warn");
  else if (s.mode === "off") setPill(st, "image", "not checking", "");
  else if (c.error) setPill(st, "image", "check failed", "bad");
  else if (c.available) setPill(st, "image", "update available", "warn");
  else if (c.checkedAt) setPill(st, "image", "up to date", "ok");
  else setPill(st, "image", "not checked", "");

  if (s.mode === "auto") {
    const dep = c.deployed || {};
    $("#iu-summary").textContent = `Deployed: ${dep.version || shortId(dep.revision) || shortId(dep.digest) || "unknown build"}.`
      + ` Source: ${s.source}.` + (c.error ? ` Check failed: ${c.error}` : "");
    $("#iu-available").hidden = !c.available;
    if (c.available) {
      $("#iu-latest").textContent = (c.latest?.version || "") + (c.latest?.digest ? ` · ${shortId(c.latest.digest)}` : "");
      const notes = c.notes || {};
      $("#iu-notes").textContent = notes.text || "No notes.";
      $("#iu-notes-src").textContent = notes.source === "release" ? "(GitHub release)"
        : notes.source === "commits" ? "(commits since your build)" : "";
    }
    $("#iu-pull").hidden = !c.available;
    $("#iu-checked").textContent = c.checkedAt ? `Checked ${new Date(c.checkedAt * 1000).toLocaleString()}.` : "";
  }
  if (s.mode === "pinned" && document.activeElement !== $("#iu-pin")) $("#iu-pin").value = s.pin || "";

  const p = s.pull || {};
  const showLog = s.running || (p.state && p.state !== "idle");
  $("#iu-pull-log").hidden = !showLog;
  if (showLog) $("#iu-pull-log").textContent = (p.ref ? `${p.state || "running"}: ${p.ref}\n` : "") + (p.log || (s.running ? "pulling…" : ""));
  if (s.running && !iuPullTimer) iuPullTimer = setInterval(refreshImageUpdate, 2000);
  if (!s.running && iuPullTimer) { clearInterval(iuPullTimer); iuPullTimer = null; refresh(); }
}

async function refreshImageUpdate() {
  try { renderImageUpdate(await api("GET", "settings/image-update")); } catch { /* transient */ }
}

async function loadImageUpdate() {
  try {
    const s = await api("GET", "settings/image-update");
    renderImageUpdate(s);
    if (s.mode === "auto" && !s.check?.checkedAt && !s.running) iuCheck();   // first look: check once
  } catch { /* an older server: leave the card as-is */ }
}

async function iuCheck() {
  const b = $("#iu-check"); b.disabled = true; iuMsg("Checking GHCR…");
  try { renderImageUpdate(await api("POST", "settings/image-update/check")); iuMsg(""); }
  catch (e) { iuMsg(e.message, true); }
  b.disabled = false;
}

$$('input[name="iu-mode"]').forEach((r) => r.addEventListener("change", async (ev) => {
  iuMsg("Saving…");
  try {
    renderImageUpdate(await api("PUT", "settings/image-update", { mode: ev.currentTarget.value }));
    iuMsg("");
    if (ev.currentTarget.value === "auto") loadImageUpdate();
  } catch (e) { iuMsg(e.message, true); }
}));

$("#iu-check").addEventListener("click", iuCheck);

$("#iu-pull").addEventListener("click", async () => {
  if (!confirm("Pull the new sandbox image now? It's a large download (~13 GB). Running workspaces keep running on the old image until you restart them.")) return;
  iuMsg("Starting the pull…");
  try { renderImageUpdate(await api("POST", "settings/image-update/pull")); iuMsg(""); }
  catch (e) { iuMsg(e.message, true); }
});

$("#iu-apply-pin").addEventListener("click", async () => {
  const pin = $("#iu-pin").value.trim();
  if (!/^sha256:[0-9a-f]{64}$/.test(pin)) { iuMsg("Enter a sha256:<64 hex digits> digest.", true); return; }
  if (!confirm("Pin every workspace to this digest and pull it now? (~13 GB)")) return;
  iuMsg("Saving the pin and starting the pull…");
  try {
    await api("PUT", "settings/image-update", { mode: "pinned", pin });
    renderImageUpdate(await api("POST", "settings/image-update/pull"));
    iuMsg("");
  } catch (e) { iuMsg(e.message, true); }
});

// ------------------------------------------------------------------ workspace mailbox (operator side)

function mbMsg(text, isErr = false) {
  const n = $("#mb-msg"); n.textContent = text; n.classList.toggle("err", isErr);
}

function fillWsSelect(sel, names) {
  const cur = sel.value;
  sel.replaceChildren(...names.map((n) => el("option", { value: n, textContent: n })));
  if (names.includes(cur)) sel.value = cur;
}

function renderMailbox(s) {
  const pending = s.pending || [], pairs = s.pairs || [];
  $("#mb-state").textContent = pending.length ? `${pending.length} to approve`
    : pairs.length ? `${pairs.length} connection(s)` : "no connections";
  $("#mb-state").className = "pill" + (pending.length ? " warn" : "");
  fillWsSelect($("#mb-from"), s.workspaces || []);
  fillWsSelect($("#mb-to"), s.workspaces || []);
  const list = $("#mb-pairs"); list.replaceChildren();
  for (const p of pairs) {
    const btn = el("button", { className: "btn ghost", textContent: "Disconnect", type: "button" });
    btn.addEventListener("click", () => mbPair("DELETE", p.from, p.to));
    list.append(el("li", {}, el("span", {}, `${p.from} \u2192 ${p.to}`), btn));
  }
  $("#mb-pending-empty").hidden = pending.length > 0;
  const pend = $("#mb-pending"); pend.replaceChildren();
  for (const m of pending) {
    const ok = el("button", { className: "btn", textContent: "Approve", type: "button" });
    const no = el("button", { className: "btn ghost", textContent: "Reject", type: "button" });
    ok.addEventListener("click", () => mbDecide(m.id, "approve"));
    no.addEventListener("click", () => mbDecide(m.id, "reject"));
    const when = new Date((m.ts || 0) * 1000).toLocaleString();
    pend.append(el("li", {},
      el("div", { className: "mb-head" }, `${m.from} \u2192 ${m.to}: `, el("strong", { textContent: m.subject || "(no subject)" }),
        " ", el("span", { className: "muted", textContent: when })),
      el("pre", { className: "snippet", textContent: m.preview || "" }),
      el("div", { className: "row" }, ok, no)));
  }
}

async function loadMailbox() {
  try { renderMailbox(await api("GET", "mailbox")); } catch { /* an older server: leave the card as-is */ }
}

async function mbPair(method, from, to) {
  mbMsg(method === "DELETE" ? "Disconnecting\u2026" : "Connecting\u2026");
  try { await api(method, "mailbox/pairs", { from, to }); mbMsg(""); await loadMailbox(); }
  catch (e) { mbMsg(e.message, true); }
}

async function mbDecide(id, action) {
  mbMsg(action === "approve" ? "Approving\u2026" : "Rejecting\u2026");
  try { await api("POST", `mailbox/pending/${id}/${action}`); mbMsg(""); await loadMailbox(); }
  catch (e) { mbMsg(e.message, true); }
}

$("#mb-connect").addEventListener("click", () => {
  const from = $("#mb-from").value, to = $("#mb-to").value;
  if (!from || !to) { mbMsg("Pick two workspaces.", true); return; }
  if (from === to) { mbMsg("A workspace can't send to itself \u2014 pick two different ones.", true); return; }
  mbPair("POST", from, to);
});

// ------------------------------------------------------------------ fleet overview (the Overview landing)

let fleetStats = null;
let fleetStatsTimer = null;

function fmtBytes(n) {
  n = n || 0;
  if (n >= 1 << 30) return (n / (1 << 30)).toFixed(n >= 10 * (1 << 30) ? 0 : 1) + " G";
  if (n >= 1 << 20) return (n / (1 << 20)).toFixed(0) + " M";
  return (n / 1024).toFixed(0) + " K";
}

function fleetTile(label, big, sub, pct, tone) {
  const kids = [
    el("div", { className: "ft-label", textContent: label }),
    el("div", { className: "ft-big" }, el("span", { textContent: big }),
      sub ? el("span", { className: "ft-sub", textContent: " " + sub }) : ""),
  ];
  if (pct != null) {
    const bar = el("div", { className: "ft-bar" }, el("i", { className: `ft-fill ${tone || ""}` }));
    bar.firstChild.style.width = Math.max(0, Math.min(100, pct)) + "%";
    kids.push(bar);
  }
  return el("div", { className: "ft-tile" }, ...kids);
}

function fleetTypeBadge(w) {
  const t = w.kind === "microvm" ? "VM" : w.agent === "hermes" ? "HRM" : "SBX";
  return el("span", { className: `type-badge tb-${t.toLowerCase()}`, textContent: t });
}

function fleetAttention(all) {
  const row = el("div", { className: "attention" });
  const add = (count, label, names, go) => {
    if (!count) return;
    const item = el("button", { className: "att-item", type: "button" },
      el("span", { className: "att-n", textContent: String(count) }),
      el("span", { className: "att-text" },
        el("strong", { textContent: label }),
        el("span", { className: "att-sub muted", textContent: names.slice(0, 3).join(", ") })),
      el("span", { className: "att-go", textContent: "›" }));
    item.addEventListener("click", go);
    row.append(item);
  };
  const waiting = all.filter((w) => w.waiting > 0);
  const updates = all.filter((w) => w.updateAvailable);
  const mail = all.filter((w) => w.mailboxUnread > 0);
  add(waiting.reduce((s, w) => s + w.waiting, 0), "approvals waiting",
    waiting.map((w) => w.name), () => waiting[0] && select(waiting[0].name));
  add(updates.length, "image update" + (updates.length > 1 ? "s" : ""),
    updates.map((w) => w.name), () => updates[0] && select(updates[0].name));
  add(mail.reduce((s, w) => s + w.mailboxUnread, 0), "unread mail",
    mail.map((w) => w.name), () => mail[0] && select(mail[0].name));
  return row.children.length ? row : null;
}

function fleetCard(w) {
  const vm = w.kind === "microvm";
  const open = () => select(w.name);
  const name = el("button", { className: "fc-name linkish", type: "button", textContent: w.name });
  name.addEventListener("click", open);
  const pills = el("div", { className: "fc-pills" });
  const cp = el("span", {}); setPill(cp, vm ? "VM" : "container", w.container, CONTAINER_TONE[w.container]);
  pills.append(cp);
  if (!w.hermesOff && !w.archived) {
    const cl = el("span", {}); setPill(cl, agentName(w), w.claude, CLAUDE_TONE[w.claude]); pills.append(cl);
  }
  if (w.updateAvailable) pills.append(el("span", { className: "pill warn", textContent: vm ? "new image" : "restart to update" }));
  const u = w.usage;
  const usageTxt = u && (u.costUSD > 0 || u.tokens > 0) ? `$${u.costUSD.toFixed(2)} · ${fmtTokens(u.tokens)} tok` : "—";
  let btn;
  if (w.waiting > 0) {
    btn = el("button", { className: "btn primary", type: "button", textContent: `Review ${w.waiting}` });
    btn.addEventListener("click", open);
  } else if (w.agent === "claude" && w.claude === "stopped" && !w.archived) {
    btn = el("button", { className: "btn", type: "button", textContent: "Start Claude" });
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try { await api("POST", wsPath(w.name, "/claude/start")); } catch (e) { /* surfaced on refresh */ }
      await refresh();
    });
  } else {
    btn = el("button", { className: "btn ghost", type: "button", textContent: "Open" });
    btn.addEventListener("click", open);
  }
  const card = el("div", { className: "fcard" },
    el("div", { className: "fc-head" }, name, fleetTypeBadge(w)),
    el("div", { className: "fc-dir muted", textContent: w.dir || "" }),
    pills,
    el("div", { className: "fc-foot" }, btn, el("span", { className: "fc-usage muted", textContent: usageTxt })));
  card.addEventListener("click", (ev) => { if (!ev.target.closest("button")) open(); });
  return card;
}

function renderFleet() {
  const root = $("#fleet");
  if (!root || state.view !== "fleet") return;
  const all = state.workspaces.filter((w) => !w.archived);
  const running = all.filter((w) => w.container === "running").length;
  const active = all.filter((w) => w.claude === "running").length;
  const cost = all.reduce((s, w) => s + ((w.usage && w.usage.costUSD) || 0), 0);
  const s = fleetStats;
  const head = el("header", { className: "fleet-head" },
    el("h1", { textContent: "Fleet overview" }),
    el("p", { className: "muted", textContent: `${all.length} workspace${all.length === 1 ? "" : "s"}` }));
  const tiles = el("div", { className: "fleet-tiles" },
    fleetTile("Running", String(running), `/ ${all.length}`, all.length ? running / all.length * 100 : 0, "ok"),
    fleetTile("Agents active", String(active), "", null),
    fleetTile("Fleet cost", `$${cost.toFixed(2)}`, "cumulative", null),
    fleetTile("CPU load", s ? `${s.loadPct}%` : "—", s ? `${s.load1} · ${s.ncpu} cpu` : "", s ? s.loadPct : null,
      s && s.loadPct > 85 ? "bad" : s && s.loadPct > 60 ? "warn" : "ok"),
    fleetTile("Memory", s ? fmtBytes(s.memUsed) : "—", s ? `/ ${fmtBytes(s.memTotal)}` : "",
      s && s.memTotal ? s.memUsed / s.memTotal * 100 : null, "ok"),
    fleetTile("Disk", s ? fmtBytes(s.diskUsed) : "—", s ? `/ ${fmtBytes(s.diskTotal)}` : "",
      s && s.diskTotal ? s.diskUsed / s.diskTotal * 100 : null,
      s && s.diskTotal && s.diskUsed / s.diskTotal > 0.9 ? "warn" : "ok"));
  const grid = el("div", { className: "fleet-grid" });
  if (!all.length) grid.append(el("p", { className: "muted", textContent: "No workspaces yet — create one from the sidebar." }));
  else all.slice().sort((a, b) => a.name.localeCompare(b.name)).forEach((w) => grid.append(fleetCard(w)));
  const att = fleetAttention(all);
  const children = [head, tiles];
  if (att) children.push(att);
  children.push(el("h2", { className: "fleet-h2", textContent: "Workspaces" }), grid);
  root.replaceChildren(...children);
}

async function loadFleet() {
  renderFleet();
  try { fleetStats = await api("GET", "host/stats"); } catch { /* keep last */ }
  renderFleet();
  if (!fleetStatsTimer) {
    fleetStatsTimer = setInterval(async () => {
      if (state.view !== "fleet") { clearInterval(fleetStatsTimer); fleetStatsTimer = null; return; }
      try { fleetStats = await api("GET", "host/stats"); renderFleet(); } catch { /* keep last */ }
    }, 6000);
  }
}

// ------------------------------------------------------------------ boot (keep last: it uses everything above)

window.addEventListener("hashchange", () => {
  const view = VIEW_OF_HASH[location.hash];
  if (view) return state.view !== view && showPage(view);
  const name = decodeURIComponent(location.hash.slice(1));
  if (name && (name !== state.selected || state.view !== "ws")) select(name);
});

if (state.view in PAGE_LOAD) PAGE_LOAD[state.view]();
loadFeatures();
googleReturn();
refresh();
setTimeout(() => { if (!conn.loaded && !conn.fails) { $("#conn").hidden = false; $("#conn").className = "conn";
  $("#conn-msg").textContent = "Connecting to the host…"; } }, 800);
document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
window.addEventListener("online", () => refresh());
window.addEventListener("offline", () => { connLost(new NetError("You're offline")); });
$("#conn-retry").addEventListener("click", () => refresh());
$("#conn-reload").addEventListener("click", () => location.reload());

$("#term-conn-retry").addEventListener("click", () => { term.retry = 0; term.for = null; refresh(); });
