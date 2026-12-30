"use strict";
// Names, addresses and contents shown here come from other programs. They only ever become text, never HTML.

const $ = (selector, root = document) => root.querySelector(selector);
const api = new Proxy({}, { get: (_, name) => (...args) => window.pywebview.api[name](...args) });

function h(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key === "value") node.value = value;
    else node.setAttribute(key, value === true ? "" : value);
  }
  node.append(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false));
  return node;
}

function icon(name) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
  use.setAttribute("href", "#i-" + name);
  svg.append(use);
  return svg;
}

// ---------------------------------------------------------------- words and numbers

const many = (n, one, more = one + "s") => `${n.toLocaleString()} ${n === 1 ? one : more}`;

function size(bytes) {
  if (!bytes) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const step = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const value = bytes / 1024 ** step;
  return `${value >= 100 || step === 0 ? Math.round(value) : value.toFixed(1)} ${units[step]}`;
}

function ago(seconds) {
  const passed = Date.now() / 1000 - seconds;
  if (passed < 60) return "just now";
  if (passed < 3600) return `${Math.floor(passed / 60)} min ago`;
  if (passed < 86400) return `${Math.floor(passed / 3600)} h ago`;
  return new Date(seconds * 1000).toLocaleDateString();
}

// A name that only another program looked up for the same address is likely, not certain
const placeName = (p) => p.host || (p.guess ? `Probably ${p.guess}` : p.address);
const clock = (seconds) => new Date(seconds * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const RATING = { good: "Good", fair: "Fair", weak: "Weak" };
const GROUPS = {
  secret: "Passwords and sign-ins", personal: "About you", device: "Identifies this computer", location: "Location",
  network: "Your network", tracking: "IDs given by apps", system: "About the system",
};
// Apps have to send sign-ins to work, so those only stand out when others could read them
const findingTag = (f, exposed = false) => h("span", { class: "tag " + (f.group === "secret" ? (exposed ? "bad" : "") : f.group === "system" ? "" : "you") },
  f.label.replace(/: .*/, "") + (f.form && f.form !== "as is" ? `, as ${f.form}` : ""));

function toast(text) {
  const box = $("#toast");
  box.textContent = text;
  box.classList.add("on");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => box.classList.remove("on"), 3500);
}

// ---------------------------------------------------------------- app pictures

const pictures = new Map();

function picture(key, name, big = false) {
  const box = h("div", { class: "pic" + (big ? " big" : ""), "data-pic": key, "aria-hidden": "true" });
  paint(box, name);
  return box;
}
function paint(box, name) {
  const source = pictures.get(box.dataset.pic);
  if (name) box.dataset.letter = (name.match(/[\p{L}\p{N}]/u) || ["?"])[0].toUpperCase();
  box.classList.toggle("has", Boolean(source));
  box.replaceChildren(source ? h("img", { src: source, alt: "" }) : box.dataset.letter);
}
async function fetchPictures() {
  const wanted = [...new Set([...document.querySelectorAll("[data-pic]")].map((b) => b.dataset.pic))].filter((k) => k && !pictures.has(k));
  if (!wanted.length) return;
  for (const [key, source] of Object.entries(await api.icons(wanted))) pictures.set(key, source);
  document.querySelectorAll("[data-pic]").forEach((box) => paint(box));
}

// ---------------------------------------------------------------- moving between views

const VIEWS = [["apps", "Apps"], ["connections", "Connections"], ["inspect", "Inspect"], ["computer", "This computer"], ["settings", "Settings"]];
const state = { view: "apps", key: null, filter: "online", search: "", status: {}, inspectTarget: null, requests: [], chosen: null, reveal: false };
let drawn = "";      // what the page was last drawn from, so an unchanged one is left alone
let turn = 0;

function go(view, key = null) {
  Object.assign(state, { view, key });
  drawn = "";
  turn++;
  $("#main").replaceChildren(h("p", {}, "Loading…"));
  $("#main").scrollTop = 0;
  drawNav();
  refresh().then(() => $("#main").focus({ preventScroll: true }));
}

function drawNav() {
  $("#nav").replaceChildren(...VIEWS.map(([id, label]) =>
    h("li", {}, h("button", { "aria-current": state.view === id ? "page" : null, onclick: () => go(id) }, icon(id), label))));
}

function draw(data, build) {
  const now = JSON.stringify(data) + JSON.stringify([state.filter, state.search, state.reveal, state.chosen]);
  if (now === drawn) return;
  drawn = now;
  const main = $("#main"), focused = document.activeElement?.dataset?.focus, top = main.scrollTop;
  const list = $(".requests", main)?.scrollTop, open = [...main.querySelectorAll("details[open]")].map((d) => d.dataset.id);
  const cursor = document.activeElement?.selectionStart;
  const [header, ...rest] = [build(data)].flat(Infinity).filter(Boolean);
  main.replaceChildren(header, h("div", { class: "page" }, rest));
  main.querySelectorAll("details").forEach((d) => { d.open = open.includes(d.dataset.id); });
  main.scrollTop = top;
  if (list && $(".requests", main)) $(".requests", main).scrollTop = list;
  if (focused) {
    const again = [...main.querySelectorAll("[data-focus]")].find((n) => n.dataset.focus === focused);
    again?.focus({ preventScroll: true });
    if (again?.type === "search") again.setSelectionRange(cursor, cursor);
  }
  fetchPictures();
}

async function refresh() {
  const mine = turn;
  state.status = await api.status();
  drawWatch();
  const view = state.key ? "app" : state.view;
  const data = await LOAD[view]();
  if (mine === turn) draw(data, DRAW[view]);
}

function drawWatch() {
  const s = state.status;
  $("#watch").textContent = !s.ready ? "Taking a first look…"
    : `Watching ${many(s.processes, "process", "processes")}. ${s.measuring === "on" ? "Measuring traffic." : ""}${
      s.measuring === "on" && s.measuring_lost ? " Some was too fast to count, so amounts are too low." : ""}`;
}

const head = (title, text, ...actions) => h("div", { class: "head" }, h("div", {}, h("h1", {}, title), text && h("p", {}, text)),
  h("div", { class: "actions" }, actions));

// ---------------------------------------------------------------- Apps

const needsLook = (a) => a.exposed > 0 || a.rating === "weak" || (a.rating === "fair" && a.running);
const FILTERS = {
  online: ["Been online", (a) => a.places > 0], running: ["Running", (a) => a.running > 0],
  look: ["Needs a look", needsLook], all: ["All", () => true],
};

async function setMeasuring(on) {
  toast(on ? "Windows will ask for permission…" : "Measuring stopped.");
  const status = await api.set_measuring(on);
  if (on) toast(status.measuring === "on" ? "Measuring traffic." : status.measuring_problem);
  drawn = "";
  refresh();
}

function measureNote() {
  const s = state.status;
  if (s.measuring === "on") return null;
  return h("div", { class: "note" },
    h("p", {}, s.measuring_problem && [h("strong", {}, s.measuring_problem), h("br")],
      "Turn on measuring to see how much each app sends, and the names of places it looks up. Windows will ask for administrator permission."),
    h("button", { class: "btn", "data-focus": "measure", disabled: s.measuring === "starting", onclick: () => setMeasuring(true) }, "Measure traffic"));
}

function drawApps(apps) {
  const online = apps.filter((a) => a.open > 0), look = apps.filter(needsLook);
  const words = state.search.toLowerCase().trim();
  const shown = apps.filter((a) => words ? [a.name, a.publisher, a.path, a.seen].join(" ").toLowerCase().includes(words) : FILTERS[state.filter][1](a));
  if (words) shown.sort((a, b) => b.name.toLowerCase().includes(words) - a.name.toLowerCase().includes(words));
  const measured = apps.some((a) => a.sent > 0);
  return [
    head(online.length ? `${many(online.length, "app is", "apps are")} online right now` : "No apps are online right now",
      look.length ? `${many(look.length, "app needs", "apps need")} a look.` : "Nothing needs your attention."),
    measureNote(),
    h("div", { class: "bar" },
      h("div", { class: "tabs", role: "group", "aria-label": "Show" }, Object.entries(FILTERS).map(([id, [label, test]]) =>
        h("button", { "aria-pressed": String(!words && state.filter === id), "data-focus": "filter-" + id,
          onclick: () => { state.filter = id; state.search = ""; drawn = ""; draw(apps, drawApps); } }, label, h("span", {}, apps.filter(test).length)))),
      h("input", { type: "search", placeholder: "Search apps and places", "aria-label": "Search apps and places", value: state.search, "data-focus": "search",
        oninput: (e) => { state.search = e.target.value; draw(apps, drawApps); } })),
    shown.length ? h("table", {},
      h("colgroup", {}, h("col", { width: "29%" }), h("col", { width: "14%" }), h("col", { width: "25%" }), measured && h("col", { width: "11%" }), h("col")),
      h("thead", {}, h("tr", {}, h("th", {}, "App"), h("th", {}, "Protection"), h("th", {}, "Contacted"), measured && h("th", { class: "num" }, "Sent"), h("th", {}, "Details sent"))),
      h("tbody", {}, shown.map((a) => h("tr", { class: "open" },
        h("td", {}, h("div", { class: "app" }, picture(a.key, a.name), h("div", {},
          h("button", { class: "cover", "data-focus": a.key, onclick: () => go("apps", a.key) }, a.name),
          h("div", { class: "small soft clip" }, a.publisher || "Unknown publisher")))),
        h("td", {}, a.rating ? h("span", { class: "score " + a.rating }, `${a.score} ${RATING[a.rating]}`)
          : h("span", { class: "soft" }, a.path && a.running && state.status.unchecked ? "Checking…" : "Not known")),
        h("td", {}, a.places ? [h("div", { class: "clip" }, a.top.join(", ")),
          h("div", { class: "small soft" }, many(a.places, "place") + (a.open ? `, ${many(a.open, "connection")} open` : ""))]
          : h("span", { class: "soft" }, "Nothing seen")),
        measured && h("td", { class: "num" }, a.sent ? size(a.sent) : "–"),
        h("td", {}, h("div", { class: "tags" },
          a.exposed > 0 && h("span", { class: "tag bad" }, "Unencrypted"),
          [...new Map(a.found.map((f) => [f.label, f])).values()].sort((x, y) => (x.group === "secret") - (y.group === "secret")).slice(0, 2).map((f) => findingTag(f, a.exposed > 0)),
          new Set(a.found.map((f) => f.label)).size > 2 && h("span", { class: "tag you" }, `${new Set(a.found.map((f) => f.label)).size - 2} more`),
          a.collectors.length > 0 && h("span", { class: "tag look" }, "Tracking service"),
          !a.found.length && !a.exposed && !a.collectors.length && h("span", { class: "soft" }, a.inspected ? "None found" : a.places ? "Not inspected" : ""))))))
    ) : h("div", { class: "empty" }, h("p", {}, words ? `No app matches “${state.search}”.`
      : state.filter === "look" ? "Nothing needs a look." : "Nothing here yet. Apps appear as soon as they connect.")),
  ];
}

// ---------------------------------------------------------------- one app

const MARK = { pass: ["✓", "good"], warn: ["!", "fair"], fail: ["✕", "weak"], info: ["i", "soft"], unknown: ["?", "soft"] };
const PROTECTION = { encrypted: "Encrypted", plain: "Not encrypted", unknown: "Unknown" };

function placeTable(places, measured) {
  return h("table", {},
    h("colgroup", {}, h("col"), h("col", { width: 130 }), measured && h("col", { width: 82 }), measured && h("col", { width: 92 }), h("col", { width: 104 })),
    h("thead", {}, h("tr", {}, h("th", {}, "Place"), h("th", {}, "How"), measured && h("th", { class: "num" }, "Sent"), measured && h("th", { class: "num" }, "Received"), h("th", {}, "Last seen"))),
    h("tbody", {}, places.map((p) => h("tr", {},
      h("td", { class: "whole" }, h("div", {}, placeName(p)),
        h("div", { class: "small soft" }, [p.owner && `${p.owner}${p.purpose ? "" : "’s network"}`, (p.host || p.guess) && p.address, p.scope === "local" && "Your own network"].filter(Boolean).join(", ")),
        p.purpose && h("span", { class: "tag look" }, p.purpose)),
      h("td", {}, h("div", {}, p.label), p.exposed ? h("span", { class: "tag bad" }, PROTECTION.plain)
        : h("div", { class: "small soft" }, p.certificates ? "Certificate check, signed" : PROTECTION[p.protection])),
      measured && h("td", { class: "num" }, p.sent ? size(p.sent) : "–"),
      measured && h("td", { class: "num" }, p.received ? size(p.received) : "–"),
      h("td", {}, p.open ? h("span", { class: "tag good" }, "Open now") : ago(p.last_seen))))));
}

function drawApp(a) {
  const back = h("div", { class: "up" }, h("button", { class: "back", onclick: () => go(state.view) }, icon("back"), "Back"));
  if (!a) return [h("div", { class: "head" }, back), h("div", { class: "empty" }, h("p", {}, "This app isn’t running any more, and nothing was recorded about it."))];
  const measured = a.places.some((p) => p.sent || p.received);
  const r = a.rating, details = a.findings.filter((f) => f.grp !== "system"), system = a.findings.filter((f) => f.grp === "system");
  const inspect = a.path && !a.key.startsWith("service:") && h("button", { class: "btn main", onclick: () => { state.inspectTarget = a.key; go("inspect"); } }, "See what it sends");
  return [
    h("div", { class: "head" }, back,
      h("div", { class: "title" }, picture(a.key, a.name, true), h("div", {}, h("h1", {}, a.name), h("p", {}, [a.publisher || "Unknown publisher", a.version && `version ${a.version}`].filter(Boolean).join(", ")))),
      h("div", { class: "actions" }, inspect, a.path && h("button", { class: "btn", onclick: () => api.show_file(a.key) }, "Show file"))),
    h("div", { class: "columns" },
      h("div", {},
        h("section", {}, h("h2", {}, "Details it sent"),
          details.length ? h("ul", { class: "found" }, details.map((f) => h("li", {}, h("div", {},
            h("div", {}, h("strong", {}, f.label), f.form !== "as is" && `, as ${f.form}`),
            h("div", { class: "small soft clip" }, `To ${f.host}, ${ago(f.last_seen)}`)), h("span", { class: "tag " + (f.grp === "secret" ? "" : "you") }, GROUPS[f.grp]))))
            : h("div", { class: "card soft" }, a.inspected ? "None found in the requests AppInsights could read." : "Not known yet. AppInsights can only read what an app sends while you inspect it."),
          system.length > 0 && h("p", { class: "small soft" }, `Also ordinary system details: ${[...new Set(system.map((f) => f.label))].join(", ")}.`)),
        h("section", {}, h("h2", {}, "Places it contacted"),
          a.places.length ? placeTable(a.places, measured) : h("div", { class: "card soft" }, "No connections seen while AppInsights was open."))),
      h("div", {},
        h("section", {}, h("h2", {}, "Protection"), h("div", { class: "card" },
          h("div", { class: "rating " + (r.rating || "soft") }, r.rating ? [h("b", {}, r.score), `${RATING[r.rating]}, out of 100`] : "No score yet"),
          h("ul", { class: "checks" }, r.checks.map((c) => h("li", {}, h("span", { class: "mark " + MARK[c.status][1], "aria-label": c.status }, MARK[c.status][0]),
            h("div", {}, h("strong", {}, c.title), h("div", { class: "small soft" }, c.detail, c.points ? ` −${c.points} points.` : ""))))),
          a.path && h("button", { class: "btn", onclick: async () => { if (!await api.look_up_file(a.key)) toast("The file could not be read."); } }, "Check on VirusTotal"),
          a.path && h("p", { class: "small soft" }, "Opens your browser. Only the file’s fingerprint is sent, not the file."))),
        h("section", {}, h("h2", {}, "About"), h("div", { class: "card" }, h("dl", { class: "facts" }, [
          ["Product", a.product !== a.name && a.product], ["Services", a.services.join(", ")], ["File", a.path], ["Installed", a.installed && [a.installed.name, a.installed.date].filter(Boolean).join(", ")],
          ["From", a.installed?.source === "Microsoft Store" && "Microsoft Store"], ["Size", a.installed?.size > 0 && size(a.installed.size)], ["Type", a.bits && `${a.bits}-bit program`],
          ["Memory", a.memory > 0 && size(a.memory)], ["Open ports", a.ports.join(", ")], ["Certificate", a.signature.issuer && `${a.signature.issuer}${a.signature.expires ? `, until ${a.signature.expires}` : ""}`],
          ["First seen", a.first_seen && new Date(a.first_seen * 1000).toLocaleString()],
        ].filter(([, v]) => v).map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])))),
        a.processes.length > 0 && h("section", {}, h("details", { "data-id": "processes" }, h("summary", {}, many(a.processes.length, "running process", "running processes")),
          h("ul", { class: "list small" }, a.processes.map((p) => h("li", {}, h("div", {}, `${p.pid}, ${p.user || "user hidden by Windows"}`), p.command && h("div", { class: "mono soft" }, p.command)))))))),
  ];
}

// ---------------------------------------------------------------- Connections

function drawConnections(rows) {
  return [
    head("Connections open now", "Every connection between a program on this computer and another one, newest first.",
      h("button", { class: "btn", onclick: async () => { const path = await api.export(); if (path) toast(`Saved to ${path}`); } }, "Save history as spreadsheet")),
    measureNote(),
    rows.length ? h("table", {},
      h("colgroup", {}, h("col", { width: "30%" }), h("col"), h("col", { width: 186 }), h("col", { width: 124 })),
      h("thead", {}, h("tr", {}, h("th", {}, "App"), h("th", {}, "Connected to"), h("th", {}, "How"), h("th", {}, "Since"))),
      h("tbody", {}, rows.map((c) => h("tr", { class: "open" },
        h("td", {}, h("div", { class: "app" }, picture(c.app, c.name), h("button", { class: "cover", "data-focus": `${c.pid}-${c.address}-${c.port}`, onclick: () => go("connections", c.app) }, c.name))),
        h("td", {}, h("div", { class: "clip" }, placeName(c)), h("div", { class: "small soft clip" }, [c.owner, (c.host || c.guess) && c.address, c.scope === "local" && "Your own network"].filter(Boolean).join(", ") || "Name not known")),
        h("td", {}, c.exposed ? h("span", { class: "tag bad" }, `${c.label}, not encrypted`) : c.label),
        h("td", {}, clock(c.since))))))
      : h("div", { class: "empty" }, h("p", {}, "No program is connected to anything right now.")),
  ];
}

// ---------------------------------------------------------------- Inspect

async function loadInspect() {
  const last = state.requests.at(-1)?.id || 0;
  const data = await api.inspector(last);
  if (data.requests.length) state.requests = [...state.requests, ...data.requests].slice(-2000);
  if (state.inspectTarget && state.plan?.target !== state.inspectTarget) state.plan = { target: state.inspectTarget, ...await api.inspect_plan(state.inspectTarget) };
  if (state.chosen && state.request?.id !== state.chosen) state.request = await api.request(state.chosen);
  return { running: data.running, around: data.around, restart: data.restart, trusted: data.trusted, count: state.requests.length, last: state.requests.at(-1)?.id, plan: state.plan, request: state.request?.id };
}

async function choose() {
  const path = await api.choose_program();
  if (path) { state.inspectTarget = path; refresh(); }
}

async function startInspecting() {
  const { problem } = await api.inspect(state.inspectTarget);
  if (problem) return toast(problem);
  toast(`Starting ${state.plan.name}…`);
  state.inspectTarget = state.plan = null;
  refresh();
}

async function setTrust(on) {
  toast("Windows will ask you to confirm…");
  const trusted = await api.set_trust(on);
  toast(trusted ? "Certificate trusted until you turn it off." : "The certificate is not trusted.");
  refresh();
}

function drawInspect(data) {
  const plan = data.plan;
  const requests = [...state.requests].reverse().slice(0, 500);
  return [
    head("See what an app sends", "AppInsights starts the app for you and reads its web traffic on this computer. Contents stay in memory and are gone when you close AppInsights.",
      state.requests.length > 0 && h("button", { class: "btn", onclick: async () => { await api.clear_requests(); state.requests = []; state.chosen = state.request = null; refresh(); } }, "Clear"),
      h("button", { class: plan ? "btn" : "btn main", "data-focus": "choose", onclick: choose }, "Choose a program…")),
    plan && h("div", { class: "note" + (plan.problem ? " bad" : "") },
      h("p", {}, plan.problem || [h("strong", {}, plan.name), h("br"), plan.running && plan.kind !== "browser" ? "It’s running now. " : "", plan.note]),
      h("div", { class: "actions" }, !plan.problem && h("button", { class: "btn main", "data-focus": "start", onclick: startInspecting }, "Start and inspect"),
        h("button", { class: "btn", onclick: () => { state.inspectTarget = state.plan = null; refresh(); } }, "Cancel"))),
    data.running.length > 0 && h("div", { class: "note" }, h("p", {}, h("strong", {}, `Inspecting ${data.running.join(", ")}`),
      data.around.length > 0 && h("div", { class: "weak" }, `${many(data.around.length, "connection goes", "connections go")} around the inspector and can’t be read: ${[...new Set(data.around.map((c) => c.host || c.address))].slice(0, 4).join(", ")}.`),
      data.restart && h("div", {}, data.running.length === 1 ? "Restart it when you’re done. Until then, it can only connect while AppInsights is open."
        : "Restart them when you’re done. Until then, they can only connect while AppInsights is open."))),
    requests.length ? h("div", { class: "split" },
      h("div", { class: "requests", role: "group", "aria-label": "Requests, newest first" }, requests.map((r) => h("button", { "aria-pressed": String(state.chosen === r.id), "data-focus": "r" + r.id,
        onclick: () => { state.chosen = r.id; refresh(); } },
        h("div", { class: "row" }, h("strong", { class: "clip" }, r.host), h("span", { class: "small soft" }, clock(r.time))),
        h("div", { class: "small soft clip" }, r.method ? `${r.method === "MESSAGE" ? "Message" : r.method} ${r.url.replace(/^\w+:\/\/[^/]+/, "") || "/"}` : "Not readable"),
        h("div", { class: "tags" }, !r.encrypted && h("span", { class: "tag bad" }, "Not encrypted"),
          [...new Map(r.found.filter((f) => f.group !== "system").map((f) => [f.label + f.form, f])).values()].map((f) => findingTag(f, !r.encrypted)))))),
      drawRequest(state.request))
      : !data.running.length && !plan ? h("div", { class: "empty" }, h("p", {}, h("strong", {}, "Nothing inspected yet"),
        "Choose a program, or open one from Apps and select “See what it sends”. Its requests appear here, with any details about you or this computer marked."))
        : data.running.length > 0 && h("div", { class: "empty" }, h("p", {}, "Waiting for the first request. Use the app as you normally would.")),
    h("section", {}, h("div", { class: "card setting" }, h("div", {}, h("strong", {}, "Trust the inspection certificate"),
      h("p", {}, "Some programs only accept certificates that Windows trusts. Turn this on if one reports a security error while you inspect it, and off again when you’re done. The matching key exists only in memory while AppInsights is open.")),
      h("button", { class: "btn", "data-focus": "trust", onclick: () => setTrust(!data.trusted) }, data.trusted ? "Stop trusting" : "Trust"))),
  ];
}

function drawRequest(r) {
  if (!r) return h("div", { class: "empty" }, h("p", {}, "Select a request to see everything in it."));
  const hits = r.fields.filter((f) => f.found.length), rest = r.fields.filter((f) => !f.found.length);
  const line = (f) => h("li", { class: f.found.length ? "hit" + (!r.encrypted && f.found.some((x) => x.group === "secret") ? " secret" : "") : null },
    h("div", { class: "small" }, h("span", { class: "soft" }, f.where, f.name ? `: ${f.name} ` : " "), f.found.map((x) => findingTag(x, !r.encrypted))),
    h("div", { class: "mono value" }, f.value + (f.cut ? "…" : "") || "(empty)"));
  return h("div", { class: "card what" },
    h("strong", { class: "clip" }, r.host), r.purpose && h("span", { class: "tag look" }, `${r.owner}, ${r.purpose.toLowerCase()}`),
    h("p", { class: "small soft" }, [r.name, `sent ${size(r.sent)}`, r.received > 0 && `got ${size(r.received)}`, r.status > 0 && `answer ${r.status}`, r.encrypted ? `encrypted${r.tls ? ` (${r.tls.replace("v", " ")})` : ""}` : "not encrypted"].filter(Boolean).join(", ")),
    r.problem && h("p", {}, r.problem), r.note && h("p", { class: "fair" }, r.note),
    h("ul", { class: "fields" }, hits.map(line), rest.map(line)));
}

// ---------------------------------------------------------------- This computer

function drawComputer({ facts, ready }) {
  const groups = Object.entries(GROUPS).map(([id, label]) => [label, facts.filter((f) => f.group === id)]).filter(([, list]) => list.length);
  const sent = facts.filter((f) => f.apps.length && f.group !== "system");
  return [
    head("What could identify you", "AppInsights looks for these details in the requests of apps you inspect, also when they’re hashed or encoded.",
      h("button", { class: "btn", "data-focus": "reveal", onclick: () => { state.reveal = !state.reveal; drawn = ""; draw({ facts, ready }, drawComputer); } }, state.reveal ? "Hide values" : "Show values")),
    h("p", { class: sent.length ? "" : "soft" }, sent.length ? `Apps have sent ${many(sent.length, "of these details", "of these details")}.` : "No app has been seen sending them. You’ll only know for apps you inspect."),
    groups.map(([label, list]) => h("section", {}, h("h2", {}, label), h("table", {},
      h("colgroup", {}, h("col", { width: "30%" }), h("col", { width: "40%" }), h("col", {})),
      h("thead", {}, h("tr", {}, h("th", {}, "Detail"), h("th", {}, "Value"), h("th", {}, "Sent by"))),
      h("tbody", {}, list.map((f) => h("tr", {}, h("td", {}, f.label, h("div", { class: "small soft" }, f.why)),
        h("td", { class: "mono" }, f.value ? (state.reveal ? f.value : f.value.slice(0, 2) + "•".repeat(Math.min(14, Math.max(4, f.value.length - 2)))) : h("span", { class: "soft" }, "Differs per app")),
        h("td", {}, f.apps.length ? h("div", { class: "tags" }, f.apps.map((a) => h("button", { class: "tag you link", onclick: () => go("computer", a.key) }, a.name))) : h("span", { class: "soft" }, "Not seen")))))))),
  ];
}

// ---------------------------------------------------------------- Settings

function drawSettings(s) {
  const status = state.status;
  const row = (title, text, control) => h("div", { class: "setting" }, h("div", {}, h("strong", {}, title), h("p", {}, text)), control);
  return [
    head("Settings"),
    h("div", { class: "card" },
      row("Measure traffic", "Counts what each app sends and receives, and reads the names it looks up. Needs administrator permission each time. It never reads contents.",
        h("button", { class: "btn", "data-focus": "m", onclick: () => setMeasuring(status.measuring !== "on") }, status.measuring === "on" ? "Stop measuring" : "Measure traffic")),
      row("Look up names of addresses", "Asks your DNS server who an address belongs to when the name isn’t known. While this is off, AppInsights’ own code sends nothing.",
        h("button", { class: "btn", "data-focus": "n", onclick: async () => { await api.set_look_up_names(!s.look_up_names); refresh(); } }, s.look_up_names ? "Turn off" : "Turn on")),
      row("Keep history for", "Which places each app contacted, and which kinds of details it sent. Never the details themselves.",
        h("select", { "aria-label": "Keep history for", "data-focus": "k", onchange: (e) => api.set_keep_days(Number(e.target.value)) },
          [[7, "7 days"], [30, "30 days"], [90, "90 days"], [365, "1 year"]].map(([v, l]) => h("option", { value: v, selected: s.keep_days === v }, l)))),
      row("Clear history", "Deletes everything recorded so far.", h("button", { class: "btn", onclick: async (e) => {
        if (e.target.dataset.sure) { await api.clear_history(); toast("History cleared."); e.target.textContent = "Clear history"; delete e.target.dataset.sure; }
        else { e.target.dataset.sure = "1"; e.target.textContent = "Yes, clear it"; }
      } }, "Clear history")),
      s.certificates_left > 0 && row("Inspection certificate", "Windows still trusts a certificate made by AppInsights.", h("button", { class: "btn", onclick: () => setTrust(false) }, "Remove"))),
    h("p", { class: "small soft" }, `AppInsights ${s.version}. History is kept in ${s.folder}.`),
  ];
}

const LOAD = { apps: () => api.apps(), app: () => api.app(state.key), connections: () => api.connections(), inspect: loadInspect, computer: () => api.computer(), settings: () => api.settings() };
const DRAW = { apps: drawApps, app: drawApp, connections: drawConnections, inspect: drawInspect, computer: drawComputer, settings: drawSettings };

// ---------------------------------------------------------------- start

async function loop() {
  try { await refresh(); } catch (error) { console.error(error); }
  setTimeout(loop, document.hidden ? 10000 : state.view === "inspect" ? 1200 : 2500);
}
window.addEventListener("pywebviewready", async () => {
  drawNav();
  await api.hello(Intl.DateTimeFormat().resolvedOptions().timeZone);
  loop();
}, { once: true });
document.addEventListener("keydown", (event) => { if (event.key === "Escape" && state.key) go(state.view); });
