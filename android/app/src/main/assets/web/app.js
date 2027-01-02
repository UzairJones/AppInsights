"use strict";
// Names, addresses and contents shown here come from other apps. They only ever become text, never HTML.
// Written for Chromium 74 and newer, the web view of phones from 2019: without ?. and ?? and what came after them.

const $ = (selector, root) => (root || document).querySelector(selector);

// Asks the engine something. The answer comes back by its number.
const waiting = new Map();
let asked = 0;
const api = new Proxy({}, { get: (_, name) => (...given) => new Promise((done, failed) => { asked++; waiting.set(asked, [done, failed]); app.ask(asked, name, JSON.stringify(given)); }) });

function answer(number, text, problem) {
  const [done, failed] = waiting.get(number) || [];
  waiting.delete(number);
  if (problem) { if (failed) failed(new Error("The engine couldn’t answer")); } else if (done) done(JSON.parse(text));
}

function h(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key === "value" && tag !== "progress") node.value = value;
    else node.setAttribute(key, value === true ? "" : value);
  }
  node.append(...kept(children));
  return node;
}
const kept = (children) => children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false);
function fill(node, ...children) { node.textContent = ""; node.append(...kept(children)); }

function picture(name, kind = "icon", prefix = "i-") {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg"), use = document.createElementNS("http://www.w3.org/2000/svg", "use");
  if (kind) svg.setAttribute("class", kind);
  svg.setAttribute("aria-hidden", "true");
  use.setAttribute("href", "#" + prefix + name);
  svg.append(use);
  return svg;
}

// ---------------------------------------------------------------- words and numbers

const many = (n, one, more = one + "s") => `${n.toLocaleString()} ${n === 1 ? one : more}`;
const listed = (names, most = 3) => names.length > most + 1 ? `${names.slice(0, most).join(", ")} and ${names.length - most} more` : names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}` : names[0] || "";

function size(bytes) {
  if (!bytes) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"], step = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024))), value = bytes / Math.pow(1024, step);
  return `${value >= 100 || step === 0 ? Math.round(value) : value.toFixed(1)} ${units[step]}`;
}

function ago(seconds) {
  const passed = Date.now() / 1000 - seconds, days = Math.floor(passed / 86400);
  if (passed < 60) return "just now";
  if (passed < 3600) return `${Math.floor(passed / 60)} min ago`;
  if (passed < 86400) return `${Math.floor(passed / 3600)} h ago`;
  return days < 15 ? `${many(days, "day")} ago` : new Date(seconds * 1000).toLocaleDateString();
}
const low = (text) => /^(Android|Wi-Fi|Bluetooth|.[A-Z])/.test(text) ? text : text.charAt(0).toLowerCase() + text.slice(1);      // for a label in the middle of a sentence
const clock = (seconds) => new Date(seconds * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit", second: "2-digit" });

// A name that was looked up for the same address, but not surely by this app, is likely and not certain
const placeName = (p) => p.host || (p.guess ? `Probably ${p.guess}` : p.address);
const RATING = { good: "Good", fair: "Fair", weak: "Weak" };
const GROUPS = { secret: "Passwords and sign-ins", personal: "About you", device: "Identifies this phone", location: "Location", network: "Your network", tracking: "IDs given by apps", system: "About the phone" };
const findingTag = (f) => h("span", { class: "tag " + (f.group === "secret" ? "bad" : f.group === "system" ? "" : "you") }, f.label.replace(/: .*/, "") + (f.form && f.form !== "as is" ? `, as ${f.form}` : ""));

function toast(text) {
  const box = $("#toast");
  box.textContent = text;
  box.classList.add("on");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => box.classList.remove("on"), 4500);
}

// A button that does something that can't be undone asks once more, in the button itself
function sure(label, again, action) {
  return h("button", { class: "btn", "data-focus": label, onclick: async (e) => {
    const button = e.currentTarget, calm = () => { delete button.dataset.sure; button.textContent = label; state.asking = false; };
    if (button.dataset.sure) { calm(); await action(); return; }
    button.dataset.sure = "1"; button.textContent = again; state.asking = true;
    setTimeout(() => { if (button.dataset.sure) calm(); }, 8000);
  } }, label);
}

// ---------------------------------------------------------------- the pictures of apps, fetched as they come into sight

const pictures = new Map();
const wanted = new Set();
const sight = new IntersectionObserver((seen) => {
  seen.filter((one) => one.isIntersecting).forEach((one) => { sight.unobserve(one.target); wanted.add(one.target.dataset.pic); });
  if (wanted.size) { clearTimeout(sight.timer); sight.timer = setTimeout(fetchPictures, 60); }
}, { rootMargin: "300px" });

function face(key, name, big) {
  const box = h("div", { class: "pic" + (big ? " big" : ""), "data-pic": key, "aria-hidden": "true" }, (name.match(/[\p{L}\p{N}]/u) || ["?"])[0].toUpperCase());
  if (pictures.has(key)) paint(box); else sight.observe(box);
  return box;
}
function paint(box) {
  const source = pictures.get(box.dataset.pic);
  if (!source) return;
  box.classList.add("has");
  fill(box, h("img", { src: source, alt: "" }));
}
async function fetchPictures() {
  const some = [...wanted].filter((key) => !pictures.has(key)).slice(0, 40);
  wanted.clear();
  if (!some.length) return;
  const found = await api.icons(some);
  some.forEach((key) => pictures.set(key, found[key] || ""));
  document.querySelectorAll("[data-pic]").forEach(paint);
}

// ---------------------------------------------------------------- moving between views

const VIEWS = [["apps", "Apps"], ["connections", "Connections"], ["requests", "Requests"], ["phone", "Your phone"], ["settings", "Settings"]];
const state = { view: "apps", key: null, tab: "apps", trail: [], filter: "yours", sort: "online", search: "", status: {}, all: {}, asking: false };
let drawn = "";      // what the page was last drawn from, so an unchanged one is left alone
let loaded = null;   // which version of which page was asked for last
let turn = 0;
let about = {};

function show(view, key, top = 0) {
  const main = $("#main");
  Object.assign(state, { view, key, asking: false });
  drawn = "";
  loaded = null;
  turn++;
  fill(main, h("p", {}, "Loading…"));
  main.scrollTop = 0;
  drawNav();
  app.inside(state.trail.length > 0 || state.tab !== "apps");
  return refresh().then(() => { if (top) main.scrollTop = top; main.focus({ preventScroll: true }); });
}
function tab(view) { Object.assign(state, { tab: view, trail: [], all: {} }); return show(view, null); }
function open(view, key) { state.trail.push([state.view, state.key, $("#main").scrollTop, state.all]); state.all = {}; return show(view, key); }
function back() {
  const before = state.trail.pop();
  if (!before) return tab("apps");
  state.all = before[3];
  return show(before[0], before[1], before[2]);
}

function drawNav() {
  fill($("#nav"), VIEWS.map(([id, label]) => h("button", { "aria-current": state.tab === id ? "page" : null, onclick: () => tab(id) }, picture(id), h("span", {}, label))));
  fit();
}
// With the large letters of the phone's settings, the names at the bottom become as large as there is room for
function fit() {
  const names = [...$("#nav").querySelectorAll("span")], probe = h("div", {}, "x");
  probe.style.cssText = "position: absolute; visibility: hidden; font-size: 100px; line-height: 1";
  document.body.append(probe);
  document.documentElement.classList.toggle("large", probe.offsetHeight > 135);
  probe.remove();
  names.forEach((name) => { name.style.fontSize = ""; });
  for (let size = 12; size > 4 && names.some((name) => name.scrollWidth > name.clientWidth); size -= 0.5) names.forEach((name) => { name.style.fontSize = size + "px"; });
}
addEventListener("resize", fit);

function draw(data, build) {
  const now = JSON.stringify(data) + JSON.stringify([state.filter, state.sort, state.search, state.all, state.status]);
  if (now === drawn || state.asking) return;
  drawn = now;
  const main = $("#main"), here = document.activeElement, focused = here && here.dataset ? here.dataset.focus : "", top = main.scrollTop;
  const opened = [...main.querySelectorAll("details[open]")].map((d) => d.dataset.id), cursor = focused ? here.selectionStart : 0, aside = $(".tabs") ? $(".tabs").scrollLeft : 0;
  const [header, ...rest] = kept([build(data)]);
  fill(main, header, h("div", { class: "page" }, rest));
  main.querySelectorAll("details").forEach((d) => { d.open = opened.includes(d.dataset.id); });
  if ($(".tabs")) $(".tabs").scrollLeft = aside;
  main.scrollTop = top;
  if (focused) {
    const again = [...main.querySelectorAll("[data-focus]")].find((n) => n.dataset.focus === focused);
    if (again) again.focus({ preventScroll: true });
    if (again && again.setSelectionRange && again.value) again.setSelectionRange(cursor, cursor);
  }
}

// Asks for a page again only when something changed
async function refresh(force) {
  const mine = turn;
  const s = state.status = await api.status();
  if (mine !== turn) return;
  if (s.problem && s.problem !== refresh.told) toast(s.problem);
  refresh.told = s.problem;
  const now = JSON.stringify([mine, s]);
  if (!force && loaded === now) return;
  const data = await LOAD[state.view]();
  if (mine !== turn) return;
  loaded = now;
  draw(data, DRAW[state.view]);
}

const head = (title, text, ...actions) => h("div", { class: "head" }, h("h1", {}, title), text && h("p", {}, text), actions);
const up = () => h("button", { class: "back", onclick: back }, picture("back"), "Back");
const again = (build, data) => { drawn = ""; draw(data, build); };
const appLink = (key, name) => h("button", { class: "link", onclick: () => open("app", key) }, name);

function showAll(id, shown, all, build, data) {
  return shown.length < all.length && h("p", { class: "more" }, h("button", { class: "btn", "data-focus": "all-" + id, onclick: () => { state.all = Object.assign({}, state.all, { [id]: true }); again(build, data); } }, `Show all ${all.length.toLocaleString()}`));
}

// ---------------------------------------------------------------- watching

async function watch(on) {
  await api.watch(on);
  setTimeout(() => refresh(true), 300);
}

function watchButton() {
  const s = state.status;
  return s.watching === "on" ? h("button", { class: "btn", "data-focus": "watch", onclick: () => watch(false) }, "Stop watching")
    : h("button", { class: "btn main", "data-focus": "watch", disabled: s.watching === "starting", onclick: () => watch(true) }, s.watching === "starting" ? "Starting…" : "Start watching");
}
const WHY = "Android will ask whether AppInsights may set up a VPN, because that is the only way to see where apps connect. Nothing leaves your phone through it: AppInsights has no server.";
const OTHER = " You are using another VPN now. Android allows one at a time, so that one will be switched off.";

// ---------------------------------------------------------------- Apps

const needsLook = (a) => a.installed && (a.exposed > 0 || a.rating === "weak" || (!a.system && (a.rating === "fair" || a.powers.length > 0)));
const FILTERS = { yours: ["Yours", (a) => a.installed && !a.system], online: ["Been online", (a) => a.places > 0], look: ["Needs a look", needsLook], all: ["All", () => true] };
const byName = (a, b) => a.name.localeCompare(b.name);
const SORTS = {
  online: ["Last online", (a, b) => b.open - a.open || b.last - a.last || byName(a, b)], score: ["Lowest score", (a, b) => (a.score === null ? 101 : a.score) - (b.score === null ? 101 : b.score) || byName(a, b)],
  trackers: ["Most trackers", (a, b) => (b.trackers || []).length - (a.trackers || []).length || byName(a, b)], name: ["Name", byName],
};

function about1(a) {        // the one thing most worth saying about an app, in a line
  const more = a.places - 1;
  if (!a.installed) return "Not on this phone any more";
  if (a.exposed) return `Unencrypted to ${a.top[0]}`;
  if (a.powers.length) return a.powers[0];
  if (a.places) return `${a.top[0]}${more > 0 ? ` and ${many(more, "more place", "more places")}` : ""}`;
  if (a.trackers && a.trackers.length) return `${many(a.trackers.length, "tracker")} inside`;
  if (a.trackers === null) return "Not looked at yet";
  return a.from ? `From ${a.from}` : a.system ? "Came with the phone" : "Not from an app store";
}

const scoreTag = (a) => h("span", { class: "score " + (a.rating || ""), "aria-label": a.rating ? `Protection ${a.score} out of 100` : "No score yet" }, a.rating ? a.score : "–");

function drawApps(apps) {
  const s = state.status, look = apps.filter(needsLook), online = apps.filter((a) => a.open > 0).length, yours = apps.filter(FILTERS.yours[1]).length, words = state.search.toLowerCase().trim();
  const found = (words ? apps.filter((a) => [a.name, a.key, a.seen, (a.trackers || []).join(" ")].join(" ").toLowerCase().includes(words)) : apps.filter(FILTERS[state.filter][1])).sort(SORTS[state.sort][1]);
  const shown = state.all.apps ? found : found.slice(0, 120), on = s.watching === "on";
  return [
    h("div", { class: "head" }, h("div", { class: "brand" }, picture("mark", null, ""), "AppInsights"),
      h("h1", {}, on ? (online ? `${many(online, "app is", "apps are")} online right now` : "No apps are online right now") : `${many(yours, "app")} on your phone`),
      h("p", {}, look.length ? `${many(look.length, "needs", "need")} a look. ` : "None needs a look. ", on ? "Watching where they connect." : ""), on && watchButton()),
    !on && h("div", { class: "note" }, h("strong", {}, "See where your apps connect"), WHY, s.other && OTHER, h("div", {}, watchButton())),
    s.unlooked > 0 && s.apps > 0 && h("section", {}, h("div", { class: "card" }, h("strong", {}, "Looking inside your apps"), h("p", { class: "small soft" }, `${(s.apps - s.unlooked).toLocaleString()} of ${s.apps.toLocaleString()}, for trackers and weak spots. You can go on meanwhile.`), h("progress", { max: s.apps, value: s.apps - s.unlooked, "aria-label": "Apps looked at" }))),
    h("section", {},
      h("div", { class: "find" }, h("input", { type: "search", placeholder: "Search", "aria-label": "Search apps, places and trackers", value: state.search, "data-focus": "search", enterkeyhint: "search",
        onfocus: () => document.body.classList.add("typing"), onblur: () => document.body.classList.remove("typing"), oninput: (e) => { state.search = e.target.value; draw(apps, drawApps); } }),
        h("select", { "aria-label": "Sort by", "data-focus": "sort", onchange: (e) => { state.sort = e.target.value; again(drawApps, apps); } }, Object.entries(SORTS).map(([id, [label]]) => h("option", { value: id, selected: state.sort === id }, label)))),
      h("div", { class: "tabs", role: "group", "aria-label": "Show" }, Object.entries(FILTERS).map(([id, [label, test]]) =>
        h("button", { "aria-pressed": String(!words && state.filter === id), "data-focus": "filter-" + id, onclick: () => { state.filter = id; state.search = ""; again(drawApps, apps); } }, label, h("span", {}, apps.filter(test).length)))),
      shown.length ? h("ul", { class: "list" }, shown.map((a) => h("li", {}, h("button", { "data-focus": "app-" + a.key, onclick: () => open("app", a.key) }, face(a.key, a.name),
        h("div", { class: "what" }, h("strong", {}, a.name), h("span", { class: "clip small soft" }, about1(a))), a.installed && scoreTag(a)))))
        : h("div", { class: "empty" }, words ? `No app matches “${state.search}”.` : state.filter === "look" ? "Nothing needs a look." : state.filter === "online" ? "No app was seen online yet. Start watching, and use your phone as always." : "Nothing here."),
      showAll("apps", shown, found, drawApps, apps)),
  ];
}

// ---------------------------------------------------------------- one app

const MARK = { pass: ["✓", "good"], warn: ["!", "look"], fail: ["✕", "bad"], info: ["i", ""], unknown: ["?", ""] };
const TONE = { good: "good", fair: "look", weak: "bad" };

function drawPlaces(places, id, build, data) {
  const shown = state.all[id] ? places : places.slice(0, 12);
  return [h("ul", { class: "rows" }, shown.map((p) => h("li", {}, h("strong", {}, placeName(p)),
    h("p", { class: "small" }, [p.owner && `${p.owner}${p.purpose ? "" : "’s network"}`, (p.host || p.guess) && p.address, p.scope === "local" && "your own network"].filter(Boolean).join(", ")),
    h("p", { class: "small" }, [p.exposed ? p.label : p.certificates ? `${p.label}, a certificate check` : `${p.label}${p.protection === "encrypted" ? "" : p.protection === "plain" ? ", not encrypted" : ""}`, (p.sent || p.received) > 0 && `sent ${size(p.sent)}, got ${size(p.received)}`, p.open ? "open now" : ago(p.last_seen)].filter(Boolean).join(", ")),
    p.exposed && h("span", { class: "tag bad" }, "Not encrypted"), p.purpose && h("span", { class: "tag look" }, p.purpose)))), showAll(id, shown, places, build, data)];
}

function drawApp(a) {
  if (!a) return [h("div", { class: "head" }, up()), h("div", { class: "empty" }, "Nothing is known about this app any more.")];
  const r = a.rating, details = a.findings.filter((f) => f.grp !== "system"), system = a.findings.filter((f) => f.grp === "system"), i = a.app, signer = a.signer && (a.signer.name || "").match(/(?:^|,)O=([^,]+)/);
  const day = (seconds) => new Date(seconds * 1000).toLocaleDateString(), strong = a.may.filter((m) => m.strong), other = a.may.filter((m) => !m.strong);
  const right = (m) => h("li", {}, h("strong", {}, m.label), h("p", {}, m.text), m.unsure && h("p", { class: "small" }, "It may ask for this. Android doesn’t say whether you allowed it."));
  return [
    h("div", { class: "head" }, up(), h("div", { class: "title" }, face(a.key, a.name, true), h("div", {}, h("h1", {}, a.name), h("p", {}, [i && (a.from ? `From ${a.from}` : i.system ? "Came with the phone" : "Not from an app store"), i && i.version && `version ${i.version.slice(0, 24)}`].filter(Boolean).join(", ") || "Not on this phone any more"))),
      i && h("button", { class: "btn", "data-focus": "settings", onclick: async () => { if (!await api.open_settings(a.key)) toast("Android has no page for this app."); } }, "Permissions and uninstall")),
    a.powers.map((p) => h("div", { class: "note bad" }, h("strong", {}, p.label), p.text, " You can take that back in your phone’s settings.")),
    r && h("section", {}, h("h2", {}, "Protection"), h("div", { class: "card" }, r.rating ? h("div", { class: "level" }, h("b", {}, r.score), h("span", { class: "tag " + TONE[r.rating] }, RATING[r.rating])) : h("p", {}, "No score yet: AppInsights is still looking at it."),
      h("ul", { class: "checks" }, r.checks.map((c) => h("li", {}, h("span", { class: "mark " + MARK[c.status][1], "aria-label": c.status }, MARK[c.status][0]), h("div", {}, h("strong", {}, c.title), h("p", { class: "small" }, c.detail, c.points ? ` −${c.points} points.` : ""))))))),
    h("section", {}, h("h2", {}, a.trackers.length ? `Trackers inside (${a.trackers.length})` : "Trackers inside"), a.trackers.length ? [h("p", { class: "soft" }, "Parts that other companies made, and that report to them. Whether they are switched on can’t be seen from outside."),
      h("ul", { class: "rows" }, a.trackers.map((t) => h("li", {}, h("strong", {}, t.name), t.company !== t.name && `, ${t.company}`, h("p", {}, t.text), h("span", { class: "tag look" }, t.purpose))))]
      : h("div", { class: "card soft" }, !i ? "Not known." : !a.looked ? "Not looked at yet." : a.readable ? "None of those that AppInsights knows." : "AppInsights couldn’t look inside. Android keeps the code of some of its own apps elsewhere.")),
    i && h("section", {}, h("h2", {}, "What it may do"), a.may.length ? h("ul", { class: "rows" }, strong.map(right), other.map(right)) : h("div", { class: "card soft" }, "Nothing that needs your permission."),
      a.wants.length > 0 && h("p", { class: "small soft" }, `It would also like, but may not: ${a.wants.map((w) => low(w.label)).join(", ")}.`)),
    h("section", {}, h("h2", {}, a.places.length ? `Places it contacted (${a.places.length})` : "Places it contacted"),
      a.places.length ? drawPlaces(a.places, "places", drawApp, a) : h("div", { class: "card soft" }, state.status.watching === "on" ? "None seen so far. Use the app, and look here again." : ["Not known, because AppInsights isn’t watching.", h("div", {}, watchButton())])),
    h("section", {}, h("h2", {}, "Details it sent"),
      details.length ? h("ul", { class: "rows" }, details.map((f) => h("li", {}, h("strong", {}, f.label), f.form !== "as is" && `, as ${f.form}`, h("p", { class: "small" }, `To ${f.host}, ${ago(f.last_seen)}`), h("span", { class: "tag " + (f.grp === "secret" ? "bad" : "you") }, GROUPS[f.grp]))))
        : h("div", { class: "card soft" }, a.read ? "None found in what it sent without encryption." : "Nothing could be read. That is how it should be: what an app encrypts, Android shows to nobody."),
      system.length > 0 && h("p", { class: "small soft" }, `Also ordinary details about the phone: ${[...new Set(system.map((f) => low(f.label)))].join(", ")}.`)),
    i && h("section", {}, h("h2", {}, "About"), h("div", { class: "card" }, h("dl", {}, [
      ["Package", a.key], ["Version", `${i.version} (${i.code})`], ["Made for", a.made_for], ["Signed by", a.signer && ((signer && signer[1]) || "No name given")], ["Installed", day(i.first)], ["Updated", i.changed > i.first + 60 && day(i.changed)], ["Size", a.size > 0 && size(a.size)], ["State", !i.enabled && "Switched off"], ["Shares data with", a.shared.length > 0 && listed(a.shared, 6)],
    ].filter(([, v]) => v).map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])),
      h("button", { class: "btn", onclick: async () => { toast("Working out the fingerprint…"); if (!await api.look_up_app(a.key)) toast("That didn’t work."); } }, "Check on VirusTotal"), h("p", { class: "small soft" }, "Opens your browser. Only the fingerprint of the app’s file is sent, not the file."))),
  ];
}

// ---------------------------------------------------------------- Connections

function drawConnections(rows) {
  const on = state.status.watching === "on", live = rows.filter((c) => c.open).length, shown = state.all.connections ? rows : rows.slice(0, 80);
  return [
    head("Connections", rows.length ? `${live ? `${many(live, "is", "are")} open now. ` : ""}The newest are at the top.` : "Every connection between an app and somewhere else.", on && watchButton()),
    !on && h("div", { class: "note" }, h("strong", {}, "AppInsights isn’t watching"), WHY, state.status.other && OTHER, h("div", {}, watchButton())),
    shown.length ? h("ul", { class: "list" }, shown.map((c) => h("li", {}, h("button", { "data-focus": "c" + c.number, onclick: () => open("app", c.app) }, face(c.app, c.name),
      h("div", { class: "what" }, h("strong", {}, placeName(c)), h("span", { class: "clip small soft" }, [c.name, c.exposed ? "not encrypted" : c.purpose ? low(c.purpose) : c.label, c.sent + c.received > 0 && size(c.sent + c.received)].filter(Boolean).join(", "))),
      c.open ? h("span", { class: "tag good" }, "Open") : h("span", { class: "small soft" }, clock(c.since))))))
      : on && h("div", { class: "empty" }, h("strong", {}, "Nothing yet"), h("p", {}, "Use your phone as always. Connections appear here as they are made.")),
    showAll("connections", shown, rows, drawConnections, rows),
  ];
}

// ---------------------------------------------------------------- Requests

function drawRequests(rows) {
  const on = state.status.watching === "on", shown = state.all.requests ? rows : rows.slice(0, 80);
  return [
    head("What could be read", "Most apps encrypt what they send, and Android lets nobody read that, not even AppInsights. What is sent without encryption, anyone on the way can read. It shows up here, with your details marked.",
      rows.length > 0 && h("button", { class: "btn", onclick: async () => { await api.clear_requests(); refresh(true); } }, "Clear")),
    shown.length ? h("ul", { class: "list" }, shown.map((r) => h("li", {}, h("button", { "data-focus": "r" + r.id, onclick: () => open("request", r.id) }, face(r.app, r.name),
      h("div", { class: "what" }, h("strong", {}, r.host), h("span", { class: "clip small soft" }, `${r.name}, ${clock(r.time)}`), r.found.filter((f) => f.group !== "system").slice(0, 3).map(findingTag))))))
      : h("div", { class: "empty" }, h("strong", {}, "Nothing could be read"), h("p", {}, on ? "So far, every app encrypted what it sent. That is good." : "AppInsights only sees this while it is watching."), !on && watchButton()),
    showAll("requests", shown, rows, drawRequests, rows),
  ];
}

function drawRequest(r) {
  if (!r) return [h("div", { class: "head" }, up()), h("div", { class: "empty" }, "This request isn’t kept any more.")];
  const hits = r.fields.filter((f) => f.found.length), rest = r.fields.filter((f) => !f.found.length);
  const row = (f) => h("li", { class: f.found.length ? "hit" : null }, h("p", { class: "small" }, f.where, f.name ? `: ${f.name}` : ""), h("div", { class: "mono" }, f.value + (f.cut ? "…" : "") || "(empty)"), f.found.map(findingTag));
  return [
    h("div", { class: "head" }, up(), h("div", { class: "title" }, face(r.app, r.name, true), h("div", {}, h("h1", {}, r.host), h("p", {}, `${r.name}, ${clock(r.time)}`)))),
    h("div", { class: "note bad" }, h("strong", {}, "Sent without encryption"), "Anyone between your phone and this place could read and change it: the owner of the ", h("span", { class: "whole" }, "Wi-Fi"), ", for one."),
    r.problem && h("div", { class: "note" }, r.problem), r.note && h("div", { class: "note" }, r.note),
    h("section", {}, h("h2", {}, hits.length ? `Details found (${hits.length})` : "No details found"), hits.length ? h("ul", { class: "rows" }, hits.map(row)) : h("div", { class: "card soft" }, "AppInsights recognised nothing about you or your phone in it.")),
    rest.length > 0 && h("section", {}, h("h2", {}, "Everything else in it"), h("ul", { class: "rows" }, rest.map(row))),
    h("section", {}, h("h2", {}, "About"), h("div", { class: "card" }, h("dl", {}, [["App", appLink(r.app, r.name)], ["Way", r.method], ["Address", r.address], ["Belongs to", r.owner && `${r.owner}${r.purpose ? `, ${low(r.purpose)}` : "’s network"}`], ["Size", size(r.sent)]].filter(([, v]) => v).map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])))),
  ];
}

// ---------------------------------------------------------------- Your phone

function drawPhone({ facts, rights, powers }) {
  const who = (one, id) => { const own = one.apps.filter((a) => !a.system), came = one.apps.length - own.length;
    return h("details", { "data-id": id }, h("summary", {}, own.length ? many(own.length, "app") : "Only apps that came with the phone", own.length > 0 && came > 0 && `, and ${came} that came with the phone`), one.apps.slice(0, 120).map((a) => appLink(a.key, a.name))); };
  const row = (f) => h("li", {}, h("strong", {}, f.label), h("p", {}, f.why), h("div", { class: "value" }, f.value || "Differs per app"),
    f.apps.length > 0 && [h("span", { class: "tag bad" }, "Sent unencrypted"), h("p", { class: "small" }, "By ", f.apps.map((a) => appLink(a.key, a.name)), `to ${listed(f.hosts, 4)}`)]);
  const any = facts.filter((f) => f.value || f.apps.length);
  return [
    head("What could identify you", "What every app can look up, and what it needs your permission for."),
    powers.length > 0 && h("section", {}, h("h2", {}, "The furthest reach"), h("p", { class: "soft" }, "You gave these in your phone’s settings. Check that you still want each of them."), h("ul", { class: "rows" }, powers.map((p) => h("li", {}, h("strong", {}, p.label), h("p", {}, p.text), h("p", {}, p.apps.map((a) => appLink(a.key, a.name))))))),
    h("section", {}, h("h2", {}, "Needs your permission"), h("ul", { class: "rows" }, rights.map((r) => h("li", {}, h("strong", {}, r.label), h("p", {}, r.text), who(r, "r-" + r.id))))),
    h("section", {}, h("h2", {}, "Every app can look this up"), h("p", { class: "soft" }, "Without asking. AppInsights searches for it in everything that is sent without encryption, also when it is hashed or encoded."), h("ul", { class: "rows" }, any.map(row))),
    h("section", {}, h("p", { class: "small soft" }, "The values are only shown here. They aren’t saved or sent.")),
  ];
}

// ---------------------------------------------------------------- Settings

function drawSettings(d) {
  const s = state.status, on = s.watching === "on", row = (title, text, control) => h("div", { class: "setting" }, h("strong", {}, title), h("p", {}, text), control);
  return [
    head("Settings"),
    h("div", { class: "card" },
      row("Watching", on ? "AppInsights sees which app connects where. A key in the status bar of your phone shows it, as for any VPN." : WHY + (s.other ? OTHER : ""), watchButton()),
      row("Keep history for", "Which places each app contacted, and which kinds of details it sent. Never the details themselves.", h("select", { "aria-label": "Keep history for", "data-focus": "k", onchange: (e) => api.set_keep_days(Number(e.target.value)) },
        [[7, "7 days"], [30, "30 days"], [90, "90 days"], [365, "1 year"]].map(([v, l]) => h("option", { value: v, selected: d.keep_days === v }, l)))),
      row("Save as spreadsheet", "The whole history, in a file you can open in Excel.", h("button", { class: "btn", "data-focus": "export", onclick: () => api.export() }, "Save")),
      row("Clear history", "Deletes everything that was recorded while watching.", sure("Clear history", "Yes, clear it", async () => { await api.clear_history(); toast("The history was cleared."); refresh(true); }))),
    about.huawei && h("section", {}, h("h2", {}, "On Huawei and Honor phones"), h("div", { class: "card" }, h("p", {}, "These phones stop apps in the background to save power, and that ends the watching. To prevent it, open Settings, then Battery, then App launch. Switch AppInsights to “Manage manually” and leave all three switches on."), h("button", { class: "btn", onclick: () => api.open_settings("io.github.uzairjones.appinsights") }, "Open its settings"))),
    h("section", {}, h("h2", {}, "How the score is counted"), h("div", { class: "card" }, h("p", {}, "Every app starts at 100, and its page shows each point it loses and why. 85 and up is good, 65 to 84 fair, below that weak."), h("p", {}, "The score is about how well the app is protected. What it may do and where it connects don’t change it, and a high score doesn’t mean that an app is harmless."))),
    h("section", {}, h("h2", {}, "While it is watching"), h("div", { class: "card" }, h("p", {}, "Android allows one VPN at a time, so another VPN can’t be on. “Ping” doesn’t work, and finding devices at home, such as a TV, may not. The battery runs down a little faster. If something doesn’t work, stop watching and try again."))),
    h("section", {}, h("h2", {}, "About"), h("div", { class: "card" }, h("p", {}, `AppInsights ${about.version} for Android.`), h("p", {}, "What it finds stays on this phone. AppInsights itself sends nothing. There are no adverts, no accounts and no trackers in it. It is open source, under the Apache License 2.0."),
      h("button", { class: "btn", onclick: () => api.source() }, "Look at the source"),
      h("details", { "data-id": "notice", ontoggle: async (e) => { const box = $("pre", e.target); if (e.target.open && !box.textContent) box.textContent = await api.notice(); } }, h("summary", {}, "Work of others in this app"), h("pre", {})))),
  ];
}

const LOAD = { apps: () => api.apps(), app: () => api.app(state.key), connections: () => api.connections(), requests: () => api.requests(), request: () => api.request(state.key), phone: () => api.phone(), settings: () => api.settings() };
const DRAW = { apps: drawApps, app: drawApp, connections: drawConnections, requests: drawRequests, request: drawRequest, phone: drawPhone, settings: drawSettings };

// ---------------------------------------------------------------- start

function theme(dark) { document.documentElement.dataset.theme = dark ? "dark" : "light"; }

let looking = true;
async function loop() {
  clearTimeout(loop.timer);
  if (!looking) return;
  try { await refresh(); } catch (error) { console.error(error); }
  clearTimeout(loop.timer);
  loop.timer = setTimeout(loop, state.status.watching === "starting" ? 400 : 1500);
}
/** Whether the window is in front. Nothing is asked or drawn while nobody can see it. */
function seen(now) {
  const before = looking;
  looking = now;
  if (now && !before) api.refresh().then(loop, loop);
}

theme(app.dark());
drawNav();
fill($("#main"), h("p", {}, "Taking a first look at your apps…"));
api.start().then((now) => { about = now; loop(); }).catch(() => fill($("#main"), h("div", { class: "head" }, h("h1", {}, "AppInsights could not start"), h("p", {}, "Close it and open it again. If that doesn’t help, install it again."))));
