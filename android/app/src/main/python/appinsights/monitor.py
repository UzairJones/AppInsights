"""Knows which apps are on the phone and where they connect, and joins everything about each into one picture. The phone's version of this part."""
from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
from collections import OrderedDict, defaultdict, deque
from urllib.parse import unquote

import permissions
import trackers
from appinsights import hosts, scanner, security
from appinsights.identity import DEVICE, SYSTEM
from appinsights.message import UNSEARCHED, Exchange, weight
from appinsights.store import Store
from plain import Reader

log = logging.getLogger("appinsights.monitor")

hosts.COLLECTORS.update(trackers.HOSTS)
LIST = hashlib.sha256(repr(trackers.STARTS).encode()).hexdigest()[:8]       # another list of trackers means looking again
RECENT = 400                            # connections that are over. The relay limits how many can be open
KEEP_REQUESTS, KEEP_BYTES = 500, 16 * 1024 * 1024
KEEP_PLACES = 2000                      # of each app, so that none can fill the phone with made-up ones
ONE_BY_ONE = 5000                       # values in a request
KEEP_NAMES, KEEP_ADDRESSES = 50, 20_000     # from lookups: names for each address, and addresses
LOOKUPS = 53
SAYS_NOTHING = {123, 5353, 1900}        # asking for the time, and looking around on the home network
ANDROID = "android"
NAMES = {ANDROID: "Android itself"}

CONTACTS = """
CREATE TABLE IF NOT EXISTS contacts(app TEXT, place TEXT, port INTEGER, protocol TEXT, address TEXT, host TEXT, first_seen REAL, last_seen REAL,
  times INTEGER, sent INTEGER, received INTEGER, PRIMARY KEY(app, place, port, protocol));
CREATE INDEX IF NOT EXISTS contacts_seen ON contacts(last_seen);
"""


class History(Store):
    """The same as on a computer, except that each place is kept by its name: a phone hears that from the apps, and behind one name
    are often dozens of addresses."""

    def __init__(self, path):
        super().__init__(path)
        self._db.executescript(CONTACTS)
        for table in ("contacts", "findings"):
            self._db.execute(f"CREATE INDEX IF NOT EXISTS {table}_app ON {table}(app, last_seen)")

    def add_places(self, rows) -> None:
        """(app, address, port, protocol, host, times, sent, received), added to what is already there."""
        now = time.time()
        self._many("INSERT INTO contacts VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(app,place,port,protocol) DO UPDATE SET address=excluded.address, "
                   "last_seen=excluded.last_seen, times=times+excluded.times, sent=sent+excluded.sent, received=received+excluded.received",
                   [(app, host or address, port, protocol, address, host or None, now, now, times, sent, received)
                    for app, address, port, protocol, host, times, sent, received in rows])
        self._limit("contacts", {row[0] for row in rows})

    def add_findings(self, app: str, host: str, findings: list[tuple[str, str, str, str]]) -> None:
        super().add_findings(app, host, findings)
        if findings:
            self._limit("findings", {app})

    def _limit(self, table: str, apps: set[str]) -> None:
        """Only the newest are kept."""
        self._many(f"DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE app=? ORDER BY last_seen DESC, rowid DESC LIMIT -1 OFFSET {KEEP_PLACES})", [(app,) for app in apps])

    def places(self, app: str | None = None) -> list[dict]:
        if app is None:
            return self._all("SELECT * FROM contacts ORDER BY last_seen DESC")
        return self._all("SELECT * FROM contacts WHERE app=? ORDER BY last_seen DESC", (app,))

    def forget(self, older_than_days: float = 0) -> None:
        limit = time.time() - older_than_days * 86400 if older_than_days else float("inf")
        self._many("DELETE FROM contacts WHERE last_seen < ?", [(limit,)])
        super().forget(older_than_days)


class PhoneScanner(scanner.Scanner):
    """The same search, in the words of a phone, and for the two numbers that apps use there to recognise it."""

    WORDS = {"user_agent": "Android and app version (user agent)", "tracking_id": "ID the app gave this phone"}
    # Android gives every app another one, so the one that AppInsights got doesn't help to find it
    ANDROID_ID = {"androidid", "androiddeviceid", "ssaid", "device", "deviceid", "uniqueid", "uniquedeviceid", "hardwareid", "udid", "did", "aid"}
    ADVERTISING_ID = {"advertisingid", "advertiserid", "deviceadvertisingid", "googleadvertisingid", "googleadid", "gpsadid", "adid", "gaid", "aaid", "oaid", "ifa", "rdid"}

    # Names of mobile networks that are ordinary words, too. Those only count where the field says what it is
    ORDINARY = {"android", "base", "beeline", "boost", "cricket", "fido", "free", "globe", "hot", "life", "metro", "mint", "mobile", "now", "one", "orange", "play", "plus", "red", "sky", "smart", "spark",
                "sun", "three", "true", "virgin", "visible", "wind", "yes"}
    NETWORK_FIELD = re.compile(r"carrier|operator|provider|network|sim|isp", re.I)

    def fields(self, url, headers, body, work=None):
        """A request with very many values would keep a phone busy for long, so the rest of them is searched in one go."""
        for number, field in enumerate(super().fields(url, headers, body, work)):
            if number == ONE_BY_ONE:
                yield scanner.Field("Address", "", unquote(url))
                yield scanner.Field("Header", "", "\n".join(value for _, value in headers))
                plain, _ = scanner.decode_body(body, ", ".join(value for name, value in headers if name.lower() == "content-encoding"))
                yield scanner.Field("Body", "", (plain or b"").decode("utf-8", "replace"))
                return
            yield field

    def scan_field(self, field):
        own, network = self._number(field), self._facts.get("operator")
        vague = network is not None and network.value.lower() in self.ORDINARY and not self.NETWORK_FIELD.search(field.name)
        if own:
            yield own
        for finding in super().scan_field(field):
            if own and finding.id in ("tracking_id", own.id) or vague and finding.id == "operator":
                continue
            if finding.id in self.WORDS:
                finding = scanner.Finding(**{**finding.as_dict(), "label": self.WORDS[finding.id]})
            yield finding

    def _number(self, field) -> scanner.Finding | None:
        key, value = re.sub(r"[^a-z]", "", field.name.rsplit(".", 1)[-1].lower()), field.value.strip()
        if key in self.ANDROID_ID and re.fullmatch(r"[0-9a-fA-F]{16}", value):
            return scanner.Finding("android_id", "Android ID", DEVICE, "as is", field.where, field.name, value)
        if key in self.ADVERTISING_ID and re.fullmatch(r"(?!0{8})[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", value):        # only zeros: the user turned it off
            return scanner.Finding("advertising_id", "Advertising ID", DEVICE, "as is", field.where, field.name, value)
        return None


scanner.WINDOWS_UA = re.compile(r"Android \d+")
scanner.MAX_BODY = 512 * 1024


def tidy(text: str, most: int = 80) -> str:
    """What an app says about itself, without line ends and marks that turn the text around, and not endless."""
    text = " ".join("".join(c if c.isprintable() else " " for c in text[:most * 10]).split())
    return text if len(text) <= most else text[:most - 1] + "…"


def how(kind: str, port: int) -> tuple[str, str]:
    """What a connection is called, and whether it's encrypted. kind is what was seen in it, or only tcp or udp."""
    label, protection = hosts.protocol(port)
    if kind == "quic":
        return "HTTPS (QUIC)", hosts.ENCRYPTED
    if kind == "tls":
        return label if protection == hosts.ENCRYPTED else f"Encrypted, port {port}", hosts.ENCRYPTED
    if kind == "http":
        return "HTTP" if label == "HTTP" else f"HTTP, port {port}", hosts.PLAIN
    return label, protection


class Monitor:
    def __init__(self, store: History, phone):
        self.store, self.phone = store, phone
        self.scanner = PhoneScanner([])
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._new = threading.Event()               # there are apps to look at
        self._apps: dict[str, dict] = {}            # package -> what Android says about it
        self._names: dict[str, str] = {}
        self._owners: dict[int, str] = {}           # number of an app -> its package
        self._looked: dict[str, dict] = {}          # package -> what is inside
        self._powers: dict[str, list[str]] = {}
        self._read_at = 0.0
        self._recent: OrderedDict[int, dict] = OrderedDict()
        self._heard: dict[str, dict[str, int]] = defaultdict(dict)     # address -> names that were looked up for it -> by whom
        self._saved: set[str] = set()
        self._readers: dict[int, Reader] = {}
        self.requests: deque[Exchange] = deque()
        self.results: dict[int, dict] = {}
        self._kept = 0
        self._last = 0
        self.version = 0                            # goes up with every change that the pages show
        self.ready = threading.Event()

    def start(self) -> None:
        threading.Thread(target=self._run, name="apps", daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        self._new.set()

    # ------------------------------------------------------------ the apps on the phone

    def _run(self) -> None:
        try:
            self.store.forget(self.store.setting("keep_days", 30))
            self.read_apps()
        except Exception:
            log.exception("reading the list of apps failed")
        self.ready.set()
        while not self._stop.is_set():
            waiting = self._unlooked()
            if not waiting:
                self._new.wait()
                self._new.clear()
                continue
            self._look(waiting[0])

    def read_apps(self) -> None:
        """Reads the list again. Quick, except for the names, and those are remembered."""
        with self._lock:
            if time.monotonic() - self._read_at < 3 and self._apps:
                return
            self._read_at = time.monotonic()
        apps = {app["package"]: app for app in json.loads(self.phone.apps(json.dumps(permissions.KNOWN)))}
        for app in apps.values():
            app["version"] = tidy(app["version"], 40)
        powers = json.loads(self.phone.powers())
        language = json.loads(self.phone.about())["language"]
        known = self.store.setting("names", {})
        names = known.get("names", {}) if known.get("language") == language else {}
        fresh = {package: [app["changed"], tidy(self.phone.label(package)) or package] for package, app in apps.items() if names.get(package, [0])[0] != app["changed"]}
        if fresh or names.keys() - apps.keys():
            names = {package: entry for package, entry in {**names, **fresh}.items() if package in apps}
            self.store.set_setting("names", {"language": language, "names": names})
        shared = defaultdict(list)
        for app in apps.values():
            shared[app["uid"] % 100_000].append(app)
        with self._lock:
            changed = apps != self._apps or powers != self._powers
            self._apps, self._powers = apps, powers
            self._names = {package: entry[1] for package, entry in names.items()} | NAMES
            # Some apps share one number. The one that asks for most does the connecting
            self._owners = {owner: ANDROID if owner < 10_000 else max(group, key=lambda app: (app["asked"], app["package"]))["package"] for owner, group in shared.items()}
            self._looked = {package: look for package, look in self._looked.items() if package in apps and look["stamp"] == self._stamp(apps[package])}
            for package, app in apps.items():
                if package not in self._looked and (look := self.store.signature(package, self._stamp(app))) is not None:
                    self._looked[package] = {**look, "stamp": self._stamp(app)}
            self.version += changed
        self._new.set()

    @staticmethod
    def _stamp(app: dict) -> str:
        return f"{app['code']} {app['changed']} {LIST}"

    def _unlooked(self) -> list[str]:
        """The user's own apps first, then the ones they can open."""
        with self._lock:
            return sorted(self._apps.keys() - self._looked.keys(), key=lambda package: (self._apps[package]["system"], not self._apps[package]["starts"], package))

    def _look(self, package: str) -> None:
        stamp = self._stamp(self._apps[package])
        try:
            found = json.loads(self.phone.look(package, json.dumps([start for start, _ in trackers.STARTS])))
            found["trackers"] = sorted({trackers.STARTS[place][1] for place in found.pop("parts")})
            self.store.save_signature(package, stamp, found)
        except Exception as problem:            # it may just have been removed
            log.warning("could not look at an app: %r", problem)
            found = {"failed": True}
        with self._lock:
            self._looked[package] = {**found, "stamp": stamp}
            self.version += 1

    def _app_of(self, owner: int) -> str:
        """The package behind a number. Parts of Android itself have numbers below 10000, and every user of the phone has 100000 numbers."""
        number = owner % 100_000 if owner >= 0 else owner
        if 0 <= number < 10_000:
            return ANDROID
        if number >= 10_000 and number not in self._owners:
            self.read_apps()                            # it was installed just now
            self._owners.setdefault(number, "unknown")      # asking once is enough
        return self._owners.get(number, "unknown")

    def name(self, key: str, saved: dict | None = None) -> str:
        return self._names.get(key) or (saved or {}).get("name") or ("Unknown app" if key == "unknown" else key)

    # ------------------------------------------------------------ what the watching reports

    def on_seen(self, message: dict) -> None:
        if not self.ready.wait(30):
            log.warning("the list of apps isn't there yet")
        for owner, name, addresses in message["names"]:
            for address in addresses:
                heard = self._heard[hosts_address(address)]
                if len(heard) >= KEEP_NAMES and name not in heard:      # an app with many pushes out only its own
                    del heard[next((known for known, by in heard.items() if by == owner), next(iter(heard)))]
                heard[name] = owner if heard.get(name, owner) == owner else -1
        rows, fresh = [], {}
        with self._lock:
            for number, owner, protocol, kind, address, port, host, sent, received, is_open, since in message["seen"]:
                address = hosts_address(address)
                if port == LOOKUPS or hosts.scope(address) == "self":
                    continue
                known = self._recent.get(number)
                if known is None:
                    known = {"number": number, "owner": owner, "app": self._app_of(owner), "address": address, "port": port, "since": since,
                             "sent": 0, "received": 0, "counted": False, "host": None, "protocol": protocol}
                    self._recent[number] = known
                if not host:        # a name that this very app looked up is the one it wanted
                    own = [name for name, by in self._heard.get(address, {}).items() if by == owner]
                    host = own[0] if len(own) == 1 else None
                known.update(host=host or known["host"], protocol=kind or known["protocol"], open=is_open)
                if not (kind or sent or received or not is_open):
                    continue        # nothing was said yet
                rows.append((known["app"], address, port, known["protocol"], known["host"], 0 if known["counted"] else 1, sent - known["sent"], received - known["received"]))
                known.update(counted=True, sent=sent, received=received)
                if known["app"] not in self._saved:
                    fresh[known["app"]] = (known["app"], self.name(known["app"]), "", "")
            closed = [number for number, known in self._recent.items() if not known["open"]]
            for number in closed[:max(0, len(closed) - RECENT)]:
                del self._recent[number]
            self._saved |= fresh.keys()
            self.version += bool(rows)
        self.store.add_places(rows)
        self.store.save_apps(list(fresh.values()))
        if len(self._heard) > KEEP_ADDRESSES:
            self._heard.clear()

    def on_plain(self, number: int, data: bytes, cut: bool) -> None:
        known = self._recent.get(number)
        if known is None:
            return
        reader = self._readers.get(number)
        if reader is None:
            reader = self._readers[number] = Reader(known["address"], known["port"])
        done = reader.feed(data)
        for exchange in done + (reader.end() if cut else []):
            self._record(known, exchange)

    def settle(self) -> None:
        """Everything that was seen so far has been told."""
        for number in [number for number in self._readers if not self._recent.get(number, {}).get("open")]:
            for exchange in self._readers.pop(number).end():
                if number in self._recent:
                    self._record(self._recent[number], exchange)

    def _record(self, known: dict, exchange: Exchange) -> None:
        findings, url = [], exchange.url
        try:
            findings = self.scanner.scan_request(exchange.method, exchange.url, exchange.headers, exchange.body)
            url = self.scanner.shown_address(exchange.url)
        except Exception:
            log.exception("a request could not be searched")
            url, exchange.problem = f"http://{exchange.host}/", UNSEARCHED
        findings = list({(f.id, f.form): f for f in findings}.values())     # one of each kind says enough here
        with self._lock:
            self._last += 1
            exchange.id = self._last
            self.requests.append(exchange)
            self.results[exchange.id] = {"app": known["app"], "findings": findings, "url": url}
            self._kept += weight(exchange)
            while len(self.requests) > KEEP_REQUESTS or self._kept > KEEP_BYTES and len(self.requests) > 1:
                old = self.requests.popleft()
                self._kept -= weight(old)
                self.results.pop(old.id, None)
            self.version += 1
        self.store.add_findings(known["app"], exchange.host, [(f.id, f.label, f.group, f.form) for f in findings])

    def clear_requests(self) -> None:
        with self._lock:
            self.requests.clear()
            self.results.clear()
            self._kept = 0
            self.version += 1

    def forget(self) -> None:
        self.store.forget()
        self.clear_requests()
        with self._lock:
            self._recent = OrderedDict((number, known) for number, known in self._recent.items() if known["open"])
            self._saved.clear()
            self._heard.clear()
            self.version += 1
            looked = dict(self._looked)
        for package, look in looked.items():        # what is inside the apps isn't history, and takes long to find out
            if not look.get("failed"):
                self.store.save_signature(package, look["stamp"], {name: value for name, value in look.items() if name != "stamp"})

    # ------------------------------------------------------------ the picture

    def _place(self, app: str, row: dict) -> dict:
        host = row.get("host")
        heard = {} if host else self._heard.get(row["address"], {})
        guess = next(iter(heard)) if len(heard) == 1 else None      # many share an address, so this is only likely
        label, protection = how(row["protocol"], row["port"])
        service = hosts.collector(host or guess)
        certificates = hosts.is_certificate_check(host or guess, row["port"])
        scope = hosts.scope(row["address"])
        return {**row, "host": host, "guess": guess, "label": label, "protection": protection, "scope": scope,
                "owner": service[0] if service else hosts.network_owner(row["address"]), "purpose": service[1] if service else "", "certificates": certificates,
                "exposed": protection == hosts.PLAIN and scope == "internet" and not certificates and row["port"] not in SAYS_NOTHING}

    def _rate(self, package: str, places: list[dict]) -> dict | None:
        app, look = self._apps.get(package), self._looked.get(package) or {}
        if app is None:
            return None
        return security.evaluate(security.Subject(
            target=app["target"], plain=app["plain"], open=app["open"], system=app["system"], source=app["from"], signer=look.get("signer"), data=look.get("data"), bits=look.get("bits") or None,
            exposed_hosts=sorted({p["host"] or p["guess"] or p["address"] for p in places if p["exposed"]})))

    def _has(self, package: str) -> list[str]:
        return [power for power, packages in self._powers.items() if package in packages]

    def apps(self) -> list[dict]:
        """One row per app: on the phone, or seen before."""
        places, findings = defaultdict(list), defaultdict(list)
        for row in self.store.places():
            places[row["app"]].append(self._place(row["app"], row))
        for row in self.store.findings():
            findings[row["app"]].append(row)
        saved = {row["key"]: row for row in self.store.apps()}
        with self._lock:
            online = defaultdict(int)
            for known in self._recent.values():
                online[known["app"]] += known["open"]
            return sorted((self._row(key, saved.get(key), places[key], findings[key], online[key]) for key in self._apps.keys() | places.keys()),
                          key=lambda row: (-row["open"], -row["last"], row["system"], row["name"].lower()))

    def _row(self, key: str, saved: dict | None, places: list[dict], findings: list[dict], online: int) -> dict:
        app, look, rating = self._apps.get(key), self._looked.get(key), self._rate(key, places)
        outside = [p for p in places if p["scope"] != "self"]
        may = permissions.of(app)[0] if app else []
        seen = dict.fromkeys(text for p in outside for text in (p["host"] or p["guess"], p["owner"], p["address"]) if text)
        return {
            "key": key, "name": self.name(key, saved), "installed": app is not None, "system": app["system"] if app else key == ANDROID, "starts": bool(app and app["starts"]), "enabled": bool(app and app["enabled"]),
            "from": security.origin(app["from"]) if app else "", "version": app["version"] if app else "", "open": online, "places": len({p["host"] or p["address"] for p in outside}),
            "top": list(dict.fromkeys(p["host"] or p["guess"] or p["owner"] or p["address"] for p in outside))[:2], "seen": " ".join(seen), "last": max((p["last_seen"] for p in outside), default=0),
            "exposed": sum(p["exposed"] for p in places), "collectors": sorted({p["owner"] for p in places if p["purpose"]}),
            "trackers": [trackers.TRACKERS[number].name for number in look.get("trackers", [])] if look else None,
            "found": list({f["label"]: {"label": f["label"], "group": f["grp"]} for f in findings if f["grp"] != SYSTEM}.values()),
            "strong": [line["label"] for line in may if line["strong"] and not line["unsure"]], "powers": [permissions.POWERS[power][0] for power in self._has(key)],
            "score": rating["score"] if rating else None, "rating": rating["rating"] if rating else None,
        }

    def app(self, key: str) -> dict | None:
        places = [self._place(key, row) for row in self.store.places(key)]
        saved = next((row for row in self.store.apps() if row["key"] == key), None)
        with self._lock:
            app, look = self._apps.get(key), self._looked.get(key)
            if app is None and saved is None and not places:
                return None
            open_now = {(known["host"] or known["address"], known["port"]) for known in self._recent.values() if known["app"] == key and known["open"]}
            may, wants = permissions.of(app) if app else ([], [])
            parts = [trackers.TRACKERS[number] for number in (look or {}).get("trackers", [])]
            shared = sorted(self.name(other["package"]) for other in self._apps.values() if app and app["uid"] >= 10_000 and other["uid"] == app["uid"] and other is not app)
            for place in places:
                place["open"] = (place["host"] or place["address"], place["port"]) in open_now
            return {
                "key": key, "name": self.name(key, saved), "installed": app is not None, "app": app, "rating": self._rate(key, places), "looked": look is not None, "readable": bool(look and look.get("read")),
                "from": security.origin(app["from"]) if app else "", "made_for": security.version(app["target"]) if app else "", "signer": (look or {}).get("signer"), "size": (look or {}).get("size", 0),
                "may": may, "wants": wants, "powers": [{"label": label, "text": text} for label, text in (permissions.POWERS[power] for power in self._has(key))],
                "trackers": [{"name": t.name, "company": t.company, "purpose": t.purpose, "text": trackers.TEXTS[t.purpose]} for t in parts], "shared": shared,
                "places": places, "findings": self.store.findings(key), "read": any(result["app"] == key for result in self.results.values()),
            }

    def connections(self) -> list[dict]:
        with self._lock:
            return [{**self._place(known["app"], known), "name": self.name(known["app"])} for known in reversed(self._recent.values()) if known["counted"] or known["open"]]

    def phone_page(self, facts) -> dict:
        """What could identify the user, which apps can get at it, and which were seen sending it."""
        sent: dict[str, dict] = {}
        saved = {row["key"]: row for row in self.store.apps()}
        for row in self.store.findings():
            entry = sent.setdefault(row["fact"], {"label": row["label"], "group": row["grp"], "apps": {}, "hosts": set()})
            entry["apps"][row["app"]] = self.name(row["app"], saved.get(row["app"]))
            entry["hosts"].add(row["host"])
        known = [{"id": f.id, "label": f.label, "value": f.value, "group": f.group, "why": f.why} for f in facts]
        known += [{"id": id_, "label": entry["label"], "value": "", "group": entry["group"], "why": ""} for id_, entry in sent.items() if all(f.id != id_ for f in facts)]
        for fact in known:
            entry = sent.get(fact["id"], {"apps": {}, "hosts": set()})
            fact["apps"] = [{"key": key, "name": name} for key, name in entry["apps"].items()]
            fact["hosts"] = sorted(entry["hosts"])
        with self._lock:
            who = defaultdict(list)
            for package, app in self._apps.items():
                for line in permissions.of(app)[0]:
                    if not line["unsure"]:
                        who[line["id"]].append({"key": package, "name": self.name(package), "system": app["system"]})
            rights = [{"id": right.id, "label": right.label, "text": right.text, "strong": right.strong, "apps": sorted(who[right.id], key=lambda a: (a["system"], a["name"].lower()))}
                      for right in permissions.RIGHTS if who[right.id]]
            powers = [{"id": power, "label": label, "text": text, "apps": sorted(({"key": p, "name": self.name(p), "system": self._apps[p]["system"]} for p in self._powers.get(power, []) if p in self._apps), key=lambda a: a["name"].lower())}
                      for power, (label, text) in permissions.POWERS.items()]
        return {"facts": known, "rights": rights, "powers": [power for power in powers if power["apps"]]}

    def package(self, key: object) -> str:
        """Pages name apps, and only apps that are on the phone are passed on to Android."""
        return str(key) if str(key) in self._apps else ""

    def counts(self) -> dict:
        with self._lock:
            live = [known for known in self._recent.values() if known["open"]]
            return {"apps": len(self._apps), "unlooked": len(self._apps.keys() - self._looked.keys()), "online": len({known["app"] for known in live}), "connections": len(live), "requests": len(self.requests)}


def hosts_address(address: str) -> str:
    """One way of writing for each address."""
    try:
        ip = hosts.ipaddress.ip_address(address)
    except ValueError:
        return address
    return str(getattr(ip, "ipv4_mapped", None) or ip)
