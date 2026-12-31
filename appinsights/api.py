"""What the window may ask for. Every public method of Api can be called from its page, so each one checks its input."""
from __future__ import annotations

import csv
import hashlib
import logging
import os
import subprocess
import tempfile
import threading
import time
import webbrowser
from logging.handlers import RotatingFileHandler
from pathlib import Path

from appinsights import __version__, identity, scanner, winapi
from appinsights.inspect import launch
from appinsights.inspect.ca import Authority, TrustStore
from appinsights.inspect.proxy import Exchange, Proxy, header, split_host
from appinsights.measure import Measuring
from appinsights.monitor import Monitor
from appinsights.store import Store

log = logging.getLogger("appinsights.api")

SHOWN_VALUE = 2000      # characters of one field
SHOWN_FIELDS = 600
UNSEARCHED = "AppInsights could not search this request, so it may hold details that aren't marked."
PACKED = "Has a password or sign-in inside, so it isn't shown whole. Its parts are listed separately."


class Core:
    """The parts of AppInsights, and how they feed each other."""

    def __init__(self, store: Store, folder: Path):
        self.store, self.folder = store, folder
        self.monitor = Monitor(store)
        self.measuring = Measuring(self.monitor.on_measured)
        self.trust = TrustStore()
        self.authority: Authority | None = None
        self.proxy: Proxy | None = None
        self.files: tuple[Path, Path] | None = None
        self.facts: list[identity.Fact] = []
        self.scanner = scanner.Scanner([])
        self.results: dict[int, dict] = {}
        self._browsers: Path | None = None      # what browsers started from here save
        self._lock = threading.Lock()
        self._facts_ready = threading.Event()

    def start(self) -> None:
        self.monitor.start()
        left_behind = list((self.folder / "browsers").glob("*"))
        threading.Thread(target=lambda: [launch.delete(old) for old in left_behind], daemon=True).start()

    def learn(self, time_zone: str | None) -> None:
        self.facts = identity.collect(time_zone)
        self.scanner = scanner.Scanner(self.facts)
        self._facts_ready.set()

    def inspector(self) -> Proxy:
        with self._lock:
            if self.proxy is None:
                self.authority = Authority()
                self.files = self.authority.write_files(self.folder / "certificates")
                self.proxy = Proxy(self.authority, self.monitor.owner_of_port, self._on_exchange)
                self.proxy.start()
            return self.proxy

    def inspect(self, program: str) -> None:
        proxy = self.inspector()
        self._facts_ready.wait(20)
        proxy.forget_refusals()        # another app may accept what the last one didn't
        if self._browsers is None:
            (self.folder / "browsers").mkdir(parents=True, exist_ok=True)
            self._browsers = Path(tempfile.mkdtemp(dir=self.folder / "browsers"))
        profile = self._browsers / Path(program).stem
        started = launch.start(program, [], proxy.port, self.authority.site_key_hash, *self.files, profile)
        self.monitor.inspect_process(started.pid, proxy.own_ports)

    def _on_exchange(self, exchange: Exchange) -> None:
        app = self.monitor.app_of(exchange.pid)
        findings, url = [], exchange.url
        try:
            if exchange.method:
                findings = self.scanner.scan_request(exchange.method, exchange.url, exchange.headers, exchange.body)
            url = self.scanner.shown_address(exchange.url)
        except Exception:           # the app's connection goes on, and the user is told
            log.exception("a request could not be searched")
            url, exchange.problem = f"https://{exchange.host}/", exchange.problem or UNSEARCHED
        self.results[exchange.id] = {"app": app, "findings": findings, "url": url}
        if len(self.results) > 6000:
            for number in sorted(self.results)[:3000]:
                del self.results[number]
        if exchange.address:
            self.store.add_places([(app, exchange.address, exchange.port, "tcp", exchange.host, 1, exchange.sent, exchange.received)])
            self.monitor.name_for_app({(app, exchange.address): exchange.host})
        if exchange.method:
            self.monitor.note_read(app)
        self.store.add_findings(app, exchange.host, [(f.id, f.label, f.group, f.form) for f in findings])

    def stop(self) -> None:
        self.measuring.stop()
        self.monitor.stop()
        if self.proxy is not None:
            self.proxy.stop()
        if self._browsers is not None and not launch.close_browsers(self._browsers):
            log.info("a browser is still open, so its data is deleted at the next start")


class Api:
    def __init__(self, core: Core):
        self._core = core
        self._window = None

    # ------------------------------------------------------------ overview

    def hello(self, time_zone: object = None) -> dict:
        zone = time_zone if isinstance(time_zone, str) and len(time_zone) < 64 else None
        threading.Thread(target=self._core.learn, args=(zone,), daemon=True).start()
        return {"version": __version__}

    def status(self) -> dict:
        core = self._core
        return {"ready": core.monitor.ready.is_set(), **core.monitor.counts(), "measuring": core.measuring.state,
                "measuring_problem": core.measuring.problem, "measuring_lost": core.measuring.lost, "look_up_names": core.monitor.look_up_names,
                "elevated": bool(winapi.is_elevated())}

    def apps(self) -> list[dict]:
        self._core.monitor.ready.wait(20)
        return self._core.monitor.apps()

    def app(self, key: str) -> dict | None:
        return self._core.monitor.app(str(key))

    def connections(self) -> list[dict]:
        return self._core.monitor.connections()

    def icons(self, keys: list) -> dict[str, str]:
        """Asked for once per app, so the pictures aren't sent again with every update."""
        return self._core.monitor.icons([str(key) for key in keys[:500]]) if isinstance(keys, list) else {}

    # ------------------------------------------------------------ one app

    def file_hash(self, key: str) -> str | None:
        path = self._path(key)
        if not path:
            return None
        try:
            with open(path, "rb") as file:
                return hashlib.file_digest(file, "sha256").hexdigest()
        except OSError:
            return None

    def show_file(self, key: str) -> bool:
        path = self._path(key)
        if path:
            explorer = os.path.join(winapi.windows_folder(), "explorer.exe")
            subprocess.Popen(f'"{explorer}" /select,"{path}"')     # a file name can't contain a quote
        return bool(path)

    def look_up_file(self, key: str) -> bool:
        """Opens VirusTotal in the browser. Only the file's fingerprint is sent, and only when asked."""
        digest = self.file_hash(key)
        return bool(digest) and webbrowser.open(f"https://www.virustotal.com/gui/file/{digest}")

    def _path(self, key: object) -> str | None:
        """Pages name apps, not files: only files AppInsights already knows about can be opened."""
        app = self._core.monitor.app(str(key))
        return app["path"] if app and app["path"] and os.path.isfile(app["path"]) else None

    # ------------------------------------------------------------ this computer

    def computer(self) -> dict:
        ready = self._core._facts_ready.wait(20)
        sent: dict[str, dict] = {}
        names = {row["key"]: row["name"] for row in self._core.store.apps()}
        for row in self._core.store.findings():
            entry = sent.setdefault(row["fact"], {"label": row["label"], "group": row["grp"], "apps": {}, "hosts": set()})
            entry["apps"][row["app"]] = names.get(row["app"]) or "Unknown program"
            entry["hosts"].add(row["host"])
        known = {fact.id for fact in self._core.facts}
        extra = [{"id": id_, "label": e["label"], "value": "", "group": e["group"], "why": ""} for id_, e in sent.items()
                 if id_ not in known]
        facts = [{"id": f.id, "label": f.label, "value": f.value, "group": f.group, "why": f.why} for f in self._core.facts]
        for fact in facts + extra:
            entry = sent.get(fact["id"], {"apps": {}, "hosts": set()})
            fact["apps"] = [{"key": key, "name": name} for key, name in entry["apps"].items()]
            fact["hosts"] = sorted(entry["hosts"])
        return {"ready": ready, "facts": facts + extra}

    # ------------------------------------------------------------ inspecting

    def choose_program(self) -> str | None:
        import webview

        chosen = self._window.create_file_dialog(
            webview.FileDialog.OPEN, directory=os.environ.get("ProgramFiles", ""), file_types=("Programs (*.exe)",))
        return chosen[0] if chosen else None

    def inspect_plan(self, target: str) -> dict:
        try:
            path = self._program(target)
            plan = launch.plan(path)
        except launch.CannotInspect as exc:
            return {"problem": str(exc)}
        return {"path": path, "name": winapi.version_details(path).get("FileDescription") or Path(path).stem,
                "kind": plan.kind, "note": plan.note,
                "running": any(row["path"].lower() == path.lower() and row["running"] for row in self._core.monitor.apps())}

    def inspect(self, target: str) -> dict:
        try:
            self._core.inspect(self._program(target))
        except launch.CannotInspect as exc:
            return {"problem": str(exc)}
        return {"problem": ""}

    def _program(self, target: object) -> str:
        """An app's key, or the path of a program the user chose."""
        text = str(target)
        path = os.path.normpath(self._path(text) or text)       # //server/x is another way to write \\server\x
        if not os.path.isabs(path) or path.startswith("\\\\"):
            raise launch.CannotInspect("Choose a program on this computer.")
        return path

    def inspector(self, after: int = 0) -> dict:
        proxy = self._core.proxy
        after = after if isinstance(after, int) else 0
        exchanges = [e for e in list(proxy.exchanges) if e.id > after] if proxy else []
        try:
            trusted = bool(self._core.authority) and self._core.authority.der in self._core.trust.list()
        except OSError:
            trusted = False
        names = {row["key"]: row["name"] for row in self._core.store.apps()}
        return {**self._core.monitor.inspected(), "trusted": trusted,
                "requests": [self._line(e, names) for e in exchanges[-1000:]]}

    def _line(self, e: Exchange, names: dict[str, str]) -> dict:
        result = self._core.results.get(e.id) or {"app": "", "findings": [], "url": f"https://{e.host}/"}
        return {"id": e.id, "time": e.time, "app": result["app"], "name": names.get(result["app"], "Unknown program"),
                "method": e.method, "url": result["url"][:600],
                "host": e.host, "status": e.status, "sent": e.sent, "encrypted": e.encrypted, "problem": e.problem,
                "found": [{"label": f.label, "group": f.group, "form": f.form} for f in result["findings"]]}

    def request(self, number: int) -> dict | None:
        proxy = self._core.proxy
        exchange = next((e for e in list(proxy.exchanges) if e.id == number), None) if proxy else None
        if exchange is None:
            return None
        find, work = self._core.scanner, scanner.Work()
        encoding = next((v for k, v in exchange.headers if k.lower() == "content-encoding"), "")
        plain, note = scanner.decode_body(exchange.body, encoding) if exchange.body else (b"", "")
        path = scanner.split_address(find.shown_address(exchange.url)).path
        fields = [{"where": "Address", "name": "path", "value": path[:SHOWN_VALUE], "cut": len(path) > SHOWN_VALUE, "found": []}] if path.strip("/") else []
        seen = set()
        for field in find.fields(exchange.url, exchange.headers, exchange.body, work):
            if (field.where, field.name, field.value) in seen or field.name == "host":
                continue
            seen.add((field.where, field.name, field.value))
            if len(fields) == SHOWN_FIELDS:
                note = note or f"Only the first {SHOWN_FIELDS} values are shown."
                break
            findings = list(find.scan_field(field))
            if field.where == "Address" and field.name == "path" and not findings:
                continue        # already there as part of the whole path
            secret = next((f for f in findings if f.group == scanner.SECRET), None)
            value = secret.sample if secret else PACKED if find.is_secret(field) else scanner.conceal(field.value)
            readable = sum(c.isprintable() or c in "\r\n\t" for c in value[:SHOWN_VALUE])
            if value and readable < 0.85 * min(len(value), SHOWN_VALUE):
                value = f"Data in a format AppInsights can't read ({len(field.value):,} characters)"
            fields.append({"where": field.where, "name": field.name, "value": value[:SHOWN_VALUE],
                           "cut": len(value) > SHOWN_VALUE,
                           "found": [{"label": f.label, "group": f.group, "form": f.form} for f in findings]})
        if work.short:
            note = note or "Too much was packed inside this request to search all of it."
        asked = _other_host(exchange)
        if asked:
            note = note or f"It connected to {exchange.host}, but asked for {asked} there. Some apps do that to hide where they go."
        if exchange.cut:
            note = note or "This request was too long to keep whole."
        service = self._core.monitor._place("", {"address": exchange.address, "port": exchange.port, "host": exchange.host})
        names = {row["key"]: row["name"] for row in self._core.store.apps()}
        return {**self._line(exchange, names), "tls": exchange.tls, "address": exchange.address, "received": exchange.received,
                "owner": service["owner"], "purpose": service["purpose"], "fields": fields, "note": note, "size": len(plain or b"")}

    def clear_requests(self) -> None:
        if self._core.proxy:
            self._core.proxy.clear()
            self._core.results.clear()

    def set_trust(self, on: bool) -> bool:
        """Windows shows its own question for each change. Returns how it ended up."""
        core = self._core
        core.inspector()
        with winapi.questions_in_front():
            if on:
                core.trust.add(core.authority.der)
                core.proxy.forget_refusals()       # they may accept it now
            else:
                core.trust.remove_all()
        return core.authority.der in core.trust.list()

    # ------------------------------------------------------------ measuring and settings

    def set_measuring(self, on: bool) -> dict:
        if on:
            self._core.measuring.start()
        else:
            self._core.measuring.stop()
        return self.status()

    def settings(self) -> dict:
        core = self._core
        return {"look_up_names": core.monitor.look_up_names, "keep_days": core.store.setting("keep_days", 30),
                "folder": str(core.folder), "version": __version__, "certificates_left": len(core.trust.list())}

    def set_look_up_names(self, on: bool) -> None:
        self._core.monitor.set_look_up_names(bool(on))

    def set_keep_days(self, days: int) -> None:
        if days in (7, 30, 90, 365):
            self._core.store.set_setting("keep_days", days)
            self._core.store.forget(days)

    def clear_history(self) -> None:
        self._core.store.forget()
        self._core.monitor.forget()
        _empty_log()

    def export(self) -> str | None:
        """Everything in the history, as a spreadsheet file. Returns where it was saved."""
        import webview

        # Without a folder, Windows opens the last one used: often a program's own, where nothing may be saved
        chosen = self._window.create_file_dialog(webview.FileDialog.SAVE, directory=winapi.documents_folder(),
                                                 file_types=("Spreadsheet (*.csv)",),
                                                 save_filename=f"appinsights-{time.strftime('%Y-%m-%d')}.csv")
        if not chosen:
            return None
        path = chosen if isinstance(chosen, str) else chosen[0]
        write_history(self._core, path)
        return path


def _other_host(exchange: Exchange) -> str:
    """The site the request itself names, if that isn't the one it was sent to."""
    try:
        asked = split_host(header(exchange.headers, "host"), 0)[0].lower()
    except ValueError:
        return ""
    return "" if asked.rstrip(".") == exchange.host.lower().rstrip(".") else asked


def _empty_log() -> None:
    """The log names places too."""
    for handler in logging.getLogger().handlers:
        if isinstance(handler, RotatingFileHandler) and handler.stream:
            with handler.lock:
                handler.stream.seek(0)
                handler.stream.truncate()
                Path(handler.baseFilename + ".1").unlink(missing_ok=True)


def write_history(core: Core, path: str) -> None:
    names = {row["key"]: row["name"] for row in core.store.apps()}
    found: dict[tuple[str, str], set[str]] = {}
    for row in core.store.findings():
        found.setdefault((row["app"], row["host"]), set()).add(f"{row['label']} ({row['form']})")
    when = lambda moment: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(moment))
    with open(path, "w", newline="", encoding="utf-8-sig") as file:
        out = csv.writer(file)
        out.writerow(["App", "Program", "Host", "Address", "Port", "Protocol", "Protection", "Network or company", "Purpose",
                      "First seen", "Last seen", "Connections", "Bytes sent", "Bytes received", "Details found"])
        for row in core.store.places():
            place = core.monitor._place(row["app"], row)
            out.writerow([_cell(value) for value in (
                names.get(row["app"], ""), row["app"], place["host"] or "", row["address"], row["port"], row["protocol"],
                place["protection"], place["owner"] or "", place["purpose"], when(row["first_seen"]), when(row["last_seen"]),
                row["times"], row["sent"], row["received"], "; ".join(sorted(found.get((row["app"], place["host"] or ""), []))))])


def _cell(value: object) -> object:
    """Names come from other programs; a spreadsheet must not run one that starts like a formula."""
    return "'" + value if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r") else value
