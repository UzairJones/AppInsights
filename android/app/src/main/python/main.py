"""Between the app and the engine: starts it, hands it what was seen, and answers what the pages ask."""
from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path

from appinsights import __version__, identity
from appinsights.export import write_history
from appinsights.message import contents
from appinsights.monitor import History, Monitor, PhoneScanner

log = logging.getLogger("appinsights.phone")


class Engine:
    """What the spreadsheet needs to know: the history, and who is who."""

    def __init__(self, store: History, phone):
        self.store, self.phone = store, phone
        self.monitor = Monitor(store, phone)
        self.facts: list[identity.Fact] = []

    def learn(self) -> None:
        """Reads what identifies this phone again, because its network may have changed."""
        facts = identity.collect(json.loads(self.phone.facts()), json.loads(self.phone.about())["level"])
        if facts != self.facts:
            self.facts = facts
            self.monitor.scanner = PhoneScanner(facts)


class Pages:
    """Every method here can be called from the pages, so each one checks its input."""

    def __init__(self, engine: Engine, phone, folder: Path):
        self._engine, self._phone, self._folder = engine, phone, folder

    def start(self) -> dict:
        about = json.loads(self._phone.about())
        return {**about, "engine": __version__, "huawei": about["maker"].lower() in ("huawei", "honor")}

    def refresh(self) -> None:
        """Someone is looking again: apps may have come, gone or changed."""
        self._engine.learn()
        self._engine.monitor.read_apps()

    def status(self) -> dict:
        monitor = self._engine.monitor
        return {"ready": monitor.ready.is_set(), "version": monitor.version, **monitor.counts(), **json.loads(self._phone.watched())}

    def watch(self, on: bool) -> None:
        self._phone.watch(bool(on))

    # ------------------------------------------------------------ apps

    def apps(self) -> list[dict]:
        self._engine.monitor.ready.wait(30)
        return self._engine.monitor.apps()

    def app(self, key: str) -> dict | None:
        return self._engine.monitor.app(str(key))

    def icons(self, keys: list) -> dict[str, str]:
        """Asked for once per app, and only for those on the screen."""
        packages = [self._engine.monitor.package(key) for key in keys[:60]] if isinstance(keys, list) else []
        return {package: self._phone.icon(package) for package in packages if package}

    def open_settings(self, key: str) -> bool:
        package = self._engine.monitor.package(key)
        return bool(package) and self._phone.openSettings(package)

    def look_up_app(self, key: str) -> bool:
        """Opens VirusTotal in the browser. Only the fingerprint of the file is sent, and only when asked."""
        package = self._engine.monitor.package(key)
        print_ = self._phone.fingerprint(package) if package else ""
        return bool(print_) and self._phone.openLink(f"https://www.virustotal.com/gui/file/{print_}")

    # ------------------------------------------------------------ connections and requests

    def connections(self) -> list[dict]:
        return self._engine.monitor.connections()

    def requests(self) -> list[dict]:
        monitor = self._engine.monitor
        return [self._line(exchange) for exchange in reversed(list(monitor.requests))]

    def _line(self, e) -> dict:
        monitor = self._engine.monitor
        result = monitor.results.get(e.id) or {"app": "", "findings": [], "url": f"http://{e.host}/"}
        return {"id": e.id, "time": e.time, "app": result["app"], "name": monitor.name(result["app"]), "method": e.method, "url": result["url"][:600], "host": e.host, "sent": e.sent, "problem": e.problem,
                "found": [{"label": f.label, "group": f.group, "form": f.form} for f in result["findings"]]}

    def request(self, number: int) -> dict | None:
        monitor = self._engine.monitor
        exchange = next((e for e in list(monitor.requests) if e.id == number), None)
        if exchange is None:
            return None
        fields, note, size = contents(exchange, monitor.scanner)
        place = monitor._place("", {"address": exchange.address, "port": exchange.port, "host": exchange.host, "protocol": "http"})
        return {**self._line(exchange), "address": exchange.address, "owner": place["owner"], "purpose": place["purpose"], "fields": fields, "note": note, "size": size}

    def clear_requests(self) -> None:
        self._engine.monitor.clear_requests()

    # ------------------------------------------------------------ this phone, settings

    def phone(self) -> dict:
        self._engine.monitor.ready.wait(30)
        return self._engine.monitor.phone_page(self._engine.facts)

    def settings(self) -> dict:
        return {"keep_days": self._engine.store.setting("keep_days", 30)}

    def set_keep_days(self, days: int) -> None:
        if days in (7, 30, 90, 365):
            self._engine.store.set_setting("keep_days", days)
            self._engine.store.forget(days)

    def clear_history(self) -> None:
        self._engine.monitor.forget()

    def export(self) -> bool:
        """Everything in the history as a spreadsheet file, in a place the user chooses."""
        file = self._folder / "export.csv"
        write_history(self._engine, str(file))
        return self._phone.save(str(file), f"appinsights-{time.strftime('%Y-%m-%d')}.csv", "text/csv")

    def source(self) -> bool:
        return self._phone.openLink("https://github.com/UzairJones/AppInsights")

    def notice(self) -> str:
        """Whose work is in this app, and under which licences."""
        return Path(__file__).with_name("notice.txt").read_text(encoding="utf-8")


engine: Engine | None = None
pages: Pages | None = None


def start(phone, folder: str) -> None:
    """Called once, before anything else."""
    global engine, pages
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    home = Path(folder)
    home.mkdir(parents=True, exist_ok=True)
    (home / "export.csv").unlink(missing_ok=True)
    engine = Engine(History(home / "history.db"), phone)
    threading.Thread(target=engine.learn, name="learning", daemon=True).start()
    engine.monitor.start()
    pages = Pages(engine, phone, home)


def call(name: str, given: str) -> str:
    """One question from the pages, answered as JSON. Raises if there is no such question."""
    if name not in ASKED:
        raise ValueError(f"no such question: {name[:40]!r}")
    return json.dumps(getattr(pages, name)(*json.loads(given)))


ASKED = frozenset(name for name in vars(Pages) if not name.startswith("_"))


# What the watching reports. These come one after the other, from one thread

def seen(message: str) -> None:
    engine.monitor.on_seen(json.loads(message))


def plain(number: int, data, cut: bool) -> None:
    engine.monitor.on_plain(number, bytes(data), cut)


def settle() -> None:
    engine.monitor.settle()
