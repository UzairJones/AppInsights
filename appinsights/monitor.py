"""Watches which programs run and where they connect, and joins everything known about each into one picture."""
from __future__ import annotations

import base64
import logging
import os
import socket
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

import psutil

from appinsights import hosts, pe, programs, scanner, security, winapi
from appinsights.inspect import launch
from appinsights.store import Store

log = logging.getLogger("appinsights.monitor")

EVERY = 2.0                 # seconds between looks
SLOW_EVERY = 300.0          # for what rarely changes: installed programs, services
LIVE = {psutil.CONN_ESTABLISHED, psutil.CONN_SYN_SENT, psutil.CONN_CLOSE_WAIT, psutil.CONN_FIN_WAIT1, psutil.CONN_FIN_WAIT2}
SYSTEM_USERS = ("NT AUTHORITY\\", "WINDOW MANAGER\\", "FONT DRIVER HOST\\")
FULL_SYSTEM = "NT AUTHORITY\\SYSTEM"


@dataclass
class Process:
    pid: int
    started: float
    parent: int
    path: str
    file: str            # chrome.exe
    user: str
    elevated: bool | None
    app: str = ""


@dataclass
class ProgramFile:
    """What a program file says about itself. Read once per version of the file."""
    stamp: str | None
    details: dict = field(default_factory=dict)
    protections: pe.Protections | None = None
    icon: str = ""
    writable: bool | None = None


def family(pids: set[int], running: dict[int, Process]) -> set[int]:
    """These processes and everything they started. Windows gives numbers of closed programs to new ones, so an older
    program that names one of these as its parent means the one that had the number before."""
    pids = set(pids)
    while True:
        grown = {p.pid for p in running.values() if p.parent in pids and p.started >= running[p.parent].started} - pids
        if not grown:
            return pids
        pids |= grown


class Monitor:
    def __init__(self, store: Store):
        self.store = store
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._processes: dict[int, Process] = {}
        self._files: dict[str, ProgramFile] = {}
        self._signatures: dict[str, dict] = {}
        self._wanted: list[str] = []                     # program files whose signature is still to be checked
        self._wake = threading.Event()
        self._live: dict[tuple, dict] = {}               # open connections
        self._listening: dict[str, set[int]] = defaultdict(set)
        self._app_names: dict[tuple[str, str], str] = {} # (app, address) -> the name that app used for it
        self._names: dict[str, str] = {}                 # address -> the name its owner gave it
        self._heard: dict[str, set[str]] = defaultdict(set)     # address -> names that any program looked up for it
        self._looked_up: set[str] = set()
        self._services: dict[int, list[tuple[str, str]]] = {}
        self._automatic: set[str] = set()                # program files of services that start with Windows
        self._startup: list[tuple[str, str]] = []
        self._installed: list[programs.Installed] = []
        self._saved: set[str] = set()
        self._inspected: set[int] = set()                # processes started through the inspector
        self._read_apps: set[str] = set(store.setting("inspected", []))     # apps with at least one readable request
        self._own_ports: set[int] = set()
        self._callers: dict[int, str] = {}               # process -> app, for those that used the inspector
        self.look_up_names = bool(store.setting("look_up_names", False))
        self.ready = threading.Event()

    # ------------------------------------------------------------ the loops

    def start(self) -> None:
        for target in (self._watch, self._check_signatures, self._slow):
            threading.Thread(target=target, name=target.__name__, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def _watch(self) -> None:
        try:
            self._read_services()       # first, so services are known by name from the start
        except Exception:
            log.exception("reading the services failed")
        while not self._stop.is_set():
            began = time.monotonic()
            try:
                self.look()
            except Exception:
                log.exception("a look at the running programs failed")
            self.ready.set()
            self._stop.wait(max(0.2, EVERY - (time.monotonic() - began)))

    def _slow(self) -> None:
        self.store.forget(self.store.setting("keep_days", 30))
        parts = [self._read_services, self._read_installed, self._read_looked_up_names]
        while not self._stop.is_set():
            for part in parts:
                try:
                    part()
                except Exception:
                    log.exception("%s failed", part.__name__)
            if not self._heard and self._read_looked_up_names in parts:
                parts.remove(self._read_looked_up_names)        # Windows doesn't show them without administrator rights
            self._stop.wait(SLOW_EVERY)

    def _read_services(self) -> None:
        services, automatic = defaultdict(list), set()
        for service in psutil.win_service_iter():
            try:
                pid = service.pid()
                if pid:
                    services[pid].append((service.name(), service.display_name()))
                if service.start_type() == "automatic":
                    automatic.add(service.binpath().lower())
            except (psutil.Error, OSError):
                continue
        with self._lock:
            self._services, self._automatic = dict(services), automatic
            self._startup = programs.startup_commands()
            for process in self._processes.values():
                process.app = self._app_key(process)

    def _read_installed(self) -> None:
        desktop = programs.desktop_programs()
        with self._lock:
            store = [item for item in self._installed if item.source != "Desktop"]
            self._installed = desktop + store
        store = programs.store_programs()
        with self._lock:
            self._installed = desktop + store

    def _read_looked_up_names(self) -> None:
        self.hear(winapi.looked_up_names())

    def _check_signatures(self) -> None:
        while not self._stop.is_set():
            with self._lock:
                online = {self._processes[c["pid"]].path for c in self._live.values() if c["pid"] in self._processes}
                self._wanted.sort(key=lambda path: path not in online)
                batch, self._wanted = self._wanted[:12], self._wanted[12:]
            if not batch:
                self._wake.wait(5)
                self._wake.clear()
                continue
            try:
                results = programs.check_signatures(batch)
            except Exception:
                log.exception("checking signatures failed")
                results = {}
            for path in batch:
                result = results.get(path) or {"status": "Failed"}
                if result["status"] == "NotSigned" and "\\program files\\windowsapps\\" in path.lower():
                    result = {**result, "status": "Package"}      # signed as a whole, not file by file
                self._signatures[path] = result
                stamp = programs.file_stamp(path)
                if stamp and result["status"] != "Failed":
                    self.store.save_signature(path, stamp, result)

    # ------------------------------------------------------------ one look

    def look(self) -> None:
        with self._lock:
            inspected = set(self._inspected)
        running = {}
        for process in psutil.process_iter():
            if process.pid == 0:
                continue
            known = self._processes.get(process.pid)
            try:
                started = process.create_time()
                running[process.pid] = known if known and known.started == started else self._read_process(process, started)
            except psutil.NoSuchProcess:
                continue
            except (psutil.Error, OSError):
                running[process.pid] = known or Process(process.pid, 0, 0, "", "", "", None)
        for process in running.values():
            if process.path and process.path not in self._files:
                self._read_file(process.path)
        connections = psutil.net_connections("inet")
        with self._lock:
            self._processes = running
            for process in running.values():
                process.app = process.app or self._app_key(process)
            started_meanwhile = self._inspected - inspected
            self._inspected = family(self._inspected & running.keys(), running) | started_meanwhile
            self._note_connections(connections)
            fresh = {p.app: (p.app, *self._title(p)[:2], p.path) for p in running.values() if p.app not in self._saved}
            self._saved |= fresh.keys()
        self.store.save_apps(list(fresh.values()))

    def _read_process(self, process: psutil.Process, started: float) -> Process:
        def ask(question, otherwise):
            try:
                return question()
            except (psutil.AccessDenied, OSError):
                return otherwise
        path = ask(process.exe, "") or ""
        if not os.path.isabs(path):
            path = ""
        return Process(pid=process.pid, started=started, parent=ask(process.ppid, 0), path=path,
                       file=ask(process.name, "") or os.path.basename(path), user=ask(process.username, ""),
                       elevated=winapi.is_elevated(process.pid))

    def _read_file(self, path: str) -> ProgramFile:
        file = ProgramFile(stamp=programs.file_stamp(path))
        if file.stamp:
            file.details = winapi.version_details(path)
            file.protections = pe.read_protections(path)
            icon = winapi.icon_png(path)
            file.icon = "data:image/png;base64," + base64.b64encode(icon).decode() if icon else ""
            if not winapi.is_elevated():       # with those rights every folder looks writable
                file.writable = winapi.folder_writable(os.path.dirname(path))
            saved = self.store.signature(path, file.stamp)
            if saved:
                self._signatures[path] = saved
            else:
                self._wanted.append(path)
                self._wake.set()
        self._files[path] = file
        return file

    def _app_key(self, process: Process) -> str:
        if process.file.lower() == "svchost.exe":      # one Windows program that hosts dozens of services
            names = self._services.get(process.pid)
            return "service:" + ",".join(sorted(name for name, _ in names)) if names else "service:?"
        return process.path.lower() or f"name:{process.file.lower() or 'system'}"

    def _title(self, process: Process) -> tuple[str, str]:
        """Name and publisher."""
        details = self._files[process.path].details if process.path in self._files else {}
        if process.app.startswith("service:"):
            names = [title for _, title in self._services.get(process.pid, [])]
            title = names[0] + (f" and {len(names) - 1} more" if len(names) > 1 else "") if names else "Windows service"
            return title, "Microsoft Windows"
        name = details.get("FileDescription") or details.get("ProductName") or ""
        stem = process.file.rsplit(".", 1)[0] or "System"
        if not name or name.lower().startswith("electron.app") or len(name) > 60 or "\\" in name:
            name = details.get("ProductName") if 0 < len(details.get("ProductName") or "") <= 60 else stem
        return name.removesuffix(".exe"), details.get("CompanyName") or ("Microsoft Windows" if not process.path else "")

    def _note_connections(self, connections) -> None:
        live, listening, places = {}, defaultdict(set), []
        for c in connections:
            process = self._processes.get(c.pid or 0)
            if process is None:
                continue
            if c.status == psutil.CONN_LISTEN:
                if hosts.scope(c.laddr.ip) != "self" or c.laddr.ip in ("0.0.0.0", "::"):
                    listening[process.app].add(c.laddr.port)
                continue
            if not c.raddr or c.status not in LIVE or hosts.scope(c.raddr.ip) == "self":
                continue
            if c.pid == os.getpid() and c.laddr.port in self._own_ports:
                continue        # the inspector passing on a request, already counted under the app that made it
            key = (c.pid, c.laddr, c.raddr)
            known = self._live.get(key)
            if known is None:
                known = {"app": process.app, "pid": c.pid, "address": c.raddr.ip, "port": c.raddr.port,
                         "protocol": "tcp", "since": time.time()}
                places.append((process.app, c.raddr.ip, c.raddr.port, "tcp", self.host(process.app, c.raddr.ip), 1, 0, 0))
            live[key] = known
        self._live, self._listening = live, listening
        self.store.add_places(places)
        if self.look_up_names:
            self._reverse({c["address"] for c in live.values()})

    # ------------------------------------------------------------ names for addresses

    def host(self, app: str, address: str) -> str | None:
        return self._app_names.get((app, address)) or self._names.get(address)

    def _guess(self, address: str) -> str | None:
        """Many sites share an address, so a name that another program looked up for it is only likely, and two are no use."""
        heard = self._heard.get(address, ())
        return next(iter(heard)) if len(heard) == 1 else None

    def hear(self, names: dict[str, list[str]]) -> None:
        with self._lock:
            for address, heard in names.items():
                self._heard[address].update(heard)

    def name_for_app(self, names: dict[tuple[str, str], str]) -> None:
        """(app, address) -> the name that app looked up or asked for."""
        if names:
            with self._lock:
                self._app_names.update(names)
            self.store.name_places(names)
            self.hear({address: [name] for (_, address), name in names.items()})

    def name_addresses(self, names: dict[str, str]) -> None:
        """Names that belong to the address itself, whoever connects to it."""
        if names:
            with self._lock:
                self._names.update(names)
            self.store.name_addresses(names)

    def _reverse(self, addresses: set[str]) -> None:
        """Asks the user's DNS server who the addresses belong to. Only if they turned that on."""
        fresh = {a for a in addresses if a not in self._names and a not in self._looked_up and hosts.scope(a) == "internet"}
        self._looked_up |= fresh
        if not fresh:
            return

        def ask(address):
            try:
                return address, socket.gethostbyaddr(address)[0].lower()
            except OSError:
                return address, None

        def run():
            with ThreadPoolExecutor(8) as pool:
                self.name_addresses({a: name for a, name in pool.map(ask, fresh) if name})

        threading.Thread(target=run, daemon=True).start()

    def set_look_up_names(self, on: bool) -> None:
        self.look_up_names = on
        self.store.set_setting("look_up_names", on)
        if on:
            self._reverse({place["address"] for place in self.store.places() if not place["host"]})

    # ------------------------------------------------------------ reports from the measuring helper and the inspector

    def app_of(self, pid: int, path: str | None = None) -> str:
        with self._lock:
            process = self._processes.get(pid)
            if process and (not path or process.path.lower() == path.lower()):
                return process.app
            if not path:
                process = process or self._learn(pid)
                if process:
                    return process.app
                if pid in self._callers:
                    return self._callers[pid]
                if "name:ended" not in self._saved:
                    self.store.save_apps([("name:ended", "Programs that closed before they were recognised", "", "")])
                    self._saved.add("name:ended")
                return "name:ended"
            if path.lower().endswith("\\svchost.exe"):
                return "service:?"
            key = path.lower()
            if key not in self._saved:       # it came and went between two looks
                file = self._files.get(path) or self._read_file(path)
                ghost = Process(pid, 0, 0, path, os.path.basename(path), "", None, key)
                self._files[path] = file
                self.store.save_apps([(key, *self._title(ghost), path)])
                self._saved.add(key)
            return key

    def _learn(self, pid: int) -> Process | None:
        """A program that started since the last look."""
        try:
            running = psutil.Process(pid)
            process = self._read_process(running, running.create_time())
        except (psutil.Error, OSError):
            return None
        if process.path and process.path not in self._files:
            self._read_file(process.path)
        process.app = self._app_key(process)
        self._processes[pid] = process
        if process.app not in self._saved:
            self.store.save_apps([(process.app, *self._title(process), process.path)])
            self._saved.add(process.app)
        return process

    def on_measured(self, message: dict) -> None:
        self.hear(message.get("cache") or {})
        self.name_for_app({(self.app_of(pid, path), address): name for pid, path, address, name in message.get("names") or []})
        rows = []
        for pid, path, protocol, address, port, sent, received in message.get("traffic") or []:
            if hosts.scope(address) == "self" or pid == os.getpid():
                continue
            app = self.app_of(pid, path)
            rows.append((app, address, port, protocol, self.host(app, address), 0, sent, received))
        self.store.add_places(rows)

    def note_read(self, app: str) -> None:
        if app not in self._read_apps:
            self._read_apps.add(app)
            self.store.set_setting("inspected", sorted(self._read_apps))

    def inspect_process(self, pid: int, own_ports: set[int]) -> None:
        with self._lock:
            self._inspected.add(pid)
            self._own_ports = own_ports

    def forget(self) -> None:
        with self._lock:
            self._saved.clear()
            self._read_apps.clear()
        self.store.set_setting("inspected", [])

    def inspected(self) -> dict:
        """Programs started through the inspector, and any connections they made around it."""
        with self._lock:
            around = [{"app": self._title(self._processes[c["pid"]])[0], "address": c["address"], "port": c["port"],
                       "host": self.host(c["app"], c["address"])}
                      for c in self._live.values() if c["pid"] in self._inspected and hosts.scope(c["address"]) == "internet"]
            running = [self._processes[pid] for pid in self._inspected
                       if pid in self._processes and self._processes[pid].file.lower() != "conhost.exe"]
            return {"running": sorted({self._title(process)[0] for process in running}), "around": around,
                    "restart": any(process.file.lower() not in launch.BROWSERS for process in running)}

    def owner_of_port(self, port: int) -> int:
        for connection in psutil.net_connections("tcp4"):
            if connection.laddr and connection.laddr.port == port and connection.laddr.ip == "127.0.0.1" and connection.pid:
                # Now, because it may be gone by the time its request is finished
                with self._lock:
                    self._inspected.add(connection.pid)      # also if what started it is already gone
                    self._callers.pop(connection.pid, None)
                    self._callers[connection.pid] = self.app_of(connection.pid)
                    if len(self._callers) > 5000:
                        del self._callers[next(iter(self._callers))]
                return connection.pid
        return 0

    # ------------------------------------------------------------ the picture

    def _starts(self, path: str) -> str:
        low = path.lower()
        if any(low in command for command in self._automatic):
            return "with Windows, as a service"
        return next((how for command, how in self._startup if low in command), "")

    def _place(self, app: str, row: dict) -> dict:
        host = self.host(app, row["address"]) or row.get("host")
        guess = None if host else self._guess(row["address"])
        label, protection = hosts.protocol(row["port"])
        if row.get("protocol") == "udp" and row["port"] == 443:
            label = "HTTPS (QUIC)"
        service = hosts.collector(host)
        return {**row, "host": host, "guess": guess, "label": label, "protection": protection, "scope": hosts.scope(row["address"]),
                "owner": service[0] if service else hosts.network_owner(row["address"]),
                "purpose": service[1] if service else "",
                "certificates": hosts.is_certificate_check(host or guess, row["port"]),
                "exposed": hosts.exposed(host or guess, row["address"], row["port"])}

    def _rate(self, key: str, path: str, group: list[Process], places: list[dict]) -> dict:
        file = self._files.get(path)
        service = key.startswith("service:")
        return security.evaluate(security.Subject(
            signature=self._signatures.get(path), protections=file.protections if file else None, has_file=bool(path),
            folder_writable=file.writable if file else None, elevated=any(p.elevated for p in group) if group else None,
            system_account=any(p.user.upper() == FULL_SYSTEM for p in group),
            exposed_hosts=sorted({p["host"] or p["address"] for p in places if p["exposed"]}),
            open_ports=sorted(self._listening.get(key, ())), starts="" if service else self._starts(path) if path else ""))

    def apps(self) -> list[dict]:
        """One row per program: running, installed, or seen before."""
        places, findings = defaultdict(list), defaultdict(list)
        for row in self.store.places():
            places[row["app"]].append(self._place(row["app"], row))
        for row in self.store.findings():
            findings[row["app"]].append(row)
        saved = {row["key"]: row for row in self.store.apps()}
        with self._lock:
            groups = defaultdict(list)
            for process in self._processes.values():
                groups[process.app].append(process)
            open_now = defaultdict(int)
            for connection in self._live.values():
                open_now[connection["app"]] += 1
            rows, used = [], set()
            for key in groups.keys() | {k for k in places if k in saved}:
                group = groups.get(key, [])
                path = group[0].path if group else saved[key]["path"] or ""
                if path and path not in self._files:
                    self._read_file(path)
                name, publisher = self._title(group[0]) if group else (saved[key]["name"], saved[key]["publisher"])
                entry = programs.belongs_to(path, self._installed) if path else None
                if entry:
                    used.add(entry.id)
                rating = self._rate(key, path, group, places[key])
                rows.append(self._row(key, name, publisher, path, entry, rating, places[key], findings[key],
                                      len(group), open_now[key]))
            for entry in self._installed:
                if entry.id not in used:
                    file = self._files.get(entry.program) or (self._read_file(entry.program) if entry.program else None)
                    rating = self._rate(entry.id, entry.program, [], []) if entry.program and file.stamp else None
                    rows.append(self._row(entry.id, entry.name, entry.publisher, entry.program, entry, rating, [], [], 0, 0))
        return sorted(rows, key=lambda r: (-r["open"], -r["places"], not r["running"], r["name"].lower()))

    def _row(self, key, name, publisher, path, entry, rating, places, findings, running, open_now) -> dict:
        signature = self._signatures.get(path) or {}
        outside = [p for p in places if p["scope"] != "self"]
        top = list(dict.fromkeys(p["host"] or p["owner"] or p["address"] for p in outside))
        seen = dict.fromkeys(text for p in outside for text in (p["host"] or p["guess"], p["owner"], p["address"]) if text)
        return {
            "key": key, "name": name, "publisher": signature.get("signer") or publisher or "", "path": path,
            "running": running, "open": open_now, "inspected": key in self._read_apps,
            "installed": bool(entry), "places": len({p["host"] or p["address"] for p in outside}), "top": top[:2],
            "seen": " ".join(seen),       # to search in
            "sent": sum(p["sent"] for p in places), "received": sum(p["received"] for p in places),
            "exposed": sum(p["exposed"] for p in places),
            "collectors": sorted({p["owner"] for p in places if p["purpose"]}),
            "found": [{"label": f["label"], "group": f["grp"]} for f in findings if f["grp"] != "system"],
            "found_system": sum(f["grp"] == "system" for f in findings),
            "score": rating["score"] if rating else None, "rating": rating["rating"] if rating else None,
            "windows": bool(rating and rating["windows"]) or key.startswith(("service:", "name:")),
            "issues": sum(c["status"] in ("fail", "warn") for c in rating["checks"]) if rating else 0,
        }

    def app(self, key: str) -> dict | None:
        places = [self._place(key, row) for row in self.store.places(key)]
        saved = next((row for row in self.store.apps() if row["key"] == key), None)
        with self._lock:
            group = [p for p in self._processes.values() if p.app == key]
            entry = next((item for item in self._installed if item.id == key), None)
            if not group and not entry and not saved:
                return None
            path = group[0].path if group else entry.program if entry else saved["path"] or ""
            if path and path not in self._files:
                self._read_file(path)
            entry = entry or (programs.belongs_to(path, self._installed) if path else None)
            name, publisher = (self._title(group[0]) if group else (entry.name, entry.publisher) if entry and entry.id == key
                               else (saved["name"], saved["publisher"]))
            open_now = {(c["address"], c["port"]) for c in self._live.values() if c["app"] == key}
            file = self._files.get(path) or ProgramFile(None)
            rating = self._rate(key, path, group, places)
            signature = self._signatures.get(path) or {}
        commands, memory = [], 0
        for process in group[:200]:
            try:
                running = psutil.Process(process.pid)
                memory += running.memory_info().rss
                commands.append({"pid": process.pid, "user": process.user, "started": process.started,
                                 "command": scanner.conceal(" ".join(running.cmdline()))[:600]})
            except (psutil.Error, OSError):
                commands.append({"pid": process.pid, "user": process.user, "started": process.started, "command": ""})
        for place in places:
            place["open"] = (place["address"], place["port"]) in open_now
        return {
            "key": key, "name": name, "publisher": signature.get("signer") or publisher or "", "path": path,
            "description": file.details.get("FileDescription", ""), "product": file.details.get("ProductName", ""),
            "version": file.details.get("ProductVersion") or (entry.version if entry else ""),
            "installed": entry.as_dict() if entry else None, "signature": signature, "rating": rating,
            "bits": file.protections.bits if file.protections else None, "memory": memory,
            "processes": sorted(commands, key=lambda c: c["started"]), "ports": sorted(self._listening.get(key, ())),
            "places": places, "findings": self.store.findings(key),
            "services": sorted({title for p in group for _, title in self._services.get(p.pid, [])}),
            "first_seen": saved["first_seen"] if saved else None, "inspected": key in self._read_apps,
        }

    def connections(self) -> list[dict]:
        with self._lock:
            rows = []
            for connection in self._live.values():
                process = self._processes.get(connection["pid"])
                if process:
                    rows.append({**self._place(connection["app"], connection), "name": self._title(process)[0]})
        return sorted(rows, key=lambda r: -r["since"])

    def icons(self, keys: list[str]) -> dict[str, str]:
        with self._lock:
            by_key = {path.lower(): file.icon for path, file in self._files.items()}
            by_key |= {item.id: by_key.get(item.program.lower(), "") for item in self._installed if item.program}
            return {key: by_key.get(key, "") for key in keys}

    def counts(self) -> dict:
        with self._lock:
            return {"processes": len(self._processes), "unchecked": len(self._wanted),
                    "online": len({c["app"] for c in self._live.values()}), "connections": len(self._live)}
