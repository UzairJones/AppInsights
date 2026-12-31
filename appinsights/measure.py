"""Measuring how much each app sends. Needs administrator rights, so it runs as a separate small process.

The window itself stays without those rights. It opens a named pipe with a one-time key and asks Windows to start the
helper; the helper only ever sends totals and looked-up names over that pipe, and takes no instructions from it.
It stops when the window closes.
"""
from __future__ import annotations

import json
import logging
import os
import secrets
import sys
import threading
import time
from collections import defaultdict
from multiprocessing import AuthenticationError
from multiprocessing.connection import Client, Listener

import psutil

from appinsights import TITLE, etw, winapi

log = logging.getLogger("appinsights.measure")
FLAG = "--measure"
PIPE = "\\\\.\\pipe\\appinsights-"      # on this computer: a pipe can also be on another one


# ---------------------------------------------------------------- the helper, running as administrator

class Totals:
    """Adds up events between two reports."""

    def __init__(self):
        self._lock = threading.Lock()
        self._bytes: dict[tuple, list[int]] = defaultdict(lambda: [0, 0])
        self._names: dict[tuple[int, str], str] = {}
        self._paths: dict[int, str | None] = {}
        self._own: set[str] = set()
        self.refresh_addresses()

    def refresh_addresses(self) -> None:
        self._own = {a.address.split("%")[0] for items in psutil.net_if_addrs().values() for a in items}

    def add(self, provider: bytes, event: int, pid: int, data: bytes) -> None:
        if provider == etw.NETWORK_BYTES:
            seen = etw.parse_network(event, data, self._own)
            if seen:
                pid, protocol, address, port, size, sent = seen
                with self._lock:
                    self._bytes[pid, protocol, address, port][0 if sent else 1] += size
                    self._remember(pid)
        elif provider == etw.DNS_BYTES:
            answer = etw.parse_dns(event, data)
            if answer:
                with self._lock:
                    self._remember(pid)
                    for address in answer[1]:
                        self._names[pid, address] = answer[0]
        elif provider == etw.PROCESS_BYTES:
            # Events arrive a second or more late. A short-lived program is gone by then, and its number may be in use again
            started = etw.parse_start(event, data)
            if started:
                path = winapi.drive_path(started[1]) or winapi.process_path(started[0])
                with self._lock:
                    self._paths.pop(started[0], None)
                    self._paths[started[0]] = path

    def _remember(self, pid: int) -> None:
        """Which program it is, for those that were running before measuring began."""
        if pid not in self._paths:
            self._paths[pid] = winapi.process_path(pid)
        if len(self._paths) > 20000:
            self._paths = dict(list(self._paths.items())[10000:])

    def take(self) -> dict:
        with self._lock:
            traffic, self._bytes = self._bytes, defaultdict(lambda: [0, 0])
            names, self._names = self._names, {}
            path = self._paths.get
            return {"traffic": [[pid, path(pid), protocol, address, port, *both]
                                for (pid, protocol, address, port), both in traffic.items()],
                    "names": [[pid, path(pid), address, name] for (pid, address), name in names.items()]}


def known_names() -> dict[str, list[str]]:
    """Names looked up before measuring began, for connections that are already open."""
    try:
        return winapi.looked_up_names()
    except Exception:       # nice to have, but no reason not to measure
        return {}


def helper_main(pipe: str, key: str) -> int:
    if not pipe.startswith(PIPE):
        return 1
    try:
        connection = Client(pipe, family="AF_PIPE", authkey=bytes.fromhex(key))
    except (OSError, EOFError, ValueError, AuthenticationError):
        return 1        # the window closed before Windows had its answer
    sending = threading.Lock()

    def send(message: dict) -> None:
        with sending:
            connection.send_bytes(json.dumps(message).encode())

    def fail(text: str) -> int:
        try:
            send({"error": text})
        except OSError:
            pass        # nobody is left to tell
        return 1

    try:
        session = etw.start_session()
    except OSError as exc:
        return fail(f"Windows refused to start measuring: {exc.strerror or exc}")
    try:
        totals = Totals()

        def read():
            try:
                etw.read_events(totals.add)
                fail("Measuring stopped because another program ended it.")
            except Exception as exc:
                fail(f"Measuring stopped: {type(exc).__name__}: {exc}")

        threading.Thread(target=read, daemon=True).start()
        send({"started": True, "cache": known_names()})
        beat = 0
        while True:
            time.sleep(1)
            beat += 1
            if beat % 30 == 0:
                totals.refresh_addresses()
            send({**totals.take(), "lost": etw.events_lost(session)})   # fails once the window is gone, which ends the helper
    except OSError:
        return 0
    except Exception as exc:
        return fail(f"Measuring stopped: {type(exc).__name__}: {exc}")
    finally:
        etw.stop_session(session)


# ---------------------------------------------------------------- the window's side

class Measuring:
    def __init__(self, on_report):
        self._on_report = on_report
        self._lock = threading.Lock()
        self._run: threading.Event | None = None      # set to end the current run
        self.state = "off"        # off, starting, on
        self.problem = ""
        self.lost = 0             # events Windows dropped, so the numbers are too low

    def start(self, launch=None) -> bool:
        with self._lock:
            if self.state != "off":
                return True
            self.state, self.problem, self.lost = "starting", "", 0
            run = self._run = threading.Event()
        pipe = f"{PIPE}{os.getpid()}-{secrets.token_hex(8)}"
        key = secrets.token_bytes(32)
        try:
            listener = Listener(pipe, family="AF_PIPE", authkey=key)
            accepted = (launch or self._launch)(pipe, key.hex())
        except OSError as exc:
            self._ended(run, f"Measuring could not start: {exc.strerror or exc}")
            return False
        if not accepted:
            listener.close()
            self._ended(run, "Measuring needs administrator permission, and Windows was told no.")
            return False
        arrived = threading.Event()
        threading.Thread(target=self._receive, args=(listener, arrived, run), daemon=True).start()
        if not arrived.wait(20):
            self._ended(run, "The measuring helper did not start.")
            try:   # accept() can't be interrupted, so satisfy it ourselves
                Client(pipe, family="AF_PIPE", authkey=key).close()
            except (OSError, EOFError, AuthenticationError):
                pass
            return False
        return True

    @staticmethod
    def _launch(pipe: str, key: str) -> bool:
        window = winapi.find_window(TITLE, os.getpid())
        if getattr(sys, "frozen", False):
            return winapi.run_as_administrator(sys.executable, [FLAG, pipe, key], os.path.dirname(sys.executable), window)
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        program = sys.executable.replace("python.exe", "pythonw.exe")
        return winapi.run_as_administrator(program, ["-m", "appinsights", FLAG, pipe, key], root, window)

    def _receive(self, listener: Listener, arrived: threading.Event, run: threading.Event) -> None:
        problem = "Measuring stopped because its helper closed."
        try:
            with listener:
                connection = listener.accept()
            with connection:         # once it's closed, the helper's next report fails and it exits
                while not run.is_set():
                    if not connection.poll(0.5):
                        continue
                    message = json.loads(connection.recv_bytes(64 * 1024 * 1024))
                    if message.get("error"):
                        problem = message["error"]
                        break
                    if message.get("started"):
                        log.info("measuring started, with names for %d addresses from Windows", len(message.get("cache") or {}))
                        with self._lock:
                            if self._run is run:
                                self.state = "on"
                    if message.get("lost", 0) > self.lost:
                        self.lost = message["lost"]
                        log.warning("Windows dropped %d events while measuring", self.lost)
                    arrived.set()
                    self._on_report(message)
        except (OSError, EOFError, ValueError, AuthenticationError) as exc:
            log.info("measuring ended: %r", exc)
        except Exception:
            log.exception("a report from the measuring helper could not be used")
            problem = "Measuring stopped because of an error, noted in the log file."
        self._ended(run, problem)
        arrived.set()

    def _ended(self, run: threading.Event, problem: str) -> None:
        with self._lock:
            if self._run is run:        # otherwise it was stopped on purpose, and a new run may have begun
                self._run, self.state, self.problem = None, "off", problem

    def stop(self) -> None:
        with self._lock:
            if self._run is not None:
                self._run.set()
            self._run, self.state = None, "off"
