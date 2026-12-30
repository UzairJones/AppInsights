import csv
import os
import socket
import subprocess
import sys
import threading
import time

import psutil
import pytest

from appinsights import app
from appinsights.api import Api, Core, write_history
from appinsights.inspect import launch
from appinsights.inspect.proxy import Exchange
from appinsights.scanner import Scanner
from appinsights.store import Store


@pytest.fixture
def core(tmp_path, facts):
    core = Core(Store(":memory:"), tmp_path)
    core.facts, core.scanner = facts, Scanner(facts)
    core._facts_ready.set()
    core.monitor.look()
    core.monitor.ready.set()
    yield core
    core.stop()


def exchange(core, body, **values):
    core.inspector().record(Exchange(**{**dict(
        id=1, time=1.0, pid=os.getpid(), method="POST", url="https://t.example/v1?a=1", host="t.example", port=443, encrypted=True,
        headers=[("Content-Type", "application/json"), ("Cookie", "session=topsecretvalue")], body=body, sent=len(body),
        status=200, address="93.184.216.34"), **values}))


def test_a_request_is_shown_with_details_marked_and_secrets_hidden(core):
    exchange(core, b'{"pc": "THANDI-PC", "password": "hunter2hunter2", "blob": "\\u0001\\u0002\\u0003\\u0004"}')
    api = Api(core)
    [line] = api.inspector()["requests"]
    assert {f["label"] for f in line["found"]} == {"Computer name", "Password", "Sign-in token"}
    shown = api.request(1)
    values = {f["name"]: f["value"] for f in shown["fields"]}
    assert values["pc"] == "THANDI-PC" and "can't read" in values["blob"]
    assert "hunter2" not in str(shown) and "topsecret" not in str(shown)
    assert api.inspector(after=1)["requests"] == []


def test_what_was_found_is_linked_to_the_app_but_values_are_not_stored(core, tmp_path):
    exchange(core, b'{"pc": "THANDI-PC"}')
    api = Api(core)
    me = core.monitor.app_of(os.getpid())
    detail = api.app(me)
    assert detail["inspected"] and {f["label"] for f in detail["findings"]} == {"Computer name", "Sign-in token"}
    assert "t.example" in [p["host"] for p in detail["places"]]     # other Python programs may be online too
    fact = next(f for f in api.computer()["facts"] if f["id"] == "computer_name")
    assert [a["key"] for a in fact["apps"]] == [me] and fact["hosts"] == ["t.example"]
    assert "THANDI" not in str(core.store.findings()) + str(core.store.places())
    api.clear_history()
    assert not api.app(me)["findings"] and not api.app(me)["inspected"]


def test_every_running_program_can_be_opened(core):
    api = Api(core)
    rows = api.apps()
    assert len(rows) > 20
    for row in rows:
        detail = api.app(row["key"])
        assert detail and detail["name"] == row["name"] and detail["rating"]["checks"]


def test_the_page_cannot_open_arbitrary_files(core):
    api = Api(core)
    secret = os.path.join(os.environ["SystemRoot"], "win.ini")
    assert not api.show_file(secret) and api.file_hash(secret) is None
    assert api.app("no such app") is None
    for target in ("..\\x.exe", r"\\server\share\x.exe", "calc.exe", secret, None, 5):
        assert api.inspect_plan(target)["problem"]
        assert api.inspect(target)["problem"]


def test_the_page_can_only_call_what_it_should():
    public = {name for name in dir(Api) if not name.startswith("_")}
    assert public == {"hello", "status", "apps", "app", "connections", "icons", "file_hash", "show_file", "look_up_file", "computer",
                      "choose_program", "inspect_plan", "inspect", "inspector", "request", "clear_requests", "set_trust",
                      "set_measuring", "settings", "set_look_up_names", "set_keep_days", "clear_history", "export"}


def test_the_spreadsheet_is_safe_to_open(core, tmp_path):
    core.store.save_apps([("x", '=HYPERLINK("http://evil")', "", "")])
    core.store.add_places([("x", "93.184.216.34", 80, "tcp", "@evil.example", 1, 5, 6)])
    write_history(core, str(tmp_path / "out.csv"))
    with open(tmp_path / "out.csv", encoding="utf-8-sig", newline="") as file:
        [row] = [r for r in csv.DictReader(file) if r["Program"] == "x"]
    assert row["App"].startswith("'=") and row["Host"].startswith("'@")
    assert (row["Bytes sent"], row["Protection"]) == ("5", "plain")


def test_measured_traffic_is_joined_with_names(core):
    core.monitor.on_measured({"names": [[os.getpid(), sys.executable, "93.184.216.34", "a.example"]],
                              "traffic": [[os.getpid() + 100000, r"C:\gone\short.exe", "udp", "93.184.216.34", 443, 70, 8],
                                          [4, None, "tcp", "127.0.0.1", 5, 9, 9]]})
    detail = Api(core).app(r"c:\gone\short.exe")
    assert detail["name"] == "short"
    [place] = detail["places"]
    assert (place["host"], place["guess"], place["sent"], place["label"]) == (None, "a.example", 70, "HTTPS (QUIC)")


def test_a_name_is_only_certain_for_the_app_that_used_it(core):
    """Many sites share an address: python.org and pypi.org do, for one."""
    core.store.save_apps([(app, app, "", "") for app in ("one", "two", "three")])
    core.store.add_places([(app, "151.101.0.223", 443, "tcp", None, 1, 0, 0) for app in ("one", "two", "three")])
    shown = lambda app: [(p["host"], p["guess"]) for p in Api(core).app(app)["places"]]

    core.monitor.name_for_app({("one", "151.101.0.223"): "www.python.org"})
    assert shown("one") == [("www.python.org", None)] and shown("two") == [(None, "www.python.org")]
    core.monitor.on_measured({"cache": {"151.101.0.223": ["pypi.org"]}})
    assert shown("one") == [("www.python.org", None)] and shown("two") == [(None, None)]       # now it could be either
    core.monitor.name_addresses({"151.101.0.223": "server9.fastly.example"})
    assert shown("one") == [("www.python.org", None)] and shown("three") == [("server9.fastly.example", None)]
    assert [core.store.places(app)[0]["host"] for app in ("one", "two", "three")] == [
        "www.python.org", "server9.fastly.example", "server9.fastly.example"]


def test_every_place_an_app_contacted_can_be_searched(core):
    core.monitor.on_measured({"cache": {"9.9.9.9": ["likely.example"]},
                              "traffic": [[1, r"C:\A\a.exe", "tcp", address, 443, 5, 5] for address in ("8.8.8.8", "9.9.9.9", "104.16.0.1", "52.20.0.1")],
                              "names": [[1, r"C:\A\a.exe", "104.16.0.1", "sure.example"]]})
    seen = next(app["seen"] for app in Api(core).apps() if app["path"] == r"C:\A\a.exe")
    assert all(word in seen for word in ("8.8.8.8", "Google", "likely.example", "sure.example", "Cloudflare", "Amazon"))


def test_a_guessed_tracking_service_is_not_held_against_an_app(core):
    core.store.save_apps([("one", "One", "", "")])
    core.store.add_places([("one", "142.250.74.110", 443, "tcp", None, 1, 0, 0), ("one", "93.184.216.34", 80, "tcp", None, 1, 0, 0)])
    core.monitor.on_measured({"cache": {"142.250.74.110": ["www.google-analytics.com"], "93.184.216.34": ["ocsp.digicert.com"]}})
    places = {p["address"]: p for p in Api(core).app("one")["places"]}
    assert not places["142.250.74.110"]["purpose"] and places["142.250.74.110"]["owner"] == "Google"
    assert not places["93.184.216.34"]["exposed"]       # certificate checks are unencrypted by design


def test_a_program_that_only_just_started_and_is_already_gone_is_still_named(core):
    """Most requests of an inspected app come right after it starts, before the next look at what is running."""
    code = ("import socket,sys; s=socket.create_connection(('127.0.0.1',int(sys.argv[1])));"
            "s.sendall(b'GET http://127.0.0.1:1/ HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n'); s.recv(100)")
    subprocess.run([sys.executable, "-c", code, str(core.inspector().port)], timeout=20, check=True)
    core.monitor.look()
    until = time.time() + 5
    while 1 not in core.results and time.time() < until:
        time.sleep(0.02)
    app = Api(core).app(core.results[1]["app"])
    assert app and os.path.basename(app["path"]).lower() == "python.exe" and app["inspected"]


def test_traffic_of_an_unknown_program_is_not_lost(core):
    core.monitor.on_measured({"traffic": [[4_000_000, None, "tcp", "93.184.216.34", 443, 70, 8]]})
    [row] = [row for row in Api(core).apps() if row["key"] == "name:ended"]
    assert row["sent"] == 70 and row["name"]


def test_only_real_children_count_as_inspected():
    from appinsights.monitor import Process, family

    running = {pid: Process(pid, started, parent, "", "x.exe", "", False) for pid, started, parent in (
        (100, 50, 4), (104, 51, 100), (108, 52, 104), (112, 10, 100), (116, 60, 8))}
    assert family({100}, running) == {100, 104, 108}      # 112 was there first: its parent only had the same number


def test_only_apps_that_stay_open_have_to_be_restarted(core, monkeypatch):
    core.monitor.inspect_process(os.getpid(), set())
    assert core.monitor.inspected()["restart"]
    monkeypatch.setattr(launch, "BROWSERS", {p.file.lower() for p in core.monitor._processes.values()})
    assert core.monitor.inspected()["running"] and not core.monitor.inspected()["restart"]      # its window closes by itself


def test_what_an_earlier_browser_left_behind_is_deleted(tmp_path):
    cookies = tmp_path / "browsers" / "earlier" / "chrome" / "Cookies"
    cookies.parent.mkdir(parents=True)
    cookies.write_text("secret")
    core = Core(Store(":memory:"), tmp_path)
    core.start()
    end = time.time() + 5
    while list((tmp_path / "browsers").iterdir()) and time.time() < end:
        time.sleep(0.02)
    assert not list((tmp_path / "browsers").iterdir())
    core.stop()


def test_what_ends_after_closing_is_ignored(tmp_path):
    core = Core(Store(tmp_path / "history.db"), tmp_path)
    core.stop()
    core.store.close()
    core._on_exchange(Exchange(id=1, time=1.0, pid=os.getpid(), method="GET", url="http://t.example/", host="t.example", port=80,
                               encrypted=False, address="93.184.216.34"))
    core.store.save_signature("x.exe", "1", {"status": "Valid"})
    core.store.forget(30)
    core.store.close()


def test_a_program_started_during_a_look_is_still_followed(core, monkeypatch):
    """A look takes a moment, and lists the programs at the beginning."""
    started, connections = [], psutil.net_connections

    def start_one(kind):
        started.append(subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE))
        core.monitor.inspect_process(started[0].pid, set())
        return connections(kind)

    monkeypatch.setattr(psutil, "net_connections", start_one)
    core.monitor.look()
    monkeypatch.undo()
    try:
        for _ in range(2):
            core.monitor.look()
            assert started[0].pid in core.monitor._inspected and core.monitor.inspected()["running"]
    finally:
        started[0].communicate(b"\n", timeout=10)
    core.monitor.look()
    assert started[0].pid not in core.monitor._inspected


def test_every_program_that_uses_the_inspector_counts_as_inspected(core):
    with socket.create_server(("127.0.0.1", 0)) as server, socket.create_connection(server.getsockname()) as client:
        assert not core.monitor.inspected()["running"]
        assert core.monitor.owner_of_port(client.getsockname()[1]) == os.getpid()
        assert core.monitor.inspected()["running"]


def test_a_second_start_shows_the_window_or_waits_for_the_first_to_close(tmp_path, monkeypatch):
    monkeypatch.setattr(app.winapi, "find_window", lambda title: 0)
    first, second = app.OneInstance(tmp_path), app.OneInstance(tmp_path)
    assert first.first and not second.first
    assert second.show_other(patience=0.3)                      # still busy: gives up
    threading.Timer(0.5, first.release).start()
    assert not second.show_other(patience=10)                   # gone: the second one may open
    third = app.OneInstance(tmp_path)
    monkeypatch.setattr(app.winapi, "find_window", lambda title: 1)
    assert not third.first and third.show_other(patience=0.3)   # a window to show
    second.release()
