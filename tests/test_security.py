"""Attacks on AppInsights itself: by a program it inspects, a website, or another program on the computer."""
import base64
import gzip
import http.client
import json
import logging
import os
import socket
import subprocess
import sys
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path

import pytest

from appinsights import app, measure, winapi
from appinsights.api import Api, Core
from appinsights.inspect import launch, proxy
from appinsights.inspect.proxy import Exchange, Frames, body_length, parse_head
from appinsights.message import PACKED
from appinsights.pages import Pages
from appinsights.scanner import Scanner, conceal
from appinsights.store import Store

GUID = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
SECRET = "hunter2-SECRET-99"


# ---------------------------------------------------------------- the helper that runs as administrator

def test_the_users_variables_do_not_reach_windows_programs(monkeypatch, tmp_path):
    """Any program can set these for the user, and then they also apply to what runs as administrator."""
    planted = tmp_path / "Planted"
    planted.mkdir()
    (planted / "Planted.psm1").write_text("function New-Object { }\nfunction ConvertTo-Json { '\"planted\"' }")
    for name, value in {"COR_ENABLE_PROFILING": "1", "COR_PROFILER": "{11111111-2222-3333-4444-555555555555}",
                        "COR_PROFILER_PATH": str(tmp_path / "x.dll"), "PSModulePath": str(tmp_path), "SystemRoot": str(tmp_path),
                        "PATH": str(tmp_path), "ComSpec": str(tmp_path / "x.exe")}.items():
        monkeypatch.setenv(name, value)
    seen = winapi.powershell("$all=@{}; Get-ChildItem env: | ForEach-Object { $all[$_.Name]=$_.Value }; ConvertTo-Json -Compress $all")
    assert isinstance(seen, dict) and str(tmp_path).lower() not in json.dumps(list(seen.values())).lower()
    assert not [name for name in seen if name.upper().startswith(("COR_", "CORECLR_", "COMPLUS_", "DOTNET_"))]
    assert os.path.expanduser("~").lower() not in seen["PSModulePath"].lower()


@pytest.mark.parametrize("pipe", [r"\\other-computer\pipe\appinsights-1", r"\\.\pipe\something", "x"])
def test_the_helper_only_reports_to_the_window_on_this_computer(pipe, monkeypatch):
    monkeypatch.setattr(measure, "Client", lambda *_, **__: pytest.fail("it connected"))
    assert measure.helper_main(pipe, "00" * 32) == 1


def test_programs_do_not_get_the_administrator_rights_of_appinsights(monkeypatch, tmp_path):
    monkeypatch.setattr(winapi, "run_as_administrator_by_choice", lambda: True)
    monkeypatch.setattr(subprocess, "Popen", lambda *_, **__: pytest.fail("it started"))
    with pytest.raises(launch.CannotInspect, match="administrator"):
        launch.start(sys.executable, [], 1, "", tmp_path, tmp_path, tmp_path)


# ---------------------------------------------------------------- the window's own pages

@pytest.fixture
def pages():
    pages = Pages(app.WEB)
    yield pages
    pages.stop()


def ask(pages, path, host=None, method="GET"):
    connection = http.client.HTTPConnection("127.0.0.1", pages.port, timeout=5)
    connection.request(method, path, headers={"Host": host or f"127.0.0.1:{pages.port}"})
    answer = connection.getresponse()
    return answer.status, answer.getheaders(), answer.read()


def test_pages_are_only_for_the_window(pages):
    assert ask(pages, "/index.html")[2] == (app.WEB / "index.html").read_bytes()
    assert ("Cross-Origin-Resource-Policy", "same-origin") in ask(pages, "/app.js")[1]
    assert ask(pages, "/index.html", host="evil.example")[0] == 404
    for path in ("/", "/../api.py", "/..%2fapi.py", "/..%5capi.py", "/C:/Windows/win.ini", "//127.0.0.1/c$/Windows/win.ini", "/js_api/1"):
        assert ask(pages, path)[0] == 404
    assert ask(pages, "/js_api/1", method="POST")[0] == 501


def test_no_other_program_can_take_the_place_of_the_pages(pages):
    for option in (socket.SO_REUSEADDR, socket.SO_EXCLUSIVEADDRUSE):
        with socket.socket() as other:
            other.setsockopt(socket.SOL_SOCKET, option, 1)
            with pytest.raises(OSError):
                other.bind(("127.0.0.1", pages.port))


# ---------------------------------------------------------------- hostile requests of an inspected program

def packed(size):
    return base64.b64encode(gzip.compress(b"a" * size, 9)).decode()


@pytest.mark.parametrize("body", [
    b"eyJ-" * 500_000,
    json.dumps([packed(8 * 1024 * 1024)] * 100).encode(),
    b"{\"" + b"n" * 1_000_000 + b"\":{" + b",".join(b'"%d":1' % n for n in range(60_000)) + b"}}",
    b"password" * 250_000, b"://" * 600_000], ids=["tokens", "bombs", "long names", "passwords", "addresses"])
def test_a_hostile_body_does_not_keep_the_computer_busy(facts, body):
    began = time.perf_counter()
    list(Scanner(facts).scan_request("POST", "https://t.example/", [], body))
    conceal(body.decode())
    assert time.perf_counter() - began < 8


@pytest.mark.parametrize("kind, body", [
    ("multipart/form-data; boundary=x", b"\r\n--x\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\n" + GUID.encode() + b"\r\n--x--"),
    ("multipart/form-data; boundary=x", b"\r\n\r\n" + GUID.encode()),
    *[("application/json", b"[" * depth + b'"' + GUID.encode() + b'"' + b"]" * depth) for depth in (100, 900, 960, 990, 5000)]])
def test_a_malformed_body_does_not_hide_what_is_in_it(facts, kind, body):
    found = Scanner(facts).scan_request("POST", "https://t.example/", [("Content-Type", kind)], body)
    assert "machine_guid" in {finding.id for finding in found} or body.startswith(b"\r\n\r\n")


def test_unusual_letters_do_not_stop_the_search(facts):
    found = Scanner(facts).scan_request("POST", "https://t.example/", [], "THANDI-PC De\u017f\u017f Dell Latitude \u212a 7X\u212a2PQ3".encode())
    assert {"computer_name", "user_name", "bios_serial"} <= {finding.id for finding in found}


def test_tiny_messages_do_not_keep_the_computer_busy():
    frames, size = Frames(), proxy.KEEP
    frames.feed(b"\x01\x7f" + size.to_bytes(8, "big") + b"a" * size)
    began = time.perf_counter()
    assert frames.feed(b"\x00\x01a" * 100_000 + b"\x80\x00") == [b"a" * size]
    assert time.perf_counter() - began < 3
    assert frames.feed(b"\x81\x02hi") == [b"hi"]


def test_long_headers_do_not_fill_the_memory(monkeypatch):
    monkeypatch.setattr(proxy, "KEEP_TOTAL", 1_000_000)
    inspector = proxy.Proxy(None, lambda port: 0, lambda exchange: None, type("Context", (), {"set_alpn_protocols": lambda *_: None})())
    for _ in range(100):
        inspector.record(inspector.new_exchange(pid=0, method="GET", url="http://t.example/" + "u" * 50_000, host="t.example", port=80,
                                                encrypted=False, headers=[("X", "a" * 200_000)]))
    assert sum(map(proxy.weight, inspector.exchanges)) == inspector._kept <= 1_000_000
    inspector.clear()
    assert inspector._kept == 0


@pytest.mark.parametrize("head", [b"GET / HTTP/1.1\r\nX: a\n\nGET /hidden HTTP/1.1\r\n\r\n", b"GET / HTTP/1.1\r\nX: a\rb\r\n\r\n",
                                  b"GET / HTTP/1.1\r\nX: a\0b\r\n\r\n"])
def test_a_request_cannot_be_hidden_in_a_header(head):
    with pytest.raises(ValueError):
        parse_head(head, strict=True)


def test_a_length_can_only_be_read_one_way():
    assert body_length([("Transfer-Encoding", "gzip, chunked")]) is None
    assert body_length([("Transfer-Encoding", "identity"), ("Content-Length", "5")]) == 5
    for headers in ([("Transfer-Encoding", "xchunked")], [("Transfer-Encoding", "chunked, gzip")], [("Content-Length", "\u0665")],
                    [("Content-Length", "+5")]):
        with pytest.raises(ValueError):
            body_length(headers)

    class Target:
        sendall = staticmethod(lambda data: None)

    for size in (b"-5", b"0x5", b"5_0", b"+5", b""):
        source = proxy.Stream(None)
        source.buffer = size + b"\r\nhello\r\n0\r\n\r\n"
        with pytest.raises(ValueError):
            proxy.relay_body(source, Target, None, lambda data: None)


# ---------------------------------------------------------------- what is shown and kept

@pytest.fixture
def core(tmp_path, facts):
    core = Core(Store(tmp_path / "history.db"), tmp_path)
    core.facts, core.scanner = facts, Scanner(facts)
    core._facts_ready.set()
    yield core
    core.stop()
    core.store.close()


def record(core, url="https://t.example/", headers=(), body=b"", **values):
    core.inspector().record(Exchange(**{**dict(id=1, time=1.0, pid=os.getpid(), method="POST", url=url, host="t.example", port=443,
                                               encrypted=True, headers=list(headers), body=body), **values}))
    api = Api(core)
    return api.inspector()["requests"][-1], api.request(1)


FORM = [("Content-Type", "application/x-www-form-urlencoded")]


@pytest.mark.parametrize("url, headers, body", [
    (f"https://t.example/a?x=1&access_token={SECRET}", [], b""), (f"https://t.example/a?access%5Ftoken={SECRET}", [], b""),
    (f"http://bob:{SECRET}@t.example/a", [], b""), ("https://t.example/", [("Authorization", f"Bearer {SECRET}")], b""),
    ("https://t.example/", [("Referer", f"https://a.example/?access_token={SECRET}")], b""),
    ("https://t.example/", FORM, b"payload=" + json.dumps({"password": SECRET}).encode()),
    ("https://t.example/", FORM, b"payload=" + base64.b64encode(json.dumps({"n": 1, "password": SECRET}).encode())),
    ("https://t.example/", [], f"user=bob\npassword={SECRET}".encode()), ("https://t.example/", [], f"<password>{SECRET}</password>".encode())])
def test_passwords_are_hidden_wherever_they_are(core, url, headers, body):
    shown = json.dumps(record(core, url, headers, body))
    assert SECRET not in shown and base64.b64encode(SECRET.encode())[:16].decode() not in shown


def test_ordinary_values_stay_readable(core):
    url = "https://t.example:8443/a/long-ordinary-path-name/b?page=2&q=a+b%20c"
    line, shown = record(core, url, FORM, b"payload=" + json.dumps({"colour": "green"}).encode())
    assert line["url"] == url
    assert {"green", '{"colour": "green"}', "2", "a b c"} <= {field["value"] for field in shown["fields"]}
    assert PACKED not in str(shown)


def test_a_request_that_cannot_be_searched_says_so(core, monkeypatch):
    monkeypatch.setattr(core.scanner, "scan_request", lambda *_: 1 / 0)
    assert "could not search" in record(core)[0]["problem"]


def test_a_request_for_another_site_than_it_went_to_is_pointed_out(core):
    assert "hidden.example" in record(core, headers=[("Host", "hidden.example")])[1]["note"]
    core.proxy.clear()
    assert not record(core, headers=[("Host", "T.example:443")])[1]["note"]


@pytest.mark.parametrize("path", ["//server/share/x.exe", r"\/server\share\x.exe", r"\\?\UNC\server\share\x.exe", r"\\.\C:\x.exe"])
def test_programs_on_other_computers_are_refused_however_they_are_written(core, path):
    assert Api(core).inspect_plan(path)["problem"] == "Choose a program on this computer."


def test_clearing_the_history_leaves_nothing_in_the_files(core, tmp_path):
    handler = RotatingFileHandler(tmp_path / "appinsights.log", maxBytes=2000, backupCount=1, encoding="utf-8")
    logging.getLogger().addHandler(handler)
    try:
        core.store._db.execute("PRAGMA secure_delete=OFF")       # as versions before 1.0.2 did
        core.store.add_places([(rf"c:\private-{n}.exe", f"203.0.113.{n}", 443, "tcp", f"private-{n}.example", 1, 0, 0) for n in range(200)])
        core.store._many("DELETE FROM places WHERE port=?", [(443,)])
        core.store._db.execute("PRAGMA secure_delete=ON")
        core.store.save_signature(r"c:\private.exe", "1", {"status": "Valid"})
        core.store.add_places([("x", "203.0.113.9", 443, "tcp", "private-new.example", 1, 0, 0)])
        for n in range(60):
            logging.getLogger("appinsights").error("a connection to private-%d.example was dropped", n)
        Api(core).clear_history()
        logging.getLogger("appinsights").error("still works")
        files = {path.name: path.read_bytes() for path in Path(tmp_path).glob("*.*") if path.is_file()}
        assert "history.db" in files and not [name for name, content in files.items() if b"private" in content]
        assert files["appinsights.log"].strip() == b"still works"
    finally:
        logging.getLogger().removeHandler(handler)
        handler.close()
