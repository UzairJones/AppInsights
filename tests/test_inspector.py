"""The proxy, between a real client and a real server, both on this computer."""
import gzip
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from appinsights.inspect import launch
from appinsights.inspect.ca import Authority, TrustStore
from appinsights.inspect.proxy import Frames, Proxy, body_length, parse_head


class Site(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path == "/chunked":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
            return
        if self.path == "/until-close":
            self.send_response(200)
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"x" * 100000)
            self.close_connection = True
            return
        if self.path == "/socket":
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("X-Extensions", self.headers.get("Sec-WebSocket-Extensions", "none"))
            self.end_headers()
            self.wfile.write(b"\x81\x02hi" + self.rfile.read(11))
            self.close_connection = True
            return
        self._answer(self.path.encode())

    def do_POST(self):
        if "chunked" in self.headers.get("Transfer-Encoding", ""):
            body = b""
            while size := int(self.rfile.readline(), 16):
                body += self.rfile.read(size)
                self.rfile.readline()
            self.rfile.readline()
        else:
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self._answer(json.dumps({"got": len(body), "headers": list(self.headers.keys())}).encode())

    def _answer(self, body):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def site_authority():
    return Authority()      # stands in for the real certificate authorities


class Server(ThreadingHTTPServer):
    address_family = socket.AF_INET6        # and IPv4 too: Windows waits two seconds before giving up on either

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


@pytest.fixture(scope="module")
def sites(site_authority):
    plain = Server(("::", 0), Site)
    secure = Server(("::", 0), Site)
    secure.socket = site_authority.context_for("localhost").wrap_socket(secure.socket, server_side=True)
    for server in (plain, secure):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    yield plain.server_port, secure.server_port
    plain.shutdown()
    secure.shutdown()


@pytest.fixture
def proxy(site_authority):
    seen = []
    upstream = ssl.create_default_context(cadata=site_authority.pem.decode())
    proxy = Proxy(Authority(), lambda port: 4321, seen.append, upstream)
    proxy.seen = seen
    proxy.start()
    yield proxy
    proxy.stop()


def opener(proxy, trusted=True):
    context = ssl.create_default_context(cadata=proxy._authority.pem.decode()) if trusted else ssl.create_default_context()
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{proxy.port}", "https": f"http://127.0.0.1:{proxy.port}"}),
        urllib.request.HTTPSHandler(context=context))


def wait_for(proxy, count):
    until = time.time() + 5
    while len(proxy.seen) < count and time.time() < until:
        time.sleep(0.01)
    return proxy.seen


def test_reads_encrypted_requests(proxy, sites):
    body = gzip.compress(b'{"machine": "abc"}')
    request = urllib.request.Request(f"https://localhost:{sites[1]}/v1/track?id=7", data=body, headers={"Content-Encoding": "gzip"})
    assert json.load(opener(proxy).open(request, timeout=10))["got"] == len(body)
    [seen] = wait_for(proxy, 1)
    assert (seen.method, seen.url, seen.status, seen.pid) == ("POST", f"https://localhost:{sites[1]}/v1/track?id=7", 200, 4321)
    assert seen.body == body and seen.encrypted and seen.tls == "TLSv1.3"
    assert seen.sent > len(body)


def test_reads_plain_requests_and_keeps_answers_intact(proxy, sites):
    web = opener(proxy)
    assert web.open(f"http://localhost:{sites[0]}/a?b=c", timeout=10).read() == b"/a?b=c"
    assert web.open(f"http://localhost:{sites[0]}/chunked", timeout=10).read() == b"hello world"
    assert len(web.open(f"https://localhost:{sites[1]}/until-close", timeout=10).read()) == 100000
    assert [e.encrypted for e in wait_for(proxy, 3)] == [False, False, True]


def read_until(sock, ending):
    got = b""
    while ending not in got:
        data = sock.recv(4000)
        assert data, got
        got += data
    return got


def raw_tunnel(proxy, port):
    sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
    sock.sendall(f"CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
    assert sock.recv(1000).startswith(b"HTTP/1.1 200")
    return ssl.create_default_context(cadata=proxy._authority.pem.decode()).wrap_socket(sock, server_hostname="localhost")


def test_several_requests_on_one_connection_and_chunked_uploads(proxy, sites):
    with raw_tunnel(proxy, sites[1]) as sock:
        sock.sendall(b"POST /1 HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n")
        assert sock.recv(1000).startswith(b"HTTP/1.1 100")
        sock.sendall(b"3\r\nabc\r\n4\r\ndefg\r\n0\r\n\r\n")
        assert b'"got": 7' in read_until(sock, b"}")
        sock.sendall(b"GET /2 HTTP/1.1\r\nHost: x\r\n\r\n")
        assert read_until(sock, b"/2")
    first, second = wait_for(proxy, 2)
    assert first.body == b"abcdefg" and second.url.endswith("/2")


def test_reads_unencrypted_requests_that_were_tunnelled(proxy, sites):
    with socket.create_connection(("127.0.0.1", proxy.port), timeout=10) as sock:
        sock.sendall(f"CONNECT localhost:{sites[0]} HTTP/1.1\r\n\r\n".encode())
        read_until(sock, b"\r\n\r\n")
        sock.sendall(b"POST /plain HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc")
        read_until(sock, b"}")
    [seen] = wait_for(proxy, 1)
    assert (seen.url, seen.body, seen.encrypted, seen.tls) == (f"http://localhost:{sites[0]}/plain", b"abc", False, "")


def test_reads_websocket_messages(proxy, sites):
    message, mask = b"hello", b"\x01\x02\x03\x04"
    frame = b"\x81" + bytes([0x80 | len(message)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(message))
    with raw_tunnel(proxy, sites[1]) as sock:
        sock.sendall(b"GET /socket HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                     b"Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n")
        answer = read_until(sock, b"\r\n\r\n")
        assert b" 101 " in answer and b"X-Extensions: none" in answer
        sock.sendall(frame)
        read_until(sock, frame)
    opened, sent = wait_for(proxy, 2)
    assert opened.status == 101 and sent.body == b"hello"


def test_websocket_frames_in_pieces():
    frames, long = Frames(), b"z" * 70000
    data = b"\x01\x81\0\0\0\0a" + b"\x80\x81\0\0\0\0b" + b"\x89\x80\0\0\0\0" + b"\x82\xff" + struct.pack(">Q", len(long)) + b"\0\0\0\0" + long
    messages = [m for i in range(0, len(data), 777) for m in frames.feed(data[i:i + 777])]
    assert messages == [b"ab", long]


def test_an_app_that_refuses_the_certificate_keeps_working(proxy, sites, site_authority):
    """It trusts only the site's real certificate, like an app with pinning."""
    pinned = urllib.request.build_opener(
        urllib.request.ProxyHandler({"https": f"http://127.0.0.1:{proxy.port}"}),
        urllib.request.HTTPSHandler(context=ssl.create_default_context(cadata=site_authority.pem.decode())))
    with pytest.raises(OSError):
        pinned.open(f"https://localhost:{sites[1]}/x", timeout=10)
    assert "accept the inspection certificate" in wait_for(proxy, 1)[0].problem     # said the first time
    for _ in range(3):      # Windows may have lost the app's reason, and then it takes a few tries to be sure
        try:
            assert pinned.open(f"https://localhost:{sites[1]}/x", timeout=10).read() == b"/x"
            break
        except OSError:
            continue
    else:
        pytest.fail("the app never got through")
    assert "localhost" in proxy.refused


def hang_up(proxy, port):
    """Starts an encrypted connection and drops it halfway, without a reason."""
    sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
    sock.sendall(f"CONNECT localhost:{port} HTTP/1.1\r\n\r\n".encode())
    read_until(sock, b"\r\n\r\n")
    sock.sendall(b"\x16\x03\x01\x02\x00\x01")
    sock.shutdown(socket.SHUT_WR)
    while True:             # until the proxy has dealt with it and closed its side
        try:
            if not sock.recv(4000):
                break
        except OSError:
            break
    sock.close()


def test_a_dropped_spare_connection_is_not_a_refusal(proxy, sites):
    hang_up(proxy, sites[1])
    hang_up(proxy, sites[1])
    assert not proxy.refused
    assert opener(proxy).open(f"https://localhost:{sites[1]}/x", timeout=10).read() == b"/x"
    for _ in range(4):
        hang_up(proxy, sites[1])        # once a site works, any number of them is fine
    assert not proxy.refused
    assert ["may not accept" in e.problem for e in proxy.seen] == [True, True, False]


@pytest.mark.skipif(not os.path.exists(r"C:\Windows\System32\curl.exe"), reason="needs Windows' own curl")
def test_windows_own_encryption_accepts_a_trusted_certificate(proxy, sites, tmp_path):
    """It also asks whether the certificate was withdrawn, and refuses if nobody answers."""
    own, _ = proxy._authority.write_files(tmp_path)
    done = subprocess.run([r"C:\Windows\System32\curl.exe", "-sS", "--noproxy", "", "-x", f"http://127.0.0.1:{proxy.port}",
                           "--cacert", str(own), f"https://localhost:{sites[1]}/from-windows"], timeout=30, capture_output=True)
    assert (done.returncode, done.stdout) == (0, b"/from-windows"), done.stderr
    assert wait_for(proxy, 1)[0].url.endswith("/from-windows")


@pytest.mark.skipif(not os.path.exists(r"C:\Windows\System32\curl.exe"), reason="needs Windows' own curl")
def test_a_program_using_windows_encryption_is_reported_the_first_time(proxy, sites):
    subprocess.run([r"C:\Windows\System32\curl.exe", "-s", "--noproxy", "", "-x", f"http://127.0.0.1:{proxy.port}",
                    f"https://localhost:{sites[1]}/"], timeout=20)
    assert "certificate" in wait_for(proxy, 1)[0].problem


def test_an_app_that_keeps_hanging_up_is_left_alone(proxy, sites):
    for _ in range(3):
        hang_up(proxy, sites[1])
    assert "didn't accept" in wait_for(proxy, 3)[2].problem and "localhost" in proxy.refused
    proxy.forget_refusals()
    assert not proxy.refused


def test_a_server_with_a_bad_certificate_is_not_hidden_from_the_app(sites):
    seen = []
    proxy = Proxy(Authority(), lambda port: 1, seen.append)      # the real list of authorities doesn't know this site
    proxy.seen = seen
    proxy.start()
    try:
        with pytest.raises(urllib.error.HTTPError) as error:
            opener(proxy).open(f"https://localhost:{sites[1]}/", timeout=10)
        assert error.value.code == 502
        assert "not valid" in wait_for(proxy, 1)[0].problem and not seen[0].status
    finally:
        proxy.stop()


def test_only_listens_on_this_computer_and_ignores_ordinary_requests(proxy):
    assert proxy._listener.getsockname()[0] == "127.0.0.1"
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"http://127.0.0.1:{proxy.port}/", timeout=10)
    assert error.value.code == 400


def test_refuses_unclear_requests():
    with pytest.raises(ValueError):
        body_length([("Content-Length", "5"), ("Content-Length", "6")])
    with pytest.raises(ValueError):
        parse_head(b"GET / HTTP/1.1\r\nHost : x\r\n\r\n")


# ---------------------------------------------------------------- certificates

def test_no_private_key_is_left_on_disk(tmp_path, monkeypatch):
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    authority = Authority()
    authority.context_for("example.com")
    assert list(tmp_path.iterdir()) == []
    own, bundle = authority.write_files(tmp_path / "out")
    assert b"PRIVATE" not in own.read_bytes() + bundle.read_bytes()
    assert bundle.read_bytes().count(b"BEGIN CERTIFICATE") > 10


def test_trust_can_be_given_and_taken_back():
    """In a store of our own: the real one makes Windows ask the user."""
    store = TrustStore("AppInsightsTest")
    try:
        assert store.list() == []
        first, second = Authority(), Authority()
        assert store.add(first.der) and store.add(second.der)
        assert sorted(store.list()) == sorted([first.der, second.der])
        assert store.remove_all() and store.list() == []
    finally:
        import winreg
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\SystemCertificates\AppInsightsTest\Certificates")
        for name in ("CRLs", "CTLs"):
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, rf"Software\Microsoft\SystemCertificates\AppInsightsTest\{name}")
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\SystemCertificates\AppInsightsTest")


# ---------------------------------------------------------------- starting programs

def test_what_programs_are_told(tmp_path):
    env = launch.environment({"PATH": "x", "_PYI_ARCHIVE_FILE": "y"}, 5000, tmp_path / "a", tmp_path / "b")
    assert env["HTTPS_PROXY"] == "http://127.0.0.1:5000" and env["PATH"] == "x" and "_PYI_ARCHIVE_FILE" not in env
    assert launch.arguments("other", 1, "h", tmp_path) == []
    assert not any("user-data-dir" in a for a in launch.arguments("electron", 1, "h", tmp_path))
    assert any("user-data-dir" in a for a in launch.arguments("browser", 1, "h", tmp_path))
    for program in (str(tmp_path / "missing.exe"), str(tmp_path)):
        with pytest.raises(launch.CannotInspect):
            launch.plan(program)


@pytest.mark.skipif(not shutil.which("node"), reason="needs Node.js")
def test_a_started_program_is_read_without_changing_the_computer(proxy, sites, tmp_path):
    own, bundle = proxy._authority.write_files(tmp_path)
    script = tmp_path / "send.js"
    script.write_text(f"fetch('https://localhost:{sites[1]}/from-node', {{method: 'POST', body: 'hi'}}).then(r => r.text())")
    env = launch.environment(dict(os.environ), proxy.port, own, bundle)
    env["NO_PROXY"] = ""        # the test site is on this computer, which is normally left out
    subprocess.run([shutil.which("node"), str(script)], env=env, timeout=30, check=True)
    assert wait_for(proxy, 1)[0].url.endswith("/from-node") and proxy.seen[0].body == b"hi"


def test_a_browser_opened_from_here_closes_and_leaves_nothing_behind(tmp_path, monkeypatch):
    """With a stand-in that has a window and keeps a file open, as a browser does."""
    pytest.importorskip("tkinter")
    monkeypatch.setattr(launch, "BROWSERS", {Path(sys.executable).name.lower()})
    folder, other = tmp_path / "one", tmp_path / "another"
    started = []
    for place in (folder, other):
        (place / "chrome").mkdir(parents=True)
        (place / "chrome" / "Cookies").write_text("secret")
        started.append(subprocess.Popen([sys.executable, "-c", "import sys, tkinter\nkept = open(sys.argv[1] + '/chrome/Cookies')\nwindow = tkinter.Tk()\n"
                                         "window.geometry('200x100+-3000+-3000')\nwindow.update()\nprint('open', flush=True)\nwindow.mainloop()", str(place)],
                                        stdout=subprocess.PIPE))
    try:
        assert all(program.stdout.readline().strip() == b"open" for program in started)
        assert not launch.delete(folder) and (folder / "chrome" / "Cookies").read_text() == "secret"      # still in use: untouched
        assert launch.close_browsers(folder) and started[0].wait(5) == 0
        assert [p.name for p in tmp_path.iterdir()] == ["another"] and started[1].poll() is None          # other windows stay open
        assert launch.close_browsers(other) and launch.close_browsers(other) and not list(tmp_path.iterdir())
    finally:
        for program in started:
            program.kill()
