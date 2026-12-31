"""A small HTTP proxy, reachable only from this computer, that notes what passes through it.

Encrypted connections are opened with a certificate from ca.Authority, read, and encrypted again to the real server,
whose certificate is still checked properly. An app that refuses the certificate is left alone from then on: its
connections pass through unread, so it keeps working.
"""
from __future__ import annotations

import logging
import re
import select
import socket
import ssl
import struct
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import truststore

log = logging.getLogger("appinsights.proxy")

HEAD_LIMIT = 256 * 1024
KEEP = 2 * 1024 * 1024        # of each request body
KEEP_TOTAL = 64 * 1024 * 1024  # of all requests together, with their headers
KEEP_ADDRESS = 2000           # characters of the address, of a request that had to make room
IDLE = 600
HANG_UPS = 3
METHODS = (b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"PATC", b"OPTI")
CHUNK_SIZE = re.compile(rb"[0-9A-Fa-f]{1,15}")
HOP_HEADERS = {"proxy-connection", "proxy-authorization", "proxy-authenticate", "keep-alive"}


@dataclass
class Exchange:
    id: int
    time: float
    pid: int
    method: str
    url: str
    host: str
    port: int
    encrypted: bool
    tls: str = ""                # what the app agreed to, "TLSv1.3"
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    sent: int = 0
    cut: bool = False            # the body was longer than what was kept
    status: int = 0
    received: int = 0
    address: str = ""
    problem: str = ""


class Stream:
    def __init__(self, sock):
        self.sock = sock
        self.buffer = b""

    def fill(self) -> bool:
        data = self.sock.recv(65536)
        self.buffer += data
        return bool(data)

    def head(self) -> bytes | None:
        """Up to and including the blank line. None if the other side has nothing more to say."""
        while b"\r\n\r\n" not in self.buffer:
            if len(self.buffer) > HEAD_LIMIT:
                raise ValueError("headers too long")
            if not self.fill():
                return None
        head, self.buffer = self.buffer.split(b"\r\n\r\n", 1)
        return head + b"\r\n\r\n"

    def line(self) -> bytes:
        while b"\r\n" not in self.buffer:
            if len(self.buffer) > 65536 or not self.fill():
                raise ConnectionError("the connection ended early")
        line, self.buffer = self.buffer.split(b"\r\n", 1)
        return line + b"\r\n"

    def some(self, most: int = 65536) -> bytes:
        if not self.buffer and not self.fill():
            return b""
        data, self.buffer = self.buffer[:most], self.buffer[most:]
        return data


def weight(exchange: Exchange) -> int:
    return len(exchange.body) + len(exchange.url) + sum(len(name) + len(value) for name, value in exchange.headers)


def parse_head(head: bytes, strict: bool = False) -> tuple[str, list[tuple[str, str]]]:
    """Strict for requests: what a server could read differently must not be passed on, or an app could hide a request
    inside another one."""
    lines = head[:-4].decode("latin-1").split("\r\n")
    if strict and any(c in line for line in lines for c in "\r\n\0"):
        raise ValueError("line ending inside a header")
    headers = []
    for line in lines[1:]:
        name, colon, value = line.partition(":")
        if not colon or not name or name != name.strip():
            raise ValueError("malformed header")
        headers.append((name, value.strip()))
    return lines[0], headers


def header(headers: list[tuple[str, str]], name: str) -> str:
    return ", ".join(value for key, value in headers if key.lower() == name)


def split_host(text: str, default: int) -> tuple[str, int]:
    parts = urlsplit("//" + text)
    if not parts.hostname:
        raise ValueError("no host")
    return parts.hostname, parts.port or default


def body_length(headers: list[tuple[str, str]]) -> int | None:
    """Bytes to expect, or None for chunked."""
    coding = header(headers, "transfer-encoding").lower()
    if coding not in ("", "identity"):
        if coding.split(",")[-1].strip() != "chunked":
            raise ValueError("unclear length")
        return None
    lengths = {value for key, value in headers if key.lower() == "content-length"}
    if len(lengths) > 1 or any(not (value.isascii() and value.isdigit()) for value in lengths):
        raise ValueError("unclear length")
    return int(lengths.pop()) if lengths else 0


def relay_body(source: Stream, target, length: int | None, note) -> None:
    if length is not None:
        while length:
            data = source.some(min(length, 65536))
            if not data:
                raise ConnectionError("the connection ended early")
            length -= len(data)
            note(data)
            target.sendall(data)
        return
    while True:
        line = source.line()
        number = line.split(b";")[0].strip()
        if not CHUNK_SIZE.fullmatch(number):
            raise ValueError("unclear length")
        target.sendall(line)
        size = int(number, 16)
        if size == 0:
            while line != b"\r\n":       # trailers
                line = source.line()
                target.sendall(line)
            return
        left = size
        while left:
            data = source.some(left)
            if not data:
                raise ConnectionError("the connection ended early")
            left -= len(data)
            note(data)
            target.sendall(data)
        target.sendall(source.line())


class Frames:
    """Picks the messages an app sends out of a WebSocket connection."""

    def __init__(self):
        self._buffer = bytearray()
        self._message = bytearray()

    def feed(self, data: bytes) -> list[bytes]:
        """An app may send thousands of tiny pieces, so nothing that is already here is copied again for each."""
        self._buffer += data
        buffer, messages, start = self._buffer, [], 0
        while len(buffer) - start >= 2:
            first, second = buffer[start], buffer[start + 1]
            size, at = second & 0x7F, start + 2
            if size == 126:
                size, at = (struct.unpack_from(">H", buffer, at)[0], at + 2) if len(buffer) >= at + 2 else (0, 1 << 60)
            elif size == 127:
                size, at = (struct.unpack_from(">Q", buffer, at)[0], at + 8) if len(buffer) >= at + 8 else (0, 1 << 60)
            masked = bool(second & 0x80)
            end = at + (4 if masked else 0) + size
            if len(buffer) < end:
                if len(buffer) - start > KEEP * 2:
                    start = len(buffer)      # too large to keep; lose track rather than fill the memory
                break
            payload = bytes(buffer[end - size:end])
            if masked:
                mask = bytes(buffer[at:at + 4])
                key = int.from_bytes((mask * (size // 4 + 1))[:size], "big")
                payload = (int.from_bytes(payload, "big") ^ key).to_bytes(size, "big")
            start = end
            if first & 0x0F in (0, 1, 2):
                self._message += payload[:max(0, KEEP - len(self._message))]
                if first & 0x80:
                    messages.append(bytes(self._message))
                    self._message.clear()
        del buffer[:start]
        return messages


class Proxy:
    def __init__(self, authority, owner_of_port, on_exchange, upstream_context=None):
        """owner_of_port(port) gives the process id behind a connection; on_exchange(Exchange) gets every request."""
        self._authority = authority
        self._owner_of_port = owner_of_port
        self._on_exchange = on_exchange
        self._upstream = upstream_context or truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self._upstream.set_alpn_protocols(["http/1.1"])
        self._listener: socket.socket | None = None
        self._lock = threading.Lock()
        self._next = 1
        self.exchanges: deque[Exchange] = deque(maxlen=3000)
        self._kept = 0
        self.refused: dict[str, float] = {}      # hosts whose app didn't accept our certificate
        self._hang_ups: dict[str, int] = {}      # hosts whose app hung up without a reason, and how often
        self._readable: set[str] = set()         # hosts that have worked
        self.own_ports: set[int] = set()         # our side of connections to servers
        self.port = 0

    # ------------------------------------------------------------ starting and stopping

    def start(self) -> None:
        if self._listener is not None:
            return
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(128)
        self._listener, self.port = listener, listener.getsockname()[1]
        self._authority.withdrawn_at = f"http://127.0.0.1:{self.port}{self._authority.withdrawn_path}"
        threading.Thread(target=self._accept, args=(listener,), name="inspector", daemon=True).start()

    def stop(self) -> None:
        listener, self._listener = self._listener, None
        if listener is not None:
            listener.close()

    def clear(self) -> None:
        with self._lock:
            self.exchanges.clear()
            self._kept = 0

    def _accept(self, listener: socket.socket) -> None:
        while True:
            try:
                client, (_, port) = listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(client, port), daemon=True).start()

    # ------------------------------------------------------------ one connection from an app

    def _serve(self, client: socket.socket, port: int) -> None:
        connection = _Connection(self, client, self._owner_of_port(port))
        try:
            client.settimeout(IDLE)
            connection.run()
        except (OSError, ValueError, ssl.SSLError) as exc:
            log.debug("connection ended: %r", exc)
        except Exception:
            log.exception("inspector connection failed")
        finally:
            connection.close()

    def record(self, exchange: Exchange) -> None:
        with self._lock:
            if len(self.exchanges) == self.exchanges.maxlen:
                self._kept -= weight(self.exchanges[0])
            self.exchanges.append(exchange)
            self._kept += weight(exchange)
            for old in self.exchanges:
                if self._kept <= KEEP_TOTAL:
                    break
                self._kept -= weight(old)
                old.body, old.headers, old.url, old.cut = b"", [], old.url[:KEEP_ADDRESS], True
                self._kept += weight(old)
        self._on_exchange(exchange)

    def forget_refusals(self) -> None:
        self.refused.clear()
        self._hang_ups.clear()

    def worked(self, host: str) -> None:
        self._readable.add(host)
        self._hang_ups.pop(host, None)

    def is_refusal(self, host: str, exc: Exception | None) -> bool:
        """Whether a failed start means the app won't have our certificate. Browsers also open spare connections and
        drop them, which looks the same as an app that hangs up without saying why. So that only counts after a few
        times, for a host that never worked."""
        if "ALERT" in (getattr(exc, "reason", None) or ""):
            return True
        if host in self._readable:
            return False
        self._hang_ups[host] = self._hang_ups.get(host, 0) + 1
        return self._hang_ups[host] >= HANG_UPS

    def new_exchange(self, **values) -> Exchange:
        with self._lock:
            number, self._next = self._next, self._next + 1
        return Exchange(id=number, time=time.time(), **values)

    def connect(self, host: str, port: int) -> socket.socket:
        sock = connect_any(host, port)
        sock.settimeout(IDLE)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.own_ports.add(sock.getsockname()[1])
        return sock

    def secure(self, sock: socket.socket, host: str) -> ssl.SSLSocket:
        return self._upstream.wrap_socket(sock, server_hostname=host)


class _Connection:
    def __init__(self, proxy: Proxy, client: socket.socket, pid: int):
        self.proxy, self.client, self.pid = proxy, client, pid
        self.server = None
        self.server_stream: Stream | None = None
        self.server_for: tuple | None = None
        self.address = ""

    def close(self) -> None:
        self._drop_server()
        try:
            self.client.close()
        except OSError:
            pass

    def _drop_server(self) -> None:
        if self.server is not None:
            try:
                self.proxy.own_ports.discard(self.server.getsockname()[1])
            except OSError:
                pass
            self.server.close()
        self.server = self.server_stream = self.server_for = None

    def _reply(self, status: str, content: str | bytes, kind: str = "text/plain; charset=utf-8") -> None:
        body = content.encode() if isinstance(content, str) else content
        self.client.sendall(f"HTTP/1.1 {status}\r\nContent-Type: {kind}\r\n"
                            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)

    def run(self) -> None:
        stream = Stream(self.client)
        head = stream.head()
        if head is None:
            return
        line, headers = parse_head(head, strict=True)
        parts = line.split(" ")
        if len(parts) != 3:
            raise ValueError("not HTTP")
        if parts[0] != "CONNECT":
            if parts[1] == self.proxy._authority.withdrawn_path:
                self._reply("200 OK", self.proxy._authority.withdrawn, "application/pkix-crl")
                return
            if not parts[1].lower().startswith("http://"):
                self._reply("400 Bad Request", "This is the AppInsights inspector. It only answers apps started from AppInsights.")
                return
            self._requests(stream, None, "", (head, line, headers))
            return
        host, port = split_host(parts[1], 443)
        self.client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        self._tunnel(host.lower(), port)

    def _tunnel(self, host: str, port: int) -> None:
        ready, _, _ = select.select([self.client], [], [], 3)
        first = self.client.recv(4, socket.MSG_PEEK) if ready else b""
        if ready and not first:
            return
        if first in METHODS:        # an ordinary, unencrypted request: some apps tunnel those too
            stream = Stream(self.client)
            head = stream.head()
            if head is not None:
                line, headers = parse_head(head, strict=True)
                self._requests(stream, (host, port, False), "", (head, line, headers))
            return
        if first[:1] != b"\x16" or host in self.proxy.refused:       # not TLS, or an app that wouldn't have it
            self._pass_through(host, port, first[:1] == b"\x16")
            return
        try:
            secure = self.proxy._authority.context_for(host).wrap_socket(self.client, server_side=True)
        except (ssl.SSLError, ConnectionError) as exc:
            self._not_started(host, port, exc)
            return
        self.client = secure
        stream, began = Stream(secure), time.monotonic()
        try:
            head = stream.head()
        except (ssl.SSLError, ConnectionError) as exc:     # with TLS 1.3 the refusal arrives after the handshake
            self._not_started(host, port, exc)
            return
        if head is None:
            if time.monotonic() - began < 2:        # a spare connection is usually kept for longer
                self._not_started(host, port, None)
        else:
            self.proxy.worked(host)
            line, headers = parse_head(head, strict=True)
            self._requests(stream, (host, port, True), secure.version() or "", (head, line, headers))

    def _not_started(self, host: str, port: int, exc: Exception | None) -> None:
        if not self.proxy.is_refusal(host, exc):
            log.info("a connection to %s was dropped before it was used: %r", host, exc)
            if isinstance(exc, (ssl.SSLEOFError, ConnectionResetError)) and host not in self.proxy._readable:
                # Programs that use Windows' own encryption, such as Git, turn a certificate down without a word. Others
                # do give the reason, but close with our reply half read, and then Windows often throws the reason away.
                self.proxy.record(self.proxy.new_exchange(
                    pid=self.pid, method="", url=f"https://{host}/", host=host, port=port, encrypted=True,
                    problem="The app hung up before sending anything. It may not accept the inspection certificate: "
                            "trusting it, below, helps with some apps."))
            return
        log.info("%s refused inspection: %r", host, exc)
        self.proxy.refused[host] = time.time()
        self.proxy.record(self.proxy.new_exchange(
            pid=self.pid, method="", url=f"https://{host}/", host=host, port=port, encrypted=True,
            problem="The app didn't accept the inspection certificate, so what it sends here can't be read. It connects "
                    "directly from now on. Trusting the certificate, below, helps with some apps."))

    def _pass_through(self, host: str, port: int, encrypted: bool) -> None:
        exchange = self.proxy.new_exchange(pid=self.pid, method="", url=f"{host}:{port}", host=host, port=port,
                                           encrypted=encrypted)
        try:
            self.server = self.proxy.connect(host, port)
            exchange.address = self.server.getpeername()[0]
            exchange.sent, exchange.received = relay_both(self.client, self.server)
        except OSError as exc:
            exchange.problem = f"Could not connect: {exc.strerror or exc}"
        if host in self.proxy.refused:
            exchange.problem = exchange.problem or "Not readable: the app didn't accept the inspection certificate."
        elif not exchange.problem:
            exchange.problem = "Not a web request, so only its size is known."
        self.proxy.record(exchange)

    # ------------------------------------------------------------ requests

    def _requests(self, stream: Stream, tunnel: tuple[str, int, bool] | None, tls: str, first) -> None:
        while True:
            if first is not None:
                (head, line, headers), first = first, None
            else:
                head = stream.head()
                if head is None:
                    return
                line, headers = parse_head(head, strict=True)
            method, target, version = line.split(" ")
            encrypted = False
            if tunnel:
                host, port, encrypted = tunnel
                path = target if target.startswith("/") else (urlsplit(target).path or "/")
                shown = host if port == (443 if encrypted else 80) else f"{host}:{port}"
                url = f"{'https' if encrypted else 'http'}://{shown}{path}"
            else:
                parts = urlsplit(target)
                host, port = split_host(parts.netloc, 80)
                path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
                url = target
            exchange = self.proxy.new_exchange(pid=self.pid, method=method, url=url, host=host, port=port,
                                               encrypted=encrypted, tls=tls, headers=headers)
            again = False
            try:
                again = self._forward(stream, exchange, path, version)
            except ssl.SSLCertVerificationError as exc:
                exchange.problem = f"Stopped: the server's certificate is not valid ({exc.verify_message})."
                self._reply("502 Bad Gateway", exchange.problem)
            except OSError as exc:
                exchange.problem = exchange.problem or ("The connection closed before the whole answer had arrived." if exchange.status
                                                        else f"The connection failed: {exc.strerror or exc}")
                if not exchange.status:
                    try:
                        self._reply("502 Bad Gateway", exchange.problem)
                    except OSError:
                        pass
            finally:
                if exchange.status != 101:      # those are recorded when they open
                    self.proxy.record(exchange)
            if not again:
                return

    def _server(self, host: str, port: int, secure: bool) -> Stream:
        if self.server_for == (host, port, secure):
            if self.server_stream.buffer == b"" and not select.select([self.server], [], [], 0)[0]:
                return self.server_stream
        self._drop_server()
        self.server = self.proxy.connect(host, port)
        self.address = self.server.getpeername()[0]
        if secure:
            self.server = self.proxy.secure(self.server, host)
        self.server_stream, self.server_for = Stream(self.server), (host, port, secure)
        return self.server_stream

    def _forward(self, stream: Stream, exchange: Exchange, path: str, version: str) -> bool:
        headers = exchange.headers
        length = body_length(headers)
        websocket = "websocket" in header(headers, "upgrade").lower()
        server = self._server(exchange.host, exchange.port, exchange.encrypted)
        exchange.address = self.address

        drop = HOP_HEADERS | {"expect"} | ({"sec-websocket-extensions"} if websocket else set())   # so messages stay readable
        if length is None:
            drop = drop | {"content-length"}        # two answers to how long it is: servers differ in which they believe
        lines = [f"{exchange.method} {path} {version}"] + [f"{k}: {v}" for k, v in headers if k.lower() not in drop]
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        exchange.sent = len(head)
        body = bytearray()

        def note(data: bytes) -> None:
            exchange.sent += len(data)
            body.extend(data[:max(0, KEEP - len(body))])

        server.sock.sendall(head)
        if "100-continue" in header(headers, "expect").lower():
            self.client.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
        try:
            relay_body(stream, server.sock, length, note)
        finally:
            exchange.body, exchange.cut = bytes(body), exchange.sent - len(head) > len(body)

        while True:
            answer = server.head()
            if answer is None:
                raise ConnectionError("the server closed the connection without answering")
            status_line, answer_headers = parse_head(answer)
            exchange.status = int(status_line.split(" ")[1])
            exchange.received += len(answer)
            self.client.sendall(answer)
            if exchange.status == 101:
                self._messages(stream, server, exchange)
                return False
            if exchange.status >= 200:
                break

        def count(data: bytes) -> None:
            exchange.received += len(data)

        ending = "close" in header(answer_headers, "connection").lower() or status_line.startswith("HTTP/1.0")
        if exchange.method != "HEAD" and exchange.status not in (204, 304):
            known = header(answer_headers, "content-length") or "chunked" in header(answer_headers, "transfer-encoding").lower()
            if known:
                relay_body(server, self.client, body_length(answer_headers), count)
            else:
                while data := server.some():
                    count(data)
                    self.client.sendall(data)
                return False
        if ending:
            self._drop_server()
        return not ending and "close" not in header(headers, "connection").lower() and version != "HTTP/1.0"

    def _messages(self, stream: Stream, server: Stream, exchange: Exchange) -> None:
        self.proxy.record(exchange)
        frames = Frames()

        def sent(data: bytes) -> None:
            for message in frames.feed(data):
                self.proxy.record(self.proxy.new_exchange(
                    pid=self.pid, method="MESSAGE", url=exchange.url, host=exchange.host, port=exchange.port,
                    encrypted=exchange.encrypted, tls=exchange.tls, body=message, sent=len(message),
                    address=exchange.address, status=101))

        if server.buffer:
            self.client.sendall(server.buffer)
        if stream.buffer:
            sent(stream.buffer)
            server.sock.sendall(stream.buffer)
        relay_both(self.client, server.sock, sent)


def connect_any(host: str, port: int) -> socket.socket:
    """Tries each address of the host. A dead one, often IPv6, only costs a moment."""
    places = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    problem: OSError | None = None
    for number, (family, kind, protocol, _, address) in enumerate(places, 1):
        sock = socket.socket(family, kind, protocol)
        sock.settimeout(20 if number == len(places) else 2)
        try:
            sock.connect(address)
            return sock
        except OSError as exc:
            problem = exc
            sock.close()
    raise problem or OSError(f"{host} has no address")


def relay_both(client, server, on_sent=lambda data: None) -> tuple[int, int]:
    """Copies both ways until either side is done. One thread, because one TLS connection can't be used from two."""
    totals = {client: 0, server: 0}
    other = {client: server, server: client}
    open_ends = [client, server]
    while open_ends:
        waiting = [s for s in open_ends if isinstance(s, ssl.SSLSocket) and s.pending()]
        ready = waiting or select.select(open_ends, [], [], IDLE)[0]
        if not ready:
            break
        for source in ready:
            source.setblocking(False)
            try:
                data = source.recv(65536)
            except (ssl.SSLWantReadError, BlockingIOError):
                continue
            except (OSError, ssl.SSLError):
                return totals[client], totals[server]
            finally:
                source.settimeout(IDLE)
            if not data:
                if isinstance(source, ssl.SSLSocket) or isinstance(other[source], ssl.SSLSocket):
                    return totals[client], totals[server]
                open_ends.remove(source)
                try:
                    other[source].shutdown(socket.SHUT_WR)
                except OSError:
                    return totals[client], totals[server]
                continue
            totals[source] += len(data)
            if source is client:
                on_sent(data)
            try:
                other[source].sendall(data)
            except OSError:
                return totals[client], totals[server]
    return totals[client], totals[server]
