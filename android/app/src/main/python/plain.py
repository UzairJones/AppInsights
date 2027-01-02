"""Finds the web requests in what an app sends without encryption."""
from __future__ import annotations

import time

from appinsights.message import CHUNK_SIZE, METHODS, Exchange, body_length, header, parse_head, split_host

HEAD_LIMIT, LINE_LIMIT = 256 * 1024, 64 * 1024
KEEP = 1024 * 1024          # of the contents of each request


class Reader:
    """One connection. Gets what the app sends piece by piece, and gives a request when it has all of it."""

    def __init__(self, address: str, port: int):
        self.address, self.port = address, port
        self.lost = False               # it stopped making sense, or it isn't requests any more
        self._buffer = bytearray()
        self._request: Exchange | None = None
        self._body = bytearray()
        self._done: list[Exchange] = []
        self._work = self._read()
        next(self._work)

    def feed(self, data: bytes) -> list[Exchange]:
        if not self.lost:
            self._buffer += data
            try:
                next(self._work)
            except (StopIteration, ValueError):
                self._give_up()
        done, self._done = self._done, []
        return done

    def end(self) -> list[Exchange]:
        """Nothing more will come: gives whatever there is of the last request."""
        self._give_up()
        done, self._done = self._done, []
        return done

    def _give_up(self) -> None:
        self.lost = True
        self._buffer.clear()
        if self._request is not None:
            self._request.cut = True
            self._finish()

    # These stop wherever something is still to come, and go on from there

    def _read(self):
        while True:
            head = (yield from self._until(b"\r\n\r\n", HEAD_LIMIT)).lstrip(b"\r\n") + b"\r\n\r\n"
            if not head.startswith(METHODS):
                raise ValueError("not a request")
            length = self._begin(head)
            if length is not None:
                yield from self._keep(length)
            else:
                while size := (yield from self._size()):
                    yield from self._keep(size)
                    yield from self._until(b"\r\n", 2)
                while (yield from self._until(b"\r\n", LINE_LIMIT)):
                    pass                # notes after the contents
            other = header(self._request.headers, "upgrade")
            self._finish()
            if other:                   # from here on it's something else, such as messages back and forth
                return

    def _until(self, mark: bytes, limit: int):
        """What comes before the mark."""
        searched = 0
        while (end := self._buffer.find(mark, searched)) < 0:
            if len(self._buffer) > limit + len(mark):
                raise ValueError("too long")
            searched = max(0, len(self._buffer) - len(mark) + 1)
            yield
        found = bytes(self._buffer[:end])
        del self._buffer[:end + len(mark)]
        return found

    def _size(self):
        number = (yield from self._until(b"\r\n", LINE_LIMIT)).split(b";")[0].strip()
        if not CHUNK_SIZE.fullmatch(number):
            raise ValueError("unclear length")
        return int(number, 16)

    def _keep(self, left: int):
        request = self._request
        while left:
            if not self._buffer:
                yield
                continue
            piece = bytes(self._buffer[:left])
            del self._buffer[:len(piece)]
            left -= len(piece)
            request.sent += len(piece)
            request.cut |= len(self._body) + len(piece) > KEEP
            self._body += piece[:KEEP - len(self._body)]

    def _begin(self, head: bytes) -> int | None:
        line, headers = parse_head(head)
        method, _, target = line.partition(" ")
        target = target.rpartition(" ")[0] or target
        try:
            host, port = split_host(header(headers, "host"), 80)
        except ValueError:
            host, port = self.address, self.port
        place = f"[{host}]" if ":" in host else host
        place += "" if port == 80 else f":{port}"
        url = target if target.lower().startswith("http://") else f"http://{place}{'' if target.startswith('/') else '/'}{target}"
        self._request = Exchange(id=0, time=time.time(), pid=0, method=method, url=url, host=host, port=self.port, encrypted=False,
                                 headers=headers, address=self.address, sent=len(head))
        return body_length(headers)

    def _finish(self) -> None:
        self._request.body = bytes(self._body)
        self._body.clear()
        self._done.append(self._request)
        self._request = None
