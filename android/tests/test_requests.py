"""Finding requests in what an app sends unencrypted. Anything can be in there, so nothing may make it fail."""
import random

import pytest

from plain import KEEP, Reader

GET = b"GET /a?b=1 HTTP/1.1\r\nHost: shop.example\r\nUser-Agent: Shop\r\n\r\n"
POST = b"POST http://shop.example:8080/form HTTP/1.1\r\nHost: shop.example:8080\r\nContent-Length: 11\r\n\r\nname=Thandi"
CHUNKED = b"POST /up HTTP/1.1\r\nHost: shop.example\r\nTransfer-Encoding: chunked\r\n\r\n4;note=1\r\nname\r\n7\r\n=Thandi\r\n0\r\nLater: yes\r\n\r\n"


def read(*pieces, end=False):
    reader = Reader("192.0.2.7", 80)
    found = [request for piece in pieces for request in reader.feed(piece)]
    return found + (reader.end() if end else []), reader


def test_requests_one_after_the_other():
    found, reader = read(GET + POST + CHUNKED + GET)
    assert [(r.method, r.url, r.body) for r in found] == [
        ("GET", "http://shop.example/a?b=1", b""), ("POST", "http://shop.example:8080/form", b"name=Thandi"), ("POST", "http://shop.example/up", b"name=Thandi"), ("GET", "http://shop.example/a?b=1", b"")]
    assert not reader.lost and all(r.address == "192.0.2.7" and not r.encrypted and not r.cut for r in found)
    assert found[0].headers == [("Host", "shop.example"), ("User-Agent", "Shop")] and found[0].sent == len(GET)


def test_the_same_in_any_pieces():
    everything = GET + POST + CHUNKED + GET
    whole = [(r.method, r.url, r.body, r.sent) for r in read(everything)[0]]
    assert [(r.method, r.url, r.body, r.sent) for r in read(*(bytes([b]) for b in everything))[0]] == whole
    luck = random.Random(4)
    for _ in range(200):
        cuts = sorted(luck.sample(range(1, len(everything)), 5))
        assert [(r.method, r.url, r.body, r.sent) for r in read(*(everything[a:b] for a, b in zip([0, *cuts], [*cuts, len(everything)])))[0]] == whole


def test_a_request_without_an_end():
    assert read(POST[:-3])[0] == []
    found, reader = read(POST[:-3], end=True)
    assert [(r.body, r.cut) for r in found] == [(b"name=Tha", True)] and reader.lost
    assert read(GET[:-5], end=True)[0] == []


def test_large_contents_are_cut():
    found, reader = read(b"PUT /big HTTP/1.1\r\nHost: shop.example\r\nContent-Length: 3000000\r\n\r\n", b"x" * 3_000_000, GET)
    assert len(found) == 2 and len(found[0].body) == KEEP and found[0].cut and found[0].sent > 3_000_000
    assert not reader._buffer


def test_what_comes_after_an_upgrade_is_not_a_request():
    found, reader = read(b"GET /chat HTTP/1.1\r\nHost: shop.example\r\nUpgrade: websocket\r\n\r\n", b"\x81\x05hello" + GET)
    assert len(found) == 1 and reader.lost


@pytest.mark.parametrize("bad", [
    b"HELLO there\r\n\r\n", b"GET / HTTP/1.1\r\nno colon\r\n\r\n", b"POST / HTTP/1.1\r\nContent-Length: -5\r\n\r\n", b"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n12345",
    b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n" + b"f" * 40 + b"\r\n", b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n",
    b"GET /" + b"a" * 300_000, b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabcd"])
def test_what_makes_no_sense_ends_the_reading(bad):
    _, reader = read(bad, GET)
    assert reader.lost and not reader._buffer and reader.feed(GET) == [] and reader.end() == []


def test_the_address_is_used_when_no_site_is_named():
    assert read(b"GET /x HTTP/1.0\r\n\r\n")[0][0].url == "http://192.0.2.7/x"
    reader = Reader("2001:db8::7", 8080)
    assert reader.feed(b"GET x HTTP/1.1\r\nHost: [bad\r\n\r\n")[0].url == "http://[2001:db8::7]:8080/x"


def test_noise_never_fails():
    luck = random.Random(9)
    for _ in range(3000):
        noise = bytearray(random.Random(luck.random()).choice([GET, POST, CHUNKED]) * 2)
        for _ in range(luck.randrange(1, 9)):
            noise[luck.randrange(len(noise))] = luck.randrange(256)
        cut = luck.randrange(len(noise))
        read(bytes(noise[:cut]), bytes(noise[cut:]), end=True)
