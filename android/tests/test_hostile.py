"""What an app could send to make AppInsights slow, full or wrong. Nothing of it may break the watching of the others."""
import base64
import gzip
import json
import random
import time
import zlib

import pytest

from test_phone import ask, row, seen, tell

PHONE = 6               # times slower than this computer, about


def request(body=b"", head=b"", method=b"POST", target=b"/x"):
    return method + b" " + target + b" HTTP/1.1\r\nHost: t.example\r\n" + head + b"Content-Length: %d\r\n\r\n" % len(body) + body


def say(main, *pieces, number=7, owner=10102):
    """An app sends this. Gives the seconds it took."""
    tell(main, seen(number, owner, port=80, kind="http"))
    begin = time.perf_counter()
    for piece in pieces:
        main.plain(number, piece, False)
    tell(main, seen(number, owner, port=80, kind="http", is_open=False))
    main.settle()
    return time.perf_counter() - begin


def still_works(main):
    say(main, request(b'{"email":"thandi@example.co.za"}', b"Content-Type: application/json\r\n"), number=99, owner=10101)
    newest = ask(main, "requests")[0]
    assert newest["name"] == "Corner Shop" and [f["label"] for f in newest["found"]] == ["Email address"]


ZEROS = gzip.compress(bytes(200_000_000), 9)
MANY = b"{" + b",".join(b'"k%d":"a%d@b.example"' % (n, n) for n in range(35_000)) + b"}"
HOSTILE = {
    "a list in a list in a list": request(b"[" * 1_000_000),
    "an object in an object": request(b'{"a":' * 190_000 + b"1" + b"}" * 190_000),
    "little that unpacks to a lot": request(ZEROS, b"Content-Encoding: gzip\r\n"),
    "packed twice": request(gzip.compress(ZEROS), b"Content-Encoding: gzip, gzip\r\n"),
    "packed in text": request(json.dumps({f"k{n}": base64.b64encode(zlib.compress(bytes(900_000)) if n % 2 else gzip.compress(bytes(900_000))).decode() for n in range(500)}).encode()),
    "text in text in text": request(json.dumps({"a": json.dumps({"b": json.dumps({"c": json.dumps({"d": json.dumps({"e": "x" * 1000})})})})}).encode()),
    "a detail in every field": request(MANY),
    "a detail in every parameter": request(b"&".join(b"k%d=a%d@b.example" % (n, n) for n in range(40_000)), b"Content-Type: application/x-www-form-urlencoded\r\n"),
    "one text full of details": request(b" ".join(b"a%d@b.example" % n for n in range(60_000)), b"Content-Type: text/plain\r\n"),
    "nothing but at signs": request(b"a@" * 500_000),
    "the start of a sign-in, again and again": request(b"eyJ-" * 250_000),
    "percent signs": request(b"a=" + b"%25" * 300_000, b"Content-Type: application/x-www-form-urlencoded\r\n"),
    "parts without an end": request(b"--x\r\n" * 200_000, b"Content-Type: multipart/form-data; boundary=x\r\n"),
    "thousands of headers": request(head=b"".join(b"X-%d: a%d@b.example\r\n" % (n, n) for n in range(9000))),
    "a very long address": request(target=b"/" + b"a/" * 120_000),
    "numbers with many digits": request(b"[" + b"9" * 900_000 + b"]"),
    "a number like infinity": request(b'{"a": 1e999999, "b": -Infinity, "c": NaN}'),
    "HTML and marks that turn the text around": request(b'{"<img src=x onerror=alert(1)>": "\xe2\x80\xaeelpmaxe@b.example"}'),
    "half a character": request(b'{"a": "\\ud800", "\xff\xfe": "\xc3\x28"}'),
    "pieces without an end": b"POST / HTTP/1.1\r\nHost: t.example\r\nTransfer-Encoding: chunked\r\n\r\n" + b"1\r\na\r\n" * 150_000,
    "a length that can't be": b"POST / HTTP/1.1\r\nHost: t.example\r\nContent-Length: -5\r\n\r\nabc" + b"POST / HTTP/1.1\r\nContent-Length: 99999999999999999999999\r\n\r\nabc",
    "two lengths": b"POST / HTTP/1.1\r\nHost: t.example\r\nContent-Length: 3\r\nContent-Length: 300\r\nTransfer-Encoding: chunked\r\n\r\nabcGET /y HTTP/1.1\r\n\r\n",
    "a name that isn't one": b"GET http://[::1 HTTP/1.1\r\nHost: [[[\x00\r\n\r\n" + b"GET // HTTP/1.1\r\nHost: a b:99999999\r\n\r\n",
    "many small requests": b"GET / HTTP/1.1\r\n\r\n" * 3000,
}


@pytest.mark.parametrize("what", HOSTILE)
def test_hostile_requests(main, what):
    took = say(main, HOSTILE[what])
    monitor = main.engine.monitor
    begin = time.perf_counter()
    listed = len(main.call("requests", "[]"))
    for line in ask(main, "requests")[:3]:
        main.call("request", json.dumps([line["id"]]))
    shown = time.perf_counter() - begin
    print(f"{what}: {took:.2f} s, shown in {shown:.2f} s, list of {listed // 1000} KB")
    still_works(main)
    assert len(monitor.requests) <= 500
    assert took < 20 / PHONE and shown < 10 / PHONE and listed < 3_000_000


def test_a_detail_behind_thousands_of_values(main):
    """It is still found, although not all of them are searched one by one."""
    for number, body in enumerate((b'{"last": "thandi@example.co.za"}', b'{"last": {"deeper": ["thandi@example.co.za"]}}')):
        say(main, request(b'[{"n": ' + b'0}, {"n": '.join(b"" for _ in range(9000)) + b"0}, " + body + b"]", b"Content-Type: application/json\r\n"), number=50 + number)
    first, second = ask(main, "requests")
    assert [f["label"] for f in first["found"]] == [f["label"] for f in second["found"]] == ["Email address"]


def test_an_app_that_keeps_everything_open(main):
    """What others did stays in the list all the same."""
    tell(main, *(seen(n, 10102, name=f"n{n}.example") for n in range(100, 600)))
    tell(main, seen(1000, 10101, name="bank.example", is_open=False))
    assert next(c for c in ask(main, "connections") if c["number"] == 1000)["host"] == "bank.example"


def test_one_byte_at_a_time(main):
    whole = request(b'{"email":"a@b.example", "x": "' + b"y" * 200_000 + b'"}', b"X: " + b"z" * 60_000 + b"\r\n")
    assert say(main, *(whole[n:n + 1] for n in range(len(whole)))) < 20 / PHONE
    line, = ask(main, "requests")
    assert line["sent"] > 260_000 and [f["label"] for f in line["found"]] == ["Email address"]


def test_requests_with_random_damage(main):
    chance = random.Random(4)
    right = [request(b'{"email":"a@b.example"}', b"Content-Type: application/json\r\n"), request(MANY[:900], b"Content-Encoding: gzip\r\n"),
             b"POST / HTTP/1.1\r\nHost: t.example\r\nTransfer-Encoding: chunked\r\n\r\n5;x=1\r\nabcde\r\n0\r\nA: b\r\n\r\n", b"GET /a?b=c%20d HTTP/1.1\r\nHost: [::1]:80\r\nUpgrade: websocket\r\n\r\nabc"]
    for number in range(1500):
        data = bytearray(chance.choice(right) + chance.choice(right))
        for _ in range(chance.randint(1, 6)):
            place = chance.randrange(len(data))
            data[place:place + chance.choice([0, 1, 1, 3])] = chance.choice([b"", b"\r\n", b"\0", b":", b" ", b"\xff", bytes([chance.randrange(256)])])
        cut = chance.randrange(len(data))
        say(main, bytes(data[:cut]), bytes(data[cut:]), number=number + 1000)
    ask(main, "requests")
    assert not main.engine.monitor._readers
    still_works(main)


def test_an_app_that_goes_everywhere(main):
    """Places that nobody could go through, to fill the phone or to hide a real one."""
    tell(main, seen(1, 10101, name="bank.example"))
    for part in range(10):
        tell(main, *(seen(n, 10102, name=f"n{n}.example", kind="http", port=80, is_open=False) for n in range(part * 1000 + 10, part * 1000 + 1010)))
    store = main.engine.store
    assert len(store.places("com.example.torch")) <= 2000
    assert [p["host"] for p in store.places("com.example.shop")] == ["bank.example"]
    assert row(main, "com.example.torch")["places"] <= 2000
    for n in range(2500):
        store.add_findings("com.example.torch", f"n{n}.example", [("email", "Email address", "personal", "as is")])
    assert len(store.findings("com.example.torch")) <= 2000
    begin = time.perf_counter()
    main.call("apps", "[]")
    main.call("app", '["com.example.torch"]')
    assert time.perf_counter() - begin < 5 / PHONE


def test_an_app_that_looks_up_everything(main):
    """Each answer can claim another name for the same address."""
    for part in range(20):
        tell(main, names=[(10102, f"n{part}-{n}.example", ["93.184.215.14"]) for n in range(1000)])
    assert len(main.engine.monitor._heard["93.184.215.14"]) <= 100
    for part in range(30):
        tell(main, names=[(10102, "a.example", [f"2001:db8::{part:x}:{n:x}"]) for n in range(1000)])
    assert len(main.engine.monitor._heard) <= 20_000


def test_an_app_with_a_strange_name(main, phone):
    """Apps choose their own names, and other apps than AppInsights may show what is in the spreadsheet."""
    strange = '<img src=x onerror=alert(1)>\u202e\r\n=HYPERLINK("http://x")' + "x" * 200_000
    phone.list[1]["label"], phone.list[1]["changed"] = strange, 2
    main.engine.monitor._read_at = 0
    main.engine.monitor.read_apps()
    tell(main, seen(1, 10102, name="a.example"))
    name = row(main, "com.example.torch")["name"]
    assert len(name) <= 100 and "\n" not in name and "\u202e" not in name and "<img" in name
