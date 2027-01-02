"""What the phone's engine makes of the apps and of what they send, with a stand-in for Android."""
import json
import re
import time

import pytest

import permissions
import trackers
from appinsights import hosts, identity, scanner, security
from conftest import MAIN, FakePhone, app

HOME = "192.168.1.44"


def seen(number, owner, address="93.184.215.14", port=443, kind="tls", name="", sent=100, received=200, is_open=True, protocol="tcp"):
    return [number, owner, protocol, kind, address, port, name, sent, received, is_open, time.time()]


def tell(main, *lines, names=()):
    main.seen(json.dumps({"seen": list(lines), "names": [list(n) for n in names]}))


def ask(main, name, *given):
    return json.loads(main.call(name, json.dumps(given)))


def row(main, key):
    return next(r for r in ask(main, "apps") if r["key"] == key)


# ---------------------------------------------------------------- apps

def test_the_apps_on_the_phone(main, phone):
    rows = {r["key"]: r for r in ask(main, "apps")}
    assert {r["name"] for r in rows.values()} == {"Corner Shop", "Torch", "Chat", "Chat Keys", "Settings"}
    shop, torch = rows["com.example.shop"], rows["com.example.torch"]
    assert shop["trackers"] == ["AdMob"] and shop["score"] == 100 and shop["rating"] == "good" and shop["from"] == "Google Play" and shop["strong"] == ["Your exact location"]
    assert torch["score"] == 100 - 8 - 25 - 4 - 20 and torch["rating"] == "weak" and torch["from"] == ""
    assert rows["com.example.chat"]["powers"] == ["Reads your notifications"]
    assert main.engine.monitor.counts() == {"apps": 5, "unlooked": 0, "online": 0, "connections": 0, "requests": 0}
    one = ask(main, "app", "com.example.shop")
    assert one["made_for"] == "Android 15" and [line["label"] for line in one["may"]] == ["Your exact location"] and [line["label"] for line in one["wants"]] == ["Camera"]
    assert one["trackers"][0]["company"] == "Google" and one["trackers"][0]["text"]
    assert ask(main, "app", "com.example.chat")["shared"] == ["Chat Keys"]
    assert ask(main, "app", "not.there") is None


def test_an_app_that_changes_is_looked_at_again(main, phone):
    monitor = main.engine.monitor
    assert sorted(phone.looks) == sorted(one["package"] for one in phone.list)
    phone.looks.clear()
    phone.list = [{**one, "changed": 2, "label": "Corner Shop 2"} if one["package"] == "com.example.shop" else one for one in phone.list if one["package"] != "com.example.torch"]
    monitor._read_at = 0
    ask(main, "refresh")
    until = time.time() + 5
    while monitor.counts()["unlooked"] and time.time() < until:
        time.sleep(0.01)
    assert phone.looks == ["com.example.shop"]
    assert {r["name"] for r in ask(main, "apps")} == {"Corner Shop 2", "Chat", "Chat Keys", "Settings"}


# ---------------------------------------------------------------- connections

def test_who_connects_where(main):
    tell(main, seen(1, 10101, name="ads.example", sent=100, received=200), seen(2, 10103, port=80, kind="http", name="chat.example"), seen(3, 1000, name="time.example"),
         seen(4, 10999), seen(5, -1), seen(6, 1_010_101, name="ads.example", sent=5, received=5, is_open=False))
    found = {c["number"]: c for c in ask(main, "connections")}
    assert {n: c["name"] for n, c in found.items()} == {1: "Corner Shop", 2: "Chat", 3: "Android itself", 4: "Unknown app", 5: "Unknown app", 6: "Corner Shop"}
    assert found[1]["label"] == "HTTPS" and found[1]["protection"] == "encrypted" and not found[1]["exposed"]
    assert found[2]["protection"] == "plain" and found[2]["exposed"]
    assert row(main, "com.example.chat")["score"] == 80 and row(main, "com.example.chat.keys")["open"] == 0
    tell(main, seen(1, 10101, name="ads.example", sent=150, received=900, is_open=False))
    place, = ask(main, "app", "com.example.shop")["places"]
    assert (place["host"], place["times"], place["sent"], place["received"], place["open"]) == ("ads.example", 2, 155, 905, False)
    assert main.engine.monitor.counts()["online"] == 3


def test_lookups_and_the_phone_itself_are_left_out(main):
    tell(main, seen(1, 10101, port=53, kind="", protocol="udp"), seen(2, 10101, address="127.0.0.1"), seen(3, 10101, kind="", sent=0, received=0))
    assert [c["number"] for c in ask(main, "connections")] == [3]       # open, but nothing was said yet
    assert ask(main, "app", "com.example.shop")["places"] == []
    tell(main, seen(3, 10101, kind="", sent=0, received=0, is_open=False))      # nobody answered
    assert ask(main, "app", "com.example.shop")["places"][0]["times"] == 1


def test_names_come_from_lookups(main):
    tell(main, seen(1, 10101, kind=""), seen(2, 10102, kind=""), names=[(10101, "shop.example", ["93.184.215.14", "2001:db8::9"])])
    found = {c["number"]: (c["host"], c["guess"]) for c in ask(main, "connections")}
    assert found == {1: ("shop.example", None), 2: (None, "shop.example")}      # only for the app that asked it is certain
    tell(main, seen(3, 10101, kind="", address="::ffff:93.184.215.14"), names=[(10101, "other.example", ["93.184.215.14"])])
    assert {c["number"]: (c["host"], c["guess"]) for c in ask(main, "connections")}[3] == (None, None)        # two names, so it could be either


def test_known_collectors_are_named(main):
    tell(main, seen(1, 10102, name="app-measurement.com"))
    connection, = ask(main, "connections")
    assert connection["owner"] == "Google" and connection["purpose"]
    assert row(main, "com.example.torch")["collectors"] == ["Google"]


def test_old_connections_are_forgotten_and_open_ones_are_not(main):
    tell(main, *(seen(n, 10101, is_open=n <= 5) for n in range(1, 901)))
    numbers = [c["number"] for c in ask(main, "connections")]
    assert len(numbers) == 405 and set(range(1, 6)) <= set(numbers) and 900 in numbers


# ---------------------------------------------------------------- what can be read

BODY = b'{"email":"thandi@example.co.za","x":1}'
REQUEST = (b"POST /collect?device=9f3c5a7be1d24680&password=Springbok77 HTTP/1.1\r\nHost: stats.example\r\nUser-Agent: Shop/1 (Linux; Android 10; Karoo One)\r\n"
           b"Content-Type: application/json\r\nContent-Length: %d\r\n\r\n%b" % (len(BODY), BODY))


def test_a_request_with_personal_details(main):
    tell(main, seen(7, 10101, port=80, kind="http"))
    main.plain(7, REQUEST[:60], False)
    main.plain(7, REQUEST[60:], False)
    main.settle()
    line, = ask(main, "requests")
    labels = {f["label"] for f in line["found"]}
    assert line["name"] == "Corner Shop" and line["host"] == "stats.example" and "Android ID" in labels and "Email address" in labels
    whole = ask(main, "request", line["id"])
    assert {f["name"] for f in whole["fields"]} >= {"device", "password", "email"}
    assert "Springbok77" not in json.dumps([line, whole]), "a password is never shown"
    assert "Android ID" in {f["label"] for f in row(main, "com.example.shop")["found"]}
    page = ask(main, "phone")
    assert [a["name"] for f in page["facts"] if f["id"] == "android_id" for a in f["apps"]] == ["Corner Shop"]
    stored = "".join(str(r) for table in ("apps", "contacts", "findings", "settings") for r in main.engine.store._all(f"SELECT * FROM {table}"))
    assert not any(secret in stored for secret in ("9f3c5a7be1d24680", "Springbok77", "thandi@")), "what was sent is never kept"


@pytest.mark.parametrize("name, value, label", [
    ("android_id", "1b2c3d4e5f607182", "Android ID"), ("data.device.id.deviceId", "1B2C3D4E5F607182", "Android ID"), ("gaid", "38400000-8cf0-11bd-b23e-10b96e40000d", "Advertising ID"),
    ("oaid", "38400000-8cf0-11bd-b23e-10b96e40000d", "Advertising ID"), ("device_id", "38400000-8cf0-11bd-b23e-10b96e40000d", "ID the app gave this phone"), ("installation-id", "abcdefgh1234", "ID the app gave this phone"),
    ("gaid", "00000000-0000-0000-0000-000000000000", None), ("price", "1b2c3d4e5f607182", None), ("device", "Karoo", None), ("aid", "12345678", None)])
def test_numbers_that_stand_for_the_phone(main, name, value, label):
    found = [f.label for f in main.engine.monitor.scanner.scan_field(scanner.Field("Address", name, value))]
    assert found == ([label] if label else [])


@pytest.mark.parametrize("network, name, value, seen", [
    ("Orange", "fruit", "orange juice", False), ("Orange", "carrier", "Orange", True), ("Android", "User-Agent", "Torch/2.0 (Linux; Android 10)", False), ("Three", "sim_operator_name", "Three", True), ("Veld Mobile", "x", "veld mobile", True)])
def test_a_network_that_is_named_like_an_ordinary_word(main, network, name, value, seen):
    search = type(main.engine.monitor.scanner)(identity.collect({"operator": network}, 29))
    assert ("Mobile network" in [f.label for f in search.scan_field(scanner.Field("Address", name, value))]) == seen


def test_a_connection_that_ends_half_way(main):
    tell(main, seen(7, 10101, port=80, kind="http"))
    main.plain(7, REQUEST[:-9], False)
    main.settle()
    assert ask(main, "requests") == []
    tell(main, seen(7, 10101, port=80, kind="http", is_open=False))
    main.settle()
    assert len(ask(main, "requests")) == 1 and not main.engine.monitor._readers
    main.plain(99, REQUEST, False)          # of a connection nobody knows
    assert len(ask(main, "requests")) == 1


def test_requests_are_limited(main):
    tell(main, seen(7, 10101, port=80, kind="http"))
    for _ in range(20):
        main.plain(7, b"POST /big HTTP/1.1\r\nHost: a.example\r\nContent-Length: 1000000\r\n\r\n" + b"y" * 1_000_000, False)
    monitor = main.engine.monitor
    assert monitor._kept <= 16 * 1024 * 1024 and len(monitor.requests) == 16 == len(monitor.results)
    ask(main, "clear_requests")
    assert ask(main, "requests") == [] and monitor._kept == 0


def test_a_fault_in_the_search_hides_the_details(main, monkeypatch):
    def broken(*_):
        raise RuntimeError("broken")
    monkeypatch.setattr(main.engine.monitor.scanner, "scan_request", broken)
    tell(main, seen(7, 10101, port=80, kind="http"))
    main.plain(7, REQUEST, False)
    line, = ask(main, "requests")
    assert line["url"] == "http://stats.example/" and line["problem"]


# ---------------------------------------------------------------- history

def test_the_history_as_a_spreadsheet(main, phone):
    tell(main, seen(1, 10101, name="=cmd|' /C calc'!A0"), seen(2, 10102, name="ads.example"))
    assert ask(main, "export")
    _, text, name, kind = phone.done[-1]
    assert kind == "text/csv" and re.fullmatch(r"appinsights-\d{4}-\d\d-\d\d\.csv", name) and "Corner Shop" in text and "ads.example" in text
    assert not re.search(r"(^|[,;])\"?[=+@]", text, re.M), "a spreadsheet must not take a name for a formula"


def test_clearing_the_history(main, phone):
    tell(main, seen(1, 10101, name="ads.example", is_open=False), seen(2, 10102, name="ads.example"))
    phone.looks.clear()
    ask(main, "clear_history")
    assert ask(main, "app", "com.example.shop")["places"] == [] and [c["number"] for c in ask(main, "connections")] == [2]
    assert row(main, "com.example.shop")["trackers"] == ["AdMob"] and phone.looks == []


def test_how_long_the_history_is_kept(main):
    store = main.engine.store
    tell(main, seen(1, 10101, name="old.example", is_open=False), seen(2, 10101, name="new.example", is_open=False))
    store._many("UPDATE contacts SET last_seen = ? WHERE host = ?", [(time.time() - 8 * 86400, "old.example")])
    for wrong in (0, -1, 5, "7", None, True):
        ask(main, "set_keep_days", wrong)
    assert ask(main, "settings") == {"keep_days": 30} and len(store.places()) == 2
    ask(main, "set_keep_days", 7)
    assert ask(main, "settings") == {"keep_days": 7} and [p["host"] for p in store.places()] == ["new.example"]


# ---------------------------------------------------------------- what the pages may ask

def test_pages_can_only_ask_what_is_meant_for_them(main, phone):
    for name in ("_engine", "_line", "__init__", "__class__", "engine", "nothing", "", "seen"):
        with pytest.raises(ValueError):
            main.call(name, "[]")
    for name in ("open_settings", "look_up_app"):
        for wrong in ("not.there", "../x", "", None, 5, ["com.example.shop"], {"a": 1}):
            assert ask(main, name, wrong) is False
    assert ask(main, "icons", "com.example.shop") == {} and ask(main, "icons", ["not.there", None, 7]) == {}
    assert phone.done == [], "nothing of that reached Android"
    assert ask(main, "open_settings", "com.example.shop") and ask(main, "look_up_app", "com.example.shop") and ask(main, "icons", ["com.example.shop"])
    assert phone.done == [("settings", "com.example.shop"), ("link", "https://www.virustotal.com/gui/file/" + "ab" * 32), ("icon", "com.example.shop")]


def test_the_pages_ask_only_what_exists(main):
    asked = set(re.findall(r"\bapi\.(\w+)\(", (MAIN / "assets/web/app.js").read_text(encoding="utf-8")))
    assert asked and asked <= main.ASKED, asked - main.ASKED


def test_the_stand_in_is_like_the_real_one():
    code = (MAIN / "java/io/github/uzairjones/appinsights/Phone.kt").read_text(encoding="utf-8")
    real = {name: len([p for p in given.split(",") if p.strip()]) for name, given in re.findall(r"^    fun (\w+)\((.*?)\)", code, re.M)}
    for name in (n for n in vars(FakePhone) if not n.startswith("_")):
        assert real[name] == getattr(FakePhone, name).__code__.co_argcount - 1, name
    python = "".join(p.read_text(encoding="utf-8") for p in (MAIN / "python").rglob("*.py"))
    assert set(re.findall(r"\bphone\.(\w+)\(", python)) <= set(vars(FakePhone)) & set(real)


# ---------------------------------------------------------------- the parts

def test_permissions_in_plain_words():
    may, wants = permissions.of(app("a", 1, "A", allowed=["android.permission.ACCESS_COARSE_LOCATION", "com.google.android.gms.permission.AD_ID"], refused=["android.permission.READ_SMS", "android.permission.SYSTEM_ALERT_WINDOW"]))
    assert [(line["id"], line["unsure"]) for line in may] == [("area", False), ("overlay", True), ("advertising", False)] and [line["id"] for line in wants] == ["messages"]
    assert len({right.id for right in permissions.RIGHTS}) == len(permissions.RIGHTS) and permissions.ASKED_ELSEWHERE <= permissions.BY_ID.keys()


def subject(**other):
    return security.Subject(**{"target": 35, "plain": False, "open": False, "system": False, "source": "com.huawei.appmarket", "signer": {"print": "11", "name": "CN=Somebody", "key": "RSA", "bits": 2048}, "data": [], "bits": 64, **other})


@pytest.mark.parametrize("other, points", [
    ({}, 0), ({"source": ""}, 8), ({"source": "", "system": True}, 0), ({"source": "com.hicloud.android.clone"}, 0), ({"source": "com.android.chrome"}, 8), ({"target": 22}, 25), ({"target": 23}, 12), ({"target": 27}, 12), ({"target": 28}, 5), ({"target": 31}, 0), ({"plain": True}, 4),
    ({"plain": True, "exposed_hosts": ["a.example"]}, 20), ({"open": True}, 20), ({"data": ["x.Files"]}, 4), ({"data": ["x.Files"], "system": True}, 0), ({"bits": 32}, 3),
    ({"signer": {"print": "11", "name": "C=US,O=Android,CN=Android Debug", "key": "RSA", "bits": 2048}}, 30), ({"signer": {"print": sorted(security.TEST_KEYS)[0]}}, 30), ({"signer": {"print": "1", "key": "RSA", "bits": 1024}}, 8),
    ({"signer": {"print": "1", "key": "EC", "bits": 256}}, 0)])
def test_the_score(other, points):
    result = security.evaluate(subject(**other))
    assert result["score"] == 100 - points and sum(check["points"] for check in result["checks"]) == points
    assert all(check["title"] and check["detail"] for check in result["checks"])


def test_where_an_app_came_from():
    assert [security.origin(s) for s in ("com.huawei.appmarket", "com.android.vending", "com.huawei.KoBackup", "com.sec.android.easyMover", "com.android.chrome", "")] == \
        ["Huawei AppGallery", "Google Play", "another phone", "another phone", "", ""]


def test_no_score_before_it_was_looked_at():
    assert security.evaluate(subject(signer=None))["score"] is None
    assert security.version(36) == "Android 16" and security.version(19) == "Android 4 or older" and security.version(37) == "Android 17"


def test_what_identifies_the_phone(phone):
    facts = {f.id: f for f in identity.collect(json.loads(phone.facts()), 29)}
    assert facts["device_name"].value == "Thandi's phone" and facts["operator"].value == "Veld Mobile" and {"ip_1", "ip_2", "language", "time_zone", "android_id"} <= facts.keys()
    assert "only the one of AppInsights" in facts["android_id"].why
    assert identity.collect({}, 24) == [] and [f.id for f in identity.collect({"device_name": "unknown", "model": "  ", "operator": None, "android_id": "123"}, 24)] == []


def test_the_list_of_trackers():
    starts = [start for start, _ in trackers.STARTS]
    assert len(set(starts)) == len(starts) and all(re.fullmatch(r"[a-zA-Z0-9_]+(/[a-zA-Z0-9_]+)+/?", start) for start in starts)
    assert len({t.name for t in trackers.TRACKERS}) == len(trackers.TRACKERS) and all(t.purpose in trackers.TEXTS for t in trackers.TRACKERS)
    assert all(re.fullmatch(r"([a-z0-9-]+\.)+[a-z]+", host) for host in trackers.HOSTS) and trackers.HOSTS.items() <= hosts.COLLECTORS.items()
