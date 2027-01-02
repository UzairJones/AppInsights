import base64
import gzip
import hashlib
import json
import time

import pytest

from appinsights.identity import PERSONAL, Fact
from appinsights.scanner import Scanner, decode_body

GUID = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"


def scan(facts, body=b"", url="https://api.example/v1", headers=(), kind="application/json"):
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
    found = Scanner(facts).scan_request("POST", url, [("Content-Type", kind), *headers], body)
    return {(f.id, f.form) for f in found}


def test_finds_details_as_they_are_in_json(facts):
    assert scan(facts, {"a": {"b": [{"guid": GUID}]}, "pc": "thandi-pc"}) == {
        ("machine_guid", "as is"), ("computer_name", "as is")}


@pytest.mark.parametrize("written", ["A4-5E-60-C2-11-9F", "a4:5e:60:c2:11:9f", "A45E60C2119F"])
def test_finds_the_network_card_however_it_is_written(facts, written):
    assert scan(facts, {"nic": written}) == {("mac_1", "as is")}


@pytest.mark.parametrize("name,label", [("md5", "MD5 hash"), ("sha1", "SHA-1 hash"), ("sha256", "SHA-256 hash")])
def test_finds_hashes_of_details(facts, name, label):
    digest = hashlib.new(name, b"a4:5e:60:c2:11:9f")
    assert ("mac_1", label) in scan(facts, {"x": digest.hexdigest()})
    assert ("mac_1", label) in scan(facts, {"x": base64.b64encode(digest.digest()).decode()})


def test_opens_compressed_and_nested_contents(facts):
    inner = base64.b64encode(json.dumps({"serial": "7XK2PQ3"}).encode()).decode()
    body = gzip.compress(json.dumps({"payload": inner, "text": json.dumps({"ip": "192.168.1.23"})}).encode())
    assert scan(facts, body, headers=[("Content-Encoding", "gzip")]) == {("bios_serial", "as is"), ("ip_1", "as is")}


def test_reads_the_address_forms_and_uploads(facts):
    assert scan(facts, url=f"https://t.example/collect?cid={GUID}") == {("machine_guid", "as is")}
    assert scan(facts, b"host=THANDI-PC&x=1", kind="application/x-www-form-urlencoded") == {("computer_name", "as is")}
    upload = b'--Xy\r\nContent-Disposition: form-data; name="who"\r\n\r\nThandi Mokoena\r\n--Xy--\r\n'
    assert scan(facts, upload, kind="multipart/form-data; boundary=Xy") == {("full_name", "as is")}


def test_reads_one_json_object_per_line_and_binary(facts):
    assert scan(facts, b'{"a":1}\n{"guid":"%s"}\n' % GUID.encode(), kind="text/plain") == {("machine_guid", "as is")}
    assert scan(facts, b"\x0a\x24" + GUID.encode() + b"\x12\x01", kind="application/x-protobuf") == {("machine_guid", "as is")}


def test_the_longest_match_wins(facts):
    """Otherwise the computer model would be reported as the user's name."""
    assert scan(facts, {"m": "Dell Latitude 5420"}) == {("model", "as is")}
    assert scan(facts, {"m": "Dell Latitude"}) == {("user_name", "as is")}


def test_details_inside_other_words_do_not_count(facts):
    assert scan(facts, {"m": "X7XK2PQ39"}) == set()


def test_common_names_only_count_where_the_app_says_it_is_a_name():
    facts = [Fact("user_name", "Windows user name", "admin", PERSONAL, "", False)]
    assert scan(facts, {"role": "admin", "text": "ask your admin"}) == set()
    assert scan(facts, {"userName": "admin"}) == {("user_name", "as is")}


def test_recognises_things_by_shape_and_field_name(facts):
    body = {"deviceId": "9b1d7c4e2f", "latitude": -26.2041, "contact": "thandi@example.co.za", "p": r"C:\Users\thandi\x.txt"}
    assert scan(facts, body) == {("tracking_id", "as is"), ("coordinates", "as is"), ("email", "as is"), ("home_folder", "as is")}
    assert scan(facts, {"device": "phone", "lat": "latest", "img": "logo@2x.png"}) == set()


def test_secrets_are_never_shown(facts):
    found = Scanner(facts).scan_request("POST", "https://a.example/", [("Authorization", "Bearer s3cret-token-value")],
                                        b'{"password": "hunter2hunter2"}')
    assert {f.id for f in found} == {"access_token", "password"}
    assert not any("s3cret" in f.sample or "hunter2" in f.sample for f in found)


def test_unreadable_compression_is_reported_not_guessed():
    assert decode_body(b"xx", "br")[0] is None
    assert "br" in decode_body(b"xx", "br")[1]
    assert decode_body(b"not gzip", "gzip")[0] is None


def test_a_compression_bomb_stays_small():
    plain, _ = decode_body(gzip.compress(b"\0" * 100_000_000, 9), "gzip")
    assert len(plain) <= 8 * 1024 * 1024


def test_a_text_full_of_details_is_searched_quickly(facts):
    started = time.perf_counter()
    assert scan(facts, b"thandi@example.co.za 192.168.1.23 " * 50_000, kind="text/plain") == {("email", "as is"), ("ip_1", "as is")}
    assert time.perf_counter() - started < 10       # it once took minutes
