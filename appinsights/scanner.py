"""Finds details of this computer and its user in the requests that apps send.

Looks for each detail as it is, and in the disguises apps commonly use: written differently, Base64, or as an MD5,
SHA-1 or SHA-256 hash. Also looks for things it can't know beforehand by their shape (email addresses) or by the name
the app gave them (deviceId, latitude).
"""
from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import json
import re
import zlib
from dataclasses import asdict, dataclass
from urllib.parse import SplitResult, parse_qsl, unquote, urlsplit

from appinsights.identity import DEVICE, NETWORK, PERSONAL, SYSTEM, Fact

SECRET, TRACKING, LOCATION = "secret", "tracking", "location"
MAX_BODY = 2 * 1024 * 1024     # a phone sets a smaller one
MAX_DEPTH = 4
TOO_MUCH = "Too much was packed inside this request to search all of it."
LONGEST_NAME = 300      # of a field: deep inside a body, names add up

# Too common to mean anything unless the app says what it is
COMMON_WORDS = {"admin", "administrator", "user", "owner", "guest", "test", "home", "desktop", "laptop", "windows",
                "dell", "default", "office", "public", "root", "lenovo", "acer", "asus"}


@dataclass(frozen=True)
class Finding:
    id: str
    label: str
    group: str
    form: str      # "as is", "SHA-256 hash", ...
    where: str     # "Address", "Header", "Body"
    name: str      # the field it was in
    sample: str    # what was sent, shortened; secrets are hidden

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Field:
    where: str
    name: str
    value: str


def _spellings(fact: Fact) -> list[str]:
    value = fact.value
    if fact.id.startswith("mac_"):
        plain = value.replace("-", "")
        return [value, value.replace("-", ":"), plain]
    if fact.id in ("machine_guid", "system_uuid"):
        return [value, value.replace("-", "")]
    if fact.id == "user_name":
        return [value]
    return [value]


def _hashes(fact: Fact) -> dict[str, str]:
    """hash -> name of the hash, for the ways an app might write the value before hashing it."""
    found = {}
    for spelling in _spellings(fact):
        for text in {spelling, spelling.lower(), spelling.upper(), "{%s}" % spelling}:
            for name in ("md5", "sha1", "sha256"):
                label = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}[name]
                digest = hashlib.new(name, text.encode(), usedforsecurity=False)
                found[digest.hexdigest()] = f"{label} hash"
                found[base64.b64encode(digest.digest()).decode().rstrip("=").lower()] = f"{label} hash"
    return found


KEY_RULES = [
    ("password", "Password", SECRET, re.compile(r"^(password|passwd|pwd|passphrase)$")),
    ("access_token", "Sign-in token", SECRET,
     re.compile(r"^(authorization|cookie|proxyauthorization|xapikey|apikey|accesstoken|refreshtoken|idtoken|clientsecret|"
                r"sessiontoken|xauthtoken|xcsrftoken|secret|bearer)$")),
    ("coordinates", "Location (coordinates)", LOCATION, re.compile(r"^(lat|latitude|lon|lng|long|longitude|geolocation)$")),
    ("tracking_id", "ID the app gave this computer", TRACKING,
     re.compile(r"^(x|ms|common|client|app)*(device|machine|install|installation|hardware|advertising|telemetry|anonymous|"
                r"analytics|tracking|visitor|distinct|hw|sqm|devdevice|fingerprint)(instance)?(id|uuid|guid)?$")),
]
NEEDS_ID = re.compile(r"(id|uuid|guid|fingerprint)$")
EMAIL = re.compile(r"(?<![\w.+-])[A-Za-z0-9][\w.+-]{0,63}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}(?![\w-])")
# Only from the start of a word, or a text full of "eyJ-" would be read again from every one of them
JWT = re.compile(r"(?<![\w-])eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}")
# password=..., "accessToken": "...", <secret>...: a password somewhere in a longer text. The last group is the password
SECRET_IN_TEXT = re.compile(
    r"((?<![A-Za-z0-9])(?:password|passwd|pwd|passphrase|(?:access|refresh|id|session|auth)[_-]?token|client[_-]?secret|"
    r"api[_-]?key|secret)[\"']{0,2}\s{0,8}[=:>]\s{0,8}[\"']?|\bbearer\s{1,8})([^\s\"'&,;<>]{4,})", re.I)
SECRET_IN_ADDRESS = re.compile(r"(?<=://)([^\s/?#@:]{0,256}:)([^\s/?#@]{1,256})(?=@)")       # https://name:password@host
HOME = re.compile(r"[A-Za-z]:[\\/]+Users[\\/]+([^\\/\"'<>|:*?\r\n]{1,64})", re.I)
WINDOWS_UA = re.compile(r"Windows NT \d+\.\d+")
BASE64 = re.compile(r"^[A-Za-z0-9+/_-]{24,}={0,2}$")


def _shorten(text: str, around: tuple[int, int] | None = None, size: int = 120) -> str:
    """Only looks at the part that is kept: a long text can hold thousands of details, and each one is shortened."""
    start = 0 if around is None else max(0, min(around[0] - 40, len(text) - size))
    part = "".join(c if c.isprintable() else "·" for c in text[start:start + size])
    return ("…" if start else "") + part + ("…" if start + size < len(text) else "")


def conceal(text: str) -> str:
    """The text with the passwords and sign-ins in it hidden."""
    for pattern in (SECRET_IN_ADDRESS, SECRET_IN_TEXT):
        text = pattern.sub(lambda match: match.group(1) + hide(match.group(2)), text)
    return JWT.sub(lambda match: hide(match.group()), text)


class Work:
    """How much may still be unpacked from one request. A few kilobytes can unpack to gigabytes."""

    def __init__(self, left: int | None = None):
        self.left = MAX_BODY * 2 if left is None else left
        self.short = False      # something was left packed

    def take(self, size: int) -> bool:
        if size > self.left:
            self.short = True
            return False
        self.left -= size
        return True


def hide(text: str) -> str:
    return "••••••" if len(text) < 12 else f"{text[:3]}•••••• ({len(text)} characters)"


class Scanner:
    def __init__(self, facts: list[Fact]):
        self._facts = {fact.id: fact for fact in facts}
        needles: dict[str, tuple[Fact, str]] = {}
        self._weak: dict[str, Fact] = {}   # only count when the field's name says so
        for fact in facts:
            if fact.id == "language":
                continue
            for spelling in _spellings(fact):
                low = spelling.lower()
                if low in COMMON_WORDS or len(low) < 4:
                    self._weak[low] = fact
                    continue
                needles.setdefault(low, (fact, "as is"))
                if len(low) >= 8 and fact.group in (DEVICE, PERSONAL):
                    encoded = base64.b64encode(spelling.encode()).decode().rstrip("=")
                    needles.setdefault(encoded.lower(), (fact, "Base64"))
            if fact.hashed:
                for digest, form in _hashes(fact).items():
                    needles.setdefault(digest, (fact, form))
        self._needles = needles
        # Longest first, so "Dell Latitude 5420" isn't reported as the user name "Dell Latitude"
        ordered = sorted(needles, key=len, reverse=True)
        self._pattern = re.compile("|".join(
            rf"(?<![A-Za-z0-9]){re.escape(n)}(?![A-Za-z0-9])" if len(n) < 24 else re.escape(n)
            for n in ordered), re.I) if ordered else None

    # ------------------------------------------------------------ taking a request apart

    def scan_request(self, method: str, url: str, headers: list[tuple[str, str]], body: bytes) -> list[Finding]:
        findings: dict[tuple, Finding] = {}
        for field in self.fields(url, headers, body):
            for finding in self.scan_field(field):
                findings.setdefault((finding.id, finding.form, finding.where, finding.name), finding)
        return sorted(findings.values(), key=lambda f: ORDER.index(f.group))

    def fields(self, url: str, headers: list[tuple[str, str]], body: bytes, work: Work | None = None):
        work = work or Work()
        parts = split_address(url)
        yield Field("Address", "host", parts.hostname or "")
        for piece in parts.path.split("/"):
            if piece:
                yield from self._open("Address", "path", unquote(piece), 0, work)
        for name, value in parse_qsl(parts.query, keep_blank_values=True):
            yield from self._open("Address", name, value, 0, work)
        kind = encoding = ""
        for name, value in headers:
            low = name.lower()
            if low == "content-type":
                kind = value.lower()
            elif low == "content-encoding":
                encoding = value.lower()
            if low not in ("host", "content-length", "content-type", "content-encoding", "accept", "connection"):
                yield from self._open("Header", name, value, 0, work)
        if body:
            plain, _ = decode_body(body, encoding)
            if plain is not None:
                try:
                    yield from self._body(plain, kind, work)
                except (ValueError, RecursionError):        # malformed, perhaps on purpose: then it's searched as plain text
                    yield Field("Body", "", plain.decode("utf-8", "replace"))

    def _body(self, body: bytes, kind: str, work: Work):
        text = body.decode("utf-8", "replace")
        if "x-www-form-urlencoded" in kind:
            for name, value in parse_qsl(text, keep_blank_values=True):
                yield from self._open("Body", name, value, 0, work)
            return
        if "multipart/form-data" in kind:
            for name, value in _multipart(body, kind):
                yield from self._open("Body", name, value, 0, work)
            return
        whole = _json(text)
        if whole is not None:
            yield from self._walk("Body", "", whole, 0, work)
            return
        lines = text.splitlines()
        parsed = [_json(line) for line in lines if line.strip()] if len(lines) > 1 else []
        if parsed and sum(item is not None for item in parsed) * 2 > len(parsed):  # one JSON object per line
            for line, item in zip([line for line in lines if line.strip()], parsed):
                yield from self._walk("Body", "", item, 0, work) if item is not None else iter([Field("Body", "", line)])
            return
        yield Field("Body", "", text)
        if b"\0" in body:
            yield Field("Body", "", body.decode("utf-16-le", "ignore"))

    def _walk(self, where: str, name: str, item: object, depth: int, work: Work):
        if isinstance(item, dict):
            for key, value in item.items():
                yield from self._walk(where, (f"{name}.{key}" if name else str(key))[-LONGEST_NAME:], value, depth, work)
        elif isinstance(item, list):
            for value in item:
                yield from self._walk(where, name, value, depth, work)
        elif isinstance(item, bool) or item is None:
            return
        else:
            yield from self._open(where, name, str(item), depth, work)

    def _open(self, where: str, name: str, value: str, depth: int, work: Work):
        """The value itself, and whatever is packed inside it."""
        yield Field(where, name, value)
        if depth >= MAX_DEPTH or len(value) < 16:
            return
        inner = _json(value)
        if inner is not None:
            yield from self._walk(where, name, inner, depth + 1, work)
            return
        if BASE64.match(value):
            packed = _unbase64(value, work)
            if packed is not None:
                yield from self._open(where, name, packed, depth + 1, work)
        elif "%" in value and unquote(value) != value and work.take(len(value)):
            yield from self._open(where, name, unquote(value), depth + 1, work)

    # ------------------------------------------------------------ what can be shown of it

    def is_secret(self, field: Field) -> bool:
        """Whether the value is a password or sign-in, or has one packed inside it."""
        inside = self._open(field.where, field.name, field.value, 0, Work(len(field.value) * 4 + 4096))
        return any(finding.group == SECRET for one in inside for finding in self.scan_field(one))

    def shown_address(self, url: str) -> str:
        """The address without the passwords and sign-ins in it."""
        address, mark, query = url.partition("?")
        kept = []
        for part in query.split("&") if mark else []:
            name, equals, value = part.partition("=")
            secret = value and self.is_secret(Field("Address", unquote(name), unquote(value.replace("+", " "))))
            kept.append(name + equals + (hide(unquote(value)) if secret else value))
        pieces = [hide(unquote(piece)) if len(piece) >= 16 and self.is_secret(Field("Address", "path", unquote(piece))) else piece
                  for piece in address.split("/")]
        return conceal("/".join(pieces) + mark + "&".join(kept))

    # ------------------------------------------------------------ looking at one value

    def _may_hold_a_detail(self, value: str) -> bool:
        """Much faster than the pattern, which then only runs where it's of use."""
        low = value.lower() if value.isascii() else f"{value.lower()}\0{value.casefold()}"
        return any(needle in low for needle in self._needles)

    def scan_field(self, field: Field):
        """Every kind of detail in it, once each: a text can hold thousands."""
        value = field.value
        key = re.sub(r"[^a-z]", "", field.name.rsplit(".", 1)[-1].lower())
        if not value:
            return
        for id_, label, group, pattern in KEY_RULES:
            if pattern.match(key):
                if group == TRACKING and (not NEEDS_ID.search(key) or len(value) < 8):
                    continue
                if group == LOCATION and not re.match(r"^-?\d{1,3}\.\d+", value):
                    continue
                secret = group == SECRET
                if not secret and self._pattern and self._pattern.search(value):
                    break   # it's a detail we know, reported below under its own name
                yield Finding(id_, label, group, "as is", field.where, field.name,
                              hide(value) if secret else _shorten(value))
                if secret:
                    return
                break
        if self._may_hold_a_detail(value):
            told = set()
            for match in self._pattern.finditer(value):
                text = match.group()        # letters like the old long s count as an s
                fact, form = self._needles.get(text.lower()) or self._needles.get(text.casefold()) or (None, "")
                if fact is None or (fact.id, form) in told:
                    continue
                told.add((fact.id, form))
                yield Finding(fact.id, fact.label, fact.group, form, field.where, field.name,
                              _shorten(value, match.span()))
        weak = self._weak.get(value.strip().lower())
        if weak and re.search(r"user|login|account|host|machine|computer|device|pc|name", key):
            yield Finding(weak.id, weak.label, weak.group, "as is", field.where, field.name, _shorten(value))
        for match in HOME.finditer(value):
            if match.group(1).lower() not in ("public", "default", "all users"):
                yield Finding("home_folder", "Your user folder", PERSONAL, "as is", field.where, field.name,
                              _shorten(value, match.span()))
                break
        for match in EMAIL.finditer(value):
            if not re.search(r"\.(png|jpe?g|gif|svg|webp|js|css)$", match.group(), re.I):
                yield Finding("email", "Email address", PERSONAL, "as is", field.where, field.name,
                              _shorten(value, match.span()))
                break
        if JWT.search(value):
            yield Finding("access_token", "Sign-in token", SECRET, "as is", field.where, field.name, hide(value))
        if key == "useragent":
            match = WINDOWS_UA.search(value)
            if match:
                yield Finding("user_agent", "Windows and app version (user agent)", SYSTEM, "as is", field.where,
                              field.name, _shorten(value, match.span()))
        language = self._facts.get("language")
        if key == "acceptlanguage" and language and language.value.lower() in value.lower():
            yield Finding("language", language.label, SYSTEM, "as is", field.where, field.name, _shorten(value))


ORDER = [SECRET, PERSONAL, DEVICE, LOCATION, NETWORK, TRACKING, SYSTEM]


def split_address(url: str) -> SplitResult:
    try:
        return urlsplit(url)
    except ValueError:      # malformed: then it's all path, so all of it is still searched
        return SplitResult("", "", url, "", "")


def _json(text: str) -> object | None:
    text = text.strip()
    if text[:1] not in ("{", "["):
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _unbase64(value: str, work: Work) -> str | None:
    """The text inside a Base64 value, unpacked if it was compressed. None if it's just random letters."""
    try:
        raw = base64.b64decode(value.replace("-", "+").replace("_", "/") + "=" * (-len(value) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    if raw[:2] == b"\x1f\x8b":
        raw = _inflate(raw, 31, work.left + 1) or b""
    if not work.take(len(raw)):
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if text and text.translate(WHITE).isprintable() else None


WHITE = dict.fromkeys(map(ord, "\r\n\t"))


def _inflate(data: bytes, bits: int, most: int | None = None) -> bytes | None:
    try:
        return zlib.decompressobj(bits).decompress(data, most or MAX_BODY * 4)   # bounded, so a tiny body can't fill the memory
    except zlib.error:
        return None


def decode_body(body: bytes, encoding: str) -> tuple[bytes | None, str]:
    """The body as it was before compression, and a note if that isn't possible."""
    for name in reversed([part.strip() for part in encoding.split(",") if part.strip()]):
        if name in ("gzip", "x-gzip"):
            plain = _inflate(body, 31)
        elif name == "deflate":
            plain = _inflate(body, 15)
            plain = _inflate(body, -15) if plain is None else plain
        elif name == "identity":
            continue
        else:
            return None, f"Compressed with {name}, which AppInsights can't open"
        if plain is None:
            return None, f"Marked as {name}, but it could not be opened"
        body = plain
    if not encoding and body[:2] == b"\x1f\x8b":
        body = _inflate(body, 31) or body
    return body, TOO_MUCH if len(body) >= MAX_BODY * 4 else ""


def _multipart(body: bytes, kind: str):
    match = re.search(r'boundary="?([^";]+)', kind) or re.search(r"^--([^\r\n]+)", body[:200].decode("latin-1"))
    if not match:
        return
    first = body.lstrip(b"\r\n").split(b"\r\n", 1)[0]      # the header was lower-cased, the body has the real spelling
    if not first:
        return
    for part in body.split(first)[1:]:
        head, _, content = part.partition(b"\r\n\r\n")
        name = re.search(rb'name="([^"]*)"', head)
        file = re.search(rb'filename="([^"]*)"', head)
        if name:
            label = name.group(1).decode("utf-8", "replace")
            if file:
                yield f"{label} (file name)", file.group(1).decode("utf-8", "replace")
            yield label, content.rstrip(b"\r\n").decode("utf-8", "replace")
