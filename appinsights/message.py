"""One web request of an app, and what of it may be shown. Passwords and sign-ins that were recognised are always hidden."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from appinsights import scanner

METHODS = (b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"PATC", b"OPTI")
CHUNK_SIZE = re.compile(rb"[0-9A-Fa-f]{1,15}")
SHOWN_VALUE = 2000      # characters of one field
SHOWN_FIELDS = 600
UNSEARCHED = "AppInsights could not search this request, so it may hold details that aren't marked."
PACKED = "Has a password or sign-in inside, so it isn't shown whole. Its parts are listed separately."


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


def other_host(exchange: Exchange) -> str:
    """The site the request itself names, if that isn't the one it was sent to."""
    try:
        asked = split_host(header(exchange.headers, "host"), 0)[0].lower()
    except ValueError:
        return ""
    return "" if asked.rstrip(".") == exchange.host.lower().rstrip(".") else asked


def contents(exchange: Exchange, find: scanner.Scanner) -> tuple[list[dict], str, int]:
    """Every value in a request with what was found in it, a note if something is missing, and the size of what was sent."""
    work = scanner.Work()
    encoding = next((v for k, v in exchange.headers if k.lower() == "content-encoding"), "")
    plain, note = scanner.decode_body(exchange.body, encoding) if exchange.body else (b"", "")
    path = scanner.split_address(find.shown_address(exchange.url)).path
    fields = [{"where": "Address", "name": "path", "value": path[:SHOWN_VALUE], "cut": len(path) > SHOWN_VALUE, "found": []}] if path.strip("/") else []
    seen = set()
    for part in find.fields(exchange.url, exchange.headers, exchange.body, work):
        if (part.where, part.name, part.value) in seen or part.name == "host":
            continue
        seen.add((part.where, part.name, part.value))
        if len(fields) == SHOWN_FIELDS:
            note = note or f"Only the first {SHOWN_FIELDS} values are shown."
            break
        findings = list(find.scan_field(part))
        if part.where == "Address" and part.name == "path" and not findings:
            continue        # already there as part of the whole path
        secret = next((f for f in findings if f.group == scanner.SECRET), None)
        value = secret.sample if secret else PACKED if find.is_secret(part) else scanner.conceal(part.value[:SHOWN_VALUE + 200_000])
        readable = sum(c.isprintable() or c in "\r\n\t" for c in value[:SHOWN_VALUE])
        if value and readable < 0.85 * min(len(value), SHOWN_VALUE):
            value = f"Data in a format AppInsights can't read ({len(part.value):,} characters)"
        fields.append({"where": part.where, "name": part.name, "value": value[:SHOWN_VALUE],
                       "cut": len(value) > SHOWN_VALUE,
                       "found": [{"label": f.label, "group": f.group, "form": f.form} for f in findings]})
    if work.short:
        note = note or scanner.TOO_MUCH
    asked = other_host(exchange)
    if asked:
        note = note or f"It connected to {exchange.host}, but asked for {asked} there. Some apps do that to hide where they go."
    if exchange.cut:
        note = note or "This request was too long to keep whole."
    return fields, note, len(plain or b"")
