"""The history as a spreadsheet."""
from __future__ import annotations

import csv
import time


def write_history(core, path: str) -> None:
    names = {row["key"]: row["name"] for row in core.store.apps()}
    found: dict[tuple[str, str], set[str]] = {}
    for row in core.store.findings():
        found.setdefault((row["app"], row["host"]), set()).add(f"{row['label']} ({row['form']})")
    when = lambda moment: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(moment))
    with open(path, "w", newline="", encoding="utf-8-sig") as file:
        out = csv.writer(file)
        out.writerow(["App", "Program", "Host", "Address", "Port", "Protocol", "Protection", "Network or company", "Purpose",
                      "First seen", "Last seen", "Connections", "Bytes sent", "Bytes received", "Details found"])
        for row in core.store.places():
            place = core.monitor._place(row["app"], row)
            out.writerow([_cell(value) for value in (
                names.get(row["app"], ""), row["app"], place["host"] or "", row["address"], row["port"], row["protocol"],
                place["protection"], place["owner"] or "", place["purpose"], when(row["first_seen"]), when(row["last_seen"]),
                row["times"], row["sent"], row["received"], "; ".join(sorted(found.get((row["app"], place["host"] or ""), []))))])


def _cell(value: object) -> object:
    """Names come from other programs; a spreadsheet must not run one that starts like a formula."""
    return "'" + value if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r") else value
