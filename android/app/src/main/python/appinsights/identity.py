"""The details that identify this phone and its user, so they can be recognised in what apps send. The phone's version of this part.

Everything here stays in memory. It is never written to the phone's storage and never leaves the phone.
"""
from __future__ import annotations

from dataclasses import dataclass

# How closely a detail points at one phone or person
PERSONAL, DEVICE, NETWORK, SYSTEM = "personal", "device", "network", "system"


@dataclass(frozen=True)
class Fact:
    id: str
    label: str
    value: str
    group: str
    why: str               # what someone can do with it
    hashed: bool = False   # apps commonly send a hash of it, so look for those too


def collect(found: dict, level: int) -> list[Fact]:
    """found is what Android told, level the number of its version (29 is Android 10)."""
    facts: list[Fact] = []

    def add(id_, label, value, group, why, hashed=False, shortest=4):
        text = " ".join(str(value or "").split())
        if len(text) >= shortest and text.lower() != "unknown" and all(fact.value.lower() != text.lower() for fact in facts):
            facts.append(Fact(id_, label, text, group, why, hashed))

    add("device_name", "Name of the phone", found.get("device_name"), PERSONAL, "Often has your own name in it, such as “Thandi’s phone”.", True, 3)
    add("android_id", "Android ID", found.get("android_id"), DEVICE, "Lets an app recognise this phone again. " + (
        "Every app gets a different one, so this is only the one of AppInsights." if level >= 26 else "The same for every app on this phone."), True, 8)
    add("model", "Phone model", found.get("model"), SYSTEM, "Helps to tell your phone apart from others.")
    add("fingerprint", "Exact version of the phone’s software", found.get("fingerprint"), SYSTEM, "Shows the model, where it was sold and which security updates it has.", False, 12)
    add("build", "Build number", found.get("build"), SYSTEM, "Shows which updates the phone has.", False, 6)
    add("operator", "Mobile network", found.get("operator") or found.get("sim"), SYSTEM, "Shows your provider, and roughly where you are.", False, 3)
    for number, address in enumerate(found.get("addresses") or [], 1):
        add(f"ip_{number}", "Network address (IP)", address, NETWORK, "Where this phone is on your network.", False, 7)
    add("time_zone", "Time zone", found.get("zone"), SYSTEM, "A rough idea of where you are.")
    language = str(found.get("language") or "")
    if language:
        facts.append(Fact("language", "Language", language, SYSTEM, "A rough idea of where you are."))
    return facts
