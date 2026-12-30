"""Turns what is known about a program into checks a person can read, and a score out of 100.

The score only covers how well the program is protected. What it sends is reported separately: a well-built program
can still send a lot about you, and the two shouldn't cancel out.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

from appinsights.pe import Protections

PASS, WARN, FAIL, INFO, UNKNOWN = "pass", "warn", "fail", "info", "unknown"


@dataclass
class Subject:
    """Everything the checks look at. None means it could not be found out."""
    signature: dict | None = None        # None: not checked yet
    protections: Protections | None = None
    folder_writable: bool | None = None
    elevated: bool | None = None
    system_account: bool = False
    exposed_hosts: list[str] = field(default_factory=list)
    open_ports: list[int] = field(default_factory=list)
    starts: str = ""
    has_file: bool = True


@dataclass
class Check:
    id: str
    title: str
    status: str
    detail: str
    points: int = 0      # taken off the score


def _signature(subject: Subject) -> Check:
    signature = subject.signature
    if not subject.has_file:
        return Check("signature", "Publisher", UNKNOWN, "Windows doesn't show which file this is, so it can't be checked.")
    if signature is None:
        return Check("signature", "Publisher", UNKNOWN, "Not checked yet.")
    status, signer = signature.get("status"), signature.get("signer") or "an unnamed publisher"
    if status == "Valid":
        return Check("signature", "Publisher confirmed", PASS,
                     f"Signed by {signer}, and the file hasn't been changed since.")
    if status == "Package":
        return Check("signature", "Publisher confirmed", PASS,
                     "Installed as a signed Windows package, which Windows checks as a whole.")
    if status == "NotSigned":
        return Check("signature", "Publisher not confirmed", FAIL,
                     "The file isn't signed, so nothing proves who made it or that it hasn't been changed.", 25)
    if status == "HashMismatch":
        return Check("signature", "File was changed after signing", FAIL,
                     f"It carries a signature from {signer}, but the contents no longer match. Reinstall it from the "
                     "maker's own website.", 60)
    if status in ("NotTrusted", "UnknownError"):
        return Check("signature", "Publisher not trusted", FAIL,
                     f"Signed by {signer}, but Windows doesn't trust that signature.", 30)
    return Check("signature", "Publisher", UNKNOWN, "Windows could not check the signature.")


def _memory(subject: Subject) -> Check:
    p = subject.protections
    if p is None:
        return Check("memory", "Built-in attack protection", UNKNOWN, "The file could not be read.")
    missing, points = [], 0
    if not p.aslr:
        missing.append("random memory layout (ASLR)")
        points += 12
    if not p.dep:
        missing.append("blocking data from running as code (DEP)")
        points += 12
    if p.bits == 64 and p.aslr and not p.high_entropy:
        missing.append("full-range random layout")
        points += 2
    if not p.cfg and not p.dotnet:
        missing.append("Control Flow Guard")
        points += 3
    if p.bits == 32:
        missing.append("64-bit")
        points += 3
    if not missing:
        return Check("memory", "Built-in attack protection is on", PASS,
                     "Built with the protections that make break-ins through bugs harder.")
    serious = not p.aslr or not p.dep
    return Check("memory", "Important attack protection is missing" if serious else "Some attack protection is missing",
                 FAIL if serious else WARN, "Built without: " + ", ".join(missing) + ".", points)


def evaluate(subject: Subject) -> dict:
    windows = bool(subject.signature and subject.signature.get("windows") and subject.signature.get("status") == "Valid")
    checks = [_signature(subject)]
    if subject.has_file:
        checks.append(_memory(subject))

    if subject.exposed_hosts:
        shown = ", ".join(subject.exposed_hosts[:3]) + (" and others" if len(subject.exposed_hosts) > 3 else "")
        checks.append(Check("encryption", "Uses unencrypted connections", FAIL,
                            f"What it sends to {shown} can be read by others along the way.", 20))
    else:
        checks.append(Check("encryption", "No unencrypted connections seen", PASS,
                            "Every internet connection seen so far used a port meant for encrypted traffic, or one "
                            "AppInsights doesn't recognise."))

    if subject.open_ports:
        ports = ", ".join(str(port) for port in subject.open_ports[:6]) + ("…" if len(subject.open_ports) > 6 else "")
        checks.append(Check("listening", "Accepts connections from other computers", INFO if windows else WARN,
                            f"Open port{'s' if len(subject.open_ports) > 1 else ''}: {ports}. The Windows firewall may "
                            "still block them.", 0 if windows else 8))
    else:
        checks.append(Check("listening", "Closed to other computers", PASS, "It isn't waiting for incoming connections."))

    if subject.has_file and subject.folder_writable is not None:
        checks.append(
            Check("folder", "Other programs can change it", WARN,
                  "It's installed in a folder that any program you run can write to.", 8)
            if subject.folder_writable else
            Check("folder", "Protected from changes", PASS, "Changing its files takes administrator permission."))

    if subject.elevated or subject.system_account:
        account = "the Windows system account" if subject.system_account else "administrator rights"
        checks.append(Check("rights", "Has full control of the computer", INFO if windows else WARN,
                            f"It runs with {account}, so a fault in it affects everything.", 0 if windows else 5))
    elif subject.elevated is False:
        checks.append(Check("rights", "Runs with normal rights", PASS, "It can't change Windows or other users' files."))
    if subject.starts:
        checks.append(Check("startup", "Starts by itself", INFO, f"Windows starts it {subject.starts}."))

    score = max(0, 100 - sum(check.points for check in checks))
    settled = checks[0].status != UNKNOWN
    order = [FAIL, WARN, UNKNOWN, INFO, PASS]
    return {"score": score if settled else None,
            "rating": None if not settled else "good" if score >= 85 else "fair" if score >= 65 else "weak",
            "windows": windows,
            "checks": [asdict(check) for check in sorted(checks, key=lambda c: (order.index(c.status), -c.points))]}
