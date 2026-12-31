"""The certificates that let the inspector open an app's encrypted connections.

A new authority is made each time AppInsights starts. Its private key only ever exists in memory, so a certificate
left behind on the computer can't be used by anyone, including a later run of AppInsights.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import ipaddress
import os
import secrets
import ssl
import tempfile
import threading
from ctypes import wintypes
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

NAME = "AppInsights inspection"


class Authority:
    def __init__(self):
        now = datetime.now(timezone.utc)
        self._from, self._until = now - timedelta(days=1), now + timedelta(days=7)
        self._key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{NAME} {secrets.token_hex(4)}"),
                             x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AppInsights, this computer only")])
        self.certificate = (
            x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(self._key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(self._from).not_valid_after(self._until)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(self._key.public_key()), critical=False)
            .sign(self._key, hashes.SHA256()))
        self.pem = self.certificate.public_bytes(serialization.Encoding.PEM)
        self.der = self.certificate.public_bytes(serialization.Encoding.DER)
        # One key for every site, so Chromium-based apps can be told to accept exactly this key and no other
        self._site_key = ec.generate_private_key(ec.SECP256R1())
        public = self._site_key.public_key().public_bytes(serialization.Encoding.DER,
                                                          serialization.PublicFormat.SubjectPublicKeyInfo)
        self.site_key_hash = base64.b64encode(hashlib.sha256(public).digest()).decode()
        self._contexts: dict[str, ssl.SSLContext] = {}
        self._lock = threading.Lock()
        # Programs that use Windows' own encryption, such as Git, refuse a certificate if they can't check whether it was
        # withdrawn. The proxy answers that question at this address, with a list that is always empty.
        self.withdrawn_path = f"/{secrets.token_hex(8)}.crl"
        self.withdrawn_at = ""       # the full address, set by the proxy once it has a port
        self.withdrawn = (
            x509.CertificateRevocationListBuilder().issuer_name(subject).last_update(self._from).next_update(self._until)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self._key.public_key()), critical=False)
            .add_extension(x509.CRLNumber(1), critical=False)
            .sign(self._key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))

    def context_for(self, host: str) -> ssl.SSLContext:
        with self._lock:
            context = self._contexts.get(host)
            if context is None:
                context = self._contexts[host] = self._make_context(host)
                if len(self._contexts) > 500:       # a page can ask for endless made-up names
                    del self._contexts[next(iter(self._contexts))]
            return context

    def _make_context(self, host: str) -> ssl.SSLContext:
        try:
            name: x509.GeneralName = x509.IPAddress(ipaddress.ip_address(host))
        except ValueError:
            name = x509.DNSName(host)
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])]))
            .issuer_name(self.certificate.subject).public_key(self._site_key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(self._from).not_valid_after(self._until)
            .add_extension(x509.SubjectAlternativeName([name]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self._key.public_key()), critical=False))
        if self.withdrawn_at:
            builder = builder.add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
                [x509.UniformResourceIdentifier(self.withdrawn_at)], None, None, None)]), critical=False)
        certificate = builder.sign(self._key, hashes.SHA256())
        # Python can only load a key from a file. The file is encrypted with a password that stays in memory,
        # and is deleted straight away.
        password = secrets.token_bytes(32).hex().encode()
        pem = (certificate.public_bytes(serialization.Encoding.PEM) + self.pem + self._site_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(password)))
        handle, path = tempfile.mkstemp(prefix="appinsights-", suffix=".pem")
        try:
            with os.fdopen(handle, "wb") as file:
                file.write(pem)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(path, password=password)
        finally:
            os.unlink(path)
        context.set_alpn_protocols(["http/1.1"])
        return context

    def write_files(self, folder: Path) -> tuple[Path, Path]:
        """The public certificate alone, and together with the ones Windows trusts, for apps that want a file."""
        folder.mkdir(parents=True, exist_ok=True)
        own, bundle = folder / "inspection-ca.pem", folder / "inspection-ca-bundle.pem"
        own.write_bytes(self.pem)
        trusted = {der for store in ("ROOT", "CA") for der, kind, _ in ssl.enum_certificates(store) if kind == "x509_asn"}
        bundle.write_bytes(self.pem + b"".join(ssl.DER_cert_to_PEM_cert(der).encode() for der in trusted))
        return own, bundle


# ---------------------------------------------------------------- Windows' list of trusted authorities, for this user

crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)


class _Context(ctypes.Structure):
    _fields_ = [("encoding", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_ubyte)), ("size", wintypes.DWORD),
                ("info", ctypes.c_void_p), ("store", ctypes.c_void_p)]


crypt32.CertOpenStore.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.LPCWSTR]
crypt32.CertOpenStore.restype = ctypes.c_void_p
crypt32.CertCloseStore.argtypes = [ctypes.c_void_p, wintypes.DWORD]
crypt32.CertAddEncodedCertificateToStore.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_char_p, wintypes.DWORD,
                                                     wintypes.DWORD, ctypes.c_void_p]
crypt32.CertEnumCertificatesInStore.argtypes = [ctypes.c_void_p, ctypes.POINTER(_Context)]
crypt32.CertEnumCertificatesInStore.restype = ctypes.POINTER(_Context)
crypt32.CertDuplicateCertificateContext.argtypes = [ctypes.POINTER(_Context)]
crypt32.CertDuplicateCertificateContext.restype = ctypes.POINTER(_Context)
crypt32.CertDeleteCertificateFromStore.argtypes = [ctypes.POINTER(_Context)]


class TrustStore:
    """Adding to and removing from "Root" makes Windows ask the user, every time."""

    def __init__(self, name: str = "Root"):
        self._name = name

    def _open(self) -> int:
        store = crypt32.CertOpenStore(10, 0, None, 0x00010000, self._name)   # SYSTEM_W, CURRENT_USER
        if not store:
            raise ctypes.WinError(ctypes.get_last_error())
        return store

    def _ours(self, store: int) -> list:
        found, item = [], crypt32.CertEnumCertificatesInStore(store, None)
        while item:
            der = ctypes.string_at(item.contents.data, item.contents.size)
            if NAME.encode() in der:
                name = x509.load_der_x509_certificate(der).subject.get_attributes_for_oid(NameOID.COMMON_NAME)
                if name and str(name[0].value).startswith(NAME + " "):
                    found.append((der, crypt32.CertDuplicateCertificateContext(item)))
            item = crypt32.CertEnumCertificatesInStore(store, item)
        return found

    def add(self, der: bytes) -> bool:
        store = self._open()
        try:
            return bool(crypt32.CertAddEncodedCertificateToStore(store, 1, der, len(der), 3, None))
        finally:
            crypt32.CertCloseStore(store, 0)

    def list(self) -> list[bytes]:
        store = self._open()
        try:
            return [der for der, _ in self._ours(store)]
        finally:
            crypt32.CertCloseStore(store, 0)

    def remove_all(self) -> bool:
        """Removes every certificate AppInsights ever added. True if none are left."""
        store = self._open()
        try:
            for _, context in self._ours(store):
                crypt32.CertDeleteCertificateFromStore(context)
        finally:
            crypt32.CertCloseStore(store, 0)
        return not self.list()
