"""mDNS/DNS-SD address hints for the mesh (Layer 1 Phase 3).

RFC 004 named ``_mempalace._udp``. Phase 2's join/ping is TLS/TCP, so we
also advertise ``_mempalace._tcp`` with the join port. A discovered name
is never membership: fingerprint confirm still admits.
"""

from __future__ import annotations

import socket
import time
from dataclasses import dataclass

from zeroconf import ServiceBrowser, ServiceInfo, ServiceListener, Zeroconf

from .mesh_identity import get_identity

TCP_SERVICE = "_mempalace._tcp.local."
UDP_SERVICE = "_mempalace._udp.local."
_BROWSE_S = 2.0


@dataclass(frozen=True)
class MeshHint:
    name: str
    fingerprint: str
    public_key_hex: str
    host: str
    port: int
    service: str
    trusted: bool = False


def lan_ipv4_addresses(bind_host: str) -> list[str]:
    """Addresses to publish. Loopback only when the listener is loopback."""
    bind = (bind_host or "").strip().lower()
    if bind in ("127.0.0.1", "localhost", "::1"):
        return ["127.0.0.1"]
    found: list[str] = []
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("1.1.1.1", 80))
            found.append(probe.getsockname()[0])
        finally:
            probe.close()
    except OSError:
        pass
    hostname = socket.gethostname()
    try:
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET, socket.SOCK_STREAM):
            ip = info[4][0]
            if not ip.startswith("127.") and ip not in found:
                found.append(ip)
    except socket.gaierror:
        pass
    return found or ["127.0.0.1"]


def _txt(identity, port: int) -> dict[bytes, bytes]:
    return {
        b"name": identity.host.encode("ascii", "replace"),
        b"fp": identity.fingerprint.encode("ascii"),
        b"pk": identity.public_key_hex.encode("ascii"),
        b"tcp": str(port).encode("ascii"),
        b"hint": b"untrusted",
    }


def _info(service: str, identity, port: int, addresses: list[str]) -> ServiceInfo:
    packed = [socket.inet_aton(ip) for ip in addresses]
    instance = f"{identity.host}.{service}"
    return ServiceInfo(
        service,
        instance,
        addresses=packed,
        port=port,
        properties=_txt(identity, port),
        server=f"{identity.host}.local.",
    )


class MdnsAdvertisement:
    """Registers TCP + UDP DNS-SD records for this identity. Close to unregister."""

    def __init__(self, zc: Zeroconf, infos: list[ServiceInfo]):
        self._zc = zc
        self._infos = infos

    def close(self) -> None:
        for info in self._infos:
            try:
                self._zc.unregister_service(info)
            except Exception:
                pass
        self._zc.close()


def advertise(bind_host: str, port: int) -> MdnsAdvertisement:
    """Publish this node's join port. Does not admit anyone."""
    identity = get_identity(create=False)
    addresses = lan_ipv4_addresses(bind_host)
    zc = Zeroconf()
    infos = [
        _info(TCP_SERVICE, identity, port, addresses),
        _info(UDP_SERVICE, identity, port, addresses),
    ]
    for info in infos:
        zc.register_service(info)
    return MdnsAdvertisement(zc, infos)


class _Collector(ServiceListener):
    def __init__(self) -> None:
        self.hints: dict[str, MeshHint] = {}

    def add_service(self, zc: Zeroconf, type_: str, name: str) -> None:
        self._take(zc, type_, name)

    def update_service(self, zc: Zeroconf, type_: str, name: str) -> None:
        self._take(zc, type_, name)

    def remove_service(self, zc: Zeroconf, type_: str, name: str) -> None:
        self.hints.pop(name, None)

    def _take(self, zc: Zeroconf, type_: str, name: str) -> None:
        info = zc.get_service_info(type_, name, timeout=1000)
        if info is None:
            return
        props = info.decoded_properties
        fp = str(props.get("fp") or "")
        pk = str(props.get("pk") or "")
        label = str(props.get("name") or name.split(".")[0])
        parsed = info.parsed_addresses()
        host = parsed[0] if parsed else ""
        port = int(props.get("tcp") or info.port or 0)
        if not host or not port:
            return
        self.hints[f"{pk or fp}:{host}:{port}"] = MeshHint(
            name=label,
            fingerprint=fp,
            public_key_hex=pk,
            host=host,
            port=port,
            service=type_,
            trusted=False,
        )


def browse(timeout_s: float = _BROWSE_S) -> list[MeshHint]:
    """Return untrusted address hints. Never writes members.json."""
    zc = Zeroconf()
    collector = _Collector()
    browsers = [
        ServiceBrowser(zc, TCP_SERVICE, collector),
        ServiceBrowser(zc, UDP_SERVICE, collector),
    ]
    try:
        time.sleep(max(0.2, timeout_s))
        return sorted(collector.hints.values(), key=lambda h: (h.name, h.host, h.port))
    finally:
        for browser in browsers:
            browser.cancel()
        zc.close()
