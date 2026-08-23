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
# Default-route probes follow VPN. Skip tunnels, container bridges, and CGNAT.
_SKIP_IFACE_PREFIXES = (
    "docker",
    "br-",
    "br0",
    "bridge",
    "veth",
    "virbr",
    "cni",
    "flannel",
    "lxc",
    "nord",
    "wg",
    "tun",
    "tap",
    "tailscale",
    "zt",
    "utun",
    "awdl",
    "llw",
    "anpi",
    "vnet",
    "vmnet",
)


@dataclass(frozen=True)
class MeshHint:
    name: str
    fingerprint: str
    public_key_hex: str
    host: str
    port: int
    service: str
    trusted: bool = False


def _is_loopback_iface(name: str) -> bool:
    n = (name or "").strip().lower()
    return n == "lo" or n == "loopback" or (n.startswith("lo") and n[2:].isdigit())


def _is_skipped_iface(name: str) -> bool:
    n = (name or "").strip().lower()
    if not n or _is_loopback_iface(n):
        return True
    return n.startswith(_SKIP_IFACE_PREFIXES)


def _is_unusable_ipv4(ip: str) -> bool:
    try:
        packed = socket.inet_aton(ip)
    except OSError:
        return True
    a, b = packed[0], packed[1]
    if a == 127 or a == 0 or a >= 224:
        return True
    if a == 169 and b == 254:
        return True
    if a == 100 and 64 <= b <= 127:
        return True
    if a == 172 and b == 17:
        return True
    return False


def _hint_rank(ip: str) -> tuple[int, str]:
    try:
        packed = socket.inet_aton(ip)
    except OSError:
        return (9, ip)
    a, b = packed[0], packed[1]
    if a == 192 and b == 168:
        return (0, ip)
    if a == 172 and 16 <= b <= 31:
        return (1, ip)
    if a == 10:
        return (2, ip)
    return (3, ip)


def _iface_ipv4_pairs() -> list[tuple[str, str]]:
    """(interface name, IPv4) for adapters that are not tunnels or bridges."""
    from ifaddr import get_adapters

    pairs: list[tuple[str, str]] = []
    for adapter in get_adapters():
        names = [n for n in (adapter.name or "", adapter.nice_name or "") if n]
        if not names or any(_is_skipped_iface(n) for n in names):
            continue
        label = names[0]
        for ipinfo in adapter.ips:
            addr = ipinfo.ip
            if not isinstance(addr, str):
                continue
            pairs.append((label, addr))
    return pairs


def _lan_ips_from_ifaces(pairs: list[tuple[str, str]]) -> list[str]:
    found: list[str] = []
    for name, ip in pairs:
        if _is_skipped_iface(name) or _is_unusable_ipv4(ip):
            continue
        if ip not in found:
            found.append(ip)
    found.sort(key=_hint_rank)
    return found


def lan_ipv4_addresses(bind_host: str) -> list[str]:
    """LAN-facing IPv4 hints. Never the default route (VPN) or loopback."""
    bind = (bind_host or "").strip().lower()
    if bind in ("127.0.0.1", "localhost", "::1"):
        return ["127.0.0.1"]
    if bind not in ("", "0.0.0.0", "*", "::", "[::]"):
        try:
            socket.inet_aton(bind)
        except OSError:
            pass
        else:
            return [bind]
    return _lan_ips_from_ifaces(_iface_ipv4_pairs()) or ["127.0.0.1"]


def preferred_hint_ip(addresses: list[str]) -> str:
    usable = [ip for ip in addresses if ip and not _is_unusable_ipv4(ip)]
    if not usable:
        return addresses[0] if addresses else ""
    return sorted(usable, key=_hint_rank)[0]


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

    def __init__(self, zc: Zeroconf, infos: list[ServiceInfo], addresses: list[str]):
        self._zc = zc
        self._infos = infos
        self.addresses = addresses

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
    return MdnsAdvertisement(zc, infos, addresses)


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
        host = preferred_hint_ip(parsed)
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
