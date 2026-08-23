"""Layer 1 Phase 3: mDNS hints are not membership."""

from __future__ import annotations

import pytest

from mempalace.mesh_identity import create_identity, is_member, list_members, list_pending
from mempalace.mesh_mdns import (
    _lan_ips_from_ifaces,
    advertise,
    browse,
    lan_ipv4_addresses,
    preferred_hint_ip,
)


@pytest.fixture
def mesh_home(tmp_path, monkeypatch):
    monkeypatch.setenv("MEMPALACE_MESH_DIR", str(tmp_path / "mesh"))
    return tmp_path / "mesh"


def test_loopback_bind_advertises_loopback_only():
    assert lan_ipv4_addresses("127.0.0.1") == ["127.0.0.1"]


def test_explicit_bind_is_published_as_is():
    assert lan_ipv4_addresses("192.168.2.249") == ["192.168.2.249"]


def test_lan_ips_skip_vpn_and_docker_ifaces():
    pairs = [
        ("lo", "127.0.0.1"),
        ("enp42s0", "192.168.2.249"),
        ("nordlynx", "10.5.0.2"),
        ("docker0", "172.17.0.1"),
        ("br-a58a2ff42d65", "192.168.0.1"),
        ("wlo1", "192.168.2.50"),
    ]
    assert _lan_ips_from_ifaces(pairs) == ["192.168.2.249", "192.168.2.50"]


def test_preferred_hint_ip_ranks_rfc1918_over_vpn_default_route():
    assert preferred_hint_ip(["10.5.0.2", "192.168.2.249"]) == "192.168.2.249"
    assert preferred_hint_ip(["127.0.0.1", "192.168.2.249"]) == "192.168.2.249"


def test_wildcard_bind_does_not_use_default_route(monkeypatch):
    monkeypatch.setattr(
        "mempalace.mesh_mdns._iface_ipv4_pairs",
        lambda: [("enp42s0", "192.168.2.249"), ("nordlynx", "10.5.0.2")],
    )
    assert lan_ipv4_addresses("0.0.0.0") == ["192.168.2.249"]


def test_browse_does_not_admit(mesh_home):
    identity = create_identity(host="alice")
    mdns = advertise("127.0.0.1", 17832)
    try:
        hints = browse(timeout_s=1.5)
    finally:
        mdns.close()
    if not any(h.fingerprint == identity.fingerprint for h in hints):
        pytest.skip("no mDNS multicast on this host")
    for hint in hints:
        assert hint.trusted is False
    assert list_members()[0].public_key_hex == identity.public_key_hex
    assert len(list_members()) == 1
    assert list_pending() == []
    for hint in hints:
        if hint.public_key_hex and hint.public_key_hex != identity.public_key_hex:
            assert not is_member(hint.public_key_hex)
