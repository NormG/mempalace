"""Layer 1 Phase 3: mDNS hints are not membership."""

from __future__ import annotations

import pytest

from mempalace.mesh_identity import create_identity, is_member, list_members, list_pending
from mempalace.mesh_mdns import advertise, browse, lan_ipv4_addresses


@pytest.fixture
def mesh_home(tmp_path, monkeypatch):
    monkeypatch.setenv("MEMPALACE_MESH_DIR", str(tmp_path / "mesh"))
    return tmp_path / "mesh"


def test_loopback_bind_advertises_loopback_only():
    assert lan_ipv4_addresses("127.0.0.1") == ["127.0.0.1"]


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
