"""Layer 1 Phase 1: Ed25519 node identity and physical pairing."""

from __future__ import annotations

import json
import os
import stat
from types import SimpleNamespace

import pytest

from mempalace.mesh_identity import (
    MeshIdentityError,
    create_identity,
    fingerprint,
    get_identity,
    is_member,
    list_members,
    list_pending,
    load_identity,
    load_private_key,
    mesh_dir,
    normalize_fingerprint,
    normalize_public_key,
    pair_member,
    pending_by_name,
    queue_pending,
    sign_utf8,
    verify_utf8,
)


@pytest.fixture
def mesh_home(tmp_path, monkeypatch):
    monkeypatch.setenv("MEMPALACE_MESH_DIR", str(tmp_path / "mesh"))
    return tmp_path / "mesh"


def _peer_identity(tmp_path, monkeypatch, host: str):
    """Mint a throwaway identity in a separate mesh dir, then restore ours."""
    ours = os.environ["MEMPALACE_MESH_DIR"]
    other = tmp_path / f"peer-{host}"
    monkeypatch.setenv("MEMPALACE_MESH_DIR", str(other))
    identity = create_identity(host=host)
    seed = (other / "ed25519.seed").read_bytes()
    monkeypatch.setenv("MEMPALACE_MESH_DIR", ours)
    return identity, seed


class TestMint:
    def test_mint_persist_stable(self, mesh_home):
        first = get_identity(host="verona1")
        again = get_identity(host="verona1")
        assert first.public_key_hex == again.public_key_hex
        assert first.fingerprint == again.fingerprint
        assert first.host == "verona1"
        assert len(first.public_key_hex) == 64
        data = json.loads((mesh_home / "identity.json").read_text(encoding="utf-8"))
        assert "private" not in json.dumps(data)
        assert data["public_key_hex"] == first.public_key_hex
        assert data["spec"] == "RFC 8032"

    def test_create_refuses_to_rotate(self, mesh_home):
        create_identity(host="verona1")
        with pytest.raises(MeshIdentityError, match="already exists"):
            create_identity(host="verona1")

    def test_seed_is_0600_and_32_bytes(self, mesh_home):
        create_identity(host="verona1")
        seed_path = mesh_home / "ed25519.seed"
        assert seed_path.stat().st_size == 32
        if os.name != "nt":
            assert stat.S_IMODE(seed_path.stat().st_mode) == 0o600

    def test_seed_never_enters_members_file(self, mesh_home):
        create_identity(host="verona1")
        seed_hex = (mesh_home / "ed25519.seed").read_bytes().hex()
        members_text = (mesh_home / "members.json").read_text(encoding="utf-8")
        identity_text = (mesh_home / "identity.json").read_text(encoding="utf-8")
        assert seed_hex not in members_text
        assert seed_hex not in identity_text

    def test_corrupt_identity_fails_loudly(self, mesh_home):
        create_identity(host="verona1")
        (mesh_home / "identity.json").write_text("not json", encoding="utf-8")
        with pytest.raises(MeshIdentityError, match="corrupt"):
            load_identity()

    def test_split_seed_and_identity_fails(self, mesh_home):
        create_identity(host="verona1")
        (mesh_home / "ed25519.seed").write_bytes(b"\x00" * 32)
        if os.name != "nt":
            os.chmod(mesh_home / "ed25519.seed", 0o600)
        with pytest.raises(MeshIdentityError, match="does not match"):
            load_identity()

    def test_seed_group_readable_fails(self, mesh_home):
        if os.name == "nt":
            pytest.skip("unix modes")
        create_identity(host="verona1")
        os.chmod(mesh_home / "ed25519.seed", 0o640)
        with pytest.raises(MeshIdentityError, match="0600"):
            load_private_key()


class TestFingerprint:
    def test_canonical_and_grouped_match(self, mesh_home):
        identity = create_identity(host="verona1")
        grouped = ":".join(identity.public_key_hex[i : i + 2] for i in range(0, 64, 2))
        assert normalize_public_key(grouped) == identity.public_key_hex
        assert fingerprint(grouped) == identity.fingerprint
        assert normalize_fingerprint(identity.fingerprint.replace("-", "")) == identity.fingerprint

    def test_rejects_short_key(self):
        with pytest.raises(MeshIdentityError, match="64 hex"):
            normalize_public_key("ab")


class TestPairing:
    def test_pair_requires_matching_fingerprint(self, mesh_home, tmp_path, monkeypatch):
        create_identity(host="verona1")
        peer, _ = _peer_identity(tmp_path, monkeypatch, "verona3")
        with pytest.raises(MeshIdentityError, match="does not match"):
            pair_member(
                name="verona3",
                public_key_hex=peer.public_key_hex,
                confirm_fingerprint="0000-0000-0000-0000",
            )
        member = pair_member(
            name="verona3",
            public_key_hex=peer.public_key_hex,
            confirm_fingerprint=peer.fingerprint,
        )
        assert member.name == "verona3"
        assert member.role == "peer"
        assert member.admitted_by == "physical-pairing"
        assert is_member(peer.public_key_hex)
        names = [m.name for m in list_members()]
        assert names == ["verona1", "verona3"]

    def test_pair_is_idempotent(self, mesh_home, tmp_path, monkeypatch):
        create_identity(host="verona1")
        peer, _ = _peer_identity(tmp_path, monkeypatch, "verona3")
        first = pair_member(
            name="verona3",
            public_key_hex=peer.public_key_hex,
            confirm_fingerprint=peer.fingerprint,
        )
        again = pair_member(
            name="verona3",
            public_key_hex=peer.public_key_hex,
            confirm_fingerprint=peer.fingerprint,
        )
        assert first == again
        assert len(list_members()) == 2

    def test_pair_refuses_rename_in_place(self, mesh_home, tmp_path, monkeypatch):
        create_identity(host="verona1")
        peer, _ = _peer_identity(tmp_path, monkeypatch, "verona3")
        pair_member(
            name="verona3",
            public_key_hex=peer.public_key_hex,
            confirm_fingerprint=peer.fingerprint,
        )
        with pytest.raises(MeshIdentityError, match="already admitted"):
            pair_member(
                name="verona5",
                public_key_hex=peer.public_key_hex,
                confirm_fingerprint=peer.fingerprint,
            )

    def test_pair_refuses_self(self, mesh_home):
        identity = create_identity(host="verona1")
        with pytest.raises(MeshIdentityError, match="this machine"):
            pair_member(
                name="impostor",
                public_key_hex=identity.public_key_hex,
                confirm_fingerprint=identity.fingerprint,
            )

    def test_pair_without_identity_fails(self, mesh_home):
        with pytest.raises(MeshIdentityError, match="no mesh identity"):
            pair_member(
                name="verona3",
                public_key_hex="ab" * 32,
                confirm_fingerprint="0000-0000-0000-0000",
            )

    def test_four_machine_membership(self, mesh_home, tmp_path, monkeypatch):
        create_identity(host="verona1")
        for host in ("verona3", "verona4", "verona5"):
            peer, _ = _peer_identity(tmp_path, monkeypatch, host)
            pair_member(
                name=host,
                public_key_hex=peer.public_key_hex,
                confirm_fingerprint=peer.fingerprint,
            )
        names = [m.name for m in list_members()]
        assert names == ["verona1", "verona3", "verona4", "verona5"]


class TestSign:
    def test_roundtrip_and_reject_tamper(self, mesh_home):
        identity = create_identity(host="verona1")
        sig = sign_utf8("pair-offer")
        assert verify_utf8(identity.public_key_hex, "pair-offer", sig)
        assert not verify_utf8(identity.public_key_hex, "pair-offer-tampered", sig)


class TestPending:
    def test_queue_is_not_membership(self, mesh_home, tmp_path, monkeypatch):
        create_identity(host="verona1")
        peer, _ = _peer_identity(tmp_path, monkeypatch, "verona4")
        offer = queue_pending(name="verona4", public_key_hex=peer.public_key_hex)
        assert offer.fingerprint == peer.fingerprint
        assert not is_member(peer.public_key_hex)
        assert pending_by_name("verona4").public_key_hex == peer.public_key_hex

    def test_pair_clears_pending(self, mesh_home, tmp_path, monkeypatch):
        create_identity(host="verona1")
        peer, _ = _peer_identity(tmp_path, monkeypatch, "verona4")
        queue_pending(name="verona4", public_key_hex=peer.public_key_hex)
        pair_member(
            name="verona4",
            public_key_hex=peer.public_key_hex,
            confirm_fingerprint=peer.fingerprint,
        )
        assert is_member(peer.public_key_hex)
        assert list_pending() == []


class TestCli:
    def test_identity_pair_members(self, mesh_home, tmp_path, monkeypatch, capsys):
        from mempalace.cli import cmd_mesh

        cmd_mesh(SimpleNamespace(mesh_action="identity", host="verona1", json=True))
        minted = json.loads(capsys.readouterr().out)
        assert minted["host"] == "verona1"
        assert minted["minted"] is True

        cmd_mesh(SimpleNamespace(mesh_action="identity", host="verona1", json=True))
        shown = json.loads(capsys.readouterr().out)
        assert shown["minted"] is False
        assert shown["public_key_hex"] == minted["public_key_hex"]

        peer, _ = _peer_identity(tmp_path, monkeypatch, "verona3")
        cmd_mesh(
            SimpleNamespace(
                mesh_action="pair",
                name="verona3",
                pubkey=peer.public_key_hex,
                confirm_fingerprint=peer.fingerprint,
                json=True,
            )
        )
        admitted = json.loads(capsys.readouterr().out)
        assert admitted["admitted"]["name"] == "verona3"
        assert admitted["member_count"] == 2

        cmd_mesh(SimpleNamespace(mesh_action="members", json=True))
        listing = json.loads(capsys.readouterr().out)
        assert [m["name"] for m in listing["members"]] == ["verona1", "verona3"]

    def test_pair_from_pending_without_pubkey(self, mesh_home, tmp_path, monkeypatch, capsys):
        from mempalace.cli import cmd_mesh

        cmd_mesh(SimpleNamespace(mesh_action="identity", host="verona1", json=True))
        capsys.readouterr()
        peer, _ = _peer_identity(tmp_path, monkeypatch, "verona4")
        queue_pending(name="verona4", public_key_hex=peer.public_key_hex, source_hint="test")
        cmd_mesh(
            SimpleNamespace(
                mesh_action="pair",
                name="verona4",
                pubkey=None,
                confirm_fingerprint=peer.fingerprint,
                json=True,
            )
        )
        admitted = json.loads(capsys.readouterr().out)
        assert admitted["admitted"]["name"] == "verona4"
        assert list_pending() == []

    def test_pair_wrong_fingerprint_exits(self, mesh_home, tmp_path, monkeypatch):
        from mempalace.cli import cmd_mesh

        cmd_mesh(SimpleNamespace(mesh_action="identity", host="verona1", json=True))
        peer, _ = _peer_identity(tmp_path, monkeypatch, "verona3")
        with pytest.raises(SystemExit) as caught:
            cmd_mesh(
                SimpleNamespace(
                    mesh_action="pair",
                    name="verona3",
                    pubkey=peer.public_key_hex,
                    confirm_fingerprint="ffff-ffff-ffff-ffff",
                    json=True,
                )
            )
        assert caught.value.code == 1

    def test_mesh_dir_is_host_level_not_palace_relative(self, mesh_home):
        create_identity(host="verona1")
        assert mesh_dir() == mesh_home
        assert (mesh_home / "ed25519.seed").is_file()
        assert (mesh_home / "identity.json").is_file()
        assert (mesh_home / "members.json").is_file()
