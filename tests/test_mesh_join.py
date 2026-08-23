"""Layer 1 Phase 2: unverified join stays pending; ping is members only."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from mempalace.mesh_identity import create_identity, is_member, list_pending, pair_member
from mempalace.mesh_server import MeshHttpsTransport, MeshProtocolError, send_join, send_ping
from mempalace.transport import get_transport


@pytest.fixture
def alice_bob(tmp_path, monkeypatch):
    alice_dir = tmp_path / "alice"
    bob_dir = tmp_path / "bob"
    monkeypatch.setenv("MEMPALACE_MESH_DIR", str(alice_dir))
    alice = create_identity(host="alice")
    monkeypatch.setenv("MEMPALACE_MESH_DIR", str(bob_dir))
    bob = create_identity(host="bob")
    return alice, bob, alice_dir, bob_dir


def _listen(alice_dir):
    env = os.environ.copy()
    env["MEMPALACE_MESH_DIR"] = str(alice_dir)
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "mempalace",
            "mesh",
            "listen",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--json",
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    line = proc.stdout.readline()
    if not line:
        proc.kill()
        err = proc.stderr.read() if proc.stderr else ""
        raise AssertionError(f"listen produced no stdout: {err}")
    payload = json.loads(line)
    _host, port_s = payload["listening"].rsplit(":", 1)
    return proc, int(port_s)


class TestJoinPending:
    def test_join_is_pending_until_pair(self, alice_bob, monkeypatch):
        alice, bob, alice_dir, bob_dir = alice_bob
        proc, port = _listen(alice_dir)
        try:
            monkeypatch.setenv("MEMPALACE_MESH_DIR", str(bob_dir))
            result = send_join("127.0.0.1", port)
            assert result["queued"] is True
            assert result["server"]["name"] == "alice"
            assert result["server"]["fingerprint"] == alice.fingerprint
            assert not is_member(alice.public_key_hex)
            assert [o.name for o in list_pending()] == ["alice"]

            monkeypatch.setenv("MEMPALACE_MESH_DIR", str(alice_dir))
            assert not is_member(bob.public_key_hex)
            assert [o.name for o in list_pending()] == ["bob"]

            monkeypatch.setenv("MEMPALACE_MESH_DIR", str(bob_dir))
            with pytest.raises(MeshProtocolError, match="not a member"):
                send_ping("127.0.0.1", port, alice.public_key_hex)

            monkeypatch.setenv("MEMPALACE_MESH_DIR", str(alice_dir))
            pair_member(
                name="bob",
                public_key_hex=bob.public_key_hex,
                confirm_fingerprint=bob.fingerprint,
            )
            monkeypatch.setenv("MEMPALACE_MESH_DIR", str(bob_dir))
            pair_member(
                name="alice",
                public_key_hex=alice.public_key_hex,
                confirm_fingerprint=alice.fingerprint,
            )
            pong = send_ping("127.0.0.1", port, alice.public_key_hex)
            assert pong["ok"] is True
            assert pong["self"] == "alice"
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


class TestMeshTransportFactory:
    def test_mesh_selects_ed25519_transport(self, palace_path, monkeypatch, tmp_path):
        monkeypatch.setenv("MEMPALACE_MESH_DIR", str(tmp_path / "mesh"))
        identity = create_identity(host="alice")
        monkeypatch.setenv("MEMPALACE_TRANSPORT", "mesh")
        transport = get_transport(palace_path)
        assert isinstance(transport, MeshHttpsTransport)
        assert transport.self_id() == identity.public_key_hex
