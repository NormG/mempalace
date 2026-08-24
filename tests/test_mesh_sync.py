"""Layer 1 replica sync: member-only /sync/* over mesh TLS, no bearer token."""

from __future__ import annotations

import os

import pytest

from mempalace.logstream import LOGSTREAM_DB_FILENAME, Logstream
from mempalace.logsync import sync_all
from mempalace.mesh_identity import create_identity, pair_member
from mempalace.mesh_server import (
    MeshHttpsTransport,
    MeshProtocolError,
    send_ping,
    send_sync_get,
    start_mesh_server,
)


@pytest.fixture
def paired(tmp_path, monkeypatch):
    alice_mesh = tmp_path / "alice-mesh"
    bob_mesh = tmp_path / "bob-mesh"
    monkeypatch.setenv("MEMPALACE_MESH_DIR", str(alice_mesh))
    alice = create_identity(host="alice")
    monkeypatch.setenv("MEMPALACE_MESH_DIR", str(bob_mesh))
    bob = create_identity(host="bob")
    monkeypatch.setenv("MEMPALACE_MESH_DIR", str(alice_mesh))
    pair_member(
        name="bob",
        public_key_hex=bob.public_key_hex,
        confirm_fingerprint=bob.fingerprint,
    )
    monkeypatch.setenv("MEMPALACE_MESH_DIR", str(bob_mesh))
    pair_member(
        name="alice",
        public_key_hex=alice.public_key_hex,
        confirm_fingerprint=alice.fingerprint,
    )
    alice_palace = tmp_path / "alice-palace"
    bob_palace = tmp_path / "bob-palace"
    alice_palace.mkdir()
    bob_palace.mkdir()
    return alice, bob, alice_mesh, bob_mesh, alice_palace, bob_palace


def _logstream(palace):
    return Logstream(db_path=os.path.join(str(palace), LOGSTREAM_DB_FILENAME))


class TestMeshReplicaSync:
    def test_member_pulls_remote_ops(self, paired, monkeypatch):
        alice, bob, alice_mesh, bob_mesh, alice_palace, bob_palace = paired
        ls_alice = _logstream(alice_palace)
        event = ls_alice.append_event(
            type="note",
            stream="mesh/test",
            room="sync",
            from_agent="alice",
            body="drawer from alice",
        )
        ls_alice.close()

        monkeypatch.setenv("MEMPALACE_MESH_DIR", str(alice_mesh))
        httpd = start_mesh_server("127.0.0.1", 0, palace_path=str(alice_palace))
        port = httpd.server_address[1]
        try:
            monkeypatch.setenv("MEMPALACE_MESH_DIR", str(bob_mesh))
            send_ping("127.0.0.1", port, alice.public_key_hex)
            ls_bob = _logstream(bob_palace)
            try:
                transport = MeshHttpsTransport(str(bob_palace))
                results = sync_all(ls_bob, str(bob_palace), transport=transport)
                assert results and not results[0].get("error"), results
                assert results[0]["pulled_events"] == 1
                assert ls_bob.version_vector().get(event["origin_replica"]) == event["origin_seq"]
            finally:
                ls_bob.close()
        finally:
            httpd.shutdown()

    def test_non_member_cannot_read_sync(self, paired, monkeypatch, tmp_path):
        import json
        import subprocess
        import sys

        alice, _bob, alice_mesh, _bob_mesh, alice_palace, _bob_palace = paired
        ls_alice = _logstream(alice_palace)
        ls_alice.append_event(
            type="note",
            stream="mesh/test",
            room="sync",
            from_agent="alice",
            body="secret",
        )
        ls_alice.close()

        stranger_mesh = tmp_path / "stranger-mesh"
        monkeypatch.setenv("MEMPALACE_MESH_DIR", str(stranger_mesh))
        stranger = create_identity(host="stranger")

        env = os.environ.copy()
        env["MEMPALACE_MESH_DIR"] = str(alice_mesh)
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
                "--palace",
                str(alice_palace),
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
        port = int(json.loads(line)["listening"].rsplit(":", 1)[1])
        try:
            monkeypatch.setenv("MEMPALACE_MESH_DIR", str(stranger_mesh))
            with pytest.raises(MeshProtocolError, match="not a member"):
                send_sync_get("127.0.0.1", port, alice.public_key_hex, "/sync/version_vector")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        assert stranger.public_key_hex != alice.public_key_hex
