"""Mesh HTTPS listener: signed join offers + member-only ping (Layer 1 Phase 2).

Join is not membership. POST /mesh/join accepts a signed Ed25519 offer from
a stranger, queues it as pending, and never returns palace data. GET
/mesh/ping requires an admitted member. TLS 1.3 encrypts the pipe; the
certificate public key is the device identity. Address is a hint.
"""

from __future__ import annotations

import http.client
import json
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import urlparse

from .mesh_identity import (
    MeshIdentityError,
    fingerprint,
    get_identity,
    is_member,
    list_members,
    load_identity,
    queue_pending,
    sign_utf8,
    verify_utf8,
)
from .mesh_tls import client_ssl_context, public_key_from_der_cert, server_ssl_context
from .transport import Transport, TransportError

DEFAULT_MESH_PORT = 17832
_JOIN_MAX_SKEW_S = 300
_MAX_BODY = 8192
_JOIN_PREFIX = "MEMPALACE-JOIN-v1"


class MeshProtocolError(TransportError):
    """Join or ping failed (HTTP, signature, or membership)."""


def _join_message(name: str, public_key_hex: str, ts: int) -> str:
    return f"{_JOIN_PREFIX}|{name}|{public_key_hex}|{ts}"


def _ping_message(public_key_hex: str, ts: int) -> str:
    return f"MEMPALACE-PING-v1|{public_key_hex}|{ts}"


class _MeshHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or "0")
        if length < 0 or length > _MAX_BODY:
            raise MeshProtocolError("body too large")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise MeshProtocolError(f"invalid json: {exc}") from None
        if not isinstance(data, dict):
            raise MeshProtocolError("json object required")
        return data

    def _send(self, code: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _peer_cert_key(self) -> str | None:
        sock = self.connection
        if not isinstance(sock, ssl.SSLSocket):
            return None
        der = sock.getpeercert(binary_form=True)
        # Server sockets do not carry a client cert in this design.
        if not der:
            return None
        return public_key_from_der_cert(der)

    def do_POST(self) -> None:
        try:
            if self.path.split("?", 1)[0] != "/mesh/join":
                self._send(404, {"error": "not found"})
                return
            body = self._read_json()
            identity = get_identity(create=False)
            name = body.get("name")
            public_key_hex = body.get("public_key_hex")
            ts = body.get("ts")
            signature_hex = body.get("signature_hex")
            if not isinstance(name, str) or not isinstance(public_key_hex, str):
                raise MeshProtocolError("name and public_key_hex required")
            if not isinstance(ts, int) or not isinstance(signature_hex, str):
                raise MeshProtocolError("ts and signature_hex required")
            now = int(time.time())
            if abs(now - ts) > _JOIN_MAX_SKEW_S:
                raise MeshProtocolError("join offer timestamp outside window")
            message = _join_message(name, public_key_hex, ts)
            try:
                sig = bytes.fromhex(signature_hex)
            except ValueError as exc:
                raise MeshProtocolError("signature_hex is not hex") from exc
            if not verify_utf8(public_key_hex, message, sig):
                raise MeshProtocolError("join signature rejected")
            hint = f"{self.client_address[0]}:{self.client_address[1]}"
            already = is_member(public_key_hex)
            if not already:
                queue_pending(name=name, public_key_hex=public_key_hex, source_hint=hint)
            self._send(
                200,
                {
                    "queued": not already,
                    "already_member": already,
                    "server": {
                        "name": identity.host,
                        "public_key_hex": identity.public_key_hex,
                        "fingerprint": identity.fingerprint,
                    },
                },
            )
        except (MeshIdentityError, MeshProtocolError) as exc:
            self._send(400, {"error": str(exc)})

    def do_GET(self) -> None:
        try:
            if self.path.split("?", 1)[0] != "/mesh/ping":
                self._send(404, {"error": "not found"})
                return
            pub = self.headers.get("X-Mesh-Pub") or ""
            ts_raw = self.headers.get("X-Mesh-Ts") or ""
            sig_hex = self.headers.get("X-Mesh-Sig") or ""
            try:
                ts = int(ts_raw)
            except ValueError:
                raise MeshProtocolError("X-Mesh-Ts must be unix seconds")
            now = int(time.time())
            if abs(now - ts) > _JOIN_MAX_SKEW_S:
                raise MeshProtocolError("ping timestamp outside window")
            try:
                sig = bytes.fromhex(sig_hex)
            except ValueError as exc:
                raise MeshProtocolError("X-Mesh-Sig is not hex") from exc
            if not verify_utf8(pub, _ping_message(pub, ts), sig):
                raise MeshProtocolError("ping signature rejected")
            if not is_member(pub):
                self._send(403, {"error": "not a member"})
                return
            identity = get_identity(create=False)
            self._send(
                200,
                {
                    "ok": True,
                    "self": identity.host,
                    "members": len(list_members()),
                },
            )
        except (MeshIdentityError, MeshProtocolError) as exc:
            self._send(400, {"error": str(exc)})


def start_mesh_server(host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    """Bind TLS mesh listener. Port 0 picks an ephemeral port. Caller shuts down."""
    get_identity(create=False)
    httpd = ThreadingHTTPServer((host, port), _MeshHandler)
    httpd.socket = server_ssl_context().wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    httpd._mesh_thread = thread  # type: ignore[attr-defined]
    return httpd


def _https_json(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    body: dict | None = None,
    headers: dict | None = None,
    pin_public_key: str | None = None,
) -> tuple[int, dict, str]:
    ctx = client_ssl_context()
    conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=10)
    try:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
        hdrs = {"Host": f"{host}:{port}", "Connection": "close"}
        if raw is not None:
            hdrs["Content-Type"] = "application/json"
            hdrs["Content-Length"] = str(len(raw))
        if headers:
            hdrs.update(headers)
        conn.request(method, path, body=raw, headers=hdrs)
        sock = conn.sock
        if not isinstance(sock, ssl.SSLSocket):
            raise MeshProtocolError("TLS handshake produced no SSL socket")
        der = sock.getpeercert(binary_form=True)
        if not der:
            raise MeshProtocolError("server presented no certificate")
        peer_key = public_key_from_der_cert(der)
        if pin_public_key and peer_key != pin_public_key:
            raise MeshProtocolError("TLS certificate is not the admitted member key")
        response = conn.getresponse()
        payload = response.read()
        try:
            parsed = json.loads(payload.decode("utf-8")) if payload else {}
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise MeshProtocolError(f"non-json response: {exc}") from None
        if not isinstance(parsed, dict):
            raise MeshProtocolError("json object required from peer")
        return response.status, parsed, peer_key
    finally:
        conn.close()


def send_join(host: str, port: int) -> dict:
    """Offer this identity to a listener. Queues both sides as pending, not members."""
    identity = get_identity(create=False)
    ts = int(time.time())
    message = _join_message(identity.host, identity.public_key_hex, ts)
    signature_hex = sign_utf8(message).hex()
    status, parsed, server_key = _https_json(
        host,
        port,
        "POST",
        "/mesh/join",
        body={
            "name": identity.host,
            "public_key_hex": identity.public_key_hex,
            "ts": ts,
            "signature_hex": signature_hex,
        },
    )
    if status != 200:
        raise MeshProtocolError(parsed.get("error") or f"join HTTP {status}")
    server = parsed.get("server")
    if not isinstance(server, dict):
        raise MeshProtocolError("join response missing server identity")
    server_pub = server.get("public_key_hex")
    server_name = server.get("name")
    if not isinstance(server_pub, str) or not isinstance(server_name, str):
        raise MeshProtocolError("join response server identity malformed")
    if server_key != server_pub:
        raise MeshProtocolError("server JSON public key does not match TLS certificate")
    if not is_member(server_pub):
        queue_pending(
            name=server_name,
            public_key_hex=server_pub,
            source_hint=f"{host}:{port}",
        )
    parsed["server_tls_public_key_hex"] = server_key
    parsed["server_fingerprint"] = fingerprint(server_pub)
    return parsed


def send_ping(host: str, port: int, peer_public_key_hex: str) -> dict:
    """Member-only round-trip. Pins TLS to the admitted key."""
    identity = get_identity(create=False)
    ts = int(time.time())
    sig = sign_utf8(_ping_message(identity.public_key_hex, ts)).hex()
    status, parsed, _peer = _https_json(
        host,
        port,
        "GET",
        "/mesh/ping",
        headers={
            "X-Mesh-Pub": identity.public_key_hex,
            "X-Mesh-Ts": str(ts),
            "X-Mesh-Sig": sig,
        },
        pin_public_key=peer_public_key_hex,
    )
    if status == 403:
        raise MeshProtocolError(parsed.get("error") or "not a member")
    if status != 200:
        raise MeshProtocolError(parsed.get("error") or f"ping HTTP {status}")
    return parsed


def parse_host_port(target: str, default_port: int = DEFAULT_MESH_PORT) -> tuple[str, int]:
    text = target.strip()
    if "://" in text:
        parsed = urlparse(text)
        host = parsed.hostname or ""
        port = parsed.port or default_port
        if not host:
            raise MeshProtocolError(f"cannot parse host from {target!r}")
        return host, port
    if text.count(":") == 1 and not text.startswith("["):
        host, port_s = text.rsplit(":", 1)
        return host, int(port_s)
    return text, default_port


class MeshHttpsTransport(Transport):
    """Layer 1 Phase 2 transport: TLS 1.3 + Ed25519 membership, no bearer tokens."""

    def __init__(self, palace_path: str):
        self._palace_path = palace_path

    def self_id(self) -> str:
        return load_identity().public_key_hex

    def peers(self) -> list[dict]:
        identity = load_identity()
        out = []
        for member in list_members():
            if member.public_key_hex == identity.public_key_hex:
                continue
            out.append(
                {
                    "name": member.name,
                    "public_key_hex": member.public_key_hex,
                    "fingerprint": member.fingerprint,
                }
            )
        return out

    def request(self, peer: dict, path: str, params: Optional[dict] = None) -> dict:
        url = peer.get("url")
        pin = peer.get("public_key_hex")
        if not url or not pin:
            raise MeshProtocolError("mesh peer needs url and public_key_hex")
        host, port = parse_host_port(str(url))
        if path.rstrip("/") == "/mesh/ping" or path == "/mesh/ping":
            return send_ping(host, port, pin)
        raise MeshProtocolError(f"mesh transport has no handler for {path}")
