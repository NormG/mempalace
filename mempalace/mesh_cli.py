"""CLI handlers for ``mempalace mesh`` (identity, pending join, TLS listen)."""

from __future__ import annotations

import json
import sys


def run_mesh_command(args) -> None:
    from .mesh_identity import MeshIdentityError
    from .mesh_server import MeshProtocolError

    as_json = getattr(args, "json", False)

    def _fail(message: str) -> None:
        if as_json:
            print(json.dumps({"error": message}, ensure_ascii=False))
        else:
            print(f"  mesh: {message}", file=sys.stderr)
        sys.exit(1)

    handlers = {
        "identity": lambda: _mesh_identity(args, as_json),
        "pair": lambda: _mesh_pair(args, as_json),
        "members": lambda: _mesh_members(as_json),
        "pending": lambda: _mesh_pending(as_json),
        "listen": lambda: _mesh_listen(args, as_json),
        "discover": lambda: _mesh_discover(args, as_json),
        "join": lambda: _mesh_join(args, as_json),
        "ping": lambda: _mesh_ping(args, as_json),
        "sync": lambda: _mesh_sync(args, as_json),
    }
    handler = handlers.get(args.mesh_action)
    if handler is None:
        _fail(f"unknown mesh action {args.mesh_action!r}")
    try:
        handler()
    except (MeshIdentityError, MeshProtocolError) as exc:
        _fail(str(exc))


def _emit(payload: dict, as_json: bool, lines: list[str]) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return
    print("\n".join(lines))


def _mesh_identity(args, as_json: bool) -> None:
    from .mesh_identity import (
        IDENTITY_FILENAME,
        SEED_FILENAME,
        create_identity,
        load_identity,
        mesh_dir,
    )

    directory = mesh_dir()
    if (directory / IDENTITY_FILENAME).exists() or (directory / SEED_FILENAME).exists():
        identity = load_identity()
        existed = True
    else:
        identity = create_identity(host=getattr(args, "host", None))
        existed = False
    payload = {
        "host": identity.host,
        "algorithm": "Ed25519",
        "spec": "RFC 8032",
        "public_key_hex": identity.public_key_hex,
        "fingerprint": identity.fingerprint,
        "created_at": identity.created_at,
        "minted": not existed,
    }
    verb = "Mesh identity (existing)" if existed else "Mesh identity minted"
    _emit(
        payload,
        as_json,
        [
            f"  {verb}",
            f"  host:         {identity.host}",
            "  algorithm:    Ed25519 (RFC 8032)",
            f"  public_key:   {identity.public_key_hex}",
            f"  fingerprint:  {identity.fingerprint}",
            "",
            "  Read the fingerprint aloud. Admit a peer with:",
            "    mempalace mesh pair --name HOST --pubkey HEX --confirm-fingerprint FP",
            "  Unverified join: mempalace mesh join --to HOST:17832",
            "  Membership is keys, not Ethernet.",
        ],
    )


def _mesh_pair(args, as_json: bool) -> None:
    from .mesh_identity import list_members, pair_member, pending_by_name

    pubkey = getattr(args, "pubkey", None)
    if not pubkey:
        pubkey = pending_by_name(args.name).public_key_hex
    member = pair_member(
        name=args.name,
        public_key_hex=pubkey,
        confirm_fingerprint=args.confirm_fingerprint,
    )
    members = list_members()
    payload = {
        "admitted": {
            "name": member.name,
            "public_key_hex": member.public_key_hex,
            "fingerprint": member.fingerprint,
            "role": member.role,
            "admitted_at": member.admitted_at,
            "admitted_by": member.admitted_by,
        },
        "member_count": len(members),
    }
    _emit(
        payload,
        as_json,
        [
            f"  admitted {member.name}  fp {member.fingerprint}",
            f"  membership: {len(members)} key(s) on this machine",
            "  Repeat on every box until all four pubkeys are present.",
        ],
    )


def _mesh_members(as_json: bool) -> None:
    from .mesh_identity import get_identity, list_members

    identity = get_identity(create=False)
    members = list_members()
    payload = {
        "self": identity.host,
        "members": [
            {
                "name": m.name,
                "role": m.role,
                "public_key_hex": m.public_key_hex,
                "fingerprint": m.fingerprint,
                "admitted_by": m.admitted_by,
                "admitted_at": m.admitted_at,
            }
            for m in members
        ],
    }
    lines = [
        f"  self: {identity.host}  fp {identity.fingerprint}",
        f"  members: {len(members)}",
    ]
    for member in members:
        mark = " (this machine)" if member.role == "self" else ""
        lines.append(f"    {member.name:12}  {member.fingerprint}  {member.admitted_by}{mark}")
    _emit(payload, as_json, lines)


def _mesh_pending(as_json: bool) -> None:
    from .mesh_identity import list_pending

    offers = list_pending()
    payload = {
        "offers": [
            {
                "name": o.name,
                "public_key_hex": o.public_key_hex,
                "fingerprint": o.fingerprint,
                "offered_at": o.offered_at,
                "source_hint": o.source_hint,
            }
            for o in offers
        ]
    }
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return
    if not offers:
        print("  pending: none")
        return
    print(f"  pending: {len(offers)} (not members until fingerprint confirm)")
    for offer in offers:
        hint = f"  via {offer.source_hint}" if offer.source_hint else ""
        print(f"    {offer.name:12}  {offer.fingerprint}{hint}")
    print("  Admit with: mempalace mesh pair --name HOST --confirm-fingerprint FP")


def _palace_path(args) -> str:
    import os

    from .config import MempalaceConfig

    explicit = getattr(args, "palace", None)
    if explicit:
        return os.path.expanduser(explicit)
    env = os.environ.get("MEMPALACE_PALACE_PATH")
    if env:
        return os.path.expanduser(env)
    return MempalaceConfig().palace_path


def _mesh_listen(args, as_json: bool) -> None:
    from .mesh_identity import get_identity
    from .mesh_mdns import advertise
    from .mesh_server import DEFAULT_MESH_PORT, start_mesh_server

    host = getattr(args, "host", None) or "0.0.0.0"
    port = int(getattr(args, "port", None) or DEFAULT_MESH_PORT)
    palace_path = _palace_path(args)
    get_identity(create=False)
    httpd = start_mesh_server(host, port, palace_path=palace_path)
    bound = httpd.server_address[1]
    mdns = None
    mdns_error = None
    try:
        mdns = advertise(host, bound)
    except Exception as exc:  # noqa: BLE001 — discovery must not take down the listener
        mdns_error = str(exc)
    payload = {"listening": f"{host}:{bound}", "mdns": mdns_error is None, "palace": palace_path}
    mdns_addrs = list(getattr(mdns, "addresses", []) or []) if mdns is not None else []
    if mdns_error:
        payload["mdns_error"] = mdns_error
    elif mdns is not None:
        payload["mdns_addresses"] = mdns_addrs
    if as_json:
        print(json.dumps(payload, ensure_ascii=False), flush=True)
    else:
        print(f"  listening {host}:{bound}", flush=True)
        print("  POST /mesh/join queues pending. GET /mesh/ping is members only.")
        print(f"  palace: {palace_path}")
        if mdns_error:
            print(f"  mDNS advertise failed (join still works by host:port): {mdns_error}")
        else:
            addrs = ", ".join(mdns_addrs)
            print("  mDNS: _mempalace._tcp and _mempalace._udp advertised as untrusted hints")
            if addrs:
                print(f"  mDNS addresses: {addrs}")
    try:
        httpd._mesh_thread.join()  # type: ignore[attr-defined]
    except KeyboardInterrupt:
        httpd.shutdown()
        if mdns is not None:
            mdns.close()
        print("  mesh listen stopped")
    else:
        if mdns is not None:
            mdns.close()


def _mesh_discover(args, as_json: bool) -> None:
    from .mesh_mdns import browse

    timeout_s = float(getattr(args, "timeout", None) or 2.0)
    hints = browse(timeout_s=timeout_s)
    payload = {
        "hints": [
            {
                "name": h.name,
                "fingerprint": h.fingerprint,
                "public_key_hex": h.public_key_hex,
                "host": h.host,
                "port": h.port,
                "service": h.service,
                "trusted": False,
            }
            for h in hints
        ]
    }
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return
    if not hints:
        print("  discover: no _mempalace listeners (mDNS hint only)")
        return
    print(f"  discover: {len(hints)} hint(s) — not members")
    for hint in hints:
        print(f"    {hint.name:12}  {hint.host}:{hint.port}  fp {hint.fingerprint}")
    print("  Join with: mempalace mesh join --to HOST:PORT")
    print("  Then pair with a confirmed fingerprint. Discovery is not admission.")


def _mesh_join(args, as_json: bool) -> None:
    from .mesh_identity import get_identity
    from .mesh_server import parse_host_port, send_join

    host, port = parse_host_port(args.to)
    result = send_join(host, port)
    if as_json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return
    server = result["server"]
    print(f"  offered identity to {server['name']}  fp {server['fingerprint']}")
    print("  queued as pending on both sides — still not a member")
    self_id = get_identity(create=False)
    print(
        "  confirm on the other box: mempalace mesh pair --name "
        f"{self_id.host} --confirm-fingerprint {self_id.fingerprint}"
    )


def _mesh_ping(args, as_json: bool) -> None:
    from .mesh_identity import MeshIdentityError, list_members
    from .mesh_server import parse_host_port, send_ping

    host, port = parse_host_port(args.to)
    pin = args.pubkey
    if not pin:
        name = getattr(args, "name", None)
        if not name:
            raise MeshIdentityError("ping needs --pubkey or --name of an admitted member")
        matches = [m for m in list_members() if m.name == name]
        if len(matches) != 1:
            raise MeshIdentityError("ping --name must match exactly one admitted member")
        pin = matches[0].public_key_hex
    result = send_ping(host, port, pin)
    if as_json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return
    print(f"  ping ok  peer={result.get('self')}  members={result.get('members')}")


def _mesh_sync(args, as_json: bool) -> None:
    import os

    from .logstream import LOGSTREAM_DB_FILENAME, Logstream
    from .logsync import sync_all
    from .mesh_server import MeshHttpsTransport

    palace_path = _palace_path(args)
    ls = Logstream(db_path=os.path.join(palace_path, LOGSTREAM_DB_FILENAME))
    try:
        results = sync_all(ls, palace_path, transport=MeshHttpsTransport(palace_path))
    finally:
        ls.close()
    if as_json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
        return
    if not results:
        print("  sync: no mesh members with a reachable URL")
        return
    for stats in results:
        name = stats.get("peer_name") or stats.get("peer_url") or "?"
        if stats.get("error"):
            print(f"  {name}: ERROR {stats['error']}")
            continue
        print(
            f"  {name} ({stats.get('peer_replica', '?')}): "
            f"+{stats.get('pulled_events', 0)} events, "
            f"+{stats.get('pulled_artifacts', 0)} artifacts"
        )
