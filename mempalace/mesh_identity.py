"""
mesh_identity.py — Layer 1 Phase 1: Ed25519 node identity + physical pairing.

RFC 004 §5.5 / §5.6: each replica generates an Ed25519 identity on-device
(RFC 8032). The private seed never leaves this machine and never lives in
the palace directory (palaces get copied; identity keys must not).
Membership is the list of public keys a human admitted after confirming
the fingerprint in person.

Join offers (Phase 2) land in ``pending.json``: an unverified node may
deliver a signed pubkey over TLS, but that is not membership. Admit is
still ``pair_member`` with a confirmed fingerprint. mDNS is Phase 3.
Revocation as a mesh op is Phase 5. The logstream ``rep_<hex>`` id in
``replica.json`` stays until an alias op lands (RFC 004 Appendix A.4).
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from .config import sanitize_name

IDENTITY_SCHEMA = "mempalace.mesh.identity.v1"
MEMBERS_SCHEMA = "mempalace.mesh.members.v1"
PENDING_SCHEMA = "mempalace.mesh.pending.v1"
ENDPOINTS_SCHEMA = "mempalace.mesh.endpoints.v1"
ALGORITHM = "Ed25519"
SPEC = "RFC 8032"

SEED_FILENAME = "ed25519.seed"
IDENTITY_FILENAME = "identity.json"
MEMBERS_FILENAME = "members.json"
PENDING_FILENAME = "pending.json"
ENDPOINTS_FILENAME = "endpoints.json"

_PUBKEY_HEX_LEN = 64
_FINGERPRINT_HEX_LEN = 16


class MeshIdentityError(ValueError):
    """Corrupt, missing, or refused mesh identity / membership state."""


@dataclass(frozen=True)
class MeshIdentity:
    public_key_hex: str
    host: str
    created_at: str
    fingerprint: str


@dataclass(frozen=True)
class MeshMember:
    public_key_hex: str
    name: str
    role: str
    admitted_at: str
    admitted_by: str
    fingerprint: str


@dataclass(frozen=True)
class PendingOffer:
    public_key_hex: str
    name: str
    fingerprint: str
    offered_at: str
    source_hint: str


def mesh_dir() -> Path:
    """Host-level mesh directory. Never inside a palace.

    Override with ``MEMPALACE_MESH_DIR`` (tests). Default is
    ``~/.mempalace/mesh``.
    """
    override = os.environ.get("MEMPALACE_MESH_DIR")
    if override:
        return Path(os.path.expanduser(override))
    return Path.home() / ".mempalace" / "mesh"


def fingerprint(public_key_hex: str) -> str:
    """Short SHA-256 of the 32-byte RFC 8032 public key, for reading aloud.

    Format: four groups of four hex chars. The full public key is still
    what membership stores; this is only the transcription check.
    """
    raw = bytes.fromhex(normalize_public_key(public_key_hex))
    digest = hashlib.sha256(raw).hexdigest()[:_FINGERPRINT_HEX_LEN]
    return f"{digest[0:4]}-{digest[4:8]}-{digest[8:12]}-{digest[12:16]}"


def normalize_public_key(value: str) -> str:
    """Accept grouped/colon hex; return lowercase 64-char Ed25519 public hex."""
    if not isinstance(value, str) or not value.strip():
        raise MeshIdentityError("public key must be a non-empty hex string")
    cleaned = (
        value.strip().lower().replace(":", "").replace(" ", "").replace("-", "").replace("\n", "")
    )
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != _PUBKEY_HEX_LEN or any(c not in "0123456789abcdef" for c in cleaned):
        raise MeshIdentityError("public key must be 32-byte Ed25519 hex (64 hex chars)")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(cleaned))
    except ValueError as exc:
        raise MeshIdentityError(f"public key is not a valid Ed25519 key: {exc}") from None
    return cleaned


def normalize_fingerprint(value: str) -> str:
    """Accept grouped or bare hex; return canonical xxxx-xxxx-xxxx-xxxx."""
    if not isinstance(value, str) or not value.strip():
        raise MeshIdentityError("fingerprint must be a non-empty string")
    cleaned = value.strip().lower().replace(":", "").replace(" ", "").replace("-", "")
    if len(cleaned) != _FINGERPRINT_HEX_LEN or any(c not in "0123456789abcdef" for c in cleaned):
        raise MeshIdentityError(
            "fingerprint must be 16 hex chars (xxxx-xxxx-xxxx-xxxx of SHA-256 over the public key)"
        )
    return f"{cleaned[0:4]}-{cleaned[4:8]}-{cleaned[8:12]}-{cleaned[12:16]}"


def get_identity(*, host: str | None = None, create: bool = True) -> MeshIdentity:
    """Return this machine's mesh identity, minting on first use when ``create``."""
    identity_path = mesh_dir() / IDENTITY_FILENAME
    seed_path = mesh_dir() / SEED_FILENAME
    if identity_path.exists() or seed_path.exists():
        return load_identity()
    if not create:
        raise MeshIdentityError(
            f"no mesh identity at {mesh_dir()}; run `mempalace mesh identity` first"
        )
    return create_identity(host=host)


def create_identity(*, host: str | None = None) -> MeshIdentity:
    """Mint a new Ed25519 identity. Refuses to rotate an existing one."""
    directory = mesh_dir()
    seed_path = directory / SEED_FILENAME
    identity_path = directory / IDENTITY_FILENAME
    if seed_path.exists() or identity_path.exists():
        raise MeshIdentityError(
            f"mesh identity already exists at {directory}; refusing to rotate. "
            "Losing this key means re-joining as a new replica."
        )

    host_name = _host_label(host)
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)

    private = Ed25519PrivateKey.generate()
    public_hex = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    created_at = _now_iso()
    identity = MeshIdentity(
        public_key_hex=public_hex,
        host=host_name,
        created_at=created_at,
        fingerprint=fingerprint(public_hex),
    )

    _write_private_seed(
        seed_path, private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    )
    _atomic_write_text(
        identity_path,
        json.dumps(
            {
                "schema": IDENTITY_SCHEMA,
                "algorithm": ALGORITHM,
                "spec": SPEC,
                "public_key_hex": public_hex,
                "host": host_name,
                "created_at": created_at,
                "fingerprint": identity.fingerprint,
            },
            indent=2,
        )
        + "\n",
        mode=0o644,
    )
    _write_members(
        [
            MeshMember(
                public_key_hex=public_hex,
                name=host_name,
                role="self",
                admitted_at=created_at,
                admitted_by="local-mint",
                fingerprint=identity.fingerprint,
            )
        ]
    )
    return identity


def load_identity() -> MeshIdentity:
    """Load the existing identity. Fails loudly on corruption; never re-mints."""
    directory = mesh_dir()
    identity_path = directory / IDENTITY_FILENAME
    seed_path = directory / SEED_FILENAME
    if not identity_path.exists():
        raise MeshIdentityError(
            f"{identity_path} is missing; refusing to mint a second identity "
            "— restore the file or delete the seed explicitly"
        )
    try:
        data = json.loads(identity_path.read_text(encoding="utf-8"))
        public_key_hex = normalize_public_key(data["public_key_hex"])
        host = sanitize_name(str(data["host"]), field_name="host")
        created_at = data["created_at"]
    except (ValueError, KeyError, TypeError) as exc:
        raise MeshIdentityError(
            f"{identity_path} is corrupt ({exc}); refusing to mint a second identity"
        ) from None
    if not isinstance(created_at, str) or not created_at:
        raise MeshIdentityError(f"{identity_path} is corrupt (created_at)")

    stored_fp = data.get("fingerprint")
    computed = fingerprint(public_key_hex)
    if stored_fp is not None and normalize_fingerprint(str(stored_fp)) != computed:
        raise MeshIdentityError(f"{identity_path} fingerprint does not match the public key")

    if seed_path.exists():
        seed = _read_private_seed(seed_path)
        derived = (
            Ed25519PrivateKey.from_private_bytes(seed)
            .public_key()
            .public_bytes(Encoding.Raw, PublicFormat.Raw)
            .hex()
        )
        if derived != public_key_hex:
            raise MeshIdentityError(
                f"{seed_path} does not match {identity_path}; refusing to use a split identity"
            )

    return MeshIdentity(
        public_key_hex=public_key_hex,
        host=host,
        created_at=created_at,
        fingerprint=computed,
    )


def load_private_key() -> Ed25519PrivateKey:
    """Load the on-device seed. Never logs or returns the raw bytes to callers."""
    seed_path = mesh_dir() / SEED_FILENAME
    if not seed_path.exists():
        raise MeshIdentityError(f"{seed_path} is missing")
    return Ed25519PrivateKey.from_private_bytes(_read_private_seed(seed_path))


def list_members() -> list[MeshMember]:
    """Current membership set. Self is always present after mint."""
    path = mesh_dir() / MEMBERS_FILENAME
    if not path.exists():
        identity = load_identity()
        members = [
            MeshMember(
                public_key_hex=identity.public_key_hex,
                name=identity.host,
                role="self",
                admitted_at=identity.created_at,
                admitted_by="local-mint",
                fingerprint=identity.fingerprint,
            )
        ]
        _write_members(members)
        return members
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        raw_members = data["members"]
    except (ValueError, KeyError, TypeError) as exc:
        raise MeshIdentityError(f"{path} is malformed: {exc}") from None
    if not isinstance(raw_members, list):
        raise MeshIdentityError(f"{path}: 'members' must be a list")
    members = [_member_from_dict(item, path) for item in raw_members]
    if not any(m.role == "self" for m in members):
        raise MeshIdentityError(f"{path} has no self member")
    return members


def is_member(public_key_hex: str) -> bool:
    """True iff this public key is in the local membership set."""
    want = normalize_public_key(public_key_hex)
    return any(m.public_key_hex == want for m in list_members())


def remember_endpoint(public_key_hex: str, host: str, port: int) -> None:
    """Last-seen join address for a member. Hint only; not admission."""
    from datetime import datetime, timezone

    key = normalize_public_key(public_key_hex)
    host = (host or "").strip()
    port = int(port)
    if not host or port <= 0:
        return
    path = mesh_dir() / ENDPOINTS_FILENAME
    data = {"schema": ENDPOINTS_SCHEMA, "endpoints": {}}
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("endpoints"), dict):
                data["endpoints"] = loaded["endpoints"]
        except (ValueError, OSError):
            pass
    data["endpoints"][key] = {
        "host": host,
        "port": port,
        "seen_at": datetime.now(timezone.utc).isoformat(),
    }
    mesh_dir().mkdir(parents=True, exist_ok=True)
    _atomic_write_text(path, json.dumps(data, indent=2) + "\n", mode=0o644)


def lookup_endpoint(public_key_hex: str) -> dict | None:
    """Return {host, port} last seen for this key, or None."""
    path = mesh_dir() / ENDPOINTS_FILENAME
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        rec = (data.get("endpoints") or {}).get(normalize_public_key(public_key_hex))
    except (ValueError, TypeError, KeyError, OSError):
        return None
    if not isinstance(rec, dict):
        return None
    host = rec.get("host")
    port = rec.get("port")
    if not host or not port:
        return None
    return {"host": str(host), "port": int(port)}


def pair_member(
    *,
    name: str,
    public_key_hex: str,
    confirm_fingerprint: str,
) -> MeshMember:
    """Admit a peer after the human confirms the fingerprint in person.

    Address, VLAN, and mDNS are not arguments. A key that is not confirmed
    is not a member.
    """
    identity = get_identity(create=False)
    peer_name = sanitize_name(name, field_name="name")
    peer_hex = normalize_public_key(public_key_hex)
    expected_fp = fingerprint(peer_hex)
    given_fp = normalize_fingerprint(confirm_fingerprint)
    if given_fp != expected_fp:
        raise MeshIdentityError(
            f"fingerprint does not match public key (got {given_fp}, expected {expected_fp}). "
            "Refuse the pairing; re-read the key from the other machine."
        )
    if peer_hex == identity.public_key_hex:
        raise MeshIdentityError("that public key is this machine; pairing it as a peer is a no-op")

    members = list_members()
    for existing in members:
        if existing.public_key_hex == peer_hex:
            if existing.name != peer_name:
                raise MeshIdentityError(
                    f"public key already admitted as {existing.name!r}; "
                    f"refusing to rename it to {peer_name!r} in place"
                )
            return existing
        if existing.name == peer_name and existing.public_key_hex != peer_hex:
            raise MeshIdentityError(
                f"name {peer_name!r} is already bound to a different public key; "
                "revocation is Phase 5 — pick another name or restore the original key"
            )

    member = MeshMember(
        public_key_hex=peer_hex,
        name=peer_name,
        role="peer",
        admitted_at=_now_iso(),
        admitted_by="physical-pairing",
        fingerprint=expected_fp,
    )
    _write_members([*members, member])
    drop_pending(peer_hex)
    return member


def list_pending() -> list[PendingOffer]:
    """Join offers that are not members. Empty list when the file is absent."""
    path = mesh_dir() / PENDING_FILENAME
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        raw = data["offers"]
    except (ValueError, KeyError, TypeError) as exc:
        raise MeshIdentityError(f"{path} is malformed: {exc}") from None
    if not isinstance(raw, list):
        raise MeshIdentityError(f"{path}: 'offers' must be a list")
    return [_pending_from_dict(item, path) for item in raw]


def pending_by_name(name: str) -> PendingOffer:
    """Return the single pending offer for ``name``, or fail loudly."""
    want = sanitize_name(name, field_name="name")
    matches = [offer for offer in list_pending() if offer.name == want]
    if not matches:
        raise MeshIdentityError(f"no pending join offer named {want!r}")
    if len(matches) > 1:
        raise MeshIdentityError(
            f"multiple pending offers named {want!r}; pass --pubkey to disambiguate"
        )
    return matches[0]


def queue_pending(
    *,
    name: str,
    public_key_hex: str,
    source_hint: str = "",
) -> PendingOffer:
    """Record a signed join offer. Does not admit the key."""
    identity = get_identity(create=False)
    peer_name = sanitize_name(name, field_name="name")
    peer_hex = normalize_public_key(public_key_hex)
    if peer_hex == identity.public_key_hex:
        raise MeshIdentityError("refusing to queue this machine as a pending peer")
    if is_member(peer_hex):
        raise MeshIdentityError(f"{peer_name} is already a member")
    offer = PendingOffer(
        public_key_hex=peer_hex,
        name=peer_name,
        fingerprint=fingerprint(peer_hex),
        offered_at=_now_iso(),
        source_hint=str(source_hint or ""),
    )
    offers = [existing for existing in list_pending() if existing.public_key_hex != peer_hex]
    _write_pending([*offers, offer])
    return offer


def drop_pending(public_key_hex: str) -> None:
    """Remove a pending offer after admit or explicit reject. No-op if absent."""
    try:
        peer_hex = normalize_public_key(public_key_hex)
    except MeshIdentityError:
        return
    offers = [offer for offer in list_pending() if offer.public_key_hex != peer_hex]
    if not offers:
        path = mesh_dir() / PENDING_FILENAME
        if path.exists():
            path.unlink()
        return
    _write_pending(offers)


def sign_utf8(message: str) -> bytes:
    """Sign a UTF-8 message with the device key. Used by tests; Phase 2 will use this on the wire."""
    return load_private_key().sign(message.encode("utf-8"))


def verify_utf8(public_key_hex: str, message: str, signature: bytes) -> bool:
    """Verify an Ed25519 signature over UTF-8. False on mismatch, never raises for bad sigs."""
    public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(normalize_public_key(public_key_hex)))
    try:
        public.verify(signature, message.encode("utf-8"))
    except InvalidSignature:
        return False
    return True


def _host_label(host: str | None) -> str:
    if host is None or not str(host).strip():
        host = socket.gethostname().split(".")[0]
    return sanitize_name(host, field_name="host")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _member_from_dict(item: object, path: Path) -> MeshMember:
    if not isinstance(item, dict):
        raise MeshIdentityError(f"{path}: every member must be an object")
    try:
        public_key_hex = normalize_public_key(item["public_key_hex"])
        name = sanitize_name(str(item["name"]), field_name="name")
        role = item["role"]
        admitted_at = item["admitted_at"]
        admitted_by = item["admitted_by"]
    except (KeyError, TypeError, MeshIdentityError) as exc:
        raise MeshIdentityError(f"{path}: member is malformed ({exc})") from None
    if role not in ("self", "peer"):
        raise MeshIdentityError(f"{path}: unknown member role {role!r}")
    if not isinstance(admitted_at, str) or not isinstance(admitted_by, str):
        raise MeshIdentityError(f"{path}: admitted_at/admitted_by must be strings")
    stored_fp = item.get("fingerprint")
    computed = fingerprint(public_key_hex)
    if stored_fp is not None and normalize_fingerprint(str(stored_fp)) != computed:
        raise MeshIdentityError(f"{path}: fingerprint for {name!r} does not match public key")
    return MeshMember(
        public_key_hex=public_key_hex,
        name=name,
        role=role,
        admitted_at=admitted_at,
        admitted_by=admitted_by,
        fingerprint=computed,
    )


def _write_members(members: list[MeshMember]) -> None:
    directory = mesh_dir()
    directory.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": MEMBERS_SCHEMA,
        "members": [
            {
                "public_key_hex": m.public_key_hex,
                "name": m.name,
                "role": m.role,
                "admitted_at": m.admitted_at,
                "admitted_by": m.admitted_by,
                "fingerprint": m.fingerprint,
            }
            for m in members
        ],
    }
    _atomic_write_text(
        directory / MEMBERS_FILENAME,
        json.dumps(payload, indent=2) + "\n",
        mode=0o644,
    )


def _pending_from_dict(item: object, path: Path) -> PendingOffer:
    if not isinstance(item, dict):
        raise MeshIdentityError(f"{path}: every offer must be an object")
    try:
        public_key_hex = normalize_public_key(item["public_key_hex"])
        name = sanitize_name(str(item["name"]), field_name="name")
        offered_at = item["offered_at"]
        source_hint = str(item.get("source_hint") or "")
    except (KeyError, TypeError, MeshIdentityError) as exc:
        raise MeshIdentityError(f"{path}: offer is malformed ({exc})") from None
    if not isinstance(offered_at, str) or not offered_at:
        raise MeshIdentityError(f"{path}: offered_at must be a string")
    computed = fingerprint(public_key_hex)
    stored_fp = item.get("fingerprint")
    if stored_fp is not None and normalize_fingerprint(str(stored_fp)) != computed:
        raise MeshIdentityError(f"{path}: fingerprint for {name!r} does not match public key")
    return PendingOffer(
        public_key_hex=public_key_hex,
        name=name,
        fingerprint=computed,
        offered_at=offered_at,
        source_hint=source_hint,
    )


def _write_pending(offers: list[PendingOffer]) -> None:
    directory = mesh_dir()
    directory.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": PENDING_SCHEMA,
        "offers": [
            {
                "public_key_hex": o.public_key_hex,
                "name": o.name,
                "fingerprint": o.fingerprint,
                "offered_at": o.offered_at,
                "source_hint": o.source_hint,
            }
            for o in offers
        ],
    }
    _atomic_write_text(
        directory / PENDING_FILENAME,
        json.dumps(payload, indent=2) + "\n",
        mode=0o644,
    )


def _write_private_seed(path: Path, seed: bytes) -> None:
    if len(seed) != 32:
        raise MeshIdentityError("Ed25519 seed must be 32 bytes")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        raise MeshIdentityError(
            f"{path} already exists; refusing to rotate the device key"
        ) from None
    try:
        os.write(fd, seed)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def _read_private_seed(path: Path) -> bytes:
    seed = path.read_bytes()
    if len(seed) != 32:
        raise MeshIdentityError(f"{path} is corrupt (expected 32-byte Ed25519 seed)")
    if os.name != "nt":
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise MeshIdentityError(
                f"{path} mode is {mode:o}; private seed must be 0600 (group/other readable)"
            )
    return seed


def _atomic_write_text(path: Path, text: str, *, mode: int) -> None:
    tmp = path.with_name(path.name + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(tmp, flags, mode)
    try:
        os.write(fd, text.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, mode)
