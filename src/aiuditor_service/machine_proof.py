"""AIuditor-owned machine proof and bounded credential state transitions."""

from __future__ import annotations
import base64
import hashlib
import hmac
import secrets
import time
import uuid
from typing import Literal
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, model_validator
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

Algorithm = Literal["Ed25519", "ML-DSA-65"]
KEY_TYPES = {"Ed25519": Ed25519PublicKey, "ML-DSA-65": MLDSA65PublicKey}
KEY_BYTES = {"Ed25519": 32, "ML-DSA-65": 1952}
SIGNATURE_BYTES = {"Ed25519": 64, "ML-DSA-65": 3309}

TOKEN_TTL = 600
KEY_OVERLAP = 86400
PREFIX = "hm_msi_"


def encoded_length(size):
    return 4 * ((size + 2) // 3)


class MachineSignature(BaseModel):
    model_config = ConfigDict(extra="forbid")
    algorithm: Algorithm = "Ed25519"
    public_key: str = Field(max_length=encoded_length(max(KEY_BYTES.values())))
    signature: str = Field(
        max_length=encoded_length(max(SIGNATURE_BYTES.values())), repr=False
    )

    @model_validator(mode="after")
    def validate_lengths(self):
        if len(self.public_key) != encoded_length(KEY_BYTES[self.algorithm]):
            raise ValueError("Invalid machine key length")
        if len(self.signature) != encoded_length(SIGNATURE_BYTES[self.algorithm]):
            raise ValueError("Invalid machine signature length")
        return self

    def verify(self, data):
        public_key(self.public_key, self.algorithm).verify(
            decode_exact(self.signature, SIGNATURE_BYTES[self.algorithm]), data
        )


class Proof(MachineSignature):
    authority_id: str = Field(
        min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$"
    )
    control_plane_id: str = Field(
        min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$"
    )
    protocol_version: Literal[1]
    device_id: uuid.UUID
    request_id: uuid.UUID
    nonce: str = Field(pattern=r"^[a-f0-9]{64}$")
    issued_at: int = Field(strict=True)
    next_public_key: str = Field(
        default="", max_length=encoded_length(max(KEY_BYTES.values()))
    )
    next_algorithm: Algorithm | None = None

    @model_validator(mode="after")
    def validate_rotation(self):
        if self.next_public_key or self.next_algorithm:
            size = KEY_BYTES[self.next_algorithm or self.algorithm]
            if len(self.next_public_key) != encoded_length(size):
                raise ValueError("Invalid rotation key length")
        return self


def message(tid, p):
    # Preserve the Ed25519 v1 transcript, including its trailing empty field.
    extensions = []
    if p.algorithm != "Ed25519":
        extensions.append(f"algorithm={p.algorithm}")
    if p.next_algorithm:
        extensions.append(f"next_algorithm={p.next_algorithm}")
    return "\n".join(
        (
            "hypermesh-machine-identity-v1",
            str(tid),
            str(p.device_id),
            str(p.request_id),
            p.authority_id,
            p.control_plane_id,
            p.public_key,
            str(p.issued_at),
            p.nonce,
            p.next_public_key,
            *([str(p.contract_id)] if hasattr(p, "contract_id") else []),
            *extensions,
        )
    ).encode()


def decode_exact(value, size):
    raw = base64.b64decode(value, validate=True)
    if len(raw) != size or base64.b64encode(raw).decode() != value:
        raise ValueError("Invalid machine proof encoding")
    return raw


def public_key(value, algorithm: Algorithm = "Ed25519"):
    try:
        raw = decode_exact(value, KEY_BYTES[algorithm])
        return KEY_TYPES[algorithm].from_public_bytes(raw)
    except UnsupportedAlgorithm:
        raise HTTPException(503, "Machine proof algorithm unavailable") from None
    except ValueError:
        raise HTTPException(400, "Invalid machine public key") from None


def verified_proof(tid, p, now):
    if abs(now - p.issued_at) > 60:
        raise HTTPException(401, "Machine proof expired; synchronize the host clock")
    try:
        p.verify(message(tid, p))
    except (InvalidSignature, ValueError):
        raise HTTPException(401, "Invalid machine proof") from None
    if p.next_public_key:
        public_key(p.next_public_key, p.next_algorithm or p.algorithm)


def issue(state, tid, p, *, bind=False, now=None, client=False):
    """Pure state transition; caller must hold the registration row lock."""
    now = int(time.time()) if now is None else now
    verified_proof(tid, p, now)
    state = dict(state or {})
    # Immutable policy selected by the attesting plane, never by an untrusted proof.
    # The ordinary host/direct renewal paths cannot widen a client identity.
    if state and bool(state.get("owner_attested_client", False)) != client:
        raise HTTPException(403, "Machine enrollment policy does not match this operation")
    if not state:
        if not bind or p.next_public_key:
            raise HTTPException(401, "Machine identity not bound")
        state = {
            "public_key": p.public_key,
            "created_at": now,
            "nonces": [],
            "tokens": [],
        }
    if client:
        state["owner_attested_client"] = True
    current = hmac.compare_digest(state["public_key"], p.public_key)
    previous = (
        hmac.compare_digest(state.get("previous_key", ""), p.public_key)
        and state.get("previous_until", 0) > now
    )
    if bind and not current:
        raise HTTPException(409, "Machine identity already bound; use signed rotation")
    if not current and not previous:
        raise HTTPException(401, "Machine signing key retired")
    nonces = [v for v in state.get("nonces", []) if v[1] > now]
    if any(hmac.compare_digest(v[0], p.nonce) for v in nonces):
        raise HTTPException(401, "Machine proof already used")
    if len(nonces) >= 128:
        raise HTTPException(429, "Machine proof rate exceeded")
    tokens = [v for v in state.get("tokens", []) if v[1] > now]
    if len(tokens) >= 32:
        raise HTTPException(429, "Machine token rate exceeded")
    if p.next_public_key:
        if p.next_public_key == p.public_key:
            raise HTTPException(400, "Rotation requires a new key")
        if previous:
            # Lost rotation reply: acknowledge the already-committed transition.
            if p.next_public_key != state["public_key"]:
                raise HTTPException(
                    409, "Previous key cannot choose another replacement"
                )
        else:
            if state.get("previous_until", 0) > now:
                raise HTTPException(409, "Previous rotation overlap is still active")
            state.update(
                previous_key=p.public_key,
                previous_until=now + KEY_OVERLAP,
                public_key=p.next_public_key,
                created_at=now,
            )
    token = PREFIX + str(p.device_id) + "." + secrets.token_urlsafe(32)
    state["nonces"] = nonces + [[p.nonce, p.issued_at + 61]]
    state["tokens"] = tokens + [
        [hashlib.sha256(token.encode()).hexdigest(), now + TOKEN_TTL]
    ]
    return state, {
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": TOKEN_TTL,
        "public_key": state["public_key"],
        "key_created_at": state["created_at"],
    }


def token_digest(secret):
    if secret.startswith(PREFIX):
        return "msi:" + hashlib.sha256(secret.encode()).hexdigest()
    return hashlib.sha256(secret.encode()).hexdigest()


def access_allowed(state, digest, now=None, *, client=False):
    now = time.time() if now is None else now
    if bool((state or {}).get("owner_attested_client", False)) != client:
        return False
    return any(
        hmac.compare_digest(v[0], digest) and v[1] > now
        for v in (state or {}).get("tokens", [])
    )
