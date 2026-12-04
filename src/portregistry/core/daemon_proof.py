"""Proof that the server on the daemon's port really is this user's daemon.

Clients must not send the API token to whatever happens to answer on the
configured port: when the daemon is stopped, any local program (including one
run by another user) can bind that port and collect the token from the
``Authorization`` header.

Before sending the token, a client sends a random challenge to the
unauthenticated ``POST /api/v1/auth/proof/`` endpoint. The daemon answers with
``HMAC-SHA256(token, context + challenge)``. Only a server that already knows
the token can compute the answer, and the answer reveals nothing about the
token. No Django imports: clients use this module too.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets

PROOF_PATH = "/api/v1/auth/proof/"
_CONTEXT = b"portregistry-daemon-proof-v1\x00"
_CHALLENGE = re.compile(r"[A-Za-z0-9_-]{16,128}")


def new_challenge() -> str:
    return secrets.token_urlsafe(32)


def valid_challenge(value: object) -> bool:
    return isinstance(value, str) and _CHALLENGE.fullmatch(value) is not None


def compute_proof(token: str, challenge: str) -> str:
    message = _CONTEXT + challenge.encode("ascii")
    return hmac.new(token.encode("utf-8"), message, hashlib.sha256).hexdigest()


def proof_matches(token: str, challenge: str, proof: object) -> bool:
    if not isinstance(proof, str):
        return False
    return hmac.compare_digest(proof, compute_proof(token, challenge))
