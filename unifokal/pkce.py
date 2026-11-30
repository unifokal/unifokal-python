"""PKCE (RFC 7636) for the sign-in of your users. Mirror of ``pkce.ts``.

  verifier   32 bytes of the operating system CSPRNG (``secrets``), base64url without padding: 43 characters
             (RFC 7636 4.1 and 7.1).
  challenge  BASE64URL(SHA-256(ASCII(verifier))), method S256 only (RFC 7636 4.2; RFC 9700 2.1.1).

Your backend sends ``code_challenge`` in the ``auth`` block of the session and keeps ``code_verifier`` for
``client.auth.exchange_code``. Standard library only.
"""
from __future__ import annotations

import base64
import hashlib
import re
import secrets
from typing import Literal, TypedDict

from .errors import UnifokalError

PKCE_VERIFIER_BYTES = 32
PKCE_METHOD = "S256"
PKCE_VERIFIER_PATTERN = re.compile(r"[A-Za-z0-9._~-]{43,128}")


class PkcePair(TypedDict):
    code_verifier: str
    code_challenge: str
    code_challenge_method: Literal["S256"]


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def challenge_for(code_verifier: str) -> str:
    """The S256 challenge of a verifier. Raises on a verifier outside RFC 7636 4.1."""
    if not isinstance(code_verifier, str) or PKCE_VERIFIER_PATTERN.fullmatch(code_verifier) is None:
        raise UnifokalError("pkce: the code verifier must be 43 to 128 unreserved characters (RFC 7636 4.1)")
    return _b64url(hashlib.sha256(code_verifier.encode("ascii")).digest())


def create() -> PkcePair:
    """A new verifier and its S256 challenge. One pair per sign-in, never reused."""
    verifier = _b64url(secrets.token_bytes(PKCE_VERIFIER_BYTES))
    return {"code_verifier": verifier, "code_challenge": challenge_for(verifier), "code_challenge_method": "S256"}
