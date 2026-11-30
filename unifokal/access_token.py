"""Verification of the access tokens of your users. Mirror of
``accessToken.ts``: the same rules, the same reasons, the same cross-language vectors
(``sdk/fixtures/access-token-vectors.json``).

  alg   exactly RS256 (RFC 8725 3.1): ``none``, HS256 with the public key and any other algorithm refused before a key
        is touched.
  typ   exactly ``at+jwt`` (RFC 9068 2.1 and 4; RFC 8725 3.11).
  crit  any ``crit`` header refused (RFC 7515 4.1.11).
  kid   looked up ONLY in the JWKS of the EXPECTED issuer, ``{issuer}/.well-known/jwks.json``; ``jku``, ``x5u`` and
        ``jwk`` are never followed (RFC 8725 3.10).
  iss   exact; aud: at least one in the accepted list (ASVS 5.0 V9.2.3); exp required with 60 s of leeway; iat and
        nbf in the future beyond the leeway refused.
  key   RSA of 2048 bits or more (RFC 7518 3.3), ``use`` absent or ``sig``, ``alg`` absent or RS256.

JWKS cache: 600 s; an unknown kid refetches at most once per minute per issuer. RS256 comes from ``cryptography`` (the
existing optional extra ``crypto``), imported only when a verification runs.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional, Sequence, Union

from .errors import UnifokalError

ACCESS_TOKEN_ALG = "RS256"
ACCESS_TOKEN_TYP = "at+jwt"
ACCESS_TOKEN_LEEWAY_S = 60
JWKS_CACHE_TTL_S = 600.0
JWKS_UNKNOWN_KID_REFETCH_S = 60.0
JWKS_PATH = "/.well-known/jwks.json"
MIN_RSA_MODULUS_BITS = 2048

_SEGMENT = re.compile(r"[A-Za-z0-9_-]+")
_ISSUER = re.compile(r"(https://[^\s/?#]+|http://localhost(:\d+)?)(/[^\s?#]*)?")


class AccessTokenVerificationError(UnifokalError):
    """The token was refused. Branch on ``reason``, never on the message."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(f"access token refused ({reason}): {message}")
        self.reason = reason


def _load_crypto() -> Any:
    try:
        from cryptography.exceptions import InvalidSignature  # noqa: F401
    except ImportError as exc:  # proved by a test with the import sabotaged
        raise ImportError(
            "Verifying access tokens needs the `cryptography` package (>= 42). "
            "Install the extra: pip install 'unifokal[crypto]' (or pip install 'cryptography>=50')."
        ) from exc
    from cryptography.exceptions import InvalidSignature

    return InvalidSignature


def _b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def _decode_json(segment: str) -> Optional[dict[str, Any]]:
    try:
        value = json.loads(_b64url_decode(segment).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, binascii.Error):
        return None
    return value if isinstance(value, dict) else None


def normalize_issuer(issuer: str) -> str:
    """Only https (or http://localhost for a local stack), without query or fragment: the JWKS is fetched from it."""
    if not isinstance(issuer, str) or _ISSUER.fullmatch(issuer) is None:
        raise UnifokalError("verify_access_token: issuer must be an https URL without query or fragment")
    return issuer


def jwks_url_for(issuer: str) -> str:
    """The JWKS URL of an issuer: always derived from the configured issuer, never from the token."""
    return normalize_issuer(issuer).rstrip("/") + JWKS_PATH


def keys_from_jwks(body: Any) -> dict[str, Any]:
    """The RS256 public keys of a JWKS body by kid. Keys that cannot verify RS256 are dropped."""
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

    out: dict[str, Any] = {}
    if not isinstance(body, dict) or not isinstance(body.get("keys"), list):
        return out
    for jwk in body["keys"]:
        if not isinstance(jwk, dict) or jwk.get("kty") != "RSA":
            continue
        kid = jwk.get("kid")
        if not isinstance(kid, str) or kid == "":
            continue
        if jwk.get("use", "sig") != "sig" or jwk.get("alg", ACCESS_TOKEN_ALG) != ACCESS_TOKEN_ALG:
            continue
        n, e = jwk.get("n"), jwk.get("e")
        if not isinstance(n, str) or not isinstance(e, str):
            continue
        try:
            if _SEGMENT.fullmatch(n) is None or _SEGMENT.fullmatch(e) is None:
                continue
            numbers = RSAPublicNumbers(int.from_bytes(_b64url_decode(e), "big"), int.from_bytes(_b64url_decode(n), "big"))
            key = numbers.public_key()
        except (ValueError, binascii.Error):
            continue
        if key.key_size < MIN_RSA_MODULUS_BITS:
            continue
        out[kid] = key
    return out


@dataclass(frozen=True)
class ParsedToken:
    header: dict[str, str]
    signing_input: bytes
    payload: str
    signature: bytes


def parse_access_token_header(token: str) -> ParsedToken:
    """The header checks, before any key lookup: a refused algorithm never triggers a JWKS fetch."""
    parts = token.split(".") if isinstance(token, str) else []
    if len(parts) != 3 or not all(_SEGMENT.fullmatch(p) for p in parts):
        raise AccessTokenVerificationError("malformed", "not a compact JWS with three base64url segments")
    header = _decode_json(parts[0])
    if header is None:
        raise AccessTokenVerificationError("malformed", "the header is not a JSON object")
    if header.get("alg") != ACCESS_TOKEN_ALG:
        raise AccessTokenVerificationError("alg", "only RS256 is accepted")
    if header.get("typ") != ACCESS_TOKEN_TYP:
        raise AccessTokenVerificationError("typ", "typ must be at+jwt")
    if "crit" in header:
        raise AccessTokenVerificationError("crit", "no critical header extension is understood")
    kid = header.get("kid")
    if not isinstance(kid, str) or kid == "":
        raise AccessTokenVerificationError("kid", "the header has no kid")
    try:
        signature = _b64url_decode(parts[2])
    except binascii.Error:
        # A segment of 4k+1 characters decodes to nothing: the signature check refuses it, as the TypeScript SDK does.
        signature = b""
    return ParsedToken(
        header={"alg": ACCESS_TOKEN_ALG, "typ": ACCESS_TOKEN_TYP, "kid": kid},
        signing_input=f"{parts[0]}.{parts[1]}".encode("ascii"),
        payload=parts[1],
        signature=signature,
    )


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def verify_with_key(
    parsed: ParsedToken, key: Any, issuer: str, audiences: Sequence[str], now_s: float, leeway_s: int = ACCESS_TOKEN_LEEWAY_S
) -> dict[str, Any]:
    """Verifies the signature with ``key`` and then the claims. The clock is a parameter."""
    invalid_signature = _load_crypto()
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    try:
        key.verify(parsed.signature, parsed.signing_input, padding.PKCS1v15(), hashes.SHA256())
    except invalid_signature:
        raise AccessTokenVerificationError("signature", "the signature does not match the key of the kid")
    payload = _decode_json(parsed.payload)
    if payload is None:
        raise AccessTokenVerificationError("malformed", "the payload is not a JSON object")
    if payload.get("iss") != issuer:
        raise AccessTokenVerificationError("iss", "the issuer is not the expected one")
    aud = payload.get("aud")
    auds = aud if isinstance(aud, list) else [aud]
    if not any(isinstance(a, str) and a in audiences for a in auds):
        raise AccessTokenVerificationError("aud", "no audience of the token is accepted")
    now = int(now_s // 1)
    exp = payload.get("exp")
    if not _is_number(exp) or now > exp + leeway_s:
        raise AccessTokenVerificationError("exp", "the token expired")
    iat = payload.get("iat")
    if not _is_number(iat) or iat > now + leeway_s:
        raise AccessTokenVerificationError("iat", "iat is missing or in the future")
    if "nbf" in payload:
        nbf = payload["nbf"]
        if not _is_number(nbf) or nbf > now + leeway_s:
            raise AccessTokenVerificationError("nbf", "the token is not valid yet")
    return payload


@dataclass
class _Entry:
    keys: dict[str, Any] = field(default_factory=dict)
    fetched_at: float = float("-inf")
    attempted_at: float = float("-inf")
    lock: threading.Lock = field(default_factory=threading.Lock)


class JwksCache:
    """The JWKS cache of one client, by issuer. Thread safe: concurrent verifications that need a fetch wait on ONE
    request per issuer."""

    def __init__(self, fetch_jwks: Callable[[str], Any], now: Callable[[], float] = time.time) -> None:
        self._fetch = fetch_jwks
        self._now = now
        self._entries: dict[str, _Entry] = {}
        self._guard = threading.Lock()

    def _entry(self, issuer: str) -> _Entry:
        with self._guard:
            entry = self._entries.get(issuer)
            if entry is None:
                entry = _Entry()
                self._entries[issuer] = entry
            return entry

    def _load(self, issuer: str, entry: _Entry) -> None:
        entry.attempted_at = self._now()
        try:
            body = self._fetch(jwks_url_for(issuer))
        except Exception as exc:  # any transport or decoding failure is the same verdict
            raise AccessTokenVerificationError("jwks_unavailable", "the JWKS of the issuer could not be fetched") from exc
        entry.keys = keys_from_jwks(body)
        entry.fetched_at = self._now()

    def key_for(self, issuer: str, kid: str) -> Any:
        """The key of ``kid`` for ``issuer``: cached for 600 s; an unknown kid refetches at most once per minute."""
        entry = self._entry(issuer)
        with entry.lock:
            now = self._now()
            fresh = now - entry.fetched_at < JWKS_CACHE_TTL_S
            if not fresh:
                # The stale set is NOT used after 600 s: an emergency rotation stops validating within one period.
                entry.keys = {}
                self._load(issuer, entry)
            key = entry.keys.get(kid)
            if key is not None:
                return key
            if fresh and now - entry.attempted_at >= JWKS_UNKNOWN_KID_REFETCH_S:
                self._load(issuer, entry)
                key = entry.keys.get(kid)
                if key is not None:
                    return key
        raise AccessTokenVerificationError("kid", "the kid is not in the JWKS of the expected issuer")


def verify_access_token_with(
    cache: JwksCache, token: str, issuer: str, audience: Union[str, Sequence[str]], now_s: float
) -> dict[str, Any]:
    """Full verification: header, key of the expected issuer, signature, claims. Returns ``{"header", "claims"}``."""
    _load_crypto()
    iss = normalize_issuer(issuer)
    audiences = [audience] if isinstance(audience, str) else list(audience)
    if not audiences or any(not isinstance(a, str) or a == "" for a in audiences):
        raise UnifokalError("verify_access_token: audience must be a non-empty string or list of strings")
    parsed = parse_access_token_header(token)
    key = cache.key_for(iss, parsed.header["kid"])
    payload = verify_with_key(parsed, key, iss, audiences, now_s)
    return {"header": parsed.header, "claims": payload}
