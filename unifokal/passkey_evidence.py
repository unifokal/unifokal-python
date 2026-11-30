"""Verificacao OFFLINE da EVIDENCIA DE APROVACAO POR PASSKEY (formato unifokal/passkey-assertion@1).

A evidencia chega no webhook em `check_details[].data.evidence` do modulo `passkey`. PURO: nenhuma
chamada de rede, nenhum relogio. Espelha a serializacao do ato e o desafio do backend (actDigest.ts), a
verificacao de asserção da W3C WebAuthn Level 3 ("Verifying an Authentication Assertion") e o SDK
TypeScript (src/passkeyEvidence.ts): a MESMA conta, na MESMA ordem, conferida pela mesma tabela de casos
(sdk/fixtures/passkey-evidence-cases.json).

A assinatura (ES256, EdDSA ou RS256) vem do pacote `cryptography`, o MESMO extra opcional `crypto` da
custodia e da abertura da carga de webhook cifrada, importado so quando a verificacao roda.

O que a evidencia PROVA quando confere: a credencial vinculada aquela conta assinou um desafio derivado
do ato exibido na pagina hospedada da UNIFOKAL, com verificacao do usuario no autenticador. O que ela NAO
prova: que foi aquela pessoa (passkey sincronizada pode ser compartilhada), que a camera era do mesmo
aparelho, nem que o navegador garantiu a exibicao do ato.

ORDEM das checagens (a primeira que falha vira o `reason`; a ordem e contrato, igual nos dois SDKs):
  1. forma do objeto (`malformed`) e `format` (`format_unknown`);
  2. `simulated: true` recusado sem `allow_simulated` (`simulated_refused`);
  3. forma de cada campo (`malformed`) e algoritmo da chave (`key_unsupported`);
  4. digest do ato recalculado (`act_digest_mismatch`);
  5. clientDataJSON: `type_mismatch`, `challenge_mismatch`, `origin_mismatch`, `cross_origin`;
  6. authenticatorData: `rp_id_mismatch`, `user_not_present`, `user_not_verified`;
  7. assinatura (`signature_invalid`).
Por isso um bit UV zerado no authenticatorData devolve `user_not_verified` (passo 6), mesmo que a
assinatura tambem deixe de conferir (passo 7).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import unicodedata
from typing import Any, Optional, Sequence, TypedDict, Union

PASSKEY_EVIDENCE_FORMAT = "unifokal/passkey-assertion@1"
ACT_SERIALIZATION_VERSION = "act-v1"
ACT_CHALLENGE_LABEL = "unifokal/passkey-act/v1"
_NONCE_BYTES = 32
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]*")
_FLAG_UP = 0x01
_FLAG_UV = 0x04
_FLAG_BE = 0x08
_FLAG_BS = 0x10
_AUTH_DATA_MIN = 37
_MAX_SAFE_INTEGER = 2**53 - 1


class PasskeyEvidenceResult(TypedDict):
    valid: bool
    # Codigo estavel da PRIMEIRA checagem que falhou (ordem no cabecalho); None quando valid.
    reason: Optional[str]
    passkey_id: Optional[str]
    # O digest RECALCULADO do ato (sha256 hex); None quando o ato nao tem forma.
    act_digest: Optional[str]
    act: Optional[dict[str, Any]]
    # Flag BE do authenticatorData: a credencial pode ser sincronizada (passkey de varios aparelhos).
    backup_eligible: Optional[bool]
    # Flag BS do authenticatorData: a credencial esta sincronizada agora.
    backup_state: Optional[bool]
    sign_count: Optional[int]
    simulated: Optional[bool]


def _load_crypto() -> Any:
    try:
        from cryptography.exceptions import InvalidSignature  # noqa: F401
    except ImportError as exc:  # o ramo e provado por teste com o import sabotado
        raise ImportError(
            "A verificacao offline da evidencia de passkey precisa do pacote `cryptography` (>= 42). "
            "Instale o extra: pip install 'unifokal[crypto]' (ou pip install 'cryptography>=50')."
        ) from exc
    from cryptography.exceptions import InvalidSignature

    return InvalidSignature


def _b64url(text: Any) -> Optional[bytes]:
    if not isinstance(text, str) or not _B64URL_RE.fullmatch(text) or len(text) % 4 == 1:
        return None
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):  # pragma: no cover - o regex e o tamanho ja fecham a entrada
        return None


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _as_int(value: Any) -> Optional[int]:
    """O inteiro que o JSON carrega, ou None. Mesma regra do Number.isSafeInteger do SDK TypeScript.

    bool e subclasse de int em Python e no JSON nunca e numero. `15000.0` e o MESMO numero que `15000`
    para o JSON.parse do TypeScript, entao vira int aqui tambem (senao o json.dumps escreveria 15000.0 e
    o digest divergiria entre os SDKs).
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, int) and abs(value) <= _MAX_SAFE_INTEGER:
        return value
    return None


def _optional_text(value: Any) -> bool:
    return value is None or isinstance(value, str)


def _act_is_well_formed(act: Any) -> bool:
    if not isinstance(act, dict):
        return False
    if "v" in act and act["v"] != ACT_SERIALIZATION_VERSION:
        return False
    if not isinstance(act.get("kind"), str) or not isinstance(act.get("external_id"), str):
        return False
    if not all(_optional_text(act.get(k)) for k in ("summary", "currency", "counterparty")):
        return False
    amount = act.get("amount_cents")
    return amount is None or _as_int(amount) is not None


def _nfc_or_none(value: Optional[str]) -> Optional[str]:
    return unicodedata.normalize("NFC", value) if isinstance(value, str) else None


def canonical_act(act: dict[str, Any]) -> str:
    """A serializacao canonica act-v1: chaves em ordem fixa, textos em NFC, ausente como null, sem espaco."""
    if not _act_is_well_formed(act):
        raise TypeError("ato fora da forma act-v1")
    ordered = {
        "v": ACT_SERIALIZATION_VERSION,
        "kind": unicodedata.normalize("NFC", act["kind"]),
        "summary": _nfc_or_none(act.get("summary")),
        "amount_cents": _as_int(act.get("amount_cents")),
        "currency": act.get("currency"),
        "counterparty": _nfc_or_none(act.get("counterparty")),
        "external_id": unicodedata.normalize("NFC", act["external_id"]),
    }
    return json.dumps(ordered, ensure_ascii=False, separators=(",", ":"))


def act_digest(act: dict[str, Any]) -> str:
    """O digest do ato: SHA-256 da serializacao act-v1, em hex minusculo."""
    return hashlib.sha256(canonical_act(act).encode("utf-8")).hexdigest()


def act_assertion_challenge(nonce_b64url: str, digest_hex: str) -> str:
    """O desafio da asserção, em base64url sem padding.

    SHA-256( "unifokal/passkey-act/v1" || nonce (32 bytes) || digest (32 bytes) ).
    """
    nonce = _b64url(nonce_b64url)
    if nonce is None or len(nonce) != _NONCE_BYTES:
        raise ValueError("nonce fora da forma (32 bytes em base64url)")
    if not isinstance(digest_hex, str) or not _SHA256_HEX_RE.fullmatch(digest_hex):
        raise ValueError("digest fora da forma (sha256 hex)")
    h = hashlib.sha256()
    h.update(ACT_CHALLENGE_LABEL.encode("utf-8"))
    h.update(nonce)
    h.update(bytes.fromhex(digest_hex))
    return _b64url_encode(h.digest())


def _import_key(jwk: dict[str, Any]) -> Optional[tuple[str, Any]]:
    """Chave publica JWK da politica da casa (ES256, EdDSA, RS256) para (algoritmo, chave)."""
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

    def text(k: str) -> Optional[str]:
        value = jwk.get(k)
        return value if isinstance(value, str) and value != "" else None

    def raw(k: str) -> Optional[bytes]:
        value = text(k)
        return _b64url(value) if value is not None else None

    alg = jwk.get("alg")
    try:
        if jwk.get("kty") == "EC" and jwk.get("crv") == "P-256" and alg in (None, "ES256"):
            x, y = raw("x"), raw("y")
            if not x or not y:
                return None
            numbers = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1())
            return "ES256", numbers.public_key()
        if jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519" and alg in (None, "EdDSA"):
            x = raw("x")
            if not x:
                return None
            return "EdDSA", ed25519.Ed25519PublicKey.from_public_bytes(x)
        if jwk.get("kty") == "RSA" and alg in (None, "RS256"):
            n, e = raw("n"), raw("e")
            if not n or not e:
                return None
            return "RS256", rsa.RSAPublicNumbers(int.from_bytes(e, "big"), int.from_bytes(n, "big")).public_key()
    except (ValueError, TypeError):
        return None
    return None


def _verify_signature(alg: str, key: Any, signature: bytes, data: bytes, invalid_signature: Any) -> bool:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding

    try:
        if alg == "ES256":
            key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        elif alg == "EdDSA":
            key.verify(signature, data)
        else:
            key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        return True
    except (invalid_signature, ValueError, TypeError):
        return False


def verify_passkey_evidence(
    evidence: Any,
    *,
    expected_origin: Union[str, Sequence[str], None] = None,
    expected_rp_id: Optional[str] = None,
    allow_simulated: bool = False,
) -> PasskeyEvidenceResult:
    """Confere a evidencia da passkey, OFFLINE.

    Nunca lanca por evidencia torta ou adulterada: devolve valid=False com o codigo da primeira checagem
    que falhou. So lanca ImportError quando falta o pacote `cryptography`.
    """
    invalid_signature = _load_crypto()
    out: PasskeyEvidenceResult = {
        "valid": False,
        "reason": None,
        "passkey_id": None,
        "act_digest": None,
        "act": None,
        "backup_eligible": None,
        "backup_state": None,
        "sign_count": None,
        "simulated": None,
    }

    def fail(reason: str) -> PasskeyEvidenceResult:
        out["reason"] = reason
        return out

    if not isinstance(evidence, dict):
        return fail("malformed")
    ev = evidence
    out["passkey_id"] = ev.get("passkey_id") if isinstance(ev.get("passkey_id"), str) else None
    out["act"] = ev.get("act") if isinstance(ev.get("act"), dict) else None
    out["simulated"] = ev.get("simulated") if isinstance(ev.get("simulated"), bool) else None
    auth_data = _b64url(ev.get("authenticator_data"))
    if auth_data is not None and len(auth_data) >= _AUTH_DATA_MIN:
        out["backup_eligible"] = bool(auth_data[32] & _FLAG_BE)
        out["backup_state"] = bool(auth_data[32] & _FLAG_BS)
        out["sign_count"] = int.from_bytes(auth_data[33:37], "big")
    if _act_is_well_formed(ev.get("act")):
        try:
            out["act_digest"] = act_digest(ev["act"])
        except UnicodeEncodeError:  # surrogate solto no texto: nao vira UTF-8
            out["act_digest"] = None

    # 1. formato
    if ev.get("format") != PASSKEY_EVIDENCE_FORMAT:
        return fail("format_unknown")
    # 2. sandbox
    if ev.get("simulated") is True and allow_simulated is not True:
        return fail("simulated_refused")
    # 3. forma de cada campo
    if not isinstance(ev.get("simulated"), bool):
        return fail("malformed")
    rp_id = ev.get("rp_id")
    origin = ev.get("origin")
    if not isinstance(rp_id, str) or rp_id == "" or not isinstance(origin, str) or not out["passkey_id"]:
        return fail("malformed")
    claimed_digest = ev.get("act_digest")
    if out["act_digest"] is None or not isinstance(claimed_digest, str) or not _SHA256_HEX_RE.fullmatch(claimed_digest):
        return fail("malformed")
    nonce = _b64url(ev.get("nonce"))
    if nonce is None or len(nonce) != _NONCE_BYTES:
        return fail("malformed")
    if auth_data is None or len(auth_data) < _AUTH_DATA_MIN:
        return fail("malformed")
    client_data_bytes = _b64url(ev.get("client_data_json"))
    signature = _b64url(ev.get("signature"))
    if client_data_bytes is None or not signature:
        return fail("malformed")
    try:
        client_data = json.loads(client_data_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return fail("malformed")
    if not isinstance(client_data, dict):
        return fail("malformed")
    jwk = ev.get("public_key_jwk")
    if not isinstance(jwk, dict):
        return fail("malformed")
    imported = _import_key(jwk)
    if imported is None:
        return fail("key_unsupported")

    # 4. o ato
    if out["act_digest"] != claimed_digest:
        return fail("act_digest_mismatch")

    # 5. clientDataJSON
    if client_data.get("type") != "webauthn.get":
        return fail("type_mismatch")
    if client_data.get("challenge") != act_assertion_challenge(ev["nonce"], out["act_digest"]):
        return fail("challenge_mismatch")
    if client_data.get("origin") != origin:
        return fail("origin_mismatch")
    if expected_origin is not None:
        accepted = [expected_origin] if isinstance(expected_origin, str) else list(expected_origin)
        if origin not in accepted:
            return fail("origin_mismatch")
    if client_data.get("crossOrigin") is True:
        return fail("cross_origin")

    # 6. authenticatorData
    if expected_rp_id is not None and expected_rp_id != rp_id:
        return fail("rp_id_mismatch")
    if auth_data[:32] != hashlib.sha256(rp_id.encode("utf-8")).digest():
        return fail("rp_id_mismatch")
    if not auth_data[32] & _FLAG_UP:
        return fail("user_not_present")
    if not auth_data[32] & _FLAG_UV:
        return fail("user_not_verified")

    # 7. assinatura sobre authenticatorData || SHA-256(clientDataJSON)
    signed = auth_data + hashlib.sha256(client_data_bytes).digest()
    alg, key = imported
    if not _verify_signature(alg, key, signature, signed, invalid_signature):
        return fail("signature_invalid")

    out["valid"] = True
    return out
