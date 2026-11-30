"""Carga de webhook CIFRADA (envelope ``unifokal-encrypted@1``): abrir com a SUA chave privada.

Espelha o selo REAL do backend: HPKE (RFC 9180), modo base, suite
DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-256-GCM. O KDF e stdlib pura (hmac/hashlib); a
curva e o AEAD vem do extra OPCIONAL ``cryptography`` (``pip install "unifokal[crypto]"``),
importado SO quando uma funcao daqui e chamada: quem nao liga a cifra continua com ``httpx``
como unica dependencia. A stdlib do Python nao tem X25519 nem AES, e cripto assimetrica em
Python puro nao entra (canal lateral).

A ORDEM que ``parse_encrypted_webhook_event`` fixa:
  1. verificar a assinatura X-IDSAAS-Signature sobre os bytes CRUS (o HMAC cobre o envelope);
  2. so entao parsear o envelope e decifrar.

O ``info`` do HPKE NAO viaja no envelope: e DERIVADO pelos dois lados pela formula publicada
``"unifokal-webhook/v1|" + kid + "|" + event_id``, com os dois campos lidos do PROPRIO envelope.
E o amarre: ciphertext levantado de uma entrega e colado noutro envelope nao abre. Depois de
abrir, o SDK asserta ``envelope.event_id == corpo["id"]``; divergencia e erro, nunca corpo
entregue ao chamador.

A chave privada e SUA e nunca sai da sua maquina: aceita ``X25519PrivateKey``, PEM PKCS#8,
DER PKCS#8 (48 bytes), os 32 bytes crus, ou uma ``str`` base64 desses bytes.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import struct
from typing import Any, Optional, Union

from .errors import WebhookDecryptionError, WebhookSignatureError
from .types import WebhookEnvelope
from .webhooks import DEFAULT_TOLERANCE_SEC, SIGNATURE_HEADER, verify_webhook_signature

PAYLOAD_ENCRYPTION_VERSION = "unifokal-encrypted@1"
PAYLOAD_ENCRYPTION_ALG = "HPKE-X25519-HKDF-SHA256-AES256GCM"
PAYLOAD_ENCRYPTION_INFO_LABEL = "unifokal-webhook/v1"

# Constantes do RFC 9180: KEM 0x0020 (DHKEM X25519), KDF 0x0001 (HKDF-SHA256), AEAD 0x0002 (AES-256-GCM).
_KEM_SUITE_ID = b"KEM" + struct.pack(">H", 0x0020)
_HPKE_SUITE_ID = b"HPKE" + struct.pack(">H", 0x0020) + struct.pack(">H", 0x0001) + struct.pack(">H", 0x0002)
_MODE_BASE = b"\x00"
_NENC = 32
_NTAG = 16
_NK = 32
_NN = 12
_PKCS8_X25519_PREFIX = bytes.fromhex("302e020100300506032b656e04220420")
_B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")

_INSTALL_HINT = 'decrypting webhook payloads needs the optional "cryptography" dependency: pip install "unifokal[crypto]"'


def _crypto() -> tuple[Any, Any, Any, Any]:
    """Import tardio do extra: o nucleo do SDK nao paga por ele."""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as err:  # pragma: no cover - exercitado por monkeypatch no teste
        raise WebhookDecryptionError(_INSTALL_HINT) from err
    return X25519PrivateKey, X25519PublicKey, AESGCM, serialization


def _extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt if salt else bytes(32), ikm, hashlib.sha256).digest()


def _expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    t = b""
    i = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def _labeled_extract(suite_id: bytes, salt: bytes, label: str, ikm: bytes) -> bytes:
    return _extract(salt, b"HPKE-v1" + suite_id + label.encode("ascii") + ikm)


def _labeled_expand(suite_id: bytes, prk: bytes, label: str, info: bytes, length: int) -> bytes:
    return _expand(prk, struct.pack(">H", length) + b"HPKE-v1" + suite_id + label.encode("ascii") + info, length)


def encryption_info(kid: str, event_id: str) -> bytes:
    """A formula publicada do ``info``, a mesma que o backend usa para selar."""
    return f"{PAYLOAD_ENCRYPTION_INFO_LABEL}|{kid}|{event_id}".encode("utf-8")


def _text(body: Union[str, bytes]) -> str:
    return body if isinstance(body, str) else bytes(body).decode("utf-8")


def is_encrypted_webhook_body(body: Union[str, bytes]) -> bool:
    """True se o corpo e o envelope cifrado da UNIFOKAL (nao verifica assinatura nem abre nada)."""
    text = _text(body)
    if not text.startswith("{"):
        return False
    try:
        parsed = json.loads(text)
    except ValueError:
        return False
    return isinstance(parsed, dict) and parsed.get("v") == PAYLOAD_ENCRYPTION_VERSION and isinstance(parsed.get("ciphertext"), str)


def parse_encrypted_envelope(body: Union[str, bytes]) -> dict[str, str]:
    """Parseia e VALIDA a forma do envelope. Forma errada e erro, nunca um parcial."""
    text = _text(body)
    try:
        parsed = json.loads(text)
    except ValueError as err:
        raise WebhookDecryptionError("webhook body is not valid JSON, so it cannot be an encrypted envelope") from err
    if not isinstance(parsed, dict) or parsed.get("v") != PAYLOAD_ENCRYPTION_VERSION:
        raise WebhookDecryptionError(
            f"webhook body is not a {PAYLOAD_ENCRYPTION_VERSION} envelope; for endpoints with encryption off use parse_webhook_event"
        )
    if parsed.get("alg") != PAYLOAD_ENCRYPTION_ALG:
        raise WebhookDecryptionError(f"unsupported encryption suite in envelope: {parsed.get('alg')!r}")
    kid = parsed.get("kid")
    event_id = parsed.get("event_id")
    if not isinstance(kid, str) or kid == "" or not isinstance(event_id, str) or event_id == "":
        raise WebhookDecryptionError("encrypted envelope is missing kid or event_id")
    ciphertext = parsed.get("ciphertext")
    if not isinstance(ciphertext, str) or _B64_RE.fullmatch(ciphertext) is None:
        raise WebhookDecryptionError("encrypted envelope has a malformed ciphertext")
    return {"v": PAYLOAD_ENCRYPTION_VERSION, "alg": PAYLOAD_ENCRYPTION_ALG, "kid": kid, "event_id": event_id, "ciphertext": ciphertext}


def _private_key(key: Any) -> Any:
    X25519PrivateKey, _X25519PublicKey, _AESGCM, serialization = _crypto()
    try:
        if isinstance(key, X25519PrivateKey):
            return key
        if isinstance(key, str) and "-----BEGIN" in key:
            loaded = serialization.load_pem_private_key(key.encode("utf-8"), password=None)
            if not isinstance(loaded, X25519PrivateKey):
                raise ValueError("PEM is not an X25519 private key")
            return loaded
        raw = base64.b64decode(key, validate=True) if isinstance(key, str) else bytes(key)
        if len(raw) == _NENC:
            return X25519PrivateKey.from_private_bytes(raw)
        if len(raw) == len(_PKCS8_X25519_PREFIX) + _NENC and raw.startswith(_PKCS8_X25519_PREFIX):
            return X25519PrivateKey.from_private_bytes(raw[len(_PKCS8_X25519_PREFIX):])
        raise ValueError(f"expected 32 raw bytes or a 48-byte PKCS#8 DER, got {len(raw)} bytes")
    except WebhookDecryptionError:
        raise
    except Exception as err:  # noqa: BLE001 - toda falha de formato vira o erro do SDK, com a dica
        raise WebhookDecryptionError(
            f"private key is not a usable X25519 key (X25519PrivateKey, PKCS#8 PEM/DER or 32 raw bytes): {err}"
        ) from err


def _open_base(private_key: Any, info: bytes, blob: bytes) -> bytes:
    """OpenBase do RFC 9180 (modo base, aad vazio) sobre ``enc || ct || tag``."""
    _X25519PrivateKey, X25519PublicKey, AESGCM, serialization = _crypto()
    if len(blob) < _NENC + _NTAG:
        raise WebhookDecryptionError("ciphertext is too short to be an HPKE message")
    enc = blob[:_NENC]
    ct_and_tag = blob[_NENC:]
    pk_rm = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    dh = private_key.exchange(X25519PublicKey.from_public_bytes(enc))
    kem_context = enc + pk_rm
    eae_prk = _labeled_extract(_KEM_SUITE_ID, b"", "eae_prk", dh)
    shared = _labeled_expand(_KEM_SUITE_ID, eae_prk, "shared_secret", kem_context, 32)
    psk_id_hash = _labeled_extract(_HPKE_SUITE_ID, b"", "psk_id_hash", b"")
    info_hash = _labeled_extract(_HPKE_SUITE_ID, b"", "info_hash", info)
    context = _MODE_BASE + psk_id_hash + info_hash
    secret = _labeled_extract(_HPKE_SUITE_ID, shared, "secret", b"")
    key = _labeled_expand(_HPKE_SUITE_ID, secret, "key", context, _NK)
    nonce = _labeled_expand(_HPKE_SUITE_ID, secret, "base_nonce", context, _NN)
    return AESGCM(key).decrypt(nonce, ct_and_tag, None)


def decrypt_webhook_payload(body: Union[str, bytes], private_key: Any) -> str:
    """Abre o envelope e devolve o corpo em CLARO (texto JSON), como o backend o montou.

    Nao verifica a assinatura: use ``parse_encrypted_webhook_event``, que faz as duas coisas na
    ordem certa. Qualquer falha (envelope malformado, chave errada, ciphertext adulterado,
    kid/event_id trocados) e ``WebhookDecryptionError``.
    """
    envelope = parse_encrypted_envelope(body)
    key = _private_key(private_key)
    blob = base64.b64decode(envelope["ciphertext"])
    try:
        return _open_base(key, encryption_info(envelope["kid"], envelope["event_id"]), blob).decode("utf-8")
    except WebhookDecryptionError:
        raise
    except Exception as err:  # noqa: BLE001 - InvalidTag e afins: a causa e sempre uma destas tres
        raise WebhookDecryptionError(
            f"webhook payload could not be decrypted (wrong private key for kid {envelope['kid']}, tampered ciphertext, or kid/event_id swapped)"
        ) from err


def parse_encrypted_webhook_event(
    payload: Union[str, bytes],
    header: str,
    secret: str,
    private_key: Any,
    tolerance_sec: Optional[int] = DEFAULT_TOLERANCE_SEC,
    now: Optional[int] = None,
) -> WebhookEnvelope:
    """Verifica a assinatura sobre os bytes CRUS, abre o envelope, parseia o corpo e asserta
    ``envelope.event_id == corpo["id"]``. Assinatura invalida => WebhookSignatureError (nada e
    decifrado); envelope, chave ou amarre errados => WebhookDecryptionError. NUNCA devolve um
    corpo que nao passou pelas duas provas."""
    if not verify_webhook_signature(payload, header, secret, tolerance_sec=tolerance_sec, now=now):
        raise WebhookSignatureError(
            f"webhook signature verification failed (header {SIGNATURE_HEADER}); check the webhook signing secret "
            "secret, the clock window and that the RAW body bytes were passed through untouched"
        )
    envelope = parse_encrypted_envelope(payload)
    clear = decrypt_webhook_payload(payload, private_key)
    try:
        event = json.loads(clear)
    except ValueError as err:
        raise WebhookDecryptionError("decrypted webhook payload is not valid JSON") from err
    if not isinstance(event, dict) or event.get("id") != envelope["event_id"]:
        raise WebhookDecryptionError(
            f"decrypted payload id does not match the envelope event_id ({envelope['event_id']}); the envelope was tampered with"
        )
    return event  # type: ignore[return-value]
