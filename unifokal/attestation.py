"""Verificacao OFFLINE do ATESTADO DE PESSOA VERIFICADA (modulo human_attestation).

Um SD-JWT VC (RFC 9901 mais o rascunho SD-JWT VC, typ `dc+sd-jwt`) assinado em ES256 pela UNIFOKAL. PURO:
nenhuma chamada de rede. Espelha, regra a regra e NA MESMA ORDEM, o verificador de referencia do servidor
da UNIFOKAL e o do SDK TypeScript
(src/attestation.ts). Os dois SDKs leem os mesmos vetores (sdk/fixtures/human-attestation-vectors.json e
sdk/fixtures/rfc9901-vectors.json).

O ES256 vem do pacote `cryptography` (o MESMO extra opcional `crypto` da carga de webhook cifrada),
importado so quando a verificacao roda.

ORDEM das checagens (a primeira que falha vira o `reason`; a ordem e contrato):
  forma (malformed), KB-JWT ausente (key_binding_not_supported), cabecalho (alg_not_allowed, typ_invalid,
  kid_not_production), chave pinada (kid_unknown), assinatura (signature_invalid), corpo (iss_invalid,
  vct_invalid, sd_alg_invalid, claims_invalid), vigencia da chave (key_not_in_force), validade
  (not_yet_valid, expired), divulgacoes (disclosure_invalid) e a lista fechada de claims (claims_invalid).

PARIDADE COM O JAVASCRIPT da referencia, onde o Python diverge por natureza:
  * JSON: nome de membro repetido, NaN e Infinity sao recusados, e a profundidade passa de 16 reprova;
    numero segue a semantica do JS (inteiro acima de 2**53 vira float; 1.0 conta como inteiro seguro);
  * tamanho de texto e medido em unidades UTF-16, como `String.length`;
  * o objeto de saida do processamento e um dict comum, como o objeto SEM prototipo da referencia:
    `__proto__`, `constructor` e afins sao nomes de membro como outros quaisquer e chegam a lista fechada;
  * `not_before` e lido como Date.parse do ISO-8601; texto ilegivel recusa com kid_unknown (o mesmo da
    referencia).

O que o atestado NAO promete: que a emissora nao consegue ligar. A UNIFOKAL, como emissora, consegue (RFC
9901, secao 10.1). O que ele promete e que dois servicos que recebem atestados nao ligam as contas entre si
PELO atestado (o `sub` e um identificador por par).
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import math
import re
from typing import Any, Literal, Optional, Sequence, TypedDict, Union

# A LISTA PINADA: a ancora de confianca, VAZIA hoje (a chave de producao ainda nao existe). Mudar aqui exige
# mudar no servidor, no SDK TypeScript e na doc: um portao de paridade confere as
# copias. Nunca entra aqui chave de sandbox, de desenvolvimento ou de teste (so `prd-`). Formato de cada
# entrada: {"key_id": "prd-<12 hex>", "public_key": "<SPKI DER base64>", "environment": "production",
# "not_before": "<ISO-8601>"}.
ATTESTATION_PUBLIC_KEYS: tuple[dict[str, str], ...] = ()

ATTESTATION_ISSUER = "https://unifokal.com"
ATTESTATION_VCT = "https://unifokal.com/vct/verified-person/v1"
ATTESTATION_TYP = "dc+sd-jwt"
ATTESTATION_ALG = "ES256"
ATTESTATION_SD_ALG = "sha-256"
# Validade MAXIMA de um token (exp - iat), em segundos: atestado de vida curta; um novo sai pelo replay do
# webhook ou pelo painel enquanto durar a janela de 180 dias desde a verificacao.
ATTESTATION_MAX_VALIDITY_SECONDS = 86_400
ATTESTATION_DIGEST_COUNT = 4
ATTESTATION_IAT_SKEW_SECONDS = 300
ATTESTATION_CLAIM_NAMES: tuple[str, ...] = ("sub", "liveness", "unique_in_service", "legal_age")

AttestationVerifyReason = Literal[
    "malformed",
    "key_binding_not_supported",
    "alg_not_allowed",
    "typ_invalid",
    "kid_not_production",
    "kid_unknown",
    "key_not_in_force",
    "signature_invalid",
    "iss_invalid",
    "vct_invalid",
    "sd_alg_invalid",
    "claims_invalid",
    "not_yet_valid",
    "expired",
    "validity_too_long",
    "disclosure_invalid",
]


class VerifiedHumanAttestation(TypedDict):
    kid: str
    iat: int
    exp: int
    # As claims visiveis e as DIVULGADAS (so as que vieram na apresentacao).
    claims: dict[str, Any]
    disclosed: list[str]


class HumanAttestationVerifyResult(TypedDict, total=False):
    ok: bool
    attestation: VerifiedHumanAttestation
    reason: AttestationVerifyReason


_MAX_SD_JWT_LENGTH = 32_768
_MAX_COMPACT_LENGTH = 16_384
_MAX_DISCLOSURE_LENGTH = 4_096
_MAX_DISCLOSURES = 64
_MAX_JSON_DEPTH = 16
_ES256_SIGNATURE_BYTES = 64
_MAX_SAFE_INTEGER = 2**53 - 1
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]*")
_B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_PPI_RE = re.compile(r"[A-Za-z0-9_-]{43}")
_HEADER_KEYS = frozenset({"alg", "typ", "kid"})
_PAYLOAD_KEYS = frozenset({"iss", "iat", "exp", "vct", "_sd_alg", "_sd"})


def _load_crypto() -> Any:
    try:
        from cryptography.exceptions import InvalidSignature  # noqa: F401
    except ImportError as exc:  # o ramo e provado por teste com o import sabotado
        raise ImportError(
            "A verificacao offline do atestado de pessoa verificada precisa do pacote `cryptography` (>= 42). "
            "Instale o extra: pip install 'unifokal[crypto]' (ou pip install 'cryptography>=50')."
        ) from exc
    from cryptography.exceptions import InvalidSignature

    return InvalidSignature


def _js_len(text: str) -> int:
    """`String.length` do JS: unidades UTF-16."""
    return len(text) + sum(1 for ch in text if ord(ch) > 0xFFFF)


# ─────────────────────────────────────────────────────────────────────────────────────────────────
# base64url e JSON estritos
# ─────────────────────────────────────────────────────────────────────────────────────────────────


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode_strict(text: Any) -> Optional[bytes]:
    """base64url ESTRITO: alfabeto url-safe, sem padding, forma canonica. None para o resto."""
    if not isinstance(text, str) or not _B64URL_RE.fullmatch(text) or len(text) % 4 == 1:
        return None
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    return raw if _b64url_encode(raw) == text else None


def _b64_lenient(text: str) -> bytes:
    """Buffer.from(texto, 'base64') do Node, para texto que ja passou no regex de base64."""
    body = text.rstrip("=")
    if len(body) % 4 == 1:
        body = body[:-1]
    return base64.b64decode(body + "=" * (-len(body) % 4))


def _der_first_element(raw: bytes) -> bytes:
    """So o PRIMEIRO elemento DER: o OpenSSL do Node le um elemento e ignora bytes sobrando depois dele."""
    if len(raw) < 2:
        return raw
    first = raw[1]
    if first < 0x80:
        end = 2 + first
    else:
        n = first & 0x7F
        if n == 0 or n > 4 or len(raw) < 2 + n:
            return raw
        end = 2 + n + int.from_bytes(raw[2 : 2 + n], "big")
    return raw[:end] if end <= len(raw) else raw


class _JsonRejected(ValueError):
    pass


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise _JsonRejected("membro repetido")
        out[k] = v
    return out


def _reject_constant(_name: str) -> Any:
    raise _JsonRejected("NaN e Infinity nao sao JSON")


def _js_int(text: str) -> Union[int, float]:
    n = int(text)
    return n if abs(n) <= 2**53 else float(n)


def _depth_ok(node: Any, depth: int) -> bool:
    if depth > _MAX_JSON_DEPTH:
        return False
    if isinstance(node, dict):
        return all(_depth_ok(v, depth + 1) for v in node.values())
    if isinstance(node, list):
        return all(_depth_ok(v, depth + 1) for v in node)
    return True


def json_loads_strict(text: str) -> tuple[bool, Any]:
    """(True, valor) quando o texto e UM valor JSON, sem membro repetido e sem passar da profundidade."""
    try:
        value = json.loads(
            text,
            object_pairs_hook=_no_duplicates,
            parse_constant=_reject_constant,
            parse_int=_js_int,
        )
    except (ValueError, RecursionError):
        return False, None
    if not _depth_ok(value, 0):
        return False, None
    return True, value


def _parse_json_bytes(raw: bytes) -> tuple[bool, Any]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False, None
    return json_loads_strict(text)


class DecodedCompact(TypedDict):
    header: dict[str, Any]
    payload: dict[str, Any]
    signing_input: bytes
    signature: bytes


def decode_compact(token: Any) -> Optional[DecodedCompact]:
    """Quebra a serializacao compacta do JWS (RFC 7515, secao 7.1). None em qualquer desvio de forma."""
    if not isinstance(token, str) or token == "" or _js_len(token) > _MAX_COMPACT_LENGTH:
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    h, p, s = parts
    hb, pb, sb = b64url_decode_strict(h), b64url_decode_strict(p), b64url_decode_strict(s)
    if not hb or not pb or sb is None:
        return None
    ok_h, header = _parse_json_bytes(hb)
    ok_p, payload = _parse_json_bytes(pb)
    if not ok_h or not ok_p or not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return {"header": header, "payload": payload, "signing_input": f"{h}.{p}".encode("ascii"), "signature": sb}


# ─────────────────────────────────────────────────────────────────────────────────────────────────
# ES256 (ECDSA P-256 com SHA-256, RFC 7518 secao 3.4), assinatura JOSE R || S de 64 bytes
# ─────────────────────────────────────────────────────────────────────────────────────────────────


def es256_public_key_from_spki_b64(spki_b64: Any) -> Any:
    """Chave publica P-256 a partir do base64 do SPKI DER. None para qualquer outra coisa."""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import load_der_public_key

    if not isinstance(spki_b64, str) or not _B64_RE.fullmatch(spki_b64):
        return None
    try:
        key = load_der_public_key(_der_first_element(_b64_lenient(spki_b64)))
    except (ValueError, TypeError, UnsupportedAlgorithm):
        return None
    if isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1):
        return key
    return None


def es256_public_key_from_jwk(jwk: Any) -> Any:
    """Chave publica P-256 a partir de um JWK (kty EC, crv P-256, x e y). None para o resto."""
    from cryptography.hazmat.primitives.asymmetric import ec

    if not isinstance(jwk, dict):
        return None
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        return None
    x, y = b64url_decode_strict(jwk.get("x")), b64url_decode_strict(jwk.get("y"))
    if x is None or y is None or len(x) != 32 or len(y) != 32:
        return None
    try:
        return ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
    except ValueError:
        return None


def es256_verify(public_key: Any, data: bytes, signature: bytes) -> bool:
    """Confere uma assinatura ES256 de 64 bytes (R || S). Qualquer desvio devolve False, nunca lanca."""
    invalid_signature = _load_crypto()
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    if len(signature) != _ES256_SIGNATURE_BYTES:
        return False
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    try:
        public_key.verify(encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256()))
        return True
    except (invalid_signature, ValueError, TypeError, AttributeError):
        return False


def attestation_key_id(spki_b64: str, prefix: str = "prd") -> str:
    """O key_id de uma chave publica: prefixo, hifen e 12 hex do SHA-256 do SPKI DER."""
    return f"{prefix}-{hashlib.sha256(_b64_lenient(spki_b64)).hexdigest()[:12]}"


# ─────────────────────────────────────────────────────────────────────────────────────────────────
# SD-JWT (RFC 9901): divulgacoes, digests, processamento (secao 7.1) e apresentacao
# ─────────────────────────────────────────────────────────────────────────────────────────────────


def disclosure_digest(encoded: str) -> str:
    """base64url(SHA-256(ascii(divulgacao codificada))), RFC 9901 secao 4.2.3."""
    return _b64url_encode(hashlib.sha256(encoded.encode("ascii")).digest())


class DecodedDisclosure(TypedDict):
    encoded: str
    digest: str
    salt: str
    # None na divulgacao de item de array.
    name: Optional[str]
    value: Any


def decode_disclosure(encoded: Any) -> Optional[DecodedDisclosure]:
    """Decodifica UMA divulgacao, estrito: [sal, nome, valor] ou [sal, valor]. None para qualquer desvio."""
    if not isinstance(encoded, str) or encoded == "" or _js_len(encoded) > _MAX_DISCLOSURE_LENGTH:
        return None
    raw = b64url_decode_strict(encoded)
    if raw is None:
        return None
    ok, arr = _parse_json_bytes(raw)
    if not ok or not isinstance(arr, list) or not arr or not isinstance(arr[0], str):
        return None
    if len(arr) == 3:
        if not isinstance(arr[1], str):
            return None
        return {"encoded": encoded, "digest": disclosure_digest(encoded), "salt": arr[0], "name": arr[1], "value": arr[2]}
    if len(arr) == 2:
        return {"encoded": encoded, "digest": disclosure_digest(encoded), "salt": arr[0], "name": None, "value": arr[1]}
    return None


class SplitSdJwt(TypedDict):
    issuer_jwt: str
    disclosures: list[str]
    # O KB-JWT, quando a apresentacao termina nele; None quando termina em `~`.
    key_binding_jwt: Optional[str]


def split_sd_jwt(text: Any) -> Optional[SplitSdJwt]:
    """Quebra `<JWT>~<d1>~...~<dn>~[KB]`. So a forma, sem decodificar."""
    if not isinstance(text, str) or text == "" or _js_len(text) > _MAX_SD_JWT_LENGTH:
        return None
    parts = text.split("~")
    if len(parts) < 2:
        return None
    issuer_jwt, last, disclosures = parts[0], parts[-1], parts[1:-1]
    if issuer_jwt == "" or len(disclosures) > _MAX_DISCLOSURES:
        return None
    if any(d == "" for d in disclosures):
        return None
    return {"issuer_jwt": issuer_jwt, "disclosures": disclosures, "key_binding_jwt": None if last == "" else last}


class _Invalid(Exception):
    pass


def process_sd_jwt_payload(payload: dict[str, Any], disclosures: Sequence[str]) -> dict[str, Any]:
    """Processa o corpo do JWT da emissora com as divulgacoes (RFC 9901, secao 7.1, passos 3 a 5).

    Troca cada digest pela divulgacao, recursivamente, tira `_sd` e `_sd_alg`, e REPROVA digest repetido,
    divulgacao de forma errada para o lugar, nome proibido ou ja presente, e divulgacao nao referenciada.
    Devolve {"ok": True, "claims": {...}} ou {"ok": False, "reason": "disclosure_invalid"}.
    """
    fail = {"ok": False, "reason": "disclosure_invalid"}
    by_digest: dict[str, DecodedDisclosure] = {}
    for enc in disclosures:
        d = decode_disclosure(enc)
        if d is None or d["digest"] in by_digest:
            return fail
        by_digest[d["digest"]] = d
    seen: set[str] = set()
    used: set[str] = set()

    def walk(node: Any, depth: int) -> Any:
        if depth > _MAX_JSON_DEPTH:
            raise _Invalid()
        if isinstance(node, list):
            out_list: list[Any] = []
            for el in node:
                if isinstance(el, dict) and "..." in el:
                    if len(el) != 1 or not isinstance(el["..."], str):
                        raise _Invalid()
                    dg = el["..."]
                    if dg in seen:
                        raise _Invalid()
                    seen.add(dg)
                    d = by_digest.get(dg)
                    if d is None:
                        continue  # digest falso ou divulgacao nao apresentada: o item some
                    if d["name"] is not None:
                        raise _Invalid()
                    used.add(dg)
                    out_list.append(walk(d["value"], depth + 1))
                else:
                    out_list.append(walk(el, depth + 1))
            return out_list
        if isinstance(node, dict):
            out: dict[str, Any] = {}
            for k, v in node.items():
                if k == "_sd":
                    continue
                out[k] = walk(v, depth + 1)
            if "_sd" in node:
                sd = node["_sd"]
                if not isinstance(sd, list) or any(not isinstance(x, str) for x in sd):
                    raise _Invalid()
                for dg in sd:
                    if dg in seen:
                        raise _Invalid()
                    seen.add(dg)
                    d = by_digest.get(dg)
                    if d is None:
                        continue
                    name = d["name"]
                    if name is None or name in ("_sd", "...") or name in out:
                        raise _Invalid()
                    used.add(dg)
                    out[name] = walk(d["value"], depth + 1)
            return out
        return node

    try:
        processed = walk(payload, 0)
    except _Invalid:
        return fail
    if not isinstance(processed, dict):
        return fail
    if len(used) != len(by_digest):
        return fail
    processed.pop("_sd_alg", None)
    return {"ok": True, "claims": processed}


def _disclosed_names(split: SplitSdJwt) -> list[str]:
    decoded = [decode_disclosure(enc) for enc in split["disclosures"]]
    return [d["name"] for d in decoded if d is not None and d["name"] is not None]


def _is_safe_integer(v: Any) -> bool:
    """Number.isSafeInteger do JS (bool nao e numero)."""
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return abs(v) <= _MAX_SAFE_INTEGER
    if isinstance(v, float):
        return math.isfinite(v) and v.is_integer() and abs(v) <= _MAX_SAFE_INTEGER
    return False


_ISO_RE = re.compile(
    r"(\d{4})(?:-(\d{2})(?:-(\d{2}))?)?"
    r"(?:T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?(Z|[+-]\d{2}:\d{2})?)?"
)


def _js_date_parse_ms(text: Any) -> Optional[float]:
    """Date.parse do JS para o formato ISO-8601 (data so e UTC; data e hora sem fuso e hora local).

    None e o NaN do JS (texto fora do formato ou campo fora da faixa).
    """
    m = _ISO_RE.fullmatch(text) if isinstance(text, str) else None
    if not m:
        return None
    year, month, day = int(m[1]), int(m[2] or 1), int(m[3] or 1)
    hour, minute, sec = int(m[4] or 0), int(m[5] or 0), int(m[6] or 0)
    ms = int((m[7] or "0")[:3].ljust(3, "0"))
    if not (1 <= month <= 12 and 1 <= day <= 31 and minute <= 59 and sec <= 59):
        return None
    if hour > 24 or (hour == 24 and (minute or sec or ms)):
        return None
    base = _dt.datetime(year, month, 1) + _dt.timedelta(days=day - 1, hours=hour, minutes=minute, seconds=sec, milliseconds=ms)
    tz = m[8]
    if m[4] is None or tz == "Z":
        aware = base.replace(tzinfo=_dt.timezone.utc)
    elif tz:
        sign = 1 if tz[0] == "+" else -1
        offset = _dt.timedelta(hours=int(tz[1:3]), minutes=int(tz[4:6]))
        aware = base.replace(tzinfo=_dt.timezone(sign * offset))
    else:
        aware = base.astimezone()
    return aware.timestamp() * 1000


def _is_claim_name(n: Any) -> bool:
    return isinstance(n, str) and n in ATTESTATION_CLAIM_NAMES


# ─────────────────────────────────────────────────────────────────────────────────────────────────
# O verificador e a apresentacao seletiva
# ─────────────────────────────────────────────────────────────────────────────────────────────────


def verify_human_attestation(
    sd_jwt: Any,
    *,
    now: Optional[_dt.datetime] = None,
    pinned: Optional[Sequence[dict[str, str]]] = None,
    trusted_test_keys: Optional[Sequence[dict[str, str]]] = None,
) -> HumanAttestationVerifyResult:
    """Confere um atestado (emitido ou apresentado) OFFLINE, contra a lista pinada.

    `now`: o instante da conferencia (padrao: agora; datetime sem fuso e lido como UTC). `pinned`: lista
    pinada alternativa (padrao: ATTESTATION_PUBLIC_KEYS; so `prd-` de producao vale dela).
    `trusted_test_keys`: chaves de TESTE ou de DESENVOLVIMENTO confiadas EXPLICITAMENTE; sem esta opcao,
    qualquer kid que nao seja `prd-` e recusado antes de procurar chave.

    Fail-closed: o primeiro desvio devolve {"ok": False, "reason": ...}. So lanca ImportError quando falta
    o pacote `cryptography`.
    """
    _load_crypto()
    if now is None:
        now = _dt.datetime.now(_dt.timezone.utc)
    elif now.tzinfo is None:
        now = now.replace(tzinfo=_dt.timezone.utc)
    split = split_sd_jwt(sd_jwt)
    if split is None:
        return {"ok": False, "reason": "malformed"}
    if split["key_binding_jwt"] is not None:
        return {"ok": False, "reason": "key_binding_not_supported"}
    dec = decode_compact(split["issuer_jwt"])
    if dec is None:
        return {"ok": False, "reason": "malformed"}
    header, payload = dec["header"], dec["payload"]
    if any(k not in _HEADER_KEYS for k in header):
        return {"ok": False, "reason": "malformed"}
    if header.get("alg") != ATTESTATION_ALG:
        return {"ok": False, "reason": "alg_not_allowed"}
    if header.get("typ") != ATTESTATION_TYP:
        return {"ok": False, "reason": "typ_invalid"}
    kid = header.get("kid")
    if not isinstance(kid, str):
        return {"ok": False, "reason": "kid_unknown"}
    test_keys = list(trusted_test_keys or [])
    is_test = any(k.get("key_id") == kid for k in test_keys)
    if not kid.startswith("prd-") and not is_test:
        return {"ok": False, "reason": "kid_not_production"}
    pinned_ok = [
        k
        for k in (ATTESTATION_PUBLIC_KEYS if pinned is None else pinned)
        if str(k.get("key_id")).startswith("prd-") and k.get("environment") == "production"
    ]
    source = test_keys if is_test else pinned_ok
    entry = next((k for k in source if k.get("key_id") == kid), None)
    if entry is None:
        return {"ok": False, "reason": "kid_unknown"}
    key = es256_public_key_from_spki_b64(entry.get("public_key"))
    if key is None or attestation_key_id(entry["public_key"], kid[:3]) != kid:
        return {"ok": False, "reason": "kid_unknown"}
    if not es256_verify(key, dec["signing_input"], dec["signature"]):
        return {"ok": False, "reason": "signature_invalid"}
    if payload.get("iss") != ATTESTATION_ISSUER:
        return {"ok": False, "reason": "iss_invalid"}
    if payload.get("vct") != ATTESTATION_VCT:
        return {"ok": False, "reason": "vct_invalid"}
    if payload.get("_sd_alg") != ATTESTATION_SD_ALG:
        return {"ok": False, "reason": "sd_alg_invalid"}
    if any(k not in _PAYLOAD_KEYS for k in payload):
        return {"ok": False, "reason": "claims_invalid"}
    iat, exp = payload.get("iat"), payload.get("exp")
    if not _is_safe_integer(iat) or not _is_safe_integer(exp) or exp <= iat:
        return {"ok": False, "reason": "claims_invalid"}
    if exp - iat > ATTESTATION_MAX_VALIDITY_SECONDS:
        return {"ok": False, "reason": "validity_too_long"}
    sd = payload.get("_sd")
    if not isinstance(sd, list) or len(sd) != ATTESTATION_DIGEST_COUNT:
        return {"ok": False, "reason": "claims_invalid"}
    not_before_ms = _js_date_parse_ms(entry.get("not_before"))
    # Vigencia ilegivel e chave sem ancora: recusa, nunca "sem vigencia".
    if not_before_ms is None:
        return {"ok": False, "reason": "kid_unknown"}
    if iat * 1000 < not_before_ms:
        return {"ok": False, "reason": "key_not_in_force"}
    now_s = math.floor(now.timestamp())
    if iat > now_s + ATTESTATION_IAT_SKEW_SECONDS:
        return {"ok": False, "reason": "not_yet_valid"}
    if now_s >= exp:
        return {"ok": False, "reason": "expired"}
    processed = process_sd_jwt_payload(payload, split["disclosures"])
    if not processed["ok"]:
        return {"ok": False, "reason": "disclosure_invalid"}
    names = _disclosed_names(split)
    if any(not _is_claim_name(n) for n in names):
        return {"ok": False, "reason": "claims_invalid"}
    c = processed["claims"]
    if "sub" in c and not (isinstance(c["sub"], str) and _PPI_RE.fullmatch(c["sub"])):
        return {"ok": False, "reason": "claims_invalid"}
    return {
        "ok": True,
        "attestation": {
            "kid": kid,
            "iat": int(iat),
            "exp": int(exp),
            "claims": c,
            "disclosed": [n for n in ATTESTATION_CLAIM_NAMES if n in names],
        },
    }


def present_human_attestation(sd_jwt: str, keep: Sequence[str]) -> str:
    """Apresentacao seletiva: so as divulgacoes de primeiro nivel cujo nome esta em `keep`.

    Mantem o JWT da emissora e a ordem do token original. Sem KB-JWT: o texto termina em `~`. Nome fora da
    lista fechada, token sem forma de SD-JWT ou divulgacao ilegivel lancam ValueError (o token de entrada
    tem de ser um atestado recebido).
    """
    for n in keep:
        if not _is_claim_name(n):
            raise ValueError(f"claim desconhecida: {n}")
    split = split_sd_jwt(sd_jwt)
    if split is None:
        raise ValueError("SD-JWT malformado")
    wanted = set(keep)
    kept: list[str] = []
    for enc in split["disclosures"]:
        d = decode_disclosure(enc)
        if d is None:
            raise ValueError("divulgacao malformada")
        if d["name"] is not None and d["name"] in wanted:
            kept.append(enc)
    return split["issuer_jwt"] + "~" + "".join(f"{d}~" for d in kept)
