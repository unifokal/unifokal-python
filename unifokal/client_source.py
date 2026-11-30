"""Conferencia da CHAMADA que a UNIFOKAL faz ao endpoint da base do cliente: stdlib PURO.

Quando o cliente publica um endpoint para a verificacao consultar a base dele, cada chamada chega
assinada com um segredo PROPRIO (unifokal_src_, diferente do segredo de assinatura do webhook), num cabecalho PROPRIO
(X-IDSAAS-Source-Signature) e com um rotulo de dominio no material assinado:

    HMAC-SHA256(unifokal_src_, "client_source.v1.<t>.<corpo cru>")

Por isso um segredo de webhook nunca valida esta chamada, e uma assinatura de webhook nunca vale
aqui, mesmo com o mesmo segredo. O formato do cabecalho e o do webhook (t=<segundos>,v1=<hex>), com
duas v1 na janela de rotacao. Vetores: sdk/fixtures/client-source-signatures.json, gerados do
assinador real do backend.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from typing import Any, Optional, Union

from .errors import ClientSourceSignatureError
from .webhooks import DEFAULT_TOLERANCE_SEC

CLIENT_SOURCE_SIGNATURE_HEADER = "X-IDSAAS-Source-Signature"
CLIENT_SOURCE_SIGNATURE_DOMAIN = "client_source.v1"
# O dominio PROPRIO do contrato de credito (client_source.credit, versao 1): a assinatura de um nunca vale no outro.
CLIENT_CREDIT_SOURCE_SIGNATURE_DOMAIN = "client_source.credit.v1"
# A resposta do endpoint: {"known": true|false|null, "risk_hint": "none"|"review"} e, desde o contrato 2, a chave
# OPCIONAL "bc_protege" com o que a SUA instituicao leu no BC Protege+ do Banco Central, no seu proprio sistema.
# "blocked" leva a verificacao que sairia aprovada a revisao (motivo bc_protege_block). A UNIFOKAL nunca consulta o BCB.
CLIENT_SOURCE_CONTRACT_VERSIONS = (1, 2)
BC_PROTEGE_VALUES = ("blocked", "clear", "unknown")
# Acima disso o cabecalho e hostil e e recusado inteiro, antes de qualquer HMAC.
_MAX_HEADER_SIGNATURES = 3
_T_RE = re.compile(r"[0-9]{1,20}")
_HEX_RE = re.compile(r"[0-9a-fA-F]+")


def _parse_header(header: str) -> Optional[tuple[str, list[str]]]:
    t: Optional[str] = None
    count_t = 0
    v1s: list[str] = []
    for kv in header.split(","):
        key, sep, value = kv.partition("=")
        if sep == "":
            continue
        key = key.strip()
        value = value.strip()
        if key == "t":
            count_t += 1
            t = value
        elif key == "v1":
            v1s.append(value)
    # t repetido e ambiguo (um parser le o primeiro, outro o ultimo): recusa o cabecalho inteiro.
    if count_t != 1 or t is None or _T_RE.fullmatch(t) is None:
        return None
    if not v1s or len(v1s) > _MAX_HEADER_SIGNATURES:
        return None
    return t, v1s


def verify_client_source_signature(
    payload: Union[str, bytes],
    header: str,
    secret: str,
    tolerance_sec: Optional[int] = DEFAULT_TOLERANCE_SEC,
    now: Optional[int] = None,
) -> bool:
    """True sse ALGUMA v1 do cabecalho casa com o HMAC de dominio do corpo cru E o t esta dentro
    da janela. tolerance_sec=None DESLIGA a janela. Nunca lanca excecao com cabecalho hostil."""
    return _verify_in_domain(CLIENT_SOURCE_SIGNATURE_DOMAIN, payload, header, secret, tolerance_sec, now)


def verify_client_credit_source_signature(
    payload: Union[str, bytes],
    header: str,
    secret: str,
    tolerance_sec: Optional[int] = DEFAULT_TOLERANCE_SEC,
    now: Optional[int] = None,
) -> bool:
    """O verificador do endpoint de CREDITO (dominio client_source.credit.v1); mesma janela e recusas."""
    return _verify_in_domain(CLIENT_CREDIT_SOURCE_SIGNATURE_DOMAIN, payload, header, secret, tolerance_sec, now)


def parse_client_credit_source_request(
    payload: Union[str, bytes],
    header: str,
    secret: str,
    tolerance_sec: Optional[int] = DEFAULT_TOLERANCE_SEC,
    now: Optional[int] = None,
) -> dict[str, Any]:
    """Confere E parseia o pedido de CREDITO. Assinatura invalida => ClientSourceSignatureError."""
    if not verify_client_credit_source_signature(payload, header, secret, tolerance_sec=tolerance_sec, now=now):
        raise ClientSourceSignatureError(
            f"client credit source signature verification failed (header {CLIENT_SOURCE_SIGNATURE_HEADER}, domain "
            f"{CLIENT_CREDIT_SOURCE_SIGNATURE_DOMAIN}); check the unifokal_src_ secret of the CREDIT endpoint, the clock "
            "window and the RAW body bytes"
        )
    text = payload if isinstance(payload, str) else bytes(payload).decode("utf-8")
    try:
        return json.loads(text)
    except ValueError as err:
        raise ClientSourceSignatureError("client credit source request passed signature check but is not valid JSON") from err


def _verify_in_domain(
    domain: str,
    payload: Union[str, bytes],
    header: str,
    secret: str,
    tolerance_sec: Optional[int],
    now: Optional[int],
) -> bool:
    if secret == "":
        return False
    parsed = _parse_header(header)
    if parsed is None:
        return False
    t, v1s = parsed

    if tolerance_sec is not None:
        now_sec = int(time.time()) if now is None else now
        if abs(now_sec - int(t)) > tolerance_sec:
            return False

    body = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    expected = hmac.new(
        secret.encode("utf-8"),
        f"{domain}.{t}.".encode("utf-8") + body,
        hashlib.sha256,
    ).hexdigest()
    return any(
        len(v1) == len(expected) and _HEX_RE.fullmatch(v1) is not None and hmac.compare_digest(v1.lower(), expected)
        for v1 in v1s
    )


def parse_client_source_request(
    payload: Union[str, bytes],
    header: str,
    secret: str,
    tolerance_sec: Optional[int] = DEFAULT_TOLERANCE_SEC,
    now: Optional[int] = None,
) -> dict[str, Any]:
    """Confere E parseia o pedido. Assinatura invalida => ClientSourceSignatureError: nunca
    devolve pedido nao verificado."""
    if not verify_client_source_signature(payload, header, secret, tolerance_sec=tolerance_sec, now=now):
        raise ClientSourceSignatureError(
            f"client source signature verification failed (header {CLIENT_SOURCE_SIGNATURE_HEADER}); check "
            "the unifokal_src_ secret (not the webhook signing secret), the clock window and that the RAW body bytes were "
            "passed through untouched"
        )
    text = payload if isinstance(payload, str) else bytes(payload).decode("utf-8")
    try:
        return json.loads(text)
    except ValueError as err:
        raise ClientSourceSignatureError("client source request passed signature check but is not valid JSON") from err
