"""Verificacao de assinatura de webhook: stdlib PURO (hmac/hashlib), legivel isolado.

Espelha o assinador REAL do backend: HMAC-SHA256 de "<t>.<body>" byte a byte, header
X-IDSAAS-Signature: t=<ts>,v1=<hex>[,v1=<hex>].

Armadilhas que este arquivo NAO repete:
  rotacao emite VARIOS v1 no mesmo header; parse via dict colapsa v1 duplicado e recusa
        entrega legitima na janela de rotacao. Aqui TODOS os v1 sao iterados.
  Byte a byte: verifique o corpo CRU como recebido (FastAPI: await request.body()), nunca
        json.loads seguido de re-serializacao.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from typing import Any, Mapping, Optional, Union

from .types import WebhookEnvelope
from .errors import WebhookSignatureError

SIGNATURE_HEADER = "X-IDSAAS-Signature"

# Janela de tolerancia de relogio publicada pelo backend (REPLAY_WINDOW_SEC).
DEFAULT_TOLERANCE_SEC = 300

# O header e byte CONTROLADO PELO ATACANTE: o verificador retorna False, NUNCA estoura.
# t: ASCII estrito e comprimento limitado. str.isdigit() aceita digito Unicode (²³, ①) que
#    int() recusa (ValueError), e int() estoura acima de 4300 digitos (guarda do CPython);
#    \d do modulo re tambem e Unicode por default, dai a classe [0-9] explicita.
_T_RE = re.compile(r"[0-9]{1,20}")
# v1: hex estrito ANTES de hmac.compare_digest, que estoura TypeError com str nao-ASCII.
_HEX_RE = re.compile(r"[0-9a-fA-F]+")


def _parse_header(header: str) -> Optional[tuple[str, list[str]]]:
    t: Optional[str] = None
    v1s: list[str] = []
    for kv in header.split(","):
        key, sep, value = kv.partition("=")
        if sep == "":
            continue
        key = key.strip()
        value = value.strip()
        if key == "t":
            t = value
        elif key == "v1":
            v1s.append(value)
    if t is None or _T_RE.fullmatch(t) is None or not v1s:
        return None
    return t, v1s


def verify_webhook_signature(
    payload: Union[str, bytes],
    header: str,
    secret: str,
    tolerance_sec: Optional[int] = DEFAULT_TOLERANCE_SEC,
    now: Optional[int] = None,
) -> bool:
    """True sse ALGUM v1 do header casa com o HMAC do corpo (byte a byte) E o timestamp esta
    dentro da janela. tolerance_sec=None DESLIGA a checagem de janela. Comparacao em tempo
    constante (hmac.compare_digest) assinatura a assinatura.
    """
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
    expected = hmac.new(secret.encode("utf-8"), f"{t}.".encode("utf-8") + body, hashlib.sha256).hexdigest()
    return any(
        len(v1) == len(expected) and _HEX_RE.fullmatch(v1) is not None and hmac.compare_digest(v1.lower(), expected)
        for v1 in v1s
    )


# Standard Webhooks v1.0.0 (https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md):
# toda entrega tambem leva webhook-id, webhook-timestamp e webhook-signature ("v1,<base64>", separados por espaco)
# sobre "id.timestamp.corpo", com a MESMA chave do X-IDSAAS-Signature. Para a biblioteca oficial `standardwebhooks`,
# use standard_webhooks_secret(seu_segredo).
STANDARD_WEBHOOK_ID_HEADER = "webhook-id"
STANDARD_WEBHOOK_TIMESTAMP_HEADER = "webhook-timestamp"
STANDARD_WEBHOOK_SIGNATURE_HEADER = "webhook-signature"
_B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")


def standard_webhooks_secret(secret: str) -> str:
    """O segredo do endpoint na forma do Standard Webhooks: whsec_ + base64 dos bytes UTF-8 do segredo."""
    return "whsec_" + base64.b64encode(secret.encode("utf-8")).decode("ascii")


def verify_standard_webhook(
    payload: Union[str, bytes],
    headers: Mapping[str, str],
    secret: str,
    tolerance_sec: Optional[int] = DEFAULT_TOLERANCE_SEC,
    now: Optional[int] = None,
) -> bool:
    """True sse ALGUMA entrada v1 do webhook-signature casa com o HMAC de "id.timestamp.corpo" (byte a byte) E o
    timestamp esta dentro da janela. `headers` com os nomes em minusculas. Nunca estoura com header hostil."""
    msg_id = headers.get(STANDARD_WEBHOOK_ID_HEADER, "") or ""
    ts = headers.get(STANDARD_WEBHOOK_TIMESTAMP_HEADER, "") or ""
    sig_header = headers.get(STANDARD_WEBHOOK_SIGNATURE_HEADER, "") or ""
    if secret == "" or msg_id == "" or "." in msg_id or _T_RE.fullmatch(ts) is None:
        return False
    entries = [e for e in sig_header.split(" ") if e]
    if not entries or len(entries) > 3:
        return False
    if tolerance_sec is not None:
        now_sec = int(time.time()) if now is None else now
        if abs(now_sec - int(ts)) > tolerance_sec:
            return False
    body = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    expected = hmac.new(secret.encode("utf-8"), f"{msg_id}.{ts}.".encode("utf-8") + body, hashlib.sha256).digest()
    for entry in entries:
        version, sep, sig = entry.partition(",")
        if sep == "" or version != "v1" or _B64_RE.fullmatch(sig) is None:
            continue
        try:
            got = base64.b64decode(sig, validate=True)
        except (ValueError, TypeError):
            continue
        if len(got) == len(expected) and hmac.compare_digest(got, expected):
            return True
    return False


def parse_webhook_event(
    payload: Union[str, bytes],
    header: str,
    secret: str,
    tolerance_sec: Optional[int] = DEFAULT_TOLERANCE_SEC,
    now: Optional[int] = None,
) -> WebhookEnvelope:
    """Verifica E parseia o envelope. Assinatura invalida => WebhookSignatureError: NUNCA
    retorna envelope nao verificado."""
    if not verify_webhook_signature(payload, header, secret, tolerance_sec=tolerance_sec, now=now):
        raise WebhookSignatureError(
            f"webhook signature verification failed (header {SIGNATURE_HEADER}); check the webhook signing secret "
            "secret, the clock window and that the RAW body bytes were passed through untouched"
        )
    text = payload if isinstance(payload, str) else bytes(payload).decode("utf-8")
    try:
        return json.loads(text)
    except ValueError as err:
        raise WebhookSignatureError("webhook payload passed signature check but is not valid JSON") from err


def is_pld_alert_event(envelope: Mapping[str, Any]) -> bool:
    """True sse o envelope e o aviso de alerta de PLD/FT (pld.alert.created). Carga minima e SIGILOSA
    (Lei 9.613/1998, art. 11, II): nao de ciencia ao titular; o caso completo fica no painel."""
    return envelope.get("event") == "pld.alert.created"


def is_passkey_event(envelope: Mapping[str, Any]) -> bool:
    """True sse o envelope e da passkey do titular (passkey.bound ou passkey.revoked)."""
    return envelope.get("event") in ("passkey.bound", "passkey.revoked")


def is_pix_payment_event(envelope: Mapping[str, Any]) -> bool:
    """True sse o envelope e do pagamento por biometria (pix_payment.succeeded, .failed, .expired ou .refunded).
    Libere o pedido so pelo pix_payment.succeeded: a volta do navegador de quem paga nunca prova pagamento."""
    event = envelope.get("event")
    return isinstance(event, str) and event.startswith("pix_payment.")


def is_pix_destination_event(envelope: Mapping[str, Any]) -> bool:
    """True sse o envelope e de uma conta de destino do pagamento por biometria: pix_destination.available (a conta passou
    a receber, uma vez por conta) ou pix_destination.revoked. Casa os dois nomes exatos, nunca o prefixo."""
    return envelope.get("event") in ("pix_destination.available", "pix_destination.revoked")


def is_ip_block_event(envelope: Mapping[str, Any]) -> bool:
    """True sse o envelope e do Bloqueio de IP suspeito: network.ip_blocked ou network.ip_unblocked. Casa os dois nomes
    exatos. Leia data["action"]: block e rede recusada ate expires_at; challenge e faixa compartilhada (NAT de
    operadora, iCloud Private Relay), so desafio, e NAO deve ser bloqueada do seu lado."""
    return envelope.get("event") in ("network.ip_blocked", "network.ip_unblocked")


def is_esignature_qualified_event(envelope: Mapping[str, Any]) -> bool:
    """True sse o envelope e um fato do pedido de assinatura qualificada ICP-Brasil: esignature.qualified_signed,
    .qualified_failed, .qualified_expired ou .qualified_skipped. Casa os quatro nomes exatos, nunca o prefixo. O corpo
    nunca traz endereco: baixe o PDF com esignature.download_signed_document(data["esignature_qualified"]["id"])."""
    return envelope.get("event") in (
        "esignature.qualified_signed",
        "esignature.qualified_failed",
        "esignature.qualified_expired",
        "esignature.qualified_skipped",
    )


def is_act_rejected_event(envelope: Mapping[str, Any]) -> bool:
    """True sse o envelope e a recusa do ato pelo titular (act.rejected), sinal NAO autenticado."""
    return envelope.get("event") == "act.rejected"
