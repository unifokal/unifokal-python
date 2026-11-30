"""Plano de retry PURO (espelho do core/retry.ts do SDK TypeScript). A regra e FIXADA pelo contrato:
GET re-tenta rede/429/5xx; POST idempotente re-tenta rede/429/502/503/504;
POST nao idempotente re-tenta SO 429 (rejeitado antes do efeito) e NUNCA erro de rede pos-envio.
409/422 nunca re-tentam. 429 de TETO (codigo em QUOTA_ERROR_CODES) nunca re-tenta, e Retry-After
acima de RETRY_AFTER_CAP_SEC tambem nao: o erro volta ao chamador com o ``retry_after``.
"""
from __future__ import annotations

import random as _random
from typing import Callable, Optional

BACKOFF_BASE_MS = 250
RETRY_AFTER_CAP_SEC = 30
# Jitter somado ao Retry-After: ate 20% dele, uniforme.
RETRY_AFTER_JITTER_RATIO = 0.2

# Codigos de 429 que significam TETO atingido, nao vazao momentanea. Lista fechada do contrato do
# SDK: repetir nao adianta, entao o erro sobe na primeira resposta.
QUOTA_ERROR_CODES: tuple[str, ...] = ("attempt_limit_reached",)


def should_retry(
    method: str,
    idempotent: bool,
    attempt: int,
    max_retries: int,
    status: Optional[int] = None,
    code: Optional[str] = None,
    retry_after_sec: Optional[int] = None,
) -> bool:
    if attempt >= max_retries:
        return False
    if status is None:
        return idempotent
    if retry_after_sec is not None and retry_after_sec > RETRY_AFTER_CAP_SEC:
        return False
    if status == 429:
        return code not in QUOTA_ERROR_CODES
    if method == "GET":
        return 500 <= status <= 599
    if idempotent:
        return status in (502, 503, 504)
    return False


def retry_delay_ms(
    attempt: int,
    retry_after_sec: Optional[int] = None,
    rand: Callable[[], float] = _random.random,
) -> int:
    """Espera antes da proxima tentativa.

    Com Retry-After: o valor mais um jitter uniforme de ate 20% dele, limitado ao teto de 30s.
    Nunca espera MENOS que o Retry-After (RFC 9110, secao 10.2.3), e o jitter faz N clientes que
    receberam o mesmo valor voltarem espalhados. Valor acima do teto so chega aqui por chamada
    direta, e ai o teto vence. Sem Retry-After: backoff exponencial 250ms * 2^attempt com FULL
    jitter."""
    if retry_after_sec is not None and retry_after_sec >= 0:
        base_ms = retry_after_sec * 1000
        jitter_ms = int(rand() * RETRY_AFTER_JITTER_RATIO * base_ms)
        return min(base_ms + jitter_ms, RETRY_AFTER_CAP_SEC * 1000)
    return int(rand() * BACKOFF_BASE_MS * (2**attempt))


def parse_retry_after(value: Optional[str]) -> Optional[int]:
    """Le o header Retry-After em segundos (formato de data HTTP fica de fora de proposito)."""
    if value is None:
        return None
    trimmed = value.strip()
    if not trimmed.isdigit():
        return None
    return int(trimmed)
