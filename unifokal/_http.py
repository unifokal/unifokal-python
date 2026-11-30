"""Nucleo HTTP PURO (espelho do core/http.ts): monta o descritor e interpreta a resposta.
ZERO httpx aqui; a casca (client.py) executa e os testes usam MockTransport."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional
from urllib.parse import urlencode

from .errors import MissingApiKeyError


@dataclass(frozen=True)
class ClientConfig:
    api_key: Optional[str]
    base_url: str
    timeout: float
    max_retries: int


@dataclass(frozen=True)
class RequestDescriptor:
    url: str
    method: str
    headers: dict[str, str] = field(default_factory=dict)
    body: Optional[str] = None
    idempotent: bool = False


def build_request(
    cfg: ClientConfig,
    method: str,
    path: str,
    query: Optional[Mapping[str, Any]] = None,
    body: Any = None,
    idempotency_key: Optional[str] = None,
    idempotent_by_body: bool = False,
    auth_optional: bool = False,
    authorization: Optional[str] = None,
    extra_headers: Optional[Mapping[str, str]] = None,
) -> RequestDescriptor:
    if cfg.api_key is None and not auth_optional:
        raise MissingApiKeyError()

    headers: dict[str, str] = {"Accept": "application/json"}
    # `authorization`: o client_secret_basic do cliente M2M (RFC 6749 2.3.1), que nunca leva a chave secreta junto.
    if authorization is not None:
        headers["Authorization"] = authorization
    elif cfg.api_key is not None:
        headers["Authorization"] = f"Bearer {cfg.api_key}"
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    # cabecalhos de UMA chamada (o `Prefer: wait=N` da RFC 7240).
    for name, value in (extra_headers or {}).items():
        headers[name] = value

    url = cfg.base_url + path
    if query:
        # urlencode (espelho do URLSearchParams do TS): valor com &/=/espaco/UTF-8 vira query
        # ESCAPADA, nunca injeta par novo na URL.
        filtered = {key: value for key, value in query.items() if value is not None}
        if filtered:
            url += "?" + urlencode(filtered)

    encoded: Optional[str] = None
    if body is not None:
        encoded = json.dumps(body, separators=(",", ":"), ensure_ascii=False)
        headers["Content-Type"] = "application/json"

    return RequestDescriptor(
        url=url,
        method=method,
        headers=headers,
        body=encoded,
        # `idempotent_by_body`: a rota e idempotente pelo PROPRIO CORPO, sem header nenhum. E o
        # caso da criacao de sessao desde 2026-09-03 (o `reference_id` obrigatorio e a chave do
        # lado do servidor), entao repetir e seguro por construcao.
        idempotent=method == "GET" or idempotency_key is not None or idempotent_by_body,
    )


@dataclass(frozen=True)
class ParsedResponse:
    ok: bool
    status: int
    data: Any = None
    # Codigo ESTAVEL do envelope {error, message}; fallback http_<status> p/ corpo nao-JSON.
    code: str = ""
    message: str = ""
    # os erros por item de um POST /credit-outcomes recusado (422 credit_outcomes_invalid).
    item_errors: Any = None
    item_errors_total: Any = None


def interpret_response(status: int, text: str) -> ParsedResponse:
    trimmed = text.strip()
    data: Any = None
    if trimmed != "":
        try:
            data = json.loads(trimmed)
        except ValueError:
            data = None
    if 200 <= status < 300:
        return ParsedResponse(ok=True, status=status, data=data)

    if isinstance(data, dict) and isinstance(data.get("error"), str):
        message = data.get("message")
        items = data.get("errors") if isinstance(data.get("errors"), list) else None
        total = data.get("errors_total")
        return ParsedResponse(
            ok=False,
            status=status,
            code=data["error"],
            message=message if isinstance(message, str) else "",
            item_errors=items,
            item_errors_total=(total if isinstance(total, int) else (len(items) if items is not None else None)),
        )
    return ParsedResponse(ok=False, status=status, code=f"http_{status}", message=trimmed[:500])
