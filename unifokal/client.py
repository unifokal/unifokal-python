"""Casca do SDK: a classe Unifokal (espelho 1:1 do client.ts). Fina de proposito: descritor no
nucleo puro (_http), transporte httpx sync injetavel, plano de retry (_retry) e familia de
erros (errors). Superficie da chave secreta: as rotas de API_ROUTES; a verificacao chega pelo SEU webhook
(unifokal.webhooks), nao por GET."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import threading
import time
import uuid
from dataclasses import dataclass
from urllib.parse import quote
from typing import Any, Callable, Iterator, Optional, Sequence, Union, Literal

import httpx

from ._contract import API_ROUTES, DEFAULT_BASE_URL, PIX_DESTINATIONS_PAGE_MAX, QUERY_PARAMS, WEBHOOK_EVENTS_PAGE_MAX
from ._http import ClientConfig, build_request, interpret_response
from ._retry import parse_retry_after, retry_delay_ms, should_retry
from .access_token import JwksCache, verify_access_token_with
from .errors import (
    ConnectionError_,
    EsignatureUploadError,
    SignedDocumentDownloadError,
    SignedDocumentIntegrityError,
    api_error_for,
)
from .types import (
    CreatePixOwnershipCheckRequest,
    PixOwnershipCheck,
    PixOwnershipCheckCreated,
    SimulatePixOwnershipPaymentRequest,
    BankAccountCheck,
    BankAccountCheckCreated,
    CreateBankAccountCheckRequest,
    CreateOpenFinanceConnectionRequest,
    OpenFinanceConnection,
    OpenFinanceConnectionList,
    CreateCreditAnalysisRequest,
    CreditAnalysis,
    CreditScorePerformance,
    CreditPortfolioDecision,
    CreditPortfolioDecisionList,
    ApiKeySelfRevocation,
    CreditAuditPackage,
    CreditDeskCase,
    CreditDeskCaseDetail,
    CreditDeskCaseList,
    Capabilities,
    CreateLinkRequest,
    CreateSessionRequest,
    IngestResponse,
    ReplayResponse,
    ScreeningCheckRequest,
    ScreeningCheckResponse,
    CreatePixPaymentRequest,
    PixPayment,
    PixPaymentCreated,
    CreatePixDestinationRequest,
    PixDestination,
    PixDestinationCreated,
    PixDestinationEntry,
    PixDestinationEntryList,
    PixDestinationList,
    PixDestinationPaymentList,
    PixDestinationWithSummary,
    EsignatureDocument,
    EsignatureRequest,
    EsignatureVerification,
    SignedDocumentLink,
    RecordCreditOutcomesRequest,
    RecordCreditOutcomesResponse,
    AuthRefreshResponse,
    AuthRevokeResponse,
    AuthIntrospectResponse,
    AuthTokenResponse,
    AuthUserDeleted,
    AuthUserDetail,
    AuthUserList,
    AuthUserSessionsRevoked,
    AuthFaceReenrollGrant,
    AuthWaitlistEntry,
    AuthWaitlistList,
    AuthUserUpdateRequest,
    FgaBatchCheckRequest,
    FgaBatchCheckResponse,
    FgaCheckRequest,
    FgaCheckResponse,
    FgaListObjectsRequest,
    FgaListObjectsResponse,
    FgaModelRequest,
    FgaModelResponse,
    FgaTupleList,
    FgaWriteTuplesRequest,
    FgaWriteTuplesResponse,
    M2mTokenResponse,
    VerificationLink,
    VerificationSession,
    WebhookEventList,
    WebhookEventCursorPage,
)

_TRACEPARENT = re.compile(r"00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}")
_TRACE_ID = re.compile(r"[0-9a-f]{32}")


def valid_traceparent(value: Optional[str]) -> bool:
    """W3C Trace Context version 00, ids never all zero."""
    if value is None:
        return False
    m = _TRACEPARENT.fullmatch(value)
    return m is not None and set(m.group(1)) != {"0"} and set(m.group(2)) != {"0"}


DEFAULT_TIMEOUT = 30.0
DEFAULT_MAX_RETRIES = 2
#: O prazo de esignature.verify, acima do orcamento do servidor para a conferencia (35 s do docsig mais a leitura).
ESIGNATURE_VERIFY_TIMEOUT_S = 60.0
#: prazo TOTAL de 4 s da renovacao, dentro da janela de 5 s do servidor.
REFRESH_DEADLINE_S = 4.0
#: O JWKS e publico e pequeno: uma busca que pendura nao segura a verificacao por 30 s.
JWKS_FETCH_TIMEOUT_S = 5.0
#: O token M2M sai do cache 60 s antes do `exp`.
M2M_EXPIRY_MARGIN_S = 60.0


@dataclass(frozen=True)
class _CallPolicy:
    """Politica de uma chamada fora do plano padrao: prazo TOTAL e quais falhas repetem (status None = rede)."""

    deadline_s: float
    max_retries: int
    retryable: Callable[[Optional[int]], bool]


class Unifokal:
    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        max_retries: int = DEFAULT_MAX_RETRIES,
        transport: Optional[httpx.BaseTransport] = None,
        *,
        sleep: Callable[[float], None] = time.sleep,
        rand: Optional[Callable[[], float]] = None,
        now: Callable[[], float] = time.time,
        traceparent: Optional[Callable[[], Optional[str]]] = None,
    ) -> None:
        # called on every request, returns the `traceparent` of the caller's active
        # span (for example `opentelemetry.propagate.inject`) or None. The API LINKS to it, never makes it the parent.
        self._traceparent = traceparent
        key = api_key if api_key is not None else os.environ.get("UNIFOKAL_API_KEY")
        self._cfg = ClientConfig(
            api_key=key if key else None,
            base_url=(base_url or DEFAULT_BASE_URL).rstrip("/"),
            timeout=timeout,
            max_retries=max_retries,
        )
        self._http = httpx.Client(transport=transport, timeout=timeout)
        self._sleep = sleep
        self._rand = rand
        self._now = now
        self._jwks = JwksCache(self._fetch_public_json, now)
        self.sessions = _Sessions(self)
        self.links = _Links(self)
        self.webhook_events = _WebhookEvents(self)
        self.capabilities = _Capabilities(self)
        self.screening = _Screening(self)
        #: O pagamento por biometria (Pix confirmado no aparelho de quem paga).
        self.pix_payments = _PixPayments(self)
        #: A titularidade de conta por Pix de um centavo (o check, a leitura, o cancelamento e o pagamento do sandbox).
        self.pix_ownership_checks = _PixOwnershipChecks(self)
        #: A validacao de conta de destino antes de um pagamento (Pix de um centavo para a conta do beneficiario).
        self.bank_account_checks = _BankAccountChecks(self)
        #: Open Finance: o pedido de conexao do banco ao titular, a lista, a leitura com os indicadores e a revogacao.
        self.open_finance = _OpenFinance(self)
        #: As contas de destino do pagamento por biometria: o cadastro pela API e o extrato de cada conta.
        self.pix_destinations = _PixDestinations(self)
        #: A assinatura qualificada ICP-Brasil: o PDF, o pedido, o PDF assinado e a conferencia.
        self.esignature = _Esignature(self)
        self.credit_outcomes = _CreditOutcomes(self)
        #: a API sincrona de credito e a reanalise.
        self.credit_analyses = _CreditAnalyses(self)
        self.credit_score = _CreditScore(self)
        #: As redecisoes da politica de carteira no monitoramento de credito (leitura).
        self.credit_portfolio_decisions = _CreditPortfolioDecisions(self)
        #: A mesa de credito pela chave: a fila, o caso e a decisao humana dentro da alcada da chave.
        self.credit_desk = _CreditDesk(self)
        #: A chave secreta deste cliente: ela pode revogar a si mesma.
        self.api_keys = _ApiKeys(self)
        #: O login dos seus usuarios: troca do codigo, renovacao, revogacao, M2M e a gestao de usuarios.
        self.auth = _Auth(self)
        #: A autorizacao fina (FGA).
        self.fga = _Fga(self)
        self.audit_logs = _AuditLogs(self)
        #: O token do cliente M2M com cache ate 60 s antes do `exp`.
        self.m2m = _M2m(self)

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> "Unifokal":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    # interno
    def _fetch_public_json(self, url: str) -> Any:
        """GET publico (o JWKS do emissor): sem a chave secreta, que nunca vai para uma URL derivada de configuracao,
        e sem repeticao (o cache e a regra de nova busca por minuto ja seguram a carga)."""
        response = self._http.request(
            "GET", url, headers={"Accept": "application/json"}, timeout=min(self._cfg.timeout, JWKS_FETCH_TIMEOUT_S)
        )
        if response.status_code < 200 or response.status_code > 299:
            raise ConnectionError_(f"GET {url} answered {response.status_code}")
        return json.loads(response.text)

    def _storage_call(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        """Uma chamada FORA da API (o armazenamento: o upload pela politica de POST e o download do endereco temporario).
        NUNCA leva a chave secreta: o endereco e de outro host e ja carrega a propria autorizacao; redirect nunca e
        seguido. Repete erro de rede e 5xx (as duas operacoes sao seguras de repetir: o upload grava a MESMA chave, o
        download e leitura) com o mesmo backoff da API, e devolve a resposta final ao chamador."""
        attempt = 0
        while True:
            response: Optional[httpx.Response] = None
            cause: Optional[Exception] = None
            try:
                response = self._http.request(method, url, timeout=self._cfg.timeout, follow_redirects=False, **kwargs)
            except httpx.HTTPError as err:
                cause = err
            status = response.status_code if response is not None else None
            if (status is None or 500 <= status <= 599) and attempt < self._cfg.max_retries:
                retry_after = parse_retry_after(response.headers.get("Retry-After")) if response is not None else None
                delay_ms = (
                    retry_delay_ms(attempt, retry_after)
                    if self._rand is None
                    else retry_delay_ms(attempt, retry_after, self._rand)
                )
                self._sleep(delay_ms / 1000.0)
                attempt += 1
                continue
            if response is not None:
                return response
            raise ConnectionError_(
                f"{method} to the storage failed without an HTTP response (network error or {self._cfg.timeout}s timeout)"
            ) from cause

    def _request(
        self,
        method: str,
        path: str,
        query: Optional[dict[str, Any]] = None,
        body: Any = None,
        idempotency_key: Optional[str] = None,
        idempotent_by_body: bool = False,
        auth_optional: bool = False,
        authorization: Optional[str] = None,
        policy: Optional[_CallPolicy] = None,
        extra_headers: Optional[dict[str, str]] = None,
        timeout_s: Optional[float] = None,
    ) -> Any:
        descriptor = build_request(
            self._cfg,
            method,
            path,
            query=query,
            body=body,
            idempotency_key=idempotency_key,
            idempotent_by_body=idempotent_by_body,
            auth_optional=auth_optional,
            authorization=authorization,
            extra_headers=extra_headers,
        )
        # uma espera sincrona (`Prefer: wait`) pode passar do prazo do cliente, nunca ficar abaixo dele.
        base_timeout = max(self._cfg.timeout, timeout_s or 0.0)
        deadline_at = 0.0 if policy is None else self._now() + policy.deadline_s
        attempt = 0
        while True:
            timeout = base_timeout if policy is None else max(0.001, deadline_at - self._now())
            status: Optional[int] = None
            retry_after: Optional[int] = None
            failure: Optional[tuple[str, str, Any, Any]] = None
            request_id: Optional[str] = None
            trace_id: Optional[str] = None
            cause: Optional[Exception] = None
            caller_trace = self._traceparent() if self._traceparent is not None else None
            headers = (
                {**descriptor.headers, "traceparent": caller_trace}
                if valid_traceparent(caller_trace)
                else descriptor.headers
            )

            try:
                response = self._http.request(
                    descriptor.method,
                    descriptor.url,
                    headers=headers,
                    content=descriptor.body,
                    timeout=timeout,
                )
                parsed = interpret_response(response.status_code, response.text)
                if parsed.ok:
                    return parsed.data
                status = parsed.status
                retry_after = parse_retry_after(response.headers.get("Retry-After"))
                request_id = response.headers.get("x-request-id")
                trace_id = response.headers.get("x-trace-id")
                failure =(parsed.code, parsed.message, parsed.item_errors, parsed.item_errors_total)
            except httpx.HTTPError as err:
                cause = err

            if policy is not None:
                if attempt < policy.max_retries and policy.retryable(status) and deadline_at - self._now() > 0:
                    # A politica propria repete na hora: o prazo total e curto e a janela do servidor e de 5 s.
                    attempt += 1
                    continue
            elif should_retry(
                descriptor.method,
                descriptor.idempotent,
                attempt,
                self._cfg.max_retries,
                status,
                code=failure[0] if failure is not None else None,
                retry_after_sec=retry_after,
            ):
                delay_ms = (
                    retry_delay_ms(attempt, retry_after)
                    if self._rand is None
                    else retry_delay_ms(attempt, retry_after, self._rand)
                )
                self._sleep(delay_ms / 1000.0)
                attempt += 1
                continue
            if failure is not None and status is not None:
                api_error = api_error_for(status, failure[0], failure[1], retry_after, request_id, failure[2], failure[3])
                if trace_id is not None and _TRACE_ID.fullmatch(trace_id):
                    api_error.trace_id = trace_id
                raise api_error
            raise ConnectionError_(
                f"request to {descriptor.method} {path} failed without an HTTP response "
                f"(network error or {policy.deadline_s if policy is not None else self._cfg.timeout}s timeout)"
            ) from cause


class _Sessions:
    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def create(
        self,
        params: CreateSessionRequest,
    ) -> Union[VerificationSession, IngestResponse]:
        """POST /verification-sessions. A resposta NUNCA traz decisao (chega no webhook).

        NAO existe chave de idempotencia a passar: o `reference_id` do corpo (obrigatorio) E a
        chave, do lado do servidor. Por isso a chamada e marcada como idempotente: repetir e
        seguro por construcao, e nunca cria uma segunda sessao.

        A CAIXA NAO SEPARA TITULAR: `User_42`, `user_42` e `USER_42` sao a MESMA pessoa para o
        historico transacional e para a lista de bloqueio.

        MAS A CHAVE DE IDEMPOTENCIA E COMPARADA BYTE A BYTE: `User_42` e `user_42` criam DUAS
        sessoes, com dois debitos. Mande sempre a MESMA grafia nesta rota."""
        method, path, _security, _idem = API_ROUTES["create_session"]
        return self._client._request(
            method,
            path,
            body=params,
            idempotent_by_body=True,
        )


class _Links:
    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def create(self, params: CreateLinkRequest) -> VerificationLink:
        """POST /verification-links. Sem Idempotency-Key no contrato: retry so em 429."""
        method, path, _security, _idem = API_ROUTES["create_link"]
        return self._client._request(method, path, body=params)


class _Screening:
    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def check(
        self,
        params: ScreeningCheckRequest,
        idempotency_key: Optional[str] = None,
    ) -> ScreeningCheckResponse:
        """POST /screening-checks: a triagem avulsa de PEP e sancoes de UM documento (CPF com o nome, ou
        CNPJ com a razao social), sem sessao de verificacao, com a chave secreta do ambiente.
        A resposta volta UMA vez e nao e gravada. A `Idempotency-Key` e
        obrigatoria na API: sem `idempotency_key`, o SDK gera uma por chamada, entao o retry automatico devolve o
        mesmo `query.id` (`replayed: True`) sem cobrar de novo. Para repetir a MESMA triagem depois de uma queda do
        seu processo, passe a sua chave."""
        method, path, _security, _idem = API_ROUTES["screening_check"]
        return self._client._request(
            method,
            path,
            body=params,
            idempotency_key=idempotency_key if idempotency_key is not None else str(uuid.uuid4()),
        )


class _PixPayments:
    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def create(self, params: CreatePixPaymentRequest) -> PixPaymentCreated:
        """POST /pix-payments: cria o pagamento por biometria e devolve o objeto `pix_payment` com o `payer_url`,
        o link que voce entrega a quem paga, com a chave secreta do ambiente.

        Sem chave de idempotencia a passar: o `reference_id` do corpo E a chave, sem prazo, entao repetir e seguro
        (o mesmo corpo devolve o estado atual e o mesmo link) e o retry automatico pode agir. A `webhook_url` e
        obrigatoria em toda criacao: o desfecho chega pelos webhooks `pix_payment.*` nela, nunca no webhook do flow;
        a volta do navegador de quem paga nunca prova pagamento. Se o `destination` desta chamada cadastrou a conta,
        ou a conta ainda nao tinha endereco, os eventos `pix_destination.available` e `pix_destination.revoked` dela
        tambem chegam aqui: separe com `is_pix_destination_event`."""
        method, path, _security, _idem = API_ROUTES["create_pix_payment"]
        return self._client._request(method, path, body=params, idempotent_by_body=True)


def _pix_ownership_path(template: str, check_id: str) -> str:
    """O caminho de um check de titularidade: o id vai codificado, e o vazio, "." e ".." sao recusados antes da rede."""
    if not isinstance(check_id, str) or check_id in ("", ".", ".."):
        raise TypeError("pix ownership check id must be the pxo_ id of the check")
    return template.replace("{id}", quote(check_id, safe=""))


class _PixOwnershipChecks:
    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def create(self, params: CreatePixOwnershipCheckRequest) -> PixOwnershipCheckCreated:
        """POST /pix-ownership-checks: cria o check e devolve o objeto `pix_ownership_check` com o `br_code` e o
        `payer_url`. O `reference_id` do corpo E a chave, sem prazo: repetir o mesmo corpo devolve o estado atual, entao
        o retry automatico pode agir. O desfecho chega pelos webhooks `pix_ownership.*`; `needs_review` True quer dizer
        que uma pessoa precisa confirmar, mesmo com `matched`."""
        method, path, _security, _idem = API_ROUTES["create_pix_ownership_check"]
        return self._client._request(method, path, body=params, idempotent_by_body=True)

    def get(self, check_id: str) -> PixOwnershipCheck:
        """GET /pix-ownership-checks/{id}: o objeto atual (o `payer_url` so enquanto aguarda o pagamento)."""
        method, template, _security, _idem = API_ROUTES["get_pix_ownership_check"]
        return self._client._request(method, _pix_ownership_path(template, check_id))

    def cancel(self, check_id: str) -> PixOwnershipCheck:
        """POST /pix-ownership-checks/{id}/cancel: so enquanto aguarda o Pix (409 `pix_ownership_not_cancelable` fora
        disso); repetir devolve 200. Um Pix que chegue depois e devolvido."""
        method, template, _security, _idem = API_ROUTES["cancel_pix_ownership_check"]
        return self._client._request(method, _pix_ownership_path(template, check_id), body={}, idempotent_by_body=True)

    def simulate_payment(self, check_id: str, params: SimulatePixOwnershipPaymentRequest) -> PixOwnershipCheck:
        """POST /sandbox/pix-ownership-checks/{id}/simulate-payment: paga o check no sandbox com o documento dado (403
        `sandbox_only` com a chave de producao)."""
        method, template, _security, _idem = API_ROUTES["simulate_pix_ownership_payment"]
        return self._client._request(method, _pix_ownership_path(template, check_id), body=params)


class _BankAccountChecks:
    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def create(self, params: CreateBankAccountCheckRequest) -> BankAccountCheckCreated:
        """POST /bank-account-checks: antes de um pagamento seu ao mesmo beneficiario, envia um Pix de um centavo para a
        conta (ou a chave Pix) e devolve o objeto `bank_account_check`. O `reference_id` do corpo E a chave: repetir o
        mesmo corpo devolve o estado atual. O fim chega pelos webhooks `bank_account_check.*`."""
        method, path, _security, _idem = API_ROUTES["create_bank_account_check"]
        return self._client._request(method, path, body=params, idempotent_by_body=True)

    def get(self, check_id: str) -> BankAccountCheck:
        """GET /bank-account-checks/{id}: o objeto atual."""
        if not isinstance(check_id, str) or check_id in ("", ".", ".."):
            raise TypeError("bank account check id must be the bac_ id of the check")
        method, template, _security, _idem = API_ROUTES["get_bank_account_check"]
        return self._client._request(method, template.replace("{id}", quote(check_id, safe="")))


def _open_finance_path(template: str, connection_id: str) -> str:
    if not isinstance(connection_id, str) or connection_id in ("", ".", ".."):
        raise TypeError("open finance connection id must be the ofc_ id of the connection")
    return template.replace("{id}", quote(connection_id, safe=""))


class _OpenFinance:
    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def create_connection(self, params: CreateOpenFinanceConnectionRequest) -> OpenFinanceConnection:
        """POST /open-finance/connections: cria a conexao esperando o titular e devolve `connect_url` (a pagina onde ele
        escolhe o banco e autoriza no proprio banco, 24 horas). Com `verification_id` a verificacao tem de estar
        aprovada. O resultado chega pelos fatos `open_finance.*` e por `get_connection`."""
        method, path, _security, _idem = API_ROUTES["create_open_finance_connection"]
        return self._client._request(method, path, body=params)

    def list_connections(
        self,
        limit: Optional[int] = None,
        starting_after: Optional[str] = None,
        status: Optional[str] = None,
        verification_id: Optional[str] = None,
    ) -> OpenFinanceConnectionList:
        """GET /open-finance/connections: uma pagina, da mais nova para a mais antiga."""
        method, path, _security, _idem = API_ROUTES["list_open_finance_connections"]
        query = {k: v for k, v in (("limit", limit), ("starting_after", starting_after), ("status", status), ("verification_id", verification_id)) if v is not None}
        return self._client._request(method, path, query=query)

    def get_connection(self, connection_id: str) -> OpenFinanceConnection:
        """GET /open-finance/connections/{id}: o estado, a titularidade e os indicadores calculados."""
        method, template, _security, _idem = API_ROUTES["get_open_finance_connection"]
        return self._client._request(method, _open_finance_path(template, connection_id))

    def revoke_connection(self, connection_id: str) -> OpenFinanceConnection:
        """DELETE /open-finance/connections/{id}: cancela antes do titular conectar, ou encerra o monitoramento."""
        method, template, _security, _idem = API_ROUTES["revoke_open_finance_connection"]
        return self._client._request(method, _open_finance_path(template, connection_id))


def _destination_path(template: str, destination_id: str) -> str:
    """O caminho de uma conta de destino. O id vai codificado (nunca vira segmento de caminho), e o vazio, "." e ".."
    sao recusados antes da rede: a URL normalizada sairia da rota da conta."""
    if not isinstance(destination_id, str) or destination_id in ("", ".", ".."):
        raise TypeError("pix destination id must be the pxr_ id of the account")
    return template.replace("{id}", quote(destination_id, safe=""))


def _query_from_table(route: str, values: dict[str, Any]) -> dict[str, Any]:
    """A query de uma leitura paginada, montada de QUERY_PARAMS (a mesma tabela que o gate prende ao golden e a
    assinatura do metodo): filtro novo no golden entra no envio sem lista a mao para esquecer. Parametro da tabela que
    falta na assinatura e KeyError, nunca um filtro perdido em silencio."""
    return {k: values[k] for k in QUERY_PARAMS[route]}


def _iterate_pages(
    fetch_page: Callable[[int, Optional[str]], dict[str, Any]],
    limit: Optional[int],
    cursor: Optional[str],
) -> Iterator[Any]:
    """Percorre as paginas de uma leitura por cursor: pede a proxima com o next_cursor da anterior e os MESMOS filtros,
    ate has_more False. Sem limit, pede paginas de 100 (o teto publicado), o menor numero de chamadas. Uma resposta com
    has_more True e sem cursor (ou com o mesmo cursor) encerra: nunca repete a mesma pagina para sempre."""
    page_limit = PIX_DESTINATIONS_PAGE_MAX if limit is None else limit
    while True:
        page = fetch_page(page_limit, cursor)
        yield from page["data"]
        next_cursor = page.get("next_cursor")
        if not page.get("has_more") or next_cursor is None or next_cursor == cursor:
            return
        cursor = next_cursor


class _PixDestinations:
    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def create(self, params: CreatePixDestinationRequest) -> PixDestinationCreated:
        """POST /pix-destinations: poe a conta de destino na lista da organizacao sem criar pagamento (para quem usa so a
        sessao e o widget, ou quer a conta pronta antes do primeiro pagamento), com a chave secreta do
        ambiente.

        Idempotente pela identidade da conta: a mesma conta ativa responde 200 com ela, entao repetir e seguro e o retry
        automatico pode agir. O `webhook_secret` so volta no 201 que criou o endereco; se essa resposta se perdeu, troque
        o segredo do endereco no painel (Webhooks). Em producao, conta nova de outro titular recebe 24 h depois; com a
        organizacao aceitando so contas da lista, ela nasce com `release_required` True e espera a liberacao de um
        administrador. No sandbox toda conta valida recebe na hora. Os
        eventos `pix_destination.available` e `pix_destination.revoked` chegam na `webhook_url`."""
        method, path, _security, _idem = API_ROUTES["create_pix_destination"]
        return self._client._request(method, path, body=params, idempotent_by_body=True)

    def list(
        self,
        status: Optional[str] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> PixDestinationList:
        """GET /pix-destinations: as contas da lista, da mais nova para a mais antiga, sem o resumo, com a mesma chave
        secreta do ambiente que cria os pagamentos. Pagine passando `next_cursor` em
        `cursor`. `limit` de 1 a 100 (padrao 25)."""
        method, path, _security, _idem = API_ROUTES["list_pix_destinations"]
        return self._client._request(method, path, query=_query_from_table("list_pix_destinations", locals()))

    def iterate(
        self,
        status: Optional[str] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> Iterator[PixDestination]:
        """Todas as contas, pagina a pagina, com os mesmos filtros de `list`."""
        return _iterate_pages(lambda page_limit, c: self.list(status=status, limit=page_limit, cursor=c), limit, cursor)

    def get(self, destination_id: str) -> PixDestinationWithSummary:
        """GET /pix-destinations/{id}: a conta com o `summary` (recebidos, devolvidos, o total corrido, que NAO e o saldo
        do banco, e os pagamentos abertos). Conta de outra organizacao ou do outro ambiente e 404
        `pix_destination_not_found`."""
        method, path, _security, _idem = API_ROUTES["get_pix_destination"]
        return self._client._request(method, _destination_path(path, destination_id))

    def list_payments(
        self,
        destination_id: str,
        status: Optional[str] = None,
        created_from: Optional[str] = None,
        created_to: Optional[str] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> PixDestinationPaymentList:
        """GET /pix-destinations/{id}/payments: todo pagamento cujo destino e a conta, do mais novo para o mais antigo, no
        objeto `pix_payment` (com `payer_url` None). `created_from` e `created_to` aceitam data (AAAA-MM-DD) ou instante
        ISO 8601. `created_from` e inclusivo. `created_to` e exclusivo quando e um instante ISO 8601; uma data sozinha
        (AAAA-MM-DD) em `created_to` vale ate o fim daquele dia em UTC (o dia entra). Sem fuso, vale UTC; data que nao
        existe no calendario e 400 `validation_error`. `paid_at` e quando a instituicao iniciadora registrou a tentativa concluida
        (pode ser alguns minutos depois do Pix)."""
        method, path, _security, _idem = API_ROUTES["list_pix_destination_payments"]
        query = _query_from_table("list_pix_destination_payments", locals())
        return self._client._request(method, _destination_path(path, destination_id), query=query)

    def iterate_payments(
        self,
        destination_id: str,
        status: Optional[str] = None,
        created_from: Optional[str] = None,
        created_to: Optional[str] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> Iterator[PixPayment]:
        """Todos os pagamentos da conta, pagina a pagina, com os mesmos filtros de `list_payments`."""
        _destination_path(API_ROUTES["list_pix_destination_payments"][1], destination_id)
        return _iterate_pages(
            lambda page_limit, c: self.list_payments(
                destination_id, status=status, created_from=created_from, created_to=created_to, limit=page_limit, cursor=c
            ),
            limit,
            cursor,
        )

    def list_entries(
        self,
        destination_id: str,
        type: Optional[str] = None,
        created_from: Optional[str] = None,
        created_to: Optional[str] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> PixDestinationEntryList:
        """GET /pix-destinations/{id}/entries: os lancamentos da conta (um credito por Pix que caiu, uma devolucao quando a
        instituicao iniciadora a informa), pela `sequence` decrescente, com o total corrido. Concilie com o banco pelo
        `end_to_end_id`. A faixa de `created_from` e `created_to` e sobre `created_at`; a ordem segue a sequencia. As duas
        aceitam data (AAAA-MM-DD) ou instante ISO 8601. `created_from` e inclusivo. `created_to` e exclusivo quando e um
        instante ISO 8601; uma data sozinha (AAAA-MM-DD) em `created_to` vale ate o fim daquele dia em UTC (o dia
        entra). Sem fuso, vale UTC; data que nao existe no calendario e 400 `validation_error`."""
        method, path, _security, _idem = API_ROUTES["list_pix_destination_entries"]
        query = _query_from_table("list_pix_destination_entries", locals())
        return self._client._request(method, _destination_path(path, destination_id), query=query)

    def iterate_entries(
        self,
        destination_id: str,
        type: Optional[str] = None,
        created_from: Optional[str] = None,
        created_to: Optional[str] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> Iterator[PixDestinationEntry]:
        """Todos os lancamentos da conta, pagina a pagina, com os mesmos filtros de `list_entries`."""
        _destination_path(API_ROUTES["list_pix_destination_entries"][1], destination_id)
        return _iterate_pages(
            lambda page_limit, c: self.list_entries(
                destination_id, type=type, created_from=created_from, created_to=created_to, limit=page_limit, cursor=c
            ),
            limit,
            cursor,
        )


def _esignature_request_path(template: str, request_id: str) -> str:
    """O caminho de um pedido de assinatura qualificada; mesma recusa de id vazio, "." e ".." das contas de destino."""
    if not isinstance(request_id, str) or request_id in ("", ".", ".."):
        raise TypeError("esignature request id must be the esq_ id of the request")
    return template.replace("{id}", quote(request_id, safe=""))


#: Os cinco primeiros bytes de todo PDF (ISO 32000-1 7.5.2, o cabecalho %PDF-).
_PDF_HEADER = b"%PDF-"
_STORAGE_CODE = re.compile(r"<Code>([A-Za-z0-9]{1,64})</Code>")


def _storage_code(response: httpx.Response) -> str:
    """O <Code> do XML de erro do armazenamento (S3: Error/Code) como storage_<Code>, ou http_<status>."""
    match = _STORAGE_CODE.search(response.text)
    return f"storage_{match.group(1)}" if match else f"http_{response.status_code}"


def _upload_error(response: httpx.Response) -> EsignatureUploadError:
    return EsignatureUploadError(_storage_code(response), f"the storage refused the upload ({response.status_code})", response.status_code)


def _download_error(response: httpx.Response) -> SignedDocumentDownloadError:
    return SignedDocumentDownloadError(
        _storage_code(response), f"the storage refused the download ({response.status_code})", response.status_code
    )


class _Esignature:
    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def create_document(self, idempotency_key: Optional[str] = None) -> EsignatureDocument:
        """POST /esignature/documents: o primeiro passo do nivel qualificado. Devolve o id (esd_) e a politica de upload do
        PDF (ate upload.max_bytes, so PDF), com a chave secreta do ambiente. A `Idempotency-Key` e obrigatoria e
        identifica o documento: sem `idempotency_key`, o SDK gera uma por chamada, entao o retry automatico devolve o
        MESMO documento (com uma politica de upload nova) e nunca cria um segundo. Para repetir a MESMA chamada depois de
        uma queda do seu processo, passe a sua chave. Depois que o PDF dessa chave foi recebido, a mesma chave e 409
        idempotency_conflict."""
        method, path, _security, _idem = API_ROUTES["create_esignature_document"]
        return self._client._request(
            method,
            path,
            idempotency_key=idempotency_key if idempotency_key is not None else str(uuid.uuid4()),
        )

    def upload_document(self, document: EsignatureDocument, pdf: bytes) -> dict[str, str]:
        """Sobe o PDF pela politica do documento, direto ao armazenamento (os bytes nunca passam pela API, e a chave
        secreta nunca vai junto), e devolve {"document_id", "document_sha256"} para o bloco esignature da sessao ou do
        link. Recusa ANTES da rede o arquivo vazio, o que nao comeca com %PDF- e o acima de upload.max_bytes. Recusa do
        armazenamento vira EsignatureUploadError com o codigo dele."""
        if not isinstance(pdf, (bytes, bytearray, memoryview)) or len(pdf) == 0:
            raise EsignatureUploadError("document_empty", "the PDF has no bytes")
        data = bytes(pdf)
        if not data.startswith(_PDF_HEADER):
            raise EsignatureUploadError("document_not_pdf", "the file does not start with %PDF-")
        upload = document["upload"]
        if len(data) > upload["max_bytes"]:
            raise EsignatureUploadError(
                "document_too_large", f"the PDF has {len(data)} bytes, above the ceiling of {upload['max_bytes']}"
            )
        # O arquivo vai POR ULTIMO: o armazenamento ignora todo campo depois de file (S3 POST Object), e a politica exige
        # o Content-Type exato. O httpx manda os `data` na ordem do dict e os `files` depois.
        response = self._client._storage_call(
            "POST",
            upload["url"],
            data=dict(upload["fields"]),
            files={"file": (f"{document['id']}.pdf", data, "application/pdf")},
        )
        if not 200 <= response.status_code <= 299:
            raise _upload_error(response)
        return {"document_id": document["id"], "document_sha256": hashlib.sha256(data).hexdigest()}

    def get_request(self, request_id: str) -> EsignatureRequest:
        """GET /esignature/requests/{id}: o estado do pedido (o mesmo objeto do webhook, sem o aceite). Nunca traz
        endereco do PDF. Pedido de outra organizacao ou ambiente e 404
        esignature_request_not_found."""
        method, path, _security, _idem = API_ROUTES["get_esignature_request"]
        return self._client._request(method, _esignature_request_path(path, request_id))

    def get_signed_document(self, request_id: str) -> SignedDocumentLink:
        """GET /esignature/requests/{id}/signed-document: a UNICA origem do endereco do PDF assinado, novo a cada chamada
        e com validade de minutos (nao guarde). So para pedido signed (409 esignature_request_not_signed). Prefira
        download_signed_document, que baixa e confere o SHA-256."""
        method, path, _security, _idem = API_ROUTES["get_signed_document"]
        return self._client._request(method, _esignature_request_path(path, request_id))

    def download_signed_document(self, request_id: str) -> dict[str, Any]:
        """Baixa o PDF assinado do pedido e confere os bytes contra o sha256 que a API anunciou (o mesmo
        signed_document_sha256 do webhook). Devolve {"pdf": bytes, "sha256": str}. Bytes diferentes viram
        SignedDocumentIntegrityError, nunca um arquivo. Recusa do armazenamento vira SignedDocumentDownloadError
        (storage_AccessDenied: o endereco temporario venceu entre a leitura e o download, chame de novo;
        storage_NoSuchKey: o PDF ja saiu pela retencao), e a rede que nao responde, depois das repeticoes,
        ConnectionError_."""
        link = self.get_signed_document(request_id)
        response = self._client._storage_call("GET", link["url"])
        if not 200 <= response.status_code <= 299:
            raise _download_error(response)
        pdf = response.content
        actual = hashlib.sha256(pdf).hexdigest()
        if actual != link["sha256"]:
            raise SignedDocumentIntegrityError(link["sha256"], actual)
        return {"pdf": pdf, "sha256": actual}

    def cancel_request(self, request_id: str) -> EsignatureRequest:
        """POST /esignature/requests/{id}/cancel: so em created ou awaiting_signer (409 esignature_request_not_cancelable
        depois). Nada e cobrado e nenhum webhook de falha sai."""
        method, path, _security, _idem = API_ROUTES["cancel_esignature_request"]
        return self._client._request(method, _esignature_request_path(path, request_id))

    def verify(
        self,
        esignature_request_id: Optional[str] = None,
        document_id: Optional[str] = None,
    ) -> EsignatureVerification:
        """POST /esignature/verifications: confere as assinaturas ICP-Brasil de UM alvo, o pedido assinado (esq_) ou um PDF
        enviado (esd_): cadeia, revogacao, carimbo do tempo, politica, e se o PDF tem scripts (scripts_present). A
        conferencia independente e a do ITI (independent_check_url). A conferencia nao
        muda nada, entao repetir e seguro: o 503 esignature_verification_unavailable e repetido respeitando o Retry-After
        e, esgotado, sobe como ServiceUnavailableError."""
        if (esignature_request_id is None) == (document_id is None):
            raise TypeError("pass exactly one of esignature_request_id and document_id")
        body = {"esignature_request_id": esignature_request_id} if esignature_request_id is not None else {"document_id": document_id}
        method, path, _security, _idem = API_ROUTES["verify_esignature"]
        # O orcamento do servidor para a mesma conferencia passa de 30 s (35 s do docsig depois da leitura do PDF): o
        # prazo do cliente fica acima dele, para a conferencia lenta e saudavel chegar ao fim em vez de ser abortada e
        # reenviada (cada reenvio seria outra conferencia do mesmo PDF no servidor).
        return self._client._request(
            method, path, body=body, idempotent_by_body=True, timeout_s=ESIGNATURE_VERIFY_TIMEOUT_S
        )


class _CreditOutcomes:
    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def record(self, params: RecordCreditOutcomesRequest) -> RecordCreditOutcomesResponse:
        """POST /credit-outcomes: informa o desfecho de pagamento por mes das analises feitas com o programa de
        desfecho ligado no flow (ate 1000 itens), com a chave secreta do ambiente.
        Tudo ou nada: um item com erro recusa o envio (422 `credit_outcomes_invalid`).
        Idempotente pelo par analysis_id e period, entao repetir e seguro e o retry automatico pode agir."""
        method, path, _security, _idem = API_ROUTES["record_credit_outcomes"]
        return self._client._request(method, path, body=params, idempotent_by_body=True)


#: a maior espera sincrona que a API honra (RFC 7240 `Prefer: wait=N`, N limitado pelo servidor a 25 s).
CREDIT_ANALYSIS_MAX_WAIT_SECONDS = 25


class _CreditAnalyses:
    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def create(
        self,
        params: CreateCreditAnalysisRequest,
        idempotency_key: Optional[str] = None,
        wait_seconds: Optional[int] = None,
    ) -> CreditAnalysis:
        """POST /credit-analyses: uma analise NOVA de um titular ja verificado, com outro pedido e sem nova captura.
        Usa a chave secreta do ambiente. Com `wait_seconds`
        (ate 25) a resposta espera a decisao (`Prefer: wait`): pronta no prazo, volta com `status` decided; senao volta
        `running` e a decisao chega pelo webhook (ou por `get`). A `Idempotency-Key` e obrigatoria: sem
        `idempotency_key`, o SDK gera uma por chamada, entao o retry automatico nunca abre uma segunda analise nem uma
        segunda cobranca. Para repetir a MESMA chamada depois de uma queda do seu processo, passe a sua chave."""
        method, path, _security, _idem = API_ROUTES["create_credit_analysis"]
        wait = None if wait_seconds is None else max(0, min(CREDIT_ANALYSIS_MAX_WAIT_SECONDS, int(wait_seconds)))
        return self._client._request(
            method,
            path,
            body=params,
            idempotency_key=idempotency_key if idempotency_key is not None else str(uuid.uuid4()),
            extra_headers={"Prefer": f"wait={wait}"} if wait else None,
            timeout_s=float(wait + 10) if wait else None,
        )

    def get(self, analysis_id: str) -> CreditAnalysis:
        """GET /credit-analyses/{id}: o estado e, decidida, a decisao."""
        method, path, _security, _idem = API_ROUTES["get_credit_analysis"]
        return self._client._request(method, path.replace("{id}", quote(analysis_id, safe="")))

    def audit(
        self,
        analysis_id: str,
        deliveries_after: Optional[str] = None,
        trail_after: Optional[str] = None,
    ) -> CreditAuditPackage:
        """GET /credit-analyses/{id}/audit: o pacote de auditoria da analise (a politica pelo documento, o roteador, a
        sombra, o braco, o vetor, a reproducao, os casos da mesa, os desfechos, a carteira, as entregas de webhook e a
        trilha). Cada leitura fica na trilha juridica com o SHA-256 do pacote. A trilha vem em paginas de 500 e as entregas
        em paginas de 100: passe o `next_cursor` de cada uma em `trail_after` e `deliveries_after`. Analise ainda sem
        decisao: 409 `credit_analysis_not_decided`."""
        method, path, _security, _idem = API_ROUTES["get_credit_analysis_audit"]
        params = {"deliveries_after": deliveries_after, "trail_after": trail_after}
        return self._client._request(
            method,
            path.replace("{id}", quote(analysis_id, safe="")),
            query={k: v for k, v in params.items() if v is not None},
        )


class _CreditScore:
    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def performance(
        self,
        subject_type: Optional[str] = None,
        kind: Optional[str] = None,
        horizon_months: Optional[int] = None,
        flow_id: Optional[str] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> CreditScorePerformance:
        """GET /credit-score/performance: a medida do Score UNIFOKAL na sua carteira, do dia medido mais recente
        (AUC com intervalo, Gini, KS, mau por faixa, a comparacao pareada com cada biro e com o seu modelo) e, por tipo de
        titular, o ultimo PSI do score em `drift`. Pagine passando `next_cursor` em `cursor`, com os mesmos filtros."""
        method, path, _security, _idem = API_ROUTES["get_credit_score_performance"]
        params = {
            "subject_type": subject_type,
            "kind": kind,
            "horizon_months": horizon_months,
            "flow_id": flow_id,
            "limit": limit,
            "cursor": cursor,
        }
        return self._client._request(method, path, query={k: v for k, v in params.items() if v is not None})


class _CreditDesk:
    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def list_cases(
        self,
        scope: Optional[str] = None,
        limit: Optional[int] = None,
        kind: Optional[list[str]] = None,
        max_priority: Optional[int] = None,
        overdue: Optional[bool] = None,
    ) -> CreditDeskCaseList:
        """GET /credit-desk/cases: a fila da mesa do ambiente da chave (`scope` open, o padrao) ou os casos fechados
        (`scope` closed), filtrada por ate quatro tipos, pela prioridade e pelo vencido."""
        method, path, _security, _idem = API_ROUTES["list_credit_desk_cases"]
        params: dict[str, Any] = {
            "scope": scope,
            "limit": limit,
            "kind": ",".join(kind) if kind else None,
            "max_priority": max_priority,
            "overdue": None if overdue is None else ("true" if overdue else "false"),
        }
        return self._client._request(method, path, query={k: v for k, v in params.items() if v is not None})

    def get_case(self, case_id: str) -> CreditDeskCaseDetail:
        """GET /credit-desk/cases/{id}: o caso (`cdk_`), os termos do pedido, a alcada desta chave, a analise e os
        anexos por referencia."""
        method, path, _security, _idem = API_ROUTES["get_credit_desk_case"]
        return self._client._request(method, path.replace("{id}", quote(case_id, safe="")))

    def decide_case(
        self,
        case_id: str,
        decision: str,
        reason_code: str,
        note: str,
        limit_cents: Optional[int] = None,
        idempotency_key: Optional[str] = None,
    ) -> CreditDeskCase:
        """POST /credit-desk/cases/{id}/decide: a chave pega o caso e decide numa transacao, so ate a alcada DELA (sem
        alcada, 403 `credit_desk_no_authority`). Acima da alcada o caso espera um membro no painel (os quatro olhos nunca
        fecham pela chave). `limit_cents` so em `limit_changed`. Sem `idempotency_key`, o SDK gera uma por chamada, entao o
        retry automatico devolve a mesma resposta em vez de decidir duas vezes."""
        method, path, _security, _idem = API_ROUTES["decide_credit_desk_case"]
        body: dict[str, Any] = {"decision": decision, "reason_code": reason_code, "note": note}
        if limit_cents is not None:
            body["limit_cents"] = limit_cents
        return self._client._request(
            method,
            path.replace("{id}", quote(case_id, safe="")),
            body=body,
            idempotency_key=idempotency_key if idempotency_key is not None else str(uuid.uuid4()),
        )


class _ApiKeys:
    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def revoke_self(self, *, confirm: Literal["revoke_this_key"]) -> ApiKeySelfRevocation:
        """POST /api-keys/self/revoke: revoga, na hora e para sempre, a chave secreta deste cliente. Para quem encontrou
        uma chave vazada e nao tem o painel. Os owners e admins da conta recebem um e-mail. A confirmacao e obrigatoria.
        Repetir e seguro: chave desconhecida ou ja revogada recebe a mesma resposta."""
        method, path, _security, _idem = API_ROUTES["self_revoke_api_key"]
        return self._client._request(method, path, body={"confirm": confirm})


class _CreditPortfolioDecisions:
    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def list(
        self,
        subject_id: Optional[str] = None,
        flow_id: Optional[str] = None,
        decision: Optional[str] = None,
        cursor: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> CreditPortfolioDecisionList:
        """GET /credit-portfolio-decisions: as redecisoes da politica de carteira do ambiente da chave, da mais nova para a
        mais antiga, filtradas pela inscricao (`subject_id`), pelo flow ou pela decisao. Pagine passando `next_cursor` em
        `cursor`, com os mesmos filtros. E recomendacao para voce decidir: nada e concedido nem ofertado ao titular."""
        method, path, _security, _idem = API_ROUTES["list_credit_portfolio_decisions"]
        params = {"subject_id": subject_id, "flow_id": flow_id, "decision": decision, "cursor": cursor, "limit": limit}
        return self._client._request(method, path, query={k: v for k, v in params.items() if v is not None})

    def get(self, decision_id: str) -> CreditPortfolioDecision:
        """GET /credit-portfolio-decisions/{id}: uma redecisao pelo id (`cpd_`)."""
        method, path, _security, _idem = API_ROUTES["get_credit_portfolio_decision"]
        return self._client._request(method, path.replace("{id}", quote(decision_id, safe="")))


class _WebhookEvents:
    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def list(
        self,
        page: Optional[int] = None,
        limit: Optional[int] = None,
        resource_id: Optional[str] = None,
        cursor: Optional[str] = None,
        pagination: Optional[str] = None,
    ) -> Union[WebhookEventList, WebhookEventCursorPage]:
        """GET /webhook-events: entregas que terminaram SEM 2xx do seu servidor.

        `resource_id` filtra pelos eventos de UM recurso; sem ele, a listagem responde como sempre.
        `pagination="cursor"` abre o modo cursor ja na primeira pagina; `cursor` e o `next_cursor` da resposta anterior:
        a pagina segue sem contagem e sem repetir evento. O modo pagina (`page`, ou sem `page` nem `cursor`) esta
        OBSOLETO: continua igual em /v1, responde com o cabecalho Deprecation (RFC 9745) e sai na versao 2 da API. Para
        varrer tudo, use `iterate()`.
        """
        method, path, _security, _idem = API_ROUTES["list_webhook_events"]
        return self._client._request(
            method,
            path,
            query={"page": page, "limit": limit, "resource_id": resource_id, "cursor": cursor, "pagination": pagination},
        )

    def iterate(self, resource_id: Optional[str] = None, limit: Optional[int] = None) -> Iterator[Any]:
        """Todos os eventos nao entregues pelo modo cursor (o modo pagina ficou obsoleto), de 20 em 20 (o teto
        publicado da pagina), sem repetir evento quando chegam falhas novas no meio da varredura."""
        page_limit = WEBHOOK_EVENTS_PAGE_MAX if limit is None else min(limit, WEBHOOK_EVENTS_PAGE_MAX)

        def fetch(lim: int, c: Optional[str]) -> dict[str, Any]:
            if c is None:
                return self.list(limit=lim, resource_id=resource_id, pagination="cursor")  # type: ignore[return-value]
            return self.list(limit=lim, resource_id=resource_id, cursor=c)  # type: ignore[return-value]

        return _iterate_pages(fetch, page_limit, None)

    def replay(
        self,
        verification_ids: Optional[list[str]] = None,
        resource_ids: Optional[list[str]] = None,
    ) -> ReplayResponse:
        """POST /webhook-events/replay: ate 20 ids por chamada, somando os dois eixos.

        `resource_ids` alcanca os eventos que NAO pertencem a uma verificacao (por exemplo a
        revogacao de um dispositivo), que o replay por verificacao nunca alcancou.
        """
        method, path, _security, _idem = API_ROUTES["replay_webhook_events"]
        body: dict[str, list[str]] = {}
        if verification_ids is not None:
            body["verification_ids"] = verification_ids
        if resource_ids is not None:
            body["resource_ids"] = resource_ids
        return self._client._request(method, path, body=body)


class _Capabilities:
    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def get(self) -> Capabilities:
        """GET /capabilities: unica rota que funciona sem api_key."""
        method, path, _security, _idem = API_ROUTES["capabilities"]
        return self._client._request(method, path, auth_optional=True)


def _user_path(template: str, user_id: str) -> str:
    """O caminho com o id do usuario final, codificado (nunca concatenado cru)."""
    return template.replace("{id}", quote(user_id, safe=""))


def _basic_authorization(client_id: str, client_secret: str) -> str:
    """RFC 6749 2.3.1: o id e o segredo do cliente M2M em Basic."""
    raw = f"{quote(client_id, safe='')}:{quote(client_secret, safe='')}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


class _Auth:
    def __init__(self, client: Unifokal) -> None:
        self._client = client
        self.users = _AuthUsers(client)
        self.waitlist = _AuthWaitlist(client)
        self.organizations = _AuthOrganizations(client)

    def exchange_code(self, code: str, code_verifier: str) -> AuthTokenResponse:
        """POST /auth/token (authorization_code): o codigo do widget com o code_verifier do PKCE do SEU backend.
        Codigo de uso unico: nunca repetido pelo SDK."""
        method, path, _security, _idem = API_ROUTES["auth_token"]
        body = {"grant_type": "authorization_code", "code": code, "code_verifier": code_verifier}
        return self._client._request(method, path, body=body)

    def refresh(self, refresh_token: str) -> AuthRefreshResponse:
        """POST /auth/token (refresh_token). Guarde sempre o refresh devolvido: reapresentar um antigo derruba a sessao.
        Prazo TOTAL de 4 s e UMA repeticao, imediata, so em erro de rede ou 5xx: o servidor devolve o MESMO token por
        5 s. Nunca repete 4xx (429 incluso): um `invalid_grant` repetido seria um reuso."""
        method, path, _security, _idem = API_ROUTES["auth_token"]
        body = {"grant_type": "refresh_token", "refresh_token": refresh_token}
        policy = _CallPolicy(
            deadline_s=REFRESH_DEADLINE_S,
            max_retries=1,
            retryable=lambda status: status is None or 500 <= status <= 599,
        )
        return self._client._request(method, path, body=body, idempotent_by_body=True, policy=policy)

    def verify_access_token(self, token: str, issuer: str, audience: Union[str, Sequence[str]]) -> dict[str, Any]:
        """Confere um token de acesso no SEU servidor de recurso, sem chamar a API: RS256 so, `typ` `at+jwt`, `iss`
        exato, `aud` na lista, `exp` com folga de 60 s e a chave so do JWKS do emissor esperado (cache de 600 s; `kid`
        desconhecido busca de novo no maximo uma vez por minuto). Devolve `{"header", "claims"}`; falha levanta
        `AccessTokenVerificationError` com o `reason`. Precisa do extra `crypto`."""
        return verify_access_token_with(self._client._jwks, token, issuer, audience, self._client._now())

    def revoke(self, token: Optional[str] = None, session_id: Optional[str] = None) -> AuthRevokeResponse:
        """POST /auth/revoke (RFC 7009): a sessao do refresh (`token`) ou pelo id. Sempre 200."""
        if (token is None) == (session_id is None):
            raise ValueError("revoke: pass exactly one of token or session_id")
        method, path, _security, _idem = API_ROUTES["auth_revoke"]
        body = {"token": token, "token_type_hint": "refresh_token"} if token is not None else {"session_id": session_id}
        return self._client._request(method, path, body=body, idempotent_by_body=True)

    def introspect(self, token: str) -> AuthIntrospectResponse:
        """POST /auth/introspect (RFC 7662): se o token de acesso ainda vale AGORA (corte imediato depois do logout, da
        troca de senha, do bloqueio ou da exclusao). Token inativo volta so `{"active": False}`."""
        method, path, _security, _idem = API_ROUTES["auth_introspect"]
        return self._client._request(method, path, body={"token": token, "token_type_hint": "access_token"}, idempotent_by_body=True)

    def client_credentials(
        self, client_id: str, client_secret: str, audience: Optional[str] = None, scope: Optional[str] = None
    ) -> M2mTokenResponse:
        """POST /auth/token (client_credentials): o token do cliente M2M em Basic, SEM a chave secreta."""
        method, path, _security, _idem = API_ROUTES["auth_token"]
        body: dict[str, Any] = {"grant_type": "client_credentials"}
        if audience is not None:
            body["audience"] = audience
        if scope is not None:
            body["scope"] = scope
        return self._client._request(
            method, path, body=body, auth_optional=True, authorization=_basic_authorization(client_id, client_secret)
        )


class _AuthUsers:
    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def list(
        self,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
        email: Optional[str] = None,
        phone: Optional[str] = None,
        external_id: Optional[str] = None,
        status: Optional[str] = None,
    ) -> AuthUserList:
        """GET /auth/users: por cursor (`next_cursor`)."""
        method, path, _security, _idem = API_ROUTES["auth_users_list"]
        query = {"limit": limit, "cursor": cursor, "email": email, "phone": phone, "external_id": external_id, "status": status}
        return self._client._request(method, path, query=query)

    def get(self, user_id: str) -> AuthUserDetail:
        method, path, _security, _idem = API_ROUTES["auth_users_get"]
        return self._client._request(method, _user_path(path, user_id))

    def update(self, user_id: str, params: AuthUserUpdateRequest) -> AuthUserDetail:
        method, path, _security, _idem = API_ROUTES["auth_users_update"]
        return self._client._request(method, _user_path(path, user_id), body=params, idempotent_by_body=True)

    def delete(self, user_id: str) -> AuthUserDeleted:
        method, path, _security, _idem = API_ROUTES["auth_users_delete"]
        return self._client._request(method, _user_path(path, user_id))

    def unlock(self, user_id: str) -> AuthUserDetail:
        method, path, _security, _idem = API_ROUTES["auth_users_unlock"]
        return self._client._request(method, _user_path(path, user_id), idempotent_by_body=True)

    def revoke_sessions(self, user_id: str) -> AuthUserSessionsRevoked:
        method, path, _security, _idem = API_ROUTES["auth_users_revoke_sessions"]
        return self._client._request(method, _user_path(path, user_id), idempotent_by_body=True)

    def authorize_face_reenroll(self, user_id: str, reason: str) -> AuthFaceReenrollGrant:
        """Libera o recadastro do rosto do usuario, com motivo (10 a 500 caracteres). Vale para o proximo login e
        vence em 24 h; no login a pessoa faz a prova completa. Uma liberacao viva por usuario (409
        face_reenroll_pending)."""
        method, path, _security, _idem = API_ROUTES["auth_users_face_reenroll"]
        return self._client._request(method, _user_path(path, user_id), body={"reason": reason}, idempotent_by_body=False)


class _AuthWaitlist:
    """A lista de espera do cadastro: convidar envia o convite por e-mail; convidar de novo
    pede revogar antes."""

    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def list(self, status: Optional[str] = None, cursor: Optional[str] = None, limit: Optional[int] = None) -> AuthWaitlistList:
        """GET /auth/waitlist: da mais nova para a mais antiga, por cursor."""
        method, path, _security, _idem = API_ROUTES["auth_waitlist_list"]
        return self._client._request(method, path, query={"status": status, "cursor": cursor, "limit": limit})

    def invite(self, entry_id: str) -> AuthWaitlistEntry:
        method, path, _security, _idem = API_ROUTES["auth_waitlist_invite"]
        return self._client._request(method, _user_path(path, entry_id), idempotent_by_body=True)

    def revoke(self, entry_id: str) -> AuthWaitlistEntry:
        method, path, _security, _idem = API_ROUTES["auth_waitlist_revoke"]
        return self._client._request(method, _user_path(path, entry_id), idempotent_by_body=True)


class _AuthOrganizations:
    """A empresa do usuario final: criar, ler e gerar o link de 5 minutos do portal."""

    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def create(self, params: dict) -> dict:
        method, path, _security, _idem = API_ROUTES["auth_organizations_create"]
        return self._client._request(method, path, body=params)

    def get(self, organization_id: str, limit: Optional[int] = None) -> dict:
        """A empresa, a primeira pagina dos dominios (`limit` de 1 a 100, padrao 25) e as conexoes de SSO."""
        method, path, _security, _idem = API_ROUTES["auth_organizations_get"]
        query = _query_from_table("auth_organizations_get", {"limit": limit})
        return self._client._request(method, _user_path(path, organization_id), query=query)

    def list_domains(self, organization_id: str, cursor: Optional[str] = None, limit: Optional[int] = None) -> dict:
        """A proxima pagina dos dominios, em ordem do dominio; comece pelo `domains_next_cursor` da empresa."""
        method, path, _security, _idem = API_ROUTES["auth_organizations_list_domains"]
        query = _query_from_table("auth_organizations_list_domains", {"cursor": cursor, "limit": limit})
        return self._client._request(method, _user_path(path, organization_id), query=query)

    def portal_link(self, organization_id: str, intent: str) -> dict:
        """O link de uso unico do portal de admin; redirecione na hora, nunca mande por e-mail."""
        method, path, _security, _idem = API_ROUTES["auth_organizations_portal_link"]
        return self._client._request(method, _user_path(path, organization_id), body={"intent": intent})


class _AuditLogs:
    """Os Audit Logs do seu app: gravar, ler, exportar, esquema e retencao."""

    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def create(self, events: Any, idempotency_key: Optional[str] = None) -> dict:
        """Um evento (dict) ou um lote (lista, ate 100). Com `idempotency_key`, repetir devolve os mesmos ids."""
        method, path, _security, _idem = API_ROUTES["audit_logs_ingest"]
        body = {"events": events} if isinstance(events, list) else events
        return self._client._request(method, path, body=body, idempotency_key=idempotency_key)

    def list(
        self,
        organization_id: Optional[str] = None,
        actions: Optional[Sequence[str]] = None,
        actor_ids: Optional[Sequence[str]] = None,
        target_ids: Optional[Sequence[str]] = None,
        limit: Optional[int] = None,
        after: Optional[str] = None,
        from_: Optional[str] = None,
        to: Optional[str] = None,
    ) -> dict:
        method, path, _security, _idem = API_ROUTES["audit_logs_list"]
        join = lambda xs: ",".join(xs) if xs else None  # noqa: E731
        query = {
            "organization_id": organization_id,
            "actions": join(actions),
            "actor_ids": join(actor_ids),
            "target_ids": join(target_ids),
            "from": from_,
            "to": to,
            "limit": limit,
            "after": after,
        }
        return self._client._request(method, path, query=query)

    def create_export(self, params: dict) -> dict:
        method, path, _security, _idem = API_ROUTES["audit_logs_export_create"]
        return self._client._request(method, path, body=params)

    def get_export(self, export_id: str) -> dict:
        method, path, _security, _idem = API_ROUTES["audit_logs_export_get"]
        return self._client._request(method, _user_path(path, export_id))

    def put_schema(self, action: str, params: dict) -> dict:
        method, path, _security, _idem = API_ROUTES["audit_logs_schema_put"]
        return self._client._request(method, path.replace("{action}", quote(action, safe="")), body=params)

    def set_retention(self, params: dict) -> dict:
        method, path, _security, _idem = API_ROUTES["audit_logs_retention_set"]
        return self._client._request(method, path, body=params)


class _Fga:
    def __init__(self, client: Unifokal) -> None:
        self._client = client

    def check(self, params: FgaCheckRequest) -> FgaCheckResponse:
        """POST /fga/check. Teto de resolucao vira o erro fga_resolution_limit, nunca `allowed: False`."""
        method, path, _security, _idem = API_ROUTES["fga_check"]
        return self._client._request(method, path, body=params, idempotent_by_body=True)

    def batch_check(self, params: FgaBatchCheckRequest) -> FgaBatchCheckResponse:
        method, path, _security, _idem = API_ROUTES["fga_batch_check"]
        return self._client._request(method, path, body=params, idempotent_by_body=True)

    def read_tuples(
        self,
        object: Optional[str] = None,
        user: Optional[str] = None,
        relation: Optional[str] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> FgaTupleList:
        method, path, _security, _idem = API_ROUTES["fga_read_tuples"]
        query = {"object": object, "user": user, "relation": relation, "limit": limit, "cursor": cursor}
        return self._client._request(method, path, query=query)

    def list_objects(self, params: FgaListObjectsRequest) -> FgaListObjectsResponse:
        method, path, _security, _idem = API_ROUTES["fga_list_objects"]
        return self._client._request(method, path, body=params, idempotent_by_body=True)

    def write_tuples(self, params: FgaWriteTuplesRequest) -> FgaWriteTuplesResponse:
        """POST /fga/tuples: escritas e remocoes numa transacao. Nunca repetido apos erro de rede."""
        method, path, _security, _idem = API_ROUTES["fga_write_tuples"]
        return self._client._request(method, path, body=params)

    def write_model(self, params: FgaModelRequest) -> FgaModelResponse:
        """PUT /fga/model: uma versao nova e imutavel do modelo."""
        method, path, _security, _idem = API_ROUTES["fga_write_model"]
        return self._client._request(method, path, body=params)


class _M2m:
    """O token do cliente M2M (client_credentials), guardado ate 60 s antes do `exp` por cliente, audiencia, escopo e
    hash do segredo. Chamadas simultaneas (threads) sem token valido dividem UMA emissao; erro nunca entra no cache."""

    def __init__(self, client: Unifokal) -> None:
        self._client = client
        self._cache: dict[tuple[str, Optional[str], Optional[str], str], tuple[M2mTokenResponse, float]] = {}
        self._locks: dict[tuple[str, Optional[str], Optional[str], str], threading.Lock] = {}
        self._guard = threading.Lock()

    def _cached(self, key: tuple[str, Optional[str], Optional[str], str]) -> Optional[M2mTokenResponse]:
        hit = self._cache.get(key)
        if hit is None:
            return None
        token, expires_at = hit
        now = self._client._now()
        if now >= expires_at - M2M_EXPIRY_MARGIN_S:
            return None
        out = dict(token)
        out["expires_in"] = int((expires_at - now) // 1)
        return out  # type: ignore[return-value]

    def get_token(
        self, client_id: str, client_secret: str, audience: Optional[str] = None, scope: Optional[str] = None
    ) -> M2mTokenResponse:
        secret_hash = hashlib.sha256(client_secret.encode("utf-8")).hexdigest()
        key = (client_id, audience, scope, secret_hash)
        with self._guard:
            lock = self._locks.setdefault(key, threading.Lock())
        with lock:
            cached = self._cached(key)
            if cached is not None:
                return cached
            issued_at = self._client._now()
            token = self._client.auth.client_credentials(client_id, client_secret, audience=audience, scope=scope)
            expires_in = token.get("expires_in") if isinstance(token, dict) else None
            if isinstance(expires_in, int) and expires_in > M2M_EXPIRY_MARGIN_S:
                self._cache[key] = (token, issued_at + expires_in)
            else:
                self._cache.pop(key, None)
            return token

    def clear(self, client_id: Optional[str] = None) -> None:
        """Esquece o token guardado (todos, ou o de um cliente), por exemplo depois de girar o segredo."""
        with self._guard:
            for key in list(self._cache):
                if client_id is None or key[0] == client_id:
                    del self._cache[key]
