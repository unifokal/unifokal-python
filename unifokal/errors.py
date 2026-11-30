"""Familia de erros do SDK (espelho 1:1 do TypeScript). Subclasse escolhida pelo STATUS; code
fica sendo o codigo ESTAVEL do envelope {error, message}: ramifique por ele, nunca pela message.
Codigo novo do servidor nunca vira crash aqui. Nenhuma mensagem usa travessao.
"""
from __future__ import annotations

from typing import Optional


class UnifokalError(Exception):
    pass


class MissingApiKeyError(UnifokalError):
    def __init__(self) -> None:
        super().__init__(
            "missing API key: pass api_key or set the UNIFOKAL_API_KEY environment variable (unifokal_live_... or unifokal_test_...)"
        )


class ApiError(UnifokalError):
    def __init__(self, status: int, code: str, message: str, request_id: Optional[str] = None) -> None:
        super().__init__(f"[{status} {code}] {message}")
        self.status = status
        self.code = code
        self.message = message
        self.request_id = request_id
        # the trace of the failed call on our side (`x-trace-id`), to send to support with request_id.
        self.trace_id: Optional[str] = None
        # num POST /credit-outcomes recusado (422 credit_outcomes_invalid), os erros por item (`position` e o
        # indice no corpo) e quantos sao no total. None em todo outro erro.
        self.item_errors: Optional[list] = None
        self.item_errors_total: Optional[int] = None


class ValidationError(ApiError):
    pass


class AuthenticationError(ApiError):
    pass


class InsufficientCreditError(ApiError):
    pass


class PermissionDeniedError(ApiError):
    pass


class NotFoundError(ApiError):
    pass


class ConflictError(ApiError):
    pass


class UnprocessableError(ApiError):
    pass


class RateLimitedError(ApiError):
    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        retry_after: Optional[int] = None,
        request_id: Optional[str] = None,
    ) -> None:
        super().__init__(status, code, message, request_id)
        self.retry_after = retry_after


class ServiceUnavailableError(ApiError):
    """503 com codigo NOMEADO: o servico esta fora agora e volta (ex.: esignature_verification_unavailable, a
    conferencia da assinatura qualificada). Traz o Retry-After quando o servidor manda. Nas chamadas seguras de repetir
    o SDK ja repetiu sozinho antes de lancar este erro."""

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        retry_after: Optional[int] = None,
        request_id: Optional[str] = None,
    ) -> None:
        super().__init__(status, code, message, request_id)
        self.retry_after = retry_after


class EsignatureUploadError(UnifokalError):
    """O upload do PDF da assinatura qualificada (esignature.upload_document) nao passou no armazenamento (o download
    do PDF assinado tem a classe propria, SignedDocumentDownloadError). Nao e erro da API: o upload vai direto ao armazenamento pela politica de POST, e quem recusa e ele.
    code: document_empty, document_not_pdf e document_too_large sao conferidos ANTES da rede (nada sai);
    storage_<Codigo> e o codigo do armazenamento (ex. storage_EntityTooLarge; storage_AccessDenied e, no caso comum, a
    politica vencida depois de expires_at: crie outro documento); http_<status> quando ele nao devolve codigo."""

    def __init__(self, code: str, message: str, status: Optional[int] = None) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message
        self.status = status


class SignedDocumentDownloadError(UnifokalError):
    """O download do PDF assinado (esignature.download_signed_document) foi recusado pelo armazenamento. Nao e erro da
    API: o PDF sai do endereco temporario de get_signed_document, e quem recusa e o armazenamento. code e
    storage_<Codigo> quando ele devolve codigo, ou http_<status>. Os dois casos comuns: storage_AccessDenied, o endereco
    venceu entre a leitura e o download (chame download_signed_document de novo, que pede um endereco novo); e
    storage_NoSuchKey, o PDF ja saiu do armazenamento pela retencao (nao ha o que baixar de novo)."""

    def __init__(self, code: str, message: str, status: int) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message
        self.status = status


class SignedDocumentIntegrityError(UnifokalError):
    """Os bytes baixados do endereco de get_signed_document nao tem o SHA-256 que a API anunciou (sha256, o mesmo
    signed_document_sha256 do webhook). Nunca devolvemos o arquivo nesse caso: descarte e baixe de novo."""

    def __init__(self, expected_sha256: str, actual_sha256: str) -> None:
        super().__init__(f"signed document SHA-256 mismatch: expected {expected_sha256}, got {actual_sha256}")
        self.expected_sha256 = expected_sha256
        self.actual_sha256 = actual_sha256


class ConnectionError_(UnifokalError):
    """Falha de rede/timeout ANTES de uma resposta HTTP; carrega a causa em __cause__."""


class WebhookSignatureError(UnifokalError):
    pass


class ClientSourceSignatureError(UnifokalError):
    """A chamada que a UNIFOKAL faz ao endpoint da base do cliente nao passou na conferencia de
    assinatura (cabecalho X-IDSAAS-Source-Signature, segredo unifokal_src_). Nunca devolvemos corpo nao
    verificado: quem recebe este erro responde 401 e nao consulta a base."""


class WebhookDecryptionError(UnifokalError):
    """O envelope cifrado (unifokal-encrypted@1) nao abriu: forma errada, chave privada errada,
    ciphertext adulterado, o event_id do envelope nao bate com o id do corpo, ou o extra
    ``cryptography`` nao esta instalado. Distinto de WebhookSignatureError de proposito:
    assinatura invalida e "nao veio da UNIFOKAL"; isto e "veio, mas a SUA chave nao abre"."""


_BY_STATUS = {
    400: ValidationError,
    401: AuthenticationError,
    402: InsufficientCreditError,
    403: PermissionDeniedError,
    404: NotFoundError,
    409: ConflictError,
    422: UnprocessableError,
}


def api_error_for(
    status: int,
    code: str,
    message: str,
    retry_after: Optional[int] = None,
    request_id: Optional[str] = None,
    item_errors: Optional[list] = None,
    item_errors_total: Optional[int] = None,
) -> ApiError:
    """Mapeia status+code para a subclasse certa (o status decide)."""
    if status == 429:
        err: ApiError = RateLimitedError(status, code, message, retry_after, request_id)
    elif status == 503:
        err = ServiceUnavailableError(status, code, message, retry_after, request_id)
    else:
        err = _BY_STATUS.get(status, ApiError)(status, code, message, request_id)
    if item_errors is not None:
        err.item_errors = item_errors
        err.item_errors_total = item_errors_total
    return err
