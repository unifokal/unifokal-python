"""Verificacao OFFLINE do relatorio mensal de fraude selado.

O insumo do relatorio mensal consolidado da Res. BCB 142/2021, art. 4, par. 1, exportado pelo painel.

PURO: nenhuma chamada de rede, nenhum relogio. Espelha, regra a regra, a verificacao de referencia do backend
(fraudMonthlyReport.ts, verifyFraudReportPackage) e a do SDK TypeScript (src/fraudMonthlyReport.ts). O gate de
paridade do backend confere a lista de chaves pinadas abaixo contra a do servidor, a do SDK TypeScript e a da
documentacao.

O Ed25519 vem do pacote `cryptography` (o MESMO extra opcional `crypto` da custodia), importado so quando a
verificacao roda.

O que se confere, sem perguntar nada a UNIFOKAL:
  * formato, algoritmo e ambiente conhecidos;
  * o SHA-256 do texto canonico (`canonical`, os bytes assinados em UTF-8);
  * a chave e PINADA para o ambiente do pacote e ja vigia no `generated_at` assinado; a chave que viaja no pacote
    NUNCA e usada como ancora. A chave e propria desta finalidade: pacote assinado com a chave de outra finalidade e
    recusado (`key_not_pinned`);
  * a assinatura Ed25519 (RFC 8032) sobre os bytes do texto canonico;
  * o envelope (relatorio, ambiente) e o que o texto assinado diz.

O relatorio e insumo do relatorio da instituicao, montado com o que passou pela UNIFOKAL; nunca promessa de
conformidade.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Optional, TypedDict

from .custody import verify_ed25519

# A LISTA PINADA do relatorio mensal de fraude: a ancora de confianca. Mudar aqui exige mudar no servidor e na doc (gate).
FRAUD_REPORT_PUBLIC_KEYS: tuple[dict[str, str], ...] = (
    {
        "key_id": "sbx-b3e5bb3d76f5",
        "public_key": "FxrdZYLFoegcrrmmaLUUU3uOY3tt/nBC1A7wPrw8IeA=",
        "environment": "sandbox",
        "not_before": "2026-11-03T00:00:00.000Z",
    },
)

FRAUD_REPORT_PACKAGE_FORMAT = "unifokal/fraud-monthly-report@1"
_CONTENT_TYPE = "unifokal/fraud-monthly-report-content@1"
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")


class FraudMonthlyReportVerification(TypedDict):
    valid: bool
    errors: list[str]
    report_id: Optional[str]
    environment: Optional[str]
    month: Optional[str]
    generated_at: Optional[str]
    key_id: Optional[str]


def _strict_eq(a: Any, b: Any) -> bool:
    """A igualdade ESTRITA do JavaScript (`===`) para valores de JSON: objeto e lista nunca sao iguais."""
    if isinstance(a, (dict, list)) or isinstance(b, (dict, list)):
        return False
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    return type(a) is type(b) and a == b


def _str_or_none(value: Any) -> Optional[str]:
    return value if isinstance(value, str) else None


def verify_fraud_monthly_report(package: Any, pinned_keys: Optional[Any] = None) -> FraudMonthlyReportVerification:
    """Confere o relatorio mensal de fraude selado, offline. `pinned_keys` so para teste ou rotacao anunciada."""
    errors: list[str] = []
    out: FraudMonthlyReportVerification = {
        "valid": False,
        "errors": errors,
        "report_id": None,
        "environment": None,
        "month": None,
        "generated_at": None,
        "key_id": None,
    }
    pinned = list(FRAUD_REPORT_PUBLIC_KEYS if pinned_keys is None else pinned_keys)
    if not isinstance(package, dict):
        errors.append("package_not_object")
        return out
    p = package
    if p.get("format") != FRAUD_REPORT_PACKAGE_FORMAT or not isinstance(p.get("format"), str):
        errors.append("format_unknown")
    if p.get("algorithm") != "Ed25519" or not isinstance(p.get("algorithm"), str):
        errors.append("algorithm_unknown")
    env = p.get("environment") if p.get("environment") in ("sandbox", "production") and isinstance(p.get("environment"), str) else None
    if env is None:
        errors.append("environment_unknown")
    out["environment"] = env
    out["key_id"] = _str_or_none(p.get("key_id"))

    canonical = p.get("canonical")
    if not isinstance(canonical, str):
        errors.append("canonical_invalid")
        return out
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    sha = p.get("sha256")
    if not isinstance(sha, str) or not _SHA256_HEX_RE.fullmatch(sha) or digest != sha:
        errors.append("sha256_mismatch")
    try:
        body: Any = json.loads(canonical)
    except ValueError:
        body = None
    if not isinstance(body, dict) or not _strict_eq(body.get("v"), 1) or body.get("type") != _CONTENT_TYPE:
        errors.append("canonical_invalid")
        body = None
    generated_at = body.get("generated_at") if body is not None and isinstance(body.get("generated_at"), str) else None
    key = next(
        (k for k in pinned if _strict_eq(k.get("key_id"), p.get("key_id")) and k.get("environment") == env and env is not None),
        None,
    )
    if key is None or generated_at is None or generated_at < key["not_before"]:
        errors.append("key_not_pinned")
    else:
        signature = p.get("signature")
        if not isinstance(signature, str) or not verify_ed25519(key["public_key"], canonical, signature):
            errors.append("signature_invalid")

    if body is not None:
        if not _strict_eq(body.get("report_id"), p.get("report_id")):
            errors.append("report_mismatch")
        if not _strict_eq(body.get("environment"), env):
            errors.append("environment_mismatch")
        out["report_id"] = _str_or_none(body.get("report_id"))
        out["month"] = _str_or_none(body.get("month"))
        out["generated_at"] = generated_at
    out["valid"] = len(errors) == 0
    return out
