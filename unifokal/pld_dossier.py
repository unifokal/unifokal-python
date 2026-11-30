"""Verificacao OFFLINE do dossie de PLD/FT selado (pacote unifokal/pld-dossier@2), exportado pelo painel.

PURO: nenhuma chamada de rede, nenhum relogio. Espelha, regra a regra, a verificacao de referencia do
backend (pldDossierSeal.ts, verifyPldDossierPackage) e a do SDK TypeScript (src/pldDossier.ts). O gate de
paridade do backend confere a lista de chaves pinadas abaixo contra a do servidor, a do SDK TypeScript e a
da documentacao.

O Ed25519 vem do pacote `cryptography` (o MESMO extra opcional `crypto` da custodia), importado so quando
a verificacao roda.

O que se confere, sem perguntar nada a UNIFOKAL:
  * formato, algoritmo e ambiente conhecidos;
  * o SHA-256 do texto canonico (`canonical`, os bytes assinados em UTF-8);
  * a chave e PINADA para o ambiente do pacote e ja vigia no `exported_at` assinado; a chave que viaja no
    pacote NUNCA e usada como ancora;
  * a assinatura Ed25519 (RFC 8032) sobre os bytes do texto canonico;
  * o envelope (dossie, caso, ambiente) e o que o texto assinado diz.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Optional, TypedDict

from .custody import verify_ed25519

# A LISTA PINADA do selo do dossie: a ancora de confianca. Mudar aqui exige mudar no servidor e na doc (gate).
PLD_DOSSIER_PUBLIC_KEYS: tuple[dict[str, str], ...] = (
    {
        "key_id": "sbx-250e08bd4bf1",
        "public_key": "p9/bS+qZIlV8UB7+aVLygeCOV4IHJ/sRgjHIEeejyWI=",
        "environment": "sandbox",
        "not_before": "2026-09-27T00:00:00.000Z",
    },
)

PLD_DOSSIER_PACKAGE_FORMAT = "unifokal/pld-dossier@2"
_CONTENT_TYPE = "unifokal/pld-dossier-content@2"
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")


class PldDossierVerification(TypedDict):
    valid: bool
    errors: list[str]
    dossier_id: Optional[str]
    case_id: Optional[str]
    environment: Optional[str]
    content_hash: Optional[str]
    generated_at: Optional[str]
    exported_at: Optional[str]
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


def verify_pld_dossier_package(package: Any, pinned_keys: Optional[Any] = None) -> PldDossierVerification:
    """Confere o pacote do dossie selado, offline. `pinned_keys` so para teste ou rotacao anunciada."""
    errors: list[str] = []
    out: PldDossierVerification = {
        "valid": False,
        "errors": errors,
        "dossier_id": None,
        "case_id": None,
        "environment": None,
        "content_hash": None,
        "generated_at": None,
        "exported_at": None,
        "key_id": None,
    }
    pinned = list(PLD_DOSSIER_PUBLIC_KEYS if pinned_keys is None else pinned_keys)
    if not isinstance(package, dict):
        errors.append("package_not_object")
        return out
    p = package
    if p.get("format") != PLD_DOSSIER_PACKAGE_FORMAT or not isinstance(p.get("format"), str):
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
    if not isinstance(body, dict) or not _strict_eq(body.get("v"), 2) or body.get("type") != _CONTENT_TYPE:
        errors.append("canonical_invalid")
        body = None
    exported_at = body.get("exported_at") if body is not None and isinstance(body.get("exported_at"), str) else None
    key = next(
        (k for k in pinned if _strict_eq(k.get("key_id"), p.get("key_id")) and k.get("environment") == env and env is not None),
        None,
    )
    if key is None or exported_at is None or exported_at < key["not_before"]:
        errors.append("key_not_pinned")
    else:
        signature = p.get("signature")
        if not isinstance(signature, str) or not verify_ed25519(key["public_key"], canonical, signature):
            errors.append("signature_invalid")

    if body is not None:
        if not _strict_eq(body.get("dossier_id"), p.get("dossier_id")):
            errors.append("dossier_mismatch")
        if not _strict_eq(body.get("case_id"), p.get("case_id")):
            errors.append("case_mismatch")
        if not _strict_eq(body.get("environment"), env):
            errors.append("environment_mismatch")
        out["dossier_id"] = _str_or_none(body.get("dossier_id"))
        out["case_id"] = _str_or_none(body.get("case_id"))
        out["content_hash"] = _str_or_none(body.get("content_hash"))
        out["generated_at"] = _str_or_none(body.get("generated_at"))
        out["exported_at"] = exported_at
    out["valid"] = len(errors) == 0
    return out
