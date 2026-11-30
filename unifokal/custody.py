"""Verificacao OFFLINE da custodia da autorizacao de consulta (pacote unifokal/custody-authorization@2).

PURO: nenhuma chamada de rede, nenhum relogio. Espelha, regra a regra, a verificacao de referencia do
backend (custodyPolicy.ts, verifyCustodyPackage) e a do SDK TypeScript (src/custody.ts). O gate de
paridade do backend confere a lista de chaves pinadas abaixo contra a do servidor e a da doc.

O Ed25519 vem do pacote `cryptography` (o MESMO extra opcional `crypto` da abertura da carga de webhook
cifrada), importado so quando a verificacao roda: quem usa o SDK so para criar sessao nao carrega
dependencia nenhuma a mais.

O que se confere, sem perguntar nada a UNIFOKAL:
  * cada evento assinado (Ed25519, RFC 8032) por chave PINADA do mesmo ambiente, valida no instante do
    evento; a chave que viaja no pacote NUNCA e usada como ancora;
  * o SHA-256 de cada canonico, a cadeia prev_sha256, a sequencia 1..n e o primeiro `registered`;
  * depois de uma revogacao, so o registro de consulta FEITA ate o dia dela (`revoked_on` assinado);
  * o estado assinado aponta para a cabeca da cadeia e nunca promete MENOS guarda do que a cadeia
    prova (a guarda so cresce);
  * opcionalmente, que o compromisso ASSINADO do registro e do CPF informado, com o sal da ABERTURA
    DO TITULAR (o pacote nao leva o sal: sem ele, o CPF cairia por forca bruta).
  * a variante PJ: o registro @3 amarra a EMPRESA (CNPJ) e o
    REPRESENTANTE (CPF), cada um num compromisso com sal proprio e aberturas separadas.
"""
from __future__ import annotations

import base64
import binascii
import datetime as _dt
import hashlib
import hmac
import json
import re
from typing import Any, Optional, TypedDict, Union

# A LISTA PINADA: a ancora de confianca. Mudar aqui exige mudar no servidor e na doc (gate).
CUSTODY_PUBLIC_KEYS: tuple[dict[str, str], ...] = (
    {
        "key_id": "sbx-86d06e439b84",
        "public_key": "vKO9oHr/kojzQ4Pyvk+LG8yN0Dm1fE0YfCm9T+5O3Rk=",
        "environment": "sandbox",
        "not_before": "2026-09-23T00:00:00.000Z",
    },
)

CUSTODY_PACKAGE_FORMAT = "unifokal/custody-authorization@2"
# A variante PJ: a empresa e o titular, o representante provado autoriza por ela.
CUSTODY_COMPANY_PACKAGE_FORMAT = "unifokal/custody-authorization@3"
_COMPANY_EVENT_TYPE = "unifokal/custody-authorization-event@3"
_COMPANY_CANONICAL_VERSION = 3
_EVENT_TYPE = "unifokal/custody-authorization-event@2"
# o registro da autorizacao do HISTORICO do cadastro positivo leva o prazo dentro do canonico
# assinado (`@4`, so o primeiro evento de um pacote CPF); consulta depois do prazo reprova (Decreto 9.936, art. 8).
_HISTORY_EVENT_TYPE = "unifokal/custody-authorization-event@4"
_HISTORY_CANONICAL_VERSION = 4
_STATE_TYPE = "unifokal/custody-authorization-state@2"
_CANONICAL_VERSION = 2
# O evento `@1` gravado antes de 2026-10-18 (assinado e encadeado, nunca reescrito): aceito so na leitura, por
# evento, ao lado do `@2` (estudo rg1m, A5, regra R4). O pacote e o estado sao sempre `@2`.
LEGACY_CUSTODY_EVENT_TYPE = "unifokal/custodia-autorizacao-evento@1"
LEGACY_CUSTODY_EVENT_VERSION = 1
_GENESIS_PREV = "0" * 64
_SUBJECT_COMMITMENT_DOMAIN = "unifokal/custodia/v1|cpf|"
_COMPANY_SUBJECT_COMMITMENT_DOMAIN = "unifokal/custody/v3|cnpj|"
_REPRESENTATIVE_COMMITMENT_DOMAIN = "unifokal/custody/v3|representative_cpf|"
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
_ISO_DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


class ConsultationAuthorizationProofResult(TypedDict):
    valid: bool
    errors: list[str]
    authorization_id: Optional[str]
    environment: Optional[str]
    retained_until: Optional[str]
    last_consulted_on: Optional[str]
    consultation_count: Optional[int]
    revoked: Optional[bool]
    subject_matches: Optional[bool]
    representative_matches: Optional[bool]


def _load_ed25519() -> Any:
    try:
        from cryptography.exceptions import InvalidSignature  # noqa: F401
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: F401
    except ImportError as exc:  # o ramo e provado por teste com o import sabotado
        raise ImportError(
            "A verificacao offline da custodia precisa do pacote `cryptography` (>= 42). "
            "Instale o extra: pip install 'unifokal[crypto]' (ou pip install 'cryptography>=50')."
        ) from exc
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    return Ed25519PublicKey, InvalidSignature


def verify_ed25519(public_key_b64: str, message: Union[str, bytes], signature_b64: str) -> bool:
    """Ed25519 puro (RFC 8032) sobre os bytes UTF-8 da mensagem. Chave crua de 32 bytes, assinatura de 64."""
    public_key_cls, invalid_signature = _load_ed25519()
    try:
        raw = base64.b64decode(public_key_b64, validate=True)
        sig = base64.b64decode(signature_b64, validate=True)
    except (binascii.Error, ValueError, TypeError):
        return False
    if len(raw) != 32 or len(sig) != 64:
        return False
    data = message.encode("utf-8") if isinstance(message, str) else bytes(message)
    try:
        public_key_cls.from_public_bytes(raw).verify(sig, data)
        return True
    except (invalid_signature, ValueError):
        return False


def consultation_subject_commitment(cpf: str, salt_b64: str) -> str:
    """O compromisso do titular: HMAC-SHA256(chave = sal, msg = dominio + 11 digitos), em hex."""
    digits = re.sub(r"\D", "", cpf)
    salt = base64.b64decode(salt_b64)
    return hmac.new(salt, (_SUBJECT_COMMITMENT_DOMAIN + digits).encode("utf-8"), hashlib.sha256).hexdigest()


def consultation_company_commitment(cnpj: str, salt_b64: str) -> str:
    """O compromisso da empresa (variante PJ): HMAC-SHA256(chave = sal, msg = dominio + CNPJ de 14 posicoes)."""
    canonical = re.sub(r"[^0-9A-Z]", "", cnpj.upper())
    salt = base64.b64decode(salt_b64)
    return hmac.new(salt, (_COMPANY_SUBJECT_COMMITMENT_DOMAIN + canonical).encode("utf-8"), hashlib.sha256).hexdigest()


def consultation_representative_commitment(cpf: str, salt_b64: str) -> str:
    """O compromisso do representante (variante PJ): HMAC-SHA256(chave = sal dele, msg = dominio + 11 digitos)."""
    digits = re.sub(r"\D", "", cpf)
    salt = base64.b64decode(salt_b64)
    return hmac.new(salt, (_REPRESENTATIVE_COMMITMENT_DOMAIN + digits).encode("utf-8"), hashlib.sha256).hexdigest()


def _is_iso_date(value: Any) -> bool:
    if not isinstance(value, str) or not _ISO_DATE_RE.fullmatch(value):
        return False
    try:
        _dt.date.fromisoformat(value)
        return True
    except ValueError:
        return False


def _same_hex(a: Any, b: Any) -> bool:
    return (
        isinstance(a, str)
        and isinstance(b, str)
        and bool(_SHA256_HEX_RE.fullmatch(a))
        and bool(_SHA256_HEX_RE.fullmatch(b))
        and a == b
    )


def _parse_object(text: str) -> Optional[dict[str, Any]]:
    try:
        value = json.loads(text)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _is_int(value: Any) -> bool:
    # bool e subclasse de int em Python; no JSON do pacote ele nunca e um numero.
    return isinstance(value, int) and not isinstance(value, bool)


def _is_history_registered(body: dict[str, Any]) -> bool:
    """O registro `@4` do escopo `credit_history`, com o prazo assinado."""
    reg = body.get("registered")
    return (
        body.get("type") == _HISTORY_EVENT_TYPE
        and body.get("v") == _HISTORY_CANONICAL_VERSION
        and body.get("kind") == "registered"
        and isinstance(reg, dict)
        and reg.get("scope") == "credit_history"
        and (reg.get("access_valid_until") is None or _is_iso_date(reg.get("access_valid_until")))
        and isinstance(reg.get("access_until_relationship_end"), bool)
    )


def verify_consultation_authorization_proof(
    package: Any,
    *,
    cpf: Optional[str] = None,
    subject_salt: Optional[str] = None,
    cnpj: Optional[str] = None,
    representative_cpf: Optional[str] = None,
    representative_salt: Optional[str] = None,
    pinned_keys: Optional[Union[list[dict[str, str]], tuple[dict[str, str], ...]]] = None,
) -> ConsultationAuthorizationProofResult:
    """Confere o pacote de prova da custodia, OFFLINE. Nunca levanta por pacote torto: devolve
    valid=False com o codigo do que falhou (a unica excecao e a falta do pacote `cryptography`).

    `cpf` confere o titular e exige `subject_salt`: o `subject.salt` (base64) da ABERTURA DO TITULAR
    que o painel entrega a quem informa o CPF. O sal nunca vem no pacote."""
    _load_ed25519()
    errors: list[str] = []
    out: ConsultationAuthorizationProofResult = {
        "valid": False,
        "errors": errors,
        "authorization_id": None,
        "environment": None,
        "retained_until": None,
        "last_consulted_on": None,
        "consultation_count": None,
        "revoked": None,
        "subject_matches": None,
        "representative_matches": None,
    }
    pinned = tuple(pinned_keys) if pinned_keys is not None else CUSTODY_PUBLIC_KEYS
    if not isinstance(package, dict):
        errors.append("package_not_object")
        return out
    p = package
    # O formato decide o tipo de titular; nunca o envelope (que ninguem assina).
    company = p.get("format") == CUSTODY_COMPANY_PACKAGE_FORMAT
    expected_kind = "cnpj" if company else "cpf"
    if p.get("format") != CUSTODY_PACKAGE_FORMAT and not company:
        errors.append("format_unknown")
    if p.get("algorithm") != "Ed25519":
        errors.append("algorithm_unknown")
    env = p.get("environment") if p.get("environment") in ("sandbox", "production") else None
    if env is None:
        errors.append("environment_unknown")
    out["environment"] = env
    out["authorization_id"] = p.get("authorization_id") if isinstance(p.get("authorization_id"), str) else None
    events = p.get("events") if isinstance(p.get("events"), list) else []
    if len(events) == 0:
        errors.append("events_missing")

    def pinned_key_for(key_id: Any, instant: Optional[str]) -> Optional[dict[str, str]]:
        for k in pinned:
            if k.get("key_id") == key_id and k.get("environment") == env:
                if instant is not None and instant < k.get("not_before", ""):
                    return None
                return k
        return None

    prev = _GENESIS_PREV
    registered: Optional[dict[str, Any]] = None
    chain_retained: Optional[str] = None
    revoked_seen = False
    revoked_on: Optional[str] = None
    history_term: Optional[str] = None
    for i, ev in enumerate(events):
        tag = f"event_{i + 1}"
        if not isinstance(ev, dict) or not isinstance(ev.get("canonical"), str):
            errors.append(f"{tag}_malformed")
            continue
        canonical: str = ev["canonical"]
        body = _parse_object(canonical)
        if body is None or not (
            (body.get("type") == _EVENT_TYPE and body.get("v") == _CANONICAL_VERSION)
            or (body.get("type") == LEGACY_CUSTODY_EVENT_TYPE and body.get("v") == LEGACY_CUSTODY_EVENT_VERSION)
            or (
                company
                and i == 0
                and body.get("type") == _COMPANY_EVENT_TYPE
                and body.get("v") == _COMPANY_CANONICAL_VERSION
                and body.get("kind") == "registered"
            )
            or (not company and i == 0 and _is_history_registered(body))
        ):
            errors.append(f"{tag}_canonical_invalid")
            continue
        if not _same_hex(_sha256_hex(canonical), ev.get("entry_sha256")):
            errors.append(f"{tag}_hash_mismatch")
        if body.get("seq") != i + 1 or ev.get("seq") != i + 1:
            errors.append(f"{tag}_sequence_broken")
        if body.get("authorization_id") != out["authorization_id"]:
            errors.append(f"{tag}_authorization_mismatch")
        if not _same_hex(body.get("prev_sha256"), prev):
            errors.append(f"{tag}_chain_broken")
        occurred = body.get("occurred_at") if isinstance(body.get("occurred_at"), str) else None
        key = pinned_key_for(ev.get("key_id"), occurred)
        if key is None:
            errors.append(f"{tag}_key_not_pinned")
        elif not isinstance(ev.get("signature"), str) or not verify_ed25519(key["public_key"], canonical, ev["signature"]):
            errors.append(f"{tag}_signature_invalid")
        kind = body.get("kind")
        consulted_on = body.get("consulted_on")
        if revoked_seen and not (
            kind == "consulted" and revoked_on is not None and _is_iso_date(consulted_on) and consulted_on <= revoked_on
        ):
            errors.append(f"{tag}_after_revocation")
        if i == 0:
            if kind != "registered" or not isinstance(body.get("registered"), dict):
                errors.append("first_event_not_registered")
            else:
                registered = body["registered"]
                if registered.get("environment") != env:
                    errors.append("registered_environment_mismatch")
                if registered.get("subject_kind") != expected_kind:
                    errors.append("registered_subject_kind_mismatch")
                chain_retained = registered.get("retained_until") if isinstance(registered.get("retained_until"), str) else None
                if body.get("type") == _HISTORY_EVENT_TYPE and registered.get("access_until_relationship_end") is not True:
                    term = registered.get("access_valid_until")
                    history_term = term if isinstance(term, str) else None
                    if history_term is None:
                        errors.append("registered_term_missing")
        elif kind == "registered":
            errors.append(f"{tag}_registered_twice")
        elif kind == "consulted":
            after = body.get("retained_until_after")
            if not _is_iso_date(after) or not _is_iso_date(body.get("consulted_on")):
                errors.append(f"{tag}_consultation_invalid")
            else:
                if chain_retained is not None and after < chain_retained:
                    errors.append(f"{tag}_retention_shortened")
                chain_retained = chain_retained if chain_retained is not None and chain_retained > after else after
                if history_term is not None and body["consulted_on"] > history_term:
                    errors.append(f"{tag}_after_term")
        elif kind == "revoked":
            if not revoked_seen:
                revoked_seen = True
                if _is_iso_date(body.get("revoked_on")):
                    revoked_on = body["revoked_on"]
                else:
                    errors.append(f"{tag}_revocation_invalid")
        else:
            errors.append(f"{tag}_kind_unknown")
        prev = ev.get("entry_sha256") if isinstance(ev.get("entry_sha256"), str) else ""

    st = p.get("state") if isinstance(p.get("state"), dict) else None
    state = _parse_object(st["canonical"]) if st is not None and isinstance(st.get("canonical"), str) else None
    if st is None or state is None or state.get("type") != _STATE_TYPE or state.get("v") != _CANONICAL_VERSION:
        errors.append("state_invalid")
    else:
        exported = state.get("exported_at") if isinstance(state.get("exported_at"), str) else None
        key = pinned_key_for(st.get("key_id"), exported)
        if key is None:
            errors.append("state_key_not_pinned")
        elif not isinstance(st.get("signature"), str) or not verify_ed25519(key["public_key"], st["canonical"], st["signature"]):
            errors.append("state_signature_invalid")
        if state.get("authorization_id") != out["authorization_id"]:
            errors.append("state_authorization_mismatch")
        if state.get("environment") != env:
            errors.append("state_environment_mismatch")
        if not _same_hex(state.get("chain_head_sha256"), prev):
            errors.append("state_head_mismatch")
        if not _is_int(state.get("chain_length")) or state.get("chain_length") != len(events):
            errors.append("state_length_mismatch")
        retained = state.get("retained_until") if _is_iso_date(state.get("retained_until")) else None
        if retained is None:
            errors.append("state_retention_invalid")
        elif chain_retained is not None and retained < chain_retained:
            errors.append("state_retention_shortened")
        # Campo AUSENTE conta como "nao nulo" (a mesma leitura das outras duas implementacoes): o
        # canonico do estado sempre carrega `revoked_at`, e sumir com ele e adulteracao.
        if ("revoked_at" not in state or state["revoked_at"] is not None) != revoked_seen:
            errors.append("state_revocation_mismatch")
        if (
            registered is not None
            and _is_int(state.get("retention_years"))
            and _is_int(registered.get("retention_years"))
            and state["retention_years"] < registered["retention_years"]
        ):
            errors.append("state_retention_years_shortened")
        out["retained_until"] = retained
        out["last_consulted_on"] = state.get("last_consulted_on") if isinstance(state.get("last_consulted_on"), str) else None
        out["consultation_count"] = state.get("consultation_count") if _is_int(state.get("consultation_count")) else None
        out["revoked"] = state.get("revoked_at") is not None

    subject = p.get("subject") if isinstance(p.get("subject"), dict) else None
    if subject is None or subject.get("kind") != expected_kind or not isinstance(subject.get("commitment"), str):
        errors.append("subject_invalid")
    elif registered is not None and subject["commitment"] != registered.get("subject_commitment"):
        errors.append("subject_commitment_mismatch")
    if company:
        rep = subject.get("representative") if subject is not None and isinstance(subject.get("representative"), dict) else None
        if rep is None or rep.get("kind") != "cpf" or not isinstance(rep.get("commitment"), str):
            errors.append("representative_invalid")
        elif registered is not None and rep["commitment"] != registered.get("representative_commitment"):
            errors.append("representative_commitment_mismatch")
    # O documento do titular tem de ser do tipo do pacote: CPF num @3, ou CNPJ num @2, e pergunta errada.
    doc = cnpj if company else cpf
    if (cpf if company else cnpj) is not None or (not company and representative_cpf is not None):
        errors.append("subject_kind_mismatch")
    if doc is not None:
        if not isinstance(subject_salt, str) or subject_salt == "":
            errors.append("subject_salt_missing")
        elif registered is not None and isinstance(registered.get("subject_commitment"), str):
            # O titular e decidido pelo compromisso ASSINADO do registro, nunca pelo envelope `subject`.
            try:
                recomputed = (
                    consultation_company_commitment(doc, subject_salt) if company else consultation_subject_commitment(doc, subject_salt)
                )
            except (binascii.Error, ValueError):
                recomputed = ""
            out["subject_matches"] = _same_hex(recomputed, registered["subject_commitment"])
    if company and representative_cpf is not None:
        if not isinstance(representative_salt, str) or representative_salt == "":
            errors.append("representative_salt_missing")
        elif registered is not None and isinstance(registered.get("representative_commitment"), str):
            try:
                recomputed_rep = consultation_representative_commitment(representative_cpf, representative_salt)
            except (binascii.Error, ValueError):
                recomputed_rep = ""
            out["representative_matches"] = _same_hex(recomputed_rep, registered["representative_commitment"])

    out["valid"] = len(errors) == 0
    return out
