"""Tipos publicos do SDK: subset A MAO do openapi.json da API (espelho 1:1 do types.ts
do SDK TypeScript). Python 3.10: obrigatorio vs opcional expresso pelo padrao base total=True +
subclasse total=False, que o gate reflete via __required_keys__/__optional_keys__.

Forward-compat declarada no golden vira regra de tipo: `modules`/`checks` abertos e
`event`/`status` de webhook tipados como str (os valores CONHECIDOS ficam nos Literals Known*):
valor novo do servidor nunca vira crash no cliente.
"""
from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional, TypedDict, Union

# ── Enums fechados do golden ─────────────────────────────────────────────────
Environment = Literal["sandbox", "production"]
SessionStatus = Literal["requires_input", "processing", "completed", "expired"]
VerificationLinkStatus = Literal["pending", "opened", "consumed", "expired", "revoked"]
LinkCreatedVia = Literal["api", "dashboard"]
UndeliveredEventType = Literal[
    "completed", "blocked", "failed", "pending", "monitoring", "test", "pix_device_revoked",
    "subject_erased",
    # PLD/FT: o aviso pld.alert.created que nao chegou ao seu servidor (a chave e o resource_id).
    "pld_alert_created",
    "passkey_bound", "passkey_revoked", "act_rejected",
    # O aviso por etapa de que o link hospedado foi aberto (resgatado) pela pessoa.
    "verification_link_claimed",
    # Autenticacao do usuario final: os fatos de um usuario da sua autenticacao.
    "user_created", "user_updated", "user_deleted", "user_locked", "user_unlocked",
    "user_face_reenroll_authorized", "user_face_reenrolled",
    "auth_suspicious_sign_in", "auth_refresh_reuse_detected", "auth_compromised_password",
    # O pagamento por biometria (a chave e o resource_id <pxp_id>:<evento>).
    "pix_payment_succeeded", "pix_payment_failed", "pix_payment_expired", "pix_payment_refunded",
    # As contas de destino do pagamento por biometria (a chave e o resource_id <pxr_id>:<evento>).
    "pix_destination_available", "pix_destination_revoked",
    # A assinatura qualificada ICP-Brasil (a chave e o resource_id <esq_id>:<evento>).
    "esignature_qualified_signed", "esignature_qualified_failed", "esignature_qualified_expired",
    # A titularidade de conta por Pix de um centavo (a chave e o resource_id <pxo_id>:<evento>, :<tentativa> no expired).
    "pix_ownership_matched", "pix_ownership_mismatched", "pix_ownership_expired", "pix_ownership_unresolved",
    "pix_ownership_refunded", "pix_ownership_review_required",
    # A validacao de conta de destino (a chave e o resource_id <bac_id>:<evento>).
    "bank_account_check_valid", "bank_account_check_invalid", "bank_account_check_inconclusive",
    # Os fatos do motor de credito fora da verificacao (a chave e o resource_id, o id do evento).
    "credit_desk_case_opened", "credit_desk_case_assigned", "credit_desk_case_claimed",
    "credit_desk_case_decided", "credit_desk_case_expired", "credit_desk_case_sla_breached",
    "credit_review_requested", "credit_review_resolved", "credit_policy_activated",
    "credit_policy_rolled_back", "credit_policy_experiment_started", "credit_policy_experiment_paused",
    "credit_policy_experiment_ended", "credit_desk_case_released", "credit_policy_experiment_resumed",
    "credit_notification_triggered",
    # os fatos de uma conexao de Open Finance.
    "open_finance_completed", "open_finance_failed", "open_finance_declined", "open_finance_revoked",
    # O fechamento de um caso de fraude (a chave e o resource_id <fcs_id>:fraud_case_closed:<sequencia>).
    "fraud_case_closed",
    # O estado da comunicacao ao Coaf transmitida pela UNIFOKAL (a chave e o resource_id <pldf_id>:r<rodada>:<estado>).
    "pld_filing_updated",
    # O bloqueio de um IP na sua organizacao por abuso repetido no seu flow, e a liberacao dele
    # (a chave e o resource_id <ipb_id>:<evento>; network.ip_blocked e network.ip_unblocked).
    "ip_blocked", "ip_unblocked",
    # O aviso do monitoramento continuo de credito (verification.credit_monitoring).
    "credit_monitoring",
    # A redecisao da politica de carteira com outra decisao (verification.credit_portfolio).
    "credit_portfolio",
]
CapabilityModuleStatus = Literal["available", "coming_soon"]
CapabilityDecision = Literal["decisive", "informational"]
CapabilitiesPricing = Literal["list", "contract"]
RiskLevel = Literal["low", "medium", "high"]
Recommendation = Literal["approve", "review", "decline"]
TransactionType = Literal[
    "deposit", "withdraw", "bet", "bet_profit", "bet_loss", "transfer", "payment", "settlement", "reversal",
    "refund", "chargeback", "chargeback_reversal",
]
# Motivo da disputa, obrigatorio no chargeback. So "fraud" vira rotulo e conta para a disputa em serie.
DisputeReason = Literal["fraud", "not_received", "not_as_described", "duplicate", "subscription_canceled", "other"]
TransactionStatus = Literal["pending", "confirmed", "failed"]
TransactionMethod = Literal["pix", "ted", "boleto", "card", "internal"]
# PLD/FT: o codigo de atividade do perfil CDD, a classe de risco do cliente e o aviso de alerta.
PldActivityCodeKind = Literal["cnae", "cbo"]
PldRiskClass = Literal["low", "medium", "high"]
PldAlertSeverity = Literal["medium", "high", "critical"]
PldAlertKind = Literal["analysis", "objective", "unsc"]
TransactionDirection = Literal["in", "out"]
# Finalidade do Pix, so com method "pix". Com withdrawal (Pix Saque), change (Pix Troco) ou
# smart_transfer (Transferencia Inteligente) a ordem nao se retem e o gate nunca devolve review.
PixPurpose = Literal["standard", "withdrawal", "change", "smart_transfer"]
TransactionInstrumentKind = Literal["card", "account", "wallet", "pix_key"]
# Os blocos `decision` (flow com `conta`) e `policy` (flow com `pep_sanctions` ou
# `betting_barred`) da 201. `reasons` NAO e Literal: a lista e aberta.
# review: so no reward_claim ligado a outro resgate da campanha, com a revisao ligada no painel.
AccountVerdict = Literal["allow", "step_up", "review", "deny"]
SessionPolicySource = Literal["flow", "session", "session_inherited"]
BettingPolicySource = Literal["flow", "session", "session_inherited", "unresolved"]

# ── Enums ABERTOS (o contrato promete "ignore o que nao conhecer") ───────────
# "consent_declined" (Credencia Serpro/SENATRAN 9383/2026): recusa de consentimento na tela de
# introducao do widget. NUNCA reprovacao/fraude, desfecho NEUTRO e TERMINAL, billable=false.
KnownVerificationStatus = Literal[
    "pending", "approved", "denied", "blocked", "failed", "review", "consent_declined"
]
KnownWebhookEventType = Literal[
    "verification.completed",
    "verification.blocked",
    "verification.failed",
    "verification.pending",
    "verification.monitoring",
    "verification.test",
    "verification.pix_device_revoked",
    "verification.subject_erased",
    # Eventos da prova de humano (passkey do titular, ato recusado).
    "passkey.bound",
    "passkey.revoked",
    "act.rejected",
    # O link hospedado foi aberto (resgatado) pela pessoa. O nome publico e este.
    "verification.verification_link_claimed",
    # O monitoramento continuo de credito viu uma mudanca no titular (o data e a verificacao filha do ciclo).
    "verification.credit_monitoring",
    # A politica de carteira redecidiu o titular com outra decisao (o data e a verificacao filha do ciclo).
    "verification.credit_portfolio",
]
# Os eventos que viajam no WebhookEnvelope (o data e uma verificacao). Os tres da prova de humano tem
# envelope proprio (PasskeyWebhookEnvelope, ActRejectedWebhookEnvelope).
VerificationWebhookEventType = Literal[
    "verification.completed",
    "verification.blocked",
    "verification.failed",
    "verification.pending",
    "verification.monitoring",
    "verification.test",
    "verification.pix_device_revoked",
    "verification.subject_erased",
    "verification.verification_link_claimed",
    "verification.credit_monitoring",
    "verification.credit_portfolio",
]
PasskeyWebhookEventType = Literal["passkey.bound", "passkey.revoked"]
#: Os quatro eventos do pagamento por biometria: na webhook_url da criacao pela API ou, no pagamento da sessao do widget, no webhook do flow da sessao.
#: `pix_payment.refunded` chega so quando a instituicao iniciadora informa a devolucao do pedido; a devolucao feita no banco nao gera este evento.
PixPaymentWebhookEventType = Literal[
    "pix_payment.succeeded", "pix_payment.failed", "pix_payment.expired", "pix_payment.refunded"
]
#: Os dois eventos da conta de destino, na `webhook_url` da chamada que cadastrou a conta (`pix_destinations.create` ou o `destination` de `pix_payments.create`); conta sem endereco adota o da primeira chamada da API que a usar (nunca em todo endpoint da organizacao).
PixDestinationWebhookEventType = Literal["pix_destination.available", "pix_destination.revoked"]
#: os eventos do Bloqueio de IP suspeito e os vocabularios fechados do objeto ip_block.
IpBlockWebhookEventType = Literal["network.ip_blocked", "network.ip_unblocked"]
#: block = rede recusada ate expires_at; challenge = faixa compartilhada (NAT de operadora, iCloud Private Relay), so
#: prova de trabalho, nunca recusa. Nao bloqueie do seu lado um endereco com challenge.
IpBlockAction = Literal["block", "challenge"]
IpBlockClass = Literal["benign", "recon", "auth_abuse", "exploitation", "anonymizer"]
IpBlockReason = Literal[
    "house_ban",
    "org_ban",
    "community_blocklist",
    "drop_list",
    "tor_exit",
    "anonymous_network_label",
    "vendor_proxy",
    "vendor_vpn",
    "vendor_recent_abuse",
    "hosting_network",
    "otp_failures",
    "attempt_limit_refusals",
    "liveness_failures",
    "session_burst",
    "shared_range_challenge",
    "allowlisted",
]
PasskeyWebhookStatus = Literal["active", "revoked"]

#: O modulo `passive_liveness` (B-L1): os vocabularios fechados do bloco publico.
PassiveLivenessStatus = Literal["approved", "declined", "recapture", "review"]
PassiveLivenessBand = Literal["real", "ambiguous", "spoof"]
PassiveLivenessEvidenceLevel = Literal["sequence", "single_image"]
PassiveLivenessMatchStatus = Literal["match", "no_match", "not_requested", "unavailable"]
PassiveLivenessWarningCode = Literal[
    "no_face_detected",
    "multiple_faces",
    "low_face_quality",
    "presentation_attack",
    "liveness_ambiguous",
    "face_mismatch",
    "match_reference_missing",
    "single_image_evidence",
    "face_in_blocklist",
]
PassiveLivenessWarningSeverity = Literal["error", "warning", "info"]
PasskeyBoundBy = Literal["registration", "presence", "existing_key", "reject"]
PasskeyAssurance = Literal["identity", "presence"]
PasskeyRevokeReason = Literal["dashboard", "erasure", "recovery"]


class ErrorEnvelope(TypedDict):
    """Todo erro da API tem exatamente esta forma. error e codigo estavel; message nao e contrato."""

    error: str
    message: str


class MonitoringOption(TypedDict):
    enabled: bool


class SessionPolicyOverride(TypedDict, total=False):
    allow_pep: bool
    allow_betting_ban: bool
    ubo_max_paid_nodes: int


class TransactionDevice(TypedDict, total=False):
    ip: str
    fingerprint: str


class TransactionInstrument(TypedDict):
    """Instrumento de pagamento como chave OPACA (token do seu PSP ou HMAC seu). Nunca o numero do
    cartao: forma de cartao, CPF, CNPJ, e-mail, telefone ou chave Pix volta 422 pii_shaped_value."""

    kind: TransactionInstrumentKind
    ref: str


class _TransactionEventReq(TypedDict):
    type: TransactionType
    amount_cents: int


class TransactionEvent(_TransactionEventReq, total=False):
    currency: str
    external_id: str
    occurred_at: str
    status: TransactionStatus
    settles: str
    # O external_id da transacao ORIGINAL, obrigatorio em refund, chargeback e chargeback_reversal (proibido nos
    # outros tipos), do MESMO reference_id da chamada. Nao liquida a original.
    relates_to: str
    # O motivo da disputa, obrigatorio no chargeback e proibido nos outros tipos.
    dispute_reason: DisputeReason
    method: TransactionMethod
    # So com method "pix"; com outro metodo ou sem metodo e 400 validation_error.
    pix_purpose: PixPurpose
    counterparty_ref: str
    # A contraparte e OUTRO titular do seu proprio cadastro: counterparty_ref e entao o reference_id dele.
    # Exige counterparty_ref (sem ele e 400 validation_error). Padrao False.
    counterparty_is_subject: bool
    device: TransactionDevice
    # PLD/FT: a operacao foi em ESPECIE (dinheiro vivo). Padrao False; so vale quando voce o preenche
    # de verdade (a politica declara que o campo e informado).
    cash: bool
    # PLD/FT: pais da contraparte, ISO 3166-1 alfa-2. Lista FECHADA: fora dela e 422
    # counterparty_country_invalid, com o indice do evento na frase e nunca o valor.
    counterparty_country: str
    direction: TransactionDirection
    instrument: TransactionInstrument


class PldActivityCode(TypedDict):
    # CNAE para empresa, CBO para pessoa.
    kind: PldActivityCodeKind
    code: str


class PldProfile(TypedDict, total=False):
    # PLD/FT: o perfil de conhecimento do cliente (CDD). Tudo opcional; nenhum campo e documento,
    # nome ou contato. Campo fora do formato e 422 pld_profile_invalid, com o CAMPO e nunca o valor; o
    # bloco num flow sem pld_risk (sessao) ou sem pld_monitor (ingestao) e 422 pld_profile_not_supported.
    monthly_capacity_cents: int
    # Patrimonio declarado, em centavos. Opcional; sem ele, a comparacao com a capacidade financeira usa
    # so a renda ou o faturamento declarados.
    net_worth_cents: int
    # Data (AAAA-MM-DD) em que o seu cliente fez a declaracao; sem ela, vale a do recebimento.
    declared_at: str
    activity_code: PldActivityCode
    legal_nature_code: str
    residence_country: str
    pep_declared: bool
    public_servant: bool
    minor: bool
    parliamentary_amendment_account: bool
    # AAAA-MM-DD, nunca no futuro.
    relationship_started_at: str
    # A classe de risco que VOCE atribuiu na sua avaliacao interna, quando ja tem uma.
    risk_class: PldRiskClass


AccountEventType = Literal[
    "login",
    "login_failed",
    "signup",
    "password_change",
    "recovery",
    "email_change",
    "sensitive_action",
    # resgate de bonus, indicacao ou cupom; saque ou retirada de saldo (sensiveis, conferem o rosto unico)
    "reward_claim",
    "withdrawal",
    # aumento de limite; destino de confianca cadastrado (sensiveis; o Gate Transacional le os dois nas 24 h
    # seguintes: features recent_limit_increase e payee_added_recently da sua regra de transacao)
    "limit_increase",
    "trusted_payee_added",
]


class _AccountEventDeviceReq(TypedDict):
    # OBRIGATORIO, e tem de ser o IP PUBLICO do usuario final. Endereco privado, de loopback ou de
    # link-local e recusado com 422 account_event_ip_not_public: sem IP nao ha impossible_travel,
    # new_country nem hosting_asn, e aceitar 127.0.0.1 seria um botao para desligar os tres.
    ip: str


class AccountEventDevice(_AccountEventDeviceReq, total=False):
    # Opcional. Enquanto o pacote juridico dos sinais de aparelho nao fechar, a resposta declara
    # `device_signals_disabled` em reasons quando o campo vem: o contrato diz o que esta ligado, e
    # qualquer mudanca e anunciada no changelog, nunca silenciosa.
    fingerprint: str
    user_agent: str


class _AccountEventReq(TypedDict):
    type: AccountEventType
    # Identificador UNICO do evento no seu sistema (1 a 255 caracteres opacos), a chave de idempotencia do
    # evento: o mesmo external_id em 600 segundos devolve a mesma resposta, e outro evento do mesmo titular
    # e sempre avaliado. Com step-up, repetir o external_id depois devolve o mesmo pedido de prova.
    external_id: str
    device: AccountEventDevice


class AccountEvent(_AccountEventReq, total=False):
    # Rotulo livre, so faz sentido com type="sensitive_action". Teto de 64.
    action: str
    # Clampado ao relogio do servidor: carimbo no futuro e ignorado.
    occurred_at: str
    # RECUSADO com 400: o campo nao tinha efeito e deixou de ser aceito. Nao envie documento nem hash
    # dele. Fica declarado so para o formato bater com o contrato (como require_geolocation).
    document_hash: None
    # VOCE declara se o e-mail da conta e de dominio descartavel. O endereco em si nunca e enviado.
    # Ausente NAO e "e-mail limpo": o sinal volta em reasons como disposable_email_unknown.
    disposable_email: bool
    # So no reward_claim, e la OBRIGATORIO: a referencia opaca da campanha (um resgate por pessoa por campanha).
    # Fora do reward_claim, 400 pelo nome. Nunca um dado pessoal (422 pii_shaped_value).
    campaign_ref: str
    # So no reward_claim, e la OBRIGATORIO: a referencia opaca do RESGATE. O mesmo claim_ref devolve o veredito
    # ja dado, mesmo depois dos 600 segundos do external_id.
    claim_ref: str
    # So no reward_claim, opcional: o fim da campanha (ISO 8601). Encurta a guarda do resgate.
    campaign_ends_at: str
    # So no trusted_payee_added, opcional: a referencia opaca do destino cadastrado, na mesma forma do
    # counterparty_ref da transacao. Fora do trusted_payee_added, 400 pelo nome. Nunca um dado pessoal nem
    # chave Pix (422 pii_shaped_value).
    counterparty_ref: str


# Escopo da autorizacao de consulta sob custodia (lista fechada): o SCR e o historico do cadastro positivo.
ConsultationScope = Literal["scr", "credit_history"]

# Lei 12.414, art. 15: a relacao do consulente com o titular.
CreditRelationship = Literal["existing", "prospective"]


class _ConsultationAuthorizationBlockReq(TypedDict):
    # SHA-256 em hex do TEXTO de autorizacao que o titular leu e aceitou. O texto em si NUNCA e enviado:
    # voce o guarda; a UNIFOKAL amarra o hash a verificacao aprovada e ao consentimento da sessao.
    text_sha256: str
    # Versao desse texto no seu sistema (1 a 64 caracteres imprimiveis).
    text_version: str
    scope: ConsultationScope


class ConsultationAuthorizationBlock(_ConsultationAuthorizationBlockReq, total=False):
    # So no escopo credit_history, e obrigatorio nele: o ultimo dia (AAAA-MM-DD) da autorizacao do historico, a
    # mesma data escrita no texto que o titular le. Ate tres meses (pessoa) ou doze (empresa) contados da criacao.
    access_valid_until: str
    # So no escopo credit_history, no lugar do access_valid_until (um dos dois): o prazo indeterminado, enquanto durar o
    # relacionamento (Decreto 9.936, art. 8, par. 2). So True, e so para conta cujo CNPJ esta na lista oficial de
    # instituicoes autorizadas pelo Banco Central; fora dela, 422 consultation_authorization_term_invalid.
    access_until_relationship_end: Literal[True]


class _CreditHistoryAuthorizationBlockReq(TypedDict):
    text_sha256: str
    text_version: str


class CreditHistoryAuthorizationBlock(_CreditHistoryAuthorizationBlockReq, total=False):
    # A segunda autorizacao, a do historico do cadastro positivo (Decreto 9.936/2019, art. 8), quando a mesma sessao
    # consulta o SCR (autorizacao em consultation_authorization, escopo scr). Sem scope; um prazo so.
    access_valid_until: str
    access_until_relationship_end: Literal[True]


# manage_account: a conta do usuario no widget (UserButton e UserProfile), com o access_token_hint como na troca.
UserAuthIntent = Literal["sign_in", "sign_up", "auto", "change_password", "manage_account"]
UserAuthLocale = Literal["pt-BR", "en-US", "es-ES"]
UserAuthChallengeMethod = Literal["S256"]


class _UserAuthBlockRequired(TypedDict):
    # Desafio PKCE S256 do SEU backend (RFC 7636): 43 caracteres base64url do SHA-256 do code_verifier, que
    # fica so com voce e volta na troca do codigo.
    code_challenge: str
    code_challenge_method: UserAuthChallengeMethod


class UserAuthBlock(_UserAuthBlockRequired, total=False):
    # Bloco da sessao de login e cadastro do usuario final: sem flow_id e sem reference_id (o flow e o ligado ao
    # login no painel, e a referencia e o id do usuario).
    intent: UserAuthIntent
    # Obrigatorio com intent "change_password" (a troca da senha de quem ja esta logado) e recusado fora dela: o
    # token de acesso de uma sessao VIVA do usuario neste ambiente. Falha nele e 422 access_token_hint_invalid.
    access_token_hint: str
    # Valor opaco seu (ate 512 caracteres), devolvido no fim.
    state: str
    locale: UserAuthLocale
    # Destino https do LINK HOSPEDADO (volta com ?code=...&state=...), EXATAMENTE um dos enderecos de retorno
    # cadastrados na autenticacao do ambiente, senao 400 return_url_not_allowed.
    return_url: str


class ForeignEntityOwner(TypedDict):
    # Beneficiario final pessoa natural declarado por voce (so o nome, 1 a 200 caracteres). Triado nas
    # listas de sancoes e de pessoas expostas politicamente; o nome fica cifrado.
    name: str


class ForeignEntityBlock(TypedDict, total=False):
    # Bloco do modulo `kyb_foreign` (empresa de fora do Brasil, sem CNPJ). Mande `lei` (o
    # identificador de entidade legal, ISO 17442, 20 caracteres) OU o par `name` e `country` (a lista
    # fechada de paises do painel), nunca os dois. OBRIGATORIO quando o flow contem o modulo (422
    # foreign_entity_required) e RECUSADO quando nao contem (422 foreign_entity_not_supported); LEI com
    # digito de controle errado e 422 foreign_entity_lei_invalid; chave desconhecida e 400
    # unknown_foreign_entity_key (no item do beneficiario, unknown_beneficial_owner_key).
    lei: str
    name: str
    # ISO 3166-1 alfa-2, lista fechada do contrato (fora dela e 400).
    country: str
    beneficial_owners: list[ForeignEntityOwner]


class _EsignatureBlockReq(TypedDict):
    # SHA-256 em hex do documento que o titular vai assinar. No nivel avancado o documento em si NUNCA e
    # enviado: voce guarda os bytes, a UNIFOKAL amarra o hash a verificacao aprovada e devolve o dossie
    # assinado (Ed25519) no webhook. No nivel qualificado e o SHA-256 do PDF que voce subiu
    # (esignature.create_document). Chave desconhecida dentro do bloco vira 400, nunca ignorada em silencio.
    document_sha256: str


class EsignatureBlock(_EsignatureBlockReq, total=False):
    # O id (esd_) do PDF enviado por POST /esignature/documents. OBRIGATORIO quando o flow tem esignature_qualified
    # (422 esignature_document_upload_required);
    # id que nao e um documento desta organizacao e ambiente e 422 esignature_document_not_found, e o mesmo
    # documento declarado com outro hash e 422 esignature_document_hash_conflict.
    document_id: str


# o bloco `credit_request` do modulo `credit_decision` (vocabularios fechados).
CreditProduct = Literal["installment_loan", "revolving", "bnpl", "rental", "payroll_loan", "refinancing", "other"]
CreditAmortization = Literal["price", "sac"]
PayrollRegime = Literal["clt", "inss", "bpc"]
DeclaredIncomeBasis = Literal["gross", "net"]


class _CreditRequestReq(TypedDict):
    # O produto pedido, o valor em centavos (1 a 100000000000) e o prazo em meses (1 a 480).
    product: CreditProduct
    amount_cents: int
    term_months: int


class CreditRequest(_CreditRequestReq, total=False):
    # Taxa mensal em pontos-base (0 a 100000); sem ela o limite sugerido nao sai.
    monthly_rate_bps: int
    # "price" (padrao) ou "sac".
    amortization: CreditAmortization
    # Soma das parcelas que a operacao substitui: obrigatorio com refinancing, recusado sem ele.
    replaced_installments_cents: int
    # Regime do consignado: obrigatorio com payroll_loan, recusado sem ele.
    payroll_regime: PayrollRegime
    # Renda mensal declarada (pessoa fisica) e a base dela (gross ou net, so junto da renda).
    declared_income_cents: int
    declared_income_basis: DeclaredIncomeBasis
    # Faturamento mensal declarado (pessoa juridica).
    declared_revenue_cents: int


# Bloco `expected_address` do modulo `address_ocr`: as 27 UFs, lista fechada do contrato.
BrUf = Literal[
    "AC", "AL", "AP", "AM", "BA", "CE", "DF", "ES", "GO", "MA", "MT", "MS", "MG", "PA",
    "PB", "PR", "PE", "PI", "RJ", "RN", "RS", "RO", "RR", "SC", "SP", "SE", "TO",
]


class _ExpectedAddressReq(TypedDict):
    # CEP que voce tem em cadastro: 8 digitos, com ou sem hifen ("01310930" ou "01310-930").
    cep: str


class ExpectedAddress(_ExpectedAddressReq, total=False):
    # UF do mesmo cadastro. Quando enviada, entra no cruzamento junto do CEP.
    uf: BrUf


# O bloco `source_input` dos cinco modulos de entrada (conselho CRM, CRO ou CRBM, chave Pix, CNPJ do
# empregador). Cada chave so com o modulo dela no flow (422 source_input_not_supported); o que voce nao mandar, o
# widget pede ao titular, e o seu valor sempre vence o dele.
class CouncilRegistry(TypedDict):
    uf: BrUf
    number: str


class DentalCouncilRegistry(TypedDict):
    uf: BrUf
    number: str
    # Sigla da inscricao, como "cd".
    category: str


class BiomedicalCouncilRegistry(TypedDict):
    # Regiao do conselho, dois digitos.
    region: str
    number: str


class PixKeyInput(TypedDict):
    # Hoje so "cpf", o unico tipo que a fonte documenta.
    type: Literal["cpf"]
    key: str


class PixPayerInput(TypedDict):
    # "cpf" ou "cnpj"; number com digito verificador valido. A cobranca do Pix de titularidade nasce travada nesse
    # documento; se um pagamento de outro CPF ou CNPJ passar, o resultado nunca casa e vai para revisao.
    type: Literal["cpf", "cnpj"]
    number: str


class SourceInput(TypedDict, total=False):
    crm: CouncilRegistry
    cro: DentalCouncilRegistry
    crbm: BiomedicalCouncilRegistry
    pix_key: PixKeyInput
    employer_cnpj: str
    pix_payer: PixPayerInput


ActCurrency = Literal["BRL"]


class _ActBlockReq(TypedDict):
    # Tipo do ato, de 1 a 40 caracteres (ex.: "pix_transfer").
    kind: str
    # Seu identificador do ato, de 1 a 255 caracteres.
    external_id: str


class ActBlock(_ActBlockReq, total=False):
    """Bloco `act` da criacao de sessao: o ATO que o titular aprova com a passkey na pagina hospedada.

    O digest da serializacao act-v1 dele entra no desafio da passkey e volta na evidencia do webhook
    (confira com verify_passkey_evidence). Chave desconhecida dentro do bloco e recusada. Espacos nas
    pontas dos textos sao removidos antes da validacao.
    """

    # Resumo exibido ao titular, de 1 a 140 caracteres.
    summary: str
    # Valor em centavos, inteiro maior ou igual a zero. Vai junto de currency.
    amount_cents: int
    currency: ActCurrency
    # Contraparte exibida ao titular, de 1 a 80 caracteres.
    counterparty: str


PixDevicePlatform = Literal["ios", "android", "web"]


class _PixDeviceBlockReq(TypedDict):
    # Identificador do aparelho gerado pelo SEU app ou servidor, de 8 a 512 caracteres.
    fingerprint: str


class PixDeviceBlock(_PixDeviceBlockReq, total=False):
    # Apelido do aparelho, de 1 a 64 caracteres.
    label: str
    platform: PixDevicePlatform


class _SessionMonitoringBlockReq(TypedDict):
    # Janela de monitoramento em horas (inteiro, minimo 1). Acima do teto: 422 window_too_long.
    window_hours: int


class SessionMonitoringBlock(_SessionMonitoringBlockReq, total=False):
    # RECUSADO com 400: o campo ainda nao e entregue, e mandar True nunca liga nada em silencio.
    require_geolocation: None


class CreateSessionRequest(TypedDict, total=False):
    # Obrigatorio, menos na sessao de login (bloco `auth`), que nunca o leva: o flow dela e o ligado ao login no
    # painel (422 flow_id_not_accepted).
    flow_id: str
    # Obrigatorio, menos na sessao de login, e e a CHAVE DE IDEMPOTENCIA da criacao (mesma org + ambiente +
    # reference_id devolve a MESMA sessao enquanto ela viver). Volta EM CLARO: nunca coloque dado pessoal. Na
    # sessao de login a referencia e o id do usuario, gerado pela UNIFOKAL (422 reference_id_not_accepted).
    reference_id: str
    # RECUSADOS com 422 email_not_accepted / phone_not_accepted: o titular digita os dois no widget.
    email: None
    phone: None
    policy: SessionPolicyOverride
    monitoring: MonitoringOption
    transaction: TransactionEvent
    transactions: list[TransactionEvent]
    # OBRIGATORIO quando o flow contem o modulo `account_gate` (422 account_event_required) e PROIBIDO
    # quando nao contem (422 account_event_not_supported). As duas recusas sao nomeadas: bloco
    # aceito-e-ignorado faria voce acreditar que instrumentou o login sem ter instrumentado.
    account_event: AccountEvent
    # Bloco `esignature` do modulo `esignature_qualified` (assinatura qualificada ICP-Brasil). OBRIGATORIO quando o flow contem
    # o modulo (422 esignature_document_required) e RECUSADO quando nao contem (422
    # esignature_not_supported), pela mesma razao do account_event. Chave desconhecida dentro do bloco e 400
    # unknown_esignature_key.
    esignature: EsignatureBlock
    # Bloco do modulo `kyb_foreign` (empresa estrangeira sem CNPJ). Veja ForeignEntityBlock.
    foreign_entity: ForeignEntityBlock
    # Bloco do modulo `authorization_custody` (custodia da autorizacao de consulta ao SCR). OBRIGATORIO
    # quando o flow contem o modulo (422 consultation_authorization_required) e RECUSADO quando nao
    # contem (422 consultation_authorization_not_supported); chave desconhecida dentro do bloco e 400
    # unknown_consultation_authorization_key.
    consultation_authorization: ConsultationAuthorizationBlock
    # A segunda autorizacao (a do historico) quando a sessao consulta o SCR e o historico. Veja CreditHistoryAuthorizationBlock.
    credit_history_authorization: CreditHistoryAuthorizationBlock
    # Autenticacao do usuario final (login, cadastro e MFA no widget). Veja UserAuthBlock.
    auth: UserAuthBlock
    # A relacao da sua empresa com o titular, como a Lei 12.414 (art. 15) exige para consultar dado de
    # credito: existing ou prospective. OBRIGATORIO quando o flow contem modulo de credito (422
    # credit_relationship_required) e RECUSADO quando nao contem (422 credit_relationship_not_supported).
    # A sua conta e o consulente e precisa de CNPJ cadastrado e verificado (422
    # credit_requester_unverified). Os modulos de credito estao em "Em breve".
    credit_relationship: CreditRelationship
    # Opcional, so False: desliga, para este titular, o monitoramento continuo de credito que o flow liga (com o
    # credit_decision). True e recusado (400 validation_error; o campo e const false no contrato): ligar por sessao pularia o aviso ao
    # titular que o widget mostra para o flow. Num flow sem o monitoramento e 422 credit_monitoring_not_in_flow.
    # Herdado no /renew. Os modulos de credito estao em "Em breve".
    credit_monitoring: Literal[False]
    # O pedido de credito do titular, so em flow com `credit_decision` (422 credit_request_required sem ele,
    # 422 credit_request_not_supported fora dele, 422 credit_request_invalid na combinacao incoerente,
    # 400 unknown_credit_request_key na chave desconhecida). Veja CreditRequest.
    credit_request: CreditRequest
    # Os dados de entrada dos modulos de conselho, chave Pix e empregador (veja SourceInput).
    source_input: SourceInput
    # Opcional, bloco do modulo `address_ocr` (comprovante de endereco): o CEP e a UF que voce ja tem
    # em cadastro. Com ele, o `data` do check responde `address_match` (match ou mismatch); sem ele,
    # `address_match` sai `unknown`, que nunca significa que bateu. So CEP e UF, nunca rua nem numero.
    # RECUSADO com 422 expected_address_not_supported quando o flow nao contem `address_ocr`; CEP
    # fora do formato ou UF fora da lista e 400.
    expected_address: ExpectedAddress
    # O ato que o titular aprova com a passkey (ver ActBlock).
    act: ActBlock
    # Bloco do modulo `pix_device` (cadastro de dispositivos Pix). OBRIGATORIO quando o flow contem o
    # modulo (422 pix_device_required), RECUSADO quando nao contem (422 pix_device_module_not_in_flow),
    # e o flow com o modulo exige reference_id (422 pix_device_reference_required).
    pix_device: PixDeviceBlock
    # Bloco do modulo `pix_payment` (pagamento por biometria no widget): valor, descricao e quem paga, opcionais.
    # RECUSADO com 422 pix_payment_module_not_in_flow sem o modulo; sem valor nem padrao no flow, 422 pix_amount_required.
    # O destino e sempre a conta padrao do flow: sem ela, 422 destination_required; revogada, destination_not_registered;
    # de terceiro ainda na carencia, destination_not_ready (os codigos da porta da API).
    pix_payment: "SessionPixPaymentBlock"
    # Bloco do modulo `session_monitor`. RECUSADO com 422 session_monitoring_not_supported quando o flow
    # nao contem o modulo. Nao confundir com `monitoring` (monitoramento cadastral).
    session_monitoring: SessionMonitoringBlock
    # PLD/FT: o perfil CDD do titular (opcional), aceito na criacao de sessao e na ingestao.
    pld_profile: PldProfile
    # Para onde o WIDGET manda o titular quando a verificacao termina (o caso do APLICATIVO NATIVO).
    # Aceita https ou o esquema PROPRIO do aplicativo (meubanco://kyc/pronto); http e os esquemas que o
    # navegador interpreta sozinho (javascript:, data:, blob:, file:, intent:) sao recusados com 400.
    # A volta NAO carrega desfecho, score nem nada da verificacao, nem em query nem em fragmento: quem
    # conta o que aconteceu e o WEBHOOK. Ausente = ninguem e redirecionado. Teto de 2048 chars.
    return_url: str
    # Rotulo SEU para a origem da jornada (a campanha, o canal, a tela de onde a pessoa veio). De 1 a
    # 64 caracteres entre letras, digitos, ponto, sublinhado, dois-pontos e hifen, comecando por letra
    # ou digito (LIMITS["ORIGIN_TAG_PATTERN"]): e-mail e URL nao cabem, de proposito. Nunca coloque
    # dado pessoal aqui. Volta EXATO no 201 e no data.origin_tag do webhook; a sessao renovada pelo
    # widget herda o valor. Junto do bloco de transacao e recusado com 422 origin_tag_not_supported.
    origin_tag: str
    # O face_token (fct_ + 26 caracteres) guardado de um resultado do unique_face ou do Token de rosto. Num flow
    # com face_reauth a selfie nova e comparada com os rostos aprovados que carregam o token (data.token_match),
    # em vez da matricula do reference_id. Fora de flow com face_reauth: 422 face_token_requires_face_reauth.
    face_token: str
    # Ate 20 pares de texto SEUS (pedido, filial, canal) que voltam EXATOS no data.metadata do webhook.
    # Chave de 1 a 40 caracteres (LIMITS["METADATA_KEY_PATTERN"]), valor de 1 a 500. Nunca decide nada.
    # Nunca coloque dado pessoal: valor com forma de CPF, CNPJ, e-mail, telefone ou chave Pix e 422
    # pii_shaped_value.
    metadata: dict[str, str]


class _CreateLinkRequestReq(TypedDict):
    flow_id: str
    # OBRIGATORIO (1 a 255 caracteres), como na sessao. Volta EM CLARO: nunca coloque dado pessoal.
    reference_id: str


class _LinkActBlockReq(TypedDict):
    # Tipo do ato, de 1 a 40 caracteres.
    kind: str


class LinkActBlock(_LinkActBlockReq, total=False):
    """O ato do link de CONFIRMACAO fora de banda (so com purpose "confirmation").

    `summary` obrigatorio na confirmacao; `external_id` obrigatorio pela API (pelo painel quem identifica
    o ato e o proprio link). O digest act-v1 volta em act_digest e em data.act.digest do webhook.
    """

    summary: str
    amount_cents: int
    currency: ActCurrency
    counterparty: str
    external_id: str


class WebhookAct(TypedDict):
    """O ato da sessao de prova no webhook: tipo, digest act-v1 e o seu external_id."""

    kind: str
    digest: str
    external_id: str


class WebhookPasskeyBinding(TypedDict, total=False):
    """O desfecho do vinculo da passkey, so na verificacao de um flow que vincula passkey (passkey_bind).

    bound True traz passkey_id, a chave vinculada por esta verificacao (o mesmo id do evento
    passkey.bound). bound False traz reason: verification_not_approved, not_registered ou not_eligible.
    Trate um reason desconhecido como nao vinculado.
    """

    bound: bool
    passkey_id: str
    reason: str


class WebhookStepUpOf(TypedDict):
    """A origem do step-up no webhook da sessao de prova que um gate abriu.

    source e o gate que pediu a prova, verification_id e a verificacao do gate (a do pagamento ou do
    evento de conta) e event_type e o tipo do evento. A verificacao do gate nao muda por causa da prova.
    """

    source: Literal["transaction_gate", "account_gate"]
    verification_id: Union[str, None]
    event_type: str


class CreateLinkRequest(_CreateLinkRequestReq, total=False):
    # So em flow com face_reauth (senao 422 face_token_requires_face_reauth). O face_token (fct_ + 26 caracteres)
    # guardado de um resultado do unique_face ou do Token de rosto: a selfie nova e comparada com os rostos aprovados
    # que carregam o token, no lugar da matricula do reference_id. Em producao a emissao ja recusa token sem rosto
    # aprovado (422 face_token_not_found), travado (422 face_token_locked) ou acima do teto (429 reauth_rate_limited).
    face_token: str
    # RECUSADOS com 422 email_not_accepted / phone_not_accepted.
    email: None
    phone: None
    expires_in: int
    policy: SessionPolicyOverride
    environment: Environment
    # "verification" (padrao) ou "confirmation": o pedido pontual de confirmacao fora de banda, ate 600 s,
    # um aberto por pessoa (o novo substitui o anterior) e cinco por hora. O link e transporte, nao fator.
    purpose: Literal["verification", "confirmation"]
    act: LinkActBlock
    # Bloco `esignature` do modulo `esignature_qualified`, o mesmo da criacao de sessao. Hoje o link hospedado e RECUSADO
    # para flow com assinatura ou custodia da autorizacao; o campo existe no contrato publicado.
    esignature: EsignatureBlock
    # Ate 20 pares de texto SEUS (pedido, filial, canal) que voltam EXATOS no data.metadata do webhook.
    # Chave de 1 a 40 caracteres (LIMITS["METADATA_KEY_PATTERN"]), valor de 1 a 500. Nunca decide nada.
    # Nunca coloque dado pessoal: valor com forma de CPF, CNPJ, e-mail, telefone ou chave Pix e 422
    # pii_shaped_value. A sessao que o link abre herda o mesmo metadata.
    metadata: dict[str, str]


class ReplayRequest(TypedDict, total=False):
    # Os DOIS sao opcionais e ao menos um e obrigatorio; o teto de 20 vale para a SOMA.
    verification_ids: list[str]
    # Para os eventos que NAO pertencem a uma verificacao (ex.: a revogacao de um dispositivo): o
    # resource_id que veio no proprio evento. Antes de 2026-09-20 eles nao apareciam na listagem e
    # nao tinham replay nenhum.
    resource_ids: list[str]


class _VerificationSessionReq(TypedDict):
    id: str
    flow_id: str
    environment: Environment
    reference_id: Union[str, None]
    status: SessionStatus
    expires_at: str
    created_at: str
    modules: list[str]
    livemode: bool
    expires_in: int


class _AccountDecisionStepUpReq(TypedDict):
    available: bool
    session_id: Union[str, None]


class AccountDecisionStepUp(_AccountDecisionStepUpReq, total=False):
    """Step-up com prova de humano do gate de conta.

    Sem step-up configurado no flow, available e False e session_id e None, sempre. Configurado e com
    veredito step_up, available True traz em session_id a sessao de PROVA (monte o widget com ela), valida
    por 600 segundos, e factor; com available False, reason diz por que, e voce aplica o seu proprio
    desafio. O resultado chega no webhook da sessao de prova, com data.step_up_of.
    """

    expires_at: str
    factor: StepUpFactor
    reason: StepUpReason


class AccountDecision(TypedDict):
    """Veredito do evento de conta, na mesma chamada. Presente so quando o flow tem o modulo `account_gate`.

    O resultado da verificacao continua chegando no webhook.
    """

    verdict: AccountVerdict
    # Faixa do risco do evento, em ordem crescente: low, medium, high.
    risk_level: Literal["low", "medium", "high"]
    # OBSOLETO: use risk_level. Risco do evento, de 0 a 100, arredondado em faixas de 20; sai na versao 2 da API.
    risk_score: int
    # Codigos dos motivos do veredito. Lista ABERTA: valor novo pode surgir sem subir a versao, entao
    # trate o que nao conhecer como informativo, nunca como erro.
    reasons: list[str]
    # Verificacao que guarda o dossie do evento. Sempre presente: todo evento e avaliado.
    verification_id: str
    step_up: AccountDecisionStepUp


class SessionPolicy(TypedDict, total=False):
    """Politica efetiva de compliance com que a sessao nasceu, e a origem de cada valor.

    Presente so quando o flow tem `pep_sanctions` ou `betting_barred`; cada par aparece so para o
    modulo que o flow tem. `unresolved` (so no eixo de apostas): a politica nao pode ser lida, e a
    verificacao fica pendente em vez de aprovar.
    """

    allow_pep: bool
    allow_pep_source: SessionPolicySource
    allow_betting_ban: bool
    allow_betting_ban_source: BettingPolicySource


class VerificationSession(_VerificationSessionReq, total=False):
    """Resposta 201 da criacao. O resultado da verificacao chega no seu webhook; os blocos opcionais
    `decision` e `policy` aparecem so quando o flow tem o modulo que os produz."""

    # A origem da jornada que voce mandou, EXATA. Ausente quando voce nao mandou.
    origin_tag: str
    # O metadata que voce mandou, EXATO. Ausente quando voce nao mandou.
    metadata: dict[str, str]
    # Presente so em flow com o modulo `account_gate`.
    decision: AccountDecision
    # Presente so em flow com `pep_sanctions` ou `betting_barred`.
    policy: SessionPolicy
    # Presente so em flow com `pix_payment`. False: sessao nova (201). True: retomada da cadeia do mesmo pedido
    # (200): a ultima sessao, com o status real dela e o prazo em `expires_at` e `expires_in`. Com a sessao ainda
    # aberta, responde o replay selado do `reference_id` (o 201 original, `resumed` False).
    resumed: bool


class IngestCounters(TypedDict):
    batch_id: str
    accepted: int
    duplicated: int
    batch_size: int
    first_seen_at: str


# Precedencia deny > review > step_up > allow. review = segure e analise (duvida de INTENCAO);
# step_up = peca prova (duvida de AUTENTICACAO). O allow nao gera webhook verification.completed.
GateVerdict = Literal["allow", "review", "step_up", "deny"]


# O fator da prova no step-up: a passkey, a reautenticacao facial ou os dois.
StepUpFactor = Literal["passkey", "face_reauth", "passkey_e_face_reauth"]

# Por que o step-up nao abriu. So para o SEU servidor, nunca para o titular. A lista e a mesma dos
# outros gates.
StepUpReason = Literal[
    "no_factor_enrolled",
    "factor_locked",
    "step_up_not_configured",
    "step_up_flow_not_live",
    "insufficient_credit",
    "step_up_rate_limited",
    "step_up_unavailable",
    "step_up_closed",
    "step_up_sandbox",
]


class _StepUpBlockReq(TypedDict):
    available: bool


class StepUpBlock(_StepUpBlockReq, total=False):
    """O step-up com prova de humano do Gate Transacional. Presente so quando o flow tem step-up
    configurado e o veredito e step_up. Com available True, session_id e a sessao de PROVA (monte o
    widget com ela), valida por 600 segundos, e factor diz o fator escolhido pela conta. Com available
    False, reason diz por que, e voce aplica o seu proprio desafio. O resultado da prova chega no
    webhook da sessao de prova (com data.step_up_of). Repetir o mesmo external_id devolve o mesmo
    step-up enquanto o pedido estiver aberto, e step_up_closed depois."""

    session_id: str
    expires_at: str
    factor: StepUpFactor
    reason: StepUpReason


class _GateResultReq(TypedDict):
    verdict: GateVerdict


class GateResult(_GateResultReq, total=False):
    """Veredito do Gate Transacional: a CATEGORIA, e so ela. O porque viaja no webhook assinado.
    step_up vem so em flow com step-up configurado e veredito step_up."""

    step_up: StepUpBlock


class _IngestResponseReq(TypedDict):
    id: str
    status: Literal["consumed"]
    ingest: IngestCounters


class IngestResponse(_IngestResponseReq, total=False):
    """Resposta 201 da ingestao de transacao.

    `transaction_gate` vem quando o flow contem o modulo `transaction_gate` E o evento e AVALIAVEL (movimento
    iniciado pelo titular que nao falhou). Dentro dessas duas condicoes ele vem SEMPRE, e para a
    mesma pergunta vem SEMPRE IGUAL:

      * seu RETRY do mesmo `external_id` recebe de volta o veredito da primeira vez, sem reavaliar e
        SEM uma segunda cobranca. O `external_id` e unico por ORGANIZACAO e AMBIENTE, e o veredito
        dele tambem: o mesmo `external_id` mandado por outro flow devolve o veredito ja dado;
      * no SANDBOX o gate decide tambem, de forma deterministica, pelos dois ultimos digitos de
        `amount_cents` (...13 = deny, ...07 = step_up, o resto = allow), sem gravar nada e sem
        consultar perfil ou lista de bloqueio: no sandbox o veredito sai SO do valor;
      * `step_up` e o caminho normal, nao o raro: trate os TRES ramos.
    """

    transaction_gate: GateResult


class VerificationLink(TypedDict):
    """Resposta 201 do link hospedado. token (vlt_) vem em claro UMA unica vez."""

    id: str
    environment: Environment
    flow_id: str
    reference_id: Union[str, None]
    contact_masked: Union[str, None]
    created_via: LinkCreatedVia
    created_by_member_id: Union[str, None]
    status: VerificationLinkStatus
    expires_at: str
    opened_at: Union[str, None]
    consumed_at: Union[str, None]
    session_id: Union[str, None]
    revoked_at: Union[str, None]
    created_at: str
    # "verification" (o link de sempre) ou "confirmation" (o pedido fora de banda).
    purpose: Literal["verification", "confirmation"]
    # Tipo e digest act-v1 do ato da confirmacao; None no link comum.
    act_kind: Union[str, None]
    act_digest: Union[str, None]
    url: str
    token: str
    expires_in: int
    livemode: bool


class UndeliveredWebhookEvent(TypedDict):
    event_type: UndeliveredEventType
    # None nos eventos que nao pertencem a uma verificacao; nesses o resource_id ao lado e a chave.
    verification_id: Union[str, None]
    resource_id: Union[str, None]
    reference_id: Union[str, None]
    # Host do destino desta entrega. O endereco completo do seu webhook nao volta em resposta de
    # leitura: ele aparece so para quem administra os endpoints, no painel.
    target_url: str
    status: Literal["error"]
    status_code: Union[int, None]
    attempts: int
    failed_at: Union[str, None]


class _WebhookEventListReq(TypedDict):
    data: list[UndeliveredWebhookEvent]
    page: int
    totalPages: int
    totalItems: int


class WebhookEventList(_WebhookEventListReq, total=False):
    # A resposta sem cursor (a de sempre). `next_cursor`: passe em `cursor` para seguir por cursor; opaco.
    next_cursor: Union[str, None]


class WebhookEventCursorPage(TypedDict):
    # A resposta com cursor: a pagina segue de onde a anterior parou, sem contagem. Cursor opaco.
    data: list[UndeliveredWebhookEvent]
    next_cursor: Union[str, None]
    has_more: bool


class _ReplayResultReq(TypedDict):
    resent: bool
    http_status: Union[int, None]


class ReplayResult(_ReplayResultReq, total=False):
    # Um dos dois, nunca os dois: o item volta pelo EIXO em que foi pedido.
    verification_id: str
    resource_id: str
    error: str


class ReplayResponse(TypedDict):
    results: list[ReplayResult]
    resent: int
    failed: int


class _CapabilityModuleReq(TypedDict):
    module: str
    group: str
    status: CapabilityModuleStatus
    unit_cents: int
    is_addon: bool
    requires: list[str]


class CapabilityModule(_CapabilityModuleReq, total=False):
    # Grupos de alternativas: de CADA grupo, pelo menos um modulo no mesmo flow, alem de todo o
    # `requires`. Ausente quando o modulo nao tem alternativa.
    requires_any_of: list[list[str]]
    decision: CapabilityDecision


class CapabilitiesContext(TypedDict):
    authenticated: bool
    environment: Union[Environment, None]
    livemode: Union[bool, None]
    pricing: CapabilitiesPricing


class Capabilities(TypedDict):
    api_version: Literal["v1"]
    spec_url: str
    docs_url: str
    llms_url: str
    webhook_schema_version: int
    context: CapabilitiesContext
    modules: list[CapabilityModule]


# ---- Motivo da decisao (bloco `reason_code`) --------------------------------
# 2026-09-11: o bloco passou a separar a EVIDENCIA do EFEITO dela no desfecho. Os campos antigos
# (code, module, secondary, subject_code, catalog_version, subject_message) continuam iguais; o que
# entrou foi `reasons` e `aspects`.
#
# `reason_code` continua anotado como `dict[str, Any]` de proposito, pela MESMA regra do
# `check_details`: no golden ele e `type: [object, null]` SEM `properties`, porque cresce por adicao,
# e um TypedDict fechado no lugar dele faria toda adicao compativel virar erro de type checker no
# codigo do cliente. Os TypedDicts abaixo existem para quem quiser anotar a leitura com `cast`, e
# NAO entram em SCHEMA_CLASSES (nao ha schema correspondente no golden para o gate conferir).

#: O que a razao causou no desfecho. `info` = ficou registrada e nao moveu a decisao.
ReasonOutcomeEffect = Literal["blocked", "review", "info"]

#: Grupo da razao, para agrupar a tela de revisao.
ReasonAspect = Literal["document", "biometrics", "data_validation", "fraud_signals", "channel"]


class WebhookReason(TypedDict):
    """Uma evidencia, com o efeito dela separado do codigo dela."""

    #: A evidencia. Mesmo vocabulario de `decision_reason`. ABERTO: codigo novo pode surgir.
    code: str
    outcome_effect: str
    #: Modulo de origem, ou None quando a razao nao e de um modulo.
    module: Union[str, None]
    #: Grupo, ou None quando a razao nao pertence a grupo de evidencia.
    aspect: Union[str, None]
    #: True na razao que puxou a decisao. Exatamente uma por verificacao.
    primary: bool
    #: Rotulo curto em portugues, para a SUA tela de revisao.
    display_pt: str
    #: O que fazer a seguir, em portugues. Para VOCE, nao para o titular.
    action_pt: str


class WebhookReasonCode(TypedDict, total=False):
    """Motivo da decisao.

    ATENCAO ao publico de cada campo: `subject_message` e o texto que o TITULAR leu e pode ser
    repassado a ele; `display_pt` e `action_pt` sao para VOCE e nao devem ser mostrados ao titular
    (eles nomeiam qual verificacao segurou o caso, e o titular recebe uma mensagem generica de
    proposito).
    """

    code: str
    module: Union[str, None]
    secondary: list[dict[str, str]]
    subject_code: str
    catalog_version: str
    #: Texto que o titular leu, ou None quando a decisao foi carimbada com outra versao do catalogo.
    subject_message: Union[str, None]
    #: Desde 2026-09-11. A primeira entrada e a razao que puxou a decisao.
    reasons: list[WebhookReason]
    #: Desde 2026-09-11. Indice dos codigos pelos cinco grupos, sempre com as cinco chaves.
    aspects: dict[str, list[str]]


# A finalidade do dado do flow, no data do webhook.
WebhookDataPurpose = Literal["identity", "age_assurance"]
# O grau de risco do servico na afericao de idade.
AgeRiskTier = Literal["high", "moderate"]
# O metodo que decidiu a idade na afericao de idade.
AgeMethod = Literal["facial_estimation", "document", "manual_review"]


class _WebhookDataReq(TypedDict):
    object: Literal["verification"]
    id: str
    verification_id: str
    flow_id: str
    reference_id: Union[str, None]
    # ABERTO de proposito: valor novo pode surgir sem subir schema_version.
    status: str
    score: Union[float, None]
    risk_level: Union[RiskLevel, None]
    recommendation: Union[Recommendation, None]
    decision_reason: Union[str, None]
    reason_code: Union[dict[str, Any], None]
    environment: Environment
    completed_at: Union[str, None]
    usedBalance: int
    remainingBalance: int
    checks: dict[str, str]
    # A finalidade do dado declarada no flow: identity (verificacao de identidade) ou age_assurance
    # (afericao de idade: o documento vira so o resultado de idade; as imagens seguem o prazo normal da
    # midia, 180 dias). Sempre presente, tambem no modo minimal.
    data_purpose: WebhookDataPurpose
    # True quando a verificacao leu um documento de pessoa junto de face e liveness (prova de identidade);
    # False quando conferiu o documento sem esse par. Sempre presente, tambem no modo minimal.
    identity_proven: bool


# Por que um alerta de monitoramento foi entregue sem cobranca. Lista FECHADA.
WebhookBillingWaived = Literal["above_volume", "no_credit", "rule_anomaly"]


class WebhookBilling(TypedDict):
    waived: WebhookBillingWaived


# As afirmacoes que a pessoa pode revelar uma a uma no atestado de humano verificado.
AttestationDisclosableClaim = Literal["sub", "liveness", "unique_in_service", "legal_age"]


class _WebhookAttestationReq(TypedDict):
    issued: bool


class WebhookAttestation(_WebhookAttestationReq, total=False):
    """O bloco attestation do data do webhook (atestado de humano verificado). issued vem sempre.
    Emitido (issued True): sd_jwt e o atestado SD-JWT VC compacto (format "dc+sd-jwt"), com vct, kid,
    issued_at e expires_at do token (no maximo 24 horas), reissue_until (ate quando um token novo sai
    pelo replay do webhook ou pelo painel, 180 dias desde a verificacao) e disclosable; sem chave de
    assinatura na entrega, ou com a janela encerrada, sd_jwt vem None com reason. Nao emitido (issued
    False): so reason.
    Confira o token com verify_human_attestation. reason e texto ABERTO: trate o desconhecido como
    "nao emitido"."""

    reason: Union[str, None]
    id: str
    format: Literal["dc+sd-jwt"]
    sd_jwt: Union[str, None]
    vct: str
    kid: str
    issued_at: str
    expires_at: str
    reissue_until: str
    disclosable: list[AttestationDisclosableClaim]


class WebhookData(_WebhookDataReq, total=False):
    # So no alerta do transaction_monitor: o que o reference_id identifica (subject e o titular,
    # counterparty a conta de destino, device o aparelho). Ausente em toda outra verificacao.
    reference_role: Literal["subject", "counterparty", "device"]
    # So na afericao de idade: o grau de risco do servico declarado no flow (no high so o documento vale).
    age_risk_tier: AgeRiskTier
    # So na afericao de idade: o metodo que decidiu a idade, para o seu registro de auditoria. None se
    # a idade nao decidiu.
    age_method: Union[AgeMethod, None]
    check_details: list[dict[str, Any]]
    blocklist_face_match: Union[dict[str, Any], None]
    # A origem da jornada que voce mandou na criacao da sessao, EXATA. Ausente quando voce nao
    # mandou, e na recusa de consentimento (consent_declined).
    origin_tag: str
    # O metadata que voce mandou na sessao ou no link, EXATO. Ausente quando voce nao mandou.
    metadata: dict[str, str]
    # O ato da sessao de prova (confirmacao fora de banda, ato direto ou step-up). Ausente sem ato.
    act: WebhookAct
    # "confirmation" quando a verificacao nasceu de um link de confirmacao fora de banda.
    purpose: Literal["confirmation"]
    # So em alerta de monitoramento (session_monitor ou transaction_monitor) entregue SEM cobranca: waived
    # diz o porque (rule_anomaly: a regra disparou muito acima da base da propria conta no dia; no_credit:
    # alerta de severidade alta do transacional sem saldo; above_volume: so em alerta antigo, nao ha mais
    # teto diario de alertas por conta). Ausente em toda verificacao cobrada normalmente.
    billing: WebhookBilling
    # Presente so na verificacao da sessao de prova que um gate abriu (step-up com prova de humano).
    step_up_of: WebhookStepUpOf
    # Presente so na verificacao de um flow com o modulo human_attestation, tambem no modo minimal.
    attestation: WebhookAttestation
    # Presente so na verificacao de um flow com passkey_bind, tambem no modo minimal.
    passkey_binding: WebhookPasskeyBinding
    truncated: bool
    truncated_fields: list[str]


class WebhookEnvelope(TypedDict):
    """Envelope entregue ao seu endpoint. Deduplique pelo id."""

    id: str
    schema_version: int
    # ABERTO de proposito (KnownWebhookEventType lista os conhecidos).
    event: str
    livemode: bool
    created: str
    data: WebhookData


class PldAlertDeadline(TypedDict):
    id: str
    due_at: str


class PldAlertWebhookData(TypedDict):
    """PLD/FT: o monitoramento SELECIONOU uma operacao ou situacao (Circular BCB 3.978/2020, art. 39).
    Carga MINIMA e SIGILOSA (Lei 9.613/1998, art. 11, II): nenhuma evidencia, valor ou operacao. Nao de
    ciencia ao titular; o caso completo fica no painel."""

    object: Literal["pld_alert"]
    id: str
    # O identificador do titular no SEU sistema.
    reference_id: str
    severity: PldAlertSeverity
    # analysis: pede analise no prazo; objective: comunicacao objetiva da norma; unsc: providencia imediata.
    kind: PldAlertKind
    items: list[str]
    basis: str
    selected_at: str
    deadlines: list[PldAlertDeadline]
    dashboard_path: str


class PldAlertWebhookEnvelope(TypedDict):
    """Envelope do aviso pld.alert.created. Mesma assinatura e headers dos eventos de verificacao."""

    id: str
    schema_version: int
    event: Literal["pld.alert.created"]
    livemode: bool
    created: str
    data: PldAlertWebhookData


class _PasskeyWebhookDataReq(TypedDict):
    object: Literal["passkey"]
    passkey_id: str
    # O identificador do titular no SEU sistema.
    reference_id: str
    environment: Environment
    status: PasskeyWebhookStatus
    bound_by: Union[PasskeyBoundBy, None]
    assurance: Union[PasskeyAssurance, None]
    backup_eligible: bool
    backup_state: bool
    # A chave vive so no aparelho (o contrario de backup_eligible).
    device_bound: bool
    activated_at: Union[str, None]
    # A verificacao que vinculou a chave.
    verification_id: Union[str, None]


class PasskeyWebhookData(_PasskeyWebhookDataReq, total=False):
    """Prova de humano: a passkey do titular virou ATIVA (passkey.bound) ou foi REVOGADA (passkey.revoked).
    O passkey.bound e o aviso de vinculo de autenticador que o titular deve receber por canal independente
    (NIST SP 800-63B-4, 4.1.2.1): repasse a ele."""

    # So no passkey.bound: o vinculo veio de uma recuperacao por nova prova.
    recovery: bool
    # So no passkey.revoked.
    revoked_at: Union[str, None]
    revoke_reason: Union[PasskeyRevokeReason, None]


class PassiveLivenessScore(TypedDict):
    # 0 a 100.
    score: Union[int, None]
    band: Union[PassiveLivenessBand, None]
    calibration_version: Union[str, None]
    # sequence: a sequencia de quadros chegou e a selfie foi confirmada no mesmo laudo.
    evidence_level: Union[PassiveLivenessEvidenceLevel, None]


class PassiveLivenessFace(TypedDict):
    count: Union[int, None]
    # 0 a 100.
    quality: Union[int, None]
    # [x, y, largura, altura].
    bbox: Union[list[int], None]


class PassiveLivenessMatch(TypedDict):
    status: Union[PassiveLivenessMatchStatus, None]
    # 0 a 100.
    similarity: Union[int, None]
    reference: Union[Literal["document"], None]


class PassiveLivenessWarning(TypedDict):
    code: PassiveLivenessWarningCode
    severity: PassiveLivenessWarningSeverity


class PassiveLivenessData(TypedDict):
    """Prova de vida passiva por uma selfie (modulo passive_liveness). Score e similaridade so chegam ao seu
    servidor (webhook e GET com sk_), nunca ao widget. Sem idade e sem genero."""

    # None: o laudo de que o status dependia saiu com a redacao de 180 dias (schema_version 4).
    status: Union[PassiveLivenessStatus, None]
    liveness: PassiveLivenessScore
    face: PassiveLivenessFace
    match: PassiveLivenessMatch
    warnings: list[PassiveLivenessWarning]


# ---- o bloco `data` do check `credit_decision` --------
CreditDecisionValue = Literal["approved", "review", "declined"]
# Catalogo fechado de motivos da decisao de credito (espelho do REASON_CATALOG do motor).
CreditReasonCode = Literal[
    "ineligible_age",
    "minor_requires_emancipation_proof",
    "registration_void",
    "registration_irregular",
    "identity_data_unverified",
    "company_inactive",
    "company_void",
    "bank_debt_overdue_90",
    "bank_debt_written_off",
    "bankruptcy_or_reorganization",
    "negative_record_active",
    "protest_active",
    "bank_debt_overdue_recent",
    "bounced_check",
    "income_unverified",
    "public_debt_active",
    "cadin_record_active",
    "source_unavailable",
    "source_blocked",
    "source_declined",
    "limit_not_computed",
    "income_not_corroborated",
    "income_document_inconsistent",
    "income_document_reused",
    "income_document_missing",
    "employer_inactive",
    "group_public_debt",
    "certificate_positive",
    "client_relationship_overdue",
    "uploaded_report_inconsistent",
    "positive_record_late_payments",
    "residual_income_below_minimum",
    "capacity_insufficient",
    "debt_service_high",
    "bureau_score_below_cutoff",
    "bureau_score_unavailable",
    "bureau_pd_above_cutoff",
    "bureau_sources_disagree",
    "scorecard_below_cutoff",
    "bureau_file_not_found",
    "lawsuit_as_defendant",
    "inquiries_recent_high",
    "stopped_check",
    "bureau_recommendation_negative",
    "open_finance_loans_past_due",
    "open_finance_overdraft",
    "open_finance_commitment_high",
    "open_finance_cash_flow",
    "open_finance_holder_mismatch",
    "open_finance_not_shared",
    "sanctions_listed",
    "politically_exposed_review",
    "bureau_suggested_limit_below_request",
    "matrix_outcome",
    "client_model_below_cutoff",
    "client_model_unavailable",
    "house_score_below_cutoff",
    "house_score_unavailable",
    "term_above_policy",
    "limit_above_policy",
]
# open_finance (item 176): a renda regular das contas conectadas pelo Open Finance, com a titularidade conferida.
CreditIncomeBasisSource = Literal["declared", "presumed", "documented", "open_finance"]
# skipped: o plano de fontes da politica nao consultou a fonte.
CreditSourceStatus = Literal["delivered", "not_found", "unavailable", "blocked", "declined", "skipped"]
CreditSourceOrigin = Literal[
    # client_provided: o servidor do proprio cliente.
    # court, state_tax, labor_court, public_registry: o tribunal, a fazenda estadual, a Justica do Trabalho, a lista publica.
    "bureau", "central_bank", "notary", "federal_debt", "cadin", "own_base", "account_holder_upload", "client_provided",
    "court", "state_tax", "labor_court", "public_registry", "account_holder_consent",
]


class CreditDecisionReason(TypedDict):
    code: Union[CreditReasonCode, None]
    # O motivo em portugues claro, para o titular. Sem limiar, sem peso.
    text: Union[str, None]


class CreditDecisionCapacity(TypedDict):
    income_basis_source: Union[CreditIncomeBasisSource, None]
    # Comprometimento da renda com a nova parcela, em pontos-base.
    dsr_after_bps: Union[int, None]
    # Renda livre depois da nova parcela, em centavos.
    residual_income_cents: Union[int, None]


class _CreditDecisionSourceReq(TypedDict):
    module: Union[str, None]
    # A situacao desta familia de informacao.
    status: Union[CreditSourceStatus, None]
    origin: Union[CreditSourceOrigin, None]
    base_date: Union[str, None]


class CreditDecisionSource(_CreditDecisionSourceReq, total=False):
    # a situacao da FONTE (igual em toda entrada do mesmo module); skipped = o plano de fontes da sua politica
    # nao a consultou. None em decisao gravada antes do campo.
    state: Union[CreditSourceStatus, None]
    # True quando a fonte foi de fato consultada nesta analise (respondeu ou foi perguntada e nao respondeu);
    # False quando a resposta e de uma analise anterior, e uma consulta reaproveitada dentro do prazo da familia, ou o
    # pedido nunca saiu.
    consulted: Union[bool, None]
    # o que esta analise gastou com a fonte pelo preco da sua tabela, a mesma conta de evaluation.spent_cents: o
    # preco do modulo quando a fonte respondeu nesta analise (inclusive sem dado legivel, ou reaproveitada dentro do prazo
    # da familia), o preco por documento vezes os documentos cobrados num documento do titular; 0 quando nao respondeu,
    # e de uma analise anterior ou nada foi cobrado. Some por module, nunca por entrada. A cobranca efetiva e a do
    # extrato (o sandbox nao cobra).
    price_cents: Union[int, None]


class CreditBureauScoreReading(TypedDict):
    """toda nota ou probabilidade de inadimplencia que um biro entregou a analise; o numero e do biro."""

    source_module: Union[str, None]
    score: Union[int, None]
    pd_bps: Union[int, None]
    pd_low_bps: Union[int, None]
    pd_high_bps: Union[int, None]
    horizon_months: Union[int, None]
    band: Union[str, None]
    model: Union[str, None]
    origin_name: Union[str, None]
    base_date: Union[str, None]


CreditPdHorizonClass = Literal["6m", "12m", "unknown"]
CreditPdFusionRule = Literal["max", "min", "median_upper", "priority"]


class CreditBureauPdLine(TypedDict):
    """a probabilidade de uma classe de horizonte, nomeando o UM biro cujo numero ela e."""

    horizon_class: Union[CreditPdHorizonClass, None]
    bps: Union[int, None]
    rule: Union[CreditPdFusionRule, None]
    source_module: Union[str, None]
    origin_name: Union[str, None]
    base_date: Union[str, None]
    sources_count: Union[int, None]
    dispersion_bps: Union[int, None]


class CreditBureauPd(TypedDict):
    """a probabilidade que a politica leu (read) e a escolhida em cada horizonte (classes)."""

    read: Union[CreditBureauPdLine, None]
    classes: list[CreditBureauPdLine]


CreditPlanStopReason = Literal["decided", "cost_cap", "latency_budget", "plan_complete"]
CreditPlanSkipCause = Literal["not_read", "decided", "variant_delivered", "run_if", "latency_budget", "cost_cap_reached"]


class CreditPlanSkip(TypedDict):
    module: Union[str, None]
    cause: Union[CreditPlanSkipCause, None]


class CreditEvaluation(TypedDict):
    """como rodou o plano de fontes da sua politica."""

    stages_run: Union[int, None]
    stop_reason: Union[CreditPlanStopReason, None]
    spent_cents: Union[int, None]
    cost_cap_cents: Union[int, None]
    latency_budget_ms: Union[int, None]
    skipped: list[CreditPlanSkip]


CreditExperimentArm = Literal["champion", "challenger", "challenger_1", "challenger_2", "challenger_3", "challenger_4"]


class CreditExperiment(TypedDict):
    """o braco do experimento A/B da sua politica que decidiu a analise."""

    id: Union[str, None]
    arm: Union[CreditExperimentArm, None]


CreditBureauRecommendationLevel = Literal["not_recommended", "caution", "recommended"]


class CreditBureauRecommendation(TypedDict):
    """a recomendacao de um biro; explicacao e revisao, nunca aprova, recusa ou sobe limite."""

    source_module: Union[str, None]
    level: Union[CreditBureauRecommendationLevel, None]
    origin_name: Union[str, None]
    base_date: Union[str, None]


class CreditExplanationElement(TypedDict):
    """Uma categoria de informacao que pesou num resultado da tabela de pontos da politica."""

    text: Union[str, None]
    contest: list[str]


class _CreditExplanationReasonReq(TypedDict):
    code: Union[CreditReasonCode, None]
    text: Union[str, None]
    # Como contestar o dado por tras do motivo, um texto por origem.
    contest: list[str]


class CreditExplanationReason(_CreditExplanationReasonReq, total=False):
    # Num motivo da tabela de pontos: ate tres categorias que mais pesaram, nunca os pontos nem o corte. Em
    # sanctions_listed: cada cadastro publico de sancoes que traz o nome do titular, com o orgao que o mantem.
    elements: list[CreditExplanationElement]
    # True quando o motivo recusou ou cortou o limite; None em decisao gravada antes do campo.
    adverse: Union[bool, None]


class CreditExplanationSource(TypedDict):
    origin: Union[CreditSourceOrigin, None]
    origin_name: Union[str, None]
    base_date: Union[str, None]
    contest: Union[str, None]


class CreditHolderContact(TypedDict):
    """o canal de atendimento ao titular que a sua organizacao cadastrou."""

    text: Union[str, None]
    url: Union[str, None]
    email: Union[str, None]
    phone: Union[str, None]


class CreditReviewTerms(TypedDict):
    """os termos da revisao pedida pelo titular ao consulente."""

    text: Union[str, None]
    channel: Union[CreditHolderContact, None]
    deadline_business_days: Union[int, None]


class _CreditExplanationDesk(TypedDict, total=False):
    # A origem da decisao contada ao titular (engine ou desk) e o motivo da mesa em texto claro.
    decided_by: Literal["engine", "desk"]
    desk_reason: Union[str, None]
    # Quando um banco de dados de credito respondeu a consulta: o direito de consultar de graca, no gestor, as informacoes
    # e a nota (Lei 12.414, art. 5, II). None quando nenhum respondeu ou em decisao gravada antes do campo.
    free_access: Union[str, None]
    # as categorias de informacao das fontes que responderam e que a sua politica leu (Lei 12.414, art. 5, IV).
    elements_considered: list[str]
    # o consulente (Lei 12.414, art. 2, V) e o agente financiador (CDC, art. 54-D, III).
    inquirer: Union[str, None]
    creditor: Union[str, None]
    # o texto, o canal e o prazo legal da revisao (Decreto 9.936/2019, art. 19).
    review_terms: Union[CreditReviewTerms, None]


class CreditExplanation(_CreditExplanationDesk):
    """A explicacao para o titular: por categoria de criterio, nunca a regra literal."""

    # Ate quatro motivos principais (recusa, depois revisao, depois corte do limite); a lista completa fica em reasons.
    reasons: list[CreditExplanationReason]
    sources: list[CreditExplanationSource]
    # Como o titular pede a revisao da decisao.
    review: Union[str, None]


class CreditDeskReason(TypedDict):
    """O motivo da decisao da mesa de credito, do catalogo fechado."""

    code: Union[str, None]
    text: Union[str, None]


class CreditBureauScore(TypedDict):
    """O score do biro que entrou na analise: numero do biro, rotulado como dele, nunca da UNIFOKAL."""

    source_module: Union[str, None]
    score: Union[int, None]
    scale_min: Union[int, None]
    scale_max: Union[int, None]
    pd_bps: Union[int, None]
    band: Union[str, None]
    origin_name: Union[str, None]
    base_date: Union[str, None]


# a faixa ordinal do Score UNIFOKAL (0 a 300, 301 a 500, 501 a 700, 701 a 1000); nunca um percentual de atraso.
HouseScoreBand = Literal["high_risk", "moderate_risk", "low_risk", "very_low_risk"]
# o primeiro criterio minimo para pontuar que falhou.
HouseScoreUnscoredReason = Literal["registration_void", "registry_unavailable", "no_bureau", "thin_file"]


class HouseScoreFactor(TypedDict):
    """uma caracteristica que tirou pontos do Score UNIFOKAL."""

    # O codigo da caracteristica na tabela publicada.
    code: Union[str, None]
    # A caracteristica e o atributo lido, em portugues.
    text: Union[str, None]
    points_lost: Union[int, None]
    # True quando a fonte nao entregou o fato e valeram os pontos de falta.
    missing: Union[bool, None]


class HouseScoreHelped(TypedDict):
    """uma caracteristica no melhor atributo, das de maior peso."""

    code: Union[str, None]
    text: Union[str, None]


class HouseScore(TypedDict):
    """o Score UNIFOKAL, de 0 a 1000, calculado por tabela de pontos publicada e versionada. Ordena o risco;
    nao e probabilidade de inadimplencia. Sem pontuacao, value e None e unscored_reason diz por que."""

    value: Union[int, None]
    band: Union[HouseScoreBand, None]
    # O cartao do metodo (house-pf-v1, house-pj-v1).
    version: str
    # hscard_ + sha256 do cartao.
    method_hash: str
    # Soma dos pesos das caracteristicas observadas sobre 1000, em pontos-base; None sem pontuacao.
    coverage_bps: Union[int, None]
    # Ate quatro caracteristicas que mais tiraram pontos.
    factors: list[HouseScoreFactor]
    # Ate duas caracteristicas no melhor atributo.
    helped: list[HouseScoreHelped]
    unscored_reason: Union[HouseScoreUnscoredReason, None]


class _CreditDecisionDesk(TypedDict, total=False):
    # Quem decidiu: a politica (engine) ou uma pessoa da sua equipe na mesa de credito (desk).
    decided_by: Literal["engine", "desk"]
    desk_reason: Union[CreditDeskReason, None]
    # o score do biro que entrou na analise; null quando nenhuma fonte do flow trouxe score.
    bureau_score: Union[CreditBureauScore, None]
    # toda nota ou probabilidade que um biro entregou; vazio quando nenhum entregou.
    bureau_scores: list[CreditBureauScoreReading]
    # de quem e cada probabilidade que a decisao leu; None quando nenhum biro entregou probabilidade.
    bureau_pd: Union[CreditBureauPd, None]
    # como rodou o plano de fontes; None quando a politica nao tem plano ou a analise foi fechada pela varredura
    # de reserva.
    evaluation: Union[CreditEvaluation, None]
    # o braco do experimento A/B que decidiu; None fora de experimento.
    experiment: Union[CreditExperiment, None]
    # as recomendacoes dos biros; vazio quando nenhum recomendou.
    bureau_recommendations: list[CreditBureauRecommendation]
    # a comunicacao ao titular pronta para entregar, em portugues; None em decisao gravada antes do campo.
    notice_text: Union[str, None]
    # o Score UNIFOKAL com o cartao da politica que decidiu; None em decisao gravada antes do campo.
    house_score: Union[HouseScore, None]


class CreditDecisionData(_CreditDecisionDesk):
    """Bloco data do check credit_decision (analise de credito), so com o check approved e as fontes terminais.
    A decisao de credito e decision, nunca o outcome do check. Dois numeros de risco, cada um rotulado como de quem o
    calculou: o do biro (bureau_score, bureau_scores), rotulado como dele, e o Score UNIFOKAL (house_score), por metodo publicado,
    que le entre os seus fatos a probabilidade de atraso publicada pelo gestor. Sem limiar nem peso das regras da
    sua politica, nem fornecedor."""

    # cda_...
    analysis_id: Union[str, None]
    decision: Union[CreditDecisionValue, None]
    reasons: list[CreditDecisionReason]
    limit_cents: Union[int, None]
    installment_max_cents: Union[int, None]
    capacity: Union[CreditDecisionCapacity, None]
    sources: list[CreditDecisionSource]
    policy_version: Union[str, None]
    engine_version: Union[str, None]
    explanation: Union[CreditExplanation, None]


# o bloco data dos modulos de documento do titular (schemas
# IncomeProofCheckData, EmploymentProofCheckData e EmployerCheckCheckData do golden). Campo novo pode surgir: ignore.
DocumentReadStatus = Literal["delivered", "declined", "unreadable", "unavailable", "pending", "not_found"]
DocumentAuthenticityLevel = Literal["verified", "coherent", "inconsistent"]
DeclaredIncomeStatus = Literal["corroborated", "below_declared", "not_comparable"]
DocumentHolderMatch = Literal["match", "mismatch", "not_printed"]
IssuerSignature = Literal["issuer_signed", "not_issuer_signed", "not_checked", "absent"]
PayslipNetSeen = Literal["seen", "not_seen", "not_comparable"]
IncomeDocumentType = Literal["payslip", "benefit_statement", "tax_return", "bank_statement"]
DocumentFindingCode = Literal[
    "amount_signs_does_not_close",
    "arithmetic_does_not_close",
    "balance_does_not_close",
    "certificate_expired",
    "dates_does_not_close",
    "fgts_does_not_close",
    "holder_mismatch",
    "holder_not_printed",
    "injection_suspected_text",
    "issuer_inactive",
    "issuer_linked_to_holder",
    "issuer_not_checked",
    "issuer_signature_valid",
    "loan_within_deductions_does_not_close",
    "payslip_net_not_in_statement",
    "pdf_incremental_update",
    "receipt_does_not_close",
    "remunerations_does_not_close",
    "reused_other_subject",
    "source_check_does_not_match",
    "statement_dates_does_not_close",
    "text_normalization_changed",
    "totals_does_not_close",
    "transaction_ids_does_not_close",
    "validity_does_not_close",
    "year_does_not_close",
]


class IncomeStatementPeriod(TypedDict):
    start: Union[str, None]
    end: Union[str, None]


class _IncomeProofDocumentReq(TypedDict):
    kind: Union[IncomeDocumentType, None]
    status: Literal["read", "unreadable"]


class IncomeProofDocument(_IncomeProofDocumentReq, total=False):
    """Um documento de renda enviado. O ilegivel traz so kind, status e unreadable_reason."""

    unreadable_reason: Union[str, None]
    authenticity_level: Union[DocumentAuthenticityLevel, None]
    findings: list[DocumentFindingCode]
    competence: Union[str, None]
    tax_year: Union[int, None]
    gross_cents: Union[int, None]
    net_cents: Union[int, None]
    payroll_loan_cents: Union[int, None]
    monthly_income_cents: Union[int, None]
    income_basis: Union[Literal["net", "gross"], None]
    declared_income_status: Union[DeclaredIncomeStatus, None]
    holder_match: Union[DocumentHolderMatch, None]
    issuer_cnpj: Union[str, None]
    source_check_available: bool
    issuer_signature: IssuerSignature
    period: Union[IncomeStatementPeriod, None]
    payslip_net_seen: Union[PayslipNetSeen, None]


class IncomeProofBlock(TypedDict):
    status: DocumentReadStatus
    missing_types: list[IncomeDocumentType]
    documents: list[IncomeProofDocument]


class IncomeProofCheckData(TypedDict):
    """Bloco data do check income_proof. Nunca transacao, saldo, contraparte, nome ou CPF impresso."""

    income: IncomeProofBlock


class EmploymentProofBlock(TypedDict):
    status: DocumentReadStatus
    record_kind: Union[Literal["cnis", "ctps"], None]
    authenticity_level: Union[DocumentAuthenticityLevel, None]
    findings: list[DocumentFindingCode]
    holder_match: Union[DocumentHolderMatch, None]
    current_link_since: Union[str, None]
    links_12m: Union[int, None]
    gap_months_12m: Union[int, None]
    remuneration_last_cents: Union[int, None]
    remuneration_median_6m_cents: Union[int, None]
    remuneration_is_contribution_salary: Union[bool, None]
    payslip_matches_record: Union[bool, None]
    source_check_available: bool


class EmploymentProofCheckData(TypedDict):
    """Bloco data do check employment_proof (CNIS ou CTPS Digital do titular)."""

    employment: EmploymentProofBlock


class RegistratoReportDocument(TypedDict, total=False):
    kind: Union[Literal["registrato_scr", "registrato_ccf"], None]
    status: Literal["read", "unreadable"]
    unreadable_reason: Union[str, None]
    authenticity_level: Union[DocumentAuthenticityLevel, None]
    findings: list[DocumentFindingCode]
    holder_match: Union[str, None]
    issued_on: Union[str, None]
    base_date: Union[str, None]
    checkable_until: Union[str, None]
    source_check_available: bool


class RegistratoBankDebt(TypedDict):
    base_date: Union[str, None]
    institutions: Union[int, None]
    to_mature_cents: Union[int, None]
    overdue_cents: Union[int, None]
    written_off_cents: Union[int, None]
    credit_limit_cents: Union[int, None]


class RegistratoBouncedChecks(TypedDict):
    occurrences: Union[int, None]
    last_occurrence_on: Union[str, None]


class RegistratoBlock(TypedDict):
    status: DocumentReadStatus
    documents: list[RegistratoReportDocument]
    bank_debt: Union[RegistratoBankDebt, None]
    bounced_checks: Union[RegistratoBouncedChecks, None]


class RegistratoReportCheckData(TypedDict):
    """Bloco data do check registrato_report (relatorios do Registrato do titular; nunca uma instituicao)."""

    registrato: RegistratoBlock


class CadinReportDocument(TypedDict, total=False):
    kind: Union[Literal["cadin_report"], None]
    status: Literal["read", "unreadable"]
    unreadable_reason: Union[str, None]
    authenticity_level: Union[DocumentAuthenticityLevel, None]
    findings: list[DocumentFindingCode]
    holder_match: Union[str, None]
    issued_on: Union[str, None]
    source_check_available: bool


class CadinFederal(TypedDict):
    situation: Union[Literal["regular", "irregular"], None]
    records: Union[int, None]
    creditors: list[str]
    authenticity_level: Union[DocumentAuthenticityLevel, None]


class CadinBlock(TypedDict):
    status: DocumentReadStatus
    documents: list[CadinReportDocument]
    federal: Union[CadinFederal, None]


class CadinReportCheckData(TypedDict):
    """Bloco data do check credit_cadin (o Cadin federal que o titular emitiu na PGFN; nunca o numero de inscricao)."""

    cadin: CadinBlock


class CertificateUploadDocument(TypedDict, total=False):
    kind: Union[Literal["federal_tax_certificate", "fgts_certificate", "labor_debt_certificate"], None]
    status: Literal["read", "unreadable"]
    unreadable_reason: Union[str, None]
    certificate_status: Union[Literal["negative", "positive", "positive_with_negative_effect", "regular"], None]
    authenticity_level: Union[DocumentAuthenticityLevel, None]
    findings: list[DocumentFindingCode]
    holder_match: Union[str, None]
    issued_on: Union[str, None]
    valid_until: Union[str, None]
    source_check_available: bool


class CertificateUploadBlock(TypedDict):
    status: DocumentReadStatus
    documents: list[CertificateUploadDocument]


class CertificateUploadCheckData(TypedDict):
    """Bloco data do check certificate_upload (certidoes da empresa; nunca o numero em si)."""

    certificate: CertificateUploadBlock


class _EmployerFacts(TypedDict, total=False):
    """divida ativa (base aberta da PGFN) e certidoes; null = nao lido."""

    public_debt_principal_cents: Union[int, None]
    labor_debt_certificate: Union[Literal["clear", "positive_with_negative_effect", "positive"], None]
    fgts_regular: Union[bool, None]


class EmployerBlock(_EmployerFacts):
    status: DocumentReadStatus
    cnpj: Union[str, None]
    registry_status: Union[str, None]
    age_months: Union[int, None]
    size: Union[str, None]


class EmployerCheckCheckData(TypedDict):
    """Bloco data do check employer_check (o empregador pela base aberta do CNPJ)."""

    employer: EmployerBlock


CompanyGroupDataStatus = Literal["delivered", "unavailable"]
CompanyGroupTruncation = Literal["nodes", "fanout", "read", "deadline"]


class _CompanyGroupCheckDataRequired(TypedDict):
    status: CompanyGroupDataStatus


class CompanyGroupCheckData(_CompanyGroupCheckDataRequired, total=False):
    """Bloco data do check company_group (grupo economico pelos socios em comum; so raizes de CNPJ e numeros)."""

    reason: Union[str, None]
    roots: list[str]
    max_depth: Union[int, None]
    depth: Union[int, None]
    truncated_by: Union[CompanyGroupTruncation, None]
    graph_complete: bool
    companies_count: Union[int, None]
    active_count: Union[int, None]
    cancelled_count: Union[int, None]
    unfit_count: Union[int, None]
    opened_12m_count: Union[int, None]
    public_debt_companies_count: Union[int, None]
    public_debt_principal_cents: Union[int, None]
    base_date: Union[str, None]


#: O monitoramento continuo de credito: o catalogo fechado dos tipos de mudanca.
CreditMonitoringChangeKind = Literal[
    "negative_new", "negative_cleared", "negative_count_increased", "negative_count_decreased",
    "negative_sum_increased", "negative_sum_decreased", "protest_new", "protest_cleared", "public_debt_new",
    "public_debt_cleared", "registry_status_changed", "simples_excluded", "certificate_expiring",
    "certificate_expired", "certificate_positive",
]


class CreditMonitoringChangeSide(TypedDict, total=False):
    """Um lado da mudanca: contagem, soma, situacao e validade (nunca o credor)."""

    count: Union[int, None]
    amount_cents: Union[int, None]
    status: Union[str, None]
    valid_until: Union[str, None]


class _CreditMonitoringChangeRequired(TypedDict):
    kind: CreditMonitoringChangeKind
    module: str
    at: str
    before: CreditMonitoringChangeSide
    after: CreditMonitoringChangeSide


class CreditMonitoringChange(_CreditMonitoringChangeRequired, total=False):
    """Uma mudanca de borda vista pelo ciclo. shape_unverified = so contagem e total (nunca negative_new)."""

    coverage: Union[Literal["verified", "shape_unverified"], None]
    certificate: Union[Literal["federal_tax", "fgts", "labor_debt"], None]


class CreditMonitoringSource(TypedDict):
    module: str
    status: Literal["delivered", "not_found", "unavailable"]


class CreditMonitoringBlock(TypedDict):
    analysis_id: Union[str, None]
    origin_verification_id: Union[str, None]
    rail: Union[Literal["reconcile", "own_base"], None]
    changes: list[CreditMonitoringChange]
    sources: list[CreditMonitoringSource]


class CreditMonitoringCheckData(TypedDict):
    """Bloco data do check credit_monitoring (a verificacao filha do ciclo, evento verification.credit_monitoring)."""

    credit_monitoring: CreditMonitoringBlock


ClientCreditSourceStatus = Literal["delivered", "not_customer", "unavailable", "withheld"]


class ClientCreditSourceBlock(TypedDict):
    status: ClientCreditSourceStatus


class ClientCreditSourceCheckData(TypedDict):
    """Bloco data do check client_credit_source (a base do cliente no credito): so o status, nunca os valores."""

    client_credit_source: ClientCreditSourceBlock


FaceTokenDecision = Literal["new", "returning", "inconclusive"]


class FaceTokenCheckData(TypedDict):
    """Bloco data do check face_token (token de rosto): o token e o returning so saem com a verificacao aprovada."""

    decision: Union[FaceTokenDecision, None]
    #: fct_ + 26 caracteres, so com a verificacao aprovada; None nunca se guarda nem se compara.
    face_token: Union[str, None]
    returning: Union[bool, None]


# ---- Assinatura qualificada ICP-Brasil ----------------
# O fluxo: esignature.create_document(), esignature.upload_document(document, pdf), a sessao com
# esignature={document_sha256, document_id}, os eventos esignature.qualified_* e o PDF por
# esignature.download_signed_document(id), a UNICA origem do PDF assinado.

#: Os estados do pedido. Terminais: signed, failed, expired e canceled (nunca voltam).
EsignatureRequestStatus = Literal[
    "created", "awaiting_signer", "signed", "failed", "expired", "canceled",
]
#: Por que o pedido nao terminou signed (lista fechada). certificate_not_for_signature: o certificado e um selo
#: eletronico da empresa e nao assina; no_qualified_certificate: o titular declarou que nao tem certificado (no nivel
#: o pedido termina failed).
EsignatureQualifiedReason = Literal[
    "no_qualified_certificate", "document_hash_mismatch", "document_encrypted", "document_has_scripts",
    "certificate_holder_mismatch", "certificate_not_for_signature", "certificate_invalid", "user_denied",
    "provider_unavailable", "expired", "canceled",
]
#: pf: e-CPF do titular; pj: e-CNPJ de assinatura, com o CPF do responsavel.
EsignatureHolderKind = Literal["pf", "pj"]
EsignatureQualifiedWebhookEventType = Literal[
    "esignature.qualified_signed", "esignature.qualified_failed", "esignature.qualified_expired",
]
#: O estado do documento conferido. Nunca "homologado": a conferencia independente e a do ITI.
EsignatureDocumentState = Literal[
    "approved_strict", "approved_lta", "rejected", "modified_after_signing", "indeterminate", "absent",
]
EsignatureSignatureState = Literal["approved", "rejected", "indeterminate"]


class EsignatureQualifiedCheckRequest(TypedDict):
    id: str
    status: EsignatureRequestStatus


class EsignatureQualifiedCheckData(TypedDict):
    """Bloco data do check esignature_qualified: o pedido de assinatura da sessao NA HORA da decisao, ou None quando a
    sessao nao tem pedido (ele nasce so com a verificacao aprovada). Nunca o certificado, o CPF nem o prestador. O
    desfecho chega pelos eventos esignature.qualified_* e o estado de agora sai de esignature.get_request(id)."""

    esignature_qualified: Union[EsignatureQualifiedCheckRequest, None]


class OpenFinanceCheckData(TypedDict):
    """Bloco data do check open_finance: sempre None. O passo do titular acontece DEPOIS da decisao aprovada; a
    conexao, o indicador e o desfecho saem por GET /v1/open-finance/connections/{id} e pelos eventos open_finance.*."""

    open_finance: None


class EsignatureDocumentUpload(TypedDict):
    """A politica de upload: POST multipart/form-data para url com TODOS os fields (na ordem) e por ultimo o arquivo no
    campo file, com Content-Type application/pdf. esignature.upload_document faz isso por voce."""

    url: str
    fields: dict[str, str]
    max_bytes: int


class EsignatureDocument(TypedDict):
    """A resposta de POST /esignature/documents: o id do documento (esd_) e a politica de upload."""

    id: str
    object: Literal["esignature_document"]
    upload: EsignatureDocumentUpload
    #: Ate quando a politica de upload vale.
    expires_at: str


class EsignatureSigner(TypedDict):
    """O vinculo do certificado com a verificacao: so booleanos, nunca o numero do documento."""

    kind: EsignatureHolderKind
    cpf_match: Union[bool, None]
    #: So no pj: o CNPJ do certificado e o da verificacao.
    cnpj_match: Union[bool, None]
    #: So no pj: o CPF do responsavel gravado no certificado e o do titular verificado.
    responsible_cpf_match: Union[bool, None]
    certificate_serial: Union[str, None]
    certificate_issuer: Union[str, None]
    certificate_not_after: Union[str, None]


class _EsignatureRequestReq(TypedDict):
    #: esq_ + ULID.
    id: str
    object: Literal["esignature_request"]
    status: EsignatureRequestStatus
    reason: Union[EsignatureQualifiedReason, None]
    #: esd_ do PDF enviado.
    document_id: str
    created_at: str
    #: Quando o pedido expira sem assinatura.
    expires_at: str
    #: O prazo da triagem do pedido (created); o do titular assinar no prestador e expires_at menos a reserva da
    #: conferencia.
    holder_deadline_at: str


class EsignatureRequest(_EsignatureRequestReq, total=False):
    """O objeto esignature_request (GET /esignature/requests/{id}). Nunca traz endereco do PDF: o PDF assinado sai so
    por get_signed_document. Campo novo pode surgir sem subir a versao: ignore chave desconhecida."""

    verification_id: Union[str, None]
    session_id: Union[str, None]
    reference_id: Union[str, None]
    original_document_sha256: Union[str, None]
    #: O SHA-256 do PDF assinado: confira o arquivo baixado contra ele.
    signed_document_sha256: Union[str, None]
    format: Union[Literal["PAdES"], None]
    #: O PDF original contem JavaScript ou XFA (DOC-ICP-15.01 2.2.1.4).
    scripts_present: Union[bool, None]
    signer: Union[EsignatureSigner, None]
    terminal_at: Union[str, None]


class EsignatureQualifiedWebhookObject(EsignatureRequest):
    """O pedido no instante do evento, com o aceite do texto e o instante da assinatura."""

    #: O id do evento de aceite do texto na sessao (o mesmo do dossie da assinatura avancada), ou None.
    acceptance_event_id: Union[str, None]
    #: O instante da assinatura; so em esignature.qualified_signed.
    signed_at: Union[str, None]


class EsignatureQualifiedWebhookData(TypedDict):
    esignature_qualified: EsignatureQualifiedWebhookObject


#: Os seis fatos da titularidade de conta por Pix de um centavo (review_required: o check passou a needs_review).
PixOwnershipWebhookEventType = Literal[
    "pix_ownership.matched", "pix_ownership.mismatched", "pix_ownership.expired", "pix_ownership.unresolved",
    "pix_ownership.refunded", "pix_ownership.review_required",
]


class PixOwnershipCheck(TypedDict):
    """O objeto pix_ownership_check: tipos e mascaras do pagador, nunca o documento inteiro. amount_cents e o valor do
    Pix de confirmacao, que volta sempre para quem pagou; br_code so enquanto aguarda o pagamento."""

    id: str
    object: Literal["pix_ownership_check"]
    livemode: bool
    reference_id: Optional[str]
    status: Literal["awaiting_payment", "paid", "matched", "mismatched", "unresolved", "expired", "canceled"]
    amount_cents: int
    refund_window: Literal["immediate", "up_to_10_business_days"]
    expected: dict
    pinned: bool
    payer: Optional[dict]
    match: Optional[dict]
    #: True: uma pessoa precisa confirmar o check; matched com needs_review nao e aprovacao.
    needs_review: bool
    end_to_end_id: Optional[str]
    paid_at: Optional[str]
    refund: Optional[dict]
    br_code: Optional[str]
    payer_url: Optional[str]
    return_url: Optional[str]
    locale: Literal["pt-BR", "en-US", "es-ES"]
    metadata: Optional[dict]
    expires_at: Optional[str]
    attempt: int
    created_at: str
    terminal_at: Optional[str]


class _CreatePixOwnershipCheckRequired(TypedDict):
    reference_id: str
    #: CPF ou CNPJ de quem tem de pagar: Pix de outro documento e recusado.
    document: str


class CreatePixOwnershipCheckRequest(_CreatePixOwnershipCheckRequired, total=False):
    """O corpo de POST /pix-ownership-checks: um dos dois, `webhook_url` ou `flow_id`."""

    name: str
    expires_in: int
    return_url: str
    locale: Literal["pt-BR", "en-US", "es-ES"]
    webhook_url: str
    flow_id: str
    metadata: dict[str, str]


class PixOwnershipCheckCreated(PixOwnershipCheck):
    """A resposta de POST /pix-ownership-checks: o objeto e o segredo do endereco criado por ESTA chamada (so uma vez)."""

    webhook_secret: Optional[str]


class _SimulatePixOwnershipPaymentRequired(TypedDict):
    #: O documento de quem paga no sandbox (outro documento termina mismatched).
    document: str


class SimulatePixOwnershipPaymentRequest(_SimulatePixOwnershipPaymentRequired, total=False):
    name: str


class PixOwnershipWebhookEnvelope(TypedDict):
    """Envelope dos eventos pix_ownership.*. Deduplique pelo id (no expired, um por codigo Pix)."""

    id: str
    schema_version: int
    event: PixOwnershipWebhookEventType
    livemode: bool
    created: str
    data: PixOwnershipCheck


#: Os tres fatos da validacao de conta de destino.
BankAccountCheckWebhookEventType = Literal[
    "bank_account_check.valid", "bank_account_check.invalid", "bank_account_check.inconclusive",
]

BankAccountCheckStatus = Literal["created", "pending", "valid", "invalid", "inconclusive", "failed_to_send"]


class BankAccountCheck(TypedDict):
    """O objeto bank_account_check: o documento, a conta e a chave Pix so por mascara. valid: a instituicao aceitou o
    centavo na conta do titular; invalid: recusou, com reason (BE01 = o documento nao e o do titular); inconclusive:
    sem resposta depois de 3 envios; failed_to_send: o centavo nao saiu, nada e cobrado."""

    id: str
    object: Literal["bank_account_check"]
    livemode: bool
    reference_id: str
    status: BankAccountCheckStatus
    purpose: Literal["pre_payment"]
    payment_reference: str
    holder: dict
    account: Optional[dict]
    pix_key: Optional[dict]
    reason: Optional[dict]
    end_to_end_id: Optional[str]
    attempts: int
    created_at: str
    terminal_at: Optional[str]


class _CreateBankAccountCheckRequired(TypedDict):
    reference_id: str
    #: O unico uso permitido: a etapa anterior a um pagamento seu ao mesmo beneficiario.
    purpose: Literal["pre_payment"]
    payment_reference: str
    #: {"document": CPF ou CNPJ do titular, "name": nome do titular}
    holder: dict


class CreateBankAccountCheckRequest(_CreateBankAccountCheckRequired, total=False):
    """O corpo de POST /bank-account-checks: `account` OU `pix_key`; `webhook_url` OU `flow_id`."""

    account: dict
    pix_key: dict
    webhook_url: str
    flow_id: str


class BankAccountCheckCreated(BankAccountCheck):
    """A resposta de POST /bank-account-checks: o objeto e o segredo do endereco criado por ESTA chamada (so uma vez)."""

    webhook_secret: Optional[str]


#: Os fatos do motor de credito fora da verificacao (caso da mesa, revisao do titular, politica do flow, aviso por regra).
CreditEngineWebhookEventType = Literal[
    "credit_desk_case.opened",
    "credit_desk_case.assigned",
    "credit_desk_case.claimed",
    "credit_desk_case.released",
    "credit_desk_case.decided",
    "credit_desk_case.expired",
    "credit_desk_case.sla_breached",
    "credit_review.requested",
    "credit_review.resolved",
    "credit_policy.activated",
    "credit_policy.rolled_back",
    "credit_policy.experiment_started",
    "credit_policy.experiment_paused",
    "credit_policy.experiment_resumed",
    "credit_policy.experiment_ended",
    "credit_notification.triggered",
    # os fatos de uma conexao de Open Finance (os indicadores so por GET /open-finance/connections/{id}).
    "open_finance.completed",
    "open_finance.failed",
    "open_finance.declined",
    "open_finance.revoked",
]

#: O objeto de data de um fato do motor.
CreditEngineWebhookObject = Literal[
    "credit_desk_case", "credit_review", "credit_policy_change", "credit_policy_experiment", "credit_notification",
    "open_finance_connection",
]


CreditPolicyExperimentArmName = Literal["champion", "challenger", "challenger_1", "challenger_2", "challenger_3", "challenger_4"]


class CreditDeskCaseWebhookData(TypedDict):
    """data de credit_desk_case.*: o caso como estava no fato. Nunca a nota, o limite decidido nem quem da equipe agiu."""

    object: Literal["credit_desk_case"]
    id: str
    kind: "CreditDeskCaseKind"
    state: "CreditDeskCaseState"
    priority: int
    analysis_id: str
    verification_id: str
    flow_id: Union[str, None]
    product: Union[str, None]
    assigned: bool
    due_at: Union[str, None]
    sla_breached_at: Union[str, None]
    escalated_to_role: Union[Literal["owner", "admin"], None]
    review_id: Union[str, None]
    monitoring_event_id: Union[str, None]
    portfolio_decision_id: Union[str, None]
    source_result: Union[Literal["matches", "does_not_match"], None]
    decision: Union["CreditDeskDecision", None]
    reason_code: Union["CreditDeskReasonCode", None]
    decided_at: Union[str, None]
    awaiting_second: bool
    expired_at: Union[str, None]
    created_at: str


class CreditReviewWebhookData(TypedDict):
    """data de credit_review.*: o pedido de revisao do titular. Nunca as palavras do titular nem a resposta escrita."""

    object: Literal["credit_review"]
    id: str
    status: Literal["requested", "resolved"]
    channel: Literal["email", "phone", "chat", "in_person", "letter", "app", "other"]
    analysis_id: str
    verification_id: str
    flow_id: Union[str, None]
    requested_at: str
    due_at: str
    outcome: Union[Literal["maintained", "changed"], None]
    resolved_at: Union[str, None]


class CreditPolicyChangeWebhookData(TypedDict):
    """data de credit_policy.activated e credit_policy.rolled_back. O documento fica no painel."""

    object: Literal["credit_policy_change"]
    flow_id: str
    policy_id: Union[str, None]
    replaced_policy_id: Union[str, None]
    kind: Literal["rule_set", "router"]
    purpose: Literal["origination", "portfolio"]
    occurred_at: str


class CreditPolicyExperimentWebhookData(TypedDict):
    """data de credit_policy.experiment_*. Nunca o sal do sorteio nem o documento das politicas."""

    object: Literal["credit_policy_experiment"]
    id: str
    flow_id: str
    purpose: Literal["origination", "portfolio"]
    status: Literal["running", "paused", "ended"]
    status_reason: Union[
        Literal["manual", "guard_decline", "guard_review", "guard_fairness", "champion_changed", "promoted"], None
    ]
    status_arm: Union[Literal["challenger", "challenger_1", "challenger_2", "challenger_3", "challenger_4"], None]
    champion_policy_id: str
    share_bps: int
    arms: list[CreditPolicyExperimentArmName]
    started_at: str
    paused_at: Union[str, None]
    ended_at: Union[str, None]


class CreditNotificationWebhookData(TypedDict):
    """data de credit_notification.triggered: a regra de aviso como estava e a medida da janela. So contagens e codigos."""

    object: Literal["credit_notification"]
    id: str
    rule_id: str
    flow_id: Union[str, None]
    target_type: Literal["decision", "reason"]
    target_value: str
    policy_type: Literal["count", "percent", "percent_change"]
    operator: Literal["eq", "gt", "gte", "lt", "lte"]
    threshold: Union[int, None]
    threshold_bps: Union[int, None]
    min_count: int
    time_window: Literal[60, 120, 180, 240, 300, 360, 720, 1440, 2880, 4320, 5760, 7200, 8640, 10080]
    baseline_days: int
    count: int
    total: int
    percent_bps: Union[int, None]
    percent_change_bps: Union[int, None]
    baseline_rate_over_time_window: Union[float, None]
    window_start: str
    window_end: str
    triggered_at: str


#: O objeto de data de um fato do motor; ramifique por data["object"].
class OpenFinanceConnectionWebhookData(TypedDict):
    """data de open_finance.*: a conexao no fato (estado, motivo, titularidade). holder_mismatch = conta de outra pessoa
    (sinal de fraude, cobrado). Os indicadores so por GET /open-finance/connections/{id}."""

    object: Literal["open_finance_connection"]
    id: str
    status: str
    failure_reason: Union[str, None]
    holder_match: Union[Literal["match", "mismatch", "unavailable"], None]
    mode: Literal["single_read", "monitoring"]
    verification_id: Union[str, None]
    flow_id: Union[str, None]
    external_reference: Union[str, None]
    subject_type: Literal["person", "company"]
    completed_at: Union[str, None]
    occurred_at: str


CreditEngineWebhookData = Union[
    CreditDeskCaseWebhookData,
    CreditReviewWebhookData,
    CreditPolicyChangeWebhookData,
    CreditPolicyExperimentWebhookData,
    CreditNotificationWebhookData,
    OpenFinanceConnectionWebhookData,
]


class CreditEngineWebhookEnvelope(TypedDict):
    """Envelope dos eventos credit_desk_case.*, credit_review.* e credit_policy.*.
    data e o objeto como estava no fato, por lista branca (ids, codigos, contagens, datas); data["object"] diz qual.
    Deduplique pelo id."""

    id: str
    schema_version: int
    event: CreditEngineWebhookEventType
    livemode: bool
    created: str
    data: CreditEngineWebhookData


class BankAccountCheckWebhookEnvelope(TypedDict):
    """Envelope dos eventos bank_account_check.*. Deduplique pelo id."""

    id: str
    schema_version: int
    event: BankAccountCheckWebhookEventType
    livemode: bool
    created: str
    data: BankAccountCheck


class EsignatureQualifiedWebhookEnvelope(TypedDict):
    """Envelope dos eventos esignature.qualified_*, no webhook do flow da sessao. Mesma assinatura, headers e escada de
    retentativas dos eventos de verificacao. O corpo NUNCA traz endereco: baixe o PDF por
    esignature.download_signed_document(id). Deduplique pelo id (um por pedido e evento)."""

    id: str
    schema_version: int
    event: EsignatureQualifiedWebhookEventType
    livemode: bool
    created: str
    data: EsignatureQualifiedWebhookData


class SignedDocumentLink(TypedDict):
    """A resposta de GET /esignature/requests/{id}/signed-document. Endereco novo a cada chamada: nao guarde."""

    url: str
    expires_at: str
    #: O SHA-256 do PDF assinado; esignature.download_signed_document confere os bytes contra ele.
    sha256: str


class VerifyEsignatureRequest(TypedDict, total=False):
    """O corpo de POST /esignature/verifications: UM dos dois, o pedido assinado (esq_) ou um PDF enviado (esd_).
    esignature.verify recusa antes da rede os dois juntos ou nenhum."""

    esignature_request_id: str
    document_id: str


class EsignatureVerificationSignature(TypedDict, total=False):
    state: EsignatureSignatureState
    reason: Union[str, None]
    policy: str
    anchor: Union[str, None]
    signer: dict[str, Any]
    timestamp: dict[str, Any]


class _EsignatureVerificationReq(TypedDict):
    object: Literal["esignature_verification"]
    document_state: EsignatureDocumentState
    #: O PDF contem JavaScript ou XFA (DOC-ICP-15.01 2.2.1.4).
    scripts_present: bool
    signatures: list[EsignatureVerificationSignature]
    checked_at: str
    #: O validador do ITI, a conferencia independente.
    independent_check_url: str


class EsignatureVerification(_EsignatureVerificationReq, total=False):
    """A resposta de POST /esignature/verifications."""

    reason: Union[str, None]


class PasskeyWebhookEnvelope(TypedDict):
    """Envelope do passkey.bound e do passkey.revoked. Mesma assinatura e headers dos eventos de verificacao."""

    id: str
    schema_version: int
    event: PasskeyWebhookEventType
    livemode: bool
    created: str
    data: PasskeyWebhookData


class _ActRejectedWebhookDataReq(TypedDict):
    object: Literal["act"]
    session_id: str
    reference_id: Union[str, None]
    # O kind do ato (presence_confirmation quando a sessao nao trouxe ato).
    act_kind: str
    act_external_id: Union[str, None]
    # O digest act-v1 da criacao, o mesmo do verification.completed (data.act.digest).
    act_digest: Union[str, None]
    rejected_at: str
    authenticated: Literal[False]


class ActRejectedWebhookData(_ActRejectedWebhookDataReq, total=False):
    """Prova de humano: o titular recusou o ato na pagina de confirmacao. A recusa NAO e autenticada:
    pare o ato, sem tratar como prova de fraude."""

    # So na recusa de um link de confirmacao fora de banda.
    purpose: Literal["confirmation"]


class ActRejectedWebhookEnvelope(TypedDict):
    """Envelope do act.rejected. Mesma assinatura e headers dos eventos de verificacao."""

    id: str
    schema_version: int
    event: Literal["act.rejected"]
    livemode: bool
    created: str
    data: ActRejectedWebhookData


class _UserAuthWebhookDataReq(TypedDict):
    object: Literal["user"]
    # O usuario final (usr_ + ULID).
    user_id: str
    occurred_at: Union[str, None]


class UserAuthWebhookData(_UserAuthWebhookDataReq, total=False):
    """Autenticacao do usuario final: um fato de um usuario da sua autenticacao. Corpo minimo: nunca
    e-mail, telefone, IP ou metadado privado. Campo novo pode surgir sem subir schema_version."""

    # O identificador no SEU sistema, lido da conta no envio. Fora do user.deleted.
    external_id: Union[str, None]
    # Fora do user.deleted.
    status: Union[Literal["pending", "active", "locked", "disabled"], None]
    # So no user.deleted: a sua chamada DELETE, ou o apagamento do titular pela referencia.
    reason: Literal["api", "subject_erasure", "self_service"]
    # So no auth.suspicious_sign_in: as categorias do login fora do habitual.
    reasons: list[Literal["new_device", "impossible_travel", "risky_network", "failed_burst"]]


UserAuthWebhookEvent = Literal[
    "user.created", "user.updated", "user.deleted", "user.locked", "user.unlocked",
    "user.face_reenroll_authorized", "user.face_reenrolled",
    "auth.suspicious_sign_in", "auth.refresh_reuse_detected", "auth.compromised_password",
]


class UserAuthWebhookEnvelope(TypedDict):
    """Envelope dos eventos do usuario final. Mesma assinatura e headers dos eventos de verificacao."""

    id: str
    schema_version: int
    event: UserAuthWebhookEvent
    livemode: bool
    created: str
    data: UserAuthWebhookData


# Qualquer envelope que chega ao seu endpoint; separe pelo `event`.
AnyWebhookEnvelope = Union[
    WebhookEnvelope,
    PldAlertWebhookEnvelope,
    PasskeyWebhookEnvelope,
    ActRejectedWebhookEnvelope,
    UserAuthWebhookEnvelope,
    "PixPaymentWebhookEnvelope",
    "PixDestinationWebhookEnvelope",
    "EsignatureQualifiedWebhookEnvelope",
    "IpBlockWebhookEnvelope",
    "PixOwnershipWebhookEnvelope",
    "BankAccountCheckWebhookEnvelope",
    "CreditEngineWebhookEnvelope",
]


# ---- Bloco `data` do check `pep_sanctions` (PEP e listas restritivas) ------------------------------
# Chega dentro de `check_details` (item com module == "pep_sanctions"). Campo novo pode surgir sem
# subir schema_version: nao rejeite chave desconhecida.


class ScreeningPepStatus(TypedDict):
    """Resumo de PEP derivado dos hits. As janelas contam do FIM DO EXERCICIO da funcao."""

    current: bool
    last_1y: bool
    last_3y: bool
    last_5y: bool
    #: Descricao da funcao como a fonte oficial publica, so de hit por documento e forte.
    roles: list[str]


class _ScreeningCheckDataReq(TypedDict):
    #: None quando a evidencia saiu (prazo de 180 dias ou apagamento), com evidence_expired True.
    pep: Union[bool, None]
    #: None em verificacao decidida antes de o bloco existir.
    pep_status: Union[ScreeningPepStatus, None]
    flagged: bool
    matched_by: str
    #: Campo aberto: trate valor desconhecido. Em `pending`, diz por que a lista nao respondeu:
    #: dataset_stale, no_coverage, critical_source_disabled, subject_document_missing,
    #: name_too_long ou identity_not_proven (a verificacao nao comprovou que a pessoa presente e a
    #: dona do documento; a lista nao foi consultada e o modulo nao foi cobrado). Com `pending`,
    #: `pep` e `flagged` nao afirmam nada: leia o `reason`.
    reason: Union[str, None]
    hits: list[dict[str, Any]]
    hits_truncated: bool
    aggregates: Union[dict[str, Any], None]
    policy: Union[dict[str, Any], None]
    dataset_versions: Union[dict[str, Any], None]


# Registro que o gate percorre: schema do golden -> TypedDict correspondente. Schema novo no
# golden sem entrada aqui deixa o gate vermelho.
# A triagem avulsa de PEP e sancoes por documento (POST /screening-checks).
#: A finalidade de vocabulario FECHADO: a sua relacao com a pessoa.
ScreeningPurpose = Literal[
    "customer_onboarding",
    "customer_review",
    "customer_related_party",
    "employee_partner_or_supplier",
    "transaction_counterparty",
]

#: match | possible_match | no_match | unavailable (lista vencida ou fora: nao cobrada).
ScreeningResult = Literal["match", "possible_match", "no_match", "unavailable"]


class ScreeningCoverage(TypedDict):
    """O aviso de cobertura do pep_sanctions: a faixa e as listas nao consultadas (id estavel)."""

    band: Literal["complete", "partial"]
    unavailable_sources: list[str]


class ScreeningCheckData(_ScreeningCheckDataReq, total=False):
    """Bloco data do check pep_sanctions. Em cada hit, `source` e o id ESTAVEL da lista (programe
    contra ele) e `list` e o rotulo legivel. Em `aggregates`, `windows` soma PEP e sancao e continua no
    payload; prefira `sanction_windows` e `pep_windows`."""

    #: Aviso de cobertura pela causa: band "partial" quando uma lista do catalogo estava desligada e
    #: nao foi consultada (unavailable_sources). Convive com approved e nao baixa a nota. None quando a
    #: triagem nao chegou a consultar as listas (pending).
    coverage: Union["ScreeningCoverage", None]
    #: True quando a evidencia do check saiu: os campos que vinham dela saem None (a lista sai vazia).
    evidence_expired: bool


class _ScreeningCheckRequestReq(TypedDict):
    #: CPF (11 digitos) ou CNPJ (14 caracteres). Nunca e gravado.
    document: str
    #: Obrigatorio: o nome do documento ou a razao social. Nunca nome solto.
    name: str
    purpose: ScreeningPurpose


class ScreeningCheckRequest(_ScreeningCheckRequestReq, total=False):
    #: Opcional e so para CPF (AAAA-MM-DD).
    birth_date: Union[str, None]


class ScreeningCheckQuery(TypedDict, total=False):
    """A linha da trilha da consulta (sem documento e sem o detalhe)."""

    id: str
    module: Literal["pep_sanctions"]
    environment: Environment
    document_kind: Literal["cpf", "cnpj"]
    purpose: str
    channel: Literal["api"]
    status: Literal["delivered", "failed"]
    screening_result: Union[Literal["match", "possible_match", "no_match"], None]
    price_cents: Union[int, None]
    billed: bool
    created_at: str


class _ScreeningAnswerReq(TypedDict):
    result: ScreeningResult
    pep: bool
    hits: list[dict[str, Any]]
    hits_truncated: bool
    aggregates: Union[dict[str, Any], None]
    dataset_versions: Union[dict[str, Any], None]


class ScreeningAnswer(_ScreeningAnswerReq, total=False):
    pep_status: Union[dict[str, Any], None]
    coverage: Union[ScreeningCoverage, None]


# O pagamento por biometria.
#: `awaiting_verification` so no pagamento nascido de uma sessao: espera a verificacao ser APROVADA.
#: `refunded`: so quando a instituicao iniciadora informa a devolucao do pedido; a devolucao feita no banco nao muda o estado.
PixPaymentStatus = Literal[
    "awaiting_verification", "awaiting_payer", "processing", "succeeded", "failed", "expired", "refunded"
]
#: `verification_not_approved`: a verificacao da sessao foi negada ou bloqueada, e o pagamento nunca abriu.
#: `destination_revoked`: a conta de destino foi revogada (ou bloqueada na janela) antes do pagamento.
PixPaymentFailureCode = Literal[
    "destination_rejected", "pix_unavailable", "canceled", "bank_rejected", "expired", "verification_not_approved",
    "destination_revoked",
]
#: A categoria da ultima tentativa que nao concluiu (o motivo exato so quem paga ve).
PixPaymentAttemptCode = Literal["not_completed_by_payer", "bank_unavailable", "same_account", "unknown"]
PixAccountType = Literal["checking", "savings"]


class PixPaymentDestinationInput(TypedDict):
    """A conta de destino por extenso, no lugar do `destination_id`."""

    holder_name: str
    #: CPF (11) ou CNPJ (14) em digitos, digito verificador conferido.
    holder_document: str
    ispb: str
    branch: str
    account: str
    account_type: PixAccountType


class PixPaymentPayer(TypedDict):
    #: CPF de quem paga; nunca volta em resposta nem em webhook.
    document: str
    name: str


class SessionPixPaymentBlock(TypedDict, total=False):
    """O bloco `pix_payment` da criacao de sessao (o pagamento nasce com a sessao, no passo do widget)."""

    #: Centavos de real; sem ele vale o valor padrao do flow.
    amount_cents: int
    description: str
    payer: PixPaymentPayer
    #: Prazo para pagar DEPOIS da aprovacao da verificacao, 1800 a 86400 s (padrao 86400).
    expires_in_seconds: int


class _CreatePixPaymentRequestReq(TypedDict):
    #: OBRIGATORIA em toda criacao, com ou sem flow_id (sem ela, 400 webhook_required, desde 2026-11-12): https que
    #: recebe os eventos pix_payment.* DESTE pagamento; o segredo volta em webhook_secret so no 201. Se o
    #: `destination` desta chamada cadastrou a conta, ou a conta ainda nao tinha endereco, os eventos
    #: `pix_destination.available` e `pix_destination.revoked` dela tambem chegam aqui: separe com
    #: `is_pix_destination_event`.
    webhook_url: str
    #: O id do PEDIDO e a chave de idempotencia, permanente.
    reference_id: str
    #: Centavos de real, inteiro de 1 a 2147483647.
    amount_cents: int


class CreatePixPaymentRequest(_CreatePixPaymentRequestReq, total=False):
    #: Opcional: so traz os padroes do flow (o destino padrao), nunca o webhook (2026-11-12).
    flow_id: str
    description: str
    #: Conta da lista de contas de destino, que chega pela API (pxr_): cadastrada por pix_destinations.create ou na
    #: criacao de um pagamento. Sem ele nem destination, vale o destino padrao do flow.
    destination_id: str
    destination: PixPaymentDestinationInput
    payer: PixPaymentPayer
    #: A volta NAO prova pagamento: o webhook e a fonte da verdade.
    return_url: str
    expires_in_seconds: int


class PixPaymentDestination(TypedDict):
    """A conta de destino, mascarada."""

    id: str
    #: Desde quando a conta recebe. Conta nova de outro titular: 24 h depois do cadastro.
    available_from: str
    holder_name: str
    holder_document: str
    ispb: str
    branch: str
    account: str
    account_type: PixAccountType


class PixPaymentFailure(TypedDict):
    code: PixPaymentFailureCode
    message: str


class PixPaymentLastAttempt(TypedDict):
    code: PixPaymentAttemptCode
    at: Union[str, None]



# o desfecho de pagamento do programa de desfecho (POST /credit-outcomes). Sem CPF, nome ou documento.
class _CreditOutcomeInputReq(TypedDict):
    analysis_id: str
    period: str


class CreditOutcomeInput(_CreditOutcomeInputReq, total=False):
    released: bool
    max_days_past_due: int
    written_off: bool
    prepaid: bool


class RecordCreditOutcomesRequest(TypedDict):
    outcomes: list[CreditOutcomeInput]


CreditOutcomeWriteStatus = Literal["created", "updated", "unchanged"]


class CreditOutcomeItem(TypedDict):
    position: int
    analysis_id: str
    period: str
    status: CreditOutcomeWriteStatus


CreditOutcomeField = Literal["analysis_id", "period", "released", "max_days_past_due", "written_off", "prepaid"]


class CreditOutcomeItemError(TypedDict):
    position: int
    field: Union[CreditOutcomeField, None]
    code: str
    message: str


class CreditOutcomesInvalidError(TypedDict):
    error: Literal["credit_outcomes_invalid"]
    message: str
    errors_total: int
    errors: list[CreditOutcomeItemError]


class RecordCreditOutcomesResponse(TypedDict):
    received: int
    created: int
    updated: int
    unchanged: int
    items: list[CreditOutcomeItem]


class CreateCreditAnalysisRequest(TypedDict):
    """POST /credit-analyses, a verificacao aprovada do titular, a relacao declarada agora e o pedido novo."""

    verification_id: str
    credit_relationship: Literal["existing", "prospective"]
    credit_request: CreditRequest


class CreditScorePerformanceLine(TypedDict):
    """uma linha da medida: uma pontuacao (house, bureau_pd ou client_model) num horizonte e numa faixa."""

    subject_type: Literal["person", "company"]
    kind: Literal["house", "bureau_pd", "client_model"]
    ref: str
    flow_id: Union[str, None]
    horizon_months: Literal[6, 12]
    band: str
    analyses: int
    bad: int
    recomputed: int
    excluded: int
    auc: Union[float, None]
    auc_low: Union[float, None]
    auc_high: Union[float, None]
    gini: Union[float, None]
    ks: Union[float, None]
    no_discrimination_p_value: Union[float, None]
    bad_rate_bps: Union[int, None]
    jeffreys_low_bps: Union[int, None]
    jeffreys_high_bps: Union[int, None]
    rank_order: Union[Literal["ok", "inversion"], None]
    paired_ref: Union[str, None]
    paired_p_value: Union[float, None]
    status: Literal["insufficient_data", "ok", "no_discrimination"]


class CreditScorePerformanceDrift(TypedDict):
    """o ultimo PSI diario do Score UNIFOKAL de um tipo de titular."""

    day: str
    psi: Union[float, None]
    critical_value: Union[float, None]
    status: Literal["empty", "insufficient_data", "stable", "drift"]
    n_reference: int
    n_current: int


class CreditScorePerformanceDriftBlock(TypedDict):
    person: Union[CreditScorePerformanceDrift, None]
    company: Union[CreditScorePerformanceDrift, None]


class CreditScorePerformance(TypedDict):
    """a medida do Score UNIFOKAL na sua carteira, do dia medido mais recente, e o bloco drift."""

    object: Literal["credit_score_performance"]
    environment: Literal["sandbox", "production"]
    day: Union[str, None]
    lines: list[CreditScorePerformanceLine]
    has_more: bool
    next_cursor: Union[str, None]
    drift: CreditScorePerformanceDriftBlock


CreditPortfolioDecisionCode = Literal[
    "review", "line_decrease_suggested", "watch", "line_increase_eligible", "remarketing_eligible", "maintain"
]


class CreditPortfolioDecision(TypedDict):
    """Uma redecisao da politica de carteira num ciclo do monitoramento de credito. E recomendacao para voce decidir:
    nada e concedido nem ofertado ao titular."""

    id: str
    object: Literal["credit_portfolio_decision"]
    environment: Literal["sandbox", "production"]
    subject_id: str
    verification_id: str
    analysis_id: str
    flow_id: str
    subject_type: Literal["person", "company"]
    decision: CreditPortfolioDecisionCode
    reasons: list[str]
    limit_suggested_cents: Union[int, None]
    policy_version: str
    changed: bool
    created_at: str


class ApiKeySelfRevocation(TypedDict):
    """POST /api-keys/self/revoke: a chave apresentada nao vale mais (igual para desconhecida ou ja revogada)."""

    revoked: Literal[True]


class CreditPortfolioDecisionList(TypedDict):
    data: list[CreditPortfolioDecision]
    next_cursor: Union[str, None]
    has_more: bool


CreditDeskCaseKind = Literal["engine_review", "holder_review_request", "source_check", "monitoring_occurrence", "portfolio_review"]
CreditDeskCaseState = Literal["open", "claimed", "awaiting_second", "awaiting_holder", "decided", "expired"]
CreditDeskDecision = Literal["approved", "declined", "limit_changed"]
CreditDeskReasonCode = Literal[
    "income_confirmed",
    "documents_reviewed",
    "new_information",
    "capacity_adjusted",
    "engine_decision_confirmed",
    "income_not_confirmed",
    "risk_not_accepted",
    "risk_accepted_within_policy",
]
CreditDeskEngineDecision = Literal["approved", "review", "declined"]
CreditDeskSourceResult = Literal["matches", "does_not_match"]
CreditDeskAttachmentKind = Literal["holder_document", "internal_memo", "source_printout", "other"]
CreditDeskAttachmentType = Literal["application/pdf", "image/jpeg", "image/png"]


class CreditDeskCase(TypedDict):
    """Um caso da mesa de credito (GET /credit-desk/cases). Nunca leva documento do titular nem a nota do analista."""

    id: str
    kind: CreditDeskCaseKind
    state: CreditDeskCaseState
    analysis_id: str
    verification_id: str
    environment: Literal["sandbox", "production"]
    engine_decision: CreditDeskEngineDecision
    superseded_at: Union[str, None]
    review_id: Union[str, None]
    source_result: Union[CreditDeskSourceResult, None]
    monitoring_event_id: Union[str, None]
    portfolio_decision_id: Union[str, None]
    due_at: Union[str, None]
    overdue: bool
    priority: int
    assigned_to: Union[str, None]
    assigned_at: Union[str, None]
    sla_breached_at: Union[str, None]
    escalated_to_role: Union[str, None]
    product: Union[str, None]
    flow_id: Union[str, None]
    claimed_by: Union[str, None]
    claimed_until: Union[str, None]
    decision: Union[CreditDeskDecision, None]
    decided_limit_cents: Union[int, None]
    reason_code: Union[CreditDeskReasonCode, None]
    reason_text: Union[str, None]
    first_decider: Union[str, None]
    first_decided_at: Union[str, None]
    second_decider: Union[str, None]
    decided_at: Union[str, None]
    expired_at: Union[str, None]
    created_at: str


class CreditDeskCaseList(TypedDict):
    data: list[CreditDeskCase]


class CreditDeskAttachment(TypedDict):
    """Um anexo confirmado do caso, por referencia: nunca o arquivo nem um endereco para baixa-lo."""

    id: str
    kind: CreditDeskAttachmentKind
    content_type: CreditDeskAttachmentType
    size_bytes: int
    sha256: str
    created_by: str
    created_at: str
    confirmed_at: str


class CreditDeskCaseDetail(TypedDict):
    """GET /credit-desk/cases/{id}: o caso, os termos do pedido, a alcada da chave (None = nao decide), a analise, o
    catalogo de motivos, o resumo da avaliacao (None num caso anterior a ele) e os anexos por referencia."""

    case: CreditDeskCase
    terms: Dict[str, Any]
    my_authority_cents: Union[int, None]
    analysis: Dict[str, Any]
    reason_catalog: list[Dict[str, Any]]
    summary: Union[Dict[str, Any], None]
    attachments: list[CreditDeskAttachment]


class _CreditAuditPackageReq(TypedDict):
    object: Literal["credit_audit_package"]
    analysis_id: str
    verification_id: str
    environment: Literal["production", "sandbox"]
    credit_analysis_id: Union[str, None]
    generated_at: str
    decision: Dict[str, Any]
    policy: Dict[str, Any]
    router: Union[Dict[str, Any], None]
    shadow_policy: Union[Dict[str, Any], None]
    experiment: Union[Dict[str, Any], None]
    features: Union[Dict[str, Any], None]
    replay: Any
    desk_cases: Dict[str, Any]
    outcomes: Dict[str, Any]
    portfolio_decisions: Dict[str, Any]
    agent_runs: Dict[str, Any]
    webhook_deliveries: Dict[str, Any]
    trail: Dict[str, Any]
    package_sha256: str


class CreditAuditPackage(_CreditAuditPackageReq, total=False):
    """GET /credit-analyses/{id}/audit: o pacote de auditoria da analise. Secoes com teto dizem `truncated`; a trilha e
    as entregas de webhook vem em paginas com `next_cursor` (em `trail_after` e `deliveries_after`)."""

    spent_cents: Union[int, None]
    reviews_truncated: bool


class CreditAnalysisMissingAuthorization(TypedDict):
    module: str
    reason: str


class CreditAnalysis(TypedDict):
    """uma analise de credito (`can_`): o estado e, decidida, a mesma decisao do webhook."""

    id: str
    object: Literal["credit_analysis"]
    verification_id: str
    status: Literal["running", "decided", "failed", "canceled"]
    credit_decision: Union[CreditDecisionData, None]
    previous_analysis_id: Union[str, None]
    end_reason: Union[str, None]
    missing_authorizations: list[CreditAnalysisMissingAuthorization]
    created_at: str
    ended_at: Union[str, None]


class PixPayment(TypedDict):
    """O objeto `pix_payment`: a resposta da criacao e o `data` dos webhooks `pix_payment.*`. Nada de quem paga."""

    id: str
    object: Literal["pix_payment"]
    livemode: bool
    reference_id: Union[str, None]
    #: None quando o pagamento foi criado sem flow_id.
    flow_id: Union[str, None]
    verification_session_id: Union[str, None]
    status: PixPaymentStatus
    amount_cents: int
    currency: Literal["BRL"]
    description: Union[str, None]
    destination: PixPaymentDestination
    #: O link de quem paga: so na criacao e na repeticao; None no webhook. Nao registre em log.
    payer_url: Union[str, None]
    return_url: Union[str, None]
    expires_at: str
    created_at: str
    #: Quando a instituicao iniciadora registrou a tentativa concluida (pode ser alguns minutos depois do Pix). Nunca e
    #: o instante exato do Pix: o end_to_end_id acha a transacao no banco.
    paid_at: Union[str, None]
    end_to_end_id: Union[str, None]
    failure: Union[PixPaymentFailure, None]
    last_attempt: Union[PixPaymentLastAttempt, None]


class PixPaymentCreated(PixPayment):
    """A resposta de POST /pix-payments: o objeto pix_payment e o webhook_secret do endereco criado por ESTA chamada
    (so no 201 que o criou; None na repeticao e quando o endereco ja existia). Nao registre em log."""

    webhook_secret: Union[str, None]


class PixPaymentWebhookEnvelope(TypedDict):
    """Envelope dos eventos pix_payment.*. O data e o objeto pix_payment com payer_url None e o status do FATO que o
    evento anuncia. Libere o pedido so pelo pix_payment.succeeded verificado: a volta do navegador nao prova pagamento."""

    id: str
    schema_version: int
    event: PixPaymentWebhookEventType
    livemode: bool
    created: str
    data: PixPayment


# ---- Contas de destino e extrato ----

#: active: na lista; revoked: revogada ou bloqueada no painel (nao recebe mais).
PixDestinationStatus = Literal["active", "revoked"]
#: organization: o CNPJ da sua organizacao; third_party: outro titular.
PixDestinationOwnership = Literal["organization", "third_party"]
#: credit: um Pix que caiu; refund: uma devolucao que a instituicao iniciadora informou.
PixDestinationEntryType = Literal["credit", "refund"]


class CreatePixDestinationRequest(TypedDict):
    """POST /pix-destinations: poe a conta na lista da organizacao sem criar pagamento. O destination e o MESMO formato
    do destino da criacao do pagamento; a identidade da conta e o documento, a instituicao, a agencia, a conta e o tipo
    (o nome do titular nao entra nela)."""

    destination: PixPaymentDestinationInput
    #: OBRIGATORIA (sem ela, 400 webhook_required): https que recebe os eventos pix_destination.* desta conta. Endereco
    #: igual a um que voce ja tem no ambiente e reaproveitado; um novo nasce aqui e o segredo volta em webhook_secret so
    #: no 201. Sem https ou interno e 422 webhook_url_invalid. A conta guarda o endereco do primeiro cadastro.
    webhook_url: str


class PixDestination(TypedDict):
    """O objeto pix_destination, so com mascaras. Campo novo pode surgir sem subir a versao: ignore chave desconhecida."""

    #: pxr_ + ULID.
    id: str
    object: Literal["pix_destination"]
    livemode: bool
    status: PixDestinationStatus
    #: True enquanto a conta ativa ainda nao recebe: a espera de 24 h da conta nova de outro titular, ou a liberacao.
    in_review: bool
    #: Desde quando a conta recebe; None quando ela espera a liberacao de uma pessoa (release_required True).
    available_from: Union[str, None]
    #: True quando a conta de outro titular espera a liberacao de um administrador da organizacao no painel, com o
    #: segundo fator. Nenhum relogio a libera: ate la, pagamento nela e 422 destination_not_ready.
    release_required: bool
    ownership: PixDestinationOwnership
    holder_name: str
    #: CPF ou CNPJ do titular, mascarado.
    holder_document: str
    ispb: str
    branch: str
    #: Numero da conta, mascarado.
    account: str
    account_type: PixAccountType
    created_at: str
    revoked_at: Union[str, None]


class PixDestinationCreated(PixDestination):
    """A resposta de POST /pix-destinations: o objeto pix_destination e o webhook_secret do endereco criado por ESTA
    chamada (so no 201 que o criou; None na repeticao, que responde 200, e quando o endereco ja existia). Nao registre
    em log."""

    webhook_secret: Union[str, None]


class PixDestinationSummary(TypedDict):
    """O resumo da conta, do livro dela na UNIFOKAL. net_cents NAO e o saldo do banco."""

    received_count: int
    received_cents: int
    refunded_count: int
    #: Soma das devolucoes informadas, em centavos (positiva).
    refunded_cents: int
    #: O total corrido: o que caiu nesta conta pela UNIFOKAL menos as devolucoes informadas.
    net_cents: int
    #: Quando a instituicao iniciadora registrou a ultima tentativa concluida (pode ser alguns minutos depois do Pix).
    last_received_at: Union[str, None]
    #: Pagamentos desta conta ainda abertos. Na espera da conta, eles so ficam pagaveis quando ela termina.
    open_count: int


class PixDestinationWithSummary(PixDestination):
    """GET /pix-destinations/{id}: a conta com o resumo (so a leitura por id traz o summary)."""

    summary: PixDestinationSummary


class PixDestinationList(TypedDict):
    """Uma pagina de contas, da mais nova para a mais antiga (sem o resumo)."""

    data: list[PixDestination]
    #: Passe em cursor, com os mesmos filtros, para a proxima pagina. None na ultima.
    next_cursor: Union[str, None]
    has_more: bool


class PixDestinationPaymentList(TypedDict):
    """Uma pagina de pagamentos da conta, do mais novo para o mais antigo. payer_url e sempre None aqui."""

    data: list[PixPayment]
    next_cursor: Union[str, None]
    has_more: bool


class PixDestinationEntry(TypedDict):
    """Um lancamento do livro da conta: um credito por Pix que caiu, ou uma devolucao que a instituicao iniciadora
    informou. Nada de quem paga. Campo novo pode surgir sem subir a versao: ignore chave desconhecida."""

    #: pxl_ + ULID.
    id: str
    object: Literal["pix_destination_entry"]
    livemode: bool
    destination_id: str
    #: A posicao do lancamento na conta, sem buraco, a partir de 1. A ordem do extrato e esta, da maior para a menor.
    sequence: int
    type: PixDestinationEntryType
    #: Com sinal: positivo no credito, negativo na devolucao.
    amount_cents: int
    currency: Literal["BRL"]
    #: O total corrido da conta depois deste lancamento (nao e o saldo do banco).
    running_total_cents: int
    pix_payment_id: str
    reference_id: Union[str, None]
    #: O identificador fim a fim do Pix: concilie com o extrato do banco por ele.
    end_to_end_id: Union[str, None]
    #: No credit, o mesmo instante do paid_at do pagamento: quando a instituicao iniciadora registrou a tentativa
    #: concluida (pode ser alguns minutos depois do Pix). No refund, quando a instituicao iniciadora registrou a
    #: devolucao do pedido (nunca antes do credito do mesmo pagamento).
    settled_at: str
    #: Quando a UNIFOKAL registrou o lancamento.
    created_at: str


class PixDestinationEntryList(TypedDict):
    """Uma pagina de lancamentos da conta, da sequencia maior para a menor."""

    data: list[PixDestinationEntry]
    next_cursor: Union[str, None]
    has_more: bool


class PixDestinationWebhookEnvelope(TypedDict):
    """Envelope dos eventos pix_destination.*, que chegam na `webhook_url` da chamada que cadastrou a conta (`pix_destinations.create` ou o `destination` de `pix_payments.create`); conta sem endereco adota o da primeira chamada da API que a usar. O data e o objeto pix_destination (sem resumo) e o status e o do FATO
    que o evento anuncia. available chega UMA vez por conta, quando ela passa a receber; revoked, na revogacao.
    Deduplique pelo id (evt_<pix_destination_id>_<tipo>)."""

    id: str
    schema_version: int
    event: PixDestinationWebhookEventType
    livemode: bool
    created: str
    data: PixDestination


#: O bloqueio de um endereco na sua organizacao, por abuso repetido no seu flow. Nunca permanente. Sintaxe funcional
#: porque `class` e palavra reservada do Python. ip: o endereco (num IPv6, o bloco de rede inteiro, em notacao CIDR). action: leia
#: ANTES de agir do seu lado, challenge e faixa compartilhada, so desafio. score: 0 a 100, deterministico, nunca
#: probabilidade. released_at: liberado no painel antes do prazo, ou None.
IpBlock = TypedDict(
    "IpBlock",
    {
        "object": Literal["ip_block"],
        "id": str,
        "ip": str,
        "action": IpBlockAction,
        "class": IpBlockClass,
        "score": int,
        "reasons": List[IpBlockReason],
        "created_at": str,
        "expires_at": str,
        "released_at": Union[str, None],
        "session_id": Union[str, None],
    },
)


class IpBlockWebhookEnvelope(TypedDict):
    """Envelope dos eventos network.ip_blocked e network.ip_unblocked, no webhook do flow da sessao que disparou o
    bloqueio. O data e o objeto ip_block; network.ip_unblocked repete o bloqueio com released_at. Deduplique pelo id
    (evt_<ip_block_id>_<tipo>)."""

    id: str
    schema_version: int
    event: IpBlockWebhookEventType
    livemode: bool
    created: str
    data: IpBlock


class ScreeningCheckResponse(TypedDict):
    """A resposta volta UMA vez e nao e gravada."""

    query: ScreeningCheckQuery
    screening: ScreeningAnswer
    billing: dict[str, Any]
    #: True quando e a repeticao da mesma Idempotency-Key (reavaliada, sem novo debito).
    replayed: bool


# ── Login dos seus usuarios e FGA ──

AuthUserStatus = Literal["pending", "active", "locked", "disabled"]
AuthMfaFactor = Literal["totp", "sms", "email"]


class AuthTokenUserMfa(TypedDict):
    enrolled: list[AuthMfaFactor]


class AuthTokenUser(TypedDict):
    """O usuario que volta na troca do codigo."""

    id: str
    email: Union[str, None]
    email_verified: bool
    phone: Union[str, None]
    phone_verified: bool
    external_id: Union[str, None]
    status: AuthUserStatus
    mfa: AuthTokenUserMfa
    public_metadata: dict[str, Any]
    created_at: str
    last_sign_in_at: Union[str, None]


class AuthRefreshResponse(TypedDict):
    """A renovacao: sem `user`. Guarde sempre o ultimo refresh; reapresentar um antigo derruba a sessao."""

    access_token: str
    token_type: Literal["Bearer"]
    expires_in: int
    refresh_token: str
    refresh_expires_in: int
    session_id: str
    amr: list[str]
    acr: Literal["aal1", "aal2"]


class AuthTokenResponse(AuthRefreshResponse):
    """A troca do codigo do widget (authorization_code)."""

    user: AuthTokenUser
    #: A verificacao do cadastro com KYC no mesmo flow; None no login.
    verification_id: Union[str, None]


class M2mTokenResponse(TypedDict):
    """O token do cliente M2M (client_credentials): sem refresh."""

    access_token: str
    token_type: Literal["Bearer"]
    expires_in: int
    scope: str


class AuthRevokeRequest(TypedDict, total=False):
    token: str
    token_type_hint: Literal["refresh_token"]
    session_id: str


class AuthRevokeResponse(TypedDict):
    revoked: Literal[True]


class _AuthIntrospectRequestRequired(TypedDict):
    token: str


class AuthIntrospectRequest(_AuthIntrospectRequestRequired, total=False):
    # POST /auth/introspect (RFC 7662 2.1).
    token_type_hint: Literal["access_token"]


class _AuthIntrospectResponseRequired(TypedDict):
    active: bool


class AuthIntrospectResponse(_AuthIntrospectResponseRequired, total=False):
    # RFC 7662 2.2: token inativo, desconhecido, vencido, de sessao revogada ou de cliente revogado volta so
    # {"active": False}.
    token_type: Literal["Bearer"]
    sub: str
    client_id: str
    aud: Union[str, list[str]]
    iss: str
    exp: int
    iat: int
    jti: str
    sid: str
    scope: str


class AuthUser(TypedDict):
    object: Literal["user"]
    id: str
    status: AuthUserStatus
    email: Union[str, None]
    email_verified: bool
    #: Mascarado na lista; inteiro na leitura por id.
    phone: Union[str, None]
    phone_verified: bool
    external_id: Union[str, None]
    #: Nome do perfil (ate 100 caracteres). No golden desde 78bd07e85.
    first_name: Union[str, None]
    #: Sobrenome do perfil (ate 100 caracteres).
    last_name: Union[str, None]
    has_image: bool
    #: URL assinada e curta da foto do perfil, ou None.
    image_url: Union[str, None]
    public_metadata: dict[str, Any]
    password_set: bool
    created_at: str
    updated_at: str
    last_sign_in_at: Union[str, None]


class AuthUserDetail(AuthUser):
    private_metadata: dict[str, Any]
    password_disabled: bool
    mfa_factors: list[AuthMfaFactor]
    identity_verification_id: Union[str, None]


class AuthUserList(TypedDict):
    object: Literal["list"]
    data: list[AuthUser]
    has_more: bool
    next_cursor: Union[str, None]


class AuthUserUpdateRequest(TypedDict, total=False):
    external_id: Union[str, None]
    public_metadata: dict[str, Any]
    private_metadata: dict[str, Any]
    status: Literal["active", "disabled", "locked"]
    #: Vazio ou None apaga (ate 400 caracteres no corpo).
    first_name: Union[str, None]
    last_name: Union[str, None]


class AuthUserDeleted(TypedDict):
    object: Literal["user"]
    id: str
    deleted: Literal[True]


class AuthUserSessionsRevoked(TypedDict):
    revoked: int


# a liberacao do recadastro do rosto (uso unico, 24 h; no login a pessoa faz a prova completa).
class AuthFaceReenrollRequest(TypedDict):
    reason: str


class AuthFaceReenrollGrant(TypedDict):
    object: Literal["face_reenroll_grant"]
    id: str
    user_id: str
    status: Literal["pending_approval", "authorized", "consumed", "revoked", "expired"]
    reason: str
    requested_via: Literal["dashboard", "api"]
    requested_by: Optional[str]
    approved_by: Optional[str]
    created_at: str
    authorized_at: Optional[str]
    expires_at: str
    consumed_at: Optional[str]
    outcome: Optional[Literal["approved", "refused"]]
    decided_at: Optional[str]


# A lista de espera do cadastro.
AuthWaitlistStatus = Literal["pending", "invited", "revoked", "completed"]


class AuthWaitlistEntry(TypedDict):
    object: Literal["waitlist_entry"]
    id: str
    email: str
    status: AuthWaitlistStatus
    created_at: str
    invited_at: Optional[str]
    revoked_at: Optional[str]
    completed_at: Optional[str]


class AuthWaitlistList(TypedDict):
    object: Literal["list"]
    data: List[AuthWaitlistEntry]
    has_more: bool
    next_cursor: Optional[str]


# A empresa do usuario final e o link do portal de admin.
class _AuthOrganizationCreateReq(TypedDict):
    name: str


class AuthOrganizationCreateRequest(_AuthOrganizationCreateReq, total=False):
    external_id: Optional[str]
    domains: List[str]


class AuthOrganizationDomain(TypedDict):
    id: str
    domain: str
    state: Literal["pending", "verified"]
    method: Literal["developer", "dns"]
    verified_at: Optional[str]


class AuthSsoConnection(TypedDict):
    id: str
    protocol: Literal["saml", "oidc"]
    status: Literal["draft", "active", "inactive"]
    name: str
    saml_idp_entity_id: Optional[str]
    saml_idp_sso_url: Optional[str]
    saml_certificates: List[dict]
    oidc_issuer: Optional[str]
    oidc_client_id: Optional[str]
    default_role: str
    sp: dict
    created_at: str


class AuthOrganization(TypedDict):
    id: str
    name: str
    external_id: Optional[str]
    domains: List[AuthOrganizationDomain]
    domains_next_cursor: Optional[str]
    domains_has_more: bool
    connections: List[AuthSsoConnection]
    created_at: str


class AuthOrganizationDomainPage(TypedDict):
    data: List[AuthOrganizationDomain]
    next_cursor: Optional[str]
    has_more: bool


AuthPortalIntent = Literal["sso", "dsync", "domain_verification", "audit_logs", "log_streams"]


class AuthPortalLinkRequest(TypedDict):
    intent: AuthPortalIntent


class AuthPortalLink(TypedDict):
    link: str
    expires_at: str


# Os Audit Logs do seu app.
class _AuditLogEventReq(TypedDict):
    action: str
    occurred_at: str
    actor: dict
    targets: List[dict]


class AuditLogEventRequest(_AuditLogEventReq, total=False):
    organization_id: Optional[str]
    context: Optional[dict]
    metadata: Optional[dict]
    version: int


class AuditLogBatchRequest(TypedDict):
    events: List[AuditLogEventRequest]


class AuditLogIngestResponse(TypedDict):
    data: List[dict]


class AuditLogEvent(TypedDict):
    id: str
    organization_id: Optional[str]
    action: str
    occurred_at: str
    actor: dict
    targets: List[dict]
    context: dict
    metadata: Optional[dict]
    version: int
    created_at: str


class AuditLogEventList(TypedDict):
    data: List[AuditLogEvent]
    next_cursor: Optional[str]


class _AuditLogExportReq(TypedDict):
    range_start: str
    range_end: str


class AuditLogExportRequest(_AuditLogExportReq, total=False):
    organization_id: Optional[str]
    actions: List[str]
    actor_ids: List[str]
    target_ids: List[str]


class AuditLogExport(TypedDict):
    id: str
    object: Literal["audit_log_export"]
    status: Literal["pending", "running", "ready", "failed", "expired"]
    organization_id: Optional[str]
    range_start: str
    range_end: str
    row_count: Optional[int]
    last_hash: Optional[str]
    url: Optional[str]
    url_expires_at: Optional[str]
    error: Optional[str]
    created_at: str


class _AuditLogSchemaReq(TypedDict):
    target_types: List[str]


class AuditLogSchemaRequest(_AuditLogSchemaReq, total=False):
    metadata_keys: List[str]


class AuditLogSchema(TypedDict):
    action: str
    target_types: List[str]
    metadata_keys: List[str]


class _AuditLogRetentionReq(TypedDict):
    retention_months: int


class AuditLogRetentionRequest(_AuditLogRetentionReq, total=False):
    organization_id: Optional[str]


class AuditLogRetention(TypedDict):
    organization_id: Optional[str]
    retention_months: int
    included_days: int


FgaConsistency = Literal["higher_consistency", "minimize_latency"]


class FgaTupleKey(TypedDict):
    #: `tipo:id`.
    object: str
    relation: str
    #: `tipo:id` ou `tipo:id#relacao`.
    user: str


class _FgaCheckRequestReq(TypedDict):
    object: str
    relation: str
    user: str


class FgaCheckRequest(_FgaCheckRequestReq, total=False):
    model_id: str
    consistency: FgaConsistency


class FgaCheckResponse(TypedDict):
    allowed: bool
    model_id: str


class _FgaBatchCheckRequestReq(TypedDict):
    checks: list[dict[str, Any]]


class FgaBatchCheckRequest(_FgaBatchCheckRequestReq, total=False):
    model_id: str
    consistency: FgaConsistency


class FgaBatchCheckResponse(TypedDict):
    model_id: str
    #: Na ordem das checagens: {"allowed": bool} ou {"error": {"code": str}}.
    results: list[dict[str, Any]]


class FgaWriteTuplesRequest(TypedDict, total=False):
    writes: list[FgaTupleKey]
    deletes: list[FgaTupleKey]


class FgaWriteTuplesResponse(TypedDict):
    written: int
    deleted: int
    model_id: str


class FgaTupleList(TypedDict):
    tuples: list[FgaTupleKey]
    next_cursor: Union[str, None]


class _FgaListObjectsRequestReq(TypedDict):
    type: str
    relation: str
    user: str


class FgaListObjectsRequest(_FgaListObjectsRequestReq, total=False):
    model_id: str


class FgaListObjectsResponse(TypedDict):
    objects: list[str]
    truncated: bool
    model_id: str


class _FgaModelRequestReq(TypedDict):
    type_definitions: list[dict[str, Any]]


class FgaModelRequest(_FgaModelRequestReq, total=False):
    schema_version: str


class FgaModelResponse(TypedDict):
    model_id: str


# ── Open Finance (item 176): a porta de API. O documento so mascarado e os INDICADORES calculados (centavos, medias
# mensais salvo quando o nome diz outra coisa; None = nao lido, nunca zero). Nunca o extrato nem o agregador.
OpenFinanceConnectionStatus = Literal["awaiting_holder", "connecting", "processing", "completed", "declined", "failed", "expired", "revoked"]
#: holder_mismatch: a conta e de outra pessoa (sinal de fraude; a leitura e cobrada). Os demais sao erro, nada cobrado.
OpenFinanceFailureReason = Literal[
    "consent_not_granted", "consent_revoked", "institution_unavailable", "login_error", "provider_unavailable", "holder_mismatch", "no_data",
]


class _OpenFinanceConnectionFields(TypedDict):
    """Os campos sempre presentes do objeto open_finance_connection."""

    object: Literal["open_finance_connection"]
    id: str
    status: OpenFinanceConnectionStatus
    failure_reason: Union[OpenFinanceFailureReason, None]
    mode: Literal["single_read", "monitoring"]
    subject_type: Literal["person", "company"]
    document_mask: Union[str, None]
    verification_id: Union[str, None]
    external_reference: Union[str, None]
    holder_match: Union[Literal["match", "mismatch", "unavailable"], None]
    indicators: Union[Dict[str, Any], None]
    coverage: Union[Dict[str, Any], None]
    price_cents: Union[int, None]
    charged: bool
    revoked: bool
    livemode: bool
    expires_at: str
    created_at: str
    completed_at: Union[str, None]
    raw_purge_at: Union[str, None]


class OpenFinanceConnection(_OpenFinanceConnectionFields, total=False):
    """O objeto open_finance_connection. `connect_url` so vem na criacao (o link para mandar ao titular, 24 horas)."""

    connect_url: str


class CreateOpenFinanceConnectionRequest(TypedDict, total=False):
    """O corpo de POST /open-finance/connections: verification_id (aprovada) ou document."""

    subject_type: Literal["person", "company"]
    document: str
    representative_document: str
    verification_id: str
    flow_id: str
    mode: Literal["single_read", "monitoring"]
    external_reference: str


class OpenFinanceConnectionList(TypedDict):
    """Uma pagina de conexoes, da mais nova para a mais antiga. Pagine com starting_after = o ultimo id."""

    object: Literal["list"]
    data: List[OpenFinanceConnection]
    has_more: bool


SCHEMA_CLASSES: dict[str, type] = {
    "AuthRefreshResponse": AuthRefreshResponse,
    "AuthRevokeRequest": AuthRevokeRequest,
    "AuthRevokeResponse": AuthRevokeResponse,
    "AuthIntrospectRequest": AuthIntrospectRequest,
    "AuthIntrospectResponse": AuthIntrospectResponse,
    "AuthTokenResponse": AuthTokenResponse,
    "AuthTokenUser": AuthTokenUser,
    "AuthUser": AuthUser,
    "AuthUserDeleted": AuthUserDeleted,
    "AuthUserDetail": AuthUserDetail,
    "AuthUserList": AuthUserList,
    "AuthUserSessionsRevoked": AuthUserSessionsRevoked,
    "AuthFaceReenrollRequest": AuthFaceReenrollRequest,
    "AuthFaceReenrollGrant": AuthFaceReenrollGrant,
    "AuthWaitlistEntry": AuthWaitlistEntry,
    "AuthWaitlistList": AuthWaitlistList,
    "AuditLogBatchRequest": AuditLogBatchRequest,
    "AuditLogEvent": AuditLogEvent,
    "AuditLogEventList": AuditLogEventList,
    "AuditLogEventRequest": AuditLogEventRequest,
    "AuditLogExport": AuditLogExport,
    "AuditLogExportRequest": AuditLogExportRequest,
    "AuditLogIngestResponse": AuditLogIngestResponse,
    "AuditLogRetention": AuditLogRetention,
    "AuditLogRetentionRequest": AuditLogRetentionRequest,
    "AuditLogSchema": AuditLogSchema,
    "AuditLogSchemaRequest": AuditLogSchemaRequest,
    "AuthOrganization": AuthOrganization,
    "AuthOrganizationCreateRequest": AuthOrganizationCreateRequest,
    "AuthOrganizationDomain": AuthOrganizationDomain,
    "AuthOrganizationDomainPage": AuthOrganizationDomainPage,
    "AuthPortalLink": AuthPortalLink,
    "AuthPortalLinkRequest": AuthPortalLinkRequest,
    "AuthSsoConnection": AuthSsoConnection,
    "AuthUserUpdateRequest": AuthUserUpdateRequest,
    "FgaBatchCheckRequest": FgaBatchCheckRequest,
    "FgaBatchCheckResponse": FgaBatchCheckResponse,
    "FgaCheckRequest": FgaCheckRequest,
    "FgaCheckResponse": FgaCheckResponse,
    "FgaListObjectsRequest": FgaListObjectsRequest,
    "FgaListObjectsResponse": FgaListObjectsResponse,
    "FgaModelRequest": FgaModelRequest,
    "FgaModelResponse": FgaModelResponse,
    "FgaTupleKey": FgaTupleKey,
    "FgaTupleList": FgaTupleList,
    "FgaWriteTuplesRequest": FgaWriteTuplesRequest,
    "FgaWriteTuplesResponse": FgaWriteTuplesResponse,
    "M2mTokenResponse": M2mTokenResponse,
    "ScreeningCheckData": ScreeningCheckData,
    "ScreeningCheckRequest": ScreeningCheckRequest,
    "ScreeningCheckResponse": ScreeningCheckResponse,
    "CreatePixPaymentRequest": CreatePixPaymentRequest,
    "PixPayment": PixPayment,
    "PixPaymentCreated": PixPaymentCreated,
    "RecordCreditOutcomesRequest": RecordCreditOutcomesRequest,
    "RecordCreditOutcomesResponse": RecordCreditOutcomesResponse,
    "CreateCreditAnalysisRequest": CreateCreditAnalysisRequest,
    "CreditAnalysis": CreditAnalysis,
    "CreditScorePerformance": CreditScorePerformance,
    "CreditPortfolioDecision": CreditPortfolioDecision,
    "ApiKeySelfRevocation": ApiKeySelfRevocation,
    "CreditPortfolioDecisionList": CreditPortfolioDecisionList,
    "CreditDeskCase": CreditDeskCase,
    "CreditDeskCaseList": CreditDeskCaseList,
    "CreditDeskCaseDetail": CreditDeskCaseDetail,
    "CreditDeskAttachment": CreditDeskAttachment,
    "CreditAuditPackage": CreditAuditPackage,
    "CreditScorePerformanceLine": CreditScorePerformanceLine,
    "CreditScorePerformanceDrift": CreditScorePerformanceDrift,
    "CreditOutcomesInvalidError": CreditOutcomesInvalidError,
    "PixPaymentWebhookEnvelope": PixPaymentWebhookEnvelope,
    "CreatePixDestinationRequest": CreatePixDestinationRequest,
    "PixDestination": PixDestination,
    "PixDestinationCreated": PixDestinationCreated,
    "PixDestinationSummary": PixDestinationSummary,
    "PixDestinationList": PixDestinationList,
    "PixDestinationPaymentList": PixDestinationPaymentList,
    "PixDestinationEntry": PixDestinationEntry,
    "PixDestinationEntryList": PixDestinationEntryList,
    "PixDestinationWebhookEnvelope": PixDestinationWebhookEnvelope,
    # A assinatura qualificada ICP-Brasil (/esignature).
    "EsignatureDocument": EsignatureDocument,
    "EsignatureRequest": EsignatureRequest,
    "EsignatureQualifiedWebhookData": EsignatureQualifiedWebhookData,
    "EsignatureQualifiedWebhookEnvelope": EsignatureQualifiedWebhookEnvelope,
    # A titularidade de conta por Pix de um centavo.
    "PixOwnershipCheck": PixOwnershipCheck,
    "PixOwnershipWebhookEnvelope": PixOwnershipWebhookEnvelope,
    # A validacao de conta de destino.
    "BankAccountCheck": BankAccountCheck,
    "BankAccountCheckWebhookEnvelope": BankAccountCheckWebhookEnvelope,
    "CreditEngineWebhookEnvelope": CreditEngineWebhookEnvelope,
    "CreditDeskCaseWebhookData": CreditDeskCaseWebhookData,
    "CreditReviewWebhookData": CreditReviewWebhookData,
    "CreditPolicyChangeWebhookData": CreditPolicyChangeWebhookData,
    "CreditPolicyExperimentWebhookData": CreditPolicyExperimentWebhookData,
    "CreditNotificationWebhookData": CreditNotificationWebhookData,
    # o Open Finance (a porta de API e o dado do fato).
    "OpenFinanceConnectionWebhookData": OpenFinanceConnectionWebhookData,
    "OpenFinanceConnection": OpenFinanceConnection,
    "OpenFinanceConnectionList": OpenFinanceConnectionList,
    # O Bloqueio de IP suspeito (item 134).
    "IpBlock": IpBlock,
    "IpBlockWebhookEnvelope": IpBlockWebhookEnvelope,
    "EsignatureVerification": EsignatureVerification,
    "SignedDocumentLink": SignedDocumentLink,
    "VerifyEsignatureRequest": VerifyEsignatureRequest,
    "ErrorEnvelope": ErrorEnvelope,
    "CreateSessionRequest": CreateSessionRequest,
    "CreateLinkRequest": CreateLinkRequest,
    "ReplayRequest": ReplayRequest,
    "VerificationSession": VerificationSession,
    "IngestResponse": IngestResponse,
    "VerificationLink": VerificationLink,
    "UndeliveredWebhookEvent": UndeliveredWebhookEvent,
    "WebhookEventList": WebhookEventList,
    "WebhookEventCursorPage": WebhookEventCursorPage,
    "ReplayResult": ReplayResult,
    "ReplayResponse": ReplayResponse,
    "CapabilityModule": CapabilityModule,
    "CapabilitiesContext": CapabilitiesContext,
    "Capabilities": Capabilities,
    "WebhookData": WebhookData,
    "WebhookEnvelope": WebhookEnvelope,
    "PldAlertWebhookData": PldAlertWebhookData,
    "PldAlertWebhookEnvelope": PldAlertWebhookEnvelope,
    "PassiveLivenessData": PassiveLivenessData,
    "CreditDecisionData": CreditDecisionData,
    "HouseScore": HouseScore,
    "IncomeProofCheckData": IncomeProofCheckData,
    "EmploymentProofCheckData": EmploymentProofCheckData,
    "RegistratoReportCheckData": RegistratoReportCheckData,
    "CadinReportCheckData": CadinReportCheckData,
    "CertificateUploadCheckData": CertificateUploadCheckData,
    "EmployerCheckCheckData": EmployerCheckCheckData,
    "CompanyGroupCheckData": CompanyGroupCheckData,
    "CreditMonitoringCheckData": CreditMonitoringCheckData,
    "ClientCreditSourceCheckData": ClientCreditSourceCheckData,
    "FaceTokenCheckData": FaceTokenCheckData,
    "EsignatureQualifiedCheckData": EsignatureQualifiedCheckData,
    "OpenFinanceCheckData": OpenFinanceCheckData,
    "PasskeyWebhookData": PasskeyWebhookData,
    "PasskeyWebhookEnvelope": PasskeyWebhookEnvelope,
    "ActRejectedWebhookData": ActRejectedWebhookData,
    "ActRejectedWebhookEnvelope": ActRejectedWebhookEnvelope,
    "UserAuthWebhookData": UserAuthWebhookData,
    "UserAuthWebhookEnvelope": UserAuthWebhookEnvelope,
}

# O vocabulario fechado de cada filtro de query das leituras paginadas: (rota logica, parametro, Literal). O gate
# confere contra o `enum` do parametro na rota do golden.
QUERY_ENUM_BINDINGS: list[tuple[str, str, object]] = [
    ("list_pix_destinations", "status", PixDestinationStatus),
    ("list_pix_destination_payments", "status", PixPaymentStatus),
    ("list_pix_destination_entries", "type", PixDestinationEntryType),
]

# Enums que o gate confere contra o golden: (schema, caminho, Literal, nullable, aberto).
ENUM_BINDINGS: list[tuple[str, tuple[str, ...], object, bool, bool]] = [
    ("CreditDeskCase", ("kind",), CreditDeskCaseKind, False, False),
    ("CreditDeskCase", ("state",), CreditDeskCaseState, False, False),
    ("CreditDeskCase", ("environment",), Environment, False, False),
    ("CreditDeskCase", ("engine_decision",), CreditDeskEngineDecision, False, False),
    ("CreditDeskCase", ("source_result",), CreditDeskSourceResult, True, False),
    ("CreditDeskCase", ("decision",), CreditDeskDecision, True, False),
    ("CreditDeskCase", ("reason_code",), CreditDeskReasonCode, True, False),
    ("CreditDeskAttachment", ("kind",), CreditDeskAttachmentKind, False, False),
    ("CreditDeskAttachment", ("content_type",), CreditDeskAttachmentType, False, False),
    ("CreditAuditPackage", ("environment",), Environment, False, False),
    ("ScreeningCheckRequest", ("purpose",), ScreeningPurpose, False, False),
    ("ScreeningCheckResponse", ("screening", "result"), ScreeningResult, False, False),
    ("ScreeningCheckResponse", ("query", "environment"), Environment, False, False),
    ("PixPayment", ("status",), PixPaymentStatus, False, False),
    ("PixPaymentWebhookEnvelope", ("event",), PixPaymentWebhookEventType, False, False),
    ("PixPayment", ("failure", "code"), PixPaymentFailureCode, False, False),
    ("PixPayment", ("last_attempt", "code"), PixPaymentAttemptCode, False, False),
    ("PixPayment", ("destination", "account_type"), PixAccountType, False, False),
    ("PixPaymentCreated", ("status",), PixPaymentStatus, False, False),
    ("PixPaymentCreated", ("failure", "code"), PixPaymentFailureCode, False, False),
    ("PixPaymentCreated", ("last_attempt", "code"), PixPaymentAttemptCode, False, False),
    ("PixPaymentCreated", ("destination", "account_type"), PixAccountType, False, False),
    ("CreatePixPaymentRequest", ("destination", "account_type"), PixAccountType, False, False),
    # As contas de destino e o extrato.
    ("CreatePixDestinationRequest", ("destination", "account_type"), PixAccountType, False, False),
    ("PixDestination", ("status",), PixDestinationStatus, False, False),
    ("PixDestination", ("ownership",), PixDestinationOwnership, False, False),
    ("PixDestination", ("account_type",), PixAccountType, False, False),
    ("PixDestinationCreated", ("status",), PixDestinationStatus, False, False),
    ("PixDestinationCreated", ("ownership",), PixDestinationOwnership, False, False),
    ("PixDestinationCreated", ("account_type",), PixAccountType, False, False),
    ("PixDestinationEntry", ("type",), PixDestinationEntryType, False, False),
    ("PixDestinationWebhookEnvelope", ("event",), PixDestinationWebhookEventType, False, False),
    # A assinatura qualificada ICP-Brasil.
    ("EsignatureRequest", ("status",), EsignatureRequestStatus, False, False),
    ("EsignatureRequest", ("reason",), EsignatureQualifiedReason, True, False),
    ("EsignatureRequest", ("format",), Literal["PAdES"], True, False),
    ("EsignatureRequest", ("signer", "kind"), EsignatureHolderKind, False, False),
    ("EsignatureQualifiedWebhookData", ("esignature_qualified", "status"), EsignatureRequestStatus, False, False),
    ("EsignatureQualifiedWebhookData", ("esignature_qualified", "reason"), EsignatureQualifiedReason, True, False),
    ("EsignatureQualifiedWebhookData", ("esignature_qualified", "signer", "kind"), EsignatureHolderKind, False, False),
    ("EsignatureQualifiedWebhookEnvelope", ("event",), EsignatureQualifiedWebhookEventType, False, False),
    ("PixOwnershipWebhookEnvelope", ("event",), PixOwnershipWebhookEventType, False, False),
    ("BankAccountCheckWebhookEnvelope", ("event",), BankAccountCheckWebhookEventType, False, False),
    ("CreditEngineWebhookEnvelope", ("event",), CreditEngineWebhookEventType, False, False),
    ("CreditDeskCaseWebhookData", ("object",), Literal["credit_desk_case"], False, False),
    ("CreditDeskCaseWebhookData", ("kind",), CreditDeskCaseKind, False, False),
    ("CreditDeskCaseWebhookData", ("state",), CreditDeskCaseState, False, False),
    ("CreditDeskCaseWebhookData", ("decision",), CreditDeskDecision, True, False),
    ("CreditDeskCaseWebhookData", ("reason_code",), CreditDeskReasonCode, True, False),
    ("CreditDeskCaseWebhookData", ("source_result",), CreditDeskSourceResult, True, False),
    ("CreditReviewWebhookData", ("object",), Literal["credit_review"], False, False),
    ("CreditPolicyChangeWebhookData", ("object",), Literal["credit_policy_change"], False, False),
    ("CreditPolicyExperimentWebhookData", ("object",), Literal["credit_policy_experiment"], False, False),
    ("CreditNotificationWebhookData", ("object",), Literal["credit_notification"], False, False),
    ("CreditNotificationWebhookData", ("target_type",), Literal["decision", "reason"], False, False),
    ("CreditNotificationWebhookData", ("policy_type",), Literal["count", "percent", "percent_change"], False, False),
    ("CreditNotificationWebhookData", ("operator",), Literal["eq", "gt", "gte", "lt", "lte"], False, False),
    ("BankAccountCheck", ("status",), BankAccountCheckStatus, False, False),
    ("BankAccountCheck", ("purpose",), Literal["pre_payment"], False, False),
    ("IpBlockWebhookEnvelope", ("event",), IpBlockWebhookEventType, False, False),
    ("IpBlock", ("action",), IpBlockAction, False, False),
    ("IpBlock", ("class",), IpBlockClass, False, False),
    ("IpBlock", ("reasons", "[]"), IpBlockReason, False, False),
    ("EsignatureQualifiedCheckData", ("esignature_qualified", "status"), EsignatureRequestStatus, False, False),
    ("EsignatureVerification", ("document_state",), EsignatureDocumentState, False, False),
    ("EsignatureVerification", ("signatures", "[]", "state"), EsignatureSignatureState, False, False),
    ("PixDestinationPaymentList", ("data", "[]", "status"), PixPaymentStatus, False, False),
    ("VerificationSession", ("environment",), Environment, False, False),
    ("VerificationSession", ("status",), SessionStatus, False, False),
    ("VerificationSession", ("decision", "verdict"), AccountVerdict, False, False),
    ("VerificationSession", ("policy", "allow_pep_source"), SessionPolicySource, False, False),
    ("VerificationSession", ("policy", "allow_betting_ban_source"), BettingPolicySource, False, False),
    ("CreateLinkRequest", ("environment",), Environment, False, False),
    ("VerificationLink", ("environment",), Environment, False, False),
    ("VerificationLink", ("created_via",), LinkCreatedVia, False, False),
    ("VerificationLink", ("status",), VerificationLinkStatus, False, False),
    ("UndeliveredWebhookEvent", ("event_type",), UndeliveredEventType, False, False),
    ("CapabilityModule", ("status",), CapabilityModuleStatus, False, False),
    ("CapabilityModule", ("decision",), CapabilityDecision, False, False),
    ("CapabilitiesContext", ("environment",), Environment, True, False),
    ("CapabilitiesContext", ("pricing",), CapabilitiesPricing, False, False),
    ("WebhookData", ("status",), KnownVerificationStatus, False, True),
    ("WebhookData", ("risk_level",), RiskLevel, True, False),
    ("WebhookData", ("recommendation",), Recommendation, True, False),
    ("WebhookData", ("environment",), Environment, False, False),
    ("WebhookEnvelope", ("event",), VerificationWebhookEventType, False, True),
    ("PasskeyWebhookEnvelope", ("event",), PasskeyWebhookEventType, False, False),
    ("PassiveLivenessData", ("status",), PassiveLivenessStatus, True, False),
    ("PassiveLivenessData", ("liveness", "band"), PassiveLivenessBand, True, False),
    ("PassiveLivenessData", ("liveness", "evidence_level"), PassiveLivenessEvidenceLevel, True, False),
    ("PassiveLivenessData", ("match", "status"), PassiveLivenessMatchStatus, True, False),
    ("CreditDecisionData", ("decision",), CreditDecisionValue, True, False),
    ("IncomeProofCheckData", ("income", "status"), DocumentReadStatus, False, False),
    ("IncomeProofCheckData", ("income", "documents", "[]", "authenticity_level"), DocumentAuthenticityLevel, True, False),
    ("IncomeProofCheckData", ("income", "documents", "[]", "declared_income_status"), DeclaredIncomeStatus, True, False),
    ("IncomeProofCheckData", ("income", "documents", "[]", "findings", "[]"), DocumentFindingCode, False, False),
    ("EmploymentProofCheckData", ("employment", "status"), DocumentReadStatus, False, False),
    ("EmploymentProofCheckData", ("employment", "authenticity_level"), DocumentAuthenticityLevel, True, False),
    ("RegistratoReportCheckData", ("registrato", "status"), DocumentReadStatus, False, False),
    ("RegistratoReportCheckData", ("registrato", "documents", "[]", "authenticity_level"), DocumentAuthenticityLevel, True, False),
    ("RegistratoReportCheckData", ("registrato", "documents", "[]", "findings", "[]"), DocumentFindingCode, False, False),
    ("CadinReportCheckData", ("cadin", "status"), DocumentReadStatus, False, False),
    ("CadinReportCheckData", ("cadin", "documents", "[]", "authenticity_level"), DocumentAuthenticityLevel, True, False),
    ("CadinReportCheckData", ("cadin", "documents", "[]", "findings", "[]"), DocumentFindingCode, False, False),
    ("CertificateUploadCheckData", ("certificate", "status"), DocumentReadStatus, False, False),
    ("CertificateUploadCheckData", ("certificate", "documents", "[]", "authenticity_level"), DocumentAuthenticityLevel, True, False),
    ("CertificateUploadCheckData", ("certificate", "documents", "[]", "findings", "[]"), DocumentFindingCode, False, False),
    ("EmployerCheckCheckData", ("employer", "status"), DocumentReadStatus, False, False),
    ("CompanyGroupCheckData", ("status",), CompanyGroupDataStatus, False, False),
    ("CompanyGroupCheckData", ("truncated_by",), CompanyGroupTruncation, True, False),
    ("CreditMonitoringCheckData", ("credit_monitoring", "changes", "[]", "kind"), CreditMonitoringChangeKind, False, False),
    ("ClientCreditSourceCheckData", ("client_credit_source", "status"), ClientCreditSourceStatus, False, False),
    ("FaceTokenCheckData", ("decision",), FaceTokenDecision, True, False),
    ("CreditDecisionData", ("reasons", "[]", "code"), CreditReasonCode, True, False),
    ("CreditDecisionData", ("capacity", "income_basis_source"), CreditIncomeBasisSource, True, False),
    ("CreditDecisionData", ("sources", "[]", "status"), CreditSourceStatus, True, False),
    ("CreditDecisionData", ("sources", "[]", "origin"), CreditSourceOrigin, True, False),
    ("CreditDecisionData", ("explanation", "reasons", "[]", "code"), CreditReasonCode, True, False),
    ("CreditDecisionData", ("explanation", "sources", "[]", "origin"), CreditSourceOrigin, True, False),
    ("HouseScore", ("band",), HouseScoreBand, True, False),
    ("HouseScore", ("unscored_reason",), HouseScoreUnscoredReason, True, False),
    ("PasskeyWebhookData", ("environment",), Environment, False, False),
    ("PasskeyWebhookData", ("status",), PasskeyWebhookStatus, False, False),
    ("PasskeyWebhookData", ("bound_by",), PasskeyBoundBy, True, False),
    ("PasskeyWebhookData", ("assurance",), PasskeyAssurance, True, False),
    ("PasskeyWebhookData", ("revoke_reason",), PasskeyRevokeReason, True, False),
    ("WebhookData", ("billing", "waived"), WebhookBillingWaived, False, False),
    ("IngestResponse", ("transaction_gate", "verdict"), GateVerdict, False, False),
    ("VerificationSession", ("decision", "step_up", "factor"), StepUpFactor, False, False),
    ("VerificationSession", ("decision", "step_up", "reason"), StepUpReason, False, False),
    ("IngestResponse", ("transaction_gate", "step_up", "factor"), StepUpFactor, False, False),
    ("IngestResponse", ("transaction_gate", "step_up", "reason"), StepUpReason, False, False),
    ("CreateSessionRequest", ("transaction", "type"), TransactionType, False, False),
    ("CreateSessionRequest", ("transaction", "status"), TransactionStatus, False, False),
    ("CreateSessionRequest", ("transaction", "method"), TransactionMethod, False, False),
    ("CreateSessionRequest", ("transaction", "pix_purpose"), PixPurpose, False, False),
    ("CreateSessionRequest", ("transaction", "dispute_reason"), DisputeReason, False, False),
    ("CreateSessionRequest", ("transaction", "direction"), TransactionDirection, False, False),
    ("CreateSessionRequest", ("transaction", "instrument", "kind"), TransactionInstrumentKind, False, False),
    ("CreateSessionRequest", ("expected_address", "uf"), BrUf, False, False),
    ("CreateSessionRequest", ("act", "currency"), ActCurrency, False, False),
    ("CreateSessionRequest", ("pix_device", "platform"), PixDevicePlatform, False, False),
    ("CreateSessionRequest", ("pld_profile", "activity_code", "kind"), PldActivityCodeKind, False, False),
    ("CreateSessionRequest", ("pld_profile", "risk_class"), PldRiskClass, False, False),
    ("PldAlertWebhookData", ("severity",), PldAlertSeverity, False, False),
    ("PldAlertWebhookData", ("kind",), PldAlertKind, False, False),
    ("CreateSessionRequest", ("consultation_authorization", "scope"), ConsultationScope, False, False),
    ("CreateSessionRequest", ("credit_relationship",), CreditRelationship, False, False),
    ("CreateSessionRequest", ("credit_request", "product"), CreditProduct, False, False),
    ("CreateSessionRequest", ("credit_request", "amortization"), CreditAmortization, False, False),
    ("CreateSessionRequest", ("credit_request", "payroll_regime"), PayrollRegime, False, False),
    ("CreateSessionRequest", ("credit_request", "declared_income_basis"), DeclaredIncomeBasis, False, False),
    ("CreateSessionRequest", ("auth", "code_challenge_method"), UserAuthChallengeMethod, False, False),
    ("CreateSessionRequest", ("auth", "intent"), UserAuthIntent, False, False),
    ("CreateSessionRequest", ("auth", "locale"), UserAuthLocale, False, False),
]

# Blocos ANINHADOS dos corpos de criacao que o gate confere contra o golden, nos dois sentidos:
# (schema, caminho, TypedDict). "[]" no caminho = o item de um array. Sem isto o miolo de um bloco
# (`expected_address.cep` obrigatorio, `uf` opcional) escapava do gate de topo.
NESTED_SHAPES: list[tuple[str, tuple[str, ...], type]] = [
    ("CreateSessionRequest", ("policy",), SessionPolicyOverride),
    ("CreateSessionRequest", ("monitoring",), MonitoringOption),
    ("CreateSessionRequest", ("transaction",), TransactionEvent),
    ("CreateSessionRequest", ("transaction", "device"), TransactionDevice),
    ("CreateSessionRequest", ("transaction", "instrument"), TransactionInstrument),
    ("CreateSessionRequest", ("transactions", "[]"), TransactionEvent),
    ("CreateSessionRequest", ("transactions", "[]", "device"), TransactionDevice),
    ("CreateSessionRequest", ("transactions", "[]", "instrument"), TransactionInstrument),
    ("CreateSessionRequest", ("account_event",), AccountEvent),
    ("CreateSessionRequest", ("account_event", "device"), AccountEventDevice),
    ("CreateSessionRequest", ("esignature",), EsignatureBlock),
    ("CreateLinkRequest", ("esignature",), EsignatureBlock),
    ("CreateSessionRequest", ("foreign_entity",), ForeignEntityBlock),
    ("CreateSessionRequest", ("foreign_entity", "beneficial_owners", "[]"), ForeignEntityOwner),
    ("CreateSessionRequest", ("consultation_authorization",), ConsultationAuthorizationBlock),
    ("CreateSessionRequest", ("credit_history_authorization",), CreditHistoryAuthorizationBlock),
    ("CreateSessionRequest", ("auth",), UserAuthBlock),
    ("CreateSessionRequest", ("expected_address",), ExpectedAddress),
    ("CreateSessionRequest", ("credit_request",), CreditRequest),
    ("CreateSessionRequest", ("source_input",), SourceInput),
    ("CreateSessionRequest", ("source_input", "crm"), CouncilRegistry),
    ("CreateSessionRequest", ("source_input", "cro"), DentalCouncilRegistry),
    ("CreateSessionRequest", ("source_input", "crbm"), BiomedicalCouncilRegistry),
    ("CreateSessionRequest", ("source_input", "pix_key"), PixKeyInput),
    ("CreateSessionRequest", ("source_input", "pix_payer"), PixPayerInput),
    ("CreateSessionRequest", ("act",), ActBlock),
    ("CreateLinkRequest", ("act",), LinkActBlock),
    ("CreateSessionRequest", ("pix_device",), PixDeviceBlock),
    ("CreateSessionRequest", ("pix_payment",), SessionPixPaymentBlock),
    ("CreateSessionRequest", ("pix_payment", "payer"), PixPaymentPayer),
    ("CreateSessionRequest", ("session_monitoring",), SessionMonitoringBlock),
    ("CreateSessionRequest", ("pld_profile",), PldProfile),
    ("CreateSessionRequest", ("pld_profile", "activity_code"), PldActivityCode),
    ("CreateLinkRequest", ("policy",), SessionPolicyOverride),
    # A resposta da criacao passou a ter blocos aninhados.
    ("VerificationSession", ("decision",), AccountDecision),
    ("VerificationSession", ("decision", "step_up"), AccountDecisionStepUp),
    ("VerificationSession", ("policy",), SessionPolicy),
    # A resposta de ingestao: os contadores e o bloco do Gate Transacional, com o step-up.
    ("IngestResponse", ("ingest",), IngestCounters),
    ("IngestResponse", ("transaction_gate",), GateResult),
    ("IngestResponse", ("transaction_gate", "step_up"), StepUpBlock),
    # A conta de destino de POST /v1/pix-destinations, que o Joi fechado do backend confere.
    ("CreatePixDestinationRequest", ("destination",), PixPaymentDestinationInput),
]
