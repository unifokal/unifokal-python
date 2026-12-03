"""Espelho runtime do openapi.json da API (mesma tabela do SDK TypeScript).

O gate tests/test_gate_contract.py confere CADA entrada daqui, e os TypedDicts de
unifokal.types, contra o golden por reflexao. Campo/rota/codigo novo no backend deixa o
gate vermelho no mesmo push que regenerar o golden.
"""
from __future__ import annotations

DEFAULT_BASE_URL = "https://api.unifokal.com/v1"

# rota logica -> (metodo, path, security, declara Idempotency-Key no golden)
API_ROUTES: dict[str, tuple[str, str, str, bool]] = {
    # 2026-09-03: False: a criacao de sessao nao le header de idempotencia. O `reference_id`
    # (obrigatorio no corpo) e a chave, do lado do servidor.
    "create_session": ("POST", "/verification-sessions", "secret", False),
    "create_link": ("POST", "/verification-links", "secret", False),
    "list_webhook_events": ("GET", "/webhook-events", "secret", False),
    "replay_webhook_events": ("POST", "/webhook-events/replay", "secret", False),
    "capabilities": ("GET", "/capabilities", "optional", False),
    # A triagem avulsa de PEP e sancoes por documento. Declara Idempotency-Key (a repeticao
    # reavalia sem cobrar de novo).
    "screening_check": ("POST", "/screening-checks", "secret", True),
    # O pagamento por biometria. Sem header de idempotencia: o `reference_id` do corpo e a chave, sem prazo.
    "create_pix_payment": ("POST", "/pix-payments", "secret", False),
    # A titularidade de conta por Pix de um centavo. Sem header: o
    # `reference_id` do corpo e a chave. O pagamento simulado so existe no sandbox.
    "create_pix_ownership_check": ("POST", "/pix-ownership-checks", "secret", False),
    "get_pix_ownership_check": ("GET", "/pix-ownership-checks/{id}", "secret", False),
    "cancel_pix_ownership_check": ("POST", "/pix-ownership-checks/{id}/cancel", "secret", False),
    "simulate_pix_ownership_payment": ("POST", "/sandbox/pix-ownership-checks/{id}/simulate-payment", "secret", False),
    # a porta de API do Open Finance (a chave secreta do ambiente; a criacao nao cobra, a leitura cobra uma vez).
    "create_open_finance_connection": ("POST", "/open-finance/connections", "secret", False),
    "list_open_finance_connections": ("GET", "/open-finance/connections", "secret", False),
    "get_open_finance_connection": ("GET", "/open-finance/connections/{id}", "secret", False),
    "revoke_open_finance_connection": ("DELETE", "/open-finance/connections/{id}", "secret", False),
    "create_bank_account_check": ("POST", "/bank-account-checks", "secret", False),
    "get_bank_account_check": ("GET", "/bank-account-checks/{id}", "secret", False),
    # As contas de destino e o extrato. O cadastro e idempotente
    # pela identidade da conta, sem header; as quatro leituras usam a mesma chave (uma chave por ambiente).
    "create_pix_destination": ("POST", "/pix-destinations", "secret", False),
    "list_pix_destinations": ("GET", "/pix-destinations", "secret", False),
    "get_pix_destination": ("GET", "/pix-destinations/{id}", "secret", False),
    "list_pix_destination_payments": ("GET", "/pix-destinations/{id}/payments", "secret", False),
    "list_pix_destination_entries": ("GET", "/pix-destinations/{id}/entries", "secret", False),
    # A assinatura qualificada ICP-Brasil: subir o PDF,
    # cancelar, ler, baixar e conferir.
    # the Idempotency-Key is required and keys the document (the same key = the same esd_).
    "create_esignature_document": ("POST", "/esignature/documents", "secret", True),
    "get_esignature_request": ("GET", "/esignature/requests/{id}", "secret", False),
    "get_signed_document": ("GET", "/esignature/requests/{id}/signed-document", "secret", False),
    "cancel_esignature_request": ("POST", "/esignature/requests/{id}/cancel", "secret", False),
    "verify_esignature": ("POST", "/esignature/verifications", "secret", False),
    # O desfecho de pagamento do programa de desfecho do motor de credito. Sem header: o par
    # analysis_id e period e a chave.
    "record_credit_outcomes": ("POST", "/credit-outcomes", "secret", False),
    # A API sincrona de credito e a reanalise: Idempotency-Key OBRIGATORIA no POST.
    "create_credit_analysis": ("POST", "/credit-analyses", "secret", True),
    "get_credit_analysis": ("GET", "/credit-analyses/{id}", "secret", False),
    # o pacote de auditoria da analise (cada leitura fica na trilha juridica com o SHA-256 do pacote).
    "get_credit_analysis_audit": ("GET", "/credit-analyses/{id}/audit", "secret", False),
    # a mesa de credito pela chave. O decide aceita Idempotency-Key (o SDK sempre manda uma).
    "list_credit_desk_cases": ("GET", "/credit-desk/cases", "secret", False),
    "get_credit_desk_case": ("GET", "/credit-desk/cases/{id}", "secret", False),
    "decide_credit_desk_case": ("POST", "/credit-desk/cases/{id}/decide", "secret", True),
    # a chave apresentada se revoga. Idempotente por natureza, sem header.
    "self_revoke_api_key": ("POST", "/api-keys/self/revoke", "secret", False),
    "list_credit_portfolio_decisions": ("GET", "/credit-portfolio-decisions", "secret", False),
    "get_credit_portfolio_decision": ("GET", "/credit-portfolio-decisions/{id}", "secret", False),
    # A medida do Score UNIFOKAL na sua carteira e o ultimo PSI do score.
    "get_credit_score_performance": ("GET", "/credit-score/performance", "secret", False),
    # O login dos seus usuarios. A chave secreta do ambiente; o client_credentials do cliente M2M vai com Basic, sem a chave.
    "auth_token": ("POST", "/auth/token", "secret", False),
    "auth_revoke": ("POST", "/auth/revoke", "secret", False),
    "auth_introspect": ("POST", "/auth/introspect", "secret", False),
    "auth_users_list": ("GET", "/auth/users", "secret", False),
    "auth_users_get": ("GET", "/auth/users/{id}", "secret", False),
    "auth_users_update": ("PATCH", "/auth/users/{id}", "secret", False),
    "auth_users_delete": ("DELETE", "/auth/users/{id}", "secret", False),
    "auth_users_unlock": ("POST", "/auth/users/{id}/unlock", "secret", False),
    "auth_users_revoke_sessions": ("POST", "/auth/users/{id}/sessions/revoke", "secret", False),
    "auth_users_face_reenroll": ("POST", "/auth/users/{id}/face-reenroll", "secret", False),
    "auth_waitlist_list": ("GET", "/auth/waitlist", "secret", False),
    "auth_waitlist_invite": ("POST", "/auth/waitlist/{id}/invite", "secret", False),
    "auth_waitlist_revoke": ("POST", "/auth/waitlist/{id}/revoke", "secret", False),
    # A empresa do usuario final e o link do portal (auth:organizations:read|write).
    "auth_organizations_create": ("POST", "/auth/organizations", "secret", False),
    "auth_organizations_get": ("GET", "/auth/organizations/{id}", "secret", False),
    "auth_organizations_list_domains": ("GET", "/auth/organizations/{id}/domains", "secret", False),
    "auth_organizations_portal_link": ("POST", "/auth/organizations/{id}/portal-links", "secret", False),
    # Os Audit Logs do seu app (a chave secreta do ambiente); a gravacao aceita Idempotency-Key.
    "audit_logs_ingest": ("POST", "/audit-logs/events", "secret", True),
    "audit_logs_list": ("GET", "/audit-logs/events", "secret", False),
    "audit_logs_export_create": ("POST", "/audit-logs/exports", "secret", False),
    "audit_logs_export_get": ("GET", "/audit-logs/exports/{id}", "secret", False),
    "audit_logs_schema_put": ("PUT", "/audit-logs/schemas/{action}", "secret", False),
    "audit_logs_retention_set": ("PUT", "/audit-logs/retention", "secret", False),
    # A autorizacao fina (FGA).
    "fga_check": ("POST", "/fga/check", "secret", False),
    "fga_batch_check": ("POST", "/fga/batch-check", "secret", False),
    "fga_read_tuples": ("GET", "/fga/tuples", "secret", False),
    "fga_list_objects": ("POST", "/fga/list-objects", "secret", False),
    "fga_write_tuples": ("POST", "/fga/tuples", "secret", False),
    "fga_write_model": ("PUT", "/fga/model", "secret", False),
}

# Motivo de um check `pending` (`check_details[].reason`) quando as chamadas pagas da conta estao suspensas pela
# UNIFOKAL (clausula 15.2 dos Termos; nao existe teto diario): `data` vem None e o modulo fica fora da cobranca. O campo `reason` continua aberto: trate motivo desconhecido como
# pendente, nunca como aprovado.
ACCOUNT_USAGE_LIMIT_REASON = "account_usage_limit"

# Motivo de um check `pending` (`check_details[].reason`) quando a consulta do modulo esta na fila da fonte: o
# resultado chega por um novo webhook da mesma verificacao, sem reprocessar e sem cobranca a mais.
SOURCE_QUEUED_REASON = "source_queued"

# Motivo de um check `pending` (`check_details[].reason`) quando a fonte nao respondeu no prazo da fila: nada foi
# cobrado pelo modulo e o reprocesso pelo painel continua disponivel.
SOURCE_QUEUE_EXPIRED_REASON = "source_queue_expired"

# Os parametros de query de cada leitura paginada (rota logica -> nomes). O gate confere contra os `parameters`
# `in: query` da rota no golden, nos dois sentidos, e contra as assinaturas dos metodos de unifokal.client.
QUERY_PARAMS: dict[str, tuple[str, ...]] = {
    "list_pix_destinations": ("status", "limit", "cursor"),
    "list_pix_destination_payments": ("status", "created_from", "created_to", "limit", "cursor"),
    "list_pix_destination_entries": ("type", "created_from", "created_to", "limit", "cursor"),
    "auth_organizations_get": ("limit",),
    "auth_organizations_list_domains": ("cursor", "limit"),
}

#: O teto de `limit` das leituras paginadas das contas de destino (o golden publica 1 a 100). Os iteradores pedem
#: paginas deste tamanho quando o chamador nao diz outro.
PIX_DESTINATIONS_PAGE_MAX = 100

#: O teto publicado da pagina de GET /webhook-events (valores acima viram 20 no servidor).
WEBHOOK_EVENTS_PAGE_MAX = 20

LIMITS = {
    "REPLAY_MAX_IDS": 20,
    "REPLAY_ID_MAX_LENGTH": 64,
    "REFERENCE_ID_MAX_LENGTH": 255,
    "LINK_EXPIRES_MIN_SECONDS": 60,
    "WEBHOOK_SCHEMA_VERSION": 4,
    # origin_tag (criacao de sessao): ate 64 chars, no alfabeto do padrao abaixo, que e o MESMO do
    # golden e do CHECK do banco.
    "ORIGIN_TAG_MAX_LENGTH": 64,
    "ORIGIN_TAG_PATTERN": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$",
    # metadata (sessao e link): ate 20 chaves; chave ate 40 no padrao abaixo; valor de 1 a 500.
    "METADATA_MAX_KEYS": 20,
    "METADATA_KEY_PATTERN": "^[A-Za-z0-9][A-Za-z0-9_.:-]{0,39}$",
    "METADATA_VALUE_MAX_LENGTH": 500,
}

# Uniao de TODOS os responses.*.error.enum do golden (95 hoje). Codigo e contrato; message nao.
API_ERROR_CODES = frozenset(
    {
        # O login dos seus usuarios e a FGA.
        "external_id_conflict",
        "fga_filter_required",
        "fga_model_invalid",
        "fga_model_not_found",
        "fga_model_required",
        "fga_ref_invalid",
        "fga_resolution_limit",
        "fga_too_many_checks",
        "fga_too_many_tuples",
        "fga_tuple_invalid",
        "insufficient_balance",
        "invalid_client",
        "invalid_email",
        "invalid_grant",
        "invalid_phone",
        "invalid_scope",
        "invalid_target",
        "user_not_found",
        "user_pending",
        # A triagem avulsa (POST /screening-checks).
        "invalid_cnpj",
        "invalid_cpf",
        "ip_not_allowed",
        "lookup_in_progress",
        "module_not_priced",
        "onboarding_required",
        "screening_birth_date_invalid",
        "screening_birth_date_not_supported",
        "screening_name_invalid",
        "screening_name_too_long",
        # O pagamento por biometria (POST /pix-payments).
        "destination_not_ready",
        "destination_not_registered",
        "destination_required",
        "flow_without_pix_payment",
        "institution_unknown",
        "module_provider_unconfigured",
        "pix_unavailable",
        "webhook_required",
        "webhook_url_invalid",
        # As leituras das contas de destino: conta de outra organizacao, do outro ambiente ou inexistente, sem oraculo.
        "pix_destination_not_found",
        # O bloco `pix_payment` da criacao de sessao.
        "pix_amount_required",
        "pix_ownership_payer_required",
        "pix_payment_module_not_in_flow",
        # A titularidade por Pix de um centavo (ler, cancelar e o pagamento simulado do sandbox).
        "flow_without_pix_ownership",
        "payer_invalid",
        "pix_ownership_check_not_found",
        "pix_ownership_not_cancelable",
        "pix_ownership_not_payable",
        "pix_ownership_unavailable",
        "sandbox_only",
        "simulation_not_available",
        # A validacao de conta de destino (criar e ler).
        "bank_account_check_unavailable",
        "bank_account_check_not_found",
        "account_rejected_by_provider",
        # a porta de API do Open Finance.
        "invalid_document",
        "invalid_representative_document",
        "subject_type_mismatch",
        "verified_document_missing",
        "document_mismatch",
        "open_finance_connection_not_found",
        "open_finance_connection_busy",

        "account_event_ip_not_public",
        "account_under_review",
        # A confirmacao fora de banda (purpose "confirmation" no link hospedado).
        "act_external_id_not_accepted",
        "act_external_id_required",
        "act_not_accepted",
        "act_required",
        "confirmation_rate_limited",
        "confirmation_requires_human_proof",
        "confirmation_unavailable",
        "expires_in_too_long_for_confirmation",
        "no_factor_enrolled",
        # As recusas da passkey na emissao do link comum.
        "passkey_bind_needs_authentication",
        "passkey_bind_needs_reproof",
        "passkey_not_enrolled",
        # O bloco `act` (sessao de prova e link de confirmacao): so em flow com passkey, a chave
        # desconhecida no bloco (400) e as seis regras semanticas do ato (422).
        "act_requires_passkey",
        "unknown_act_key",
        "act_hostile_char",
        "act_kind_invalid",
        "act_summary_invalid",
        "act_counterparty_invalid",
        "act_amount_invalid",
        "act_currency_invalid",
        # O texto do ato retirado por notificacao de conteudo (422).
        "content_removed_by_notice",
        # cursor que nao e um next_cursor da rota (GET /webhook-events).
        "invalid_cursor",
        # os erros de transporte do corpo, antes de qualquer rota.
        "invalid_json",
        "payload_too_large",
        "account_event_not_supported",
        "account_event_required",
        # Afericao de idade (ECA Digital): flow com idade em producao sem o canal de contestacao (422) e o
        # caminho de documento indisponivel no momento (503).
        "age_contest_channel_required",
        "age_document_path_unavailable",
        "already_settled",
        "amount_too_large",
        # Teto de valor por transacao do flow, configurado pela conta (422).
        "amount_above_flow_ceiling",
        # PLD/FT: pais da contraparte fora da lista fechada (422).
        "counterparty_country_invalid",
        # O contrato do bloco `esignature`.
        "esignature_document_required",
        "esignature_not_supported",
        # O document_id do nivel qualificado na sessao e no link.
        "esignature_document_upload_required",
        "esignature_document_not_found",
        "esignature_document_hash_conflict",
        # As rotas /esignature da assinatura qualificada.
        "esignature_request_not_found",
        "esignature_request_not_signed",
        "esignature_request_not_cancelable",
        "esignature_verification_target_not_found",
        "esignature_document_not_uploaded",
        "document_too_large",
        # 503 com Retry-After: a conferencia esta fora agora (ServiceUnavailableError); o SDK repete sozinho.
        "esignature_verification_unavailable",
        # Teto duro de tentativas da mesma referencia (429 SEM Retry-After): nao repetir.
        "attempt_limit_reached",
        "batch_not_supported_for_gate",
        "batch_too_large",
        # Autenticacao do usuario final: o bloco `auth` e o flow concordam.
        "flow_id_not_accepted",
        "reference_id_not_accepted",
        "linked_flow_not_live",
        "face_reenroll_pending",
        "face_reenroll_unavailable",
        "user_not_active",
        "access_token_hint_invalid",
        # O contrato do bloco `consultation_authorization`.
        "consultation_authorization_not_supported",
        "consultation_authorization_required",
        "consultation_authorization_scope_mismatch",
        "consultation_authorization_term_invalid",
        # Item 97 passo 5: o flow colhe a autorizacao do historico no widget; o escopo credit_history e recusado.
        "credit_history_authorization_collected_by_widget",
        "credential_type_not_allowed",
        # Lei 12.414 na criacao de sessao (relacao, finalidade e consulente).
        "credit_requester_unverified",
        "credit_purpose_required",
        # flow com `lawsuits` sem a finalidade da consulta de processos.
        "lawsuits_purpose_required",
        # `credit_monitoring: False` num flow sem o monitoramento de credito.
        "credit_monitoring_not_in_flow",
        "credit_relationship_not_supported",
        "credit_relationship_required",
        # o bloco `credit_request` do modulo `credit_decision`.
        "credit_request_invalid",
        "credit_request_not_supported",
        "credit_request_required",
        # Chave do `source_input` cujo modulo nao esta no flow.
        "source_input_not_supported",
        # o envio de desfecho (POST /credit-outcomes).
        "credit_outcomes_invalid",
        "credit_outcome_program_authorized_institution",
        # a API sincrona de credito e a reanalise (POST e GET /credit-analyses).
        "credit_analysis_in_progress",
        "credit_analysis_not_decided",
        "credit_analysis_not_found",
        "credit_decision_not_in_flow",
        "credit_document_missing",
        "credit_inquirer_unverified",
        "credit_reanalysis_subject_limit",
        "credit_review_open",
        "credit_desk_authority_insufficient",
        "credit_desk_case_claimed",
        "credit_desk_case_expired",
        "credit_desk_case_not_claimable",
        "credit_desk_case_not_claimed",
        "credit_desk_case_not_found",
        "credit_desk_check_unreadable",
        "credit_desk_legal_term_unknown",
        "credit_desk_limit_above_legal_term",
        "credit_desk_limit_above_request",
        "credit_desk_limit_not_allowed",
        "credit_desk_limit_required",
        "credit_desk_no_authority",
        "credit_desk_reason_mismatch",
        "credit_monitoring_not_found",
        "credit_portfolio_decision_not_found",
        "credit_review_already_resolved",
        "idempotency_key_required",
        "verification_erased",
        "verification_not_approved",
        "verification_not_found",
        "currency_not_supported",
        # O contrato do bloco `foreign_entity` (modulo `kyb_foreign`).
        "foreign_entity_lei_invalid",
        "foreign_entity_not_supported",
        "foreign_entity_required",
        "foreign_entity_too_many_owners",
        # `face_reauth`: matricula ausente/travada e documento bloqueado.
        "document_blocklisted",
        "email_not_verified",
        "email_not_accepted",
        "enrollment_locked",
        "enrollment_not_found",
        # the face_reauth compared by face_token.
        "face_token_locked",
        "face_token_not_found",
        "face_token_requires_face_reauth",
        "environment_mismatch",
        "event_too_old",
        # `expected_address` num flow sem `address_ocr`.
        "expected_address_not_supported",
        "expires_in_too_long",
        "external_id_required",
        "flow_not_found",
        "flow_not_live",
        "idempotency_conflict",
        "idempotency_key_reuse",
        "insufficient_credit",
        "invalid_api_key",
        # flow com modulo que le midia que nao captura (`face` sem documento): 422 na sessao e no link.
        "module_dependency_violation",
        "organization_suspended",
        # `origin_tag` junto do bloco de transacao (422): a ingestao nao
        # tem jornada a rotular.
        "origin_tag_not_supported",
        # `metadata` junto do bloco de transacao (422): a ingestao nao devolve sessao.
        "metadata_not_supported",
        # `metadata` acima de 15872 bytes em JSON UTF-8 (422), na sessao e no link.
        "metadata_too_large",
        "pending_lifecycle_not_enabled",
        # Afrouxar o allow_pep do flow pela sessao sem a permissao do flow (422).
        "pep_override_not_enabled",
        "phone_not_accepted",
        "pii_shaped_value",
        # O contrato do bloco `pix_device`.
        "pix_device_module_not_in_flow",
        "pix_device_reference_required",
        "pix_device_required",
        # O contrato do bloco `pld_profile`: campo fora do formato (422) e o bloco num flow sem o
        # modulo que o consome.
        "pld_profile_invalid",
        "pld_profile_not_supported",
        "policy_module_not_in_flow",
        "policy_ubo_cap_above_flow",
        "rate_limited",
        "reauth_rate_limited",
        # O reference_id esta na lista de bloqueio da organizacao para o flow (422).
        "reference_blocklisted",
        "reference_id_charset",
        "reference_id_required",
        # return_url https com host fora da lista de destinos do ambiente (400).
        "return_url_not_allowed",
        "sandbox_limit_reached",
        # O contrato do bloco `session_monitoring`.
        "session_monitoring_not_supported",
        # Flow cujo modulo de sistema so recebe alerta do
        # monitoramento transacional nao aceita sessao nem link (422).
        "session_not_supported",
        # Liquidacao ou reversao que chega com `status: pending` (422).
        "settlement_status_invalid",
        "test_key_used_in_production",
        "transaction_conflict",
        "transaction_not_supported",
        "transaction_required",
        # Chave desconhecida nos blocos fechados `policy` / `monitoring` (400).
        "unknown_consultation_authorization_key",
        "unknown_foreign_entity_key",
        "unknown_beneficial_owner_key",
        # O bloco `esignature`.
        "unknown_esignature_key",
        "unknown_credit_request_key",
        # O bloco `source_input` (chave desconhecida recusada com nome).
        "unknown_source_input_key",
        "unknown_monitoring_key",
        "unknown_policy_key",
        "unknown_settles_reference",
        "validation_error",
        # auth 26.3 S9 e 26.5: empresas do usuario final e Audit Logs.
        "audit_batch_size",
        "audit_export_limit",
        "audit_export_not_found",
        "audit_export_range",
        "audit_metadata_invalid",
        "audit_occurred_at_future",
        "audit_occurred_at_too_old",
        "audit_schema_mismatch",
        "consumer_domain",
        "domain_taken",
        "external_id_taken",
        "idempotency_key_reused",
        "invalid_domain",
        "organization_not_found",
        "retention_months_invalid",
        "retention_only_increases",
        "sandbox_retention_fixed",
        # a lista de espera do cadastro.
        "waitlist_entry_closed",
        "waitlist_entry_not_found",
        "waitlist_invite_revoke_first",
        "window_too_long",
    }
)
