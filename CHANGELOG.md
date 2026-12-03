# Historico de versoes do unifokal (Python)

Todas as mudancas que alteram o que o pacote entrega ficam registradas aqui. O pacote segue o
Versionamento Semantico 2.0.0 (https://semver.org/lang/pt-BR/): enquanto a versao maior for 0, uma versao
menor nova pode trazer mudanca incompativel, e ela fica escrita na entrada da versao.

A secao "Nao publicado" junta o que entra na proxima versao. Na hora de publicar, `sdk-version` move a secao
para a versao nova, com a data, e a tag da versao dispara a publicacao.

## Nao publicado

## 0.9.2 - 2026-12-03

- Atualizacao do pacote, sem mudanca na API publica.

## 0.9.1 - 2026-12-02

- Atualizacao do pacote, sem mudanca na API publica.

## 0.9.0 - 2026-11-30

- `client.api_keys.revoke_self(confirm="revoke_this_key")` (`POST /api-keys/self/revoke`): a chave
  secreta revoga a si mesma, com confirmacao explicita. Repetir e seguro.

## 0.8.1 - 2026-11-30

- Atualizacao do pacote, sem mudanca na API publica.

## 0.8.0 - 2026-11-30

- Webhooks novos do motor de credito: `credit_desk_case.released` (o caso pego voltou para a fila), `credit_policy.experiment_resumed` (o teste parado voltou a rodar) e `credit_notification.triggered` (uma regra de aviso disparou), com o objeto `CreditNotificationWebhookData`.
- O `data` dos webhooks do motor de credito agora e tipado por objeto (`CreditDeskCaseWebhookData`,
  `CreditReviewWebhookData`, `CreditPolicyChangeWebhookData`, `CreditPolicyExperimentWebhookData`): ramifique por
  `data["object"]`. O caso da mesa passa a levar `review_id`, `monitoring_event_id`, `portfolio_decision_id` e
  `source_result`.
- A mesa de credito pela chave: `credit_desk.list_cases`, `credit_desk.get_case` e `credit_desk.decide_case` (com
  `Idempotency-Key` gerada quando voce nao passa uma), e o pacote de auditoria `credit_analyses.audit` com os dois
  cursores de pagina; os tipos `CreditDeskCase`, `CreditDeskCaseDetail`, `CreditDeskAttachment` e `CreditAuditPackage`, e o
  codigo de erro `credit_analysis_not_decided`.
- Os webhooks do motor de credito fora da verificacao: o tipo `CreditEngineWebhookEnvelope` (com
  `CreditEngineWebhookEventType`) para `credit_desk_case.*`, `credit_review.*`, `credit_policy.*`, e os valores novos do tipo de entrega de webhook.
- `credit_portfolio_decisions.list()` e `credit_portfolio_decisions.get(id)`: as redecisoes da politica de carteira
  (`GET /credit-portfolio-decisions` e `/{id}`), com os tipos `CreditPortfolioDecision` e `CreditPortfolioDecisionList`;
  o evento `verification.credit_portfolio` e os codigos de erro novos do credito em `API_ERROR_CODES`.
- **Mudanca incompativel.** So existe a assinatura qualificada ICP-Brasil: saem `ESIGNATURE_PUBLIC_KEYS` (a lista de
  chaves do dossie da assinatura avancada, que deixou o produto), `EsignatureRequestLevel` e
  `ESIGNATURE_REQUEST_LEVELS` (o pedido nao tem mais nivel), o estado `skipped` do pedido, o evento
  `esignature.qualified_skipped` e o codigo `esignature_document_upload_not_supported`. O bloco `esignature` da sessao
  e do link e do modulo `esignature_qualified` e exige `document_id` sempre (422 `esignature_document_upload_required`);
  o titular sem certificado termina o pedido em `failed` `no_qualified_certificate`.

- `esignature.create_document(idempotency_key=...)`: a API passou a exigir a `Idempotency-Key` em
  `POST /esignature/documents`, e a chave identifica o documento. Sem `idempotency_key`, o SDK gera uma por chamada;
  com ela, o erro de rede agora repete com a MESMA chave e recebe o MESMO documento (antes so 429 repetia).
- `webhook_events.list(pagination="cursor")` abre o modo cursor ja na primeira pagina e `webhook_events.iterate()`
  varre todos os eventos nao entregues por cursor, de 20 em 20. O modo pagina (`page`, ou sem `page` nem `cursor`) fica
  obsoleto: continua igual na API /v1, responde com o cabecalho `Deprecation` e sai na versao 2 da API.
- O erro da API traz `trace_id` (lido do cabecalho `x-trace-id`), junto do `request_id`, para o suporte achar a chamada.
- Parametro `traceparent` do cliente: uma funcao chamada a cada requisicao que devolve o `traceparent` do seu span ativo
  (W3C Trace Context). A API liga o trace dela ao seu, sem nunca usa-lo como pai. Valor fora do formato nao e enviado.
- Python suportado: 3.11 a 3.15 (`requires-python >=3.11`), cada versao com a suite rodando. O Python 3.10 saiu de
  suporte em 2026-10-01 e deixa de ser aceito na instalacao.

## 0.7.0 - 2026-11-16

- Primeira versao publicada no registro, com publicacao confiavel e atestado de proveniencia.
- Assinatura qualificada ICP-Brasil (recurso `esignature`).

## 0.6.0 - 2026-11-15

- Contas de destino e extrato do pagamento por biometria (`pix_destinations`).

## 0.4.0 - 2026-10-30

- Login dos seus usuarios: conferencia do token de acesso, PKCE, prazo de renovacao e cache de token M2M.

## 0.3.0 - 2026-10-18

- Sessao, link hospedado, eventos de webhook com reenvio, capabilities e conferencia da assinatura do webhook.
