# unifokal (SDK Python)

SDK fino oficial da UNIFOKAL para Python (>= 3.11, testado de 3.11 a 3.15), espelho 1:1 do SDK TypeScript. Cobre a
superficie da chave secreta (as rotas de `API_ROUTES`) mais o verificador de assinatura de webhook. As chamadas de
entrada:

| Chamada | Rota |
| --- | --- |
| `client.sessions.create(params)` | `POST /verification-sessions` |
| `client.links.create(params)` | `POST /verification-links` |
| `client.webhook_events.list(page=None, limit=None)` | `GET /webhook-events` |
| `client.webhook_events.replay(verification_ids)` | `POST /webhook-events/replay` |
| `client.capabilities.get()` | `GET /capabilities` (funciona sem chave) |
| `client.screening.check(params, idempotency_key=None)` | `POST /screening-checks` |
| `client.pix_destinations.create({"destination": ..., "webhook_url": ...})` | `POST /pix-destinations` |
| `client.pix_destinations.list(status=None, limit=None, cursor=None)` | `GET /pix-destinations` |
| `client.pix_destinations.get(destination_id)` | `GET /pix-destinations/{id}` |
| `client.pix_destinations.list_payments(destination_id, ...)` | `GET /pix-destinations/{id}/payments` |
| `client.pix_destinations.list_entries(destination_id, ...)` | `GET /pix-destinations/{id}/entries` |

As demais rotas da chave secreta (analise de credito, score, assinatura, auditoria e as outras) estao em `API_ROUTES`, com metodo, caminho e regra de idempotencia de cada uma.

Nao existe rota da chave secreta de "listar flows" nem "GET da verificacao": o flow e criado no painel e
entra como `flow_id`; o RESULTADO chega no SEU webhook (`unifokal.webhooks`). Dependencia de
runtime unica: `httpx`. O verificador de webhook e stdlib puro.

## Instalacao

```sh
pip install unifokal
pip install "unifokal[crypto]"   # so se for abrir webhook cifrado
```

Documentação da API: https://docs.unifokal.com

Cada versao sai de um workflow do GitHub Actions com Trusted Publishing, sem token de longa vida, e o
PyPI guarda o atestado que liga o arquivo publicado ao commit e ao workflow de origem.

## Quickstart

O bloco abaixo roda de verdade (o smoke e2e extrai e executa contra a API real):

```python
import os
from unifokal import Unifokal

client = Unifokal(
    api_key=os.environ.get("UNIFOKAL_API_KEY"),   # unifokal_live_... ou unifokal_test_... (tambem e o default do construtor)
    base_url=os.environ.get("UNIFOKAL_BASE_URL"), # omita em producao
)

session = client.sessions.create({
    "flow_id": os.environ["UNIFOKAL_FLOW_ID"],
    "reference_id": "pedido-42",                  # volta em claro: nunca coloque dado pessoal
})
print(session["id"])                              # vs_... : monte o widget com ele
print(session["status"])                          # requires_input

events = client.webhook_events.list(page=1)
print(events["totalItems"])
```

Flow com Comprovante de Endereco (`address_ocr`): mande o CEP e a UF que voce ja tem em cadastro
e o `data` do check responde `address_match`. Flow sem o modulo recusa o bloco com 422
`expected_address_not_supported`.

```python
client.sessions.create({"flow_id": "flow_...", "reference_id": "pedido-43", "expected_address": {"cep": "01310-930", "uf": "SP"}})
```

Origem da jornada (opcional): `origin_tag` e um rotulo seu para a campanha, o canal ou a tela de
onde a pessoa veio, de 1 a 64 caracteres entre letras, digitos, ponto, sublinhado, dois-pontos e
hifen. Volta exato no 201 e no `data.origin_tag` do webhook, e a sessao renovada pelo widget herda o
valor. Nunca coloque dado pessoal aqui.

```python
client.sessions.create({"flow_id": "flow_...", "reference_id": "pedido-44", "origin_tag": "google-ads:black-friday"})
```

## Webhook: o resultado chega no seu servidor

Verifique o corpo CRU, byte a byte, como recebido. NUNCA faca `json.loads` e re-serialize
antes de verificar. Em FastAPI use `await request.body()`:

```python
from fastapi import FastAPI, Request, Response
from unifokal import SIGNATURE_HEADER, WebhookSignatureError, parse_webhook_event

app = FastAPI()

@app.post("/idsaas/webhook")
async def webhook(request: Request) -> Response:
    raw = await request.body()  # bytes crus, intocados
    try:
        event = parse_webhook_event(raw, request.headers.get(SIGNATURE_HEADER, ""), WHSEC)
    except WebhookSignatureError:
        return Response(status_code=400)
    # deduplique pelo event["id"]; ignore campo/valor que nao conhecer (adicao compativel)
    print(event["event"], event["data"]["verification_id"], event["data"]["status"])
    return Response(status_code=200)
```

No endpoint do flow que tem o modulo `pld_monitor` chega tambem o aviso `pld.alert.created`: o
monitoramento de PLD/FT selecionou uma operacao ou situacao. A carga e minima e SIGILOSA (Lei
9.613/1998, art. 11, II): nao de ciencia ao titular, e o caso completo fica no painel.

```python
from unifokal import is_pld_alert_event

if is_pld_alert_event(event):
    # abra o caso no seu sistema de conformidade: reference_id, severity, deadlines
    print(event["data"]["reference_id"], event["data"]["severity"], event["data"]["deadlines"])
```

No alerta de monitoramento (`session_monitor` ou `transaction_monitor`) entregue sem cobranca, o `data`
traz `billing.waived` com o porque: `rule_anomaly` (a regra disparou muito acima da base da propria conta
no dia; o alerta sai entregue e sem cobranca, e as outras regras seguem cobradas), `no_credit` (alerta de
severidade alta do transacional sem saldo) ou `above_volume` (so em alerta antigo: nao ha mais teto diario
de alertas por conta). Alerta cobrado normalmente nao traz o bloco.

```python
waived = event["data"].get("billing", {}).get("waived")  # "rule_anomaly" | "no_credit" | "above_volume" | None
```

Esquema (igual ao backend, provado por fixtures geradas do assinador real): header
`X-IDSAAS-Signature: t=<ts>,v1=<hex>[,v1=<hex>]`, HMAC-SHA256 de `"<ts>.<corpo>"`; rotacao
emite VARIOS `v1` e o SDK itera todos; janela de relogio 300s (`tolerance_sec=None` desliga);
comparacao em tempo constante (`hmac.compare_digest`).

## Base de clientes: responder a consulta da UNIFOKAL

Com o modulo `client_source` no flow, a UNIFOKAL chama o endereco que voce cadastrou no painel
(Base de clientes) depois da prova de identidade. O pedido vem assinado com o segredo `unifokal_src_`
(nunca o segredo de assinatura do webhook) no cabecalho `X-IDSAAS-Source-Signature`. Confira o corpo CRU e responda
com exatamente `known` e `risk_hint`:

```python
from unifokal import ClientSourceSignatureError, parse_client_source_request

def consulta(raw_body: bytes, header: str) -> tuple[int, dict]:
    try:
        ask = parse_client_source_request(raw_body, header, os.environ["SRCSEC"])
    except ClientSourceSignatureError:
        return 400, {}
    known = ask["reference_id"] in minha_base  # True, False ou None
    return 200, {"known": known, "risk_hint": "none"}  # "review" pede revisao humana
```

## Carga cifrada: quando o endpoint tem a cifra ligada

Com a cifra da carga LIGADA no endpoint (painel, aba Webhooks, chave publica X25519 que voce
registra), o corpo entregue e o envelope `unifokal-encrypted@1` e so a SUA chave privada abre.
Instale o extra: `pip install "unifokal[crypto]"` (traz `cryptography>=50`; o nucleo do SDK
continua `httpx`-only). A assinatura continua cobrindo os bytes recebidos (o envelope), e o SDK
verifica primeiro, decifra depois, e recusa o corpo se o `event_id` do envelope nao bater com
o `id` decifrado.

```python
from unifokal import SIGNATURE_HEADER, WebhookDecryptionError, WebhookSignatureError, parse_encrypted_webhook_event

@app.post("/idsaas/webhook")
async def webhook(request: Request) -> Response:
    raw = await request.body()
    try:
        # WEBHOOK_PRIVATE_KEY: PEM PKCS#8 da SUA chave X25519 (ou os 32 bytes crus em base64)
        event = parse_encrypted_webhook_event(raw, request.headers.get(SIGNATURE_HEADER, ""), WHSEC, WEBHOOK_PRIVATE_KEY)
    except (WebhookSignatureError, WebhookDecryptionError):
        return Response(status_code=400)
    return Response(status_code=200)
```

Gere o par com `openssl genpkey -algorithm X25519 -out webhook.key` e registre a metade PUBLICA
(`openssl pkey -in webhook.key -pubout -outform DER | base64 -w0`). Guarde a chave privada
aposentada enquanto houver retentativa em curso ou entrega antiga que voce queira reenviar pelo
painel. O vetor de teste foi gerado pelo HPKE nativo da PyCA (implementacao
independente) e e o oraculo dos testes.

## Custodia da autorizacao de consulta: conferir a prova sem rede

A prova exportada no painel (`unifokal/custody-authorization@2`) confere OFFLINE, contra a lista
PINADA de chaves (`CUSTODY_PUBLIC_KEYS`), nunca contra a chave que viaja no arquivo. Precisa do extra
`crypto` (`pip install 'unifokal[crypto]'`), importado so na chamada. O pacote nao leva o CPF nem o
sal do compromisso: para conferir o titular, passe o CPF e o `subject.salt` da ABERTURA DO TITULAR,
que o painel entrega a quem informa o CPF.

```python
from unifokal import verify_consultation_authorization_proof

r = verify_consultation_authorization_proof(pacote, cpf="529.982.247-25", subject_salt=abertura["subject"]["salt"])
if not r["valid"]:
    print(r["errors"])  # codigos estaveis: event_2_signature_invalid, state_head_mismatch...
# r["subject_matches"], r["retained_until"], r["last_consulted_on"], r["revoked"]
```

O evento gravado antes de 2026-10-18 segue no tipo de antes (`@1`) e confere ao lado dos `@2` da mesma cadeia. Confere o mesmo que o SDK TypeScript e a referencia do servidor, provado pelo mesmo conjunto de vetores
de teste.

## Aprovacao por passkey: conferir a evidencia sem rede

O modulo `passkey` entrega no webhook, em `check_details[].data.evidence`, a evidencia
`unifokal/passkey-assertion@1`. Ela confere OFFLINE e precisa do extra `crypto`
(`pip install 'unifokal[crypto]'`), importado so na chamada:

```python
from unifokal import verify_passkey_evidence

r = verify_passkey_evidence(
    evidencia,
    # origem e RP ID da pagina hospedada da passkey (aqui, os do stack local)
    expected_origin="http://localhost:3200",
    expected_rp_id="localhost",
)
if not r["valid"]:
    print(r["reason"])  # act_digest_mismatch, challenge_mismatch, signature_invalid...
# r["passkey_id"], r["act"], r["act_digest"], r["backup_eligible"], r["backup_state"], r["sign_count"]
```

Confere, na mesma ordem do SDK TypeScript: o formato; a recusa de evidencia de sandbox
(`simulated: true`, aceita so com `allow_simulated=True`); o digest do ato recalculado pela
serializacao `act-v1`; o desafio (SHA-256 de `unifokal/passkey-act/v1`, do nonce e do digest) dentro do
`clientDataJSON`, com tipo `webauthn.get`, a origem e sem `crossOrigin`; o hash do RP ID e os bits de
presenca (UP) e de verificacao do usuario (UV) no `authenticatorData`; e a assinatura da chave publica
(ES256, EdDSA ou RS256). O primeiro passo que falha vira o `reason`.

O que a evidencia prova: a credencial vinculada aquela conta assinou um desafio derivado do ato exibido
na pagina hospedada da UNIFOKAL, com verificacao do usuario no autenticador. O que ela nao prova: que
foi aquela pessoa (passkey sincronizada pode ser usada por quem tem acesso a conta de sincronizacao;
para chave presa a um aparelho, use a opcao "So credencial de um aparelho" do flow). O vetor real e a
tabela de casos de teste provam que este SDK e o TypeScript dizem a mesma coisa.

## Atestado de pessoa verificada: conferir sem rede

Quando o flow tem o modulo `human_attestation` e a verificacao sai aprovada AUTOMATICAMENTE, em producao, o
webhook traz `data.attestation` com `format: "dc+sd-jwt"` e o token em `sd_jwt`: um SD-JWT VC (RFC 9901)
assinado em ES256 pela UNIFOKAL (`iss` `https://unifokal.com`, `vct`
`https://unifokal.com/vct/verified-person/v1`). As claims divulgaveis sao `sub` (um identificador por
par), `liveness`, `unique_in_service` e `legal_age`. Quem recebe o atestado confere OFFLINE contra a
lista PINADA `ATTESTATION_PUBLIC_KEYS` (a ancora de confianca; a chave nunca vem do token). Precisa do
extra `crypto` (`pip install 'unifokal[crypto]'`), importado so na chamada:

```python
from unifokal import present_human_attestation, verify_human_attestation

r = verify_human_attestation(evento["data"]["attestation"]["sd_jwt"])
if not r["ok"]:
    print(r["reason"])  # kid_not_production, signature_invalid, expired, disclosure_invalid...
else:
    print(r["attestation"]["disclosed"], r["attestation"]["claims"].get("liveness"))

# Apresentacao seletiva: repassar a outro servico so parte das claims (o token segue sem KB-JWT).
so_maioridade = present_human_attestation(evento["data"]["attestation"]["sd_jwt"], ["legal_age"])
```

Confere, na mesma ordem do SDK TypeScript (o primeiro passo que falha vira o `reason`): a forma e a
ausencia de KB-JWT; o cabecalho (`alg` ES256, `typ` `dc+sd-jwt`, `kid` de producao `prd-`); a chave
pinada e a assinatura; `iss`, `vct`, `_sd_alg` e o corpo fechado com quatro digests; a vigencia da chave
(`not_before`); a validade (no maximo 24 horas entre `iat` e `exp`, `validity_too_long` acima disso, com
5 minutos de folga no `iat`); e cada divulgacao contra o `_sd` (RFC 9901, secao 7.1). Cada atestado vale
ate 24 horas: um novo sai pelo replay do webhook ou pelo painel por ate 180 dias desde a verificacao
(`reissue_until`). A lista pinada de hoje e vazia: ate a chave de producao entrar, o atestado de producao
defere sem cobrar (`attestation_signer_not_configured`), e a rotacao anunciada chega pelo argumento
`pinned`.

Chave que nao e de producao e recusada por padrao (`kid_not_production`). Para teste local, confie nela
EXPLICITAMENTE: `verify_human_attestation(sd_jwt, trusted_test_keys=[{"key_id": ..., "public_key": ...,
"not_before": ...}])`. O sandbox nao emite atestado, entao nao ha chave de sandbox para pinar.

O que o atestado promete e o que nao promete: a UNIFOKAL, como emissora, consegue ligar um atestado a
verificacao que o originou (RFC 9901, secao 10.1). Dois servicos que recebem atestados nao conseguem
ligar as contas entre si PELO atestado: o `sub` e diferente por par, os sais sao novos a cada emissao e o
`_sd` tem sempre quatro digests. Os vetores oficiais da RFC 9901 e
os vetores proprios (gerados pela referencia do servidor)
provam que este SDK, o TypeScript e o servidor dizem a mesma coisa.

Harness de mutacao do verificador: `python3 tests/mutation_attestation.py` (tambem roda dentro do
`pytest`). Ele aplica ao fonte cada operador (tirar a checagem de `iss`, aceitar outro `alg`, ignorar o
`typ`, aceitar `kid` que nao e `prd-`, pular a assinatura, inverter a comparacao do `exp`, aceitar
divulgacao que nenhum digest referencia) e exige que pelo menos um vetor reprove cada mutante; sai com
erro se algum sobreviver.

## Retry e idempotencia (regra fixada pelo contrato)

- `GET`: re-tenta erro de rede, 429 e 5xx.
- `sessions.create`: a chave de idempotencia e o `reference_id` do corpo, que e obrigatorio (com o
  bloco `act`, e o `act.external_id`); nao ha chave a passar. Repetir a chamada com a mesma chave
  devolve a MESMA sessao enquanto ela viver, com `Idempotent-Replay: true`. Por isso o SDK re-tenta
  rede, 429 e 502/503/504.
- `links.create` e `replay`: SO 429; NUNCA apos erro de rede pos-envio.
- `Retry-After` respeitado com jitter: a espera e o valor mais ate 20% dele, sorteado, nunca menos
  que o valor e nunca mais que 30s. Sem `Retry-After`, backoff com jitter.
- `Retry-After` acima de 30s NAO e repetido: o `RateLimitedError` volta na hora com `retry_after`.
- 429 de TETO nunca e repetido: `attempt_limit_reached`, por referencia (lista em
  `unifokal._retry.QUOTA_ERROR_CODES`). O 429 de vazao comum (`rate_limited`) segue repetindo. Desde
  a 0.5.0 nao existe orcamento diario nem teto diario de volume por conta: o limite da conta e o
  saldo (402 `insufficient_credit` na criacao de sessao, `insufficient_balance` no login dos seus
  usuarios).
- `esignature.verify` nao muda nada: re-tenta rede e 502/503/504, e o 503 nomeado
  `esignature_verification_unavailable` respeita o `Retry-After`. `esignature.create_document` e
  `esignature.cancel_request`: SO 429.
- 409/422 nunca. `max_retries=2`.

## Chave vazada: a chave se revoga

Encontrou uma chave em publico e nao tem o painel? A propria chave se revoga, na hora e para sempre, e os owners e
admins da conta recebem um e-mail. Chave desconhecida ou ja revogada recebe a mesma resposta.

```python
client = Unifokal(api_key=os.environ["LEAKED_KEY"])
client.api_keys.revoke_self(confirm="revoke_this_key")  # {"revoked": True}
```

## Erros

`ApiError(status, code, message, request_id)` com subclasse pelo status (`ValidationError`,
`AuthenticationError`, `InsufficientCreditError`, `PermissionDeniedError`, `NotFoundError`,
`ConflictError`, `UnprocessableError`, `RateLimitedError.retry_after`,
`ServiceUnavailableError.retry_after` no 503), `ConnectionError_` (rede/timeout) e
`WebhookSignatureError`. Fora da API: `EsignatureUploadError` (o armazenamento recusou o upload do
PDF), `SignedDocumentDownloadError` (recusou o download do PDF assinado) e `SignedDocumentIntegrityError` (o PDF baixado nao tem o SHA-256 anunciado).
Ramifique SEMPRE por `err.code` (estavel); a `message` e texto livre.

## Veja tambem

- Colecao importavel da API, no formato Postman Collection v2.1 (o Postman, o Insomnia e o Bruno
  importam), gerada da especificacao a cada publicacao. Ela nao carrega chave: a chave secreta entra pela
  variavel `UNIFOKAL_SECRET_KEY` do ambiente do seu cliente HTTP, nunca no arquivo.
  https://unifokal.com/docs/unifokal.postman_collection.json
- Pacotes de contexto para assistente de IA: um arquivo Markdown por familia de produto, com o
  contrato, os exemplos e os webhooks daquele produto, e o tamanho de cada um medido.
  https://docs.unifokal.com/pacotes-para-ia


## Login dos seus usuarios: token de acesso, PKCE, renovacao e M2M (0.4.0)

| Chamada | O que faz |
| --- | --- |
| `pkce.create()` | Verificador de 32 bytes (`secrets`) e desafio S256 (RFC 7636) |
| `client.auth.exchange_code(code, code_verifier)` | Troca o codigo do widget. Uso unico, nunca repetido |
| `client.auth.refresh(refresh_token)` | Prazo total de 4 s e UMA repeticao so em erro de rede ou 5xx; nunca repete 4xx |
| `client.auth.revoke(token=...)` / `(session_id=...)` | Revoga a sessao (RFC 7009) |
| `client.auth.verify_access_token(token, issuer=..., audience=...)` | Confere o token no SEU servidor (extra `crypto`) |
| `client.m2m.get_token(client_id, client_secret, audience=None, scope=None)` | Token M2M guardado ate 60 s antes de vencer; threads dividem uma emissao |

```python
from unifokal import Unifokal, AccessTokenVerificationError

client = Unifokal()
try:
    out = client.auth.verify_access_token(
        token,
        issuer="https://api.unifokal.com/v1/auth/t/<org_public_id>/production",
        audience="https://api.suaempresa.com",
    )
    print(out["claims"]["sub"])
except AccessTokenVerificationError as err:
    print(err.reason)  # alg, typ, iss, aud, exp, kid, signature...
```

As regras sao as do SDK TypeScript (os dois leem os mesmos vetores de teste): so RS256
e `typ` `at+jwt`, `iss` exato, `aud` na lista, `exp` com folga de 60 s, chave so do JWKS do emissor configurado, cache
de 600 s e nova busca por `kid` desconhecido no maximo uma vez por minuto. RS256 vem do extra `crypto`
(`pip install "unifokal[crypto]"`).

## Contas de destino e extrato do pagamento por biometria (0.6.0)

A conta que recebe o Pix entra na lista da sua organizacao pela API: por `pix_destinations.create` (sem criar pagamento,
para quem usa so a sessao e o widget) ou pelo `destination` de `pix_payments.create`. O extrato de cada conta sai pelas
quatro leituras, com a mesma chave secreta do ambiente (uma chave faz tudo, sem chave por operacao).

| Chamada | O que faz |
| --- | --- |
| `client.pix_destinations.create({"destination": ..., "webhook_url": ...})` | Cadastra a conta. A mesma conta ativa devolve ela mesma (200), entao repetir e seguro. O `webhook_secret` so vem no 201 que criou o endereco |
| `client.pix_destinations.list(status=, limit=, cursor=)` | As contas, da mais nova para a mais antiga |
| `client.pix_destinations.get(destination_id)` | A conta com o `summary`: recebidos, devolvidos, total corrido (`net_cents`, nao e o saldo do banco) e pagamentos abertos |
| `client.pix_destinations.list_payments(destination_id, status=, created_from=, created_to=, limit=, cursor=)` | Os pagamentos da conta, no objeto `pix_payment` com `payer_url` None |
| `client.pix_destinations.list_entries(destination_id, type=, created_from=, created_to=, limit=, cursor=)` | Os lancamentos (`credit` e `refund`), pela `sequence` decrescente, com o total corrido |
| `iterate`, `iterate_payments`, `iterate_entries` | As mesmas leituras, pagina a pagina, como iterador (100 por pagina sem `limit`) |

Conta de outra organizacao ou do outro ambiente e 404 `pix_destination_not_found`. Em producao, a conta nova de
outro titular recebe 24 h depois do cadastro; se a organizacao aceita so contas da lista, ela nasce com
`release_required` True e `available_from` None, e so recebe depois que um administrador libera no painel. No sandbox
toda conta valida recebe na hora e `release_required` e sempre False.

`paid_at` e o `settled_at` de um `credit` dizem quando a instituicao iniciadora registrou a tentativa concluida (pode ser
alguns minutos depois do Pix); o `settled_at` de um `refund` diz quando ela registrou a devolucao. Para conciliar com o extrato do banco, use o `end_to_end_id`.

```python
import os

from unifokal import Unifokal, is_pix_destination_event, parse_webhook_event

statement = Unifokal(api_key=os.environ["UNIFOKAL_STATEMENT_KEY"])
for entry in statement.pix_destinations.iterate_entries("pxr_01J...", created_from="2026-11-01"):
    print(entry["sequence"], entry["type"], entry["amount_cents"], entry["running_total_cents"], entry["end_to_end_id"])

# No endpoint da webhook_url do cadastro: pix_destination.available (a conta passou a receber) e .revoked.
event = parse_webhook_event(raw_body, signature_header, webhook_secret)
if is_pix_destination_event(event):
    print(event["event"], event["data"]["id"], event["data"]["in_review"])
```

## Assinatura qualificada ICP-Brasil (0.7.0)

No flow com `esignature_level` `qualified` ou `qualified_or_advanced`, o titular assina o SEU PDF com o certificado
ICP-Brasil dele (e-CPF, ou e-CNPJ de assinatura com o CPF do responsavel) depois da verificacao aprovada. O PDF sai
assinado em PAdES, conferivel no validador do ITI. O titular assina na pagina do prestador de assinatura contratado
pela UNIFOKAL, e a UNIFOKAL confere o PDF devolvido (cadeia ICP-Brasil, o original intacto e o vinculo do certificado
com a verificacao) antes de entregar. Nesse nivel o PDF passa pela UNIFOKAL, porque a assinatura e gravada dentro dele.

| Chamada | O que faz |
| --- | --- |
| `client.esignature.create_document()` | O id (`esd_`) e a politica de upload do PDF (ate `upload["max_bytes"]`, so PDF) |
| `client.esignature.upload_document(document, pdf)` | Sobe o PDF e devolve `{"document_id", "document_sha256"}` para o bloco `esignature` da sessao |
| `client.esignature.get_request(id)` | O estado do pedido (`esq_`), o motivo fechado e, assinado, os hashes e o vinculo do certificado |
| `client.esignature.get_signed_document(id)` | O endereco temporario do PDF assinado, novo a cada chamada (nao guarde) |
| `client.esignature.download_signed_document(id)` | Baixa o PDF assinado e confere os bytes contra o SHA-256 anunciado |
| `client.esignature.cancel_request(id)` | Cancela em `created` ou `awaiting_signer`; nada e cobrado |
| `client.esignature.verify(esignature_request_id=...)` ou `verify(document_id=...)` | Confere as assinaturas ICP-Brasil do PDF e diz se ele tem scripts (`scripts_present`) |

A chave secreta do ambiente faz todas estas chamadas, a mesma da sessao e do link. Na sessao e no link, o
`document_id` e obrigatorio no nivel qualificado (422 `esignature_document_upload_required`) e recusado no avancado
(422 `esignature_document_upload_not_supported`); documento de outra organizacao ou ambiente e 422
`esignature_document_not_found`, e o mesmo documento com outro hash e 422 `esignature_document_hash_conflict`.

Recusa do armazenamento no upload e `EsignatureUploadError`; no download do PDF assinado e `SignedDocumentDownloadError`,
com `code` (`storage_<Codigo>` ou `http_<status>`) e `status`: `storage_AccessDenied` e o endereco temporario que venceu
entre a leitura e o download (chame `download_signed_document` de novo, que pede um endereco novo), e `storage_NoSuchKey` e o PDF
que ja saiu do armazenamento pela retencao. Bytes com outro SHA-256 sao `SignedDocumentIntegrityError`, e a rede que nao
responde depois das repeticoes e `ConnectionError_`. A conferencia (`verify`) espera ate 60 s, acima do prazo padrao, porque
o servidor tem ate 35 s para ela.

O desfecho chega no webhook do flow por quatro eventos, separados com `is_esignature_qualified_event`:
`esignature.qualified_signed`, `.qualified_failed`, `.qualified_expired` e `.qualified_skipped` (este so no nivel
`qualified_or_advanced`, quando o titular declara que nao tem certificado: a assinatura avancada vale e nada e cobrado).
O corpo NUNCA traz endereco: o PDF sai so pela leitura com a chave. O check `esignature_qualified` do
`verification.completed` traz o pedido na hora da decisao (`{"id", "status"}`), tipado em `EsignatureQualifiedCheckData`.

```python
import os
import pathlib

from unifokal import Unifokal, is_esignature_qualified_event, parse_webhook_event

client = Unifokal(api_key=os.environ["UNIFOKAL_ESIGNATURE_KEY"])
document = client.esignature.create_document()
esignature = client.esignature.upload_document(document, pathlib.Path("contrato.pdf").read_bytes())
session = client.sessions.create({"flow_id": "flow_...", "reference_id": "pedido-123", "esignature": esignature})

# No endpoint do webhook do flow:
event = parse_webhook_event(raw_body, signature_header, webhook_secret)
if is_esignature_qualified_event(event) and event["event"] == "esignature.qualified_signed":
    signed = client.esignature.download_signed_document(event["data"]["esignature_qualified"]["id"])
    pathlib.Path("contrato-assinado.pdf").write_bytes(signed["pdf"])
```

