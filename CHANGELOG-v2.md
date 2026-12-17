# Changelog — aws-security-audit v2

Comparação exata com a v1 (pacote entregue em 07/12/2026). Os números de linha da coluna **v2** referem-se aos arquivos novos; os da coluna **v1**, aos antigos.
Tipos: **inserido** = linhas novas; **substituído** = linhas da v1 trocadas pelas da v2; **removido** = linhas da v1 que saíram.
O arquivo `v1-para-v2.patch` (entregue junto) traz o diff unificado completo, linha a linha.

## Arquivos novos
- `CHANGELOG-v2.md` (este arquivo).
- Nenhum script novo. Os scripts passam a gerar **2 arquivos de saída novos** em cada execução: `gateways.json` (endpoints de cada API Gateway) e `attack_paths_rules.json` (caminhos de ataque por regra).

## Arquivo regenerado (não editar à mão)
- `examples/demo-relatorio-seguranca-aws.html`: gerado pelo `build_report.py` v2 com dados fictícios.

## Arquivos sem alteração
- `references/permissions.md`, `references/pqc.md`, `references/severity-rubric.md`, `references/well-architected.md`, `examples/ai/ai_annotations.json`, `examples/ai/ai_findings.json`, `examples/ai/ai_versions.json`, `examples/ai/executive_summary.md`.

## Ajuste pedido → onde foi feito

- **1. Authorizations e WAF em gateways e rotas**: collect.py (c_apigateway), analyze.py (apigw_auth, c_apigw: APIGW.NO_AUTH, APIGW.NO_WAF), template (painel de endpoints)
- **2. Custom domain em todos os gateways + exposição**: collect.py (domínios + mappings), analyze.py (APIGW.NO_CUSTOM_DOMAIN, APIGW.DEFAULT_ENDPOINT_ENABLED, APIGW.DOMAIN_UNUSED, expose de API Gateway)
- **3. TLS e versões**: collect.py (securityPolicy/endpointAccessMode da API e dos domínios), analyze.py (APIGW.API_TLS10, APIGW.API_TLS_DEFAULT, APIGW.DOMAIN_TLS10, APIGW.NO_PQ, coluna TLS do painel)
- **4. Header Authorization nos endpoints**: collect.py (requestParameters + identitySource dos authorizers), analyze.py (apigw_auth, APIGW.AUTH_HEADER_NOT_VALIDATED), coluna 'Header Authorization'
- **5. Tipo de integração (VPC Link, Lambda, Mock = ok; resto = risco)**: collect.py (methodIntegration/get_integration, get_integrations v2), analyze.py (apigw_integration, APIGW.INTEGRATION_RISK)
- **6. Timeout abaixo de 29s**: collect.py (timeoutInMillis), analyze.py (APIGW.TIMEOUT_LOW), destaque na coluna Timeout
- **7. Lista de endpoints expansível**: analyze.py (APIGW.INVENTORY + gateways.json), build_report.py (DATA.gateways), template (gatewayPanel)
- **8. Superfície exposta do API Gateway sem proteções/motivo**: analyze.py (expose de API Gateway com apontamento, motivo e correção), template (renderExposure)
- **9. Ícone de ajuda em todas as abas e blocos**: template (HELP, helpBtn, openHelp, #helpPop, CSS .help/.lead)
- **10. Caminhos de ataque: explicação + como chegou + componentes**: analyze.py (attack_paths_rules), validate_ai.py, build_report.py, template (renderPaths), ai-output-schemas.md, SKILL.md, PROMPT.md, AGENTS.md, examples/ai/attack_paths.json
- **11. Superfície exposta com motivo e correção**: analyze.py (expose() com finding/reason/remediation/severity em todos os tipos + Redshift/MSK/MQ/Transfer), template (colunas novas)
- **12. O que é 'Inventário & cobertura'**: template (faixa da aba + ajuda em cada bloco: matriz, acesso negado, erros, serviços sem regra, recursos por serviço, tipos do Config)

## Mudanças por arquivo

### `scripts/collect.py` (+96 / −22 linhas; total na v2: 1299)
Coleta do API Gateway reescrita (itens 1–7): endpoints com authorizer, header Authorization, API key, integração (tipo, conexão VPC Link, URI sem query string), timeout; authorizers; deployments; política TLS e endpointAccessMode da API; custom domains com base path mappings/API mappings, mTLS e TLS; HTTP/WebSocket com rotas+integrações+authorizers+CORS. Nova função _uri_safe; import re; versão 2.0.0.

| Linhas v2 | Linhas v1 | Mudança | Onde |
|---|---|---|---|
| 22 | — | inserido | topo do arquivo: import re |
| 35 | 34 | substituído | topo do arquivo: TOOL_VERSION = "2.0.0" |
| 700–707 | — | inserido | novo(s): def _uri_safe |
| 709–710 | — | inserido | dentro de def c_apigateway |
| 715–721 | 704–706 | substituído | dentro de def c_apigateway |
| 724–742 | 709–711 | substituído | dentro de def c_apigateway |
| 744–748 | 713 | substituído | dentro de def c_apigateway |
| 752–765 | 717–720 | substituído | dentro de def c_apigateway |
| 769–807 | 724–733 | substituído | dentro de def c_apigateway |

### `scripts/analyze.py` (+510 / −64 linhas; total na v2: 3112)
Novas regras de API Gateway (classificação de integração VPC Link/Lambda/Mock, autorização e header Authorization, WAF, custom domain, endpoint padrão, TLS/PQ, timeout < 29s, não deployada, CORS, domínio sem API) + inventário de endpoints (gateways.json); superfície exposta com apontamento/motivo/correção/criticidade em todos os tipos (+ Redshift, MSK, MQ, Transfer); caminhos de ataque por regra (attack_paths_rules.json); digest com resumo dos gateways; parâmetro gateway em add().

| Linhas v2 | Linhas v1 | Mudança | Onde |
|---|---|---|---|
| 318–319 | — | inserido | dentro de def __init__ |
| 334 | 332 | substituído | dentro de def add |
| 345 | 343 | substituído | dentro de def add |
| 364–367 | 362 | substituído | novo(s): def expose |
| 369–370 | 364 | substituído | dentro de def expose |
| 381 | 375 | substituído | dentro de def run |
| 645–648 | — | inserido | dentro de def c_ec2 |
| 650–654 | 640 | substituído | dentro de def c_ec2 |
| 899–903 | 885 | substituído | dentro de def c_s3 |
| 990–1000 | — | inserido | dentro de def c_elb |
| 1002–1007 | 973–974 | substituído | dentro de def c_elb |
| 1134–1146 | — | inserido | dentro de def c_cloudfront |
| 1148–1153 | 1102 | substituído | dentro de def c_cloudfront |
| 1428–1432 | 1377 | substituído | dentro de def c_rds |
| 1611–1615 | 1556 | substituído | dentro de def c_opensearch |
| 1696–1701 | 1637 | substituído | dentro de def c_eks |
| 1921–1924 | 1857 | substituído | dentro de def c_lambda |
| 1942–1989 | — | inserido | novo(s): def apigw_integration, def apigw_auth |
| 1991–1994 | — | inserido | dentro de def c_apigw |
| 1996–1997 | 1877–1902 | substituído | dentro de def c_apigw |
| 1999–2001 | 1904–1907 | substituído | dentro de def c_apigw |
| 2003–2198 | 1909–1925 | substituído | dentro de def c_apigw |
| — | 1927 | removido | removida(s) da v1: # ---------------------------------------------------------- |
| 2573–2575 | — | inserido | dentro de def c_data_misc |
| 2604–2605 | — | inserido | dentro de def c_data_misc |
| 2619–2620 | — | inserido | dentro de def c_data_misc |
| 2686–2691 | — | inserido | dentro de def c_app_misc |
| 2804–2953 | — | inserido | novo(s): def attack_paths_rules |
| 3057–3066 | 2622 | substituído | dentro de def write_digest |
| 3097–3098 | 2653 | substituído | dentro de def main |
| 3107 | — | inserido | dentro de def main |

### `scripts/build_report.py` (+11 / −2 linhas; total na v2: 154)
Carrega gateways.json e attack_paths_rules.json; marca origem dos caminhos (Regra interna / Análise IA); docstring com o novo formato de caminhos.

| Linhas v2 | Linhas v1 | Mudança | Onde |
|---|---|---|---|
| 9–11 | 9 | substituído | docstring do módulo (formato de ai/attack_paths.json) |
| 55 | 53 | substituído | dentro de def build |
| 102–107 | — | inserido | dentro de def build |
| 111 | — | inserido | dentro de def build |

### `scripts/validate_ai.py` (+12 / −3 linhas; total na v2: 121)
Caminhos de ataque passam a exigir narrative, analysis, evidence, steps, components (resource+fix) e mitigations; confere finding_id.

| Linhas v2 | Linhas v1 | Mudança | Onde |
|---|---|---|---|
| 76 | 76 | substituído | dentro de def validate |
| 78–79 | 78 | substituído | dentro de def validate |
| 82 | 81 | substituído | dentro de def validate |
| 85–92 | — | inserido | dentro de def validate |

### `scripts/iam-policy-supplement.json` (+1 / −0 linhas; total na v2: 56)
Adiciona apigateway:GET explicitamente.

| Linhas v2 | Linhas v1 | Mudança | Onde |
|---|---|---|---|
| 9 | — | inserido | Statement AuditReadOnlyExtras → Action |

### `assets/report_template.html` (+129 / −26 linhas; total na v2: 554)
Ícone ? com popup de ajuda em todas as abas e blocos (itens 9, 10, 12); faixa explicativa no topo de cada aba; painel expansível de endpoints do API Gateway no detalhe do achado, na superfície exposta e no caminho de ataque (item 7); superfície exposta com colunas Criticidade, Apontamento, Motivo e Correção (itens 8 e 11); caminhos de ataque com origem, 'Como chegamos aqui', 'O que foi analisado' e tabela de componentes a corrigir (item 10); busca por ID do achado.

| Linhas v2 | Linhas v1 | Mudança | Onde |
|---|---|---|---|
| 116–135 | — | inserido | CSS .help |
| 165 | — | inserido | HTML aba #tab-overview |
| 169–170 | 148–149 | substituído | HTML aba #tab-overview |
| 174–176 | 153–155 | substituído | HTML aba #tab-overview |
| 179 | 158 | substituído | HTML aba #tab-overview |
| 184 | — | inserido | HTML aba #tab-findings |
| 195 | 173 | substituído | HTML aba #tab-findings |
| 200 | 178 | substituído | HTML aba #tab-findings |
| 218–220 | 196 | substituído | HTML aba #tab-paths |
| 224 | — | inserido | HTML aba #tab-exposure |
| 226 | 201 | substituído | HTML aba #tab-exposure |
| 231 | — | inserido | HTML aba #tab-versions |
| 240–242 | 214 | substituído | HTML aba #tab-coverage |
| 245 | — | inserido | HTML aba #tab-coverage |
| 258–316 | — | inserido | novo(s): function openHelp, closeHelp, gatewayPanel |
| 340 | 252 | substituído | function kpis |
| 413 | 325 | substituído | function filtered |
| 457 | 369 | substituído | function renderFindings |
| 477 | 389 | substituído | function renderPaths |
| 480 | — | inserido | function renderPaths |
| 483 | 394 | substituído | function renderPaths |
| 485–491 | 396–398 | substituído | function renderPaths |
| 494 | 401 | substituído | function renderPaths |
| 498–499 | 405 | substituído | function renderExposure |
| 502–511 | 408 | substituído | function renderExposure |
| 540 | 437 | substituído | function renderCoverage |
| 542–543 | 439–440 | substituído | function renderCoverage |
| 545 | 442 | substituído | function renderCoverage |

### `SKILL.md` (+25 / −5 linhas; total na v2: 169)
Documenta as novidades da etapa 2 (API Gateway, superfície exposta, caminhos por regra), o novo formato obrigatório dos caminhos de ataque e as novidades da página.

| Linhas v2 | Linhas v1 | Mudança | Onde |
|---|---|---|---|
| 73–85 | 73 | substituído | seção: Etapa 2: regras determinísticas |
| 102–107 | 90–92 | substituído | seção: Etapa 3: análise profunda (modelo de ponta / Mythos) |
| 140–145 | 125 | substituído | seção: várias contas (cada uma auditada separadamente) numa página só: |

### `AGENTS.md` (+3 / −1 linhas; total na v2: 35)
Regra 5 nova: campos obrigatórios dos caminhos de ataque.

| Linhas v2 | Linhas v1 | Mudança | Onde |
|---|---|---|---|
| 18–20 | 18 | substituído | seção: Regra de ouro: o formato da saída é FIXO |

### `PROMPT.md` (+7 / −1 linhas; total na v2: 78)
Prompt 2: caminhos de ataque com os novos campos e revisão do API Gateway via gateways.json.

| Linhas v2 | Linhas v1 | Mudança | Onde |
|---|---|---|---|
| 41–44 | 41 | substituído | seção: Prompt 2: análise profunda (Mythos) |
| 54–56 | — | inserido | seção: Prompt 2: análise profunda (Mythos) |

### `references/service-checklist.md` (+12 / −2 linhas; total na v2: 126)
Seção API Gateway reescrita com todas as novas verificações.

| Linhas v2 | Linhas v1 | Mudança | Onde |
|---|---|---|---|
| 82–93 | 82–83 | substituído | seção: API Gateway (REST/HTTP/WebSocket) |

### `references/ai-output-schemas.md` (+10 / −2 linhas; total na v2: 68)
Novo esquema de attack_paths.json (analysis, evidence, components, gateway).

| Linhas v2 | Linhas v1 | Mudança | Onde |
|---|---|---|---|
| 35–36 | — | inserido | seção: attack_paths.json: caminhos de ataque |
| 44–45 | — | inserido | seção: attack_paths.json: caminhos de ataque |
| 47–52 | 43–44 | substituído | seção: attack_paths.json: caminhos de ataque |

### `examples/ai/attack_paths.json` (+40 / −1 linhas; total na v2: 40)
Exemplo no novo formato.

| Linhas v2 | Linhas v1 | Mudança | Onde |
|---|---|---|---|
| 1–40 | 1 | substituído | arquivo inteiro |

