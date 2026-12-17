# Contratos de dados

Esquemas formais em `schemas/*.schema.json`, verificados por `tests/run_tests.py`.
**Regra:** se você mudar um campo, atualize o schema, este documento, o template (quem consome) e os testes **no mesmo commit**.

## Pasta de uma conta
```
audit-out/<conta>/
├── relatorio-<alias>-<conta>.html          o relatório da conta, sempre o mesmo arquivo (v5)
├── relatorio-<alias>-<conta>-anterior.html cópia da versão anterior, sobrescrita a cada geração
├── audit-status.json                       (opcional) progresso exportado; lido automaticamente
└── <AAAAMMDD-HHMMSS>/                      uma pasta por varredura (UTC), detalhada abaixo
```

## Pasta de uma execução
```
audit-out/<conta>/<AAAAMMDD-HHMMSS>/
├── meta.json                 conta, alias, regiões, chamador, início/fim, erros (access_denied/not_enabled/error), notas
├── raw/<coletor>.json        {"<regiao>"|"global": dados brutos já sanitizados}
├── findings.json             [achado]                         → schemas/finding.schema.json
├── exposure.json             [item exposto]                   → schemas/exposure.schema.json
├── gateways.json             {id: gateway}                    → schemas/gateway.schema.json
├── graph.json                {nodes, edges}                   → schemas/graph.schema.json
├── attack_paths_rules.json   [caminho]                        → schemas/attack_path.schema.json
├── versions.json             [componente versionado]
├── inventory.json            contagens (Config, Tagging API) e services_without_dedicated_rules
├── coverage.json             ferramentas por região, acessos negados, erros
├── llm_digest.md             resumo compacto para a etapa 3 (IA)
└── ai/                       (etapa 3, opcional) → references/ai-output-schemas.md
    ├── ai_annotations.json   ai_findings.json   attack_paths.json   ai_versions.json   executive_summary.md
```

## IDs estáveis (não mudar a fórmula sem migração)
| Item | Fórmula | Prefixo no progresso |
|---|---|---|
| Achado (v5) | `sha1(conta|check_id|regiao|arn-ou-recurso)[:14]`; só se a mesma regra gerar dois achados no mesmo recurso, o segundo usa a fórmula antiga | `f:` |
| Achado (v4, `legacy_id`) | `sha1(conta|check_id|regiao|arn-ou-recurso|problema[:60])[:14]`; usado só para migrar progresso antigo | `f:` |
| Exposição | `"x" + sha1(conta|tipo|recurso|regiao)[:14]` | `x:` |
| Caminho de ataque (correlação) | `"p" + sha1(conta|titulo)[:14]` (igual à v3) | `p:` |
| Red / Blue (regra) | `"p" + sha1(conta|grupo|link)[:14]`, `link` = `<técnica>|<título do Red>` | `p:` |
| Caminho da IA | `"p" + sha1(conta|ai|grupo|titulo)[:14]` (gerado no build_report) | `p:` |
| Versão | `"v" + sha1(conta|servico|recurso|regiao|componente)[:14]` | `v:` |
| Gateway | `sha1(conta|regiao|api_id)[:12]` | — |
| Nó do grafo | `<tipo>:<identificador>` (ex.: `ec2:i-123`, `apigw:a1b2`); com várias contas, prefixado por `<conta>:` | — |

Desde a v5, reescrever o texto de `problem` não muda o id. Marcações feitas com o id antigo são convertidas pelo
`build_report.py` e pela página (campo `legacy_id`). Os arquivos da etapa 3 podem citar o id antigo ou o novo.

## findings.json (campos principais)
`id, account_id, account_alias, region, service, resource, resource_arn, severity, category, problem, remediation, check_id,
source, wa_pillar, wa_question, evidence, references, gateway, frameworks, duplicate_of?` (+ da IA: `priority, ai_note, ai_adjusted, severity_original`).
- `frameworks`: `[{fw: ZT|DEP|NIST|ISO|OWASP, ctrl, name, why}]` (ver `docs/FRAMEWORKS.md`)
- `severity` ∈ CRITICAL, HIGH, MEDIUM, LOW, INFO (rubrica em `references/severity-rubric.md`)
- `category`: uma das 13 categorias (mapeadas para pilar e pergunta do Well-Architected em `analyze.WA`)

## exposure.json
`id, account_id, type, resource, region, endpoint, finding (apontamento), reason (motivo), remediation (correção), note, severity, gateway`.

## gateways.json
`id, account_id, region, api_id, name, kind (REST|HTTP|WEBSOCKET), types, deployed, stages, waf, custom_domains[], default_endpoint, tls[], resource_policy, endpoints[]`.
Cada endpoint: `method, path, auth, auth_header, api_key, integration, integration_ok, integration_type, connection, backend, timeout_ms, timeout_low, protected`.
`integration_ok` só é `true` para **VPC Link, Lambda ou Mock**. `timeout_low` é `timeout_ms < 29000`.

## attack_paths_rules.json (e ai/attack_paths.json)
Todo item tem `group`: `correlation` (padrão), `red` ou `blue`, e `origin` (Regra interna, Análise IA ou GuardDuty).
- Correlação e Red: `title, severity, likelihood, impact, narrative, analysis, evidence, steps, components, mitigations`.
- Red e Blue: `technique {id, name, tactic, tactic_id, url}`, `validate[]`, `detectable` (Sim|Parcial|Não), `link`, `pair`.
- Blue: `detections[{control, signal, ok (true|null|false), status, alerts}]`, `gap`, `contain[]`, `recover[]`, `incident?`.
Esquemas: `schemas/attack_path.schema.json` e `schemas/blue_team.schema.json`. Detalhes em `docs/RED-BLUE.md`.

## graph.json
- Nós: `id, label, kind, tier (0 origem, 1 DNS, 2 borda, 3 computação, 4 dados, 5 suporte), sub, region, keys[], findings[ids], severity, exposed?, gateway?`
- Arestas: `s` (origem) → `t` (destino), `label`. As arestas apontam no sentido do fluxo (Internet → DNS → borda → backend → dados; recurso → SG/role/certificado).

## Campos que o build_report.py acrescenta (v5)
- No achado: `scan_state: "novo"` (não existia na varredura anterior) e `first_seen` (dd/mm/aaaa).
- Em `audit-data`: `scan_date`, `previous_scan`, `scan_summary {new, reopened, confirmed, gone}` e `history`
  (uma entrada por varredura: `key`, `date`, `iso`, `open {CRITICAL..INFO}`, `total_open`, `found`, e os contadores acima).

## Progresso: audit-status.json e bloco `audit-status` do HTML
```json
{"version": 1, "updated": "ISO", "items": {"f:<id>": {"done": true, "at": "ISO", "by": "Ana", "note": "PR #12",
  "label": "texto exibido", "type": "Achado", "sev": "HIGH", "svc": "RDS", "acct": "empresa-prod"}}}
```
Mescla por item: vence o `at` mais recente (inclusive para reabrir: `done:false` com `at` mais novo).

Versão 2 (v5) acrescenta:
- no item: `accepted` (exceção aceita, a varredura não reabre), `auto` (marcado pela varredura porque o achado sumiu),
  `confirmed` (data da varredura que confirmou a correção) e `reopened {marked_at, marked_by, seen}`;
- `log`: lista de ações `{at, k, action, by, label, note?}`, com `action` em resolvido, reaberto, nota, exceção aceita,
  exceção retirada, confirmado, sumiu. A mescla une os logs sem repetir `(at, k, action)`.

Regras do `reconcile` ao gerar com um relatório anterior:
| Situação | O que acontece |
|---|---|
| Marcado antes da varredura e ainda presente (sem `accepted`) | `done:false`, ganha `reopened`, log "reaberto" |
| Marcado e não aparece mais | ganha `confirmed`, log "confirmado" |
| Não marcado e não aparece mais | entra como `done:true, auto:true`, log "sumiu" |
| Não existia na varredura anterior | achado com `scan_state: "novo"` |
| v6: status Falso positivo, Cancelado ou Risco aceito | não reabre |
| v6: status Em andamento ou Parado | continua como está |

## v6: status da equipe
No item: `status` (`open`, `doing`, `blocked`, `done`, `cancelled`, `fp`, `accepted`; `done:true` para os quatro últimos),
`owner` (responsável) e `fat` (quando cada grupo de campos mudou: `status`, `owner`, `note`). Junção (`mergeItem` na página,
`merge_item` no build): por grupo de campos vence o `fat` mais recente, então status de uma pessoa e observação de outra
no mesmo item ficam os dois. Sem `fat` nos dois lados, vale o item inteiro mais recente (`at`). No topo: `accounts`.
O JSON da equipe no GitHub (`status/<conta>.json` na branch `audit-status`) tem este mesmo formato.

## v6: campos novos em `audit-data`
- `sync`: `{provider: "github", api, repo, branch, path}`. Nunca tem token. Herdado pelos relatórios seguintes da conta.
- `site`: `{root: "../../", produto, ambiente, title}` quando gerado com `--site`.
- Caminho agrupado: `grouped: true`, `group_key`, `title` com "(N casos)", campos de análise do caso mais grave e
  `members: [{id, title, severity, detectable, incident, resources[≤4], finding_ids[≤8]}]`. O id é `pg` + sha1(conta|chave)[:13].
  Chave: `pattern` do caminho (correlação) ou grupo + técnica ATT&CK (Red/Blue). Caminhos da etapa 3 não são agrupados.
  O grupo herda o status mais recente de um caso; `pair` aponta para o grupo do outro time.
- `paths_raw` (caminhos antes de agrupar) e `paths_groups` (grupos criados).

## v6: `contas.json` (raiz do site) e bloco `portal-data` da página central
```json
{"title": "Segurança AWS", "generated": "dd/mm/aaaa hh:mm", "tool_version": "6.0.0",
 "sync": {"api": "...", "repo": "org/repo", "branch": "audit-status"},
 "accounts": [{"id": "111122223333", "alias": "pagamentos-prd", "produto": "pagamentos", "ambiente": "prd",
   "url": "contas/111122223333/index.html", "scan_date": "15/12/2026", "previous_scan": "13/12/2026", "generated": "...",
   "tool_version": "6.0.0", "regions": ["sa-east-1"], "total": 240, "open": {"CRITICAL": 9, "HIGH": 30, "MEDIUM": 89, "LOW": 0, "INFO": 0},
   "closed": 16, "paths_total": 30, "paths_open": 30, "exposure": 13, "scan_summary": {}, "history": [{"date": "...", "open": {}}],
   "status_path": "status/111122223333.json", "ids": {"CRITICAL": ["<id achado>"]}}]}
```
`ids` permite à central recalcular os números com o status atual da equipe (sem baixar o relatório da conta).

## v6: `audit-site.json` (raiz do repositório do site)
`{title, github: {api, repo, branch}, produtos: {"<conta>": {produto, ambiente}}}`. Token é recusado. Sem entrada em
`produtos`, produto e ambiente vêm do alias (`scripts/site_config.py`).
