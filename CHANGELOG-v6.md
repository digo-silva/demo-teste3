# Changelog — aws-security-audit v6

Comparação exata com a v5. Os números de linha da coluna **v6** referem-se aos arquivos novos; os da coluna **v5**, aos antigos.
O arquivo `v5-para-v6.patch` traz o diff unificado completo (aplicar na raiz da skill com `patch -p1`).

## Ajuste pedido → onde foi feito

- **1. Status salvo no repositório, para o time todo**: o status de cada conta fica em `status/<conta>.json` na branch
  `audit-status`, gravado pela página com o token de cada pessoa; leitura a cada 60 s; junção por campo (status, responsável,
  observação). `assets/report_template.html`, `scripts/gh_status.py`, `scripts/build_report.py` (`--gh-*`), `schemas/audit-status.schema.json`,
  `docs/GITHUB-SYNC.md`, testes 17, 18 e 19, `tests/smoke_github.js`.
- **2. Uma página central, uma página por conta, sem apagar o que já existe**: `build_report.py --site docs` grava
  `docs/contas/<conta>/index.html`; `publish_site.py --site docs` refaz `docs/index.html` (produto × DEV/HOM/PRD) e `contas.json`;
  lista suspensa na central e em cada relatório. `scripts/publish_site.py`, `scripts/site_config.py`, `assets/portal_template.html`,
  `docs/SITE.md`, testes 20 e 22, `tests/smoke_site.js`.
- **3. Conta grande (4.300 caminhos, 5.000 correlações)**: caminhos da mesma regra viram um card com a lista de casos
  (4.302 → 30 cards na conta de teste); 20 cards por vez; Fluxos com no máximo 6.000 combinações e 25 entradas por vez; Mapa com
  no máximo 400 recursos e "mostrar todos". `scripts/analyze.py`, `scripts/build_report.py` (`group_paths`), template, teste 21.
- **4. Status, responsável e observação** (prévia aprovada): Aberto, Em andamento, Parado, Resolvido, Cancelado, Falso positivo,
  Risco aceito; aba **Encerrados**; card **Acompanhamento**; filtros. Template, `build_report.py` (`reconcile`), schema, testes.
- **5. Passo a passo do GitHub e do Devin**: `docs/SITE.md` e `templates/repo/` (`AGENTS.md` para o Devin, `README.md`,
  `.gitignore`, `audit-site.json`).
- **6. Documentação para qualquer IA**: `SKILL.md`, `AGENTS.md`, `docs/*`.

## Compatibilidade
- Marcações da v5 continuam valendo: `done` vira Resolvido e "exceção aceita" vira Risco aceito.
- Marcações feitas em caminhos que agora estão agrupados passam para o grupo (vale a mais recente).
- Sem `--site`, tudo funciona como na v5 (arquivo fixo por conta em `audit-out/`). Na primeira vez com `--site`, o relatório local
  da conta é usado como anterior.
- Relatório com equipe no GitHub: o build precisa de `GH_TOKEN` de leitura (ou `--no-gh-pull`).
- Nenhuma permissão AWS nova. Nenhuma dependência nova (só Python padrão e boto3).

## Arquivos novos (13)

| Arquivo | Linhas | Para que serve |
|---|---|---|
| `CHANGELOG-v6.md` | — | Este changelog. |
| `assets/portal_template.html` | 1–217 | Página central do site: produto × DEV/HOM/PRD, críticas e altas por produto, tabela de contas, lista suspensa e números ao vivo com o token da equipe. Usa o mesmo estilo do relatório. |
| `docs/GITHUB-SYNC.md` | 1–114 | Status da equipe no GitHub: como funciona, tokens, conflitos, limites e cuidados. |
| `docs/SITE.md` | 1–158 | Site com várias contas: estrutura do repositório, configuração do GitHub (Enterprise Server e Cloud), Pages, tokens, devcontainer e o fluxo com o Devin. |
| `scripts/gh_status.py` | 1–161 | Lê o status da equipe no GitHub (pull) e confere se repositório e Pages são privados (check). Só GET; token pela variável GH_TOKEN. |
| `scripts/publish_site.py` | 1–166 | Monta contas.json, index.html (central) e .nojekyll a partir de <site>/contas/*/index.html. Não apaga nada e não faz commit. |
| `scripts/site_config.py` | 1–68 | Lê audit-site.json (recusa token) e descobre produto e ambiente pelo mapeamento ou pelo alias. |
| `templates/repo/.gitignore` | 1–10 | Para o repositório do site: audit-out/ e arquivos de credenciais fora do git. |
| `templates/repo/AGENTS.md` | 1–86 | Instruções para o Devin no repositório do site: regras, passo a passo da auditoria e da publicação, erros comuns. |
| `templates/repo/README.md` | 1–10 | Leia-me curto do repositório do site. |
| `templates/repo/audit-site.json` | 1–11 | Modelo de configuração do site (servidor da API, repositório, produtos). Sem token. |
| `tests/smoke_github.js` | 1–154 | Duas pessoas no navegador com um GitHub simulado: criação da branch, conflito de sha, junção por campo, 304, repositório público. |
| `tests/smoke_site.js` | 1–63 | Site servido por HTTP: central, lista suspensa nas duas direções, casos paginados e limite do mapa. |

## Arquivo regenerado (não editar à mão)
- `examples/demo-relatorio-seguranca-aws.html`: relatório da conta fictícia com duas varreduras (13/12 e 15/12), status, responsáveis e observações.

## Arquivos sem alteração
`.github/copilot-instructions.md`, `CHANGELOG-v2.md`, `CHANGELOG-v3.md`, `CHANGELOG-v4.md`, `CHANGELOG-v5.md`, `CLAUDE.md`, `GEMINI.md`, `PROMPT.md`, `docs/DEVELOPMENT.md`, `docs/FRAMEWORKS.md`, `docs/RED-BLUE.md`, `examples/ai/ai_annotations.json`, `examples/ai/ai_findings.json`, `examples/ai/ai_versions.json`, `examples/ai/attack_paths.json`, `examples/ai/executive_summary.md`, `examples/audit-status.exemplo.json`, `references/ai-output-schemas.md`, `references/permissions.md`, `references/pqc.md`, `references/service-checklist.md`, `references/severity-rubric.md`, `references/well-architected.md`, `schemas/attack_path.schema.json`, `schemas/blue_team.schema.json`, `schemas/exposure.schema.json`, `schemas/finding.schema.json`, `schemas/gateway.schema.json`, `schemas/graph.schema.json`, `scripts/adversary.py`, `scripts/frameworks.py`, `scripts/iam-policy-supplement.json`, `scripts/validate_ai.py`, `tests/fixtures/make_fixture.py`, `tests/stub/boto3/__init__.py`, `tests/stub/botocore/__init__.py`, `tests/stub/botocore/config.py`, `tests/stub/botocore/exceptions.py`

## Mudanças por arquivo alterado

### `AGENTS.md` (+7 / −0 linhas; total na v6: 56)
Comandos do site e regra 9; novas leituras.

| Linhas v6 | Linhas v5 | Mudança | Onde |
|---|---|---|---|
| 16–18 | — | inserido | # site do time (v6): na raiz do repositório do site, com audit-site.js |
| 32–33 | — | inserido | # site do time (v6): na raiz do repositório do site, com audit-site.js |
| 45–46 | — | inserido | ## B) CORRIGIR ou EVOLUIR a skill |

### `SKILL.md` (+29 / −11 linhas; total na v6: 221)
Site do time, status, Encerrados, regra de publicação.

| Linhas v6 | Linhas v5 | Mudança | Onde |
|---|---|---|---|
| 35–37 | 35 | substituído | ## Regras inegociáveis |
| 151–162 | — | inserido | # várias contas (cada uma auditada separadamente) numa página só: |
| 166–167 | 152 | substituído | # na raiz do repositório do site (audit-site.json traz o servidor da A |
| 171–172 | 156 | substituído | # na raiz do repositório do site (audit-site.json traz o servidor da A |
| 179–180 | 163 | substituído | # na raiz do repositório do site (audit-site.json traz o servidor da A |
| 189–194 | 172–176 | substituído | # na raiz do repositório do site (audit-site.json traz o servidor da A |
| 200–201 | 182–183 | substituído | ## Entrega ao usuário |

### `assets/report_template.html` (+364 / −125 linhas; total na v6: 1615)
Status (7), responsável e observação; aba Encerrados; Acompanhamento; equipe no GitHub com junção por campo; troca de conta no site; caminhos agrupados e paginados; limites nos Fluxos e no Mapa.

Mudanças em muitos pontos (94 blocos). Para reescrever no seu ambiente, o mais seguro é substituir o arquivo inteiro.

| Linhas v6 | Linhas v5 | Mudança | Onde |
|---|---|---|---|
| 3 | 3 | substituído |  |
| 69 | 69 | substituído | style |
| 73 | 73 | substituído | style |
| 86–88 | 86 | substituído | style |
| 174–183 | — | inserido | style |
| 313–323 | — | inserido | style |
| 364 | 341 | substituído | style |
| 378 | — | inserido | header |
| — | 359–361 | removido | header: removidas da v5: &lt;/div&gt; &lt;div class=&quot;navrow&quot;&gt; &lt;nav class=&quot;tabs&quot; id=&quot;tabs&quot;&gt;&lt;/nav&gt; |
| 390–392 | — | inserido | header |
| 408 | — | inserido | section |
| 441 | 416 | substituído | section |
| 449–450 | 424–425 | substituído | section |
| 464 | 439 | substituído | section |
| 479 | — | inserido | section |
| 489 | — | inserido | section |
| 491 | — | inserido | section |
| 511 | 483 | substituído | section |
| 522 | 494 | substituído | section |
| 532 | 504 | substituído | section |
| 535 | 507 | substituído | section |
| 540 | 512 | substituído | section |
| 548 | — | inserido | section |
| 556 | 527 | substituído | fieldset |
| 566–568 | 537–538 | substituído | fieldset |
| 570–576 | 540–546 | substituído | fieldset |
| 617 | 587 | substituído | SETTINGS |
| 621–640 | — | inserido | lsSet |
| 642–643 | 592–593 | substituído | mergeStatus |
| 652–660 | 602 | substituído | SET0 |
| 662–667 | — | inserido | isDone |
| 669–677 | 605–611 | substituído | setStatus |
| 679–701 | 613–617 | substituído | setDone |
| 732 | — | inserido | pend |
| 741 | 656 | substituído | pend |
| 744–751 | 659 | substituído | pend |
| 754–764 | 662–667 | substituído | GH |
| 766–813 | 669–671 | substituído | ghErr |
| 815–830 | 673–676 | substituído | res |
| 832–839 | 678–681 | substituído | who |
| 841–844 | 683–684 | substituído | r |
| 846–876 | 686 | substituído | ghStart |
| 889 | — | inserido | acompanhamento |
| 893 | 702 | substituído | tab-overview |
| 907 | 716 | substituído | tab-findings |
| 914 | — | inserido | agrupados |
| 930–932 | 738–740 | substituído | tab-done |
| 1007 | 815 | substituído | TABS |
| 1058 | 866 | substituído | st |
| 1079–1080 | — | inserido | m |
| 1084 | 890 | substituído | syncSelects |
| 1091 | 897 | substituído | clearFilters |
| 1095–1096 | 901 | substituído | filtered |
| 1133 | 938 | substituído | pri |
| 1135 | 940 | substituído | pri |
| 1139–1142 | — | inserido | pri |
| 1176 | 977 | substituído | COLS |
| 1186 | 987 | substituído | head |
| 1195 | 996 | substituído | k |
| 1205 | 1006–1008 | substituído | refs |
| — | 1011–1012 | removido | refs: removidas da v5: td.querySelector(&quot;textarea&quot;).onchange=e=&gt;{ setNote(k,e.target.value,me |
| — | 1015 | removido | refs: removidas da v5: body.querySelectorAll(&quot;input.done&quot;).forEach(cb=&gt;cb.onclick=e=&gt;{ e.stop |
| 1220–1221 | 1026–1027 | substituído | box |
| 1239 | 1045 | substituído | pst |
| 1247–1251 | — | inserido | compTable |
| 1255 | 1056 | substituído | head |
| 1257–1258 | 1058 | substituído | head |
| 1281 | 1081–1082 | substituído | seenC |
| 1284 | 1085 | substituído | jumpTo |
| 1293 | 1094 | substituído | inc |
| 1303–1305 | 1104 | substituído | lim |
| 1330–1336 | — | inserido | nodes |
| 1338 | — | inserido | adj |
| 1346 | 1137 | substituído | place |
| 1357–1358 | 1148 | substituído | NB |
| 1396 | 1186 | substituído | s |
| — | 1191 | removido | P: removidas da v5: P.querySelectorAll(&quot;input.done&quot;).forEach(cb=&gt;cb.onclick=()=&gt;{ const f= |
| 1409 | 1200 | substituído | FL |
| 1412–1414 | 1203–1204 | substituído | flows |
| 1416 | 1206 | substituído | step |
| 1421 | 1211 | substituído | renderFlows |
| 1432 | — | inserido | nCrit |
| 1437–1442 | 1226–1227 | substituído | ROWS |
| 1461 | 1246 | substituído | applyGMode |
| 1463 | 1248 | substituído | applyGMode |
| 1482–1483 | 1267–1269 | substituído | body |
| 1504–1505 | 1290–1291 | substituído | body |
| 1547–1549 | 1333–1334 | substituído | rows |
| 1561–1574 | 1346–1349 | substituído | openProg |
| 1577–1579 | 1352 | substituído | t |
| 1585–1586 | 1358–1359 | substituído | t |
| 1592 | 1365 | substituído | renderAll |
| 1598–1608 | — | inserido | renderAll |
| 1610–1611 | 1372 | substituído | by |

### `docs/ARCHITECTURE.md` (+7 / −1 linhas; total na v6: 93)
Novos scripts, template da central e templates/repo.

| Linhas v6 | Linhas v5 | Mudança | Onde |
|---|---|---|---|
| 56–58 | — | inserido | ## 4. Mapa de arquivos |
| 61–62 | — | inserido | ## 4. Mapa de arquivos |
| 88–89 | 83 | substituído | ### 5.3 Página (template) |

### `docs/DATA-CONTRACTS.md` (+34 / −0 linhas; total na v6: 133)
status/owner/fat, sync, site, caminhos agrupados, contas.json, audit-site.json.

| Linhas v6 | Linhas v5 | Mudança | Onde |
|---|---|---|---|
| 100–133 | — | inserido | ## Progresso: audit-status.json e bloco `audit-status` do HTML |

### `docs/DESIGN-AND-TEXT.md` (+3 / −1 linhas; total na v6: 48)
Nomes dos status e da aba Encerrados.

| Linhas v6 | Linhas v5 | Mudança | Onde |
|---|---|---|---|
| 28–30 | 28 | substituído | ## Texto |

### `docs/REPORT-UI.md` (+25 / −11 linhas; total na v6: 103)
Seções novas do JS e novidades da v6.

| Linhas v6 | Linhas v5 | Mudança | Onde |
|---|---|---|---|
| 10 | 10 | substituído | ## Placeholders preenchidos pelo build_report.py |
| 16 | 16 | substituído | ## Estrutura do JS (seções numeradas no código) |
| 24 | 24 | substituído | ## Estrutura do JS (seções numeradas no código) |
| 29 | 29 | substituído | ## Estrutura do JS (seções numeradas no código) |
| 31 | 31 | substituído | ## Estrutura do JS (seções numeradas no código) |
| 33–34 | 33–34 | substituído | ## Progresso (status) |
| 37–38 | 37–38 | substituído | ## Progresso (status) |
| 41–43 | 41–42 | substituído | ## Progresso (status) |
| 91–103 | — | inserido | ## Como adicionar uma aba |

### `docs/TESTING.md` (+18 / −1 linhas; total na v6: 74)
Testes da v6.

| Linhas v6 | Linhas v5 | Mudança | Onde |
|---|---|---|---|
| 22–24 | 22 | substituído | ## Peças |
| 60–74 | — | inserido | ## Testes da v6 |

### `schemas/audit-status.schema.json` (+42 / −10 linhas; total na v6: 150)
status, owner, fat (quando cada campo mudou) e accounts.

| Linhas v6 | Linhas v5 | Mudança | Onde |
|---|---|---|---|
| 41–42 | 41 | substituído | required |
| 74–104 | — | inserido | required |
| 127–128 | 95–103 | substituído | required |
| 141–147 | — | inserido | required |

### `scripts/analyze.py` (+6 / −0 linhas; total na v6: 3453)
Campo pattern nos 6 caminhos de correlação (para agrupar).

| Linhas v6 | Linhas v5 | Mudança | Onde |
|---|---|---|---|
| 2848 | — | inserido | comp |
| 2874 | — | inserido | mitigations |
| 2896 | — | inserido | mitigations |
| 2924 | — | inserido | mitigations |
| 2945 | — | inserido | mitigations |
| 2961 | — | inserido | mitigations |

### `scripts/build_report.py` (+219 / −22 linhas; total na v6: 534)
v6: --gh-* (equipe), --site/--config (site), --group-min (agrupamento), merge_item por campo, reconcile por status, cópia anterior fora do site.

| Linhas v6 | Linhas v5 | Mudança | Onde |
|---|---|---|---|
| 30 | 30 | substituído | components |
| 32–44 | — | inserido | components |
| 58–59 | — | inserido | components |
| 98–122 | — | inserido | # v6: juncao por campo (mesma regra do template). "fat" guarda quando  |
| 124 | 84 | substituído | merge_status |
| 131 | 91–93 | substituído | merge_status |
| 139–227 | — | inserido | merge_status |
| 266–267 | 139 | substituído | reconcile |
| 269–270 | 141–142 | substituído | reconcile |
| 276–277 | — | inserido | reconcile |
| 285 | 155 | substituído | reconcile |
| 288 | 158 | substituído | reconcile |
| 305 | 175 | substituído | build |
| 308–312 | 178 | substituído | exposure |
| 400–401 | — | inserido | exposure |
| 426–434 | — | inserido | main |
| 448–470 | — | inserido | main |
| 472 | 304–310 | substituído | main |
| 475–476 | — | inserido | main |
| 483–508 | — | inserido | main |
| 515 | 325 | substituído | main |
| 517–520 | 327 | substituído | main |
| 526–530 | 333 | substituído | main |

### `scripts/collect.py` (+1 / −1 linhas; total na v6: 1299)
TOOL_VERSION 6.0.0.

| Linhas v6 | Linhas v5 | Mudança | Onde |
|---|---|---|---|
| 35 | 35 | substituído |  |

### `tests/run_tests.py` (+287 / −2 linhas; total na v6: 661)
Testes 17 a 22 e test_15 ampliado.

| Linhas v6 | Linhas v5 | Mudança | Onde |
|---|---|---|---|
| 281 | 281 | substituído | test_15_continuity_between_scans |
| 292–294 | 292 | substituído | test_15_continuity_between_scans |
| 316–317 | — | inserido | test_15_continuity_between_scans |
| 331–611 | — | inserido | test_16_ui_text_style |

### `tests/smoke_browser.js` (+7 / −1 linhas; total na v6: 53)
Usa o seletor de status e o campo responsável.

| Linhas v6 | Linhas v5 | Mudança | Onde |
|---|---|---|---|
| 26 | 26 | substituído | before |
| 30–35 | — | inserido | after |
