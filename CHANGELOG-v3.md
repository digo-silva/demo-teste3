# Changelog — aws-security-audit v3

Comparação exata com a v2 (pacote entregue em 10/12/2026). Os números de linha da coluna **v3** referem-se aos arquivos novos; os da coluna **v2**, aos antigos.
O arquivo `v2-para-v3.patch` traz o diff unificado completo.

## Ajuste pedido → onde foi feito

- **1. Elementos gráficos em todo o HTML**: assets/report_template.html: seção 4 (biblioteca de gráficos: donut, gauge, ring, stackBars, heatmap, colBars) usada nas seções 7 a 15 (todas as abas)
- **2. Cabeçalho**: assets/report_template.html: CSS .hero/.hstats/.navrow e seção 5 (renderHeader): contadores em aberto, anel de % resolvido, chips, botões
- **3. Checkbox com progresso salvo**: assets/report_template.html: seção 2 (camadas: embutido, navegador, audit-status.json, GitHub), seção 16 (diálogo Progresso); scripts/build_report.py (--status, bloco audit-status); scripts/analyze.py (assign_ids)
- **4. Aba Resolvidos**: assets/report_template.html: <section id='tab-done'> e seção 15 (renderDone)
- **5. Documentação / harness para qualquer IA**: AGENTS.md, CLAUDE.md, GEMINI.md, .github/copilot-instructions.md, docs/*, schemas/*, tests/*
- **6. Aba de correlações (grafo)**: scripts/analyze.py (build_graph → graph.json); scripts/build_report.py (embute o grafo); assets/report_template.html: <section id='tab-graph'> e seção 11

## Arquivos novos (22)

| Arquivo | Linhas | Para que serve |
|---|---|---|
| `.github/copilot-instructions.md` | 1–5 | Aponta para AGENTS.md (lido pelo GitHub Copilot) |
| `CLAUDE.md` | 1–5 | Aponta para AGENTS.md (lido pelo Claude Code) |
| `GEMINI.md` | 1–5 | Aponta para AGENTS.md (lido pelo Gemini CLI) |
| `docs/ARCHITECTURE.md` | 1–83 | Princípios, pipeline, mapa de arquivos, componentes, versionamento |
| `docs/DATA-CONTRACTS.md` | 1–61 | Formatos de saída, fórmula dos IDs estáveis, progresso |
| `docs/DEVELOPMENT.md` | 1–63 | Receitas (novo serviço, regra, caminho, relação no grafo, aba, campo da IA) e checklist de entrega |
| `docs/REPORT-UI.md` | 1–64 | Estrutura da página, progresso, grafo, regras visuais, como criar aba |
| `docs/TESTING.md` | 1–39 | Como rodar/estender os testes e o fixture |
| `examples/audit-status.exemplo.json` | 1–105 | Exemplo de progresso (9 itens) usado na demo |
| `schemas/attack_path.schema.json` | 1–15 | Contrato de caminho de ataque |
| `schemas/audit-status.schema.json` | 1–17 | Contrato do progresso |
| `schemas/exposure.schema.json` | 1–19 | Contrato de item exposto |
| `schemas/finding.schema.json` | 1–25 | Contrato de achado |
| `schemas/gateway.schema.json` | 1–15 | Contrato de gateway/endpoints |
| `schemas/graph.schema.json` | 1–15 | Contrato do grafo |
| `tests/fixtures/make_fixture.py` | 1–325 | Conta AWS falsa com ~60 problemas plantados, datas relativas a hoje |
| `tests/run_tests.py` | 1–264 | Harness: 16 testes (helpers, contratos, regras esperadas, API Gateway, grafo, caminhos, validador, build, progresso, navegador) |
| `tests/smoke_browser.js` | 1–36 | Smoke test no Chromium: abas, checkbox, persistência, ajuda, erros de JS |
| `tests/stub/boto3/__init__.py` | 1–39 | Stub do boto3 (lê fixture) |
| `tests/stub/botocore/__init__.py` | 1 | Stub do botocore |
| `tests/stub/botocore/config.py` | 1–3 | Stub Config |
| `tests/stub/botocore/exceptions.py` | 1–7 | Stub ClientError etc. |

## Arquivo regenerado (não editar à mão)
- `examples/demo-relatorio-seguranca-aws.html`: gerado pelo `build_report.py` v3 com o progresso de `examples/audit-status.exemplo.json`.

## Novas saídas por execução
- `graph.json` (correlações). O HTML passa a ter também o bloco `audit-status` (progresso).

## Arquivos sem alteração
Todo o restante: `PROMPT.md`, `CHANGELOG-v2.md`, `references/*`, `scripts/validate_ai.py`, `scripts/iam-policy-supplement.json`, `examples/ai/*`.

## Mudanças por arquivo alterado

### `scripts/collect.py` (+1 / −1 linhas; total na v3: 1299)
Apenas a versão: TOOL_VERSION 2.0.0 → 3.0.0.

| Linhas v3 | Linhas v2 | Mudança | Onde |
|---|---|---|---|
| 35 | 35 | substituído | topo do arquivo: TOOL_VERSION = "3.0.0" |

### `scripts/analyze.py` (+294 / −2 linhas; total na v3: 3404)
Grafo de correlações (build_graph → graph.json): Internet, DNS, custom domains, CloudFront e origens, ELB e alvos, ECS, API Gateway e integrações, Lambda, RDS e snapshots, EKS, SGs abertos, roles IAM, certificados ACM, GitHub OIDC e contas externas, com os achados casados por nó (ARN > nome > id). IDs estáveis para exposição, caminhos e versões (assign_ids). Domínios customizados ligados à Internet. Resumo do grafo na saída.

| Linhas v3 | Linhas v2 | Mudança | Onde |
|---|---|---|---|
| 320 | — | inserido | dentro de def __init__ |
| 382 | 381 | substituído | dentro de def run |
| 2955–3244 | — | inserido | novo(s): def assign_ids, def build_graph |
| 3389 | 3098 | substituído | dentro de def main |
| 3399 | — | inserido | dentro de def main |

### `scripts/build_report.py` (+28 / −5 linhas; total na v3: 177)
Embute graph.json (com prefixo de conta quando há várias), o progresso (--status ou audit-status.json ao lado do --out) e tool_version 3.0.0.

| Linhas v3 | Linhas v2 | Mudança | Onde |
|---|---|---|---|
| 11–14 | 11 | substituído | topo do arquivo: (tambem le gateways.json, attack_paths_rules.json e graph.js |
| 56 | 53 | substituído | novo(s): def build |
| 58–60 | 55 | substituído | dentro de def build |
| 108–118 | — | inserido | dentro de def build |
| 138–139 | 122 | substituído | dentro de def build |
| 149–150 | — | inserido | dentro de def main |
| 164–168 | 145 | substituído | dentro de def main |

### `assets/report_template.html` (+889 / −413 linhas; total na v3: 1030)
REESCRITO (v3): novo cabeçalho (contadores em aberto, anel de % resolvido, chips), visual de dashboard em todas as abas (insights, tiles, donuts, gauge, barras, mapa de calor, anéis de cobertura, matriz ferramenta×região, barras por dia), checkboxes de progresso com nota, aba Resolvidos, aba Correlações (grafo SVG com zoom/pan e painel), persistência em camadas (navegador, HTML com progresso, audit-status.json, GitHub) e ajuda (?) em todos os blocos.

Arquivo **reescrito por completo**: 89 blocos de diferença. Para reescrever no seu ambiente, substitua o arquivo inteiro. A tabela abaixo serve de referência.

| Linhas v3 | Linhas v2 | Mudança | Onde |
|---|---|---|---|
| 3–6 | 3–5 | substituído |  |
| 14 | — | inserido | <style> |
| 16–17 | 14 | substituído | <style> |
| 19–27 | 16–17 | substituído | <style> |
| 29 | 19 | substituído | <style> |
| 31–38 | 21–25 | substituído | <style> |
| 42–45 | 29–37 | substituído | <style> |
| 48–90 | 40–44 | substituído | <style> |
| 93–129 | 47–61 | substituído | CSS .g2 |
| 132 | 64 | substituído | CSS .hlegend |
| 134 | — | inserido | CSS .hlegend |
| 136–150 | 67–74 | substituído | CSS .c-CRITICAL |
| 152 | 76–77 | substituído | CSS .filters |
| 154–157 | 79–85 | substituído | CSS .chip |
| 161 | 89 | substituído | CSS .tablewrap |
| 163–168 | 91–95 | substituído | CSS .tablewrap |
| 170–171 | 97 | substituído | CSS .dgrid |
| 173 | 99 | substituído | CSS @media(max-width:700px) |
| 175–179 | 101–103 | substituído | CSS .note |
| 182–189 | 106–107 | substituído | CSS .path |
| 192–193 | 110–123 | substituído | CSS .rchip |
| 195–196 | 125–126 | substituído | CSS .gw |
| 203–247 | 133–136 | substituído | CSS .gw |
| 251–252 | 140 | substituído | CSS @media print |
| 255–256 | 143–144 | substituído | CSS @media print |
| 258 | 146 | substituído | CSS @media print |
| 260 | 148–150 | substituído | CSS @media print |
| 262–270 | 152–159 | substituído | CSS @media print |
| 273 | — | inserido | CSS @media print |
| — | 163 | removido | removida(s) da v2: <!-- VISAO GERAL --> |
| 276–284 | 165–170 | substituído | HTML aba #tab-overview |
| 286–289 | 172–176 | substituído | HTML aba #tab-overview |
| 291–305 | 178–179 | substituído | HTML aba #tab-overview |
| — | 182 | removido | removida(s) da v2: <!-- ACHADOS --> |
| 309–311 | 184 | substituído | HTML aba #tab-findings |
| 313 | 186 | substituído | HTML aba #tab-findings |
| 317–319 | 190–195 | substituído | HTML aba #tab-findings |
| 321–322 | 197–200 | substituído | HTML aba #tab-findings |
| 324–343 | 202–206 | substituído | HTML aba #tab-findings |
| 345–351 | 208–213 | substituído | HTML aba #tab-graph |
| — | 217–222 | removido | removida(s) da v2: <!-- CAMINHOS DE ATAQUE --> |
| 356–364 | 224–226 | substituído | HTML aba #tab-exposure |
| — | 229 | removido | removida(s) da v2: <!-- VERSOES --> |
| 368–371 | 231–234 | substituído | HTML aba #tab-versions |
| 373–375 | 236 | substituído | HTML aba #tab-versions |
| — | 239 | removido | removida(s) da v2: <!-- COBERTURA --> |
| 379–393 | 241–242 | substituído | HTML aba #tab-coverage |
| 396 | — | inserido | HTML aba #tab-done |
| 398–427 | — | inserido | HTML aba #tab-done |
| 429 | — | inserido | <script id="audit-status" type="applicat |
| 431–432 | — | inserido | <script> |
| 435–437 | — | inserido | <script> |
| 441 | — | inserido | SEV |
| 445–447 | — | inserido | SEV |
| 450–454 | 258 | substituído | SEV |
| 456–472 | 260–313 | substituído | novo(s): function lsGet, lsSet, mergeStatus |
| 474–482 | 315–340 | substituído | novo(s): function setDone |
| 484–489 | 342–348 | substituído | novo(s): function setNote, persist |
| 491–499 | 350–372 | substituído | function persist |
| 501–524 | 374–382 | substituído | novo(s): function download, saveHtmlWithProgress |
| 527–591 | 385–388 | substituído | novo(s): function openHelp, donut |
| 593–665 | 390–398 | substituído | novo(s): function gauge, ring, stackBars, sevRows, heatmap, colBars, showTab, renderHeader, progressWeighted, fillSelect, syncSelects |
| 667–670 | 400–405 | substituído | function syncChips |
| 673–679 | — | inserido | novo(s): function goFindings, filtered |
| 681–727 | 409–413 | substituído | novo(s): function renderOverview |
| 729–740 | 415–428 | substituído | novo(s): function md, metaOf |
| 742 | 430 | substituído | function renderFindings |
| 744–746 | 432–435 | substituído | function renderFindings |
| — | 437 | removido | removida(s) da v2: const slice=rows.slice(st.page*st.psize,(st.page+1)*st.psize |
| 749–753 | 439–443 | substituído | function renderFindings |
| 755 | 445–446 | substituído | function renderFindings |
| 757–758 | 448–453 | substituído | function renderFindings |
| 760 | 455 | substituído | function renderFindings |
| 762–763 | — | inserido | function renderFindings |
| 765–766 | 458–459 | substituído | function renderFindings |
| 768–775 | 461–462 | substituído | function renderFindings |
| 777–778 | 464–470 | substituído | mini-graficos do filtro |
| 781–794 | 473 | substituído | novo(s): function gatewayPanel |
| 796–809 | 475–483 | substituído | function renderPaths |
| 811 | 485 | substituído | function renderPaths |
| 814 | 488–489 | substituído | function renderPaths |
| 817–819 | 492–494 | substituído | function renderPaths |
| 821–915 | 496 | substituído | novo(s): function nodeSev, computeGraph, drawGraph, applyView, gFit, zoom, highlight, panelIntro, selectNode |
| 917–931 | 498–511 | substituído | function renderExposure |
| 934–940 | 514–515 | substituído | novo(s): function vclass |
| 942–953 | 517–523 | substituído | novo(s): function drawV |
| 955–959 | 525 | substituído | function drawV |
| 962–977 | 528–546 | substituído | function renderCoverage |
| 981–1026 | 550 | substituído | novo(s): function renderDone, saveSettings, renderAll |

### `SKILL.md` (+12 / −0 linhas; total na v3: 181)
Seção 'Manutenção da skill' e novidades da página v3 (dashboard, correlações, progresso, --status).

| Linhas v3 | Linhas v2 | Mudança | Onde |
|---|---|---|---|
| 38–41 | — | inserido | seção: Regras inegociáveis |
| 148–155 | — | inserido | seção: várias contas (cada uma auditada separadamente) numa página só: |

### `AGENTS.md` (+36 / −28 linhas; total na v3: 43)
Reescrito como ponto de entrada do harness: A) executar auditoria, B) corrigir/evoluir (leitura de docs/, fluxo com testes e changelog).

| Linhas v3 | Linhas v2 | Mudança | Onde |
|---|---|---|---|
| 1 | 1 | substituído | seção: AGENTS.md: instruções para qualquer agente de IA |
| 3–4 | 3 | substituído | seção: AGENTS.md: instruções para qualquer agente de IA |
| 6 | 5 | substituído | seção: AGENTS.md: instruções para qualquer agente de IA |
| 8–25 | 7–21 | substituído | seção: A) EXECUTAR uma auditoria |
| 27–33 | 23–26 | substituído | seção: B) CORRIGIR ou EVOLUIR a skill |
| 35 | 28 | substituído | seção: B) CORRIGIR ou EVOLUIR a skill |
| 37–41 | 30–34 | substituído | seção: B) CORRIGIR ou EVOLUIR a skill |
| 43 | — | inserido | seção: 5. regenere examples/demo-relatorio-seguranca-aws.html, atualize docs e escreva CHANGELOG-vX.md (arquivos + linhas) |

