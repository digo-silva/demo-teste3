# Changelog — aws-security-audit v5

Comparação exata com a v4. Os números de linha da coluna **v5** referem-se aos arquivos novos; os da coluna **v4**, aos antigos.
O arquivo `v4-para-v5.patch` traz o diff unificado completo.

## Ajuste pedido → onde foi feito

- **1. Correlações em fluxos (sem bolinhas e linhas cruzando)**: assets/report_template.html: buildFlows, renderFlows, modo Fluxos/Mapa completo, CSS .fgroup/.frow/.fnode; tests/smoke_browser.js
- **2. Salvar o status e o histórico dentro do próprio arquivo**: assets/report_template.html: Salvar no arquivo (FS, writeFile, linkFile, renderSaveState), ST.log e logEv, exceção aceita; schemas/audit-status.schema.json
- **3. Um arquivo por conta que continua de onde parou**: scripts/build_report.py (nome fixo, herança, reconcile, history); scripts/analyze.py e validate_ai.py (ids sem texto e migração); assets/report_template.html (Novo, Ainda detectado, Evolução por varredura); tests/run_tests.py (test_14, test_15)
- **4. Novo design, textos e UX da prévia aprovada**: assets/report_template.html; docs/DESIGN-AND-TEXT.md; tests/run_tests.py (test_16)
- **5. Documentação para qualquer IA**: SKILL.md, AGENTS.md, PROMPT.md, docs/*, references/ai-output-schemas.md, schemas/*

## Compatibilidade
- Marcações feitas na v4 continuam valendo: o id antigo de cada achado vai no campo `legacy_id` e é convertido pelo `build_report.py` e pela página.
- Arquivos da etapa 3 com ids antigos continuam válidos.
- Nenhuma permissão AWS nova.
- Mudança de uso: rode o `build_report.py` **sem `--out`**. O relatório passa a ser `audit-out/<conta>/relatorio-<alias>-<conta>.html` e é atualizado a cada varredura.

## Arquivos novos (2)

| Arquivo | Linhas | Para que serve |
|---|---|---|
| `docs/DESIGN-AND-TEXT.md` | 1–47 | Regras visuais, de escrita e de UX da página |
| `CHANGELOG-v5.md` | — | Este changelog |

## Arquivo regenerado (não editar à mão)
- `examples/demo-relatorio-seguranca-aws.html`: relatório da conta fictícia depois de duas varreduras (13/12 e 15/12).

## Arquivos sem alteração
`CLAUDE.md`, `GEMINI.md`, `.github/copilot-instructions.md`, `CHANGELOG-v2.md`, `CHANGELOG-v3.md`, `CHANGELOG-v4.md`, `references/` (exceto ai-output-schemas.md), `scripts/frameworks.py`, `scripts/adversary.py`, `scripts/iam-policy-supplement.json`, `tests/fixtures/`, `tests/stub/`, os demais `schemas/` e `docs/FRAMEWORKS.md`, `docs/RED-BLUE.md`.

## Mudanças por arquivo alterado

### `assets/report_template.html` (+419 / −178 linhas; total na v5: 1376)
Novo visual (sem degradê, sombra, emoji e caixas de ícone; linhas de 1 px; abas sublinhadas), textos de ajuda e faixas reescritos, Próximas ações, Ver como, Evolução por varredura, Salvar no arquivo (File System Access API), histórico de ações, exceção aceita, selos Novo e Ainda detectado, progresso que conta itens corrigidos, Correlações em Fluxos com o Mapa completo como opção, gancho window.__audit para testes.

Mudanças em muitos pontos (87 blocos). Para reescrever no seu ambiente, o mais seguro é substituir o arquivo inteiro.

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 3 | 3 | substituído |  |
| 17–23 | 17–22 | substituído | <style> |
| 25 | 24 | substituído | <style> |
| — | 27 | removido | linhas removidas da v4: --hero1:#0f1b3d; --hero2:#2a2f86; --hero3:#4b2a8a; |
| 29 | 29 | substituído | <style> |
| 33–36 | 33–36 | substituído | <style> |
| — | 39 | removido | linhas removidas da v4: --shadow:none; |
| 50–67 | 51–67 | substituído | <style> |
| 69–76 | 69–78 | substituído | CSS .hbtns |
| 78–80 | — | inserido | CSS .toast |
| 83–87 | 82–85 | substituído | CSS @media(max-width:800px) |
| 152–153 | 150 | substituído | CSS .badge |
| 164 | 161 | substituído | CSS .tablewrap |
| 209–210 | 206–207 | substituído | CSS .grpchips |
| 239–264 | — | inserido | CSS .gwrapper |
| 266 | 237 | substituído | CSS .gcanvas |
| 276 | 247 | substituído | CSS .glegend |
| — | 276 | removido | linhas removidas da v4: .toast{position:fixed;bottom:18px;left:50%;transform:transla |
| 306–345 | — | inserido | CSS @media print |
| 350 | 282 | substituído | CSS .covlist |
| 353 | 285 | substituído | CSS .covlist |
| 356 | 288 | substituído | CSS .covlist |
| 361 | 293 | substituído | CSS .covlist |
| 363–367 | 295–298 | substituído | CSS .covlist |
| 372 | — | inserido | CSS .covlist |
| 376–379 | 306–307 | substituído | HTML aba #tab-overview |
| 383–385 | 311–314 | substituído | HTML aba #tab-overview |
| 388–391 | 317–319 | substituído | HTML aba #tab-overview |
| 394–396 | 322–324 | substituído | HTML aba #tab-overview |
| 399–401 | 327–329 | substituído | HTML aba #tab-overview |
| 404–406 | 332–334 | substituído | HTML aba #tab-overview |
| 409–411 | 337–339 | substituído | HTML aba #tab-overview |
| 416 | 344 | substituído | HTML aba #tab-findings |
| 436 | 364 | substituído | HTML aba #tab-paths |
| 439 | 367 | substituído | HTML aba #tab-paths |
| 444–456 | 372 | substituído | HTML aba #tab-graph |
| 472 | — | inserido | HTML aba #tab-graph |
| 476 | 391 | substituído | HTML aba #tab-exposure |
| 488 | 403 | substituído | HTML aba #tab-versions |
| 499 | 414 | substituído | HTML aba #tab-coverage |
| 504 | 419 | substituído | HTML aba #tab-done |
| 513–514 | — | inserido | HTML aba #tab-done |
| 520 | 433 | substituído | HTML aba #tab-done |
| 528 | 441 | substituído | HTML aba #tab-done |
| 530–531 | 443 | substituído | HTML aba #tab-done |
| 576 | 488 | substituído | SEV |
| 586 | 498 | substituído | SEV |
| 594 | — | inserido | function mergeStatus |
| 600–601 | — | inserido | function mergeStatus |
| 604 | — | inserido | novo(s): function logEv |
| 608–609 | — | inserido | function setDone |
| 613–614 | 519 | substituído | novo(s): function setNote, setAccepted |
| 616–654 | 521 | substituído | novo(s): function persist, idb, htmlWithProgress, renderSaveState |
| 689 | 556–557 | substituído | function saveHtmlWithProgress |
| 698–743 | 566–607 | substituído | HELP |
| 815–816 | 679–680 | substituído | function colBars |
| 818 | 682 | substituído | novo(s): function showTab |
| 824 | 688 | substituído | function showTab |
| 828–833 | 692–694 | substituído | function renderHeader |
| 835–861 | — | inserido | novo(s): function renderEvolution, applyPersona |
| 870–873 | 704 | substituído | novo(s): function progressWeighted |
| 913 | 744 | substituído | function renderOverview |
| 919 | — | inserido | insights |
| 921–925 | 751–754 | substituído | insights |
| 928–930 | 757–759 | substituído | KPIs |
| 938–944 | 767 | substituído | KPIs |
| 961–962 | — | inserido | cobertura |
| 964 | 785 | substituído | cobertura |
| 966–969 | 787–790 | substituído | cobertura |
| 981 | 802 | substituído | COLS |
| 983 | 804 | substituído | novo(s): function metaOf |
| 1007–1009 | 828 | substituído | function renderFindings |
| 1012 | — | inserido | function renderFindings |
| 1017 | 835 | substituído | function renderFindings |
| 1037 | 855 | substituído | function gatewayPanel |
| 1056 | 874 | substituído | function pathCard |
| 1092–1094 | 910–912 | substituído | function renderPaths |
| 1103 | 921 | substituído | function renderPaths |
| 1115 | 933 | substituído | function renderPaths |
| 1196–1247 | — | inserido | novo(s): function buildFlows, renderFlows, applyGMode |
| 1328 | 1094 | substituído | function renderDone |
| 1333 | 1099 | substituído | function renderDone |
| 1335–1336 | — | inserido | function renderDone |
| 1340 | 1104 | substituído | function renderDone |
| 1352–1354 | — | inserido | function saveSettings |
| 1368 | 1129 | substituído | function renderAll |
| 1371–1372 | — | inserido | function renderAll |

### `scripts/build_report.py` (+165 / −13 linhas; total na v5: 337)
Arquivo fixo por conta quando não há --out; herda progresso e histórico do relatório anterior (extract_block, merge_status); compara as varreduras (reconcile: confirmado, reaberto, sumiu, novo, exceção aceita); histórico por varredura (snapshot); cópia -anterior.html; aceita id antigo nas anotações e caminhos da IA; tool_version 5.0.0.

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 19–31 | 19–20 | substituído | topo do arquivo: python3 build_report.py <execucao> [--title "..."] |
| 38–39 | — | inserido | topo do arquivo: import re |
| 70–175 | 57 | substituído | novo(s): def extract_block, def merge_status, def scan_date, def reconcile, def snapshot, def build |
| 178 | 60 | substituído | dentro de def build |
| 186 | — | inserido | dentro de def build |
| 188 | 69 | substituído | dentro de def build |
| 252–253 | — | inserido | dentro de def build |
| 263–272 | — | inserido | dentro de def build |
| 277 | 146 | substituído | dentro de def build |
| 285 | 154 | substituído | dentro de def main |
| 303–327 | 172–176 | substituído | dentro de def main |
| 332–333 | 181 | substituído | dentro de def main |

### `scripts/analyze.py` (+13 / −3 linhas; total na v5: 3447)
Id do achado sem o texto do problema (desempate só em colisão) e campo legacy_id para migrar progresso.

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 319 | — | inserido | dentro de def __init__ |
| 340–343 | 339 | substituído | dentro de def add |
| 345–349 | 341 | substituído | dentro de def add |
| 351 | — | inserido | dentro de def add |
| 358–359 | 349 | substituído | dentro de def add |

### `scripts/validate_ai.py` (+2 / −1 linhas; total na v5: 136)
Aceita ids antigos (legacy_id) nos arquivos da etapa 3.

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 29–30 | 29 | substituído | dentro de def validate |

### `scripts/collect.py` (+1 / −1 linhas; total na v5: 1299)
Apenas a versão: TOOL_VERSION 4.0.0 → 5.0.0.

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 35 | 35 | substituído | topo do arquivo: TOOL_VERSION = "5.0.0" |

### `schemas/audit-status.schema.json` (+110 / −8 linhas; total na v5: 118)
Versão 2: log de ações e campos accepted, auto, confirmed, reopened.

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 6–9 | 6 | substituído | arquivo inteiro |
| 11–116 | 8–14 | substituído | arquivo inteiro |

### `schemas/finding.schema.json` (+15 / −1 linhas; total na v5: 161)
Nova fórmula do id; campos legacy_id, scan_state e first_seen.

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 24 | 24 | substituído | arquivo inteiro |
| 145–158 | — | inserido | arquivo inteiro |

### `tests/run_tests.py` (+76 / −0 linhas; total na v5: 376)
Novos test_14 (id sem texto), test_15 (continuidade entre duas varreduras) e test_16 (estilo de texto e visual); helpers read_text e write_text.

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 21 | — | inserido | topo do arquivo: import re |
| 54–63 | — | inserido | novo(s): def read_text, def write_text |
| 263–327 | — | inserido | novo(s): def test_14_ids_ignore_problem_text, def test_15_continuity_between_scans, def test_16_ui_text_style |

### `tests/smoke_browser.js` (+12 / −0 linhas; total na v5: 47)
Confere o modo Fluxos e o Salvar no arquivo com o seletor simulado.

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 30–41 | — | inserido | arquivo inteiro |

### `examples/ai/ai_annotations.json` (+18 / −1 linhas; total na v5: 18)
Ids atualizados para a fórmula da v5.

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 1–18 | 1 | substituído | arquivo inteiro |

### `examples/ai/attack_paths.json` (+3 / −3 linhas; total na v5: 89)
Ids atualizados para a fórmula da v5.

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 25 | 25 | substituído | arquivo inteiro |
| 32 | 32 | substituído | arquivo inteiro |
| 69 | 69 | substituído | arquivo inteiro |

### `examples/audit-status.exemplo.json` (+7 / −7 linhas; total na v5: 125)
Ids atualizados para a fórmula da v5.

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 5 | 5 | substituído | arquivo inteiro |
| 16 | 16 | substituído | arquivo inteiro |
| 27 | 27 | substituído | arquivo inteiro |
| 38 | 38 | substituído | arquivo inteiro |
| 49 | 49 | substituído | arquivo inteiro |
| 60 | 60 | substituído | arquivo inteiro |
| 71 | 71 | substituído | arquivo inteiro |

### `SKILL.md` (+21 / −11 linhas; total na v5: 203)
Etapa 4 sem --out (arquivo fixo por conta), continuidade entre varreduras, novidades da página e entrega com a comparação.

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 143–144 | 143 | substituído | seção: um arquivo por conta, sempre o mesmo: audit-out/<conta>/relatorio-<alias>-<conta>.html (NÃO passe --out) |
| 149–153 | — | inserido | seção: várias contas (cada uma auditada separadamente) numa página só: |
| 155–157 | 149–150 | substituído | seção: várias contas (cada uma auditada separadamente) numa página só: |
| 167–171 | 160–163 | substituído | seção: várias contas (cada uma auditada separadamente) numa página só: |
| 173–176 | 165–167 | substituído | seção: várias contas (cada uma auditada separadamente) numa página só: |
| 182–183 | 173 | substituído | seção: Entrega ao usuário |

### `AGENTS.md` (+5 / −2 linhas; total na v5: 49)
Comando sem --out, regras 7 e 8 (um relatório por conta; estilo de texto) e leitura de docs/DESIGN-AND-TEXT.md.

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 15 | 15 | substituído | seção: etapa 3 (IA): ler llm_digest.md e gravar SOMENTE os arquivos de references/ai-output-schemas.md em <execução>/ai/ |
| 26–28 | 26 | substituído | seção: etapa 3 (IA): ler llm_digest.md e gravar SOMENTE os arquivos de references/ai-output-schemas.md em <execução>/ai/ |
| 39 | — | inserido | seção: B) CORRIGIR ou EVOLUIR a skill |

### `PROMPT.md` (+4 / −2 linhas; total na v5: 81)
Prompt 1 gera sem --out e pede a comparação com a varredura anterior.

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 18–21 | 18–19 | substituído | seção: Prompt 1: coleta, regras e relatório base (Sonnet/Opus) |

### `docs/ARCHITECTURE.md` (+5 / −2 linhas; total na v5: 87)
Princípio 8 (um relatório por conta), ids sem texto, papel novo do build_report.py, link para DESIGN-AND-TEXT.md.

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 16–18 | — | inserido | seção: 2. Princípios de projeto (não quebrar) |
| 55 | 52 | substituído | seção: 4. Mapa de arquivos |
| 57 | 54 | substituído | seção: 4. Mapa de arquivos |

### `docs/DATA-CONTRACTS.md` (+32 / −3 linhas; total na v5: 99)
Pasta da conta, fórmulas de id v5 e v4, campos novos em audit-data, progresso versão 2 e regras do reconcile.

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 5–13 | — | inserido | seção: Contratos de dados |
| 36–37 | 27 | substituído | seção: IDs estáveis (não mudar a fórmula sem migração) |
| 46–47 | 36–37 | substituído | seção: IDs estáveis (não mudar a fórmula sem migração) |
| 75–79 | — | inserido | seção: Campos que o build_report.py acrescenta (v5) |
| 86–99 | — | inserido | seção: Progresso: audit-status.json e bloco `audit-status` do HTML |

### `docs/DEVELOPMENT.md` (+2 / −0 linhas; total na v5: 70)
Demo com duas varreduras e regra de estilo de texto.

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 10 | — | inserido | seção: Desenvolvimento — como corrigir e evoluir |
| 22 | — | inserido | seção: Convenções |

### `docs/REPORT-UI.md` (+19 / −1 linhas; total na v5: 89)
Seção Novidades da v5 (salvar no arquivo, histórico, exceção, evolução, perfis, fluxos).

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 10 | 10 | substituído | seção: Placeholders preenchidos pelo build_report.py |
| 52–68 | — | inserido | seção: Novidades da v5 |
| 77 | — | inserido | seção: Regras visuais |

### `docs/TESTING.md` (+14 / −0 linhas; total na v5: 57)
Testes da v5 e como montar a demo com duas varreduras.

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 44–57 | — | inserido | seção: Testes da v4 |

### `references/ai-output-schemas.md` (+2 / −0 linhas; total na v5: 86)
Ids antigos aceitos e regra de escrita.

| Linhas v5 | Linhas v4 | Mudança | Onde |
|---|---|---|---|
| 4–5 | — | inserido | seção: Arquivos da etapa 3 (pasta `<output_dir>/ai/`) |

