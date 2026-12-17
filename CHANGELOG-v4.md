# Changelog — aws-security-audit v4

Comparação exata com a v3. Os números de linha da coluna **v4** referem-se aos arquivos novos; os da coluna **v3**, aos antigos.
O arquivo `v3-para-v4.patch` traz o diff unificado completo.

## Ajuste pedido → onde foi feito

- **1. Frameworks dentro da aba Achados (sem aba nova)**: scripts/frameworks.py (novo), scripts/analyze.py (map_frameworks), scripts/build_report.py, assets/report_template.html (coluna Categoria e frameworks, filtros, detalhe, gráficos), schemas/finding.schema.json, docs/FRAMEWORKS.md
- **2. Caminhos de ataque com 3 grupos: Correlação, Red Team e Blue Team, com a referência de cada item**: scripts/adversary.py (novo), scripts/analyze.py (red_blue, assign_ids com pares), scripts/validate_ai.py, scripts/build_report.py, assets/report_template.html (renderPaths reescrito), schemas/*, docs/RED-BLUE.md
- **3. Harness atualizado**: AGENTS.md, SKILL.md, PROMPT.md, docs/*, references/ai-output-schemas.md, tests/run_tests.py (18 testes), tests/fixtures/make_fixture.py

## Compatibilidade
- O progresso salvo na v3 (checkboxes) continua valendo: a fórmula dos ids de achados, exposição, versões e caminhos de correlação não mudou.
- Correção: na v3 os caminhos criados pela IA não tinham id e marcar um marcava todos. Na v4 cada um tem id próprio; marcações antigas desses caminhos (chave `p:undefined`) são ignoradas.
- Nenhuma permissão AWS nova: Red/Blue usa os dados que a coleta já trazia (IAM, CloudTrail, GuardDuty, Config, Access Analyzer).

## Arquivos novos (6)

| Arquivo | Linhas | Para que serve |
|---|---|---|
| `docs/FRAMEWORKS.md` | 1–40 | Como funciona e como evoluir o mapeamento de frameworks |
| `docs/RED-BLUE.md` | 1–56 | Grupos, detectabilidade, regras atuais e como acrescentar técnicas |
| `schemas/blue_team.schema.json` | 1–119 | Contrato dos itens Blue Team |
| `scripts/adversary.py` | 1–556 | Red Team (MITRE ATT&CK, escalada de privilégio no IAM) e Blue Team (detecção por região, conter, recuperar, validar) |
| `scripts/frameworks.py` | 1–322 | Mapeamento achado → Zero Trust, Defesa em profundidade e hardening, NIST CSF 2.0, ISO/IEC 27001:2022, OWASP Top 10:2025 |
| `CHANGELOG-v4.md` | — | Este changelog |

## Arquivo regenerado (não editar à mão)
- `examples/demo-relatorio-seguranca-aws.html`: gerado pelo `build_report.py` v4 com o progresso de `examples/audit-status.exemplo.json`.

## Mudanças por arquivo alterado

### `scripts/analyze.py` (+36 / −3 linhas; total na v4: 3437)
Importa frameworks.py e adversary.py; novas etapas map_frameworks e red_blue no run(); caminhos de correlação recebem group; assign_ids dá id aos itens Red/Blue (mantendo a fórmula da v3 para correlação) e liga os pares (pair); digest com resumo Red/Blue; contagem por grupo na saída.

| Linhas v4 | Linhas v3 | Mudança | Onde |
|---|---|---|---|
| 23–25 | — | inserido | topo do arquivo:  |
| 385–386 | 382 | substituído | dentro de def run |
| 2956–2957 | — | inserido | dentro de def attack_paths_rules |
| 2959–2967 | — | inserido | novo(s): def map_frameworks, def red_blue |
| 2980–2990 | 2965 | substituído | dentro de def assign_ids |
| 3384–3390 | — | inserido | dentro de def write_digest |
| 3430–3431 | 3398 | substituído | dentro de def main |

### `scripts/build_report.py` (+10 / −2 linhas; total na v4: 185)
Mapeia frameworks também nos achados da IA e de execuções antigas; caminhos da IA ganham group e id próprio (corrige bug da v3: todos dividiam o mesmo checkbox); contagem por grupo; tool_version 4.0.0.

| Linhas v4 | Linhas v3 | Mudança | Onde |
|---|---|---|---|
| 31 | — | inserido | topo do arquivo: import frameworks  # noqa: E402  (v4) |
| 60 | 59 | substituído | dentro de def build |
| 94–96 | — | inserido | dentro de def build |
| 127 | — | inserido | dentro de def build |
| 133–135 | — | inserido | dentro de def build |
| 180 | 172 | substituído | dentro de def main |

### `scripts/validate_ai.py` (+15 / −1 linhas; total na v4: 135)
Aceita group correlation/red/blue; Red/Blue exigem technique (MITRE ATT&CK) e validate; Blue exige detections e contain.

| Linhas v4 | Linhas v3 | Mudança | Onde |
|---|---|---|---|
| 76–78 | 76 | substituído | dentro de def validate |
| 84–95 | — | inserido | dentro de def validate |

### `scripts/collect.py` (+1 / −1 linhas; total na v4: 1299)
Apenas a versão: TOOL_VERSION 3.0.0 → 4.0.0.

| Linhas v4 | Linhas v3 | Mudança | Onde |
|---|---|---|---|
| 35 | 35 | substituído | topo do arquivo: TOOL_VERSION = "4.0.0" |

### `assets/report_template.html` (+142 / −37 linhas; total na v4: 1135)
Frameworks: coluna Categoria e frameworks com etiquetas, filtros Framework/Controle, lista de controles no detalhe, gráfico no filtro, blocos na Visão geral e coluna no CSV. Caminhos de ataque: grupos Correlação/Red Team/Blue Team com botões, cards por grupo (técnica MITRE, Detectável, controles de detecção, lacuna, conter, recuperar, como validar), salto Red↔Blue, novos ícones e textos de ajuda.

| Linhas v4 | Linhas v3 | Mudança | Onde |
|---|---|---|---|
| 193–222 | — | inserido | CSS .rchip |
| 328–332 | — | inserido | HTML aba #tab-overview |
| 344–345 | 309–310 | substituído | HTML aba #tab-findings |
| 352 | 317 | substituído | HTML aba #tab-findings |
| 364 | 329 | substituído | HTML aba #tab-paths |
| 367–368 | 332–333 | substituído | HTML aba #tab-paths |
| 585–594 | 550 | substituído | HELP |
| 673 | 629 | substituído | function colBars |
| 700 | 656 | substituído | function renderHeader |
| 708–721 | 664 | substituído | novo(s): function fwChips, fillCtrl, syncSelects |
| 728 | 671 | substituído | novo(s): function clearFilters |
| 730 | 673 | substituído | novo(s): function goFindings |
| 735–736 | 678 | substituído | function filtered |
| 773–777 | — | inserido | KPIs |
| 801 | — | inserido | COLS |
| 803 | 739 | substituído | EXTRA |
| 823 | — | inserido | function renderFindings |
| 834 | — | inserido | function renderFindings |
| 838 | 772 | substituído | mini-graficos do filtro |
| 842 | — | inserido | mini-graficos do filtro |
| 844–845 | 777–778 | substituído | mini-graficos do filtro |
| 862–904 | — | inserido | novo(s): function pathMeta, compTable, pathCard, jumpTo |
| 908–915 | 798–800 | substituído | function renderPaths |
| 917–922 | 802–818 | substituído | function renderPaths |
| 924 | — | inserido | function renderPaths |

### `schemas/attack_path.schema.json` (+96 / −7 linhas; total na v4: 103)
Campos group, technique, detectable, validate, link e pair.

| Linhas v4 | Linhas v3 | Mudança | Onde |
|---|---|---|---|
| 4 | 4 | substituído | arquivo inteiro |
| 6–15 | 6 | substituído | arquivo inteiro |
| 17–101 | 8–12 | substituído | arquivo inteiro |

### `schemas/finding.schema.json` (+139 / −16 linhas; total na v4: 147)
Campo frameworks obrigatório.

| Linhas v4 | Linhas v3 | Mudança | Onde |
|---|---|---|---|
| 6–20 | 6 | substituído | arquivo inteiro |
| 22–145 | 8–22 | substituído | arquivo inteiro |

### `tests/run_tests.py` (+39 / −2 linhas; total na v4: 300)
test_07 valida os 3 grupos e os pares; novos test_12_frameworks e test_13_red_blue.

| Linhas v4 | Linhas v3 | Mudança | Onde |
|---|---|---|---|
| 209–215 | 209–210 | substituído | dentro de def test_07_attack_paths |
| 219–250 | — | inserido | novo(s): def test_12_frameworks, def test_13_red_blue |

### `tests/fixtures/make_fixture.py` (+11 / −1 linhas; total na v4: 334)
Identidades fictícias para escalada de privilégio: usuário suporte.n1, roles ci-runner e lambda-ops-admin.

| Linhas v4 | Linhas v3 | Mudança | Onde |
|---|---|---|---|
| 36–39 | 36 | substituído | topo do arquivo: {"UserName":"ci-legacy","Arn":f"arn:aws:iam::{A}:user/ci-leg |
| 50–56 | — | inserido | topo do arquivo: # v4: role de CI que pode passar qualquer role para uma Lamb |

### `examples/ai/attack_paths.json` (+87 / −38 linhas; total na v4: 89)
Exemplo de item Red Team gerado pela IA.

| Linhas v4 | Linhas v3 | Mudança | Onde |
|---|---|---|---|
| 2–88 | 2–39 | substituído | arquivo inteiro |

### `examples/audit-status.exemplo.json` (+20 / −0 linhas; total na v4: 125)
Dois itens marcados de exemplo (um Red, um Blue).

| Linhas v4 | Linhas v3 | Mudança | Onde |
|---|---|---|---|
| 103–122 | — | inserido | arquivo inteiro |

### `SKILL.md` (+18 / −6 linhas; total na v4: 193)
Etapa 2 (Red/Blue e frameworks), Etapa 3 (itens red/blue opcionais) e Etapa 4 (o que a página mostra).

| Linhas v4 | Linhas v3 | Mudança | Onde |
|---|---|---|---|
| 88 | 88 | substituído | seção: Etapa 2: regras determinísticas |
| 90–95 | — | inserido | seção: Etapa 2: regras determinísticas |
| 117–119 | 111 | substituído | seção: Etapa 3: análise profunda (modelo de ponta / Mythos) |
| 149–156 | 141–144 | substituído | seção: várias contas (cada uma auditada separadamente) numa página só: |

### `AGENTS.md` (+4 / −1 linhas; total na v4: 46)
Regra 4 com os grupos red/blue e leitura de docs/FRAMEWORKS.md e docs/RED-BLUE.md.

| Linhas v4 | Linhas v3 | Mudança | Onde |
|---|---|---|---|
| 22–23 | 22 | substituído | seção: etapa 3 (IA): ler llm_digest.md e gravar SOMENTE os arquivos de references/ai-output-schemas.md em <execução>/ai/ |
| 35–36 | — | inserido | seção: B) CORRIGIR ou EVOLUIR a skill |

### `PROMPT.md` (+2 / −1 linhas; total na v4: 79)
Prompt 2 menciona itens red/blue opcionais.

| Linhas v4 | Linhas v3 | Mudança | Onde |
|---|---|---|---|
| 41–42 | 41 | substituído | seção: Prompt 2: análise profunda (Mythos) |

### `docs/ARCHITECTURE.md` (+4 / −2 linhas; total na v4: 84)
Mapa de arquivos com frameworks.py e adversary.py; ordem do run().

| Linhas v4 | Linhas v3 | Mudança | Onde |
|---|---|---|---|
| 49–50 | — | inserido | seção: 4. Mapa de arquivos |
| 73 | 71 | substituído | seção: 5.2 analyze.py |
| 76 | 74 | substituído | seção: 5.2 analyze.py |

### `docs/DATA-CONTRACTS.md` (+12 / −2 linhas; total na v4: 70)
IDs de Red/Blue e da IA, campo frameworks e contrato de attack_paths.

| Linhas v4 | Linhas v3 | Mudança | Onde |
|---|---|---|---|
| 29–31 | 29 | substituído | seção: IDs estáveis (não mudar a fórmula sem migração) |
| 41–42 | 39 | substituído | seção: findings.json (campos principais) |
| 54–60 | — | inserido | seção: attack_paths_rules.json (e ai/attack_paths.json) |

### `docs/DEVELOPMENT.md` (+6 / −0 linhas; total na v4: 68)
Receitas C2 (técnica Red/Blue) e C3 (frameworks).

| Linhas v4 | Linhas v3 | Mudança | Onde |
|---|---|---|---|
| 45–50 | — | inserido | seção: C2) Nova técnica Red Team / detecção Blue Team |

### `docs/REPORT-UI.md` (+10 / −2 linhas; total na v4: 71)
Seções 6 e 10 e bloco sobre frameworks e Red/Blue na página.

| Linhas v4 | Linhas v3 | Mudança | Onde |
|---|---|---|---|
| 20 | 20 | substituído | seção: Estrutura do JS (seções numeradas no código) |
| 24 | 24 | substituído | seção: Estrutura do JS (seções numeradas no código) |
| 43–50 | — | inserido | seção: Progresso (checkboxes) |

### `docs/TESTING.md` (+5 / −0 linhas; total na v4: 43)
Testes da v4.

| Linhas v4 | Linhas v3 | Mudança | Onde |
|---|---|---|---|
| 39–43 | — | inserido | seção: O que os testes NÃO cobrem |

### `references/ai-output-schemas.md` (+16 / −0 linhas; total na v4: 84)
Formato dos itens red e blue para a IA.

| Linhas v4 | Linhas v3 | Mudança | Onde |
|---|---|---|---|
| 56–71 | — | inserido | seção: Itens Red Team e Blue Team (opcional, v4) |

