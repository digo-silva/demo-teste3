# Arquitetura — aws-security-audit

> Leitura obrigatória para qualquer IA ou pessoa que vá corrigir ou evoluir a skill.
> Ordem sugerida: este arquivo → `DATA-CONTRACTS.md` → `DEVELOPMENT.md` → `TESTING.md` → `REPORT-UI.md`.

## 1. Objetivo
Auditar a segurança de **uma conta AWS por execução**, somente leitura, e entregar uma **página HTML interativa e autocontida**,
igual para qualquer IA que conduza o processo (Claude, Devin, Copilot, Gemini, GPT…).

## 2. Princípios de projeto (não quebrar)
1. **Somente leitura na AWS.** Só verbos `describe/list/get/batch-get/search/lookup` (+ `generate-credential-report`).
2. **Determinístico primeiro, IA depois.** Coleta, regras e página são código. A IA só produz *dados* (JSON/Markdown) num formato validado.
3. **Formato fixo.** A página é sempre gerada por `scripts/build_report.py` + `assets/report_template.html`. Nenhuma IA cria HTML próprio.
4. **Sem segredos.** Nunca gravar valores de variáveis de ambiente, parâmetros, segredos ou query strings (só nomes).
5. **IDs estáveis.** Todo item tem um id por hash determinístico, o que permite levar o progresso de uma execução para a próxima.
   Desde a v5 o id do achado não depende do texto do problema.
8. **Um relatório por conta.** O `build_report.py` atualiza sempre o mesmo arquivo, herda o progresso gravado nele e compara a
   varredura nova com a anterior (`reconcile`). Ninguém perde o que já marcou ao gerar de novo.
6. **Sem dependências externas.** Python 3.9+ com `boto3` e só a biblioteca padrão. A página roda offline: SVG e JS puros, sem CDN.
7. **Textos em português** (rótulos, problemas, correções, ajuda).

## 3. Pipeline
```
                ┌──────────────┐   raw/*.json + meta.json
  AWS (leitura) │ collect.py   │ ─────────────────────────────┐
                └──────────────┘                              ▼
                                                     ┌──────────────┐  findings.json  exposure.json  gateways.json
                                                     │ analyze.py   │  graph.json  attack_paths_rules.json
                                                     └──────────────┘  versions.json  inventory.json  coverage.json
                                                              │        llm_digest.md
                                                              ▼
                                   (opcional) IA / Mythos lê llm_digest.md e grava ai/*.json + ai/executive_summary.md
                                                              │
                                                     ┌──────────────┐
                                                     │ validate_ai  │  recusa formato errado / HTML próprio
                                                     └──────────────┘
                                                              ▼
                     audit-status.json (progresso) ─▶ ┌──────────────┐
                                                     │build_report  │ ─▶ relatorio.html (template + dados + progresso)
                                                     └──────────────┘
```

## 4. Mapa de arquivos
| Caminho | Papel |
|---|---|
| `SKILL.md` | Instruções de uso para o agente que **executa** a auditoria |
| `AGENTS.md` | Ponto de entrada para agentes que **mantêm/evoluem** a skill (harness) |
| `CLAUDE.md`, `GEMINI.md`, `.github/copilot-instructions.md` | Atalhos que apontam para `AGENTS.md` |
| `PROMPT.md` | Prompts prontos (execução, análise profunda, consolidação) |
| `scripts/collect.py` | Coletores por serviço (`c_<servico>`), classe `Ctx` (cliente, paginação, erros) |
| `scripts/analyze.py` | Classe `Analyzer`: regras `c_<servico>`, `expose`, `attack_paths_rules`, `build_graph`, `assign_ids`, digest |
| `scripts/frameworks.py` | Mapeamento de cada achado para Zero Trust, defesa em profundidade, NIST CSF 2.0, ISO 27001 e OWASP (`docs/FRAMEWORKS.md`) |
| `scripts/adversary.py` | Cenários Red Team (MITRE ATT&CK, escalada de privilégio no IAM) e Blue Team (detecção, contenção, recuperação) (`docs/RED-BLUE.md`) |
| `scripts/validate_ai.py` | Validador dos arquivos da etapa 3 |
| `scripts/build_report.py` | Junta tudo e injeta no template (`__TITLE__`, `__DATA__`, `__STATUS__`); arquivo fixo por conta; herda progresso e histórico do relatório anterior e compara as varreduras (`extract_block`, `merge_status`, `reconcile`, `snapshot`) |
| `scripts/gh_status.py` | v6: lê o status da equipe no GitHub (`pull`) e confere se repositório e Pages são privados (`check`). Só GET |
| `scripts/site_config.py` | v6: `audit-site.json` e produto/ambiente de cada conta |
| `scripts/publish_site.py` | v6: monta `contas.json` e a página central do site a partir de `<site>/contas/*/index.html` |
| `scripts/iam-policy-supplement.json` | Permissões extras somente leitura + negação de leitura de dados |
| `assets/report_template.html` | A página (CSS + JS em um arquivo), detalhada em `docs/REPORT-UI.md`; regras visuais e de texto em `docs/DESIGN-AND-TEXT.md` |
| `assets/portal_template.html` | v6: página central do site (usa o `<style>` do template do relatório) |
| `templates/repo/` | v6: `AGENTS.md` (Devin), `README.md`, `.gitignore` e `audit-site.json` para o repositório do site (`docs/SITE.md`) |
| `references/*.md` | Conhecimento de domínio: checklist por serviço, rubrica de criticidade, PQC, WA, esquemas da IA, permissões |
| `schemas/*.schema.json` | Contratos de dados (JSON Schema), usados pelos testes |
| `tests/` | Harness: stub do boto3, conta falsa, `run_tests.py`, smoke test de navegador |
| `examples/` | Saídas de IA de exemplo e a demo do relatório |
| `CHANGELOG-v*.md` | O que mudou em cada versão, por arquivo e linha |

## 5. Componentes

### 5.1 collect.py
- `Ctx.client(svc, region)`: cache de clientes, thread-safe.
- `Ctx.call(...)` / `Ctx.pages(...)`: nunca lançam exceção. Erros vão para `meta.json.errors`, classificados como
  `access_denied`, `not_enabled` ou `error`. Use `ignore=(...)` para códigos esperados (ex.: `NoSuchBucketPolicy`).
- Coletores globais (`GLOBAL_COLLECTORS`) rodam uma vez; regionais (`REGIONAL_COLLECTORS`) rodam por região habilitada,
  somente onde o serviço existe (`get_available_regions`).
- Saída: `raw/<coletor>.json` no formato `{"<regiao>|global": dados}`.

### 5.2 analyze.py
- `Analyzer.run()` chama, em ordem, `network_precompute` e cada `c_<servico>`, depois `mark_duplicates`, `attack_paths_rules`,
  `map_frameworks` (frameworks.py), `red_blue` (adversary.py), `assign_ids` e `build_graph`. Cada etapa é isolada: uma exceção vira o achado `ENGINE.ERROR` e não derruba o resto.
- `add(...)` cria um achado (id estável); `add_many(...)` agrega quando há muitos recursos iguais (limite configurável).
- `expose(...)` registra item da superfície exposta (apontamento, motivo, correção, criticidade, gateway).
- `gateways` contém o inventário de endpoints do API Gateway; `graph` contém as correlações; `attack_paths` contém os caminhos por regra nos grupos `correlation`, `red` e `blue`.

### 5.3 Página (template)
Arquivo único e autocontido. Seções numeradas no JS (1 a 17). Detalhes em `REPORT-UI.md`.
O progresso (status, responsável, observação) é persistido em camadas: HTML embutido, arquivo `audit-status.json`, navegador e GitHub (equipe, `docs/GITHUB-SYNC.md`).
No site com várias contas (`docs/SITE.md`), cada conta tem a própria página e a central só lê um resumo (`contas.json`).

## 6. Versionamento
- Versão semântica em três lugares, sempre juntos: `TOOL_VERSION` (collect.py), `tool_version` (build_report.py) e o título do `CHANGELOG-vX.md`.
- Toda entrega gera um `CHANGELOG-vX.md` com a tabela *arquivo → linhas v(X-1) → linhas vX → onde*, mais um `.patch` unificado.
