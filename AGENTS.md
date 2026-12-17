# AGENTS.md: instruções para qualquer agente de IA

Vale para Claude, Devin, Copilot, Codex, Gemini, GPT, Cursor e outros. Este arquivo é o **ponto de entrada do harness**.
`CLAUDE.md`, `GEMINI.md` e `.github/copilot-instructions.md` apenas apontam para cá.

Existem dois tipos de tarefa. Identifique qual é a sua:

## A) EXECUTAR uma auditoria
Siga `SKILL.md`. Resumo:
```bash
python3 scripts/collect.py --profile <PROFILE> --out ./audit-out          # etapa 1 (somente leitura)
python3 scripts/analyze.py audit-out/<conta>/<timestamp>                  # etapa 2
# etapa 3 (IA): ler llm_digest.md e gravar SOMENTE os arquivos de references/ai-output-schemas.md em <execução>/ai/
python3 scripts/validate_ai.py audit-out/<conta>/<timestamp>              # corrigir até "OK"
python3 scripts/build_report.py audit-out/<conta>/<timestamp>                # sem --out: atualiza o arquivo fixo da conta
# site do time (v6): na raiz do repositório do site, com audit-site.json
python3 scripts/build_report.py audit-out/<conta>/<timestamp> --site docs   # docs/contas/<conta>/index.html
python3 scripts/publish_site.py --site docs --check                         # página central; pedir OK antes de commit/push
```
Regras de ouro:
1. **Somente leitura** na AWS (`describe/list/get`). Uma conta por execução; confirme com `aws sts get-caller-identity`.
2. **Não crie HTML, dashboard ou relatório próprio** e não edite `assets/report_template.html`. A página sai sempre do `build_report.py`.
3. A IA produz **apenas dados** em `ai/`, validados por `validate_ai.py`. Modelos em `examples/ai/`.
4. Caminhos de ataque precisam de `narrative`, `analysis` (como chegou), `evidence` (o que olhou), `steps`,
   `components` (recurso + `issue` + `fix` + `finding_id`) e `mitigations`. Itens `group: red|blue` exigem ainda
   `technique` (MITRE ATT&CK) e `validate`; o Blue exige `detections`, `contain` e `recover` (ver `docs/RED-BLUE.md`).
5. Criticidades: `CRITICAL, HIGH, MEDIUM, LOW, INFO`. Categorias: as 13 de `references/well-architected.md`. Textos em português.
6. Nunca leia nem exponha segredos (valores de env, parâmetros, segredos, objetos S3, itens de banco).
7. **Um relatório por conta.** Não passe `--out` com data: o script atualiza `audit-out/<conta>/relatorio-<alias>-<conta>.html`,
   herda o progresso gravado nele e compara com a varredura anterior. `--status audit-status.json` continua aceito.
8. Textos de interface seguem `docs/DESIGN-AND-TEXT.md` (sem travessão, sem "(s)", frases curtas, nada de degradê ou emoji).
9. **Site do time (v6):** siga `docs/SITE.md`. Só a pasta do site vai para o git; nunca `audit-out/`. Token nunca em arquivo
   (`audit-site.json` recusa). Commit e push só com OK explícito. Modelo de `AGENTS.md` para o repositório: `templates/repo/AGENTS.md`.

## B) CORRIGIR ou EVOLUIR a skill
Leia, nesta ordem:
1. `docs/ARCHITECTURE.md`: princípios, pipeline, mapa de arquivos
2. `docs/DATA-CONTRACTS.md`: formatos, ids estáveis e progresso (com `schemas/`)
3. `docs/DEVELOPMENT.md`: receitas (novo serviço, regra, caminho, relação no grafo, aba) e checklist de entrega
4. `docs/TESTING.md`: como rodar e estender os testes
5. `docs/REPORT-UI.md`: estrutura da página, gráficos, progresso, grafo e regras visuais
6. `docs/FRAMEWORKS.md`: mapeamento de achados para Zero Trust, defesa em profundidade, NIST CSF 2.0, ISO 27001 e OWASP
7. `docs/RED-BLUE.md`: grupos Correlação, Red Team e Blue Team, detectabilidade e como acrescentar técnicas
8. `docs/DESIGN-AND-TEXT.md`: regras visuais, de escrita e de UX da página (v5)
9. `docs/GITHUB-SYNC.md`: status da equipe no GitHub (v6)
10. `docs/SITE.md`: site com várias contas, página central, GitHub e Devin (v6)

Fluxo obrigatório:
```bash
python3 tests/run_tests.py            # 1. linha de base (tudo deve passar)
# 2. implemente seguindo docs/DEVELOPMENT.md
# 3. plante o cenário em tests/fixtures/make_fixture.py e adicione o check em EXPECTED_CHECKS
python3 tests/run_tests.py            # 4. tudo deve passar (inclui smoke de navegador se houver Playwright)
# 5. regenere examples/demo-relatorio-seguranca-aws.html, atualize docs e escreva CHANGELOG-vX.md (arquivos + linhas)
```
Não entregue mudança com teste falhando, contrato (schema) desatualizado ou sem CHANGELOG.
