# Desenvolvimento — como corrigir e evoluir

Fluxo obrigatório para qualquer mudança (IA ou pessoa):
1. Leia `docs/ARCHITECTURE.md` e `docs/DATA-CONTRACTS.md`.
2. Rode `python3 tests/run_tests.py` **antes** de mudar, para ter a linha de base.
3. Faça a mudança seguindo as receitas abaixo.
4. Plante o cenário na conta falsa (`tests/fixtures/make_fixture.py`) e adicione o `check_id` em `EXPECTED_CHECKS`.
5. Rode os testes de novo. Todos precisam passar.
6. Regenere a demo: `python3 scripts/build_report.py <execução de teste> --out examples/demo-relatorio-seguranca-aws.html`
   (a demo oficial da v5 mostra duas varreduras; veja `docs/TESTING.md`, "Demo com duas varreduras")
   (use `KEEP_TMP=1 python3 tests/run_tests.py` para manter a execução de teste).
7. Atualize a documentação afetada e escreva `CHANGELOG-vX.md`, incrementando a versão (ver `ARCHITECTURE.md` §6).

## Convenções
- Python 3.9+, só biblioteca padrão + boto3. Funções pequenas, nomes em inglês, **textos para o usuário em português**.
- Toda chamada AWS passa por `x.call(...)` ou `x.pages(...)`, nunca direto, para que os erros sejam registrados e não quebrem a coleta.
- Nunca grave valores sensíveis: use nomes (`env_names_only`, `_uri_safe`).
- Criticidade conforme `references/severity-rubric.md`; categoria = uma das 13 de `analyze.WA`.
- Problemas descrevem **o fato e o risco**; correções dizem **o que fazer** (comando/console/IaC). Uma frase cada, quando possível.
- Muitos recursos iguais → `add_many` (agrega acima do limite e evita poluir a tabela).
- Não altere a fórmula de ids (ver `DATA-CONTRACTS.md`).
- Textos e visual da página seguem `docs/DESIGN-AND-TEXT.md`; `test_16_ui_text_style` barra travessão e "(s)" nas ajudas e degradê no template.

## Receitas

### A) Novo serviço (coletor + regras)
1. **collect.py**: crie `def c_<nome>(x: Ctx, region)` que devolve um dict só com os campos necessários (sanitizados).
   Registre em `REGIONAL_COLLECTORS` (`"<nome>": (c_<nome>, "<servico-boto3>")`) ou em `GLOBAL_COLLECTORS`.
2. **iam-policy-supplement.json**: acrescente as ações de leitura que `SecurityAudit`/`ViewOnlyAccess` não cobrem.
3. **analyze.py**: crie `def c_<nome>(self)`, itere `for region, d in self.each("<nome>")` e use `self.add(...)`.
   Adicione-o na tupla de `Analyzer.run()`. Se o serviço tem prefixo de ARN próprio, inclua em `ARN_SERVICE`
   (assim ele sai de `services_without_dedicated_rules`).
4. Se o recurso pode ser exposto à internet: `self.expose(tipo, recurso, região, endpoint, apontamento, motivo, correção, nota, criticidade)`.
5. Se ele se conecta a outros: em `build_graph`, crie o nó com `node(...)` e as arestas com `edge(...)`, no tier correto.
6. Versões: `self.ver(serviço, recurso, região, componente, atual, mais_recente, status, eol, nota)`.
7. Fixture + `EXPECTED_CHECKS` + `references/service-checklist.md`.

### B) Nova regra num serviço existente
Dentro do `c_<servico>` correspondente: `self.add("SERVICO.NOME_CURTO", "<Serviço>", recurso, "HIGH", "<Categoria>", problema, correção, region, arn, evidência)`.
Depois: fixture, `EXPECTED_CHECKS` e checklist.

### C) Novo caminho de ataque por regra
Em `attack_paths_rules`, use `by["CHECK.ID"]` para cruzar achados. Monte o dict com **todos** os campos do
`schemas/attack_path.schema.json` (`narrative`, `analysis`, `evidence`, `steps`, `components` via `comp(f)`, `mitigations`, `origin`).
Adicione o prefixo do título em `EXPECTED_PATH_PREFIXES`.

### C2) Nova técnica Red Team / detecção Blue Team
Siga `docs/RED-BLUE.md` ("Como acrescentar uma técnica"). Use ID oficial do MITRE ATT&CK e cubra em `test_13_red_blue`.

### C3) Mapear um check para frameworks
Siga `docs/FRAMEWORKS.md`: regra em `RULES` (regex no `check_id`) e nome do controle em `NAMES`. Cubra em `test_12_frameworks`.

### D) Nova relação no grafo
Em `build_graph`, defina `tier` (0 a 5) e `kind` (ícone em `KIND_IC` no template). Use `keys=[...]` com nomes/ARNs
pelos quais os achados devem casar com o nó. Teste em `test_06_graph`.

### E) Mudança na página
Siga `docs/REPORT-UI.md`. Toda aba e todo bloco novo precisa de um ícone `?` com texto em `HELP`. Teste com
`node tests/smoke_browser.js <relatorio.html>` e confira manualmente no celular (largura de 390px).

### F) Novo campo para a IA (etapa 3)
Atualize `references/ai-output-schemas.md`, `scripts/validate_ai.py`, `examples/ai/*`, `SKILL.md` (Etapa 3) e `PROMPT.md` (Prompt 2).

## Checklist de entrega
- [ ] `python3 tests/run_tests.py` passa (e o smoke de navegador, se disponível)
- [ ] fixture e `EXPECTED_CHECKS` cobrem o que foi criado
- [ ] demo regenerada em `examples/`
- [ ] docs atualizados (`SKILL.md`, `references/`, `docs/`, schemas)
- [ ] versão incrementada nos três lugares e `CHANGELOG-vX.md` com arquivos e linhas
- [ ] nenhum segredo, token ou dado real de cliente nos arquivos
