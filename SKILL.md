---
name: aws-security-audit
description: Auditoria de segurança completa e somente leitura de UMA conta AWS por execução. Cobre todos os serviços, CVEs, versões/EOL, recursos ociosos, criptografia (inclusive pós-quântica), HA/backup, Well-Architected e achados de Security Hub/GuardDuty/Config/Inspector/Trusted Advisor. Gera uma página HTML interativa.
---

# Auditoria de segurança AWS (uma conta por vez)

Esta skill audita **todos** os serviços AWS provisionados em uma conta, com foco em segurança, e entrega uma
**página HTML interativa** (autocontida, funciona offline) com a tabela pedida:

| Conta | Serviço (RDS, ElastiCache…) | Recurso | Criticidade | Problema | Correção |
|---|---|---|---|---|---|

O fluxo tem 4 etapas. As etapas 1, 2 e 4 são **scripts determinísticos** (baratos, qualquer modelo).
A etapa 3 é a **análise profunda** e é onde um modelo de ponta (ex.: Claude Mythos) agrega valor.

```
1. collect.py   → coleta read-only (boto3, todas as regiões habilitadas, ferramentas nativas)
2. analyze.py   → ~250 regras + normalização + deduplicação + digest compacto p/ IA
3. IA (Mythos)  → validação, caminhos de ataque, CVEs de serviços gerenciados, serviços sem regra, resumo executivo
4. build_report → página interativa (filtros, busca, gráficos, abas, export CSV/JSON, várias contas)
```

## Regras inegociáveis

1. **Somente leitura.** Nunca execute nada que crie, altere ou apague recursos. Na AWS CLI, só use os verbos
   `describe-*`, `list-*`, `get-*`, `batch-get-*`, `search-*`, `lookup-*`, `generate-credential-report` e `sts get-caller-identity`.
   Se a correção de um achado exigir mudança, **descreva-a no relatório**. Não aplique.
2. **Uma conta por execução.** Antes de coletar, rode `aws sts get-caller-identity` (com o profile indicado) e
   **mostre ao usuário a conta e o alias para confirmar**. Se a conta for diferente da esperada, pare.
3. **Nunca exponha segredos.** Os scripts guardam apenas *nomes* de variáveis de ambiente, parâmetros e segredos,
   nunca os valores. Não leia `GetSecretValue`, `GetParameter --with-decryption`, objetos S3 nem itens de banco.
   Não cole credenciais no chat.
4. **A saída é sensível.** A pasta `audit-out/` contém o mapa de ataque da conta. Mantenha local, fora do git
   (adicione ao `.gitignore`) e não publique o HTML sem autorização do usuário. No site do time (v6, `docs/SITE.md`),
   publique só a pasta do site, só em Pages que exige login (`publish_site.py --check` sem `BLOQUEIO`) e só depois de um
   OK explícito do usuário para o commit e o push.
5. **Não invente.** Toda CVE, data de EOL ou versão citada na etapa 3 precisa vir de fonte verificável
   (advisory do fornecedor, NVD, documentação/release notes da AWS). Na dúvida, escreva "verificar".

## Manutenção da skill
Para corrigir ou evoluir esta skill (qualquer IA), comece por `AGENTS.md` e `docs/`. Rode `python3 tests/run_tests.py`
antes e depois de qualquer mudança.

## Formato fixo do relatório (vale para qualquer IA)

- A página é **sempre** gerada por `scripts/build_report.py` com o template oficial `assets/report_template.html`.
  **Não** crie HTML, dashboard ou planilha próprios e **não** edite o template.
- A IA só produz **dados** em `<output_dir>/ai/`, nos formatos de `references/ai-output-schemas.md`
  (modelos prontos em `examples/ai/`). Antes do relatório, rode `scripts/validate_ai.py <output_dir>`.
  O `build_report.py` recusa dados fora do formato.
- Resultado esperado: igual a `examples/demo-relatorio-seguranca-aws.html`.
- Agentes que não leem `SKILL.md` devem seguir `AGENTS.md`, que tem as mesmas regras em resumo.

## Pré-requisitos (checar antes da etapa 1)

- `python3 --version` (3.9+) e `python3 -c "import boto3"`. Se o boto3 faltar: `pip install boto3`.
- Credenciais de uma **role somente leitura** com as managed policies `SecurityAudit` + `ViewOnlyAccess` e a policy
  suplementar `scripts/iam-policy-supplement.json`. Detalhes em `references/permissions.md`.
- Para a visão completa, o ideal é Security Hub, GuardDuty, Config, Inspector e Access Analyzer habilitados.
  A skill funciona sem eles e reporta a ausência como achado e como lacuna de cobertura.

## Etapa 1: coleta

```bash
python3 <skill>/scripts/collect.py --profile <PROFILE> --out ./audit-out            # todas as regiões habilitadas
python3 <skill>/scripts/collect.py --profile <PROFILE> --regions sa-east-1,us-east-1  # subconjunto
```
- Opções: `--workers 10` (paralelismo), `--only ec2,rds,iam`, `--skip inventory`, `--max-items 5000`.
- Duração típica: 3 a 20 minutos, conforme o tamanho da conta. O progresso sai no stderr, e no final o script imprime `output_dir`.
- Depois, leia `meta.json` → `errors`. Se houver `access_denied`, informe ao usuário quais permissões faltam
  (isso também aparece no relatório como "cobertura parcial") e siga em frente. Não pare por causa disso.

## Etapa 2: regras determinísticas

```bash
python3 <skill>/scripts/analyze.py <output_dir>
```
Gera `findings.json`, `versions.json`, `exposure.json`, `inventory.json`, `coverage.json`, `gateways.json`
(inventário de endpoints de cada API Gateway), `attack_paths_rules.json` (caminhos de ataque por padrão conhecido) e `llm_digest.md`.

Destaques desta etapa:
- **API Gateway (REST, HTTP e WebSocket):** cada endpoint/rota com autorização, header `Authorization` (exigido e
  validado?), API key, tipo de integração (padrão aprovado: **VPC Link, Lambda ou Mock**; os demais viram ponto de risco),
  backend, timeout (destaca abaixo de 29s), WAF por stage, custom domain e base path mappings, endpoint padrão
  `execute-api` ativo, política TLS da API e do domínio (legada `TLS_1_0`/`TLS_1_2` ou aprimorada `SecurityPolicy_*`, com PQ),
  API não implantada e CORS. Todo gateway deve ter custom domain.
- **Superfície exposta:** cada item traz **apontamento** (estado das proteções), **motivo** (por que está exposto),
  **correção** indicada e criticidade.
- **Caminhos de ataque por regra (grupo Correlação):** instância pública + IMDSv1, OIDC do GitHub sem `sub`, dados públicos, API sem
  autenticação até o backend, DNS pendurado e root. Cada caminho traz como foi identificado, o que foi analisado e os componentes a corrigir.
- **Red Team e Blue Team** (`scripts/adversary.py`, detalhes em `docs/RED-BLUE.md`): técnicas do MITRE ATT&CK possíveis na conta
  (escalada de privilégio no IAM, roubo de credencial pelo IMDSv1, chaves antigas, segredos na configuração, exfiltração por
  snapshot, regiões sem monitoramento, CVE exposta, confiança em terceiro) e, para cada uma, se seria detectada (GuardDuty,
  CloudTrail, Config, Access Analyzer por região), como conter, recuperar e validar numa janela autorizada. Nada é executado.
- **Frameworks** (`scripts/frameworks.py`, detalhes em `docs/FRAMEWORKS.md`): cada achado recebe os controles que afeta em
  Zero Trust, Defesa em profundidade e hardening, NIST CSF 2.0, ISO/IEC 27001:2022 e OWASP Top 10:2025.
O motor cobre o que está em `references/service-checklist.md`, incluindo achados importados de Security Hub,
GuardDuty, Config, Inspector, Access Analyzer, Trusted Advisor, AWS Health, Well-Architected Tool e EKS Insights,
com **deduplicação** (achados de ferramentas que repetem uma regra interna ficam ocultos por padrão).
Criticidades seguem `references/severity-rubric.md`.

## Etapa 3: análise profunda (modelo de ponta / Mythos)

**Economia de tokens:** leia **apenas** `llm_digest.md` (resumo compacto). Para detalhes, consulte os arquivos
brutos com `jq` de forma pontual (ex.: `jq '.["sa-east-1"].instances[] | select(.InstanceId=="i-123")' raw/ec2.json`).
**Nunca** carregue um `raw/*.json` inteiro no contexto.

Faça, nesta ordem, e grave tudo em `<output_dir>/ai/` (esquemas em `references/ai-output-schemas.md`):

1. **Validar e priorizar** os achados Críticos/Altos do digest. Considere o contexto (ex.: SG aberto em
   instância sem IP público é menos grave; bucket público com nome de backup é mais grave). Para
   rebaixar/elevar a criticidade, marcar falso positivo ou definir a prioridade 1..N, use `ai/ai_annotations.json`.
2. **Caminhos de ataque:** o `analyze.py` já gera caminhos para padrões conhecidos (`attack_paths_rules.json`). Não os repita.
   Encadeie achados em **novos** cenários contextuais (exposição → acesso inicial → escalada → movimento lateral →
   dados/impacto) e grave de 3 a 10 em `ai/attack_paths.json`. **Todo caminho precisa ter:** `narrative` (o cenário),
   `analysis` (como chegou nele: o que cruzou), `evidence` (o que olhou: arquivos, comandos, achados), `steps`,
   `components` (cada recurso no caminho com `issue`, `fix` e `finding_id`) e `mitigations` (onde quebrar a cadeia mais barato).
   O validador rejeita caminhos sem esses campos. Opcionalmente, grave também itens `"group": "red"` (técnica nova com
   `technique` do MITRE ATT&CK e `validate`) ou `"group": "blue"` (com `detections`, `contain`, `recover` e `validate`),
   sem repetir os que o `analyze.py` já gerou.
3. **CVEs e versões:** para cada linha da tabela de versões do digest (engines RDS/Aurora/DocumentDB, Redis/Valkey,
   OpenSearch/Elasticsearch, Kafka, Amazon MQ, Kubernetes/add-ons, SO das EC2, runtimes Lambda, ECS agent/Docker,
   plataformas Beanstalk), pesquise na web as CVEs **conhecidas para aquela versão exata** e se a versão
   mais recente disponível as corrige. Use fontes oficiais: security advisories do fornecedor (postgresql.org/support/security,
   MySQL/MariaDB release notes, redis/valkey GitHub advisories, Kubernetes CVE feed, Apache Kafka CVE list), release notes
   da AWS e NVD. Revalide também as datas de EOL de runtimes Lambda e de Kubernetes, que são previsões e mudam.
   Grave em `ai/ai_versions.json` e crie achados em `ai/ai_findings.json` para CVEs críticas/altas aplicáveis.
   As CVEs de EC2, ECR e Lambda já vêm do Inspector. Não as repita.
4. **Serviços sem regra dedicada:** o digest lista `services_without_dedicated_rules` (ex.: Step Functions,
   EventBridge, AppSync, Bedrock, DMS, Neptune, Batch, IoT...). Para cada um, investigue com a AWS CLI **somente leitura**
   os pontos de segurança equivalentes (criptografia, exposição pública, logging, autenticação, resource policies,
   versões) e registre achados em `ai/ai_findings.json`. A regra é não parar nos serviços da lista principal.
5. **Pós-quântico:** use `references/pqc.md`. Avalie quais fluxos carregam dados com longa vida de confidencialidade
   pela internet (risco "harvest now, decrypt later") e priorize onde migrar para ML-KEM híbrido.
6. **Well-Architected:** consolide os achados por pilar e pergunta (SEC01–SEC11, REL09–REL13, COST04) usando
   `references/well-architected.md`, e aponte as lacunas de processo que não aparecem na configuração
   (resposta a incidentes, game days, IaC/drift, gestão de segredos).
7. **Resumo executivo** em `ai/executive_summary.md` (português, até ~400 palavras): situação geral, top 5 riscos,
   o que corrigir em 24h / 7 dias / 30 dias / 90 dias, lacunas de cobertura e o que não foi possível avaliar.

## Etapa 4: relatório

```bash
# um arquivo por conta, sempre o mesmo: audit-out/<conta>/relatorio-<alias>-<conta>.html (NÃO passe --out)
python3 <skill>/scripts/build_report.py <output_dir> --title "Auditoria de segurança AWS: <alias>"
# várias contas (cada uma auditada separadamente) numa página só:
python3 <skill>/scripts/build_report.py audit-out/111111111111/<ts> audit-out/222222222222/<ts> --out consolidado.html
```

**Site do time com várias contas (v6), recomendado quando mais de uma pessoa acompanha:**
```bash
# na raiz do repositório do site (audit-site.json traz o servidor da API do GitHub, o repositório e produto/ambiente)
python3 <skill>/scripts/build_report.py <output_dir> --site docs      # grava docs/contas/<conta>/index.html
python3 <skill>/scripts/publish_site.py --site docs --check           # página central + conferência de visibilidade
```
Cada conta tem a própria página; a central (`docs/index.html`) mostra produto × DEV/HOM/PRD e uma lista suspensa leva a
qualquer conta. Rodar uma conta não apaga as outras. O relatório publicado é o "anterior" da próxima varredura, então
qualquer pessoa continua de onde a outra parou. O status da equipe fica no GitHub (branch `audit-status`), e o build o lê
antes de comparar (`GH_TOKEN` de leitura; sem ele o build para, `--no-gh-pull` gera mesmo assim). Passo a passo do GitHub
e do Devin: `docs/SITE.md`; sincronização: `docs/GITHUB-SYNC.md`; modelo de `AGENTS.md` para o repositório: `templates/repo/`.

**Continuidade entre varreduras (v5).** Não crie um relatório novo por data. Rode sem `--out`: o script atualiza o arquivo
fixo da conta, herda as marcações gravadas nele (e num `audit-status.json` na mesma pasta) e compara com a varredura anterior:
marcado e sumiu = confirmado; marcado e ainda presente = reaberto com aviso "ainda detectado"; sumiu sem marcação = corrigido
pela varredura; achado inédito = "Novo". O arquivo anterior fica como `...-anterior.html` (no modo site, fora do site).
Na v6: Falso positivo, Cancelado e Risco aceito não reabrem; Em andamento e Parado continuam como estão.

A página traz:
- **Visão geral:** seletor "Ver como" (Tudo, Execução, Gestão, Auditoria), destaques, evolução por varredura, contadores,
  **Próximas ações** (os 5 itens mais urgentes, com status, responsável e "Copiar para ticket"), **Acompanhamento** (em aberto
  por status e por responsável), resumo executivo, gráficos por serviço,
  categoria, fonte e pilar, achados em aberto por framework e controles mais afetados, lacunas de cobertura.
- **Achados:** a tabela pedida (Conta, Serviço, Recurso, Criticidade, Categoria e frameworks, Problema, Correção), com colunas
  extras opcionais (Região, Fonte, Pilar WA), busca, filtros (inclusive por framework e controle), ordenação, detalhe com
  evidência/ARN/referências/frameworks e exportação CSV/JSON.
- **Caminhos de ataque** em três grupos: **Correlação** (regra interna + IA), **Red Team** (técnica MITRE ATT&CK, passos,
  como validar) e **Blue Team** (controles que detectariam e estado na conta, lacuna, conter, recuperar), com o selo
  **Detectável** ligando cada Red ao seu Blue. Caminhos da mesma regra em muitos recursos viram um card com a lista de casos
  (v6; numa conta com 4.300 caminhos, ficam dezenas de cards),
  **Superfície exposta** (com apontamento, motivo e correção; itens de API Gateway expandem a lista de endpoints),
  **Versões e CVEs**, **Inventário e cobertura**.
- Ícone **?** em todas as abas e blocos explicando o propósito de cada um.
- **Visual minimalista** (v5): sem degradê, sombra, emoji ou caixas de ícone; linhas de 1 px, um azul de destaque e cor forte
  só para criticidade e dados. Regras em `docs/DESIGN-AND-TEXT.md`.
- **Correlações**: modo **Fluxos** (padrão), uma linha por caminho da origem (internet, GitHub, conta externa) até o destino,
  agrupada por porta de entrada e sem linhas cruzando; SG, role e certificado viram etiquetas na caixa. Modo **Mapa completo**
  opcional com o grafo em camadas. A cor é o pior achado em aberto; tocar numa caixa mostra os achados.
- **Status, responsável e observação** (v6) em achados, superfície exposta, caminhos e versões: Aberto, Em andamento, Parado,
  Resolvido, Cancelado, Falso positivo, Risco aceito. Os quatro últimos encerram o item, que vai para a aba **Encerrados**.
  Filtros por status e por responsável. Cada mudança entra no histórico do item (quem, quando, o quê).
- **Onde o status fica:** com a **equipe no GitHub** (v6, `docs/GITHUB-SYNC.md`), num JSON do repositório gravado com o token
  de cada pessoa e visto pelos outros em até 1 minuto; ou dentro do próprio HTML ("Salvar no arquivo", Chrome ou Edge),
  no navegador, em "Baixar com progresso" ou num `audit-status.json`.
- Em achados de API Gateway, o detalhe da linha abre o **painel de endpoints** do gateway (método, path, autorização,
  header Authorization, API key, integração, backend e timeout, com filtro "só com problema").

## Entrega ao usuário

Informe o caminho do HTML (o arquivo fixo da conta, ou `docs/contas/<conta>/index.html` no site) e, se houve varredura
anterior, a comparação (novos, corrigidos, reabertos). No site, mostre o `git status` e pergunte antes de commit e push. No chat, um resumo curto: contagem por criticidade, os 5 riscos principais, as lacunas
de cobertura (permissões negadas, ferramentas desligadas) e o próximo passo recomendado. Não reproduza a tabela inteira no chat.

## Divisão de modelos (custo)

| Etapa | Quem faz | Modelo sugerido |
|---|---|---|
| 1, 2, 4 | scripts Python | qualquer um (Sonnet basta, só executa e lê saídas curtas) |
| 3 | raciocínio sobre o digest + pesquisa de CVE | Mythos / Opus (o digest tem 15–60 mil tokens e evita mandar JSON bruto ao modelo caro) |

Em Claude Code, troque o modelo com `/model` antes da etapa 3, ou rode a etapa 3 numa sessão separada usando o
"Prompt 2" de `PROMPT.md`.

## Referências

- `references/service-checklist.md`: o que é verificado por serviço (automático × etapa 3)
- `references/severity-rubric.md`: como a criticidade é atribuída
- `references/pqc.md`: criptografia pós-quântica na AWS
- `references/well-architected.md`: mapeamento de categorias para pilares e perguntas
- `references/ai-output-schemas.md`: formatos dos arquivos da etapa 3
- `references/permissions.md` e `scripts/iam-policy-supplement.json`: permissões mínimas
