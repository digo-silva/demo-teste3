# Prompts para usar com a skill `aws-security-audit` (Claude Code)

> Troque `<PROFILE>`, `<ALIAS>` e `<REGIOES>`. Rode **uma conta por vez**.
> Recomendação de custo: Prompt 1 com Sonnet (ou Opus); Prompt 2 com Mythos (`/model` antes de colar).

---

## Prompt 1: coleta, regras e relatório base (Sonnet/Opus)

```
Use a skill aws-security-audit para auditar a conta AWS do profile <PROFILE> (alias esperado: <ALIAS>).

Antes de tudo:
- Rode `aws sts get-caller-identity --profile <PROFILE>` e me mostre conta e alias. Só continue depois que eu confirmar.
- Trabalhe em modo estritamente SOMENTE LEITURA: nenhum comando que crie, altere ou apague recursos.
- Não leia valores de segredos, parâmetros, objetos S3 ou itens de banco.

Execute as etapas 1 (collect.py, regiões: <REGIOES ou "todas">), 2 (analyze.py) e 4 (build_report.py, sem --out:
o relatório da conta é sempre o mesmo arquivo e herda o progresso da varredura anterior).
Ao final, me diga: caminho da pasta de saída e do HTML, contagem por criticidade, a comparação com a varredura
anterior (novos, corrigidos, reabertos), os 5 riscos principais,
as permissões negadas e as ferramentas nativas desligadas (Security Hub, GuardDuty, Config, Inspector,
Access Analyzer, Macie, Trusted Advisor). Não cole a tabela inteira no chat.
```

---

## Prompt 2: análise profunda (Mythos)

```
Use a skill aws-security-audit, ETAPA 3 (análise profunda), na pasta <output_dir> da execução anterior.

Leia SOMENTE o llm_digest.md. Para qualquer detalhe, consulte os arquivos raw/*.json com jq de forma pontual,
sem carregar arquivos inteiros. Use AWS CLI apenas com verbos de leitura (describe/list/get) e o profile <PROFILE>.

Quero a análise cobrindo, sem se limitar a ela, esta lista de serviços: EKS, ECS, ELB, RDS, DocumentDB, S3, EC2,
CloudFront, SQS, Security Groups, SNS, Route 53, API Gateway, ACM, Lambda, OpenSearch e IAM. Analise TODOS os
serviços presentes na conta, inclusive os listados em `services_without_dedicated_rules`.

Entregas (em <output_dir>/ai/, seguindo references/ai-output-schemas.md):
1. ai_annotations.json: valide os achados Críticos/Altos, ajuste a criticidade pelo contexto, marque falsos
   positivos e defina a ordem de correção (priority 1..N) com justificativa.
2. attack_paths.json: de 3 a 10 caminhos de ataque NOVOS (opcionalmente também itens "group": "red" ou "blue",
   com técnica do MITRE ATT&CK e "validate"; veja references/ai-output-schemas.md). O analyze.py já gerou os de padrão conhecido em
   attack_paths_rules.json — não repita). Cada caminho deve trazer: narrative, analysis (como chegou nele),
   evidence (o que olhou: arquivos, comandos, achados e valores), steps, components (cada recurso no caminho com
   issue, fix e finding_id) e mitigations (onde quebrar a cadeia mais barato).
3. ai_versions.json: para cada versão do inventário (engines, Redis/Valkey, OpenSearch, Kafka, MQ, Kubernetes e
   add-ons, SO das EC2, runtimes Lambda, ECS agent/Docker, Beanstalk), as CVEs conhecidas para a versão EXATA, com
   fonte oficial (advisory do fornecedor, NVD, release notes AWS), e se a versão mais recente corrige. Revalide as
   datas de EOL. Não repita CVEs que já vieram do Inspector. Não invente: sem fonte, escreva "verificar".
4. ai_findings.json: achados novos, principalmente
   - serviços sem regra dedicada;
   - recursos ociosos que não deveriam existir (LB sem target group e vice-versa, ACM vencido, snapshots antigos,
     EIPs, volumes, AMIs, filas/tópicos sem uso, roles e chaves não usadas…);
   - comunicações sem criptografia e prontidão pós-quântica (references/pqc.md);
   - API Gateway: revise gateways.json (todos os endpoints) — autorização e header Authorization, WAF, custom domain
     (todo gateway deve ter), TLS da API e dos domínios, integrações fora do padrão VPC Link/Lambda/Mock e timeouts < 29s;
     aponte lógica de autorização frágil, endpoints administrativos expostos e falta de throttling/validação;
   - disponibilidade como segurança: HA, Multi-AZ, backup testado, DR, cópia cross-region/cross-account;
   - boas práticas de segurança que não apareceram (escalada de privilégio em IAM, SCPs, resposta a incidentes).
5. executive_summary.md: situação geral, top 5 riscos, plano de 24h / 7 dias / 30 dias / 90 dias, consolidação
   por pilar do Well-Architected (Segurança, Confiabilidade, Custos) e lacunas de cobertura.

Regras de formato (obrigatórias):
- Use exatamente os formatos de references/ai-output-schemas.md, com os exemplos de examples/ai/ como modelo.
- NÃO crie HTML, dashboard ou relatório próprio e NÃO altere assets/report_template.html.
- Rode `python3 scripts/validate_ai.py <output_dir>` e corrija até dar "OK".
Depois rode o build_report.py de novo para gerar o HTML final e me passe o caminho.
```

---

## Prompt 3: consolidar várias contas numa página (qualquer modelo)

```
Use a skill aws-security-audit, etapa 4, para consolidar as execuções abaixo (uma por conta) numa única página:
audit-out/<conta1>/<timestamp>
audit-out/<conta2>/<timestamp>
Título: "Auditoria de segurança AWS — consolidado <data>". Saída: consolidado-<data>.html
```
