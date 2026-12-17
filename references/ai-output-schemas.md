# Arquivos da etapa 3 (pasta `<output_dir>/ai/`)

Todos são opcionais. O `build_report.py` usa os que existirem. JSON válido, UTF-8, textos em português.
Ids de achado podem ser os da v5 (`id`) ou os antigos da v4 (`legacy_id`); os dois são aceitos.
Escreva seguindo `docs/DESIGN-AND-TEXT.md`: frases curtas e concretas, sem travessão, sem "(s)", sem adjetivos de efeito.
Os comentários `//` nos exemplos são só explicativos. Não os inclua nos arquivos.

## ai_annotations.json: ajustes em achados existentes
```json
{
  "<id do achado em findings.json>": {
    "severity": "CRITICAL|HIGH|MEDIUM|LOW|INFO",   // opcional: nova criticidade
    "priority": 1,                                   // opcional: ordem de correção (1 = primeiro)
    "note": "Justificativa curta e contextual",      // aparece na tabela e nas prioridades
    "false_positive": false                          // true = oculta por padrão
  }
}
```

## ai_findings.json: novos achados (mesmo esquema de findings.json)
```json
[{
  "service": "Step Functions",            // coluna "Serviço"
  "resource": "pedidos",                  // coluna "Recurso"
  "resource_arn": "arn:aws:states:...",   // opcional
  "region": "sa-east-1",
  "severity": "MEDIUM",
  "category": "Logs e monitoramento",     // uma das categorias de references/well-architected.md
  "problem": "Descrição objetiva do problema",
  "remediation": "Como corrigir (comando/console/IaC)",
  "evidence": {"comando": "aws stepfunctions describe-state-machine ...", "trecho": "..."},
  "references": ["https://..."]
}]
```

## attack_paths.json: caminhos de ataque
Todos os campos abaixo são **obrigatórios** (exceto `likelihood`, `impact` e `gateway`). O `analyze.py` já gera caminhos de
padrões conhecidos em `attack_paths_rules.json`; a IA grava aqui apenas cenários **novos**.
```json
[{
  "title": "Do SSH exposto ao banco de produção",
  "severity": "CRITICAL",
  "likelihood": "Alta|Média|Baixa",
  "impact": "Total|Alto|Médio|Baixo",
  "narrative": "2–4 frases explicando o cenário",
  "analysis": "Como chegou neste caminho: quais achados/dados foram cruzados e por quê",
  "evidence": ["o que foi analisado: arquivo/comando/achado + o valor encontrado", "..."],
  "steps": ["passo 1", "passo 2", "passo 3"],
  "components": [                                      // cada recurso no caminho que precisa ser corrigido
    {"resource": "sg-123", "service": "Security Group", "issue": "22/tcp aberto para 0.0.0.0/0",
     "fix": "Remover a regra; usar SSM Session Manager", "finding_id": "<id em findings.json>", "severity": "CRITICAL"}
  ],
  "mitigations": ["ação que quebra a cadeia no ponto mais barato", "..."],
  "gateway": "<id em gateways.json, opcional: mostra os endpoints do API Gateway no caminho>"
}]
```

### Itens Red Team e Blue Team (opcional, v4)
Mesmo arquivo, com `"group"`. Não repita técnicas que já estão em `attack_paths_rules.json`.
```json
{"group": "red", "title": "...", "severity": "HIGH", "narrative": "...", "analysis": "...", "evidence": ["..."],
 "steps": ["..."], "components": [{"resource": "...", "issue": "...", "fix": "...", "finding_id": "..."}], "mitigations": ["..."],
 "technique": {"id": "T1648", "name": "Serverless Execution", "tactic": "Execução"},
 "validate": ["teste para janela autorizada (ex.: técnica do Stratus Red Team)"]}
```
```json
{"group": "blue", "title": "Detecção: ...", "severity": "MEDIUM", "narrative": "...", "analysis": "...", "evidence": ["..."],
 "technique": {"id": "T1648", "name": "Serverless Execution", "tactic": "Execução"}, "detectable": "Parcial",
 "detections": [{"control": "GuardDuty", "signal": "tipo de achado", "ok": true, "status": "Ativo em sa-east-1"}],
 "gap": "...", "mitigations": ["fechar a lacuna"], "contain": ["..."], "recover": ["..."], "validate": ["..."]}
```
Use IDs e nomes oficiais do MITRE ATT&CK. `validate` descreve o teste; a skill nunca o executa.

## ai_versions.json: CVEs e notas por versão
Casado com versions.json por `resource` + `component`.
```json
[{
  "service": "RDS", "resource": "pg-prod", "component": "postgres", "current": "13.7",
  "cves": [{"id": "CVE-AAAA-NNNNN", "severity": "HIGH", "summary": "resumo curto", "fixed_in": "13.x"}],
  "status": "minor desatualizada",       // opcional: sobrescreve
  "ai_note": "Atualizar para 13.x corrige N CVEs; major 13 em Extended Support"
}]
```

## executive_summary.md
Markdown simples (títulos `##`, listas `-`, **negrito**, `código`, links). Até ~400 palavras.
