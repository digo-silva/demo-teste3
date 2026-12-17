# Rubrica de criticidade

| Criticidade | Quando usar | Exemplos | Prazo sugerido |
|---|---|---|---|
| **Crítica** | Exploração direta pela internet ou comprometimento total, sem pré-requisito | root com access key ou sem MFA; snapshot/bucket/banco públicos; SG aberto para porta de banco/admin em ENI com IP público; trust `*`; OIDC GitHub sem `sub`; CVE crítica com exploit em recurso exposto | 24 h |
| **Alta** | Exposição relevante ou falha que vira crítica com um passo a mais | IMDSv1; usuário sem MFA com admin; banco sem criptografia; runtime/SO/K8s sem suporte; certificado expirado em uso; HTTP sem redirect em LB público; dangling DNS; Function URL sem auth; GuardDuty desligado em região com recursos | 7 dias |
| **Média** | Fraqueza de defesa em profundidade, criptografia em trânsito ou HA ausentes | TLS não obrigatório no banco; TLS 1.0/1.1; sem WAF; Single-AZ; backup < 7 dias; segredos em variável de ambiente; chaves com mais de 90 dias; Extended Support | 30 dias |
| **Baixa** | Higiene, observabilidade, recursos ociosos, preparação para PQC | logs desligados; recurso ocioso; sem lifecycle; sem DNSSEC; política sem ML-KEM | 90 dias / backlog |
| **Info** | Inventário ou contexto, sem ação obrigatória | inventário criptográfico; Trusted Advisor indisponível; sem workloads no WA Tool | — |

## Ajustes de contexto (etapa 3)
- **Elevar** quando o recurso é exposto à internet, guarda dados sensíveis (pelo nome ou tags: `prod`, `backup`, `pii`, `payment`),
  quando o GuardDuty já mostra atividade no mesmo recurso, ou quando o achado faz parte de um caminho de ataque.
- **Rebaixar** quando o recurso não está anexado/em uso (SG solto), está em conta sandbox declarada, ou há controle
  compensatório verificado (ex.: SCP que bloqueia a ação, WAF na frente, VPC endpoint policy).
- **Fontes externas:** Security Hub, Inspector e GuardDuty mantêm o rótulo original. GuardDuty: ≥9 Crítica, ≥7 Alta, ≥4 Média.
  Trusted Advisor: `error` → Alta (segurança) / Média (tolerância a falhas); `warning` → Média / Baixa.
- Registre todo ajuste em `ai/ai_annotations.json` com a justificativa (`note`).
