# Mapeamento Well-Architected

Cada achado recebe `wa_pillar` e `wa_question` a partir da categoria:

| Categoria do achado | Pilar | Pergunta |
|---|---|---|
| Configuração | Segurança | SEC01: Como você opera sua carga de trabalho com segurança? |
| Identidade e acesso | Segurança | SEC02/SEC03: Identidades de pessoas e máquinas; permissões |
| Logs e monitoramento · Detecção de ameaças | Segurança | SEC04: Como você detecta e investiga eventos de segurança? |
| Exposição pública | Segurança | SEC05: Como você protege seus recursos de rede? |
| Versões e EOL · Vulnerabilidades (CVE) | Segurança | SEC06: Como você protege seus recursos de computação? |
| Criptografia em repouso | Segurança | SEC08: Como você protege dados em repouso? |
| Criptografia em trânsito · Pós-quântica | Segurança | SEC09: Como você protege dados em trânsito? |
| Disponibilidade e backup | Confiabilidade | REL09 (backup), REL10 (isolamento de falhas/Multi-AZ), REL11, REL13 (DR) |
| Recursos ociosos | Otimização de custos | COST04: Como você desativa recursos? (também reduz a superfície de ataque) |

## O que a etapa 3 deve acrescentar (não aparece na configuração)
- **SEC07** (classificação de dados): existe tagging de sensibilidade? Macie em uso?
- **SEC10** (resposta a incidentes): runbooks, contatos de segurança, acesso break-glass, GuardDuty com notificação (EventBridge → SNS/Chat), forense (snapshots isolados).
- **SEC11** (segurança de aplicação): pipeline com SAST/SCA, imagens assinadas, Inspector em ECR, code signing em Lambda.
- **REL13** (DR): RPO/RTO definidos? Backups testados? Cópia cross-region/cross-account?
- **OPS**: IaC e detecção de drift (Config/CloudFormation), alarmes nos controles críticos.

Se o usuário tiver workloads no Well-Architected Tool, os riscos HIGH/MEDIUM das revisões entram como achados
com fonte "Well-Architected Tool".
