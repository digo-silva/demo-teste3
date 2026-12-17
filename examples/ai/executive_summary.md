## Situação geral
A conta **empresa-prod** tem **exposição crítica e ativa**: SSH do bastion aberto com brute force em andamento, banco PostgreSQL público e sem criptografia, e uma role administrativa assumível por qualquer repositório do GitHub.

## Corrigir nas próximas 24h
- Fechar `22/tcp` e `5432/tcp` para `0.0.0.0/0`
- Remover o snapshot público `pg-prod-pre-migracao-2023` e o `snap-public1`
- Restringir `sub` na role `github-deploy`
- Remover access keys da root e habilitar MFA

## Próximos 30 dias
- IMDSv2 obrigatório, TLS obrigatório em RDS/DocumentDB/Redis, upgrade EKS 1.29 → 1.34
