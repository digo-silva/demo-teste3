# Permissões (somente leitura)

Crie em **cada conta** uma role de auditoria (ou um permission set no IAM Identity Center) com:

1. Managed policy **`arn:aws:iam::aws:policy/SecurityAudit`**
2. Managed policy **`arn:aws:iam::aws:policy/job-function/ViewOnlyAccess`**
3. Inline policy `scripts/iam-policy-supplement.json`, que adiciona APIs novas ou não cobertas e **nega leitura de dados**
   (objetos S3, valores de segredos/parâmetros, itens DynamoDB, mensagens SQS, código Lambda, camadas de imagem).

Trust policy sugerida (conta central de segurança assumindo a role, com MFA):
```json
{"Version":"2012-10-17","Statement":[{"Effect":"Allow",
  "Principal":{"AWS":"arn:aws:iam::<CONTA-SEGURANCA>:root"},
  "Action":"sts:AssumeRole",
  "Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}]}
```

Perfil no `~/.aws/config` (uma entrada por conta. A skill roda **uma conta por vez**):
```ini
[profile audit-prod]
role_arn = arn:aws:iam::111111111111:role/SecurityAuditReadOnly
source_profile = seguranca
mfa_serial = arn:aws:iam::<CONTA-SEGURANCA>:mfa/seu.usuario
region = sa-east-1
```

## Observações
- Algumas APIs devolvem valores sensíveis na resposta (ex.: `lambda:ListFunctions` e `ecs:DescribeTaskDefinition`
  trazem valores de variáveis de ambiente). O `collect.py` **descarta os valores em memória** e grava só os nomes.
- O Trusted Advisor completo e a AWS Health API exigem **Business Support ou superior**. Sem eles, a skill registra a lacuna.
- `generate-credential-report` é a única chamada que "gera" algo (um relatório interno do IAM). Não altera recursos.
- Se o `meta.json` mostrar `access_denied`, compare a operação com esta lista e com as managed policies e ajuste a role.
