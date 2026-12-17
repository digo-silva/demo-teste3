# Checklist por serviço

Legenda: **[A]** verificado automaticamente pelo `analyze.py` · **[IA]** verificar na etapa 3 (CLI read-only / pesquisa).
A auditoria **não se limita** a esta lista: serviços presentes na conta sem regra dedicada aparecem no digest
em `services_without_dedicated_rules` e devem ser investigados na etapa 3.

## Serviços em destaque

### EKS
- [A] Versão do Kubernetes: suporte padrão, estendido ou sem suporte (`describe-cluster-versions`) e data de fim
- [A] Endpoint público aberto para 0.0.0.0/0 · endpoint privado
- [A] Envelope encryption de Secrets com KMS · logs do control plane (api, audit, authenticator)
- [A] authenticationMode só com ConfigMap · node groups em versão diferente do control plane · AMI AL2 (EOL)
- [A] SSH remoto aberto no node group · node group em uma única AZ ou com menos de 2 nós · problemas de saúde
- [A] Add-ons desatualizados ou com problemas · EKS Upgrade Insights (APIs depreciadas)
- [IA] Se houver acesso `kubectl`: Pod Security Standards, RBAC com cluster-admin, pods privilegiados/hostPath,
  NetworkPolicies, imagens sem digest, IRSA/Pod Identity vs credenciais de nó, versões de ingress-nginx/cert-manager
  e CVEs conhecidas (ex.: ingress-nginx "IngressNightmare"). Ferramentas sugeridas: kube-bench, trivy, kubescape.

### ECS
- [A] Task definitions: privileged, capabilities perigosas, PID/IPC/network host, usuário root, rootfs gravável,
  sem logConfiguration, variáveis com nome de segredo em texto claro, imagem `:latest`/sem tag
- [A] Serviços: IP público, desiredCount 0 (ocioso) ou 1 (sem HA), Fargate platform version antiga, ECS Exec, circuit breaker
- [A] Clusters: Container Insights, cluster vazio · container instances: versão de agent/Docker, agent desconectado
- [IA] Task role com permissões amplas · execution role compartilhada · CVEs da versão do Docker/containerd

### ELB (ALB/NLB/GWLB/Classic)
- [A] Listener HTTP sem redirect para HTTPS · política TLS que aceita 1.0/1.1 · política **sem PQ (ML-KEM)**
- [A] ALB público sem WAF · access logs desligados · drop_invalid_header_fields · deletion protection · AZ única
- [A] **Ociosos:** LB sem listeners, sem target groups ou sem alvos, TG órfão (sem LB), TG vazio, todos os alvos unhealthy
- [A] Classic LB (legado), listeners sem TLS, CLB sem instâncias · Web ACL sem recurso associado
- [IA] mTLS onde for B2B · regras de listener que expõem paths administrativos (`/admin`, `/actuator`, `/metrics`)

### RDS / Aurora
- [A] Publicamente acessível (crítico se o SG estiver aberto na porta do banco) · sem criptografia
- [A] Backup automático < 7 dias ou desligado · Single-AZ / cluster com 1 instância · deletion protection
- [A] TLS não obrigatório (`rds.force_ssl` / `require_secure_transport`) · CA do servidor expirando ou legada
- [A] Versão deprecada, em Extended Support, EOL próximo, minor desatualizada, auto minor upgrade desligado
- [A] Manutenção pendente (system-update/os-upgrade) · logs não exportados · RDS Proxy sem TLS · instância parada
- [A] **Snapshots:** público (crítico), compartilhado com outras contas, sem criptografia, manual com mais de 180 dias
- [IA] CVEs da engine/versão exata · IAM DB auth · Secrets Manager com rotação para a senha master

### DocumentDB
- [A] TLS desligado (`tls=disabled`) · audit logs · backup · deletion protection · cluster com 1 instância · versão
- [IA] Versão 3.6/4.0 vs 5.0 (EOL e CVEs) · uso de elastic clusters

### S3
- [A] Policy pública, ACL pública, BPA da conta e do bucket, policy sem `aws:SecureTransport`
- [A] Criptografia padrão, versionamento, lifecycle com versionamento, access logging, ACLs habilitadas (Object Ownership)
- [A] Achados do Access Analyzer (acesso externo/público) e do Macie (dados sensíveis)
- [IA] Buckets de backup/logs sem Object Lock · replicação cross-region para dados críticos · buckets "órfãos" de CloudFormation/sites antigos

### EC2 / EBS / VPC
- [A] IMDSv1 em instâncias, launch templates e launch configurations
- [A] Sem SSM (sem patching), patches pendentes, **SO fora de suporte**, sem backup (fora de ASG e sem snapshot/AWS Backup)
- [A] Volumes sem criptografia ou não anexados · snapshots públicos, sem criptografia ou antigos · AMIs públicas ou antigas e sem uso
- [A] EIPs ociosos · instâncias paradas há mais de 30 dias · criptografia EBS padrão · Image/Snapshot Block Public Access
- [A] VPC sem Flow Logs · VPC default sem uso · VPN com túnel down ou criptografia legada (IKEv1/SHA1/DH fraco)
- [IA] NACLs permissivas · peering/TGW com rotas amplas · endpoints de VPC ausentes para S3/DynamoDB/STS

### Security Groups
- [A] Tudo aberto (0.0.0.0/0 ou ::/0) · portas administrativas (22, 3389, WinRM) · portas de dados (DBs, Redis, ES, Kafka, NFS, Docker, kubelet…)
- [A] Outras portas abertas (exceto 80/443) · SG default com regras · SG não usado
- [IA] Egress 0.0.0.0/0 em workloads sensíveis · regras referenciando SGs de outras contas

### CloudFront
- [A] `allow-all` (HTTP) · TLS mínimo fraco · certificado padrão · origem HTTP-only ou com TLS legado
- [A] Origem S3 sem OAC/OAI (bucket precisa ser público) · OAI legado · sem WAF · sem logs · sem security headers · distribuição desabilitada
- [IA] Geo restriction se aplicável · signed URLs/cookies para conteúdo privado · Origin Shield/failover (origin groups)

### SQS / SNS
- [A] SQS: sem criptografia, policy pública, sem `aws:SecureTransport`, sem DLQ
- [A] SNS: sem KMS, policy pública, **assinaturas HTTP sem TLS**, tópicos sem assinaturas
- [IA] Políticas cross-account sem `aws:SourceArn`

### Route 53
- [A] **Dangling DNS / subdomain takeover:** CNAME para bucket S3 ou Elastic Beanstalk inexistentes, para CloudFront ou ELB de fora da conta, para SaaS de terceiros
- [A] DNSSEC · query logging · zona vazia · domínio sem auto-renew, sem transfer lock ou expirando
- [IA] Registros A para IPs que não pertencem mais à conta · SPF/DMARC/CAA (`dig`)

### API Gateway (REST/HTTP/WebSocket)
- [A] **Inventário por endpoint** (expansível no HTML): método, path, autorização (IAM, Cognito, JWT, Lambda authorizer,
  nenhuma, só API key), header `Authorization` exigido e validado, API key, integração, backend, timeout
- [A] Endpoints/rotas sem autorização (WebSocket: só `$connect`) · header Authorization exigido mas sem authorizer validando
- [A] **WAF** por stage (REST) · HTTP/WebSocket sem CloudFront+WAF na frente (WAF não é suportado nativamente)
- [A] **Custom domain**: gateway sem custom domain (o padrão exigido é todo gateway ter um) · endpoint padrão `execute-api` ativo
  mesmo com custom domain · domínio sem API mapeada
- [A] **TLS**: política da API (`securityPolicy`) e de cada domínio: `TLS_1_0` (fraca), `TLS_1_2` (legada), `SecurityPolicy_*`
  (aprimorada, TLS 1.3/PFS/PQ) · sem política explícita no endpoint padrão · sem PQ
- [A] **Integração fora do padrão** (aprovado: VPC Link, Lambda, Mock): HTTP pela internet (alta se `http://`), serviço AWS direto (S3, SQS…)
- [A] **Timeout** de integração abaixo de 29s · API não implantada · CORS `*` com credenciais · stage sem access log · cache sem criptografia
- [A] Superfície exposta com apontamento (WAF, autorização x/y, custom domain, resource policy), motivo e correção
- [IA] Throttling/usage plans · validação de payload (request validators) · mTLS para B2B · lógica de autorização no backend

### ACM
- [A] Certificado expirado em uso (alto) ou sem uso · expirando sem renovação automática · não usado · pendente/falho/revogado
- [A] RSA 1024 · inventário de algoritmos para PQC
- [IA] Certificados importados com processo manual de renovação

### Lambda
- [A] **Runtime deprecado ou em deprecação** (tabela com as datas da AWS) · Function URL sem auth · resource policy pública
- [A] Variáveis com nome de segredo · função sem alteração há mais de 2 anos
- [IA] Role de execução com `*` · layers de outras contas · imagens de container (CVEs via Inspector) · code signing

### OpenSearch
- [A] Endpoint público e policy aberta · sem HTTPS obrigatório · TLS 1.0 · sem node-to-node · sem criptografia em repouso · sem FGAC
- [A] Sem zone awareness / nó único · sem audit logs · service software update pendente · Elasticsearch legado · upgrade disponível
- [IA] CVEs da versão · Dashboards exposto · snapshots manuais em bucket público

### IAM
- [A] Root: access keys, MFA, MFA virtual, uso recente · usuários sem MFA · chaves antigas ou não usadas · usuários inativos
- [A] Política de senha · usuários com admin direto ou policies diretas · policies `*:*` anexadas
- [A] Trust policy com principal `*` · **OIDC do GitHub sem `sub`** ou com curinga · cross-account sem ExternalId
- [A] Role admin assumível de fora · roles não usadas · certificados IAM expirados · Access Analyzer (externo e não usado)
- [IA] Escalada de privilégio (iam:PassRole + serviço, iam:CreatePolicyVersion, sts:AssumeRole encadeado) · Identity Center/SSO · SCPs

## Demais serviços cobertos automaticamente
ElastiCache (TLS, criptografia em repouso, AUTH/RBAC, failover Multi-AZ, backup, versão/Redis legado, **security updates pendentes**, snapshots antigos) ·
DynamoDB (PITR, deletion protection) · EFS (criptografia, backup, One Zone, **TLS obrigatório**, sem mount targets) ·
KMS (rotação, policy pública, chaves desabilitadas, chaves assimétricas → PQC) · Secrets Manager (rotação, não usados) ·
SSM (compartilhamento público de documentos, parâmetros String com nome de segredo, compliance de patches) ·
CloudTrail (multi-região, logging, validação, KMS, CloudWatch) · Config (gravador, regras não conformes) ·
Security Hub, GuardDuty (e planos de proteção), Inspector (e cobertura), Access Analyzer, Macie, Detective ·
AWS Backup (planos, vault lock) · CloudWatch Logs (retenção) · Redshift · Kinesis · MSK · Amazon MQ · Glue · EMR ·
CodeBuild · SageMaker notebooks · Cognito · Elastic Beanstalk (versões) · Auto Scaling (AZ única, launch configurations) ·
Transfer Family (FTP, políticas antigas, PQ) · WAF (ACLs sem uso) · Trusted Advisor · AWS Health · Well-Architected Tool · Organizations · contatos de segurança.
